//! The hop step of `meltem diagnose`: the hop distance (a TTL-limited TCP
//! SYN trace, a UDP trace as the fallback) and, for a name block, where the
//! DPI sits (the plain first data of the blocked name sent with TTL k on a
//! connection made at the default TTL). The rules are in
//! [`meltem_engine::hops`]; the socket calls in `meltem_exec_socket`.
//!
//! `IP_RECVERR` goes only on these throwaway probe sockets: a pending
//! error would fail a relay's next read. On an established connection the
//! kernel turns each Time Exceeded into a pending `EHOSTUNREACH` (no
//! offender address), which a pending tokio `read()` never sees: the probe
//! waits for `READABLE | ERROR` and reads `SO_ERROR` itself.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use anyhow::{Context, Result};
use meltem_engine::diagnose::{Residual, Verdict};
use meltem_engine::hops::{
    HOP_WAIT, Hop, Location, MAX_TTL, Method, Next, Outcome, Sweep, Trace, drop_expected, grace,
    locatable, udp_hop,
};
use meltem_engine::{BlockSigns, Event, Proto};
use meltem_exec_socket::{
    Socket, SynProbe, TokioSocket, UdpProbe, set_recv_err, syn_probe, try_peek, udp_probe,
};
use serde::Serialize;
use tokio::io::{AsyncWriteExt, Interest};
use tokio::net::TcpStream;
use tokio::time::{Instant, sleep, timeout_at};
use tracing::debug;

use crate::diagnose::{ResidualJson, Setup, Text, ms, residual};
use crate::probe;

/// The first port of the UDP trace (traceroute's): TTL k goes to
/// `UDP_BASE_PORT + k - 1`.
const UDP_BASE_PORT: u16 = 33434;

/// SYN trace probes sent at the same time.
const SYN_BATCH: usize = 6;

/// `hops` in the JSON report.
#[derive(Debug, Serialize)]
pub struct HopsJson {
    /// `tcp_syn`, `udp`, or `null` when no trace ran.
    method: Option<&'static str>,
    /// `null` when unknown.
    distance: Option<u8>,
    /// The address of each hop from TTL 1; `null` for a silent hop.
    path: Vec<Option<String>>,
    dpi: DpiJson,
}

#[derive(Debug, Serialize)]
struct DpiJson {
    /// `located`, `not_found`, `skipped` or `interrupted`.
    result: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(flatten)]
    located: Option<LocatedJson>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    probes: Vec<ProbeJson>,
    /// The residual block after the reaction.
    #[serde(skip_serializing_if = "Option::is_none")]
    residual: Option<ResidualJson>,
}

#[derive(Debug, Serialize)]
struct LocatedJson {
    reaction: &'static str,
    ttl: u8,
    /// The DPI is between this hop and hop `ttl`.
    nearest_hop: u8,
    last_expired_hop: u8,
    last_expired: Option<String>,
    next_hop: Option<String>,
    icmp_at_reaction: bool,
    /// `null` when the hop distance is unknown, or when the DPI may be at
    /// the server's distance or nearer.
    ttl_trick: Option<bool>,
}

#[derive(Debug, Serialize)]
struct ProbeJson {
    ttl: u8,
    /// A probe with the harmless name (the check of a silence).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    control: bool,
    result: &'static str,
    ms: u64,
}

impl HopsJson {
    /// Neither step ran.
    pub fn skipped(reason: &str) -> HopsJson {
        HopsJson {
            method: None,
            distance: None,
            path: Vec::new(),
            dpi: DpiJson::skipped(reason),
        }
    }
}

impl DpiJson {
    fn skipped(reason: &str) -> DpiJson {
        DpiJson {
            result: "skipped",
            reason: Some(reason.to_owned()),
            located: None,
            probes: Vec::new(),
            residual: None,
        }
    }
}

/// What stands for a router's address unless `--show-path` is given.
const REDACTED: &str = "<redacted>";

/// How the report writes addresses: the target's own is always shown (the
/// report names it anyway); a router's only on request, since the path
/// tells where this machine sits in the network.
#[derive(Debug, Clone, Copy)]
struct Show {
    target: IpAddr,
    routers: bool,
}

impl Show {
    fn ip(self, a: IpAddr) -> String {
        if self.routers || a == self.target {
            a.to_string()
        } else {
            REDACTED.to_owned()
        }
    }

    fn addr(self, a: Option<IpAddr>) -> Option<String> {
        a.map(|a| self.ip(a))
    }
}

/// Both steps, with their text lines. Run only when the address is open.
/// `show_path`: write the routers' addresses (`--show-path`).
pub async fn measure(
    setup: &Setup,
    verdict: &Verdict,
    show_path: bool,
    text: &mut Text,
) -> Result<HopsJson> {
    let show = Show {
        target: setup.target.ip,
        routers: show_path,
    };
    let trace = trace(setup.target.ip, setup.target.port).await?;
    text.line("hops", trace.text(|a| show.ip(a)));
    let dpi = if locatable(verdict) {
        locate(setup, &trace, drop_expected(verdict), show, text).await?
    } else {
        let reason = format!("not a name block (verdict {})", verdict.name());
        text.line("dpi", format!("not located: {reason}"));
        DpiJson::skipped(&reason)
    };
    Ok(HopsJson {
        method: Some(trace.method.name()),
        distance: trace.distance,
        path: trace.path.iter().map(|a| show.addr(*a)).collect(),
        dpi,
    })
}

/// The SYN trace to the target's port; the UDP trace if it gave nothing.
async fn trace(ip: IpAddr, port: u16) -> Result<Trace> {
    let target = SocketAddr::new(ip, port);
    let mut syn = Trace::new(Method::TcpSyn, ip);
    // A batch of TTLs at a time (as traceroute does): a run of silent
    // routers then costs one wait, not one each. The answers are recorded in
    // TTL order; those past the end of the trace are dropped (a probe past
    // the target only connects and resets).
    while let Some(first) = syn.next_ttl() {
        let probes: Vec<_> = (first..=MAX_TTL)
            .take(SYN_BATCH)
            .map(|k| tokio::spawn(syn_probe(target, k, HOP_WAIT)))
            .collect();
        for (k, probe) in (first..).zip(probes) {
            let found = probe
                .await
                .context("the SYN trace")?
                .context("the SYN trace")?;
            if syn.next_ttl() != Some(k) {
                continue;
            }
            debug!(ttl = k, ?found, "syn probe");
            syn.record(match found {
                SynProbe::Expired(e) => Hop::Expired(e.offender),
                SynProbe::Reached | SynProbe::Refused => Hop::Reached,
                SynProbe::Unreachable(e) => Hop::Unreachable(e.offender),
                SynProbe::Silent => Hop::Silent,
                SynProbe::Error(_) => Hop::Unreachable(None),
            });
        }
    }
    if !syn.needs_fallback() {
        return Ok(syn);
    }
    let mut udp = Trace::new(Method::Udp, ip);
    while let Some(k) = udp.next_ttl() {
        let to = SocketAddr::new(ip, UDP_BASE_PORT + u16::from(k) - 1);
        let found = udp_probe(to, k, HOP_WAIT).await.context("the UDP trace")?;
        debug!(ttl = k, ?found, "udp probe");
        udp.record(match found {
            UdpProbe::Expired(e) => udp_hop(true, false, e.offender, ip),
            UdpProbe::PortUnreachable(e) => udp_hop(false, true, e.offender, ip),
            UdpProbe::Unreachable(e) => Hop::Unreachable(e.offender),
            UdpProbe::Silent => Hop::Silent,
        });
    }
    Ok(Trace::better(syn, udp))
}

/// The sweep: k from 1 up, one probe per `gap`, until a reaction; then
/// the residual wait. `drops`: a silence can be the reaction.
async fn locate(
    setup: &Setup,
    trace: &Trace,
    drops: bool,
    show: Show,
    text: &mut Text,
) -> Result<DpiJson> {
    let mut sweep = Sweep::new(trace.distance, drops);
    let mut next = sweep.first();
    let mut last_end = Instant::now();
    let end = loop {
        let (ttl, control) = match next {
            Next::Probe { ttl, control } => {
                sleep(setup.gap).await;
                (ttl, control)
            }
            Next::WaitThenRetry { ttl, control } => {
                let waited = residual(setup, last_end.into_std()).await?;
                debug!(ttl, ?waited, "sweep: connect failed, waited");
                sleep(setup.gap).await;
                (ttl, control)
            }
            end => break end,
        };
        let name = if control {
            &setup.control
        } else {
            &setup.target.name
        };
        let started = Instant::now();
        let outcome = hello_probe(setup, name, ttl).await?;
        last_end = Instant::now();
        debug!(ttl, control, ?outcome, "sweep probe");
        next = sweep.record(ttl, control, outcome, ms(started.elapsed()));
    };
    let probes: Vec<ProbeJson> = sweep
        .probes()
        .iter()
        .map(|p| ProbeJson {
            ttl: p.ttl,
            control: p.control,
            result: p.outcome.name(),
            ms: p.ms,
        })
        .collect();
    let mut dpi = DpiJson {
        result: "",
        reason: None,
        located: None,
        probes,
        residual: None,
    };
    match end {
        Next::Located {
            reaction,
            ttl,
            icmp,
        } => {
            let l = Location::new(trace, reaction, ttl, icmp);
            text.line("dpi", l.text(|a| show.ip(a)));
            dpi.result = "located";
            dpi.located = Some(LocatedJson {
                reaction: reaction.name(),
                ttl,
                nearest_hop: l.nearest_hop,
                last_expired_hop: l.last_expired_hop,
                last_expired: show.addr(l.last_expired),
                next_hop: show.addr(l.next_hop),
                icmp_at_reaction: l.icmp_at_reaction,
                ttl_trick: l.ttl_trick,
            });
            // The reacting probe may have set off a residual block: wait
            // for it before anything else touches the address.
            let r = residual(setup, last_end.into_std()).await?;
            text.line("dpi", format!("after the reaction: {}", residual_text(r)));
            dpi.residual = Some(ResidualJson {
                result: r.name(),
                secs: r.secs(),
            });
        }
        Next::Interrupted => {
            dpi.result = "interrupted";
            text.line(
                "dpi",
                "interrupted: the address stayed blocked during the sweep".to_owned(),
            );
        }
        _ => {
            dpi.result = "not_found";
            let last = sweep.probes().last().map_or(0, |p| p.ttl);
            text.line(
                "dpi",
                format!(
                    "not found: no reaction to TTL-limited data up to TTL {last} \
                     (the block may not be on the path for it, or its answer does not \
                     come back from such a TTL)"
                ),
            );
        }
    }
    Ok(dpi)
}

fn residual_text(r: Residual) -> String {
    match r {
        Residual::None => "no residual block".to_owned(),
        r => r.text(),
    }
}

/// One sweep probe: connect at the default TTL, turn the error queue on,
/// lower the TTL to `ttl`, send the plain first message for `name` and
/// watch for [`HOP_WAIT`] (shortened to a grace period after the first Time
/// Exceeded). The TTL is restored before the reset that closes the
/// connection, so the reset reaches the server.
async fn hello_probe(setup: &Setup, name: &str, ttl: u8) -> Result<Outcome> {
    let first = setup.client.first_message(&setup.target, name)?;
    let started = Instant::now();
    let Ok(mut stream) = probe::connect_any(
        &[setup.target.ip],
        setup.target.port,
        setup.limits.connect,
        Duration::ZERO,
        |_, _| {},
    )
    .await
    else {
        return Ok(Outcome::ConnectFailed);
    };
    let rtt = started.elapsed();
    stream.set_nodelay(true).context("TCP_NODELAY")?;
    let sock = TokioSocket::new(&stream);
    let default = sock.ttl().context("reading the TTL")?;
    set_recv_err(&stream, true).context("IP_RECVERR")?;
    sock.set_ttl(ttl).context("setting the TTL")?;
    let outcome = watch(
        &mut stream,
        &first,
        rtt,
        setup.target.proto,
        &setup.limits.signs,
    )
    .await;
    let _ = TokioSocket::new(&stream).set_ttl(default);
    probe::abort(&stream);
    Ok(outcome)
}

/// What an error on the probe connection means.
enum Error {
    /// A Time Exceeded (or another ICMP host unreachable).
    Icmp,
    Reset,
    Other,
}

fn error_kind(e: &io::Error) -> Error {
    match e.kind() {
        io::ErrorKind::HostUnreachable => Error::Icmp,
        _ if probe::is_reset(e) => Error::Reset,
        _ => Error::Other,
    }
}

/// Send `first` and watch the connection.
async fn watch(
    stream: &mut TcpStream,
    first: &[u8],
    rtt: Duration,
    proto: Proto,
    signs: &BlockSigns,
) -> Outcome {
    if let Err(e) = stream.write_all(first).await {
        debug!(error = %e, "sweep: send failed");
        return match error_kind(&e) {
            Error::Icmp => Outcome::Expired,
            Error::Reset => Outcome::Rst { icmp: false },
            Error::Other => Outcome::Error,
        };
    }
    let mut deadline = Instant::now() + HOP_WAIT;
    let mut icmp = false;
    loop {
        let ready =
            match timeout_at(deadline, stream.ready(Interest::READABLE | Interest::ERROR)).await {
                Err(_) => break,
                Ok(Ok(r)) => r,
                Ok(Err(e)) => {
                    debug!(error = %e, "sweep: readiness failed");
                    return Outcome::Error;
                }
            };
        let mut err = None;
        if ready.is_error() {
            err = stream.take_error().unwrap_or_else(Some);
            // Clear tokio's ERROR readiness, or ready() returns at once.
            let _ = stream.try_io(Interest::ERROR, || {
                Err::<(), _>(io::ErrorKind::WouldBlock.into())
            });
        }
        if err.is_none() && (ready.is_readable() || ready.is_read_closed()) {
            match try_peek(stream) {
                Ok(0) => return Outcome::Eof,
                Ok(_) => return answer(stream, deadline, proto, signs, icmp).await,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => err = Some(e),
            }
        }
        let Some(e) = err else { continue };
        match error_kind(&e) {
            Error::Icmp => {
                if !icmp {
                    icmp = true;
                    // A tap at this hop resets right after the ICMP.
                    deadline = deadline.min(Instant::now() + grace(rtt));
                }
            }
            Error::Reset => return Outcome::Rst { icmp },
            Error::Other => {
                debug!(error = %e, "sweep: socket error");
                return Outcome::Error;
            }
        }
    }
    if icmp {
        Outcome::Expired
    } else {
        Outcome::Silent
    }
}

/// Data has come: read it as the engine reads a first answer.
async fn answer(
    stream: &mut TcpStream,
    deadline: Instant,
    proto: Proto,
    signs: &BlockSigns,
    icmp: bool,
) -> Outcome {
    let wait = deadline.saturating_duration_since(Instant::now());
    let (event, _) = probe::read_answer_signs(stream, wait, proto, signs).await;
    match event {
        Event::HttpBlock(status) => Outcome::HttpBlock { status, icmp },
        Event::RstBeforeData => Outcome::Rst { icmp },
        Event::EarlyFin => Outcome::Eof,
        _ => Outcome::Reached,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routers_are_hidden_unless_asked_for() {
        let target: IpAddr = "10.0.2.2".parse().unwrap();
        let router: IpAddr = "10.0.1.1".parse().unwrap();
        let hide = Show {
            target,
            routers: false,
        };
        assert_eq!(hide.ip(router), "<redacted>");
        assert_eq!(hide.ip(target), "10.0.2.2");
        assert_eq!(hide.addr(None), None);
        let show = Show {
            target,
            routers: true,
        };
        assert_eq!(show.ip(router), "10.0.1.1");
        let mut t = Trace::new(Method::TcpSyn, target);
        t.record(Hop::Expired(Some(router)));
        t.record(Hop::Silent);
        t.record(Hop::Reached);
        assert_eq!(
            t.text(|a| hide.ip(a)),
            "3: <redacted>, *, 10.0.2.2 (TCP SYN trace)"
        );
        let l = Location::new(&t, meltem_engine::hops::Reaction::Rst, 2, true);
        assert!(l.text(|a| hide.ip(a)).contains("hop 1 (<redacted>)"));
    }

    #[test]
    fn the_skipped_report() {
        let j = serde_json::to_value(HopsJson::skipped("--no-hops")).unwrap();
        assert_eq!(
            j,
            serde_json::json!({
                "method": null,
                "distance": null,
                "path": [],
                "dpi": {"result": "skipped", "reason": "--no-hops"}
            })
        );
    }

    #[test]
    fn the_located_report() {
        let mut t = Trace::new(Method::TcpSyn, "10.0.2.2".parse().unwrap());
        t.record(Hop::Expired(Some("10.0.1.1".parse().unwrap())));
        t.record(Hop::Silent);
        t.record(Hop::Reached);
        let l = Location::new(&t, meltem_engine::hops::Reaction::Drop, 3, false);
        let show = Show {
            target: t.target,
            routers: false,
        };
        let j = HopsJson {
            method: Some(t.method.name()),
            distance: t.distance,
            path: t.path.iter().map(|a| show.addr(*a)).collect(),
            dpi: DpiJson {
                result: "located",
                reason: None,
                located: Some(LocatedJson {
                    reaction: "drop",
                    ttl: 3,
                    nearest_hop: l.nearest_hop,
                    last_expired_hop: l.last_expired_hop,
                    last_expired: show.addr(l.last_expired),
                    next_hop: show.addr(l.next_hop),
                    icmp_at_reaction: false,
                    ttl_trick: l.ttl_trick,
                }),
                probes: vec![
                    ProbeJson {
                        ttl: 3,
                        control: false,
                        result: "silent",
                        ms: 1000,
                    },
                    ProbeJson {
                        ttl: 3,
                        control: true,
                        result: "reached",
                        ms: 10,
                    },
                ],
                residual: Some(ResidualJson {
                    result: "none",
                    secs: None,
                }),
            },
        };
        assert_eq!(
            serde_json::to_value(j).unwrap(),
            serde_json::json!({
                "method": "tcp_syn",
                "distance": 3,
                // The router is hidden without --show-path; the target is not.
                "path": ["<redacted>", null, "10.0.2.2"],
                "dpi": {
                    "result": "located",
                    "reaction": "drop",
                    "ttl": 3,
                    "nearest_hop": 3,
                    "last_expired_hop": 2,
                    "last_expired": null,
                    "next_hop": "10.0.2.2",
                    "icmp_at_reaction": false,
                    "ttl_trick": false,
                    "probes": [
                        {"ttl": 3, "result": "silent", "ms": 1000},
                        {"ttl": 3, "control": true, "result": "reached", "ms": 10}
                    ],
                    "residual": {"result": "none"}
                }
            })
        );
    }
}
