//! Hop distance and DPI location for `meltem diagnose`. Pure and time-free:
//! the binary sends the probes and reports what each found; this module
//! decides the next probe, when to stop, and what the results say.
//!
//! - The trace: one TTL-limited TCP SYN (or, as a fallback, UDP datagram)
//!   per TTL from 1, read from the socket error queue; it stops when the
//!   target answers or at an ICMP unreachable. A SYN trace goes on through
//!   silent hops up to [`MAX_TTL`]: it runs only to an address that is
//!   open, and real paths have runs of routers that send no ICMP. A UDP
//!   trace, which the target may never answer, stops after [`SILENT_STOP`]
//!   silent hops in a row.
//! - The sweep: the plain first data of the blocked name, sent on a
//!   connection made at the default TTL whose TTL is then lowered to k, for
//!   k = 1, 2, ... up to the hop distance; the smallest k with a reaction
//!   places the DPI. A reset or a block page has to come back to be seen, so
//!   it places the DPI at hop k at the latest: see [`nearest_hop`].
//!   A silence counts only when the plain verdict was a
//!   silent drop: then a silent k is checked with the harmless name at the
//!   same k, and if that one gets an answer (expired or reached) the blocked
//!   name is sent once more at k; a second silence is a drop. (One lost or
//!   rate-limited ICMP answer must not place the DPI.)

use std::net::IpAddr;
use std::time::Duration;

use crate::Event;
use crate::diagnose::Verdict;

/// The largest TTL probed.
pub const MAX_TTL: u8 = 30;

/// Silent probes in a row after which a UDP trace or a sweep stops.
pub const SILENT_STOP: u8 = 5;

/// How long one probe waits for its answer.
pub const HOP_WAIT: Duration = Duration::from_secs(1);

/// The longest wait for a RST after a Time Exceeded (see [`grace`]).
pub const GRACE_MAX: Duration = Duration::from_millis(300);

/// After the first Time Exceeded of a sweep probe, how long to wait for a
/// RST from a tap at the same hop: twice the connect's round trip plus
/// 50 ms, at most [`GRACE_MAX`]. (In a test network the tap's RST came 1.8 ms
/// after the ICMP.)
pub fn grace(connect_rtt: Duration) -> Duration {
    connect_rtt
        .saturating_mul(2)
        .saturating_add(Duration::from_millis(50))
        .min(GRACE_MAX)
}

/// How the hop distance was measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    TcpSyn,
    Udp,
}

impl Method {
    pub fn name(self) -> &'static str {
        match self {
            Method::TcpSyn => "tcp_syn",
            Method::Udp => "udp",
        }
    }

    fn text(self) -> &'static str {
        match self {
            Method::TcpSyn => "TCP SYN trace",
            Method::Udp => "UDP trace",
        }
    }
}

/// What one trace probe found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hop {
    /// Time Exceeded from this router (`None`: no address given).
    Expired(Option<IpAddr>),
    /// The target answered: a connection, a RST, or a UDP port unreachable
    /// from the target itself.
    Reached,
    /// Another ICMP error (a destination unreachable), from this address.
    Unreachable(Option<IpAddr>),
    /// No answer within the wait.
    Silent,
}

/// A UDP trace probe's ICMP answer as a [`Hop`]: a port unreachable counts
/// as reaching only when the target itself sent it.
pub fn udp_hop(
    time_exceeded: bool,
    port_unreachable: bool,
    offender: Option<IpAddr>,
    target: IpAddr,
) -> Hop {
    if time_exceeded {
        Hop::Expired(offender)
    } else if port_unreachable && offender == Some(target) {
        Hop::Reached
    } else {
        Hop::Unreachable(offender)
    }
}

/// A trace in progress or done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trace {
    pub method: Method,
    pub target: IpAddr,
    /// The address of each hop from TTL 1; `None` for a silent hop. When
    /// the target was reached, its last entry is the target.
    pub path: Vec<Option<IpAddr>>,
    /// The TTL at which the target answered.
    pub distance: Option<u8>,
    /// Some hop answered with ICMP.
    pub icmp: bool,
    silent_run: u8,
    done: bool,
}

impl Trace {
    pub fn new(method: Method, target: IpAddr) -> Trace {
        Trace {
            method,
            target,
            path: Vec::new(),
            distance: None,
            icmp: false,
            silent_run: 0,
            done: false,
        }
    }

    /// The TTL of the next probe; `None` once the trace is over.
    pub fn next_ttl(&self) -> Option<u8> {
        let k = u8::try_from(self.path.len() + 1).ok()?;
        (!self.done && k <= MAX_TTL).then_some(k)
    }

    /// Record what the probe of [`Trace::next_ttl`] found.
    pub fn record(&mut self, hop: Hop) {
        let Some(k) = self.next_ttl() else {
            return;
        };
        match hop {
            Hop::Expired(a) => {
                self.path.push(a);
                self.icmp = true;
                self.silent_run = 0;
            }
            Hop::Reached => {
                self.path.push(Some(self.target));
                self.distance = Some(k);
                self.done = true;
            }
            Hop::Unreachable(a) => {
                self.path.push(a);
                self.icmp |= a.is_some();
                self.done = true;
            }
            Hop::Silent => {
                self.path.push(None);
                self.silent_run += 1;
                // A SYN trace goes to an open address: the target answers
                // at some TTL, however many routers before it stay silent.
                self.done = self.method == Method::Udp && self.silent_run >= SILENT_STOP;
            }
        }
    }

    /// The SYN trace gave nothing to go on: no hop answered with ICMP and
    /// the target was not reached. Then a UDP trace is tried. (A target
    /// reached at TTL 1, as on loopback, has no ICMP either and needs no
    /// fallback.)
    pub fn needs_fallback(&self) -> bool {
        !self.icmp && self.distance.is_none()
    }

    /// The trace to report: the UDP fallback if it found anything, else
    /// the SYN trace.
    pub fn better(syn: Trace, udp: Trace) -> Trace {
        if udp.icmp || udp.distance.is_some() {
            udp
        } else {
            syn
        }
    }

    /// `3: 10.0.1.1, 10.0.3.2, 10.0.2.2 (TCP SYN trace)`. `show` writes an
    /// address (the caller may hide the routers').
    pub fn text(&self, show: impl Fn(IpAddr) -> String) -> String {
        let path = self
            .path
            .iter()
            .map(|a| a.map_or("*".to_owned(), &show))
            .collect::<Vec<_>>()
            .join(", ");
        match self.distance {
            Some(h) => format!("{h}: {path} ({})", self.method.text()),
            None => format!(
                "unknown: {path} ({}, the target did not answer)",
                self.method.text()
            ),
        }
    }
}

/// The plain verdict is a silent drop of the name: only then can a silent
/// sweep probe be the DPI's reaction.
pub fn drop_expected(verdict: &Verdict) -> bool {
    matches!(verdict, Verdict::Name(Event::NoResponse))
}

/// The plain verdict is a name block the sweep can place: a reset, a block
/// page or a silent drop of the name.
pub fn locatable(verdict: &Verdict) -> bool {
    matches!(
        verdict,
        Verdict::Name(Event::RstBeforeData | Event::HttpBlock(_) | Event::NoResponse)
    )
}

/// What one sweep probe found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// A reset; `icmp`: a Time Exceeded came first (same probe).
    Rst { icmp: bool },
    /// A block page.
    HttpBlock { status: u16, icmp: bool },
    /// The server answered.
    Reached,
    /// The connection was closed (FIN) before any data.
    Eof,
    /// Time Exceeded and nothing else within the wait.
    Expired,
    /// Nothing at all within the wait.
    Silent,
    /// Another socket error (an ICMP unreachable, for one).
    Error,
    /// The connection at the default TTL failed: a residual block.
    ConnectFailed,
}

impl Outcome {
    pub fn name(self) -> &'static str {
        match self {
            Outcome::Rst { .. } => "rst",
            Outcome::HttpBlock { .. } => "http_block",
            Outcome::Reached => "reached",
            Outcome::Eof => "eof",
            Outcome::Expired => "expired",
            Outcome::Silent => "silent",
            Outcome::Error => "error",
            Outcome::ConnectFailed => "connect_failed",
        }
    }
}

/// How the DPI reacted at the located TTL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reaction {
    Rst,
    HttpBlock,
    Drop,
}

impl Reaction {
    pub fn name(self) -> &'static str {
        match self {
            Reaction::Rst => "rst",
            Reaction::HttpBlock => "http_block",
            Reaction::Drop => "drop",
        }
    }
}

/// What the sweep does next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    /// Send a probe at `ttl`: the blocked name, or the harmless name
    /// (`control`).
    Probe { ttl: u8, control: bool },
    /// The connect failed: wait out the residual block, then send the same
    /// probe once more.
    WaitThenRetry { ttl: u8, control: bool },
    /// The DPI reacts from `ttl` on.
    Located {
        reaction: Reaction,
        ttl: u8,
        icmp: bool,
    },
    /// The last TTL passed without a reaction.
    NotFound,
    /// The connect failed again after the wait.
    Interrupted,
}

/// One probe of a sweep, for the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record {
    pub ttl: u8,
    pub control: bool,
    pub outcome: Outcome,
    pub ms: u64,
}

/// The DPI-location sweep.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sweep {
    last: u8,
    probes: Vec<Record>,
    retried: bool,
    silent_run: u8,
    /// A silence can be the reaction (see [`drop_expected`]).
    drops: bool,
    /// The TTL whose silence the harmless name has checked: the blocked
    /// name is being sent there a second time.
    confirming: Option<u8>,
}

impl Sweep {
    /// A sweep up to the hop distance, or [`MAX_TTL`] if it is unknown.
    /// `drops`: the plain verdict was a silent drop ([`drop_expected`]), so
    /// a silent probe is checked as a possible reaction.
    pub fn new(distance: Option<u8>, drops: bool) -> Sweep {
        Sweep {
            last: distance.unwrap_or(MAX_TTL).clamp(1, MAX_TTL),
            probes: Vec::new(),
            retried: false,
            silent_run: 0,
            drops,
            confirming: None,
        }
    }

    pub fn first(&self) -> Next {
        Next::Probe {
            ttl: 1,
            control: false,
        }
    }

    pub fn probes(&self) -> &[Record] {
        &self.probes
    }

    /// Record a probe's outcome; returns what to do next.
    pub fn record(&mut self, ttl: u8, control: bool, outcome: Outcome, ms: u64) -> Next {
        self.probes.push(Record {
            ttl,
            control,
            outcome,
            ms,
        });
        if outcome == Outcome::ConnectFailed {
            if self.retried {
                return Next::Interrupted;
            }
            self.retried = true;
            return Next::WaitThenRetry { ttl, control };
        }
        self.retried = false;
        if !control {
            let confirming = self.confirming.take() == Some(ttl);
            return match outcome {
                Outcome::Rst { icmp } => Next::Located {
                    reaction: Reaction::Rst,
                    ttl,
                    icmp,
                },
                Outcome::HttpBlock { icmp, .. } => Next::Located {
                    reaction: Reaction::HttpBlock,
                    ttl,
                    icmp,
                },
                // Silent a second time, with an answer to the harmless
                // name in between: the DPI drops the name.
                Outcome::Silent if confirming => Next::Located {
                    reaction: Reaction::Drop,
                    ttl,
                    icmp: false,
                },
                // Check the silence with the harmless name at the same TTL.
                Outcome::Silent if self.drops => Next::Probe { ttl, control: true },
                // The block is not a drop: a hop that sent no ICMP.
                Outcome::Silent => self.advance(ttl, true),
                // The name got through to the server (or the server closed):
                // nothing on the path reacts to a TTL-limited probe.
                Outcome::Reached | Outcome::Eof => Next::NotFound,
                Outcome::Expired | Outcome::Error | Outcome::ConnectFailed => {
                    self.advance(ttl, false)
                }
            };
        }
        match outcome {
            // The harmless name gets an answer where the blocked one got
            // nothing: a drop, unless that one answer was lost. Send the
            // blocked name once more.
            Outcome::Expired | Outcome::Reached => {
                self.confirming = Some(ttl);
                Next::Probe {
                    ttl,
                    control: false,
                }
            }
            // Both silent: the hop sends no ICMP; go on.
            Outcome::Silent => self.advance(ttl, true),
            // Anything else does not tell a drop of the name.
            _ => self.advance(ttl, false),
        }
    }

    fn advance(&mut self, ttl: u8, silent: bool) -> Next {
        self.silent_run = if silent { self.silent_run + 1 } else { 0 };
        if ttl >= self.last || self.silent_run >= SILENT_STOP {
            return Next::NotFound;
        }
        Next::Probe {
            ttl: ttl + 1,
            control: false,
        }
    }
}

/// The nearest hop the DPI can be at when its first visible reaction was to
/// a packet sent with TTL `ttl`. "At hop d" means that TTL d is the lowest
/// that reaches it.
///
/// A silent drop is seen at the DPI's own distance. A reset or a block page
/// must travel back, and may start with the TTL its trigger had left (a late
/// RST seen in the field fits this). Over a way back as long as the way
/// there, such an answer arrives from TTL 2d - 1 on, so d is at least
/// (ttl + 1) / 2, rounded up.
pub fn nearest_hop(reaction: Reaction, ttl: u8) -> u8 {
    match reaction {
        Reaction::Drop => ttl,
        Reaction::Rst | Reaction::HttpBlock => ttl / 2 + 1,
    }
}

/// Where the DPI is, from the reacting TTL and the trace: from
/// `nearest_hop` to `ttl`, which are the same for a silent drop and for a
/// reaction at TTL 1 or 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Location {
    pub reaction: Reaction,
    /// The smallest TTL with a reaction (k_r).
    pub ttl: u8,
    /// The nearest hop the DPI can be at (see [`nearest_hop`]).
    pub nearest_hop: u8,
    /// Its address, if the trace has it.
    pub nearest: Option<IpAddr>,
    /// The last hop that expired the packet: k_r − 1 (0: this machine).
    pub last_expired_hop: u8,
    /// Its address, if the trace has it.
    pub last_expired: Option<IpAddr>,
    /// Hop k_r's address (the target from the hop distance on).
    pub next_hop: Option<IpAddr>,
    /// A Time Exceeded came before the reaction: hop k_r expired the same
    /// packet, so the device watches before hop k_r's TTL check (a tap).
    pub icmp_at_reaction: bool,
    /// The hop distance of the trace.
    pub distance: Option<u8>,
    /// A TTL-limited packet can reach the DPI and not the server: yes when
    /// k_r is less than the hop distance, no when even the nearest place is
    /// at the server's. `None` in between, and when the distance is unknown.
    pub ttl_trick: Option<bool>,
}

impl Location {
    pub fn new(trace: &Trace, reaction: Reaction, ttl: u8, icmp: bool) -> Location {
        let at = |hop: u8| -> Option<IpAddr> {
            let i = usize::from(hop.checked_sub(1)?);
            trace.path.get(i).copied().flatten()
        };
        let or_target = |hop: u8| match trace.distance {
            Some(h) if hop >= h => Some(trace.target),
            _ => at(hop),
        };
        let nearest_hop = nearest_hop(reaction, ttl);
        Location {
            reaction,
            ttl,
            nearest_hop,
            nearest: or_target(nearest_hop),
            last_expired_hop: ttl.saturating_sub(1),
            last_expired: at(ttl.saturating_sub(1)),
            next_hop: or_target(ttl),
            icmp_at_reaction: icmp,
            distance: trace.distance,
            ttl_trick: trace.distance.and_then(|h| {
                if ttl < h {
                    Some(true)
                } else if nearest_hop >= h {
                    Some(false)
                } else {
                    None
                }
            }),
        }
    }

    /// `in or after hop 2 (10.0.3.2), before hop 3 (10.0.2.2): silent drop
    /// from TTL 3; TTL tricks cannot work (DPI and server at the same
    /// distance)`, or for a range `between hop 4 (no answer) and hop 7 (no
    /// answer): RST from TTL 7 ...`. `show` writes an address, as in
    /// [`Trace::text`].
    pub fn text(&self, show: impl Fn(IpAddr) -> String) -> String {
        let hop = |n: u8, a: Option<IpAddr>| -> String {
            if n == 0 {
                return "this machine".to_owned();
            }
            format!("hop {n} ({})", a.map_or("no answer".to_owned(), &show))
        };
        let before = hop(self.last_expired_hop, self.last_expired);
        let after = hop(self.ttl, self.next_hop);
        let range = self.nearest_hop < self.ttl;
        let place = if range {
            let nearest = hop(self.nearest_hop, self.nearest);
            format!("between {nearest} and {after}")
        } else if self.icmp_at_reaction {
            format!("after {before}, at or before {after}")
        } else {
            format!("in or after {before}, before {after}")
        };
        let what = match self.reaction {
            Reaction::Rst => "RST",
            Reaction::HttpBlock => "block page",
            Reaction::Drop => "silent drop",
        };
        let lag = if range {
            format!(
                " (from a box at hop {} if it copies the TTL of our packet)",
                self.nearest_hop
            )
        } else {
            String::new()
        };
        let trick = match self.ttl_trick {
            Some(true) => format!(
                "TTL tricks can work (TTL {} reaches the DPI, not the server)",
                self.ttl
            ),
            Some(false) => {
                "TTL tricks cannot work (DPI and server at the same distance)".to_owned()
            }
            None if self.distance.is_some() => format!(
                "TTL tricks: unknown (they can work if the DPI is nearer than the server; \
                 try TTL {})",
                self.nearest_hop
            ),
            None => "TTL tricks: unknown (hop distance unknown)".to_owned(),
        };
        format!("{place}: {what} from TTL {}{lag}; {trick}", self.ttl)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// The path of a test network: a router, the censor, the server.
    fn lab_trace() -> Trace {
        let mut t = Trace::new(Method::TcpSyn, ip("10.0.2.2"));
        t.record(Hop::Expired(Some(ip("10.0.1.1"))));
        t.record(Hop::Expired(Some(ip("10.0.3.2"))));
        t.record(Hop::Reached);
        t
    }

    #[test]
    fn grace_is_two_rtts_plus_50_ms_at_most_300() {
        assert_eq!(grace(Duration::ZERO), Duration::from_millis(50));
        assert_eq!(grace(Duration::from_millis(10)), Duration::from_millis(70));
        assert_eq!(grace(Duration::from_millis(200)), GRACE_MAX);
        assert_eq!(grace(Duration::MAX), GRACE_MAX);
    }

    #[test]
    fn a_trace_stops_where_the_target_answers() {
        let t = lab_trace();
        assert_eq!(t.distance, Some(3));
        assert_eq!(t.next_ttl(), None);
        assert_eq!(
            t.path,
            [
                Some(ip("10.0.1.1")),
                Some(ip("10.0.3.2")),
                Some(ip("10.0.2.2"))
            ]
        );
        assert!(t.icmp && !t.needs_fallback());
        assert_eq!(
            t.text(|a| a.to_string()),
            "3: 10.0.1.1, 10.0.3.2, 10.0.2.2 (TCP SYN trace)"
        );
    }

    #[test]
    fn a_syn_trace_goes_on_through_silent_hops() {
        // Two routers answer, the next ones are silent, the target (an open
        // address) answers at TTL 7.
        let mut t = Trace::new(Method::TcpSyn, ip("10.0.2.2"));
        t.record(Hop::Expired(Some(ip("10.0.1.1"))));
        t.record(Hop::Expired(Some(ip("10.0.3.2"))));
        for k in 3..7 {
            assert_eq!(t.next_ttl(), Some(k));
            t.record(Hop::Silent);
        }
        t.record(Hop::Reached);
        assert_eq!(t.distance, Some(7));
        assert_eq!(t.next_ttl(), None);
        assert_eq!(
            t.text(|a| a.to_string()),
            "7: 10.0.1.1, 10.0.3.2, *, *, *, *, 10.0.2.2 (TCP SYN trace)"
        );
    }

    #[test]
    fn a_trace_stops_at_an_unreachable_and_a_udp_trace_after_five_silent_hops() {
        let mut t = Trace::new(Method::TcpSyn, ip("10.0.2.2"));
        t.record(Hop::Silent);
        t.record(Hop::Unreachable(Some(ip("10.0.1.1"))));
        assert_eq!(t.next_ttl(), None);
        assert_eq!(t.distance, None);
        assert!(t.icmp);

        let mut t = Trace::new(Method::Udp, ip("10.0.2.2"));
        t.record(Hop::Expired(Some(ip("10.0.1.1"))));
        for _ in 0..4 {
            t.record(Hop::Silent);
        }
        // A silent run is broken by an answer.
        t.record(Hop::Expired(None));
        for k in 0..SILENT_STOP {
            assert!(t.next_ttl().is_some(), "{k}");
            t.record(Hop::Silent);
        }
        assert_eq!(t.next_ttl(), None);
        assert_eq!(t.path.len(), 11);
        assert!(
            t.text(|a| a.to_string())
                .starts_with("unknown: 10.0.1.1, *, *"),
            "{}",
            t.text(|a| a.to_string())
        );
    }

    #[test]
    fn a_trace_ends_at_the_largest_ttl() {
        let mut t = Trace::new(Method::Udp, ip("10.0.2.2"));
        while t.next_ttl().is_some() {
            t.record(Hop::Expired(Some(ip("10.9.9.9"))));
        }
        assert_eq!(t.path.len(), usize::from(MAX_TTL));
        assert_eq!(t.distance, None);
        // Nothing past the end.
        t.record(Hop::Reached);
        assert_eq!(t.distance, None);
    }

    #[test]
    fn the_udp_fallback_only_when_the_syn_trace_gave_nothing() {
        // Loopback: reached at TTL 1 with no ICMP at all.
        let mut t = Trace::new(Method::TcpSyn, ip("127.0.0.1"));
        t.record(Hop::Reached);
        assert!(!t.needs_fallback());
        assert_eq!(t.distance, Some(1));
        assert_eq!(t.text(|a| a.to_string()), "1: 127.0.0.1 (TCP SYN trace)");
        // Reached behind silent hops: the distance is known.
        let mut t = Trace::new(Method::TcpSyn, ip("10.0.2.2"));
        t.record(Hop::Silent);
        t.record(Hop::Reached);
        assert!(!t.needs_fallback());
        // Nothing at all.
        let mut syn = Trace::new(Method::TcpSyn, ip("10.0.2.2"));
        for _ in 0..SILENT_STOP {
            syn.record(Hop::Silent);
        }
        assert!(syn.needs_fallback());
        let mut udp = Trace::new(Method::Udp, ip("10.0.2.2"));
        udp.record(Hop::Expired(Some(ip("10.0.1.1"))));
        udp.record(Hop::Reached);
        assert_eq!(Trace::better(syn.clone(), udp.clone()).method, Method::Udp);
        // A UDP trace that found nothing either: keep the SYN trace.
        let mut quiet = Trace::new(Method::Udp, ip("10.0.2.2"));
        quiet.record(Hop::Silent);
        assert_eq!(Trace::better(syn, quiet).method, Method::TcpSyn);
    }

    #[test]
    fn udp_answers() {
        let target = ip("10.0.2.2");
        assert_eq!(
            udp_hop(true, false, Some(ip("10.0.1.1")), target),
            Hop::Expired(Some(ip("10.0.1.1")))
        );
        assert_eq!(udp_hop(false, true, Some(target), target), Hop::Reached);
        // A port unreachable from another host is not the target.
        assert_eq!(
            udp_hop(false, true, Some(ip("10.0.3.2")), target),
            Hop::Unreachable(Some(ip("10.0.3.2")))
        );
        assert_eq!(udp_hop(false, false, None, target), Hop::Unreachable(None));
    }

    #[test]
    fn only_a_name_block_is_located() {
        assert!(locatable(&Verdict::Name(Event::RstBeforeData)));
        assert!(locatable(&Verdict::Name(Event::HttpBlock(451))));
        assert!(locatable(&Verdict::Name(Event::NoResponse)));
        assert!(!locatable(&Verdict::Name(Event::EarlyFin)));
        assert!(!locatable(&Verdict::Open));
        assert!(!locatable(&Verdict::NotName(Event::RstBeforeData)));
        assert!(!locatable(&Verdict::Stopped));
    }

    fn probe(ttl: u8, control: bool) -> Next {
        Next::Probe { ttl, control }
    }

    #[test]
    fn the_sweep_stops_at_the_first_reset() {
        // A censor that resets: expired, expired, RST at the server's TTL.
        let mut s = Sweep::new(Some(3), true);
        assert_eq!(s.first(), probe(1, false));
        assert_eq!(s.record(1, false, Outcome::Expired, 10), probe(2, false));
        assert_eq!(s.record(2, false, Outcome::Expired, 10), probe(3, false));
        assert_eq!(
            s.record(3, false, Outcome::Rst { icmp: false }, 10),
            Next::Located {
                reaction: Reaction::Rst,
                ttl: 3,
                icmp: false
            }
        );
        assert_eq!(s.probes().len(), 3);
        // A block page, after a Time Exceeded.
        let mut s = Sweep::new(Some(3), true);
        assert_eq!(
            s.record(
                1,
                false,
                Outcome::HttpBlock {
                    status: 302,
                    icmp: true
                },
                9
            ),
            Next::Located {
                reaction: Reaction::HttpBlock,
                ttl: 1,
                icmp: true
            }
        );
    }

    #[test]
    fn a_silence_is_a_drop_only_if_the_harmless_name_gets_an_answer() {
        // A censor that drops: silent at 3, the control reaches the server.
        let mut s = Sweep::new(Some(3), true);
        s.record(1, false, Outcome::Expired, 10);
        s.record(2, false, Outcome::Expired, 10);
        assert_eq!(s.record(3, false, Outcome::Silent, 1000), probe(3, true));
        // The blocked name goes once more; a second silence is the drop.
        assert_eq!(s.record(3, true, Outcome::Reached, 10), probe(3, false));
        assert_eq!(
            s.record(3, false, Outcome::Silent, 1000),
            Next::Located {
                reaction: Reaction::Drop,
                ttl: 3,
                icmp: false
            }
        );
        // An intermediate hop: the control expires there.
        let mut s = Sweep::new(Some(5), true);
        assert_eq!(s.record(1, false, Outcome::Silent, 1000), probe(1, true));
        assert_eq!(s.record(1, true, Outcome::Expired, 10), probe(1, false));
        assert!(matches!(
            s.record(1, false, Outcome::Silent, 1000),
            Next::Located {
                reaction: Reaction::Drop,
                ttl: 1,
                ..
            }
        ));
        // The first silence was a lost answer: the second try expires, the
        // sweep goes on, and a later silence starts a fresh check.
        let mut s = Sweep::new(Some(5), true);
        s.record(1, false, Outcome::Silent, 1000);
        s.record(1, true, Outcome::Expired, 10);
        assert_eq!(s.record(1, false, Outcome::Expired, 10), probe(2, false));
        assert_eq!(s.record(2, false, Outcome::Silent, 1000), probe(2, true));
        // A reset block: a silence is no reaction and needs no control.
        let mut s = Sweep::new(Some(5), false);
        assert_eq!(s.record(1, false, Outcome::Silent, 1000), probe(2, false));
        assert_eq!(
            s.record(2, false, Outcome::Rst { icmp: false }, 10),
            Next::Located {
                reaction: Reaction::Rst,
                ttl: 2,
                icmp: false
            }
        );
        // Both silent: an ICMP-silent hop; go on.
        let mut s = Sweep::new(Some(5), true);
        s.record(1, false, Outcome::Silent, 1000);
        assert_eq!(s.record(1, true, Outcome::Silent, 1000), probe(2, false));
    }

    #[test]
    fn the_sweep_ends_without_a_reaction() {
        let mut s = Sweep::new(Some(2), true);
        s.record(1, false, Outcome::Expired, 10);
        assert_eq!(s.record(2, false, Outcome::Expired, 10), Next::NotFound);
        // The name reaches the server: nothing reacts to it.
        let mut s = Sweep::new(None, true);
        assert_eq!(s.record(1, false, Outcome::Reached, 10), Next::NotFound);
        let mut s = Sweep::new(None, true);
        assert_eq!(s.record(1, false, Outcome::Eof, 10), Next::NotFound);
        // Unknown distance: five ICMP-silent hops in a row end it.
        let mut s = Sweep::new(None, true);
        let mut next = s.first();
        let mut probes = 0;
        while let Next::Probe { ttl, control } = next {
            probes += 1;
            next = s.record(ttl, control, Outcome::Silent, 1000);
        }
        assert_eq!(next, Next::NotFound);
        assert_eq!(probes, 2 * usize::from(SILENT_STOP));
        assert_eq!(Sweep::new(Some(200), true).last, MAX_TTL);
        assert_eq!(Sweep::new(Some(0), true).last, 1);
    }

    #[test]
    fn a_failed_connect_is_retried_once_after_the_wait() {
        let mut s = Sweep::new(Some(3), true);
        assert_eq!(
            s.record(2, false, Outcome::ConnectFailed, 5000),
            Next::WaitThenRetry {
                ttl: 2,
                control: false
            }
        );
        assert_eq!(s.record(2, false, Outcome::Expired, 10), probe(3, false));
        // Each probe gets its own retry.
        assert_eq!(
            s.record(3, false, Outcome::ConnectFailed, 5000),
            Next::WaitThenRetry {
                ttl: 3,
                control: false
            }
        );
        assert_eq!(
            s.record(3, false, Outcome::ConnectFailed, 5000),
            Next::Interrupted
        );
    }

    #[test]
    fn the_lab_locations() {
        // An inline rule in the censor's router, behind its TTL check.
        let l = Location::new(&lab_trace(), Reaction::Rst, 3, false);
        assert_eq!(l.last_expired_hop, 2);
        assert_eq!(l.last_expired, Some(ip("10.0.3.2")));
        assert_eq!(l.next_hop, Some(ip("10.0.2.2")));
        // The same report as for a tap at hop 2 that copies the TTL.
        assert_eq!(l.nearest_hop, 2);
        assert_eq!(l.nearest, Some(ip("10.0.3.2")));
        assert_eq!(l.ttl_trick, None);
        assert_eq!(
            l.text(|a| a.to_string()),
            "between hop 2 (10.0.3.2) and hop 3 (10.0.2.2): RST from TTL 3 (from a box at \
             hop 2 if it copies the TTL of our packet); TTL tricks: unknown (they can work \
             if the DPI is nearer than the server; try TTL 2)"
        );
        // The same as a silent drop: the place is exact.
        let l = Location::new(&lab_trace(), Reaction::Drop, 3, false);
        assert_eq!(l.nearest_hop, 3);
        assert_eq!(l.ttl_trick, Some(false));
        assert_eq!(
            l.text(|a| a.to_string()),
            "in or after hop 2 (10.0.3.2), before hop 3 (10.0.2.2): silent drop from TTL 3; \
             TTL tricks cannot work (DPI and server at the same distance)"
        );
        // A tap at the censor's ingress; its RST follows the ICMP.
        let l = Location::new(&lab_trace(), Reaction::Rst, 2, true);
        assert_eq!(l.last_expired, Some(ip("10.0.1.1")));
        assert_eq!(l.next_hop, Some(ip("10.0.3.2")));
        assert_eq!(l.ttl_trick, Some(true));
        assert_eq!(
            l.text(|a| a.to_string()),
            "after hop 1 (10.0.1.1), at or before hop 2 (10.0.3.2): RST from TTL 2; \
             TTL tricks can work (TTL 2 reaches the DPI, not the server)"
        );
    }

    #[test]
    fn an_answer_that_copies_the_ttl_is_seen_late() {
        // A box at hop d whose answer starts with the TTL its trigger had
        // left and has d - 1 routers to pass on the way back.
        for d in 1..=MAX_TTL / 2 {
            let seen = (1..=MAX_TTL)
                .find(|k| *k >= d && k - (d - 1) > d - 1)
                .unwrap();
            assert_eq!(seen, 2 * d - 1);
            for r in [Reaction::Rst, Reaction::HttpBlock] {
                assert_eq!(nearest_hop(r, seen), d, "seen at {seen}");
            }
        }
        for k in 1..=MAX_TTL {
            assert_eq!(nearest_hop(Reaction::Drop, k), k);
            let n = nearest_hop(Reaction::Rst, k);
            assert!((1..=k).contains(&n), "{k}: {n}");
        }
    }

    #[test]
    fn a_range_that_ends_before_the_server() {
        // A box at hop 4 whose RST is seen from TTL 7 on, 10 hops in all.
        let mut t = Trace::new(Method::TcpSyn, ip("10.0.2.2"));
        for k in 1..10 {
            t.record(match k {
                4 | 7 => Hop::Silent,
                _ => Hop::Expired(Some(ip("10.0.1.1"))),
            });
        }
        t.record(Hop::Reached);
        let l = Location::new(&t, Reaction::Rst, 7, false);
        assert_eq!((l.nearest_hop, l.ttl), (4, 7));
        assert_eq!(l.ttl_trick, Some(true));
        assert_eq!(
            l.text(|a| a.to_string()),
            "between hop 4 (no answer) and hop 7 (no answer): RST from TTL 7 (from a box at \
             hop 4 if it copies the TTL of our packet); TTL tricks can work (TTL 7 reaches \
             the DPI, not the server)"
        );
    }

    #[test]
    fn a_reaction_at_ttl_1_and_an_unknown_distance() {
        // Loopback: the server itself resets at TTL 1.
        let mut t = Trace::new(Method::TcpSyn, ip("127.0.0.1"));
        t.record(Hop::Reached);
        let l = Location::new(&t, Reaction::Rst, 1, false);
        assert_eq!(l.last_expired_hop, 0);
        assert_eq!(l.last_expired, None);
        assert_eq!(l.next_hop, Some(ip("127.0.0.1")));
        assert_eq!(l.ttl_trick, Some(false));
        assert!(
            l.text(|a| a.to_string())
                .starts_with("in or after this machine, before hop 1 (127.0.0.1)"),
            "{}",
            l.text(|a| a.to_string())
        );
        // No distance: the addresses the trace has, the trick unknown.
        let mut t = Trace::new(Method::TcpSyn, ip("10.0.2.2"));
        t.record(Hop::Expired(Some(ip("10.0.1.1"))));
        t.record(Hop::Silent);
        let l = Location::new(&t, Reaction::Drop, 3, false);
        assert_eq!(l.last_expired, None);
        assert_eq!(l.next_hop, None);
        assert_eq!(l.ttl_trick, None);
        assert_eq!(
            l.text(|a| a.to_string()),
            "in or after hop 2 (no answer), before hop 3 (no answer): silent drop from TTL 3; \
             TTL tricks: unknown (hop distance unknown)"
        );
    }
}
