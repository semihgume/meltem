//! `meltem diagnose` and the setup it shares with `meltem search`: the target,
//! the address, the TLS client and the waits.
//!
//! The steps, in this order: the addresses (the system resolver, and with
//! `--dns-upstream` a DNS-over-HTTPS or DNS-over-TLS lookup, through the chain of the
//! profile that matches the upstream, compared with it by [`meltem_dns`],
//! with a verifying TLS handshake to the system resolver's address when
//! the answers differ), TCP, a hello with a harmless name to
//! the same address (the control), the plain fetch of the target, the
//! residual block (the control again until it gets through), the server's
//! tolerance of each strategy family (sent with the harmless name, so a
//! censor does not answer for the server) and the volume of the plain
//! fetch, then the hop distance and, for a name block, where the DPI
//! sits ([`crate::hops`]). The control runs before the plain fetch: a residual block left by
//! the plain fetch would make a later control fail, and a name block would
//! look like an IP block.

use std::io;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use clap::Args;
use meltem_config::{Facts, SocketOptions};
use meltem_dns::{Check, Step};
use meltem_engine::diagnose::{
    self as judge, End, Fetch, Residual, VOLUME_BYTES, Verdict, Volume, reached,
};
use meltem_engine::{BlockSigns, Budget, Event, Hint, Proto};
use meltem_exec_socket::selftest;
use meltem_strategy::{Candidate, Capability, FirstData, candidates};
use rustls::pki_types::ServerName;
use serde::Serialize;
use tokio::time::sleep;
use tracing::warn;
use tracing_subscriber::EnvFilter;

use crate::fetch::{Client, Limits, Target};
use crate::hops::HopsJson;
use crate::lookup::{Lookup, Route, Upstream};
use crate::out::{out, outln};
use crate::proxy::{EngineSettings, Entry};
use crate::tunnel::Tunnel;
use crate::{ConfigSource, StaticHost, load_config};

/// The options `diagnose` and `search` share.
#[derive(Debug, Args)]
pub struct TargetArgs {
    /// The host name to test, e.g. blocked.example.
    #[arg(value_name = "NAME")]
    pub name: String,

    /// TCP port.
    #[arg(long, default_value_t = 443)]
    pub port: u16,

    /// What to send: tls or http (default: http on port 80, tls otherwise).
    #[arg(long, value_parser = parse_proto)]
    pub proto: Option<Proto>,

    /// Path of the GET request. For the volume step of diagnose, a file
    /// larger than 32 KiB.
    #[arg(long, default_value = "/")]
    pub path: String,

    /// Resolve NAME to IP without DNS (repeatable), e.g.
    /// --resolve blocked.example=10.0.2.2.
    #[arg(long = "resolve", value_name = "NAME=IP")]
    pub resolve: Vec<StaticHost>,

    /// A harmless name for the control probes, sent to the same address.
    #[arg(long, value_name = "NAME", default_value = "example.com")]
    pub control_name: String,

    /// Only the IPv4 addresses of NAME.
    #[arg(short = '4', long, conflicts_with = "ipv6")]
    pub ipv4: bool,

    /// Only the IPv6 addresses of NAME.
    #[arg(short = '6', long)]
    pub ipv6: bool,

    /// Also look NAME up over DNS over HTTPS or DNS over TLS (by default
    /// through the first server of the configuration's [dns], unless NAME
    /// has a --resolve address; --no-config leaves that out) and compare
    /// the answer with the system resolver's (not with an address of
    /// --resolve): when they differ, a verifying TLS handshake with the
    /// system resolver's address, NAME as SNI, tells a CDN from a forged
    /// answer, and a filtered or suspect answer is replaced by the looked-up
    /// addresses for every probe. URL@IP is
    /// https://SERVER[:PORT]/PATH@IP, e.g.
    /// https://dns.example/dns-query@10.0.2.7: an A and an AAAA query, each
    /// a POST over HTTP/1.1, on one TLS connection to IP where the server
    /// keeps it open; or
    /// tls://SERVER[:PORT]@IP (port 853 by default), e.g.
    /// tls://dns.example@10.0.2.7: both queries on one TLS connection. The
    /// certificate is checked for SERVER. The hello goes through the chain
    /// of the configuration's profile that matches SERVER, IP, PORT and
    /// tls, as in `meltem run`; plain without one (or with --no-config).
    /// SERVER is never resolved; an IPv6 address may be given bare or in
    /// brackets. The report names a server of the configuration by its name
    /// there, not by its host name.
    #[arg(long, value_name = "URL@IP")]
    pub dns_upstream: Option<Upstream>,

    /// Also trust the certificates of this PEM file (repeatable).
    #[arg(long, value_name = "FILE")]
    pub cacert: Vec<PathBuf>,

    /// Print a JSON report instead of text.
    #[arg(long)]
    pub json: bool,

    /// No server byte this long, after the first answer, is a stall.
    #[arg(long, value_name = "DURATION", value_parser = meltem_config::parse_duration, default_value = "10s")]
    pub stall: Duration,

    /// Pause between two probes of the address.
    #[arg(long, value_name = "DURATION", value_parser = meltem_config::parse_duration, default_value = "1s")]
    pub gap: Duration,

    /// Pause between two control probes while the address is blocked.
    #[arg(long, value_name = "DURATION", value_parser = meltem_config::parse_duration, default_value = "5s")]
    pub recheck: Duration,

    /// Stop waiting for a residual block after this long.
    #[arg(long, value_name = "DURATION", value_parser = meltem_config::parse_duration, default_value = "3m")]
    pub residual_max: Duration,

    #[command(flatten)]
    pub source: ConfigSource,
}

#[derive(Debug, Args)]
pub struct DiagnoseArgs {
    #[command(flatten)]
    pub target: TargetArgs,

    /// Skip the hop distance and the DPI location (the last steps; they
    /// send TTL-limited probes and, for a blocked name, the blocked hello
    /// again with a growing TTL).
    #[arg(long)]
    pub no_hops: bool,

    /// Print the addresses of the routers on the path. By default they are
    /// `<redacted>`: they tell where this machine sits in the network, so
    /// a report can be shared without them.
    #[arg(long)]
    pub show_path: bool,
}

fn parse_proto(s: &str) -> Result<Proto, String> {
    match s {
        "tls" => Ok(Proto::Tls),
        "http" => Ok(Proto::Http),
        _ => Err(format!("unknown protocol `{s}` (known: tls, http)")),
    }
}

pub fn proto_name(p: Proto) -> &'static str {
    match p {
        Proto::Tls => "tls",
        Proto::Http => "http",
    }
}

/// What both commands need before the first probe.
pub struct Setup {
    pub target: Target,
    pub control: String,
    pub client: Client,
    pub limits: Limits,
    pub available: Vec<Capability>,
    pub gap: Duration,
    pub recheck: Duration,
    pub residual_max: Duration,
    /// Only the IPv6 (`true`) or the IPv4 addresses (`-6`, `-4`).
    ipv6: Option<bool>,
    /// An address of the family that is not the target's, if the name has
    /// one.
    other: Option<IpAddr>,
    /// The addresses of the name and where they came from.
    pub dns: Dns,
    /// The `dns` line of the text report.
    pub dns_text: String,
    /// The lookup's server is the configuration's: how the report names it.
    label: Option<String>,
    /// The upstream proxy and the socket options of the connection to it.
    dns_via: Option<Tunnel>,
    dns_socket: SocketOptions,
}

/// The DNS server asked for the name besides the system resolver, if any,
/// and the chain its connection walks ([`Setup::dns_server`]).
#[derive(Default)]
pub struct DnsServer {
    upstream: Option<Upstream>,
    chain: Vec<Entry>,
    budget: Budget,
}

/// The addresses of the target name.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Dns {
    /// `resolve` (the command line), `system` (the system resolver) or
    /// `lookup` (the lookup below: the system resolver's answer was
    /// filtered or suspect, or there was none).
    pub source: &'static str,
    /// The addresses the diagnosis uses.
    pub addresses: Vec<String>,
    /// The system resolver's answer was compared with the lookup: a verdict other than `no_answer` and `unknown`.
    pub compared: bool,
    /// The comparison's verdict ([`meltem_dns::Verdict`]): `agree`, `cdn`,
    /// `filtered`, `suspected`, `differs`, `no_answer` or `unknown`; absent when none
    /// was attempted (no DNS server to ask, or `--resolve`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<&'static str>,
    /// The system resolver's addresses as it gave them (empty when it gave
    /// none or failed); absent with `--resolve`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system: Option<Vec<String>>,
    /// The TLS check of the system resolver's address:
    /// `valid_certificate`, `bad_certificate` or `no_handshake`; absent
    /// when not done.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub check: Option<&'static str>,
    /// The classifier's name for a suspect answer of the system resolver
    /// ([`meltem_engine::Class::DnsMismatch`], `dns_mismatch`); absent
    /// with every verdict but `suspected`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub class: Option<&'static str>,
    /// The lookup through the DNS server of `--dns-upstream` or `[dns]`;
    /// absent without one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lookup: Option<LookupJson>,
}

/// A lookup over DNS over HTTPS or TLS for `--json`.
#[derive(Debug, Clone, Serialize)]
pub struct LookupJson {
    /// The upstream's name.
    pub upstream: String,
    /// `doh` (DNS over HTTPS) or `dot` (DNS over TLS).
    pub transport: &'static str,
    /// The strategy the upstream answered the A query's hello with (DNS
    /// over TLS: the lookup's); absent when that was plain sending, or no
    /// hello was answered.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strategy: Option<String>,
    /// Every attempt of the A query (DNS over TLS: of the lookup's one
    /// connection), `strategy:event` as in the proxy's result line, when a
    /// profile's chain was walked; absent when the lookup went plain (no
    /// profile matched the upstream, or `--no-config`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub attempts: Vec<String>,
    pub addresses: Vec<String>,
    /// See [`Lookup::rcode`]: `null` when the lookup failed.
    pub rcode: Option<u8>,
    /// The lookup failed (both queries): `connect_error`, `no_route`, `timeout`,
    /// `refused`, `certificate`, `tls_error`, `http_status`,
    /// `bad_content_type`, `unsupported` (these three DNS over HTTPS only),
    /// `bad_response` or `bad_message`.
    pub error: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Only one of the two queries failed: which, and why; absent
    /// otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partial: Option<PartialJson>,
    /// How the text names the lookup: `DoH`, `DoT`.
    #[serde(skip)]
    pub abbr: &'static str,
}

/// The query of a lookup that failed while the other answered.
#[derive(Debug, Clone, Serialize)]
pub struct PartialJson {
    /// `A` or `AAAA`.
    #[serde(rename = "type")]
    pub rtype: &'static str,
    /// As [`LookupJson::error`].
    pub error: &'static str,
    pub detail: String,
}

impl LookupJson {
    fn new(upstream: &Upstream, lookup: &Lookup) -> LookupJson {
        LookupJson {
            upstream: upstream.name.clone(),
            transport: upstream.proto.name(),
            strategy: lookup.strategy.clone(),
            attempts: lookup.attempts.clone(),
            addresses: lookup.addresses.iter().map(ToString::to_string).collect(),
            rcode: lookup.rcode,
            error: lookup.error.as_ref().map(|f| f.kind.name()),
            detail: lookup.error.as_ref().map(|f| f.detail.clone()),
            partial: lookup.partial.as_ref().map(|(rtype, f)| PartialJson {
                rtype: crate::lookup::type_name(*rtype),
                error: f.kind.name(),
                detail: f.detail.clone(),
            }),
            abbr: upstream.proto.abbr(),
        }
    }
}

/// One TCP connect of the address step.
#[derive(Debug, Clone, Serialize)]
pub struct Tcp {
    pub ip: String,
    pub result: String,
    pub ms: u64,
}

impl Setup {
    /// Logging, the configuration's waits, the self-test's capabilities
    /// and the TLS client; and the configuration and the self-test it read.
    pub fn load(args: &TargetArgs) -> Result<(Setup, meltem_config::Config, selftest::Report)> {
        let (loaded, _) = load_config(&args.source)?;
        let config = loaded.config;
        // Quiet by default: the report goes to stdout.
        let filter =
            EnvFilter::try_from_env("MELTEM_LOG").unwrap_or_else(|_| EnvFilter::new("warn"));
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .with_ansi(false)
            .init();
        // Not the note on the [dns] section's route: the report's `dns` line
        // tells how that connection went.
        for w in loaded
            .warnings
            .iter()
            .filter(|w| !crate::is_dns_route_warning(w))
        {
            warn!("config: {w}");
        }
        let proto = args.proto.unwrap_or(if args.port == 80 {
            Proto::Http
        } else {
            Proto::Tls
        });
        let name = args.name.to_ascii_lowercase();
        for n in [&name, &args.control_name] {
            if !matches!(ServerName::try_from(n.as_str()), Ok(ServerName::DnsName(_))) {
                bail!("`{n}` is not a host name");
            }
        }
        if !args.path.starts_with('/') || args.path.bytes().any(|b| b <= b' ' || b == 0x7f) {
            bail!("--path must start with / and contain no space or control character");
        }
        // The presets have fakes, so this is the deep self-test (about
        // 200 ms); a check that fails takes its presets out.
        let kind = first_data(proto);
        let presets = candidates(kind, selftest::PROVIDED);
        let ops = config.strategies.iter().flat_map(|s| &s.ops);
        let report = crate::selftest_state::run_for(crate::needs(
            ops.chain(presets.iter().flat_map(|c| &c.ops)),
        ));
        crate::log_selftest(&report);
        let setup = Setup {
            target: Target {
                name,
                // Set once the addresses are known.
                ip: IpAddr::from([0, 0, 0, 0]),
                port: args.port,
                proto,
                path: args.path.clone(),
            },
            control: args.control_name.to_ascii_lowercase(),
            client: Client::new(&args.cacert)?,
            limits: Limits {
                connect: config.limits.connect_timeout,
                answer: config.engine.no_response_timeout,
                stall: args.stall,
                signs: BlockSigns::new(&config.engine.block_hosts, &config.engine.block_marks),
                via: None,
                socket: SocketOptions::default(),
            },
            available: report.available(),
            gap: args.gap,
            recheck: args.recheck,
            residual_max: args.residual_max,
            ipv6: match (args.ipv4, args.ipv6) {
                (true, _) => Some(false),
                (_, true) => Some(true),
                _ => None,
            },
            // Set with the addresses.
            other: None,
            dns: Dns::default(),
            dns_text: String::new(),
            label: None,
            dns_via: None,
            dns_socket: SocketOptions::default(),
        };
        Ok((setup, config, report))
    }

    /// The DNS server to ask besides the system resolver: that of
    /// `--dns-upstream`, else the first of the file's `[dns]`, as in
    /// `meltem run`; none for a name whose address was given.
    pub fn dns_server(
        &mut self,
        args: &TargetArgs,
        config: &meltem_config::Config,
        selftest: &selftest::Report,
    ) -> Result<DnsServer> {
        let given = args.resolve.iter().any(|h| h.name == self.target.name);
        let upstream = args.dns_upstream.clone().or_else(|| {
            let dns = config.dns.as_ref().filter(|_| !given)?;
            let first = dns.upstreams.first()?;
            self.label = Some(first.name.clone());
            crate::lookup::upstreams(first).into_iter().next()
        });
        if let Some(dns) = config.dns.as_ref().filter(|_| self.label.is_some()) {
            let mut cacerts = args.cacert.clone();
            cacerts.extend(dns.cacerts.iter().cloned());
            self.client = Client::new(&cacerts)?;
        }
        let mut chain = Vec::new();
        if let Some(u) = &upstream {
            let asked = Facts {
                proto: None,
                ..crate::lookup::facts(u)
            };
            if let Some((_, to)) = config.upstream_for(&asked) {
                self.dns_via = crate::tunnels(config)?
                    .into_iter()
                    .find(|t| to.first().is_some_and(|u| u.name == t.name));
            } else {
                self.dns_socket = config
                    .profile_for(&crate::lookup::facts(u))
                    .map(|p| p.socket)
                    .unwrap_or_default();
                chain = doh_chain(config, u, &self.available, selftest)?;
            }
        }
        Ok(DnsServer {
            upstream,
            chain,
            budget: EngineSettings::from_config(&config.engine).budget,
        })
    }

    /// What the strategy presets are for.
    pub fn kind(&self) -> FirstData {
        first_data(self.target.proto)
    }

    /// The addresses of the name (`--resolve`, else the system resolver;
    /// with a server in `asked` also a DNS-over-HTTPS or TLS lookup there,
    /// compared with the system resolver's answer: [`Setup::settle`]), then
    /// a TCP connect to each (up to four) until one works; that one becomes
    /// the target's address. `false` when none connects.
    pub async fn address(
        &mut self,
        resolve: &[StaticHost],
        asked: &DnsServer,
    ) -> Result<(bool, Vec<Tcp>)> {
        let given = match resolve.iter().find(|h| h.name == self.target.name) {
            Some(h) => Given::Resolve(h.ip),
            None => Given::System(self.system_resolver().await),
        };
        let limits = Limits {
            via: self.dns_via.clone(),
            socket: self.dns_socket,
            ..self.limits.clone()
        };
        let lookup = match &asked.upstream {
            Some(u) => {
                let route = Route {
                    chain: &asked.chain,
                    budget: asked.budget,
                    hint: Hint::default(),
                    // No engine state is kept, and the waits are its own.
                    deadline: None,
                    feedback: None,
                    pool: None,
                    aaaa: true,
                };
                let name = &self.target.name;
                Some((
                    u,
                    crate::lookup::lookup(&self.client, u, name, &limits, &route).await?,
                ))
            }
            None => None,
        };
        let ips = self
            .settle(given, lookup.as_ref().map(|(u, l)| (*u, l)))
            .await?;
        let ips: Vec<IpAddr> = ips
            .into_iter()
            .filter(|ip| self.ipv6.is_none_or(|six| ip.is_ipv6() == six))
            .collect();
        let Some(&first) = ips.first() else {
            bail!(
                "{}: no IPv{} address",
                self.target.name,
                if self.ipv6 == Some(true) { 6 } else { 4 }
            );
        };
        self.target.ip = first;
        self.other = ips
            .iter()
            .copied()
            .find(|ip| ip.is_ipv6() != first.is_ipv6());
        let mut tcp = Vec::new();
        for ip in ips.into_iter().take(4) {
            let started = Instant::now();
            let result = crate::probe::connect_any(
                &[ip],
                self.target.port,
                self.limits.connect,
                Duration::ZERO,
                |_, _| {},
            )
            .await;
            tcp.push(Tcp {
                ip: ip.to_string(),
                result: match &result {
                    Ok(_) => "ok".to_owned(),
                    Err(e) => connect_error(e),
                },
                ms: ms(started.elapsed()),
            });
            if result.is_ok() {
                self.target.ip = ip;
                self.other = self.other.take_if(|o| o.is_ipv6() != ip.is_ipv6());
                return Ok((true, tcp));
            }
        }
        Ok((false, tcp))
    }

    /// The system resolver's addresses of the name, without duplicates.
    async fn system_resolver(&self) -> io::Result<Vec<IpAddr>> {
        let mut ips: Vec<IpAddr> = Vec::new();
        let lookup = tokio::net::lookup_host((self.target.name.as_str(), self.target.port));
        let found = tokio::time::timeout(SYSTEM_RESOLVER_MAX, lookup)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "no answer in time"))??;
        for a in found {
            if !ips.contains(&a.ip()) {
                ips.push(a.ip());
            }
        }
        Ok(ips)
    }

    /// Compare the system resolver's answer with the DoH lookup (with the
    /// TLS check when [`meltem_dns::compare`] asks for one), set
    /// [`Setup::dns`] and the `dns` line, and return the addresses the
    /// diagnosis goes on with (never empty). The answers come in, so a
    /// test gives its own.
    async fn settle(
        &mut self,
        given: Given,
        doh: Option<(&Upstream, &Lookup)>,
    ) -> Result<Vec<IpAddr>> {
        let mut check = None;
        if let (Given::System(system), Some((_, lookup))) = (&given, doh)
            && let Step::Check { ip, .. } =
                meltem_dns::compare(&system_answer(system), &doh_answer(lookup))
        {
            check = Some(self.check(ip).await?);
        }
        let mut resolved = dns_report(&self.target.name, given, doh, check)?;
        if let (Some(label), Some((u, _))) = (&self.label, doh) {
            // Also in what went wrong: the certificate's name, for one.
            let hide = |s: &mut String| *s = s.replace(&u.name, label);
            hide(&mut resolved.text);
            if let Some(d) = &mut resolved.dns.lookup {
                d.upstream.clone_from(label);
                d.detail.iter_mut().for_each(hide);
                d.partial.iter_mut().for_each(|p| hide(&mut p.detail));
            }
        }
        self.dns = resolved.dns;
        self.dns_text = resolved.text;
        Ok(resolved.ips)
    }

    /// The TLS check of the comparison: a verifying handshake with `ip` on
    /// the target's port, the target's name as SNI, sent plain. Not done
    /// for a plain HTTP target.
    async fn check(&self, ip: IpAddr) -> Result<Check> {
        if self.target.proto != Proto::Tls {
            return Ok(Check::NotDone);
        }
        let target = Target {
            ip,
            ..self.target.clone()
        };
        Ok(match self.client.handshake(&target, &self.limits).await? {
            None => Check::ValidCertificate,
            Some(Fetch::Certificate(_)) => Check::BadCertificate,
            Some(_) => Check::NoHandshake,
        })
    }

    /// The control probe: a plain hello with the harmless name.
    pub async fn control(&self) -> Result<Event> {
        self.client
            .hello(&self.target, &self.control, &[], &self.limits)
            .await
    }
}

/// Where the target's addresses come from, before the comparison.
#[derive(Debug)]
enum Given {
    /// `--resolve`.
    Resolve(IpAddr),
    /// The system resolver: its addresses, without duplicates (maybe
    /// none), or its error.
    System(io::Result<Vec<IpAddr>>),
}

/// The outcome of the address step, before the TCP connects.
#[derive(Debug)]
struct Resolved {
    dns: Dns,
    /// The `dns` line of the text report.
    text: String,
    /// The addresses the diagnosis goes on with, never empty.
    ips: Vec<IpAddr>,
}

fn system_answer(system: &io::Result<Vec<IpAddr>>) -> meltem_dns::System {
    match system {
        Ok(ips) if !ips.is_empty() => meltem_dns::System::Addresses(ips.clone()),
        Err(e) if no_answer(e) => meltem_dns::System::Failed,
        _ => meltem_dns::System::NoAddress,
    }
}

/// The system resolver's error says that no server answered it, not that
/// the name has no address. `getaddrinfo` tells the two apart by its code,
/// of which the standard library passes on the text only (glibc's
/// `EAI_AGAIN`, `EAI_FAIL` and `EAI_SYSTEM`, then musl's).
fn no_answer(e: &io::Error) -> bool {
    let text = e.to_string();
    e.kind() == io::ErrorKind::TimedOut
        || [
            "Temporary failure in name resolution",
            "Non-recoverable failure in name resolution",
            "System error",
            "Try again",
            "Non-recoverable error",
        ]
        .iter()
        .any(|t| text.contains(t))
}

/// The longest wait for the system resolver, which has timeouts of its own
/// per server.
const SYSTEM_RESOLVER_MAX: Duration = Duration::from_secs(20);

/// The addresses of a lookup the diagnosis can use: an unspecified one (a
/// filtering DoH server's answer) is no address.
fn usable(ips: &[IpAddr]) -> Vec<IpAddr> {
    ips.iter()
        .copied()
        .filter(|ip| !ip.to_canonical().is_unspecified())
        .collect()
}

/// A DoH lookup as the comparison reads it. Only an answer counts: an
/// RCODE other than NOERROR and NXDOMAIN, or one query that answered
/// without an address while the other failed, is a failed lookup.
fn doh_answer(lookup: &Lookup) -> meltem_dns::Doh {
    use meltem_dns::Doh;
    let ips = usable(&lookup.addresses);
    match lookup.rcode {
        _ if lookup.error.is_some() => Doh::Failed,
        _ if !ips.is_empty() => Doh::Addresses(ips),
        // Only unspecified addresses: the DoH server withholds the name.
        _ if !lookup.addresses.is_empty() => Doh::NoAddress,
        Some(3) => Doh::NoSuchName,
        Some(0) if lookup.partial.is_none() => Doh::NoAddress,
        _ => Doh::Failed,
    }
}

/// The address step's report from the answers: `given` (`--resolve`, or
/// the system resolver's answer), the DoH lookup and, when the comparison
/// asked for one, the TLS check. The addresses are the system resolver's,
/// except for the verdicts `filtered` and `suspected`, where they are
/// DoH's. `Err` when there is no usable address.
fn dns_report(
    name: &str,
    given: Given,
    doh: Option<(&Upstream, &Lookup)>,
    check: Option<Check>,
) -> Result<Resolved> {
    use meltem_dns::Verdict;
    let strings = |ips: &[IpAddr]| ips.iter().map(ToString::to_string).collect::<Vec<_>>();
    let lookup_json = doh.map(|(u, l)| LookupJson::new(u, l));
    // The strategy is a configured name ([A-Za-z0-9._-]): printed as it is.
    let abbr = doh.map_or("DoH", |(u, _)| u.proto.abbr());
    let doh_text = doh.map(|(u, l)| match &l.strategy {
        Some(s) => format!("{abbr} {} (with {s}): {}", u.name, l.text()),
        None => format!("{abbr} {}: {}", u.name, l.text()),
    });
    let system = match given {
        Given::Resolve(ip) => {
            let text = format!(
                "{ip} (--resolve); {}",
                doh_text.as_deref().unwrap_or(NOT_ASKED)
            );
            let dns = Dns {
                source: "resolve",
                addresses: vec![ip.to_string()],
                compared: false,
                verdict: None,
                system: None,
                check: None,
                class: None,
                lookup: lookup_json,
            };
            return Ok(Resolved {
                dns,
                text,
                ips: vec![ip],
            });
        }
        Given::System(system) => system,
    };
    let Some((upstream, lookup)) = doh else {
        // Without a lookup, as before the comparison.
        let given = system.with_context(|| format!("resolving {name}"))?;
        let ips = usable(&given);
        if ips.is_empty() {
            bail!(
                "{name}: no usable address from the system resolver ({})",
                ips_text(&given)
            );
        }
        let dns = Dns {
            source: "system",
            addresses: strings(&ips),
            compared: false,
            verdict: None,
            system: Some(strings(&given)),
            check: None,
            class: None,
            lookup: None,
        };
        return Ok(Resolved {
            dns,
            text: format!("{} (system resolver); {NOT_ASKED}", ips_text(&given)),
            ips,
        });
    };
    let given = system.as_deref().unwrap_or_default();
    let (verdict, check, special) =
        match meltem_dns::compare(&system_answer(&system), &doh_answer(lookup)) {
            Step::Done(v) => (v, None, false),
            Step::Check { special, .. } => {
                let c = check.unwrap_or(Check::NotDone);
                (meltem_dns::conclude(c, special), Some(c), special)
            }
        };
    let (source, ips) = match verdict {
        Verdict::Filtered | Verdict::Suspected | Verdict::NoAnswer => {
            ("lookup", usable(&lookup.addresses))
        }
        _ => ("system", usable(given)),
    };
    if ips.is_empty() {
        let why = match &system {
            Err(e) => e.to_string(),
            Ok(ips) => ips_text(ips),
        };
        bail!(
            "{name}: no usable address from the system resolver ({why}) nor from {abbr} {} ({})",
            upstream.name,
            lookup.text()
        );
    }
    let text = format!(
        "{} (system resolver); {}; {}",
        ips_text(given),
        doh_text.unwrap_or_default(),
        dns_words(verdict, check, special, abbr)
    );
    let dns = Dns {
        source,
        addresses: strings(&ips),
        compared: !matches!(verdict, Verdict::Unknown | Verdict::NoAnswer),
        verdict: Some(verdict.as_str()),
        system: Some(strings(given)),
        check: check.filter(|c| *c != Check::NotDone).map(Check::as_str),
        // A filtered answer is no censor's sign: it has no class.
        class: (verdict == Verdict::Suspected).then(|| meltem_engine::Class::DnsMismatch.name()),
        lookup: lookup_json,
    };
    Ok(Resolved { dns, text, ips })
}

/// The end of the `dns` line without `--dns-upstream`.
const NOT_ASKED: &str = "not compared with a DNS server of yours ([dns] or --dns-upstream)";

/// Addresses for the `dns` line.
fn ips_text(ips: &[IpAddr]) -> String {
    if ips.is_empty() {
        return "no address".to_owned();
    }
    ips.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The comparison's verdict in words, for the `dns` line. `check` is the
/// TLS check, when the comparison asked for one; `special` says it was
/// rule 6's (special-purpose system addresses against global looked-up
/// ones); `abbr` names the lookup (`DoH`, `DoT`).
fn dns_words(
    verdict: meltem_dns::Verdict,
    check: Option<Check>,
    special: bool,
    abbr: &str,
) -> String {
    use meltem_dns::Verdict;
    match (verdict, check) {
        (Verdict::Agree, _) => "the answers agree".to_owned(),
        (Verdict::Cdn, _) if special => "the system resolver gives a private or special-purpose \
                                         address that serves the name (a local rewrite, not \
                                         poisoning)"
            .to_owned(),
        (Verdict::Cdn, _) => {
            "different addresses, both serve the name (a CDN, not poisoning)".to_owned()
        }
        (Verdict::Filtered, _) => format!(
            "the system resolver withholds this name (a filtering resolver or a DNS block); \
             going on with the {abbr} address"
        ),
        (Verdict::NoAnswer, _) => format!(
            "the system resolver gave no answer (it is down, or cannot reach its server); going \
             on with the {abbr} address"
        ),
        (Verdict::Suspected, Some(Check::BadCertificate)) => format!(
            "the system resolver's address does not serve this name (its certificate is not \
             valid for it): DNS poisoning suspected; going on with the {abbr} address"
        ),
        (Verdict::Suspected, Some(Check::NoHandshake)) => format!(
            "the system resolver's address does not serve this name (no TLS handshake with a \
             private or special-purpose address): DNS poisoning suspected; going on with the \
             {abbr} address"
        ),
        // Rule 6 without a check (plain HTTP).
        (Verdict::Suspected, _) => format!(
            "the system resolver gives a private or special-purpose address where {abbr} gives \
             public ones: DNS poisoning suspected; going on with the {abbr} address"
        ),
        (Verdict::Differs, Some(Check::NotDone)) => "different addresses; could not tell which \
                                                     is right (plain HTTP: no certificate to \
                                                     check)"
            .to_owned(),
        (Verdict::Differs, Some(_)) => "different addresses; could not tell which is right (no \
                                        TLS handshake with the system resolver's address)"
            .to_owned(),
        (Verdict::Differs, None) => "different answers; could not tell which is right".to_owned(),
        (Verdict::Unknown, _) => format!("not compared (the {abbr} lookup failed)"),
    }
}

/// The DNS part of the conclusion: the system resolver's answer was
/// filtered or suspect (the diagnosis then used DoH's addresses).
fn dns_block(dns: &Dns) -> Option<&'static str> {
    let verdict = dns.verdict?;
    if verdict == meltem_dns::Verdict::Filtered.as_str() {
        Some("the system resolver withholds the name (a filtering resolver or a DNS block)")
    } else if verdict == meltem_dns::Verdict::Suspected.as_str() {
        Some("DNS poisoning suspected (class dns_mismatch)")
    } else {
        None
    }
}

/// What to do about a name that plain sending does not get through. `dns`,
/// when the system resolver's answer is a block too: how the server that
/// answered is asked, and whether it is the configuration's.
fn search_next(name: &str, ip: IpAddr, dns: Option<(&str, bool)>) -> String {
    let search = "finds the lightest working strategy";
    match dns {
        None => format!("meltem search {name} {search}"),
        // `search` asks that server too.
        Some((abbr, true)) => format!(
            "meltem search {name} {search}; meltem run resolves the name with the {abbr} server \
             of [dns] already"
        ),
        // `search` would get the system resolver's answer.
        Some((_, false)) => format!(
            "meltem search {name} --resolve {name}={ip} {search}; meltem run also needs a [dns] \
             section (or --dns-upstream) for this name"
        ),
    }
}

/// A connect error in a word.
pub(crate) fn connect_error(e: &std::io::Error) -> String {
    use std::io::ErrorKind::*;
    match e.kind() {
        TimedOut => "timeout".to_owned(),
        ConnectionRefused => "refused".to_owned(),
        HostUnreachable => "host_unreachable".to_owned(),
        NetworkUnreachable => "network_unreachable".to_owned(),
        _ => e.to_string(),
    }
}

pub fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// A fetch in one line.
pub fn fetch_text(f: &Fetch) -> String {
    match f {
        Fetch::Refused(e) => e.to_string(),
        Fetch::Certificate(d) => format!("certificate: {d}"),
        Fetch::Handshake(d) => format!("handshake failed: {d}"),
        Fetch::Response { status, bytes, end } => match status {
            Some(s) => format!("HTTP {s}, {bytes} bytes, {}", end.name()),
            None => format!("no status line, {bytes} bytes, {}", end.name()),
        },
    }
}

/// A fetch for `--json`.
#[derive(Debug, Serialize)]
pub struct FetchJson {
    /// `refused`, `certificate`, `handshake` or `response`.
    pub result: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub works: bool,
}

pub fn fetch_json(f: &Fetch) -> FetchJson {
    let mut j = FetchJson {
        result: "",
        event: None,
        status: None,
        bytes: None,
        end: None,
        detail: None,
        works: f.works(),
    };
    match f {
        Fetch::Refused(e) => {
            j.result = "refused";
            j.event = Some(e.to_string());
        }
        Fetch::Certificate(d) => {
            j.result = "certificate";
            j.detail = Some(d.clone());
        }
        Fetch::Handshake(d) => {
            j.result = "handshake";
            j.detail = Some(d.clone());
        }
        Fetch::Response { status, bytes, end } => {
            j.result = "response";
            j.status = *status;
            j.bytes = Some(*bytes);
            j.end = Some(end.name());
        }
    }
    j
}

/// Repeat the control probe until it gets through, from `since` (the end
/// of the probe that was blocked), for at most `residual_max`.
pub async fn residual(setup: &Setup, since: Instant) -> Result<Residual> {
    sleep(setup.gap).await;
    let mut failed = false;
    loop {
        if reached(setup.control().await?) {
            return Ok(if failed {
                Residual::Cleared(since.elapsed())
            } else {
                Residual::None
            });
        }
        failed = true;
        if since.elapsed() >= setup.residual_max {
            return Ok(Residual::Lasting(since.elapsed()));
        }
        sleep(setup.recheck).await;
    }
}

fn first_data(proto: Proto) -> FirstData {
    match proto {
        Proto::Tls => FirstData::Tls,
        Proto::Http => FirstData::Http,
    }
}

/// One strategy of each family (the first one-operation preset of each
/// operation), lightest first: the server-tolerance probes. No fake for
/// plain HTTP: a server that takes the fake request answers it like the
/// real one, so nothing tells the two apart.
fn families(kind: FirstData, available: &[Capability]) -> Vec<Candidate> {
    let mut seen: Vec<&str> = Vec::new();
    candidates(kind, available)
        .into_iter()
        .filter(|c| {
            let [op] = c.ops.as_slice() else {
                return false;
            };
            if seen.contains(&op.name()) || (op.is_fake() && kind == FirstData::Http) {
                return false;
            }
            seen.push(op.name());
            true
        })
        .collect()
}

#[derive(Debug, Serialize)]
struct Report {
    name: String,
    port: u16,
    proto: &'static str,
    path: String,
    dns: Dns,
    tcp: Vec<Tcp>,
    address: Option<String>,
    /// A block found at the start and how long it lasted: `none`,
    /// `cleared` (a residual block left from earlier) or `lasting`.
    start: ResidualJson,
    control: Option<Control>,
    plain: Option<FetchJson>,
    residual: ResidualJson,
    tolerance: Vec<Tolerance>,
    volume: VolumeJson,
    /// The plain fetch from an address of the other family (IPv4 or IPv6),
    /// when the name has one: a censor can watch one of the two only.
    #[serde(skip_serializing_if = "Option::is_none")]
    other_family: Option<OtherFamily>,
    verdict: VerdictJson,
    /// Hop distance and DPI location.
    hops: HopsJson,
}

#[derive(Debug, Serialize)]
struct OtherFamily {
    ip: String,
    /// The TCP connect, as in `tcp`.
    connect: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    plain: Option<FetchJson>,
}

#[derive(Debug, Serialize)]
struct Control {
    name: String,
    result: String,
}

#[derive(Debug, Serialize)]
pub struct ResidualJson {
    pub result: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secs: Option<u64>,
}

#[derive(Debug, Serialize)]
struct Tolerance {
    family: &'static str,
    strategy: String,
    result: String,
    /// `null` when the plain control did not reach the server.
    tolerated: Option<bool>,
}

#[derive(Debug, Serialize)]
struct VolumeJson {
    result: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    bytes: Option<u64>,
}

#[derive(Debug, Serialize)]
struct VerdictJson {
    result: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    event: Option<String>,
    text: String,
}

pub fn diagnose(args: DiagnoseArgs) -> Result<()> {
    let (mut setup, config, selftest) = Setup::load(&args.target)?;
    let asked = setup.dns_server(&args.target, &config, &selftest)?;
    let report = runtime()?.block_on(run(
        &mut setup,
        &args.target,
        args.no_hops,
        args.show_path,
        &asked,
    ))?;
    if args.target.json {
        outln!("{}", serde_json::to_string_pretty(&report)?);
    }
    Ok(())
}

/// A TCP connect to `ip`, an address of the target of the other family,
/// and a plain fetch from it; and the line that tells both.
async fn other_family(setup: &Setup, ip: IpAddr) -> Result<(OtherFamily, String)> {
    let mut family = OtherFamily {
        ip: ip.to_string(),
        connect: "ok".to_owned(),
        plain: None,
    };
    let connected = crate::probe::connect_any(
        &[ip],
        setup.target.port,
        setup.limits.connect,
        Duration::ZERO,
        |_, _| {},
    )
    .await;
    if let Err(e) = connected {
        family.connect = connect_error(&e);
        let line = format!("{ip} {}", family.connect);
        return Ok((family, line));
    }
    drop(connected);
    let target = Target {
        ip,
        ..setup.target.clone()
    };
    let plain = setup
        .client
        .fetch(&target, &[], &setup.limits, VOLUME_BYTES)
        .await?;
    let line = format!("{ip} ok; plain {}", fetch_text(&plain));
    family.plain = Some(fetch_json(&plain));
    Ok((family, line))
}

/// The chain the lookup's connections to `upstream` walk: that of the first
/// profile that matches a TLS connection to it, as in `meltem run`, without
/// the strategies whose capabilities are missing. Empty (plain sending)
/// when no profile matches.
fn doh_chain(
    config: &meltem_config::Config,
    upstream: &Upstream,
    available: &[Capability],
    selftest: &selftest::Report,
) -> Result<Vec<Entry>> {
    match config.profile_for(&crate::lookup::facts(upstream)) {
        Some(profile) => crate::chain(config, profile, available, selftest),
        None => Ok(Vec::new()),
    }
}

/// The single-threaded runtime `meltem run` uses.
pub fn runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("cannot start the async runtime")
}

async fn run(
    setup: &mut Setup,
    args: &TargetArgs,
    no_hops: bool,
    show_path: bool,
    asked: &DnsServer,
) -> Result<Report> {
    let (connected, tcp) = setup.address(&args.resolve, asked).await?;
    let mut report = Report {
        name: setup.target.name.clone(),
        port: setup.target.port,
        proto: proto_name(setup.target.proto),
        path: setup.target.path.clone(),
        dns: setup.dns.clone(),
        tcp,
        address: connected.then(|| setup.target.ip.to_string()),
        start: ResidualJson {
            result: Residual::NotChecked.name(),
            secs: None,
        },
        control: None,
        plain: None,
        residual: ResidualJson {
            result: Residual::NotChecked.name(),
            secs: None,
        },
        tolerance: Vec::new(),
        volume: VolumeJson {
            result: Volume::NotMeasured.name(),
            bytes: None,
        },
        other_family: None,
        verdict: VerdictJson {
            result: Verdict::NoTcp.name(),
            event: None,
            text: Verdict::NoTcp.text(),
        },
        hops: HopsJson::skipped("not reached"),
    };
    let mut text = Text::new(!args.json);
    text.line(
        "target",
        format!(
            "{}:{} {}, path {}",
            setup.target.name,
            setup.target.port,
            proto_name(setup.target.proto),
            setup.target.path
        ),
    );
    text.line("dns", setup.dns_text.clone());
    for t in &report.tcp {
        text.line("tcp", format!("{} {} ({} ms)", t.ip, t.result, t.ms));
    }
    // A block already there at the start (a residual block left by an
    // earlier attempt, a browser's for one) looks like an IP block: wait
    // for it as after a blocked probe. `ConnectError` when TCP fails.
    sleep(setup.gap).await;
    let mut control = setup.control().await?;
    let start = if reached(control) {
        Residual::None
    } else {
        text.line(
            "wait",
            format!(
                "{} does not get through ({control}); rechecking every {} for up to {}",
                setup.control,
                meltem_config::format_duration(setup.recheck),
                meltem_config::format_duration(setup.residual_max)
            ),
        );
        let since = Instant::now();
        loop {
            if since.elapsed() >= setup.residual_max {
                break Residual::Lasting(since.elapsed());
            }
            sleep(setup.recheck).await;
            control = setup.control().await?;
            if reached(control) {
                break Residual::Cleared(since.elapsed());
            }
        }
    };
    report.start = ResidualJson {
        result: start.name(),
        secs: start.secs(),
    };
    if connected || reached(control) {
        report.address = Some(setup.target.ip.to_string());
    }
    report.control = Some(Control {
        name: setup.control.clone(),
        result: control.to_string(),
    });
    text.line("control", format!("{}: {control}", setup.control));
    if let Residual::Cleared(d) = start {
        text.line(
            "start",
            format!(
                "blocked for about {} s at the start, then open: a residual block left from earlier",
                d.as_secs()
            ),
        );
    }

    sleep(setup.gap).await;
    let plain = setup
        .client
        .fetch(&setup.target, &[], &setup.limits, VOLUME_BYTES)
        .await?;
    let plain_end = Instant::now();
    report.plain = Some(fetch_json(&plain));
    text.line("plain", fetch_text(&plain));

    let mut open = reached(control);
    if open && plain.blocked() {
        let r = residual(setup, plain_end).await?;
        report.residual = ResidualJson {
            result: r.name(),
            secs: r.secs(),
        };
        text.line("residual", r.text());
        open = !matches!(r, Residual::Lasting(_));
    }

    if open {
        for c in families(setup.kind(), &setup.available) {
            sleep(setup.gap).await;
            let (client, target, limits) = (&setup.client, &setup.target, &setup.limits);
            let answer = if c.ops[0].is_fake() {
                client
                    .hello_past_a_fake(target, &setup.control, &c.ops, limits)
                    .await?
            } else {
                Ok(client.hello(target, &setup.control, &c.ops, limits).await?)
            };
            let (result, tolerated) = match answer {
                Ok(e) => (e.to_string(), judge::tolerated(control, e)),
                Err(why) => (
                    format!("handshake broke: {why}"),
                    reached(control).then_some(false),
                ),
            };
            report.tolerance.push(Tolerance {
                family: c.ops[0].name(),
                strategy: c.ops[0].to_string(),
                result,
                tolerated,
            });
        }
        let (takes, refuses): (Vec<&Tolerance>, Vec<&Tolerance>) = report
            .tolerance
            .iter()
            .partition(|t| t.tolerated == Some(true));
        let mut line = format!("takes {}", list(takes.iter().map(|t| t.family.to_owned())));
        if !refuses.is_empty() {
            line += &format!(
                "; refuses {}",
                list(
                    refuses
                        .iter()
                        .map(|t| format!("{} ({})", t.family, t.result))
                )
            );
        }
        text.line("server", line);
    } else {
        text.line(
            "server",
            "tolerance not measured: the address is blocked".to_owned(),
        );
    }

    let volume = judge::volume(&plain);
    report.volume = VolumeJson {
        result: volume.name(),
        bytes: match volume {
            Volume::Clear(n) | Volume::Small(n) | Volume::Frozen(n) => Some(n),
            Volume::NotMeasured => None,
        },
    };
    text.line("volume", volume.text());

    if let Some(ip) = setup.other {
        sleep(setup.gap).await;
        let (family, line) = other_family(setup, ip).await?;
        report.other_family = Some(family);
        text.line(if ip.is_ipv6() { "ipv6" } else { "ipv4" }, line);
    }

    let verdict = judge::verdict(control, &plain);
    let mut verdict_text = verdict.text();
    if let (Verdict::NoTcp | Verdict::NotName(_), Residual::Lasting(d)) = (&verdict, start) {
        verdict_text += &format!(", or a residual block longer than {} s", d.as_secs());
    }
    // A filtered or suspect answer of the system resolver is a block too.
    let dns = dns_block(&setup.dns);
    let abbr = setup.dns.lookup.as_ref().map_or("DoH", |d| d.abbr);
    if let Some(dns) = dns {
        verdict_text = match verdict {
            Verdict::Open => {
                format!("the block is in DNS: {dns}; at the {abbr} address the plain fetch works")
            }
            _ => format!("{verdict_text}; and in DNS: {dns}"),
        };
    }
    report.verdict = VerdictJson {
        result: verdict.name(),
        event: match verdict {
            Verdict::Name(e) | Verdict::NotName(e) => Some(e.to_string()),
            _ => None,
        },
        text: verdict_text.clone(),
    };
    text.line("verdict", verdict_text);
    if !reached(control) && plain.works() {
        text.line(
            "note",
            format!(
                "the server refuses {}: give --control-name a name it serves",
                setup.control
            ),
        );
    }
    // Last: a located DPI may leave a residual block, which is waited for
    // here and touches no other step.
    report.hops = if no_hops {
        text.line("hops", "skipped (--no-hops)".to_owned());
        HopsJson::skipped("--no-hops")
    } else if !open {
        let reason = "the address is not open";
        text.line("hops", format!("skipped: {reason}"));
        HopsJson::skipped(reason)
    } else {
        crate::hops::measure(setup, &verdict, show_path, &mut text).await?
    };
    let next = match verdict {
        Verdict::Open if dns.is_some() && setup.label.is_some() => format!(
            "plain sending works at the {abbr} address: meltem run resolves names there \
             already ([dns]); other programs need another resolver"
        ),
        Verdict::Open if dns.is_some() => format!(
            "plain sending works at the {abbr} address: the name needs another resolver; \
             with a [dns] section in the config (or --dns-upstream) meltem run resolves \
             names over encrypted DNS itself"
        ),
        Verdict::Open => "nothing to do: plain sending works".to_owned(),
        Verdict::Name(_) | Verdict::CutAfterHandshake | Verdict::Stopped => search_next(
            &setup.target.name,
            setup.target.ip,
            dns.is_some().then_some((abbr, setup.label.is_some())),
        ),
        Verdict::NoTcp | Verdict::NotName(_) => {
            "no trick opens an IP-level block: only another path does (an [[upstream]] in the \
             configuration, for a profile or as its on_unsolvable)"
                .to_owned()
        }
        Verdict::Certificate => "check the certificate (or give --cacert)".to_owned(),
        Verdict::ServerBlockPage | Verdict::Server => {
            "the server, not the path, refuses: no trick helps".to_owned()
        }
    };
    text.line("next", next);
    if let Fetch::Response {
        end: End::Stalled, ..
    } = plain
        && !matches!(volume, Volume::Frozen(_))
    {
        text.line("note", "the plain fetch stalled".to_owned());
    }
    Ok(report)
}

fn list(items: impl Iterator<Item = String>) -> String {
    let v: Vec<String> = items.collect();
    if v.is_empty() {
        "none".to_owned()
    } else {
        v.join(", ")
    }
}

/// The text report: `key  value` lines, printed as they come (a search
/// can take minutes); nothing with `--json`.
pub struct Text {
    live: bool,
}

impl Text {
    pub fn new(live: bool) -> Text {
        Text { live }
    }

    pub fn line(&mut self, key: &str, value: String) {
        if self.live {
            outln!("{key:<9} {value}");
        }
    }

    /// Text as it is.
    pub fn raw(&mut self, text: &str) {
        if self.live {
            out!("{text}");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;

    use meltem_proto::dns::RecordType;
    use rustls::ServerConnection;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use serde_json::{Value, json};

    use super::*;
    use crate::lookup::{Failure, Kind};

    const NAME: &str = "blocked.example";

    #[test]
    fn the_advice_knows_whose_dns_server_answered() {
        let ip = IpAddr::from([10, 0, 2, 2]);
        let next = |dns| search_next(NAME, ip, dns);
        assert_eq!(
            next(None),
            "meltem search blocked.example finds the lightest working strategy"
        );
        let ours = next(Some(("DoH", true)));
        assert!(
            !ours.contains("--resolve") && ours.ends_with("the DoH server of [dns] already"),
            "{ours}"
        );
        let given = next(Some(("DoT", false)));
        assert!(
            given.contains(" --resolve blocked.example=10.0.2.2 ")
                && given.contains("also needs a [dns] section"),
            "{given}"
        );
    }

    fn ips(list: &[&str]) -> Vec<IpAddr> {
        list.iter().map(|a| a.parse().unwrap()).collect()
    }

    fn upstream() -> Upstream {
        "https://dns.example/dns-query@10.0.2.7".parse().unwrap()
    }

    /// A DoH lookup that answered (`rcode`) with `addresses`.
    fn answer(rcode: u8, addresses: &[&str]) -> Lookup {
        Lookup {
            addresses: ips(addresses),
            rcode: Some(rcode),
            error: None,
            partial: None,
            attempts: Vec::new(),
            strategy: None,
            ttl: None,
            reused: false,
        }
    }

    fn failure(kind: Kind, detail: &str) -> Failure {
        Failure {
            kind,
            detail: detail.to_owned(),
        }
    }

    fn system(list: &[&str]) -> Given {
        Given::System(Ok(ips(list)))
    }

    fn system_error() -> Given {
        Given::System(Err(io::Error::other(
            "failed to lookup address information: Name or service not known",
        )))
    }

    /// The `dns` object, the line and the addresses used.
    fn report(given: Given, lookup: &Lookup, check: Option<Check>) -> (Value, String, Vec<IpAddr>) {
        let u = upstream();
        let r = dns_report(NAME, given, Some((&u, lookup)), check).unwrap();
        (serde_json::to_value(&r.dns).unwrap(), r.text, r.ips)
    }

    fn lookup_json(addresses: &[&str]) -> Value {
        json!({
            "upstream": "dns.example",
            "transport": "doh",
            "addresses": addresses,
            "rcode": 0,
            "error": null
        })
    }

    #[test]
    fn agree() {
        let (dns, text, used) = report(system(&["10.0.2.2"]), &answer(0, &["10.0.2.2"]), None);
        assert_eq!(
            text,
            "10.0.2.2 (system resolver); DoH dns.example: 10.0.2.2; the answers agree"
        );
        assert_eq!(
            dns,
            json!({
                "source": "system",
                "addresses": ["10.0.2.2"],
                "compared": true,
                "verdict": "agree",
                "system": ["10.0.2.2"],
                "lookup": lookup_json(&["10.0.2.2"])
            })
        );
        assert_eq!(used, ips(&["10.0.2.2"]));
    }

    #[test]
    fn cdn() {
        let (dns, text, used) = report(
            system(&["1.1.1.1"]),
            &answer(0, &["8.8.8.8"]),
            Some(Check::ValidCertificate),
        );
        assert_eq!(
            text,
            "1.1.1.1 (system resolver); DoH dns.example: 8.8.8.8; \
             different addresses, both serve the name (a CDN, not poisoning)"
        );
        assert_eq!(
            dns,
            json!({
                "source": "system",
                "addresses": ["1.1.1.1"],
                "compared": true,
                "verdict": "cdn",
                "system": ["1.1.1.1"],
                "check": "valid_certificate",
                "lookup": lookup_json(&["8.8.8.8"])
            })
        );
        assert_eq!(used, ips(&["1.1.1.1"]));
    }

    #[test]
    fn filtered() {
        // The system resolver fails (an NXDOMAIN, say): DoH's address.
        let (dns, text, used) = report(system_error(), &answer(0, &["10.0.2.2"]), None);
        assert_eq!(
            text,
            "no address (system resolver); DoH dns.example: 10.0.2.2; \
             the system resolver withholds this name (a filtering resolver or a DNS block); \
             going on with the DoH address"
        );
        assert_eq!(
            dns,
            json!({
                "source": "lookup",
                "addresses": ["10.0.2.2"],
                "compared": true,
                "verdict": "filtered",
                "system": [],
                "lookup": lookup_json(&["10.0.2.2"])
            })
        );
        assert_eq!(used, ips(&["10.0.2.2"]));
        // An ad blocker's 0.0.0.0, and an empty answer.
        let (dns, text, used) = report(
            system(&["0.0.0.0", "::"]),
            &answer(0, &["10.0.2.2", "2001:db8::2"]),
            None,
        );
        assert!(
            text.starts_with("0.0.0.0, :: (system resolver); DoH dns.example: 10.0.2.2, 2001:db8::2; the system resolver withholds"),
            "{text}"
        );
        assert_eq!(dns["system"], json!(["0.0.0.0", "::"]));
        assert_eq!(dns["addresses"], json!(["10.0.2.2", "2001:db8::2"]));
        assert_eq!(used, ips(&["10.0.2.2", "2001:db8::2"]));
        let (dns, _, _) = report(system(&[]), &answer(0, &["10.0.2.2"]), None);
        assert_eq!(dns["verdict"], "filtered");
    }

    #[test]
    fn suspected() {
        // A certificate not valid for the name at the system's address.
        let (dns, text, used) = report(
            system(&["10.0.2.9"]),
            &answer(0, &["10.0.2.2"]),
            Some(Check::BadCertificate),
        );
        assert_eq!(
            text,
            "10.0.2.9 (system resolver); DoH dns.example: 10.0.2.2; \
             the system resolver's address does not serve this name (its certificate is not \
             valid for it): DNS poisoning suspected; going on with the DoH address"
        );
        assert_eq!(
            dns,
            json!({
                "source": "lookup",
                "addresses": ["10.0.2.2"],
                "compared": true,
                "verdict": "suspected",
                "system": ["10.0.2.9"],
                "check": "bad_certificate",
                "class": "dns_mismatch",
                "lookup": lookup_json(&["10.0.2.2"])
            })
        );
        assert_eq!(used, ips(&["10.0.2.2"]));
    }

    /// A private system address against a public DoH one (rule 6): the
    /// check decides between a local rewrite and a suspect answer.
    #[test]
    fn a_private_address_against_public_ones() {
        let private = || system(&["192.168.1.10"]);
        let public = answer(0, &["1.1.1.1"]);
        let start = "192.168.1.10 (system resolver); DoH dns.example: 1.1.1.1; ";
        let json = |source: &str, used: &str, verdict: &str, check: Option<&str>| {
            let mut dns = json!({
                "source": source,
                "addresses": [used],
                "compared": true,
                "verdict": verdict,
                "system": ["192.168.1.10"],
                "lookup": lookup_json(&["1.1.1.1"])
            });
            if let Some(check) = check {
                dns["check"] = json!(check);
            }
            if verdict == "suspected" {
                dns["class"] = json!("dns_mismatch");
            }
            dns
        };
        // It serves the name: a local rewrite; the diagnosis stays on it.
        let (dns, text, used) = report(private(), &public, Some(Check::ValidCertificate));
        assert_eq!(
            text,
            format!(
                "{start}the system resolver gives a private or special-purpose address that \
                 serves the name (a local rewrite, not poisoning)"
            )
        );
        assert_eq!(
            dns,
            json("system", "192.168.1.10", "cdn", Some("valid_certificate"))
        );
        assert_eq!(used, ips(&["192.168.1.10"]));
        // A certificate for other names.
        let (dns, text, used) = report(private(), &public, Some(Check::BadCertificate));
        assert_eq!(
            text,
            format!(
                "{start}the system resolver's address does not serve this name (its \
                 certificate is not valid for it): DNS poisoning suspected; going on with the \
                 DoH address"
            )
        );
        assert_eq!(
            dns,
            json("lookup", "1.1.1.1", "suspected", Some("bad_certificate"))
        );
        assert_eq!(used, ips(&["1.1.1.1"]));
        // No handshake: a blackhole address.
        let (dns, text, used) = report(private(), &public, Some(Check::NoHandshake));
        assert_eq!(
            text,
            format!(
                "{start}the system resolver's address does not serve this name (no TLS \
                 handshake with a private or special-purpose address): DNS poisoning \
                 suspected; going on with the DoH address"
            )
        );
        assert_eq!(
            dns,
            json("lookup", "1.1.1.1", "suspected", Some("no_handshake"))
        );
        assert_eq!(used, ips(&["1.1.1.1"]));
        // Plain HTTP: nothing to check, suspect as before.
        let (dns, text, used) = report(private(), &public, Some(Check::NotDone));
        assert_eq!(
            text,
            format!(
                "{start}the system resolver gives a private or special-purpose address where \
                 DoH gives public ones: DNS poisoning suspected; going on with the DoH address"
            )
        );
        assert_eq!(dns, json("lookup", "1.1.1.1", "suspected", None));
        assert_eq!(used, ips(&["1.1.1.1"]));
    }

    #[test]
    fn differs() {
        let (dns, text, used) = report(
            system(&["1.1.1.1"]),
            &answer(0, &["8.8.8.8"]),
            Some(Check::NoHandshake),
        );
        assert_eq!(
            text,
            "1.1.1.1 (system resolver); DoH dns.example: 8.8.8.8; \
             different addresses; could not tell which is right (no TLS handshake with the \
             system resolver's address)"
        );
        assert_eq!(
            dns,
            json!({
                "source": "system",
                "addresses": ["1.1.1.1"],
                "compared": true,
                "verdict": "differs",
                "system": ["1.1.1.1"],
                "check": "no_handshake",
                "lookup": lookup_json(&["8.8.8.8"])
            })
        );
        assert_eq!(used, ips(&["1.1.1.1"]));
        // Plain HTTP: nothing to check.
        let (dns, text, _) = report(
            system(&["1.1.1.1"]),
            &answer(0, &["8.8.8.8"]),
            Some(Check::NotDone),
        );
        assert!(
            text.ends_with(
                "different addresses; could not tell which is right (plain HTTP: no certificate to check)"
            ),
            "{text}"
        );
        assert_eq!(dns["verdict"], "differs");
        assert!(dns.get("check").is_none(), "{dns:#}");
        // DoH does not know the name.
        let (dns, text, used) = report(system(&["1.1.1.1"]), &answer(3, &[]), None);
        assert_eq!(
            text,
            "1.1.1.1 (system resolver); DoH dns.example: no such name; \
             different answers; could not tell which is right"
        );
        assert_eq!(dns["verdict"], "differs");
        assert_eq!(dns["source"], "system");
        assert_eq!(used, ips(&["1.1.1.1"]));
        // A filtering DoH server's 0.0.0.0 is no address either.
        let (dns, _, used) = report(system(&["1.1.1.1"]), &answer(0, &["0.0.0.0"]), None);
        assert_eq!(dns["verdict"], "differs");
        assert_eq!(used, ips(&["1.1.1.1"]));
    }

    #[test]
    fn unknown() {
        let failed = Lookup {
            rcode: None,
            error: Some(failure(Kind::Timeout, "no answer to the TLS hello in 4s")),
            ..answer(0, &[])
        };
        let (dns, text, used) = report(system(&["1.1.1.1"]), &failed, None);
        assert_eq!(
            text,
            "1.1.1.1 (system resolver); DoH dns.example: failed (timeout: no answer to the \
             TLS hello in 4s); not compared (the DoH lookup failed)"
        );
        assert_eq!(
            dns,
            json!({
                "source": "system",
                "addresses": ["1.1.1.1"],
                "compared": false,
                "verdict": "unknown",
                "system": ["1.1.1.1"],
                "lookup": {
                    "upstream": "dns.example",
                    "transport": "doh",
                    "addresses": [],
                    "rcode": null,
                    "error": "timeout",
                    "detail": "no answer to the TLS hello in 4s"
                }
            })
        );
        assert_eq!(used, ips(&["1.1.1.1"]));
        // A server failure is no answer either.
        let (dns, text, _) = report(system(&["1.1.1.1"]), &answer(2, &[]), None);
        assert_eq!(dns["verdict"], "unknown");
        assert!(
            text.ends_with("server failure (rcode 2); not compared (the DoH lookup failed)"),
            "{text}"
        );
    }

    #[test]
    fn a_partial_lookup_is_compared_and_shown() {
        let lookup = Lookup {
            partial: Some((
                RecordType::Aaaa,
                failure(Kind::Timeout, "no answer to the TLS hello in 4s"),
            )),
            ..answer(0, &["10.0.2.2"])
        };
        let (dns, text, _) = report(system(&["10.0.2.2"]), &lookup, None);
        assert_eq!(
            dns["lookup"]["partial"],
            json!({"type": "AAAA", "error": "timeout", "detail": "no answer to the TLS hello in 4s"})
        );
        assert_eq!(dns["verdict"], "agree");
        assert!(
            text.contains("10.0.2.2 (AAAA query failed: timeout: "),
            "{text}"
        );
        // The query that answered had no address: the other might have.
        let lookup = Lookup {
            partial: Some((RecordType::A, failure(Kind::TlsError, "x"))),
            ..answer(0, &[])
        };
        let (dns, _, _) = report(system(&["10.0.2.2"]), &lookup, None);
        assert_eq!(dns["verdict"], "unknown");
        assert_eq!(dns["compared"], false);
    }

    #[test]
    fn a_lookup_through_a_strategy_says_so() {
        let lookup = Lookup {
            attempts: vec!["plain:rst".to_owned(), "tlsrec-host:ok".to_owned()],
            strategy: Some("tlsrec-host".to_owned()),
            ..answer(0, &["10.0.2.2"])
        };
        let (dns, text, _) = report(system(&["10.0.2.2"]), &lookup, None);
        assert_eq!(
            text,
            "10.0.2.2 (system resolver); DoH dns.example (with tlsrec-host): 10.0.2.2; \
             the answers agree"
        );
        assert_eq!(
            dns["lookup"],
            json!({
                "upstream": "dns.example",
                "transport": "doh",
                "strategy": "tlsrec-host",
                "attempts": ["plain:rst", "tlsrec-host:ok"],
                "addresses": ["10.0.2.2"],
                "rcode": 0,
                "error": null
            })
        );
        // Plain sending worked along the chain: the attempts, no strategy.
        let lookup = Lookup {
            attempts: vec!["plain:ok".to_owned()],
            ..answer(0, &["10.0.2.2"])
        };
        let (dns, text, _) = report(system(&["10.0.2.2"]), &lookup, None);
        assert!(text.contains("; DoH dns.example: 10.0.2.2; "), "{text}");
        assert_eq!(dns["lookup"]["attempts"], json!(["plain:ok"]));
        assert!(dns["lookup"].get("strategy").is_none(), "{dns:#}");
    }

    #[test]
    fn the_doh_chain_is_the_matching_profiles_without_missing_capabilities() {
        let config = meltem_config::parse(
            "schema = 1
[[strategy]]
name = \"urgent\"
ops = [ { op = \"oob\", at = \"host+1\" } ]
[[strategy]]
name = \"tlsrec-host\"
ops = [ { op = \"tlsrec\", at = \"host+1\" } ]
[[profile]]
name = \"doh\"
match = { hostlist = [\"dns.example\"] }
chain = [\"urgent\", \"tlsrec-host\"]
",
        )
        .unwrap()
        .config;
        let report = selftest::run_basic();
        let names = |available: &[Capability], u: &Upstream| -> Vec<String> {
            doh_chain(&config, u, available, &report)
                .unwrap()
                .into_iter()
                .map(|e| e.name)
                .collect()
        };
        let all = selftest::CAPABILITIES;
        assert_eq!(names(all, &upstream()), ["urgent", "tlsrec-host"]);
        let without_oob: Vec<Capability> = all
            .iter()
            .copied()
            .filter(|c| *c != Capability::Oob)
            .collect();
        assert_eq!(names(&without_oob, &upstream()), ["tlsrec-host"]);
        // No profile matches: plain sending.
        let other: Upstream = "https://other.example/dns-query@10.0.2.7".parse().unwrap();
        assert!(names(all, &other).is_empty());
    }

    #[test]
    fn a_lookup_over_dns_over_tls_says_so() {
        let u: Upstream = "tls://dns.example@10.0.2.7".parse().unwrap();
        let lookup = answer(0, &["10.0.2.2"]);
        let r = dns_report(NAME, system(&["10.0.2.9"]), Some((&u, &lookup)), None).unwrap();
        assert_eq!(
            r.text,
            "10.0.2.9 (system resolver); DoT dns.example: 10.0.2.2; different addresses; could \
             not tell which is right (plain HTTP: no certificate to check)"
        );
        let r = dns_report(
            NAME,
            system(&["0.0.0.0"]),
            Some((&u, &lookup)),
            Some(Check::NotDone),
        )
        .unwrap();
        assert!(
            r.text.ends_with("; going on with the DoT address"),
            "{}",
            r.text
        );
        let dns = serde_json::to_value(&r.dns).unwrap();
        assert_eq!(dns["source"], "lookup");
        assert_eq!(dns["lookup"]["transport"], "dot");
        assert_eq!(dns["lookup"]["upstream"], "dns.example");
        let failed = Lookup {
            error: Some(failure(Kind::BadResponse, "closed")),
            rcode: None,
            ..answer(0, &[])
        };
        let e = dns_report(NAME, system_error(), Some((&u, &failed)), None).unwrap_err();
        assert!(
            e.to_string()
                .ends_with("nor from DoT dns.example (failed (bad_response: closed))"),
            "{e}"
        );
    }

    #[test]
    fn no_comparison_with_resolve_or_without_doh() {
        let u = upstream();
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let lookup = answer(0, &["192.0.2.1"]);
        let r = dns_report(NAME, Given::Resolve(ip), Some((&u, &lookup)), None).unwrap();
        assert_eq!(r.text, "127.0.0.1 (--resolve); DoH dns.example: 192.0.2.1");
        assert_eq!(
            serde_json::to_value(&r.dns).unwrap(),
            json!({
                "source": "resolve",
                "addresses": ["127.0.0.1"],
                "compared": false,
                "lookup": lookup_json(&["192.0.2.1"])
            })
        );
        let r = dns_report(NAME, Given::Resolve(ip), None, None).unwrap();
        assert_eq!(
            r.text,
            "127.0.0.1 (--resolve); not compared with a DNS server of yours ([dns] or --dns-upstream)"
        );
        let r = dns_report(NAME, system(&["10.0.2.2", "10.0.2.3"]), None, None).unwrap();
        assert_eq!(
            r.text,
            "10.0.2.2, 10.0.2.3 (system resolver); not compared with a DNS server of yours ([dns] or --dns-upstream)"
        );
        assert_eq!(
            serde_json::to_value(&r.dns).unwrap(),
            json!({
                "source": "system",
                "addresses": ["10.0.2.2", "10.0.2.3"],
                "compared": false,
                "system": ["10.0.2.2", "10.0.2.3"]
            })
        );
    }

    /// A resolver that is down withholds nothing: no block, DoH's address.
    #[test]
    fn a_system_resolver_without_an_answer() {
        for e in [
            io::Error::other(
                "failed to lookup address information: Temporary failure in name resolution",
            ),
            io::Error::from(io::ErrorKind::TimedOut),
        ] {
            let (dns, text, used) = report(Given::System(Err(e)), &answer(0, &["10.0.2.2"]), None);
            assert!(
                text.contains("the system resolver gave no answer"),
                "{text}"
            );
            assert_eq!(dns["verdict"], "no_answer");
            assert_eq!(dns["compared"], false);
            assert_eq!(dns["source"], "lookup");
            assert_eq!(dns.get("class"), None);
            assert_eq!(used, ips(&["10.0.2.2"]));
        }
    }

    /// The name has an address of each family: the target is the first that
    /// connects, and the other family is measured by itself.
    #[tokio::test]
    async fn the_other_family_is_measured_by_itself() {
        let port = tls_server();
        let v6 = "::1".parse().unwrap();
        let mut both = setup("blocked.example", port, Proto::Tls);
        let host = |ip: &str| StaticHost {
            name: "blocked.example".to_owned(),
            ip: ip.parse().unwrap(),
        };
        // Nothing listens on ::1.
        let (_, line) = other_family(&both, v6).await.unwrap();
        assert_eq!(line, "::1 refused");
        let (family, line) = other_family(&both, IpAddr::from(LOOPBACK)).await.unwrap();
        assert_eq!(family.connect, "ok");
        assert!(line.starts_with("127.0.0.1 ok; plain "), "{line}");
        // -6 with an IPv4 address only.
        both.ipv6 = Some(true);
        let e = both
            .address(&[host("127.0.0.1")], &DnsServer::default())
            .await
            .unwrap_err();
        assert_eq!(e.to_string(), "blocked.example: no IPv6 address");
        both.ipv6 = Some(false);
        assert!(
            both.address(&[host("127.0.0.1")], &DnsServer::default())
                .await
                .unwrap()
                .0
        );
        assert_eq!(both.other, None);
    }

    #[test]
    fn no_usable_address() {
        let u = upstream();
        let e = dns_report(NAME, system(&[]), None, None).unwrap_err();
        assert_eq!(
            e.to_string(),
            "blocked.example: no usable address from the system resolver (no address)"
        );
        // Without a lookup to go on with, 0.0.0.0 is no target either.
        let e = dns_report(NAME, system(&["0.0.0.0"]), None, None).unwrap_err();
        assert_eq!(
            e.to_string(),
            "blocked.example: no usable address from the system resolver (0.0.0.0)"
        );
        let e = dns_report(NAME, system_error(), None, None).unwrap_err();
        assert_eq!(
            format!("{e:#}"),
            "resolving blocked.example: failed to lookup address information: Name or service not known"
        );
        // Both tried.
        let nx = answer(3, &[]);
        let e = dns_report(NAME, system_error(), Some((&u, &nx)), None).unwrap_err();
        assert_eq!(
            e.to_string(),
            "blocked.example: no usable address from the system resolver (failed to lookup \
             address information: Name or service not known) nor from DoH dns.example (no \
             such name)"
        );
        // An ad blocker's 0.0.0.0 and a DoH NXDOMAIN agree: no address.
        let e = dns_report(NAME, system(&["0.0.0.0"]), Some((&u, &nx)), None).unwrap_err();
        assert_eq!(
            e.to_string(),
            "blocked.example: no usable address from the system resolver (0.0.0.0) nor from \
             DoH dns.example (no such name)"
        );
        let failed = Lookup {
            rcode: None,
            error: Some(failure(
                Kind::ConnectError,
                "no TCP connection to 10.0.2.7:443",
            )),
            ..answer(0, &[])
        };
        let e = dns_report(NAME, system(&[]), Some((&u, &failed)), None).unwrap_err();
        assert!(
            e.to_string().ends_with(
                "(no address) nor from DoH dns.example (failed (connect_error: no TCP connection to 10.0.2.7:443))"
            ),
            "{e}"
        );
    }

    #[test]
    fn the_conclusion_names_a_dns_block() {
        let mut dns = Dns::default();
        assert_eq!(dns_block(&dns), None);
        for (verdict, block) in [
            ("agree", None),
            ("cdn", None),
            ("differs", None),
            ("unknown", None),
            (
                "filtered",
                Some(
                    "the system resolver withholds the name (a filtering resolver or a DNS block)",
                ),
            ),
            (
                "suspected",
                Some("DNS poisoning suspected (class dns_mismatch)"),
            ),
        ] {
            dns.verdict = Some(verdict);
            assert_eq!(dns_block(&dns), block, "{verdict}");
        }
    }

    // ------------------------------------------------------------------
    // The TLS check, against a loopback server

    fn fixture(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name)
    }

    /// A TLS server on loopback with the test certificate (for
    /// blocked.example and allowed.example): each connection's handshake,
    /// then reading until the client closes. Returns the port.
    fn tls_server() -> u16 {
        let certs = CertificateDer::pem_file_iter(fixture("server.pem"))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_file(fixture("server.key")).unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .unwrap(),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for c in listener.incoming() {
                let Ok(mut c) = c else { continue };
                let config = config.clone();
                std::thread::spawn(move || {
                    let _ = c.set_read_timeout(Some(Duration::from_secs(10)));
                    let Ok(mut conn) = ServerConnection::new(config) else {
                        return;
                    };
                    while conn.is_handshaking() {
                        if conn.complete_io(&mut c).is_err() {
                            return;
                        }
                    }
                    let _ = io::copy(&mut rustls::Stream::new(&mut conn, &mut c), &mut io::sink());
                });
            }
        });
        port
    }

    /// A port on loopback nothing listens on.
    fn refused_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    /// A setup for `name` on `port` that trusts the test CA.
    fn setup(name: &str, port: u16, proto: Proto) -> Setup {
        let wait = Duration::from_secs(5);
        Setup {
            target: Target {
                name: name.to_owned(),
                ip: IpAddr::from([0, 0, 0, 0]),
                port,
                proto,
                path: "/".to_owned(),
            },
            control: "allowed.example".to_owned(),
            client: Client::new(&[fixture("ca.pem")]).unwrap(),
            limits: Limits {
                connect: wait,
                answer: wait,
                stall: wait,
                signs: BlockSigns::default(),
                via: None,
                socket: SocketOptions::default(),
            },
            available: Vec::new(),
            gap: Duration::ZERO,
            recheck: Duration::ZERO,
            residual_max: Duration::ZERO,
            ipv6: None,
            other: None,
            dns: Dns::default(),
            dns_text: String::new(),
            label: None,
            dns_via: None,
            dns_socket: SocketOptions::default(),
        }
    }

    const LOOPBACK: [u8; 4] = [127, 0, 0, 1];

    /// Settle the system resolver's 127.0.0.1 against DoH's 127.0.0.2
    /// (disjoint, both special-purpose: rule 7's check decides).
    async fn settle(name: &str, port: u16, proto: Proto) -> (Setup, Vec<IpAddr>) {
        settle_against(name, port, proto, "127.0.0.2").await
    }

    /// Settle the system resolver's 127.0.0.1 against `doh`.
    async fn settle_against(
        name: &str,
        port: u16,
        proto: Proto,
        doh: &str,
    ) -> (Setup, Vec<IpAddr>) {
        let mut s = setup(name, port, proto);
        let u = upstream();
        let lookup = answer(0, &[doh]);
        let used = s
            .settle(
                Given::System(Ok(vec![IpAddr::from(LOOPBACK)])),
                Some((&u, &lookup)),
            )
            .await
            .unwrap();
        (s, used)
    }

    #[tokio::test]
    async fn a_valid_certificate_is_a_cdn() {
        let (s, used) = settle(NAME, tls_server(), Proto::Tls).await;
        assert_eq!(s.dns.verdict, Some("cdn"), "{:?}", s.dns);
        assert_eq!(s.dns.check, Some("valid_certificate"));
        assert_eq!(
            (s.dns.source, used),
            ("system", vec![IpAddr::from(LOOPBACK)])
        );
        assert!(
            s.dns_text.ends_with("(a CDN, not poisoning)"),
            "{}",
            s.dns_text
        );
    }

    #[tokio::test]
    async fn a_certificate_for_other_names_is_suspected() {
        let (s, used) = settle("other.example", tls_server(), Proto::Tls).await;
        assert_eq!(s.dns.verdict, Some("suspected"), "{:?}", s.dns);
        assert_eq!(s.dns.check, Some("bad_certificate"));
        assert_eq!((s.dns.source, used), ("lookup", ips(&["127.0.0.2"])));
        assert_eq!(s.dns.system, Some(vec!["127.0.0.1".to_owned()]));
    }

    #[tokio::test]
    async fn no_handshake_cannot_tell() {
        let (s, used) = settle(NAME, refused_port(), Proto::Tls).await;
        assert_eq!(s.dns.verdict, Some("differs"), "{:?}", s.dns);
        assert_eq!(s.dns.check, Some("no_handshake"));
        assert_eq!(
            (s.dns.source, used),
            ("system", vec![IpAddr::from(LOOPBACK)])
        );
    }

    /// Loopback against a public DoH address (rule 6): the check is made
    /// on loopback, nothing connects to the public address.
    #[tokio::test]
    async fn a_local_address_that_serves_the_name_is_kept() {
        let (s, used) = settle_against(NAME, tls_server(), Proto::Tls, "1.1.1.1").await;
        assert_eq!(s.dns.verdict, Some("cdn"), "{:?}", s.dns);
        assert_eq!(s.dns.check, Some("valid_certificate"));
        assert_eq!(
            (s.dns.source, used),
            ("system", vec![IpAddr::from(LOOPBACK)])
        );
        assert!(
            s.dns_text.ends_with("(a local rewrite, not poisoning)"),
            "{}",
            s.dns_text
        );
    }

    #[tokio::test]
    async fn a_local_address_that_does_not_serve_the_name_is_suspected() {
        let (s, used) = settle_against("other.example", tls_server(), Proto::Tls, "1.1.1.1").await;
        assert_eq!(s.dns.verdict, Some("suspected"), "{:?}", s.dns);
        assert_eq!(s.dns.check, Some("bad_certificate"));
        assert_eq!((s.dns.source, used), ("lookup", ips(&["1.1.1.1"])));
        // Nothing answers TLS there: a blackhole, suspect too.
        let (s, _) = settle_against(NAME, refused_port(), Proto::Tls, "1.1.1.1").await;
        assert_eq!(s.dns.verdict, Some("suspected"), "{:?}", s.dns);
        assert_eq!(s.dns.check, Some("no_handshake"));
    }

    #[tokio::test]
    async fn plain_http_is_not_checked() {
        // A TLS server on the port: a handshake would work, but none is made.
        let (s, _) = settle(NAME, tls_server(), Proto::Http).await;
        assert_eq!(s.dns.verdict, Some("differs"), "{:?}", s.dns);
        assert_eq!(s.dns.check, None);
    }

    #[tokio::test]
    async fn no_check_when_the_answers_settle_it() {
        // Filtered: no system address. Nothing listens; a check would fail.
        let mut s = setup(NAME, refused_port(), Proto::Tls);
        let u = upstream();
        let lookup = answer(0, &["127.0.0.2"]);
        let used = s.settle(system_error(), Some((&u, &lookup))).await.unwrap();
        assert_eq!(s.dns.verdict, Some("filtered"), "{:?}", s.dns);
        assert_eq!(s.dns.check, None);
        assert_eq!(used, ips(&["127.0.0.2"]));
        assert!(s.dns_text.starts_with("no address (system resolver); DoH dns.example: 127.0.0.2; the system resolver withholds"), "{}", s.dns_text);
    }

    #[tokio::test]
    async fn the_handshake_alone() {
        let port = tls_server();
        let s = setup(NAME, port, Proto::Tls);
        let target = Target {
            ip: IpAddr::from(LOOPBACK),
            ..s.target.clone()
        };
        assert!(
            s.client
                .handshake(&target, &s.limits)
                .await
                .unwrap()
                .is_none()
        );
        // Without the test CA: the system's roots do not know it.
        let client = Client::new(&[]).unwrap();
        let r = client.handshake(&target, &s.limits).await.unwrap();
        assert!(matches!(r, Some(Fetch::Certificate(_))), "{r:?}");
        let refused = Target {
            port: refused_port(),
            ..target.clone()
        };
        let r = s.client.handshake(&refused, &s.limits).await.unwrap();
        assert!(
            matches!(r, Some(Fetch::Refused(Event::ConnectError))),
            "{r:?}"
        );
        let http = Target {
            proto: Proto::Http,
            ..target
        };
        assert!(s.client.handshake(&http, &s.limits).await.is_err());
    }
}
