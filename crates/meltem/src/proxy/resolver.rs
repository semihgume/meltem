//! The proxy's resolver with DNS over HTTPS or DNS over TLS (`[dns]`,
//! `--dns-upstream`): a destination name is looked up through the upstreams
//! ([`lookup::lookup`]) and its answer kept in [`meltem_dns::cache::Cache`].
//! A lookup that fails, or says the name has no address, ends the client's
//! connection; the system resolver is asked only with `dns.fallback =
//! "system"`, only when no server answered, and what it says is never kept
//! as an answer. A failure is remembered for [`FAILURE_KEPT`].
//!
//! Failover: the upstreams at each of their addresses are the candidates,
//! in order (every address of the first upstream, then the second's),
//! whatever their transport. A
//! lookup asks them one after the other until one gives a DNS answer ("no
//! such name" and "no address" are answers); one that gave none is set
//! aside for a while ([`meltem_dns::health`]). The whole lookup takes at
//! most `engine.attempt_budget.total`; a candidate that is not the last to
//! ask gets at most half of what is left ([`meltem_dns::health::share`]),
//! and [`FAILOVER_CONNECT`] for its TCP connection.
//!
//! Connections stay open for the next lookup ([`crate::pool`]).
//!
//! Merging: lookups of one name (as the answer cache keys it) in flight are
//! one lookup. It runs as a task of its own, so it ends as it would have
//! when the connection that started it ends first; every connection that
//! asked for the name waits for its result.
//!
//! The connections to the upstreams are not client connections: they make
//! no result line, take no slot of `max_connections` or `max_per_source`,
//! and do not pass the destination ACL (the upstreams are the operator's).
//! Their hello goes out as the profile that matches a TLS connection to
//! the candidate says, or with `--strategy`'s fixed strategy, one attempt.
//! Along a profile's chain the plain rate limit holds for the candidate,
//! and what the walk learns goes to the engine's cache under the
//! candidate's key, as for a proxied connection ([`Engine`]).
//!
//! [`Resolver::resolve`] is the one lookup function.

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use meltem_config::{DnsProto, Facts, SocketOptions};
use meltem_dns::cache::{self, Cache, Cached};
use meltem_dns::health::{self, Health};
use meltem_engine::{Attempts, BlockSigns, Budget, Class, Event, Hint, Key};
use meltem_frontend::acl::Cidr;
use meltem_proto::dns::{self, RecordType};
use tokio::sync::watch;
use tokio::time::{Instant, timeout, timeout_at};
use tracing::{debug, info, warn};

use super::{Config, Dns, Selected, Shared, list, names, strategy_name, success};
use crate::fetch::{Client, Limits};
use crate::lookup::{self, Feedback, Kind, Lookup, Route, Upstream};
use crate::pool::Pool;
use crate::tunnel::Tunnel;

/// How long a lookup task may run past its time before it is cut: its
/// waits all end by then (this only bounds a bug).
const GRACE: Duration = Duration::from_secs(1);

/// How long the TCP connection to a candidate may take when there is
/// another to ask: a working path connects within a retransmission of the
/// SYN (1 s).
const FAILOVER_CONNECT: Duration = Duration::from_millis(1500);

/// How long a failed lookup is remembered: a page's many connections, and
/// a browser's retries, then fail at once instead of each waiting for the
/// whole lookup (RFC 9520 asks for at least 1 s).
const FAILURE_KEPT: Duration = Duration::from_secs(5);

/// At most this many failed lookups are remembered.
const FAILURES_MAX: usize = 1024;

/// How long the system resolver may take (`dns.fallback`).
const SYSTEM_WAIT: Duration = Duration::from_secs(5);

/// How a destination name was resolved: the `dns=` of the result line and
/// the outcome log, written only when the resolver is on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Resolution {
    /// An IP address, asked as one or as a name: nothing to resolve (`-`).
    Literal,
    /// `--resolve` (`static`).
    Static,
    /// Not resolved here: the name went to an upstream proxy (`upstream`).
    Upstream,
    /// The answer cache (`cache`).
    Cache,
    /// A lookup over DNS over HTTPS (`doh`) or DNS over TLS (`dot`).
    Lookup(DnsProto),
    /// No encrypted DNS server answered, and the system resolver did
    /// (`system`, only with `dns.fallback = "system"`). `kept`: remembered
    /// from a lookup less than [`FAILURE_KEPT`] ago.
    System { kept: bool },
    /// No address: `doh:KIND` or `dot:KIND`, or `cache:KIND` for an answer
    /// with none that the cache keeps and for a failure that is remembered.
    Failed { source: Source, why: Failed },
}

/// Where a resolution without an address comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Source {
    /// The answer cache (`cache:`); the words that name the servers in the
    /// outcome ([`Resolver::title`]).
    Cache(&'static str),
    /// A lookup (`doh:`, `dot:`): the transport of the server asked last;
    /// for a name not looked up, of the first server.
    Lookup(DnsProto),
}

impl Resolution {
    /// The server said the name has no address.
    pub(super) fn no_address(&self) -> bool {
        matches!(
            self,
            Resolution::Failed {
                why: Failed::NoAddress,
                ..
            }
        )
    }

    /// The connection's outcome when there is no address.
    pub(super) fn outcome(&self) -> Option<String> {
        match self {
            Resolution::Failed { source, why } => Some(why.text(match source {
                Source::Cache(title) => title,
                Source::Lookup(proto) => proto.title(),
            })),
            _ => None,
        }
    }
}

/// What a resolution tells the classifier's DNS row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Signal {
    /// A server answered the lookup (with addresses, "no such name", an
    /// error code, or something that is not DNS over its transport).
    Answered,
    /// No server answered: the last one asked could not be reached, or
    /// TLS with it did not complete.
    Unanswered,
}

impl Resolution {
    /// The classifier's signal: only a lookup that ran gives one (not the
    /// cache, `--resolve`, an address, or a name that cannot be asked).
    pub(super) fn signal(&self) -> Option<Signal> {
        match self {
            Resolution::Lookup(_) => Some(Signal::Answered),
            // What the system resolver says is nothing about the servers.
            Resolution::System { kept: false } => Some(Signal::Unanswered),
            Resolution::Failed {
                source: Source::Lookup(_),
                why,
            } => match why {
                Failed::Lookup(
                    Kind::ConnectError
                    | Kind::Timeout
                    | Kind::Refused
                    | Kind::Certificate
                    | Kind::TlsError,
                    _,
                ) => Some(Signal::Unanswered),
                // This machine has no route: nothing about the servers.
                Failed::Lookup(Kind::NoRoute, _) => None,
                Failed::Lookup(..) | Failed::NoAddress | Failed::Rcode(_) => Some(Signal::Answered),
                Failed::BadName | Failed::Internal => None,
            },
            _ => None,
        }
    }
}

impl fmt::Display for Resolution {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Resolution::Literal => f.write_str("-"),
            Resolution::Static => f.write_str("static"),
            Resolution::Upstream => f.write_str("upstream"),
            Resolution::Cache => f.write_str("cache"),
            Resolution::Lookup(proto) => f.write_str(proto.name()),
            Resolution::System { .. } => f.write_str("system"),
            Resolution::Failed {
                source: Source::Cache(_),
                why,
            } => write!(f, "cache:{}", why.kind()),
            Resolution::Failed {
                source: Source::Lookup(proto),
                why,
            } => write!(f, "{}:{}", proto.name(), why.kind()),
        }
    }
}

/// Why a name has no address over encrypted DNS. The text is the
/// connection's outcome: it never holds the name (that is in `target`,
/// redacted at info level).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Failed {
    /// The lookup failed: the kind of its failure ([`Kind`]) and the
    /// detail.
    Lookup(Kind, String),
    /// The server says the name does not exist, or has no address of
    /// either type.
    NoAddress,
    /// The server answered with an error code (RCODE), such as 2 (server
    /// failure).
    Rcode(u8),
    /// Not a name a DNS query can carry.
    BadName,
    /// A fault of meltem or of this machine (the detail is in the debug
    /// log).
    Internal,
}

impl Failed {
    /// The closed-set kind of the `dns=` field.
    fn kind(&self) -> String {
        match self {
            Failed::Lookup(kind, _) => kind.name().to_owned(),
            Failed::NoAddress => "no_address".to_owned(),
            Failed::Rcode(r) => format!("rcode({r})"),
            Failed::BadName => "bad_name".to_owned(),
            Failed::Internal => "error".to_owned(),
        }
    }

    /// The outcome, the servers named as `over` says (`DNS over HTTPS`).
    fn text(&self, over: &str) -> String {
        const NAME: &str = "cannot resolve the destination name";
        match self {
            Failed::Lookup(kind, detail) => {
                format!("{NAME} over {over}: {}: {detail}", kind.name())
            }
            Failed::NoAddress => format!("{NAME}: the {over} server has no address for it"),
            Failed::Rcode(r) => format!(
                "{NAME}: the {over} server answered {} (rcode {r})",
                lookup::rcode_name(*r)
            ),
            Failed::BadName => format!("{NAME}: it is not a name DNS can look up"),
            Failed::Internal => {
                format!("{NAME} over {over}: an internal error (see the debug log)")
            }
        }
    }
}

/// What a lookup found: the addresses (A, then AAAA) and the TTL the cache
/// keeps them for, or why there are none.
type Found = Result<(Vec<IpAddr>, Option<u32>), Failed>;

/// What a lookup found. An answer of which one query
/// failed keeps its addresses for the cache's shortest time (a TTL of 0):
/// the other query may have more. With no address, the failed query may
/// have had some: that is a failure, not "no address".
fn found(lookup: &Lookup) -> Found {
    if let Some(f) = &lookup.error {
        return Err(Failed::Lookup(f.kind, f.detail.clone()));
    }
    match (&lookup.partial, lookup.addresses.is_empty()) {
        (None, false) => Ok((lookup.addresses.clone(), lookup.ttl)),
        (Some(_), false) => Ok((lookup.addresses.clone(), Some(0))),
        (Some((_, f)), true) => Err(Failed::Lookup(f.kind, f.detail.clone())),
        (None, true) => Err(match lookup.rcode {
            Some(0 | 3) => Failed::NoAddress,
            Some(r) => Failed::Rcode(r),
            // Both queries failed: `error` is set (above).
            None => Failed::Internal,
        }),
    }
}

/// What the answer cache keeps of a lookup: addresses by their TTL, "no
/// address" (for its own fixed time); never a failure.
fn stored(found: &Found) -> Option<(Cached, Option<u32>)> {
    match found {
        Ok((ips, ttl)) => Some((Cached::Addresses(ips.clone()), *ttl)),
        Err(Failed::NoAddress) => Some((Cached::NoAddress, None)),
        Err(_) => None,
    }
}

/// What a resolution gives: how the name was resolved, and its addresses
/// (A, then AAAA; empty when there is none).
type Looked = (Resolution, Vec<IpAddr>);

/// One server a lookup can ask: an upstream at one of its addresses.
#[derive(Debug)]
struct Candidate {
    /// How the log lines name it: the upstream's label, with `@ADDRESS`
    /// when the upstream has more than one.
    name: String,
    upstream: Upstream,
}

/// A lookup in flight: the connection that started it, and where its
/// result comes (`None` until it ends).
#[derive(Clone)]
struct Flight {
    conn: u64,
    result: watch::Receiver<Option<Looked>>,
}

/// The resolver over DNS over HTTPS or TLS, built once at start.
pub(super) struct Resolver {
    /// In the order they are asked; at least one.
    candidates: Vec<Candidate>,
    /// How the outcomes name the servers: by their transport, or
    /// `encrypted DNS` when there are both.
    title: &'static str,
    /// Connections kept open between lookups.
    pool: Arc<Pool>,
    /// Trust roots: the system's and `dns.cacert`.
    client: Client,
    limits: Limits,
    /// A whole lookup's time: `engine.attempt_budget.total`.
    total: Duration,
    answers: Mutex<Cache>,
    /// Which candidates are set aside, by their index.
    health: Mutex<Health>,
    /// The lookups in flight, by the answer cache's key of the name. An
    /// entry leaves when its lookup ends, however it ends ([`InFlight`]).
    flights: Mutex<HashMap<String, Flight>>,
    /// The lookups that failed less than [`FAILURE_KEPT`] ago, by the same
    /// key.
    failures: Mutex<HashMap<String, (Instant, Looked)>>,
    /// Ask for a name's IPv6 addresses too (`dns.ipv6`, `--no-ipv6`).
    ipv6: bool,
    /// `dns.fallback = "system"`, and what is no answer of it.
    fallback: bool,
    bogus_ips: Vec<Cidr>,
}

impl Resolver {
    /// The TLS client with the system's trust roots and `dns.cacerts`: a
    /// file that cannot be read stops the start. Logs the setup (a line per
    /// candidate, in order), and warns for each upstream no profile
    /// matches.
    pub(super) fn new(dns: &Dns, config: &Config) -> Result<Resolver> {
        let protos = dns.upstreams.iter().flat_map(|u| &u.addresses);
        let title = title(protos.map(|a| a.proto));
        let client = Client::new(&dns.cacerts)
            .with_context(|| format!("{title}: the trust roots for the server's certificate"))?;
        let mut candidates = Vec::new();
        for u in &dns.upstreams {
            // The addresses no profile takes: `--strategy` takes every
            // connection, so this is a profile file in which none does.
            let mut plain = Vec::new();
            for a in &u.addresses {
                let selected = config.select(&lookup::facts(a));
                let tunnels = tunnels(a, config);
                info!(
                    "dns: {} via upstream {} ({} port {}, bootstrap {}), {}",
                    a.proto.title(),
                    u.label,
                    a.name,
                    a.port,
                    a.ip,
                    match tunnels {
                        [] => route_text(selected),
                        t => {
                            let names: Vec<&str> = t.iter().map(|t| t.name.as_str()).collect();
                            format!("through upstream proxy {}", names.join(","))
                        }
                    }
                );
                if tunnels.is_empty() && selected.profile.is_none() && selected.chain.is_empty() {
                    plain.push(a.ip.to_string());
                }
                candidates.push(Candidate {
                    name: if u.addresses.len() > 1 {
                        at(&u.label, a.ip)
                    } else {
                        u.label.clone()
                    },
                    upstream: a.clone(),
                });
            }
            // An upstream's addresses share its transport and port. DNS over
            // TLS goes to a port a profile for 443 does not take: the
            // warning names it.
            let Some(first) = u.addresses.first() else {
                continue;
            };
            let title = first.proto.title();
            let on = match first.proto {
                DnsProto::Doh => String::new(),
                DnsProto::Dot => format!(" on port {}", first.port),
            };
            if plain.len() == u.addresses.len() {
                warn!(
                    "dns: no profile matches a TLS connection to upstream {}{on}, so its {title} connections are sent plain, without a strategy",
                    u.label
                );
            } else if !plain.is_empty() {
                warn!(
                    "dns: no profile matches a TLS connection to upstream {} at {}{on}, so its {title} connections there are sent plain, without a strategy",
                    u.label,
                    plain.join(", ")
                );
            }
        }
        if candidates.is_empty() {
            bail!("{title}: no server (bug)");
        }
        Ok(Resolver {
            health: Mutex::new(Health::new(candidates.len())),
            candidates,
            title,
            pool: Arc::default(),
            client,
            limits: Limits {
                connect: config.connect_timeout,
                answer: config.engine.no_response,
                // After the first answer, no byte for as long is a stall.
                stall: config.engine.no_response,
                // TLS only: no HTTP block page to look for.
                signs: BlockSigns::default(),
                via: None,
                socket: SocketOptions::default(),
            },
            total: config.engine.budget.total,
            answers: Mutex::new(Cache::with_limits(dns.cache)),
            flights: Mutex::new(HashMap::new()),
            failures: Mutex::new(HashMap::new()),
            ipv6: config.ipv6,
            fallback: dns.fallback,
            bogus_ips: dns.bogus_ips.clone(),
        })
    }

    /// The answer cache, also if a holder panicked (it stays consistent).
    /// Forget the answers and the failures; how many answers there were.
    pub(super) fn clear(&self) -> usize {
        self.failures().clear();
        self.answers().clear()
    }

    /// How many answers are kept.
    pub(super) fn kept(&self) -> usize {
        self.answers().len()
    }

    /// The servers in the order of the configuration, each with how long it
    /// is still set aside for.
    pub(super) fn servers(&self) -> Vec<(String, Option<Duration>)> {
        let health = self.health();
        self.candidates
            .iter()
            .enumerate()
            .map(|(i, c)| (c.name.clone(), health.left(i, now())))
            .collect()
    }

    fn answers(&self) -> MutexGuard<'_, Cache> {
        self.answers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The candidates' health, also if a holder panicked.
    fn health(&self) -> MutexGuard<'_, Health> {
        self.health.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The lookups in flight, also if a holder panicked.
    fn flights(&self) -> MutexGuard<'_, HashMap<String, Flight>> {
        self.flights.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The failed lookups, also if a holder panicked.
    fn failures(&self) -> MutexGuard<'_, HashMap<String, (Instant, Looked)>> {
        self.failures.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What the answer cache holds for `name`, or how its lookup failed a
    /// moment ago, as a resolution.
    fn cached(&self, name: &str) -> Option<Looked> {
        let hit = self.answers().get(name, now());
        match hit {
            Some(Cached::Addresses(ips)) => Some((Resolution::Cache, ips)),
            Some(Cached::NoAddress) => Some(failed(Source::Cache(self.title), Failed::NoAddress)),
            None => {
                let failures = self.failures();
                let (at, looked) = failures.get(&cache::normalise(name))?;
                (at.elapsed() < FAILURE_KEPT).then(|| looked.clone())
            }
        }
    }

    /// Remember for [`FAILURE_KEPT`] how the lookup of `name` failed, if it
    /// did for a reason that holds for the next one too.
    fn remember(&self, name: &str, looked: &Looked) {
        let kept = match &looked.0 {
            Resolution::System { .. } => (Resolution::System { kept: true }, looked.1.clone()),
            Resolution::Failed {
                why: why @ (Failed::Lookup(..) | Failed::Rcode(_)),
                ..
            } if !matches!(why, Failed::Lookup(Kind::NoRoute, _)) => {
                failed(Source::Cache(self.title), why.clone())
            }
            _ => return,
        };
        let mut failures = self.failures();
        failures.retain(|_, (at, _)| at.elapsed() < FAILURE_KEPT);
        if failures.len() < FAILURES_MAX {
            failures.insert(cache::normalise(name), (Instant::now(), kept));
        }
    }

    /// The system resolver's addresses for `name` (`dns.fallback`), without
    /// those of `dns.bogus_ips`; `None` when none is left.
    async fn ask_system(&self, name: &str) -> Option<Vec<IpAddr>> {
        let found = timeout(SYSTEM_WAIT, tokio::net::lookup_host((name, 0))).await;
        let mut ips = Vec::new();
        for addr in found.ok()?.ok()? {
            let ip = addr.ip().to_canonical();
            let bogus = ip.is_unspecified() || self.bogus_ips.iter().any(|b| b.contains(ip));
            if !bogus && !ips.contains(&ip) {
                ips.push(ip);
            }
        }
        (!ips.is_empty()).then_some(ips)
    }

    /// The source of a failure without a lookup: the first server's
    /// transport.
    fn first(&self) -> Source {
        Source::Lookup(
            self.candidates
                .first()
                .map_or(DnsProto::Doh, |c| c.upstream.proto),
        )
    }

    /// The addresses of `name` (A, then AAAA; empty when there is none)
    /// and how they were found. A lookup of the name in flight is waited
    /// for, else one is started as a task of its own ([`start`]).
    /// Locks are held only between awaits.
    pub(super) async fn resolve(
        &self,
        name: &str,
        config: &Arc<Config>,
        shared: &Arc<Shared>,
        conn: u64,
    ) -> Looked {
        // An address given as a name: the system resolver takes it as one.
        if let Ok(ip) = name.parse::<IpAddr>() {
            return (Resolution::Literal, vec![ip]);
        }
        if dns::query(0, name, RecordType::A).is_err() {
            return failed(self.first(), Failed::BadName);
        }
        if let Some(hit) = self.cached(name) {
            return hit;
        }
        let started = Instant::now();
        let key = cache::normalise(name);
        let (flight, joined) = {
            let mut flights = self.flights();
            match flights.get(&key) {
                Some(f) => (f.clone(), true),
                None => {
                    // A lookup that ended since the cache was asked put its
                    // answer there before it left the map.
                    if let Some(hit) = self.cached(name) {
                        return hit;
                    }
                    let (tx, rx) = watch::channel(None);
                    let flight = Flight { conn, result: rx };
                    flights.insert(key.clone(), flight.clone());
                    start(key, name, tx, config, shared, conn);
                    (flight, false)
                }
            }
        };
        let Flight {
            conn: by,
            result: mut rx,
        } = flight;
        // The value, out of the channel's lock at once.
        let looked = match rx.wait_for(Option::is_some).await {
            Ok(value) => value.clone(),
            Err(_) => None,
        };
        let looked = looked.unwrap_or_else(|| {
            // The task ended without a result: a panic.
            debug!(conn, started_by = by, "dns lookup ended without a result");
            failed(self.first(), Failed::Internal)
        });
        if joined {
            debug!(
                conn,
                started_by = by,
                dns = %looked.0,
                ms = ms(started),
                "dns joined lookup"
            );
        }
        looked
    }

    /// Look `name` up: the candidates in order, until one gives a DNS
    /// answer, within `engine.attempt_budget.total`; then, with
    /// `dns.fallback`, the system resolver, if no candidate answered at
    /// all. Keeps the answer in the cache, the candidates' health, and logs
    /// the lookup. A failure is told as the last candidate that answered
    /// (with an error code, or something that is no DNS answer) had it,
    /// else as the last one asked that this machine has a route to: that one
    /// server cannot be reached from here says nothing about the others.
    async fn look_up(&self, name: &str, config: &Config, shared: &Shared, conn: u64) -> Looked {
        let started = Instant::now();
        let deadline = started + self.total;
        let order = self.health().order(now());
        // The candidates asked: the index, the lookup and what it found.
        let mut asked: Vec<(usize, Option<Lookup>, Found)> = Vec::new();
        for (n, &i) in order.iter().enumerate() {
            let Some(c) = self.candidates.get(i) else {
                continue;
            };
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() && !asked.is_empty() {
                break;
            }
            let last = n + 1 == order.len();
            let asked_at = Instant::now();
            let looked = self
                .lookup(c, name, config, shared, health::share(left, last), last)
                .await;
            let result = match &looked {
                Ok(lookup) => found(lookup),
                Err(e) => {
                    debug!(conn, ms = ms(started), error = %format!("{e:#}"), "dns lookup failed");
                    Err(Failed::Internal)
                }
            };
            let class = if tunnels(&c.upstream, config).is_empty() {
                reached(c, &result, shared)
            } else {
                None
            };
            self.note(i, &result, class);
            shared
                .process
                .stats()
                .lookup(&c.name, answered(&result), asked_at.elapsed());
            let next = moves_on(&result);
            asked.push((i, looked.ok(), result));
            if !next {
                break;
            }
        }
        let results: Vec<&Found> = asked.iter().map(|(_, _, found)| found).collect();
        let Some(told) = tells(&results) else {
            return failed(self.first(), Failed::Internal);
        };
        let (i, lookup, result) = asked.remove(told);
        // The others, `name:kind`.
        let others: Vec<String> = asked
            .iter()
            .filter_map(|(i, _, found)| {
                let why = found.as_ref().err()?;
                Some(format!("{}:{}", self.candidates.get(*i)?.name, why.kind()))
            })
            .collect();
        if let Some((entry, ttl)) = stored(&result) {
            self.answers().put(name, entry, ttl, now());
        }
        let proto = self
            .candidates
            .get(i)
            .map_or(DnsProto::Doh, |c| c.upstream.proto);
        let mut looked = match result {
            Ok((ips, _)) => (Resolution::Lookup(proto), ips),
            Err(why) => failed(Source::Lookup(proto), why),
        };
        if let Some(lookup) = &lookup {
            self.log(conn, &looked.0, lookup, ms(started), i, &others);
        }
        if self.fallback && looked.0.signal() == Some(Signal::Unanswered) {
            let asked = Instant::now();
            let ips = self.ask_system(name).await;
            debug!(
                conn,
                addresses = ips.as_ref().map_or(0, Vec::len),
                ms = ms(asked),
                "dns lookup with the system resolver"
            );
            if let Some(ips) = ips {
                looked = (Resolution::System { kept: false }, ips);
            }
        }
        self.remember(name, &looked);
        looked
    }

    /// What candidate `i` found tells of its health: an answer clears a
    /// failure, anything but an answer sets it aside (a fault of meltem
    /// says nothing of the server). Warns, at most once per cooldown,
    /// when a candidate is set aside where there are others, and when its
    /// certificate does not verify; tells when one set aside answers again.
    /// `class`: what the classifier made of a connect that failed.
    fn note(&self, i: usize, result: &Found, class: Option<Class>) {
        let Some(c) = self.candidates.get(i) else {
            return;
        };
        let several = self.candidates.len() > 1;
        match result {
            Ok(_) | Err(Failed::NoAddress) => {
                if self.health().answered(i) && several {
                    info!("dns: upstream {} answers again", c.name);
                }
            }
            Err(Failed::Lookup(Kind::NoRoute, _)) => {}
            Err(why @ (Failed::Lookup(..) | Failed::Rcode(_))) => {
                let aside = self.health().failed(i, now());
                if !aside.warn {
                    return;
                }
                let cooldown = meltem_config::format_duration(aside.cooldown);
                match why {
                    Failed::Lookup(Kind::Certificate, detail) if several => warn!(
                        "dns: upstream {} failed (certificate: {}), set aside for {cooldown}: a certificate that does not verify may mean the connection is intercepted",
                        c.name,
                        printable(detail)
                    ),
                    Failed::Lookup(Kind::Certificate, detail) => warn!(
                        "dns: upstream {} failed (certificate: {}): a certificate that does not verify may mean the connection is intercepted",
                        c.name,
                        printable(detail)
                    ),
                    _ if several => warn!(
                        "dns: upstream {} failed ({}{}), set aside for {cooldown}",
                        c.name,
                        why.kind(),
                        class.map(|c| format!(", class={c}")).unwrap_or_default()
                    ),
                    _ => {
                        if let Some(class) = class {
                            warn!(
                                "dns: upstream {} failed ({}, class={class})",
                                c.name,
                                why.kind()
                            );
                        }
                    }
                }
            }
            Err(Failed::Internal | Failed::BadName) => {}
        }
    }

    /// The lookup at debug level: how it ended, the strategy candidate `i`
    /// answered the A query's hello with and the A query's attempts, or
    /// that it went over an open connection (`reused`); with more than one
    /// candidate, which one that was and the others that were asked with
    /// how they failed. Not the name: the `names` line of the connection
    /// has it.
    fn log(
        &self,
        conn: u64,
        how: &Resolution,
        lookup: &Lookup,
        ms: u64,
        i: usize,
        others: &[String],
    ) {
        let reused = lookup.reused.then_some(true);
        let strategy = lookup.strategy.as_deref().unwrap_or("none");
        let attempts = list(&lookup.attempts);
        match self.candidates.get(i) {
            Some(c) if self.candidates.len() > 1 => debug!(
                conn,
                dns = %how,
                upstream = %c.name,
                failed = %list(others),
                strategy = %strategy,
                attempts = %attempts,
                reused,
                ms,
                "dns lookup"
            ),
            _ => debug!(
                conn,
                dns = %how,
                strategy = %strategy,
                attempts = %attempts,
                reused,
                ms,
                "dns lookup"
            ),
        }
    }

    /// One candidate's lookup of `name` in `time`, its hello sent as the
    /// selection for the candidate says: a profile's chain with the
    /// engine's cache and plain rate limit; `--strategy`'s fixed strategy,
    /// one attempt; or plain. `last`: there is no other to ask.
    async fn lookup(
        &self,
        c: &Candidate,
        name: &str,
        config: &Config,
        shared: &Shared,
        time: Duration,
        last: bool,
    ) -> Result<Lookup> {
        let upstream = &c.upstream;
        let mut limits = self.limits.clone();
        if !last {
            limits.connect = limits.connect.min(FAILOVER_CONNECT);
        }
        let selected = config.select(&lookup::facts(upstream));
        let deadline = Some(Instant::now().into_std() + time);
        // The walk cuts its waits to what is left of this.
        let budget = Budget {
            total: config.engine.budget.total.min(time),
            ..config.engine.budget
        };
        // A profile that goes through an upstream proxy takes this
        // connection too: no strategy, and the next proxy when there is no
        // connection through one.
        let tunnels = tunnels(upstream, config);
        if !tunnels.is_empty() {
            let route = Route {
                chain: &[],
                budget,
                hint: Hint::default(),
                deadline,
                feedback: None,
                pool: Some(&self.pool),
                aaaa: self.ipv6,
            };
            let names: Vec<&str> = tunnels.iter().map(|t| t.name.as_str()).collect();
            let order = shared.streaks().order(&names, now());
            let mut looked = None;
            for tunnel in order.iter().filter_map(|&i| tunnels.get(i)) {
                limits.via = Some(tunnel.clone());
                let lookup = lookup::lookup(&self.client, upstream, name, &limits, &route).await?;
                let next = matches!(&lookup.error, Some(f) if f.kind == Kind::ConnectError);
                looked = Some(lookup);
                if !next {
                    break;
                }
            }
            return looked.context("no upstream proxy (bug)");
        }
        limits.socket = selected.socket;
        if !selected.engine || selected.chain.is_empty() {
            let route = Route {
                chain: fixed(selected),
                budget: Budget {
                    attempts: 1,
                    ..budget
                },
                hint: Hint::default(),
                deadline,
                feedback: None,
                pool: Some(&self.pool),
                aaaa: self.ipv6,
            };
            return lookup::lookup(&self.client, upstream, name, &limits, &route).await;
        }
        let engine = Engine {
            shared,
            key: key(upstream),
            names: names(selected),
        };
        let hint = shared.cache().hint(&engine.key, &engine.names, now());
        let route = Route {
            chain: &selected.chain,
            budget,
            hint,
            deadline,
            feedback: Some(&engine),
            pool: Some(&self.pool),
            aaaa: self.ipv6,
        };
        lookup::lookup(&self.client, upstream, name, &limits, &route).await
    }
}

/// The upstream proxies the connection to a DNS server goes through: those
/// of the profile that takes it, as for a client's connection. Empty: a
/// direct connection.
fn tunnels<'a>(upstream: &Upstream, config: &'a Config) -> &'a [Tunnel] {
    let asked = Facts {
        proto: None,
        ..lookup::facts(upstream)
    };
    config
        .route_for(&asked)
        .map_or(&[], |route| &route.upstream[..])
}

/// Tell the classifier whether the server could be reached: a connect that
/// failed is a signal for its address as for any other, under the server's
/// name. The class, if that makes one.
fn reached(c: &Candidate, result: &Found, shared: &Shared) -> Option<Class> {
    let u = &c.upstream;
    match result {
        Err(Failed::Lookup(Kind::ConnectError, _)) => {
            shared
                .classifier()
                .connect_error(u.ip, u.port, Some(&u.name), now())
        }
        // No route, no time left, a fault: nothing about the address.
        Err(
            Failed::Lookup(Kind::NoRoute | Kind::Timeout, _) | Failed::Internal | Failed::BadName,
        ) => None,
        _ => {
            shared.classifier().reachable(u.ip, now());
            None
        }
    }
}

/// Whether the server answered a lookup that found `result`, if only with
/// an error.
fn answered(result: &Found) -> bool {
    match result {
        Ok(_) => true,
        Err(why) => {
            let how = Resolution::Failed {
                source: Source::Lookup(DnsProto::Doh),
                why: why.clone(),
            };
            how.signal() == Some(Signal::Answered)
        }
    }
}

/// Start the lookup of `name` as a task of its own, so that it ends as it
/// would have when the connection that started it ends first, cut at its
/// time and [`GRACE`]. Its result goes to `tx`; then its entry `key`
/// leaves the map of lookups in flight, also when it panics or is
/// cancelled (at shutdown).
fn start(
    key: String,
    name: &str,
    tx: watch::Sender<Option<Looked>>,
    config: &Arc<Config>,
    shared: &Arc<Shared>,
    conn: u64,
) {
    let config = Arc::clone(config);
    let shared = Arc::clone(shared);
    let name = name.to_owned();
    tokio::spawn(async move {
        let _entry = InFlight {
            shared: &shared,
            key,
        };
        let Some(resolver) = shared.resolver.as_ref() else {
            return;
        };
        let system = if resolver.fallback {
            SYSTEM_WAIT
        } else {
            Duration::ZERO
        };
        let cut = Instant::now() + resolver.total + system + GRACE;
        let looked = match timeout_at(cut, resolver.look_up(&name, &config, &shared, conn)).await {
            Ok(looked) => looked,
            Err(_) => {
                debug!(conn, "dns lookup cut at its time (bug)");
                failed(
                    resolver.first(),
                    Failed::Lookup(Kind::Timeout, "the lookup's time ran out".to_owned()),
                )
            }
        };
        tx.send_replace(Some(looked));
    });
}

/// A lookup task's entry in the map of lookups in flight, removed when the
/// task ends, however it ends.
struct InFlight<'a> {
    shared: &'a Shared,
    key: String,
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        if let Some(r) = &self.shared.resolver {
            r.flights().remove(&self.key);
        }
    }
}

/// Whether a lookup asks the next candidate after one found `result`: a
/// DNS answer ("no such name" and "no address" too) is the answer; no
/// answer, or an error code other than NOERROR and NXDOMAIN, is not.
fn moves_on(result: &Found) -> bool {
    matches!(
        result,
        Err(Failed::Lookup(..) | Failed::Rcode(_) | Failed::Internal)
    )
}

/// Which of the candidates asked tells what the lookup found: the last one,
/// if it is the answer; else the last that answered at all; else the last
/// that this machine has a route to, because one it cannot reach says
/// nothing about the others. `None` if none was asked.
fn tells(asked: &[&Found]) -> Option<usize> {
    let last = asked.len().checked_sub(1)?;
    if asked.last().is_some_and(|found| !moves_on(found)) {
        return Some(last);
    }
    let no_route = |found: &&Found| matches!(found, Err(Failed::Lookup(Kind::NoRoute, _)));
    asked
        .iter()
        .rposition(|found| answered(found))
        .or_else(|| asked.iter().rposition(|found| !no_route(found)))
        .or(Some(last))
}

fn failed(source: Source, why: Failed) -> Looked {
    (Resolution::Failed { source, why }, Vec::new())
}

/// How the outcomes name servers of these transports: by the transport
/// they share, else `encrypted DNS`.
fn title(mut protos: impl Iterator<Item = DnsProto>) -> &'static str {
    let Some(first) = protos.next() else {
        return DnsProto::Doh.title();
    };
    if protos.all(|p| p == first) {
        first.title()
    } else {
        "encrypted DNS"
    }
}

/// A failure's detail, safe for a log line: it can hold what a server sent
/// (the names in its certificate). Its start, anything but printable ASCII
/// replaced.
fn printable(detail: &str) -> String {
    detail
        .chars()
        .take(200)
        .map(|c| {
            if c == ' ' || c.is_ascii_graphic() {
                c
            } else {
                '?'
            }
        })
        .collect()
}

/// Milliseconds since `started`.
fn ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// A candidate's name in the log: the upstream's label and the address,
/// an IPv6 one in brackets, as `--dns-upstream` takes it.
fn at(label: &str, ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => format!("{label}@{ip}"),
        IpAddr::V6(ip) => format!("{label}@[{ip}]"),
    }
}

/// The chain of a selection without the engine: `--strategy`'s one
/// strategy, none for `none` or no profile (both queries plain, at once).
fn fixed(selected: &Selected) -> &[super::Entry] {
    match selected.chain.first() {
        Some(e) if !selected.engine && !e.ops.is_empty() => std::slice::from_ref(e),
        _ => &[],
    }
}

/// What the start-up line says of a candidate's connections, in the
/// result line's words.
fn route_text(selected: &Selected) -> String {
    match &selected.profile {
        Some(p) => format!("profile={p}"),
        None if selected.chain.is_empty() => "profile=- strategy=none".to_owned(),
        None => format!("strategy={}", strategy_name(selected.chain.first())),
    }
}

/// The engine's key of a candidate: the name its hello sends (SNI goes
/// without a trailing dot), its address and port, as a proxied connection
/// to it is keyed.
fn key(upstream: &Upstream) -> Key {
    let name = upstream.name.strip_suffix('.').unwrap_or(&upstream.name);
    Key {
        name: Some(name.to_owned()),
        ip: upstream.ip,
        port: upstream.port,
    }
}

/// The engine state of the proxy for a candidate, as `Engine::run` keeps
/// it for a proxied connection: the plain rate limit, the failure counts,
/// what each attempt learned, and the success once a query got its DNS
/// answer. Each call takes a lock and lets it go.
struct Engine<'a> {
    shared: &'a Shared,
    key: Key,
    /// The chain's strategy names.
    names: Vec<&'a str>,
}

fn now() -> std::time::Instant {
    Instant::now().into_std()
}

impl Feedback for Engine<'_> {
    fn plain_may_start(&self) -> bool {
        self.shared
            .plain_limit()
            .try_start(self.key.ip, self.key.port, now())
    }

    fn plain_starts(&self) {
        self.shared
            .plain_limit()
            .start(self.key.ip, self.key.port, now());
    }

    fn recorded(&self, event: Event, attempts: &Attempts) {
        let mut cache = self.shared.cache();
        if matches!(
            event,
            Event::RstBeforeData | Event::NoResponse | Event::HttpBlock(_)
        ) {
            cache.failure(&self.key, now());
        }
        cache.learn(&self.key, &self.names, attempts.learned(), now());
    }

    fn answered(&self, attempts: &Attempts, working: Option<&str>) {
        success(self.shared, &self.key, &self.names, attempts, working);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lookup::Failure;

    fn ips(list: &[&str]) -> Vec<IpAddr> {
        list.iter().map(|a| a.parse().unwrap()).collect()
    }

    fn lookup(rcode: u8, addresses: &[&str], ttl: Option<u32>) -> Lookup {
        Lookup {
            addresses: ips(addresses),
            rcode: Some(rcode),
            error: None,
            partial: None,
            attempts: Vec::new(),
            strategy: None,
            ttl,
            reused: false,
        }
    }

    fn failure(kind: Kind, detail: &str) -> Failure {
        Failure {
            kind,
            detail: detail.to_owned(),
        }
    }

    /// The `dns=` field and what the cache keeps.
    fn field_and_stored(l: &Lookup) -> (String, Option<(Cached, Option<u32>)>) {
        let found = found(l);
        let how = match &found {
            Ok(_) => Resolution::Lookup(DnsProto::Doh),
            Err(why) => Resolution::Failed {
                source: Source::Lookup(DnsProto::Doh),
                why: why.clone(),
            },
        };
        (how.to_string(), stored(&found))
    }

    #[test]
    fn a_server_without_a_route_does_not_speak_for_the_others() {
        let fail = |kind| -> Found { Err(Failed::Lookup(kind, String::new())) };
        let (silent, away) = (fail(Kind::Timeout), fail(Kind::NoRoute));
        let refuses: Found = Err(Failed::Rcode(5));
        let found: Found = Ok((ips(&["10.0.2.2"]), None));
        for (asked, told) in [
            (vec![], None),
            (vec![&away], Some(0)),
            (vec![&away, &away], Some(1)),
            // Nobody answered: so says the one that could be asked, and the
            // system resolver is asked (`dns.fallback`).
            (vec![&silent, &away], Some(0)),
            (vec![&away, &silent], Some(1)),
            (vec![&silent, &silent, &away], Some(1)),
            // An error is an answer.
            (vec![&refuses, &silent, &away], Some(0)),
            (vec![&refuses, &away, &found], Some(2)),
            (vec![&away, &found], Some(1)),
        ] {
            assert_eq!(tells(&asked), told, "{asked:?}");
        }
    }

    #[test]
    fn only_a_lookup_that_ran_is_a_signal_for_the_classifier() {
        let failed = |source, why| Resolution::Failed { source, why };
        let lookup = |why| failed(Source::Lookup(DnsProto::Dot), why);
        assert_eq!(
            Resolution::Lookup(DnsProto::Doh).signal(),
            Some(Signal::Answered)
        );
        // No server reached, or no TLS with it: unanswered.
        for kind in [
            Kind::ConnectError,
            Kind::Timeout,
            Kind::Refused,
            Kind::Certificate,
            Kind::TlsError,
        ] {
            assert_eq!(
                lookup(Failed::Lookup(kind, String::new())).signal(),
                Some(Signal::Unanswered),
                "{kind:?}"
            );
        }
        // A server that spoke, whatever it said: answered.
        for kind in [
            Kind::HttpStatus,
            Kind::BadContentType,
            Kind::Unsupported,
            Kind::BadResponse,
            Kind::BadMessage,
        ] {
            assert_eq!(
                lookup(Failed::Lookup(kind, String::new())).signal(),
                Some(Signal::Answered),
                "{kind:?}"
            );
        }
        assert_eq!(lookup(Failed::NoAddress).signal(), Some(Signal::Answered));
        assert_eq!(lookup(Failed::Rcode(2)).signal(), Some(Signal::Answered));
        // Nothing was asked.
        assert_eq!(lookup(Failed::BadName).signal(), None);
        assert_eq!(lookup(Failed::Internal).signal(), None);
        assert_eq!(
            failed(Source::Cache("DNS over HTTPS"), Failed::NoAddress).signal(),
            None
        );
        for how in [
            Resolution::Literal,
            Resolution::Static,
            Resolution::Upstream,
            Resolution::Cache,
        ] {
            assert_eq!(how.signal(), None, "{how}");
        }
    }

    #[test]
    fn addresses_are_kept_for_their_ttl() {
        let l = lookup(0, &["192.0.2.1", "2001:db8::1"], Some(300));
        assert_eq!(
            found(&l),
            Ok((ips(&["192.0.2.1", "2001:db8::1"]), Some(300)))
        );
        assert_eq!(
            field_and_stored(&l),
            (
                "doh".to_owned(),
                Some((
                    Cached::Addresses(ips(&["192.0.2.1", "2001:db8::1"])),
                    Some(300)
                ))
            )
        );
    }

    #[test]
    fn a_partial_answer_is_kept_for_the_shortest_time() {
        let mut l = lookup(0, &["192.0.2.1"], Some(3600));
        l.partial = Some((RecordType::Aaaa, failure(Kind::Timeout, "x")));
        assert_eq!(found(&l), Ok((ips(&["192.0.2.1"]), Some(0))));
        // No address from the query that answered: the other might have.
        let mut l = lookup(0, &[], None);
        l.partial = Some((RecordType::A, failure(Kind::TlsError, "cut")));
        assert_eq!(field_and_stored(&l), ("doh:tls_error".to_owned(), None));
    }

    #[test]
    fn no_address_is_kept_and_an_error_code_is_not() {
        for rcode in [0, 3] {
            assert_eq!(
                field_and_stored(&lookup(rcode, &[], None)),
                ("doh:no_address".to_owned(), Some((Cached::NoAddress, None))),
                "{rcode}"
            );
        }
        let l = lookup(2, &[], None);
        assert_eq!(field_and_stored(&l), ("doh:rcode(2)".to_owned(), None));
        assert_eq!(
            found(&l).unwrap_err().text("DNS over HTTPS"),
            "cannot resolve the destination name: the DNS over HTTPS server answered server failure (rcode 2)"
        );
    }

    #[test]
    fn a_failed_lookup_is_never_kept() {
        let l = Lookup {
            rcode: None,
            error: Some(failure(
                Kind::Refused,
                "rst in answer to the TLS hello; attempts [plain:rst]",
            )),
            ..lookup(0, &[], None)
        };
        assert_eq!(field_and_stored(&l), ("doh:refused".to_owned(), None));
        assert_eq!(
            found(&l).unwrap_err().text("DNS over HTTPS"),
            "cannot resolve the destination name over DNS over HTTPS: refused: rst in answer to \
             the TLS hello; attempts [plain:rst]"
        );
        assert_eq!(stored(&Err(Failed::Internal)), None);
        assert_eq!(stored(&Err(Failed::BadName)), None);
    }

    #[test]
    fn the_field_names_every_source_and_kind() {
        let failed = |source, why| Resolution::Failed { source, why }.to_string();
        let doh = Source::Lookup(DnsProto::Doh);
        let dot = Source::Lookup(DnsProto::Dot);
        assert_eq!(Resolution::Literal.to_string(), "-");
        assert_eq!(Resolution::Static.to_string(), "static");
        assert_eq!(Resolution::Cache.to_string(), "cache");
        assert_eq!(Resolution::Lookup(DnsProto::Doh).to_string(), "doh");
        assert_eq!(Resolution::Lookup(DnsProto::Dot).to_string(), "dot");
        assert_eq!(
            failed(Source::Cache("DNS over TLS"), Failed::NoAddress),
            "cache:no_address"
        );
        assert_eq!(failed(doh.clone(), Failed::BadName), "doh:bad_name");
        assert_eq!(failed(doh.clone(), Failed::Internal), "doh:error");
        assert_eq!(
            failed(doh, Failed::Lookup(Kind::Timeout, "x".to_owned())),
            "doh:timeout"
        );
        assert_eq!(
            failed(
                dot.clone(),
                Failed::Lookup(Kind::BadResponse, "x".to_owned())
            ),
            "dot:bad_response"
        );
        assert_eq!(failed(dot.clone(), Failed::NoAddress), "dot:no_address");
        assert_eq!(failed(dot, Failed::Rcode(2)), "dot:rcode(2)");
        assert!(Resolution::Lookup(DnsProto::Doh).outcome().is_none());
    }

    #[test]
    fn the_outcome_names_the_transport() {
        let outcome = |source, why| Resolution::Failed { source, why }.outcome().unwrap();
        assert_eq!(
            outcome(Source::Lookup(DnsProto::Doh), Failed::NoAddress),
            "cannot resolve the destination name: the DNS over HTTPS server has no address for it"
        );
        assert_eq!(
            outcome(
                Source::Lookup(DnsProto::Dot),
                Failed::Lookup(Kind::Certificate, "unknown issuer".to_owned())
            ),
            "cannot resolve the destination name over DNS over TLS: certificate: unknown issuer"
        );
        assert_eq!(
            outcome(Source::Lookup(DnsProto::Dot), Failed::Rcode(5)),
            "cannot resolve the destination name: the DNS over TLS server answered refused (rcode 5)"
        );
        // A kept "no address" names the servers as the resolver does.
        assert_eq!(
            outcome(Source::Cache("encrypted DNS"), Failed::NoAddress),
            "cannot resolve the destination name: the encrypted DNS server has no address for it"
        );
        let t = |p: &[DnsProto]| title(p.iter().copied());
        assert_eq!(t(&[DnsProto::Doh, DnsProto::Doh]), "DNS over HTTPS");
        assert_eq!(t(&[DnsProto::Dot]), "DNS over TLS");
        assert_eq!(t(&[DnsProto::Dot, DnsProto::Doh]), "encrypted DNS");
    }

    #[test]
    fn a_candidate_is_named_by_its_upstream_and_address() {
        assert_eq!(at("home", "192.0.2.53".parse().unwrap()), "home@192.0.2.53");
        assert_eq!(
            at("--dns-upstream#2", "2001:db8::53".parse().unwrap()),
            "--dns-upstream#2@[2001:db8::53]"
        );
    }

    #[test]
    fn a_detail_from_a_server_is_printable() {
        assert_eq!(
            printable("certificate is only valid for a.example\nx\u{1b}[0m é"),
            "certificate is only valid for a.example?x?[0m ?"
        );
        assert_eq!(printable(&"a".repeat(300)).len(), 200);
    }

    #[test]
    fn only_a_failure_without_a_dns_answer_moves_on() {
        let moves_on = |l: &Lookup| moves_on(&found(l));
        assert!(!moves_on(&lookup(0, &["192.0.2.1"], None)));
        assert!(!moves_on(&lookup(3, &[], None)));
        assert!(!moves_on(&lookup(0, &[], None)));
        assert!(moves_on(&lookup(2, &[], None)));
        assert!(moves_on(&lookup(5, &[], None)));
        for kind in [Kind::ConnectError, Kind::Certificate, Kind::HttpStatus] {
            let l = Lookup {
                rcode: None,
                error: Some(failure(kind, "x")),
                ..lookup(0, &[], None)
            };
            assert!(moves_on(&l), "{kind:?}");
        }
        // An answer of one query is an answer.
        let mut l = lookup(0, &["192.0.2.1"], None);
        l.partial = Some((RecordType::Aaaa, failure(Kind::Timeout, "x")));
        assert!(!moves_on(&l));
    }

    #[test]
    fn the_upstream_is_keyed_as_its_hello_names_it() {
        let u: Upstream = "https://DNS.example.:8443/q@10.0.2.7".parse().unwrap();
        assert_eq!(
            key(&u),
            Key {
                name: Some("dns.example".to_owned()),
                ip: IpAddr::from([10, 0, 2, 7]),
                port: 8443,
            }
        );
        let u: Upstream = "tls://DNS.example.@10.0.2.7".parse().unwrap();
        assert_eq!(key(&u).port, 853);
    }

    #[test]
    fn a_fixed_strategy_is_one_entry_and_none_is_plain() {
        let entry = |name: &str, short: &str| super::super::Entry {
            name: name.to_owned(),
            ops: if short == "none" {
                Vec::new()
            } else {
                meltem_strategy::parse_short(short).unwrap()
            },
        };
        let fixed_of = |chain, engine| Selected {
            socket: SocketOptions::default(),
            profile: None,
            chain,
            engine,
        };
        let s = fixed_of(vec![entry("split@host+1", "split@host+1")], false);
        assert_eq!(fixed(&s).len(), 1);
        assert_eq!(route_text(&s), "strategy=split@host+1");
        let s = fixed_of(vec![entry("none", "none")], false);
        assert!(fixed(&s).is_empty());
        assert_eq!(route_text(&s), "strategy=none");
        let s = fixed_of(Vec::new(), false);
        assert!(fixed(&s).is_empty());
        assert_eq!(route_text(&s), "profile=- strategy=none");
        let s = Selected {
            profile: Some("doh".to_owned()),
            ..fixed_of(vec![entry("t", "tlsrec@host+1")], true)
        };
        assert_eq!(route_text(&s), "profile=doh");
    }
}
