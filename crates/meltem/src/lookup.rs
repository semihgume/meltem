//! A name looked up through an encrypted DNS server, for `meltem diagnose
//! --dns-upstream` and for the proxy's own lookups (`[dns]`): an A and an
//! AAAA query, over DNS over HTTPS ([`crate::doh`], RFC 8484) or DNS over
//! TLS ([`crate::dot`], RFC 7858), on verified TLS connections
//! ([`Client::exchange`]). This module holds what both share: the server
//! ([`Upstream`]), the result ([`Lookup`]) and how the hello of each
//! connection goes out: as the profile that matches a connection to the
//! upstream says ([`Route`]), the engine walking its chain as for
//! a proxied TLS connection; without a chain plain, one attempt. The proxy
//! hands in its engine state ([`Feedback`]): the plain rate limit holds for
//! the upstream, and what the walk learns goes to its cache. The upstream's
//! own name is never resolved: its address comes with it.
//!
//! DNS over HTTPS asks one query after the other on one connection, as long
//! as the server keeps it open; else the AAAA query makes a connection of
//! its own, which along a chain starts from what the A query found
//! ([`resolve`]). DNS over TLS asks both at once on one connection: one walk
//! ([`resolve_together`]). An idle connection of the pool comes first.

use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use meltem_config::{DnsProto, DnsUpstream, Facts, MatchProto};
use meltem_engine::diagnose::{End, Fetch};
use meltem_engine::{Attempts, Budget, Choice, Decision, Event, Hint, PlainState};
use meltem_proto::dns::{Answer, RecordType};
use meltem_strategy::Op;
use rustls::pki_types::ServerName;
use tokio::time::timeout_at;
use tracing::debug;

use crate::fetch::{Client, Exchange, Limits, Session, patience};
use crate::pool::Pool;
use crate::proxy::{Entry, strategy_name};
use crate::{doh, dot};

/// An encrypted DNS server, given as `https://SERVER[:PORT]/PATH@IP` (DNS
/// over HTTPS) or `tls://SERVER[:PORT]@IP` (DNS over TLS).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    /// How it is asked.
    pub proto: DnsProto,
    /// The name in the SNI and the certificate (and DoH's `Host`).
    pub name: String,
    /// DNS over HTTPS: the target of the `POST`, e.g. `/dns-query`. Empty
    /// for DNS over TLS.
    pub path: String,
    pub port: u16,
    /// The address to connect to (the bootstrap address).
    pub ip: IpAddr,
}

/// The forms the command line takes.
const FORMS: &str = "https://SERVER[:PORT]/PATH@IP or tls://SERVER[:PORT]@IP";

impl FromStr for Upstream {
    type Err = String;

    fn from_str(s: &str) -> Result<Upstream, String> {
        // The address follows the last `@`: it holds none, a path may.
        let (url, ip) = s.rsplit_once('@').ok_or_else(|| {
            format!("expected {FORMS}, got `{s}` (the server's address after @ is required)")
        })?;
        let ip = match ip.strip_prefix('[') {
            Some(v6) => v6
                .strip_suffix(']')
                .and_then(|v6| v6.parse::<Ipv6Addr>().ok())
                .map(IpAddr::V6),
            None => ip.parse().ok(),
        }
        .ok_or_else(|| format!("`{ip}` is not an IP address"))?;
        let (proto, rest) = match url.split_once("://") {
            Some((scheme, rest)) if scheme.eq_ignore_ascii_case("https") => (DnsProto::Doh, rest),
            Some((scheme, rest)) if scheme.eq_ignore_ascii_case("tls") => (DnsProto::Dot, rest),
            Some((scheme, _)) => {
                return Err(format!(
                    "`{scheme}`: only https (DNS over HTTPS) and tls (DNS over TLS) are supported"
                ));
            }
            None => return Err(format!("expected {FORMS}, got `{s}`")),
        };
        let (authority, path) = match proto {
            DnsProto::Doh => rest
                .find('/')
                .map(|i| rest.split_at(i))
                .ok_or_else(|| format!("`{url}` has no path (e.g. /dns-query)"))?,
            DnsProto::Dot => {
                if rest.contains(['/', '?', '#', '@']) {
                    return Err(format!(
                        "`{url}`: DNS over TLS takes no path, query or user name: tls://SERVER[:PORT]@IP"
                    ));
                }
                (rest, "")
            }
        };
        let not_a_name =
            |name: &str| format!("`{name}` is not a host name (the address goes after @)");
        if authority.starts_with('[') {
            return Err(not_a_name(authority));
        }
        let (name, port) = match authority.rsplit_once(':') {
            Some((name, port)) => match port.parse::<u16>() {
                Ok(port) if port != 0 => (name, port),
                _ => return Err(format!("`{port}` is not a TCP port")),
            },
            None => (authority, proto.default_port()),
        };
        let name = name.to_ascii_lowercase();
        if !matches!(
            ServerName::try_from(name.as_str()),
            Ok(ServerName::DnsName(_))
        ) {
            return Err(not_a_name(&name));
        }
        if path.bytes().any(|b| !b.is_ascii_graphic() || b == b'#') {
            return Err(format!(
                "`{path}`: the path must contain no space, control character or #"
            ));
        }
        Ok(Upstream {
            proto,
            name,
            path: path.to_owned(),
            port,
            ip,
        })
    }
}

/// The configuration's upstream (`[[dns.upstream]]`), whose `url` (or
/// `host` and `port`) the config crate reads by the rules of
/// [`Upstream::from_str`], at each of its `bootstrap` addresses, in order:
/// the one conversion between the two.
pub fn upstreams(u: &DnsUpstream) -> Vec<Upstream> {
    u.bootstrap
        .iter()
        .map(|&ip| Upstream {
            proto: u.proto,
            name: u.host.clone(),
            path: u.path.clone(),
            port: u.port,
            ip,
        })
        .collect()
}

/// The form [`Upstream::from_str`] reads: `https://SERVER[:PORT]/PATH@IP`
/// or `tls://SERVER[:PORT]@IP`, the port only when it is not the
/// protocol's (443, 853), an IPv6 address in brackets.
impl fmt::Display for Upstream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scheme = match self.proto {
            DnsProto::Doh => "https",
            DnsProto::Dot => "tls",
        };
        write!(f, "{scheme}://{}", self.name)?;
        if self.port != self.proto.default_port() {
            write!(f, ":{}", self.port)?;
        }
        match self.ip {
            IpAddr::V4(ip) => write!(f, "{}@{ip}", self.path),
            IpAddr::V6(ip) => write!(f, "{}@[{ip}]", self.path),
        }
    }
}

/// How the connections of a lookup send their hello: the chain of the
/// profile that matches a TLS connection to the upstream ([`facts`]), as
/// for a proxied connection.
#[derive(Clone)]
pub struct Route<'a> {
    /// The strategies, lightest first, without those whose capabilities
    /// are missing. Empty: plain sending only, one attempt per connection.
    pub chain: &'a [Entry],
    /// `engine.attempt_budget`, for each walk.
    pub budget: Budget,
    /// What is known of the upstream, as the cache would tell it: where
    /// the first walk starts. The default knows nothing.
    pub hint: Hint,
    /// When the whole lookup ends: an attempt still running then ends as
    /// a spent budget, its queries as a `timeout`. `None`: only each
    /// connection's own waits.
    pub deadline: Option<Instant>,
    /// The proxy's engine state for the walks along `chain`; `None` keeps
    /// nothing (`diagnose`).
    pub feedback: Option<&'a dyn Feedback>,
    /// The connections that stay open between lookups; `None` opens a new
    /// one and closes it.
    pub pool: Option<&'a Arc<Pool>>,
    /// Ask for the IPv6 addresses too.
    pub aaaa: bool,
}

/// The proxy's engine state for the upstream, as for a proxied connection
/// to it: the plain rate limit (`engine.plain_interval`) and the result
/// cache. Called along a chain only, never across a wait.
pub trait Feedback: Sync {
    /// A plain attempt is next where plain sending is not known to work:
    /// whether the rate limit lets it start now (it counts as started if
    /// so). `false` skips it for the next heavier strategy.
    fn plain_may_start(&self) -> bool;
    /// A plain attempt the rate limit held back goes out after all: there
    /// is nothing heavier and no attempt was made yet. It counts as
    /// started.
    fn plain_starts(&self);
    /// An attempt ended with `event`; `attempts` holds what the walk has
    /// learned so far.
    fn recorded(&self, event: Event, attempts: &Attempts);
    /// The connection got a DNS answer: it worked, with `working` (the
    /// chain entry it was answered with; `None`: the plain probe).
    fn answered(&self, attempts: &Attempts, working: Option<&str>);
}

/// What a profile's `match` sees of a connection to the upstream: its
/// name, its address, its port and TLS, as the proxy sees a client's.
pub fn facts(upstream: &Upstream) -> Facts<'_> {
    Facts {
        port: upstream.port,
        name: Some(&upstream.name),
        ip: Some(upstream.ip.to_canonical()),
        proto: Some(MatchProto::Tls),
    }
}

/// Why a query got no answer, in a word. DNS over TLS has no HTTP, so
/// `http_status`, `bad_content_type` and `unsupported` are DoH's only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// No TCP connection.
    ConnectError,
    /// No TCP connection because this machine has no route to the server:
    /// the network is down, or has no such address family. Nothing about
    /// the server or the path.
    NoRoute,
    /// No answer to the TLS hello in time, or the server stalled.
    Timeout,
    /// The hello was answered with a reset, a close or a TLS alert.
    Refused,
    /// The certificate did not verify.
    Certificate,
    /// The handshake failed otherwise, or the connection was cut (a reset
    /// or a TLS error) before the response ended.
    TlsError,
    /// A status other than 200.
    HttpStatus,
    /// The body is not `application/dns-message`.
    BadContentType,
    /// A `Transfer-Encoding` other than chunked: not supported.
    Unsupported,
    /// Not a whole response within the limits: an HTTP/1.x response, or
    /// (DNS over TLS) a stream of answers to the queries asked.
    BadResponse,
    /// The body (or the answer of the query's id) is not a DNS response to
    /// the query.
    BadMessage,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::ConnectError => "connect_error",
            Kind::NoRoute => "no_route",
            Kind::Timeout => "timeout",
            Kind::Refused => "refused",
            Kind::Certificate => "certificate",
            Kind::TlsError => "tls_error",
            Kind::HttpStatus => "http_status",
            Kind::BadContentType => "bad_content_type",
            Kind::Unsupported => "unsupported",
            Kind::BadResponse => "bad_response",
            Kind::BadMessage => "bad_message",
        }
    }
}

/// A query that got no answer: the kind, and the detail for the text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub kind: Kind,
    pub detail: String,
}

impl Failure {
    pub(crate) fn new(kind: Kind, detail: impl Into<String>) -> Failure {
        Failure {
            kind,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind.name(), self.detail)
    }
}

/// A name looked up through an upstream: its A and its AAAA query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lookup {
    /// The A addresses, then the AAAA ones, without duplicates.
    pub addresses: Vec<IpAddr>,
    /// The RCODE of the A answer, or of the AAAA answer when the A query
    /// failed; `None` when both failed.
    pub rcode: Option<u8>,
    /// Both queries failed: why the A query did (or the A query alone,
    /// when the AAAA query was not made).
    pub error: Option<Failure>,
    /// Only one query failed: which, and why.
    pub partial: Option<(RecordType, Failure)>,
    /// With a chain: every attempt of the A query's connection (DNS over
    /// TLS: of the lookup's), in the result line's form (`plain:rst`,
    /// `tlsrec-host:ok`); empty for plain sending only.
    pub attempts: Vec<String>,
    /// The strategy the upstream answered that connection's hello with;
    /// `None` when that was plain sending, or when no hello was answered.
    pub strategy: Option<String>,
    /// The smallest TTL, in seconds, of the records the answers used (of
    /// both queries, or of the one that answered); `None` when no record
    /// was used.
    pub ttl: Option<u32>,
    /// It went over an idle connection of [`Route::pool`]: no hello was
    /// sent.
    pub reused: bool,
}

impl Lookup {
    /// The lookup for the `dns` line.
    pub fn text(&self) -> String {
        if let Some(f) = &self.error {
            return format!("failed ({f})");
        }
        let mut text = match self.rcode {
            _ if !self.addresses.is_empty() => self
                .addresses
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", "),
            Some(3) => "no such name".to_owned(),
            Some(0) | None => "no address".to_owned(),
            Some(r) => format!("{} (rcode {r})", rcode_name(r)),
        };
        if let Some((rtype, f)) = &self.partial {
            text += &format!(" ({} query failed: {f})", type_name(*rtype));
        }
        text
    }
}

pub(crate) fn rcode_name(rcode: u8) -> &'static str {
    match rcode {
        1 => "format error",
        2 => "server failure",
        4 => "not implemented",
        5 => "refused",
        _ => "error",
    }
}

pub(crate) fn type_name(rtype: RecordType) -> &'static str {
    match rtype {
        RecordType::A => "A",
        RecordType::Aaaa => "AAAA",
    }
}

/// How long the first byte of an answer on an idle connection may take: a
/// path that forgot the connection drops everything silently. Then the
/// lookup starts over on a new one.
const REUSED_WAIT: Duration = Duration::from_secs(2);

/// The answer of a query that was not made, next to `a`, the A query's: the
/// same without addresses.
pub(crate) fn without_addresses(a: Answer) -> Answer {
    Answer {
        addrs: Vec::new(),
        ttl: None,
        ..a
    }
}

/// Look `name` up through `upstream`: an A query and, with `route.aaaa`, an
/// AAAA query, on an idle connection of `route.pool` or on a new one whose
/// hello goes out as `route` says. DNS over HTTPS: one query after the other
/// on the connection, as long as the server keeps it open, else on one each
/// ([`resolve`]). DNS over TLS: both at once ([`resolve_together`]). The
/// lookup fails only when both queries do, or when no hello was answered
/// along a chain; an NXDOMAIN is an answer. `Err` is a fault of meltem or of
/// this machine, as for a fetch.
pub async fn lookup(
    client: &Client,
    upstream: &Upstream,
    name: &str,
    limits: &Limits,
    route: &Route<'_>,
) -> Result<Lookup> {
    if let Some(session) = route.pool.and_then(|p| p.take(upstream)) {
        let reused = on_open(client, upstream, name, limits, route, session);
        let lookup = match route.deadline {
            Some(d) => timeout_at(d.into(), reused).await.unwrap_or(Ok(None))?,
            None => reused.await?,
        };
        if let Some(lookup) = lookup {
            return Ok(lookup);
        }
        debug!("an idle connection to the DNS server was closed; opening a new one");
    }
    // The connection that stays open after its first answer.
    let open = Mutex::new(None);
    let keep = |session: Option<Session>| {
        *open.lock().unwrap_or_else(PoisonError::into_inner) = session;
    };
    let lookup = match upstream.proto {
        DnsProto::Doh => {
            let send = |rtype| {
                let keep = &keep;
                move |ops: Vec<Op>, limits: Limits| {
                    within(route.deadline, async move {
                        let (attempt, session) =
                            doh::query(client, upstream, name, rtype, ops, limits).await?;
                        keep(session);
                        Ok(attempt)
                    })
                }
            };
            let started = tokio::time::Instant::now();
            let second = async |a: Answer| {
                let session = open.lock().unwrap_or_else(PoisonError::into_inner).take();
                let Some(session) = session else {
                    return Ok(None);
                };
                let took = started.elapsed();
                let (aaaa, session) =
                    match aaaa_on(session, upstream, name, limits, &a, took).await? {
                        Some(got) => got,
                        None => return Ok(None),
                    };
                keep(session);
                Ok(Some(aaaa))
            };
            let (a, aaaa) = (send(RecordType::A), send(RecordType::Aaaa));
            resolve(route, limits, a, second, aaaa).await?
        }
        DnsProto::Dot => {
            let send = |ops: Vec<Op>, limits: Limits| {
                let keep = &keep;
                within(route.deadline, async move {
                    let (attempt, session) =
                        dot::query(client, upstream, name, route.aaaa, ops, limits).await?;
                    keep(session);
                    Ok(attempt)
                })
            };
            if route.chain.is_empty() {
                let (a, aaaa) = apart(send(Vec::new(), limits.clone()).await?.result);
                combine(a, aaaa)
            } else {
                resolve_together(route, limits, send).await?
            }
        }
    };
    let open = open.into_inner().unwrap_or_else(PoisonError::into_inner);
    if let (Some(pool), Some(session)) = (route.pool, open) {
        pool.put(upstream, session);
    }
    Ok(lookup)
}

/// The lookup on `session`, an idle connection; `None` when the server had
/// closed it, or the lookup failed on it.
async fn on_open(
    client: &Client,
    upstream: &Upstream,
    name: &str,
    limits: &Limits,
    route: &Route<'_>,
    session: Session,
) -> Result<Option<Lookup>> {
    let first = Limits {
        stall: limits.stall.min(REUSED_WAIT),
        ..limits.clone()
    };
    let started = tokio::time::Instant::now();
    let ((a, aaaa), session) = match upstream.proto {
        DnsProto::Dot => {
            match dot::query_on(session, client, upstream, name, route.aaaa, &first).await? {
                // A failure is no verdict on the server: over again on a
                // new connection.
                None | Some(((Err(_), Err(_)), _)) => return Ok(None),
                Some(got) => got,
            }
        }
        DnsProto::Doh => {
            let asked = doh::query_on(session, upstream, name, RecordType::A, &first).await?;
            let Some((a, session)) = asked else {
                return Ok(None);
            };
            match (&a, session) {
                (Ok(answer), session) if !route.aaaa => {
                    let none = without_addresses(answer.clone());
                    ((a, Ok(none)), session)
                }
                (Ok(answer), Some(session)) => {
                    let took = started.elapsed();
                    match aaaa_on(session, upstream, name, limits, answer, took).await? {
                        Some((aaaa, session)) => ((a, aaaa), session),
                        None => return Ok(None),
                    }
                }
                // Over again on a new connection.
                _ => return Ok(None),
            }
        }
    };
    if let (Some(pool), Some(session)) = (route.pool, session) {
        pool.put(upstream, session);
    }
    Ok(Some(Lookup {
        reused: true,
        ..combine(a, aaaa)
    }))
}

/// The AAAA query on the connection that answered the A query with `a`
/// after `took`; `None` when the server had closed it.
async fn aaaa_on(
    session: Session,
    upstream: &Upstream,
    name: &str,
    limits: &Limits,
    a: &Answer,
    took: Duration,
) -> Result<Option<(Result<Answer, Failure>, Option<Session>)>> {
    let mut limits = limits.clone();
    if !a.addrs.is_empty() {
        limits.stall = limits.stall.min(patience(took));
    }
    doh::query_on(session, upstream, name, RecordType::Aaaa, &limits).await
}

/// One attempt, cut at `deadline` if there is one: an attempt still
/// running then says nothing of the path (a spent budget), and its queries
/// timed out.
async fn within<T>(
    deadline: Option<Instant>,
    attempt: impl Future<Output = Result<Attempt<T>>>,
) -> Result<Attempt<T>> {
    let Some(deadline) = deadline else {
        return attempt.await;
    };
    match tokio::time::timeout_at(deadline.into(), attempt).await {
        Ok(attempt) => attempt,
        Err(_) => Ok(Attempt {
            event: Event::BudgetSpent,
            result: Err(Failure::new(Kind::Timeout, "the lookup's time ran out")),
        }),
    }
}

/// A DNS-over-HTTPS lookup on new connections. The A query walks the chain
/// from `route.hint` (without one: a single plain attempt). Once the upstream
/// answered its hello, the AAAA query follows on the same connection
/// (`second`; `None` when the server closed it), else on another one that
/// starts from what the A query found ([`next_hint`]), as the next connection
/// to the upstream would with the cache, so the walk is paid once. When no
/// hello was answered (every attempt failed, or the upstream refused plain
/// sending with an alert) the AAAA query is not made: it would walk the same
/// path again. `a` and `aaaa` make one attempt of each query with the
/// operations and the waits they get.
async fn resolve<A, AF, S, B, BF>(
    route: &Route<'_>,
    limits: &Limits,
    mut a: A,
    second: S,
    mut aaaa: B,
) -> Result<Lookup>
where
    A: FnMut(Vec<Op>, Limits) -> AF,
    AF: Future<Output = Result<Attempt<Answer>>>,
    S: AsyncFnOnce(Answer) -> Result<Option<Result<Answer, Failure>>>,
    B: FnMut(Vec<Op>, Limits) -> BF,
    BF: Future<Output = Result<Attempt<Answer>>>,
{
    let plain = route.chain.is_empty();
    // Where the AAAA query would start, if its connection has a chance.
    let (a_result, next, attempts, strategy) = if plain {
        let one = a(Vec::new(), limits.clone()).await?;
        let next = (one.event == Event::Answered).then(Hint::default);
        (one.result, next, Vec::new(), None)
    } else {
        let first = walk(route, &route.hint, limits, &mut a).await?;
        (
            first.result(route),
            first.answered().then(|| next_hint(&first)),
            tried(route, &first.attempts),
            answered_with(route, &first),
        )
    };
    let aaaa_result = match next {
        None => a_result.clone(),
        Some(_) if !route.aaaa => a_result.clone().map(without_addresses),
        Some(hint) => {
            let same = match &a_result {
                Ok(answer) => second(answer.clone()).await?,
                Err(_) => None,
            };
            match same {
                Some(result) => result,
                None if plain => aaaa(Vec::new(), limits.clone()).await?.result,
                None => walk(route, &hint, limits, &mut aaaa).await?.result(route),
            }
        }
    };
    Ok(Lookup {
        attempts,
        strategy,
        ..combine(a_result, aaaa_result)
    })
}

/// A DNS-over-TLS lookup along a chain: one walk from `route.hint`, each
/// attempt (`both`) a connection that asks both queries. When no hello was
/// answered both queries fail with the walk's failure.
async fn resolve_together<F, Fut>(route: &Route<'_>, limits: &Limits, mut both: F) -> Result<Lookup>
where
    F: FnMut(Vec<Op>, Limits) -> Fut,
    Fut: Future<Output = Result<Attempt<Both>>>,
{
    let walk = walk(route, &route.hint, limits, &mut both).await?;
    let (a, aaaa) = apart(walk.result(route));
    Ok(Lookup {
        attempts: tried(route, &walk.attempts),
        strategy: answered_with(route, &walk),
        ..combine(a, aaaa)
    })
}

/// The results of the A and the AAAA query of one connection (DNS over
/// TLS).
pub(crate) type Both = (Result<Answer, Failure>, Result<Answer, Failure>);

/// Each query's result from a connection's: a failure of the connection is
/// both queries'.
fn apart(result: Result<Both, Failure>) -> Both {
    match result {
        Ok(both) => both,
        Err(f) => (Err(f.clone()), Err(f)),
    }
}

/// What a connection got once the server answered its hello: a query's
/// answer (DNS over HTTPS), or both queries' results (DNS over TLS).
pub(crate) trait Got: Clone {
    /// A DNS answer came: the connection worked.
    fn is_answer(&self) -> bool;
}

impl Got for Answer {
    fn is_answer(&self) -> bool {
        true
    }
}

impl Got for Both {
    fn is_answer(&self) -> bool {
        self.0.is_ok() || self.1.is_ok()
    }
}

/// One attempt: how its hello was answered, as the engine reads a first
/// answer, and what came of the attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Attempt<T> {
    pub(crate) event: Event,
    pub(crate) result: Result<T, Failure>,
}

impl<T> Attempt<T> {
    /// The attempt an exchange made, with what came of it. Its hello was
    /// answered once the server's first bytes came and were not a refusal:
    /// what follows (the certificate, the rest of the handshake, the
    /// response, the DNS message) is the server's answer, not a reason to
    /// try another strategy, as the proxy forwards it to the client.
    pub(crate) fn of(exchange: &Exchange, result: Result<T, Failure>) -> Attempt<T> {
        let event = match exchange.fetch {
            Fetch::Refused(e) => e,
            _ => Event::Answered,
        };
        Attempt { event, result }
    }
}

/// How the connection of an exchange ended reading its response
/// (`Fetch::Response`, which each transport reads its own way), or why it
/// got none, as a query's failure.
pub(crate) fn response_end(
    exchange: &Exchange,
    upstream: &Upstream,
    limits: &Limits,
) -> Result<End, Failure> {
    Err(match &exchange.fetch {
        Fetch::Response { end, .. } => return Ok(*end),
        Fetch::Refused(Event::ConnectError) => {
            let why = exchange.unreached.as_ref();
            Failure::new(
                match why.map(io::Error::kind) {
                    Some(io::ErrorKind::NetworkUnreachable | io::ErrorKind::NetworkDown) => {
                        Kind::NoRoute
                    }
                    _ => Kind::ConnectError,
                },
                format!(
                    "no TCP connection to {}{}",
                    SocketAddr::new(upstream.ip, upstream.port),
                    why.map_or_else(String::new, |e| format!(
                        ": {}",
                        crate::diagnose::connect_error(e)
                    ))
                ),
            )
        }
        Fetch::Refused(Event::NoResponse) => Failure::new(
            Kind::Timeout,
            format!(
                "no answer to the TLS hello in {}",
                meltem_config::format_duration(limits.answer)
            ),
        ),
        Fetch::Refused(e) => Failure::new(Kind::Refused, format!("{e} in answer to the TLS hello")),
        Fetch::Certificate(d) => Failure::new(Kind::Certificate, d.clone()),
        Fetch::Handshake(d) => Failure::new(Kind::TlsError, format!("handshake failed: {d}")),
    })
}

/// A connection's attempts walked along a chain.
#[derive(Debug)]
struct Walk<T> {
    /// What the last attempt got: the walk's result.
    last: Result<T, Failure>,
    /// What the engine tried and learned.
    attempts: Attempts,
    /// `Forward` once a hello was answered or the upstream's alert to
    /// plain sending is its answer, else why the walk gave up.
    decision: Decision,
}

impl<T: Got> Walk<T> {
    /// The upstream answered the last attempt's hello.
    fn answered(&self) -> bool {
        self.decision == Decision::Forward
            && matches!(self.attempts.tried().last(), Some((_, Event::Answered)))
    }

    /// The walk's result. When no hello was answered, the failure names
    /// the attempts and, when the engine gave up, why.
    fn result(&self, route: &Route<'_>) -> Result<T, Failure> {
        match &self.last {
            Err(f) if !self.answered() => {
                let why = match self.decision {
                    Decision::GiveUp(why) => format!(": {why}"),
                    _ => String::new(),
                };
                Err(Failure::new(
                    f.kind,
                    format!(
                        "{}; attempts [{}]{why}",
                        f.detail,
                        tried(route, &self.attempts).join(",")
                    ),
                ))
            }
            last => last.clone(),
        }
    }
}

/// The strategy the upstream answered the walk's hello with: `None` for
/// plain sending, or when no hello was answered.
fn answered_with<T: Got>(route: &Route<'_>, walk: &Walk<T>) -> Option<String> {
    match entry(route, walk.attempts.current()) {
        Some(e) if walk.answered() && !e.ops.is_empty() => Some(e.name.clone()),
        _ => None,
    }
}

/// Walk one connection along `route`'s chain from `hint`: every attempt on
/// a fresh connection (`send`, with the strategy's operations and the
/// waits cut to what is left of the time budget), each decided by the
/// engine as for a proxied TLS connection, until a hello is answered or
/// the engine gives up. With `route.feedback`, a plain attempt the rate
/// limit holds back is skipped as the proxy skips one, and every attempt
/// and the answer are reported.
async fn walk<T, F, Fut>(
    route: &Route<'_>,
    hint: &Hint,
    limits: &Limits,
    send: &mut F,
) -> Result<Walk<T>>
where
    T: Got,
    F: FnMut(Vec<Op>, Limits) -> Fut,
    Fut: Future<Output = Result<Attempt<T>>>,
{
    let plain = route.chain.iter().map(|e| e.ops.is_empty()).collect();
    let Some(mut attempts) = Attempts::new(plain, hint, route.budget, Instant::now()) else {
        bail!("empty chain (bug)");
    };
    // What the last attempt sent got.
    let mut last = None;
    let walk = loop {
        if let Some(feedback) = route.feedback
            && attempts.plain_now()
            && attempts.plain_state() != PlainState::Open
            && !feedback.plain_may_start()
        {
            match attempts.skip_plain() {
                Some(Decision::Retry(_)) => continue,
                Some(decision @ Decision::GiveUp(_)) => {
                    let Some(last) = last else {
                        bail!("a plain attempt was skipped before any attempt (bug)");
                    };
                    break Walk {
                        last,
                        attempts,
                        decision,
                    };
                }
                // No attempt yet and nothing heavier: plain after all.
                Some(Decision::Forward) | None => feedback.plain_starts(),
            }
        }
        let ops = entry(route, attempts.current()).map_or_else(Vec::new, |e| e.ops.clone());
        let left = attempts
            .deadline()
            .saturating_duration_since(Instant::now());
        let cut = Limits {
            connect: limits.connect.min(left),
            answer: limits.answer.min(left),
            ..limits.clone()
        };
        let wait = cut.answer;
        let Attempt { mut event, result } = send(ops, cut).await?;
        if event == Event::NoResponse && wait < limits.answer {
            // The budget, not the path, ended the wait.
            event = Event::BudgetSpent;
        }
        let decision = attempts.record(event, Instant::now());
        if let Some(feedback) = route.feedback {
            feedback.recorded(event, &attempts);
        }
        match decision {
            Decision::Retry(_) => last = Some(result),
            decision => {
                break Walk {
                    last: result,
                    attempts,
                    decision,
                };
            }
        }
    };
    // A DNS answer is the success criterion of a lookup's connection, as
    // for the AAAA query's hint ([`next_hint`]).
    if let Some(feedback) = route.feedback
        && walk.answered()
        && walk.last.as_ref().is_ok_and(Got::is_answer)
    {
        let working = entry(route, walk.attempts.current()).map(|e| e.name.as_str());
        feedback.answered(&walk.attempts, working);
    }
    Ok(walk)
}

/// Where the AAAA query (DNS over HTTPS) starts once the upstream answered
/// the A query's hello: as the cache would start the next connection to
/// the upstream. The entry answered (none for the plain probe of the RST
/// rule), the entries that broke the connection, the plain state; what
/// only a success confirms counts when the A query got its DNS answer.
fn next_hint(a: &Walk<Answer>) -> Hint {
    let attempts = &a.attempts;
    let mut hint = Hint {
        working: match attempts.current() {
            Choice::Chain(i) => Some(i),
            Choice::Plain => None,
        },
        incompatible: attempts.learned().incompatible.clone(),
        // A lookup's connection ends with its answer or without: no freeze.
        frozen: Vec::new(),
        plain: attempts.plain_state(),
    };
    if a.last.is_ok() {
        let confirmed = attempts.confirmed();
        hint.plain = confirmed.plain.unwrap_or(hint.plain);
        for &i in &confirmed.incompatible {
            if !hint.incompatible.contains(&i) {
                hint.incompatible.push(i);
            }
        }
    }
    hint
}

/// The chain entry of a choice; `None` for the plain probe.
fn entry<'a>(route: &Route<'a>, choice: Choice) -> Option<&'a Entry> {
    match choice {
        Choice::Chain(i) => route.chain.get(i),
        Choice::Plain => None,
    }
}

/// The attempts made, `strategy:event` as in the proxy's result line.
fn tried(route: &Route<'_>, attempts: &Attempts) -> Vec<String> {
    attempts
        .tried()
        .iter()
        .map(|(c, e)| format!("{}:{e}", strategy_name(entry(route, *c))))
        .collect()
}

fn combine(a: Result<Answer, Failure>, aaaa: Result<Answer, Failure>) -> Lookup {
    let lookup = |addresses: Vec<IpAddr>, rcode, partial, ttl| Lookup {
        addresses,
        rcode: Some(rcode),
        error: None,
        partial,
        attempts: Vec::new(),
        strategy: None,
        ttl,
        reused: false,
    };
    match (a, aaaa) {
        (Ok(a), Ok(aaaa)) => {
            let mut addresses = a.addrs;
            for ip in aaaa.addrs {
                if !addresses.contains(&ip) {
                    addresses.push(ip);
                }
            }
            let ttl = match (a.ttl, aaaa.ttl) {
                (Some(x), Some(y)) => Some(x.min(y)),
                (x, None) | (None, x) => x,
            };
            lookup(addresses, a.rcode, None, ttl)
        }
        (Ok(a), Err(f)) => lookup(a.addrs, a.rcode, Some((RecordType::Aaaa, f)), a.ttl),
        (Err(f), Ok(aaaa)) => lookup(aaaa.addrs, aaaa.rcode, Some((RecordType::A, f)), aaaa.ttl),
        (Err(f), Err(_)) => Lookup {
            addresses: Vec::new(),
            rcode: None,
            error: Some(f),
            partial: None,
            attempts: Vec::new(),
            strategy: None,
            ttl: None,
            reused: false,
        },
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::time::Duration;

    use meltem_engine::BlockSigns;

    use super::*;

    fn upstream(s: &str) -> Result<Upstream, String> {
        s.parse()
    }

    #[test]
    fn upstreams_in_their_forms() {
        assert_eq!(
            upstream("https://dns.example/dns-query@10.0.2.7").unwrap(),
            Upstream {
                proto: DnsProto::Doh,
                name: "dns.example".to_owned(),
                path: "/dns-query".to_owned(),
                port: 443,
                ip: IpAddr::from([10, 0, 2, 7]),
            }
        );
        let u = upstream("HTTPS://DNS.Example:8443/q?x=1@2001:db8::1").unwrap();
        assert_eq!(
            (u.name.as_str(), u.path.as_str(), u.port),
            ("dns.example", "/q?x=1", 8443)
        );
        assert_eq!(u.ip, "2001:db8::1".parse::<IpAddr>().unwrap());
        let u = upstream("https://dns.example/dns-query@[2001:db8::1]").unwrap();
        assert_eq!(u.ip, "2001:db8::1".parse::<IpAddr>().unwrap());
        // A path may hold an @: the address follows the last one.
        let u = upstream("https://dns.example/a@b@10.0.2.7").unwrap();
        assert_eq!(u.path, "/a@b");
        assert_eq!(upstream("https://dns.example/@10.0.2.7").unwrap().path, "/");
    }

    #[test]
    fn dot_upstreams_in_their_forms() {
        assert_eq!(
            upstream("tls://dns.example@10.0.2.7").unwrap(),
            Upstream {
                proto: DnsProto::Dot,
                name: "dns.example".to_owned(),
                path: String::new(),
                port: 853,
                ip: IpAddr::from([10, 0, 2, 7]),
            }
        );
        let u = upstream("TLS://DNS.Example.:8853@[2001:db8::1]").unwrap();
        assert_eq!(
            (u.proto, u.name.as_str(), u.port, u.ip),
            (
                DnsProto::Dot,
                "dns.example.",
                8853,
                "2001:db8::1".parse::<IpAddr>().unwrap()
            )
        );
        assert_eq!(
            upstream("tls://dns.example:443@10.0.2.7").unwrap().port,
            443
        );
        for (s, why) in [
            ("tls://dns.example", "is required"),
            (
                "tls://dns.example/@10.0.2.7",
                "takes no path, query or user name",
            ),
            ("tls://dns.example/dns-query@10.0.2.7", "takes no path"),
            ("tls://dns.example?x@10.0.2.7", "takes no path, query"),
            ("tls://dns.example#x@10.0.2.7", "takes no path"),
            ("tls://user@dns.example@10.0.2.7", "or user name"),
            ("tls://10.0.2.7@10.0.2.7", "not a host name"),
            ("tls://[2001:db8::1]@10.0.2.7", "not a host name"),
            ("tls://[2001:db8::1]:853@10.0.2.7", "not a host name"),
            ("tls://@10.0.2.7", "not a host name"),
            ("tls://dns.example:0@10.0.2.7", "not a TCP port"),
            ("tls://dns.example:@10.0.2.7", "not a TCP port"),
            ("tls://dns.example:dot@10.0.2.7", "not a TCP port"),
            ("tls://dns.example@dns.example", "not an IP address"),
            (
                "dot://dns.example@10.0.2.7",
                "only https (DNS over HTTPS) and tls",
            ),
        ] {
            let e = upstream(s).unwrap_err();
            assert!(e.contains(why), "{s}: {e}");
        }
    }

    #[test]
    fn upstreams_that_are_refused() {
        for (s, why) in [
            ("https://dns.example/dns-query", "is required"),
            ("http://dns.example/dns-query@10.0.2.7", "only https"),
            ("dns.example/dns-query@10.0.2.7", "expected https://"),
            ("https://dns.example@10.0.2.7", "has no path"),
            ("https:///dns-query@10.0.2.7", "not a host name"),
            ("https://10.0.2.7/dns-query@10.0.2.7", "not a host name"),
            (
                "https://[2001:db8::1]/dns-query@10.0.2.7",
                "not a host name",
            ),
            ("https://user@dns.example/q@10.0.2.7", "not a host name"),
            ("https://dns.example:0/dns-query@10.0.2.7", "not a TCP port"),
            (
                "https://dns.example:65536/dns-query@10.0.2.7",
                "not a TCP port",
            ),
            ("https://dns.example:/dns-query@10.0.2.7", "not a TCP port"),
            (
                "https://dns.example/dns-query@dns.example",
                "not an IP address",
            ),
            (
                "https://dns.example/dns-query@[10.0.2.7]",
                "not an IP address",
            ),
            (
                "https://dns.example/dns-query@[2001:db8::1",
                "not an IP address",
            ),
            ("https://dns.example/dns-query@", "not an IP address"),
            ("https://dns.example/dns query@10.0.2.7", "no space"),
            ("https://dns.example/q#x@10.0.2.7", "no space"),
        ] {
            let e = upstream(s).unwrap_err();
            assert!(e.contains(why), "{s}: {e}");
        }
    }

    fn limits() -> Limits {
        Limits {
            connect: Duration::from_secs(5),
            answer: Duration::from_secs(4),
            stall: Duration::from_secs(10),
            signs: BlockSigns::default(),
            via: None,
            socket: meltem_config::SocketOptions::default(),
        }
    }

    fn exchange(fetch: Fetch, unreached: Option<io::ErrorKind>) -> Exchange {
        Exchange {
            fetch,
            response: Vec::new(),
            close_notify: false,
            unreached: unreached.map(io::Error::from),
            session: None,
        }
    }

    fn failure(fetch: Fetch) -> Failure {
        let u = upstream("https://dns.example/dns-query@10.0.2.7").unwrap();
        response_end(&exchange(fetch, None), &u, &limits()).unwrap_err()
    }

    #[test]
    fn connection_failures_in_a_word() {
        let f = failure(Fetch::Refused(Event::ConnectError));
        assert_eq!(
            f.to_string(),
            "connect_error: no TCP connection to 10.0.2.7:443"
        );
        let f = failure(Fetch::Refused(Event::NoResponse));
        assert_eq!(f.to_string(), "timeout: no answer to the TLS hello in 4s");
        let f = failure(Fetch::Refused(Event::RstBeforeData));
        assert_eq!(f.to_string(), "refused: rst in answer to the TLS hello");
        let f = failure(Fetch::Certificate("unknown issuer".to_owned()));
        assert_eq!(f.to_string(), "certificate: unknown issuer");
        let f = failure(Fetch::Handshake("tls_alert(40)".to_owned()));
        assert_eq!(f.to_string(), "tls_error: handshake failed: tls_alert(40)");
        let u = upstream("https://dns.example/dns-query@10.0.2.7").unwrap();
        let response = Fetch::Response {
            status: None,
            bytes: 9,
            end: End::Stalled,
        };
        assert_eq!(
            response_end(&exchange(response, None), &u, &limits()),
            Ok(End::Stalled)
        );
        // The cause of a missing connection; no route is this machine's.
        for (kind, text) in [
            (
                io::ErrorKind::ConnectionRefused,
                "connect_error: no TCP connection to 10.0.2.7:443: refused",
            ),
            (
                io::ErrorKind::NetworkUnreachable,
                "no_route: no TCP connection to 10.0.2.7:443: network_unreachable",
            ),
        ] {
            let refused = exchange(Fetch::Refused(Event::ConnectError), Some(kind));
            let f = response_end(&refused, &u, &limits()).unwrap_err();
            assert_eq!(f.to_string(), text);
        }
    }

    #[test]
    fn an_exchange_is_answered_once_the_hello_is() {
        let of = |fetch: Fetch| {
            let exchange = Exchange {
                fetch,
                response: Vec::new(),
                close_notify: false,
                unreached: None,
                session: None,
            };
            Attempt::<Answer>::of(&exchange, Err(Failure::new(Kind::BadResponse, "x"))).event
        };
        assert_eq!(
            of(Fetch::Refused(Event::RstBeforeData)),
            Event::RstBeforeData
        );
        assert_eq!(of(Fetch::Refused(Event::NoResponse)), Event::NoResponse);
        assert_eq!(of(Fetch::Certificate("x".to_owned())), Event::Answered);
        assert_eq!(
            of(Fetch::Handshake("tls_alert(40)".to_owned())),
            Event::Answered
        );
        let response = Fetch::Response {
            status: Some(500),
            bytes: 0,
            end: End::Complete,
        };
        assert_eq!(of(response), Event::Answered);
    }

    fn answer(rcode: u8, addrs: &[&str]) -> Result<Answer, Failure> {
        Ok(Answer {
            rcode,
            truncated: false,
            addrs: addrs.iter().map(|a| a.parse().unwrap()).collect(),
            cnames: Vec::new(),
            ttl: None,
        })
    }

    fn failed(kind: Kind) -> Result<Answer, Failure> {
        Err(Failure::new(kind, "x"))
    }

    #[test]
    fn a_lookup_fails_only_when_both_queries_do() {
        let l = combine(answer(0, &["192.0.2.1"]), answer(0, &["2001:db8::1"]));
        assert_eq!(l.text(), "192.0.2.1, 2001:db8::1");
        assert_eq!((l.rcode, &l.error), (Some(0), &None));

        let l = combine(answer(0, &["192.0.2.1"]), failed(Kind::Timeout));
        assert_eq!(l.text(), "192.0.2.1 (AAAA query failed: timeout: x)");
        assert!(l.error.is_none());
        let l = combine(failed(Kind::TlsError), answer(0, &[]));
        assert_eq!(l.text(), "no address (A query failed: tls_error: x)");
        assert_eq!(l.rcode, Some(0));

        let l = combine(failed(Kind::ConnectError), failed(Kind::Timeout));
        assert_eq!(l.text(), "failed (connect_error: x)");
        assert_eq!(l.rcode, None);
        assert!(l.addresses.is_empty());
    }

    #[test]
    fn an_rcode_is_an_answer() {
        let l = combine(answer(3, &[]), answer(3, &[]));
        assert_eq!(l.text(), "no such name");
        assert_eq!((l.rcode, &l.error), (Some(3), &None));
        assert_eq!(
            combine(answer(2, &[]), answer(2, &[])).text(),
            "server failure (rcode 2)"
        );
    }

    // ------------------------------------------------------------------
    // The walk along a chain, against a scripted upstream

    /// Chain entries by name: `plain` has no operations; the others are
    /// the presets of the same name.
    fn chain(names: &[&str]) -> Vec<Entry> {
        names
            .iter()
            .map(|&name| Entry {
                name: name.to_owned(),
                ops: match name {
                    "plain" => Vec::new(),
                    "split-host" => meltem_strategy::parse_short("split@host+1").unwrap(),
                    "tlsrec-host" => meltem_strategy::parse_short("tlsrec@host+1").unwrap(),
                    _ => unreachable!("{name}"),
                },
            })
            .collect()
    }

    fn route(chain: &[Entry]) -> Route<'_> {
        Route {
            chain,
            budget: Budget::default(),
            hint: Hint::default(),
            deadline: None,
            feedback: None,
            pool: None,
            aaaa: true,
        }
    }

    /// An upstream that gives the scripted attempts in order, and what it
    /// was sent: which connection (`A`, `AAAA`, or `both` for DNS over
    /// TLS), the operations (short form) and the wait for the first
    /// answer.
    struct Fake<T> {
        script: RefCell<VecDeque<Attempt<T>>>,
        sent: RefCell<Vec<(&'static str, String, Duration)>>,
    }

    impl<T> Fake<T> {
        fn new(script: impl IntoIterator<Item = Attempt<T>>) -> Fake<T> {
            Fake {
                script: RefCell::new(script.into_iter().collect()),
                sent: RefCell::default(),
            }
        }

        /// One attempt of the `which` connection.
        fn send(
            &self,
            which: &'static str,
        ) -> impl FnMut(Vec<Op>, Limits) -> std::future::Ready<Result<Attempt<T>>> + '_ {
            move |ops, limits| {
                self.sent
                    .borrow_mut()
                    .push((which, crate::short_form(&ops), limits.answer));
                let next = self.script.borrow_mut().pop_front();
                std::future::ready(Ok(next.expect("more attempts than scripted")))
            }
        }

        /// The connections and operations sent.
        fn sent(&self) -> Vec<(&'static str, String)> {
            self.sent
                .borrow()
                .iter()
                .map(|(which, ops, _)| (*which, ops.clone()))
                .collect()
        }
    }

    impl Fake<Answer> {
        /// A DNS-over-HTTPS lookup.
        async fn lookup(&self, route: &Route<'_>) -> Lookup {
            let lookup = resolve(
                route,
                &limits(),
                self.send("A"),
                async |_| Ok(None),
                self.send("AAAA"),
            )
            .await
            .unwrap();
            assert!(self.script.borrow().is_empty(), "attempts left");
            lookup
        }
    }

    impl Fake<Both> {
        /// A DNS-over-TLS lookup.
        async fn lookup(&self, route: &Route<'_>) -> Lookup {
            let lookup = resolve_together(route, &limits(), self.send("both"))
                .await
                .unwrap();
            assert!(self.script.borrow().is_empty(), "attempts left");
            lookup
        }
    }

    fn ok(addr: &str) -> Attempt<Answer> {
        Attempt {
            event: Event::Answered,
            result: answer(0, &[addr]),
        }
    }

    /// A hello that got `event`, as [`response_end`] tells it.
    fn hello<T>(event: Event) -> Attempt<T> {
        Attempt {
            event,
            result: Err(failure(Fetch::Refused(event))),
        }
    }

    /// The hello was answered; then `kind`.
    fn after_hello(kind: Kind, detail: &str) -> Attempt<Answer> {
        Attempt {
            event: Event::Answered,
            result: Err(Failure::new(kind, detail)),
        }
    }

    fn sent(list: &[(&'static str, &str)]) -> Vec<(&'static str, String)> {
        list.iter().map(|(t, o)| (*t, (*o).to_owned())).collect()
    }

    const TLSREC: &str = "tlsrec@host+1";

    #[tokio::test]
    async fn the_aaaa_query_follows_on_the_open_connection() {
        let c = chain(&["plain"]);
        let limits = limits();
        for chain in [&c[..], &[]] {
            let route = route(chain);
            // Once on the open connection: no attempt of its own.
            let fake = Fake::new([ok("192.0.2.1")]);
            let mut asked = Vec::new();
            let l = resolve(
                &route,
                &limits,
                fake.send("A"),
                async |a: Answer| {
                    asked.push(a.addrs.clone());
                    Ok(Some(answer(0, &["2001:db8::1"])))
                },
                fake.send("AAAA"),
            )
            .await
            .unwrap();
            assert_eq!(l.text(), "192.0.2.1, 2001:db8::1");
            assert_eq!(asked, [["192.0.2.1".parse::<IpAddr>().unwrap()]]);
            assert_eq!(fake.sent(), sent(&[("A", "none")]));

            // Closed by the server: another connection.
            let fake = Fake::new([ok("192.0.2.1"), ok("2001:db8::1")]);
            let l = fake.lookup(&route).await;
            assert_eq!(l.text(), "192.0.2.1, 2001:db8::1");

            // IPv6 is off: no second query.
            let fake = Fake::new([ok("192.0.2.1")]);
            let l = fake
                .lookup(&Route {
                    aaaa: false,
                    ..route.clone()
                })
                .await;
            assert_eq!(l.text(), "192.0.2.1");
            assert!(l.partial.is_none());
        }
    }

    #[tokio::test]
    async fn a_reset_plain_attempt_moves_to_the_next_strategy() {
        let c = chain(&["plain", "tlsrec-host"]);
        let fake = Fake::new([
            hello(Event::RstBeforeData),
            ok("192.0.2.1"),
            ok("2001:db8::1"),
        ]);
        let l = fake.lookup(&route(&c)).await;
        assert_eq!(l.attempts, ["plain:rst", "tlsrec-host:ok"]);
        assert_eq!(l.strategy.as_deref(), Some("tlsrec-host"));
        assert_eq!(l.text(), "192.0.2.1, 2001:db8::1");
        assert_eq!((&l.error, &l.partial), (&None, &None));
        // The AAAA query starts with what worked: one attempt.
        assert_eq!(
            fake.sent(),
            sent(&[("A", "none"), ("A", TLSREC), ("AAAA", TLSREC)])
        );
    }

    #[tokio::test]
    async fn when_every_strategy_fails_the_aaaa_query_is_not_made() {
        let c = chain(&["plain", "split-host"]);
        let fake = Fake::<Answer>::new([hello(Event::RstBeforeData), hello(Event::NoResponse)]);
        let l = fake.lookup(&route(&c)).await;
        assert_eq!(l.attempts, ["plain:rst", "split-host:no_response"]);
        assert_eq!(l.strategy, None);
        assert_eq!((l.rcode, &l.partial), (None, &None));
        let f = l.error.as_ref().unwrap();
        // The last attempt's kind; the detail names every attempt.
        assert_eq!(f.kind, Kind::Timeout);
        assert_eq!(
            f.detail,
            "no answer to the TLS hello in 4s; attempts [plain:rst,split-host:no_response]: \
             every strategy of the chain failed"
        );
        assert_eq!(fake.sent(), sent(&[("A", "none"), ("A", "split@host+1")]));
    }

    #[tokio::test]
    async fn the_attempt_budget_ends_the_walk() {
        // Two attempts: the third strategy is not tried.
        let c = chain(&["plain", "split-host", "tlsrec-host"]);
        let mut r = route(&c);
        r.budget.attempts = 2;
        let fake = Fake::<Answer>::new([hello(Event::RstBeforeData), hello(Event::RstBeforeData)]);
        let l = fake.lookup(&r).await;
        assert_eq!(l.attempts, ["plain:rst", "split-host:rst"]);
        let f = l.error.unwrap();
        assert_eq!(f.kind, Kind::Refused);
        assert_eq!(
            f.detail,
            "rst in answer to the TLS hello; attempts [plain:rst,split-host:rst]: \
             the attempt budget is spent"
        );
        // One second in all: the wait is cut to it, and a silence that
        // ends there says nothing of the path.
        let mut r = route(&c);
        r.budget.total = Duration::from_secs(1);
        let fake = Fake::<Answer>::new([hello(Event::NoResponse)]);
        let l = fake.lookup(&r).await;
        assert_eq!(l.attempts, ["plain:budget"]);
        assert!(
            l.error
                .unwrap()
                .detail
                .ends_with("; attempts [plain:budget]: the attempt budget is spent")
        );
        let waits: Vec<Duration> = fake.sent.borrow().iter().map(|s| s.2).collect();
        assert!(waits[0] <= Duration::from_secs(1), "{waits:?}");
    }

    #[tokio::test]
    async fn a_chain_without_plain_compares_a_reset_with_plain_sending() {
        // Plain is reset too: a censor; the next strategy works.
        let c = chain(&["split-host", "tlsrec-host"]);
        let fake = Fake::new([
            hello(Event::RstBeforeData),
            hello(Event::RstBeforeData),
            ok("192.0.2.1"),
            ok("2001:db8::1"),
        ]);
        let l = fake.lookup(&route(&c)).await;
        assert_eq!(l.attempts, ["split-host:rst", "none:rst", "tlsrec-host:ok"]);
        assert_eq!(l.strategy.as_deref(), Some("tlsrec-host"));
        assert_eq!(
            fake.sent(),
            sent(&[
                ("A", "split@host+1"),
                ("A", "none"),
                ("A", TLSREC),
                ("AAAA", TLSREC)
            ])
        );
        // Plain works: the trick broke the connection. The AAAA query
        // sends plainly at once, and no strategy is named.
        let c = chain(&["split-host"]);
        let fake = Fake::new([
            hello(Event::RstBeforeData),
            ok("192.0.2.1"),
            ok("2001:db8::1"),
        ]);
        let l = fake.lookup(&route(&c)).await;
        assert_eq!(l.attempts, ["split-host:rst", "none:ok"]);
        assert_eq!(l.strategy, None);
        assert_eq!(l.text(), "192.0.2.1, 2001:db8::1");
        assert_eq!(
            fake.sent(),
            sent(&[("A", "split@host+1"), ("A", "none"), ("AAAA", "none")])
        );
    }

    #[tokio::test]
    async fn the_aaaa_query_walks_on_from_what_worked_for_a() {
        let c = chain(&["plain", "split-host", "tlsrec-host"]);
        let fake = Fake::new([
            hello(Event::RstBeforeData),
            hello(Event::RstBeforeData),
            ok("192.0.2.1"),
            // The AAAA query: what worked for A is reset now; plain is
            // known blocked, nothing heavier is left.
            hello(Event::RstBeforeData),
        ]);
        let l = fake.lookup(&route(&c)).await;
        assert_eq!(
            l.attempts,
            ["plain:rst", "split-host:rst", "tlsrec-host:ok"]
        );
        assert_eq!(l.addresses, [IpAddr::from([192, 0, 2, 1])]);
        let (rtype, f) = l.partial.unwrap();
        assert_eq!((rtype, f.kind), (RecordType::Aaaa, Kind::Refused));
        assert_eq!(
            f.detail,
            "rst in answer to the TLS hello; attempts [tlsrec-host:rst]: every strategy of the \
             chain failed"
        );
        assert_eq!(fake.sent().last().unwrap(), &("AAAA", TLSREC.to_owned()));
        assert_eq!(fake.sent().len(), 4);
    }

    #[tokio::test]
    async fn an_answer_after_the_handshake_ends_the_walk() {
        // The hello was answered: an HTTP error is the upstream's answer,
        // not a reason to try the next strategy.
        let c = chain(&["plain", "tlsrec-host"]);
        let fake = Fake::new([
            after_hello(Kind::HttpStatus, "HTTP 500"),
            after_hello(Kind::HttpStatus, "HTTP 500"),
        ]);
        let l = fake.lookup(&route(&c)).await;
        assert_eq!(l.attempts, ["plain:ok"]);
        assert_eq!(l.strategy, None);
        assert_eq!(l.text(), "failed (http_status: HTTP 500)");
        assert_eq!(fake.sent(), sent(&[("A", "none"), ("AAAA", "none")]));
        // A certificate that does not verify, after a trick got through.
        let c = chain(&["tlsrec-host", "split-host"]);
        let fake = Fake::new([
            after_hello(Kind::Certificate, "unknown issuer"),
            ok("2001:db8::1"),
        ]);
        let l = fake.lookup(&route(&c)).await;
        assert_eq!(l.attempts, ["tlsrec-host:ok"]);
        assert_eq!(l.strategy.as_deref(), Some("tlsrec-host"));
        assert_eq!(
            l.text(),
            "2001:db8::1 (A query failed: certificate: unknown issuer)"
        );
        assert_eq!(fake.sent(), sent(&[("A", TLSREC), ("AAAA", TLSREC)]));
    }

    #[tokio::test]
    async fn an_unreachable_upstream_is_not_asked_twice() {
        let c = chain(&["plain", "tlsrec-host"]);
        let fake = Fake::<Answer>::new([hello(Event::ConnectError)]);
        let l = fake.lookup(&route(&c)).await;
        assert_eq!(l.attempts, ["plain:connect_error"]);
        assert_eq!(
            l.text(),
            "failed (connect_error: no TCP connection to 10.0.2.7:443; attempts \
             [plain:connect_error]: the server cannot be reached)"
        );
        assert_eq!(fake.sent().len(), 1);
    }

    #[tokio::test]
    async fn an_alert_to_plain_sending_is_the_upstreams_answer() {
        // The trick gets an alert, then plain sending too: the upstream
        // refuses; the AAAA query is not made.
        let c = chain(&["split-host"]);
        let fake = Fake::<Answer>::new([hello(Event::TlsAlert(50)), hello(Event::TlsAlert(40))]);
        let l = fake.lookup(&route(&c)).await;
        assert_eq!(
            l.attempts,
            ["split-host:tls_alert(50)", "none:tls_alert(40)"]
        );
        assert_eq!(
            l.text(),
            "failed (refused: tls_alert(40) in answer to the TLS hello; attempts \
             [split-host:tls_alert(50),none:tls_alert(40)])"
        );
        assert_eq!(fake.sent().len(), 2);
    }

    #[tokio::test]
    async fn a_known_upstream_starts_from_its_hint() {
        let c = chain(&["plain", "tlsrec-host"]);
        let mut r = route(&c);
        r.hint = Hint {
            working: Some(1),
            ..Hint::default()
        };
        let fake = Fake::new([ok("192.0.2.1"), ok("2001:db8::1")]);
        let l = fake.lookup(&r).await;
        assert_eq!(l.attempts, ["tlsrec-host:ok"]);
        assert_eq!(fake.sent(), sent(&[("A", TLSREC), ("AAAA", TLSREC)]));
    }

    #[test]
    fn the_lookup_keeps_the_smallest_ttl() {
        let with_ttl = |addr: &str, ttl| {
            answer(0, &[addr]).map(|a| Answer {
                ttl: Some(ttl),
                ..a
            })
        };
        let l = combine(with_ttl("192.0.2.1", 300), with_ttl("2001:db8::1", 60));
        assert_eq!(l.ttl, Some(60));
        // Of the query that answered, or of the one that had records.
        let l = combine(with_ttl("192.0.2.1", 300), failed(Kind::Timeout));
        assert_eq!(l.ttl, Some(300));
        let l = combine(failed(Kind::Timeout), with_ttl("2001:db8::1", 30));
        assert_eq!(l.ttl, Some(30));
        let l = combine(with_ttl("192.0.2.1", 300), answer(0, &[]));
        assert_eq!(l.ttl, Some(300));
        assert_eq!(combine(answer(3, &[]), answer(3, &[])).ttl, None);
        assert_eq!(
            combine(failed(Kind::Timeout), failed(Kind::Timeout)).ttl,
            None
        );
    }

    /// The proxy's side of a walk: a rate limit that holds plain attempts
    /// back while `limited`, and what was reported.
    #[derive(Default)]
    struct Recorder {
        limited: bool,
        log: std::sync::Mutex<Vec<String>>,
    }

    impl Recorder {
        fn log(&self) -> Vec<String> {
            self.log.lock().unwrap().clone()
        }

        fn push(&self, s: String) {
            self.log.lock().unwrap().push(s);
        }
    }

    impl Feedback for Recorder {
        fn plain_may_start(&self) -> bool {
            self.push(format!("plain_may_start={}", !self.limited));
            !self.limited
        }

        fn plain_starts(&self) {
            self.push("plain_starts".to_owned());
        }

        fn recorded(&self, event: Event, attempts: &Attempts) {
            self.push(format!("{event} plain={:?}", attempts.learned().plain));
        }

        fn answered(&self, _: &Attempts, working: Option<&str>) {
            self.push(format!("answered {}", working.unwrap_or("-")));
        }
    }

    #[tokio::test]
    async fn the_proxy_hears_every_attempt_and_the_answer() {
        let c = chain(&["plain", "tlsrec-host"]);
        let recorder = Recorder::default();
        let mut r = route(&c);
        r.feedback = Some(&recorder);
        let fake = Fake::new([
            hello(Event::RstBeforeData),
            ok("192.0.2.1"),
            ok("2001:db8::1"),
        ]);
        let l = fake.lookup(&r).await;
        assert_eq!(l.attempts, ["plain:rst", "tlsrec-host:ok"]);
        assert_eq!(
            recorder.log(),
            [
                // The A query: plain is asked of the rate limit first.
                "plain_may_start=true",
                "rst plain=Some(Blocked)",
                "ok plain=Some(Blocked)",
                "answered tlsrec-host",
                // The AAAA query starts with what worked: no plain attempt.
                "ok plain=None",
                "answered tlsrec-host",
            ]
        );
        // An answered hello without a DNS answer is no success.
        let recorder = Recorder::default();
        let mut r = route(&c);
        r.feedback = Some(&recorder);
        let fake = Fake::new([
            after_hello(Kind::HttpStatus, "HTTP 500"),
            after_hello(Kind::HttpStatus, "HTTP 500"),
        ]);
        fake.lookup(&r).await;
        assert!(
            !recorder.log().iter().any(|l| l.starts_with("answered")),
            "{:?}",
            recorder.log()
        );
    }

    #[tokio::test]
    async fn a_plain_attempt_the_rate_limit_holds_back_is_skipped() {
        let c = chain(&["plain", "tlsrec-host"]);
        let recorder = Recorder {
            limited: true,
            ..Recorder::default()
        };
        let mut r = route(&c);
        r.feedback = Some(&recorder);
        let fake = Fake::new([ok("192.0.2.1"), ok("2001:db8::1")]);
        let l = fake.lookup(&r).await;
        assert_eq!(l.attempts, ["plain:rate_limited", "tlsrec-host:ok"]);
        assert_eq!(fake.sent(), sent(&[("A", TLSREC), ("AAAA", TLSREC)]));
        assert_eq!(recorder.log()[0], "plain_may_start=false");
        assert!(recorder.log().contains(&"answered tlsrec-host".to_owned()));

        // Nothing heavier after the skip: the walk ends on the last attempt.
        let c = chain(&["tlsrec-host", "plain"]);
        let mut r = route(&c);
        r.feedback = Some(&recorder);
        let fake = Fake::<Answer>::new([hello(Event::RstBeforeData)]);
        let l = fake.lookup(&r).await;
        assert_eq!(l.attempts, ["tlsrec-host:rst", "none:rate_limited"]);
        let f = l.error.unwrap();
        assert_eq!(f.kind, Kind::Refused);
        assert!(
            f.detail.ends_with(
                "attempts [tlsrec-host:rst,none:rate_limited]: every strategy of the chain failed"
            ),
            "{f}"
        );

        // A chain of plain sending only: no attempt yet, so plain after all.
        let c = chain(&["plain"]);
        let recorder = Recorder {
            limited: true,
            ..Recorder::default()
        };
        let mut r = route(&c);
        r.feedback = Some(&recorder);
        let fake = Fake::new([ok("192.0.2.1"), ok("2001:db8::1")]);
        let l = fake.lookup(&r).await;
        assert_eq!(l.attempts, ["plain:ok"]);
        assert_eq!(
            &recorder.log()[..2],
            ["plain_may_start=false", "plain_starts"]
        );
    }

    #[tokio::test]
    async fn an_attempt_past_the_lookups_deadline_is_a_spent_budget() {
        let past = Some(Instant::now());
        let a = within(past, std::future::pending::<Result<Attempt<Answer>>>())
            .await
            .unwrap();
        assert_eq!(a.event, Event::BudgetSpent);
        assert_eq!(
            a.result.unwrap_err().to_string(),
            "timeout: the lookup's time ran out"
        );
        // Before it, the attempt as it ends.
        let later = Some(Instant::now() + Duration::from_secs(60));
        let a = within(later, std::future::ready(Ok(ok("192.0.2.1"))))
            .await
            .unwrap();
        assert_eq!(a, ok("192.0.2.1"));
    }

    // ------------------------------------------------------------------
    // DNS over TLS: one walk for both queries

    /// A DNS-over-TLS connection whose hello was answered, with the A and
    /// the AAAA query's results.
    fn both(a: Result<Answer, Failure>, aaaa: Result<Answer, Failure>) -> Attempt<Both> {
        Attempt {
            event: Event::Answered,
            result: Ok((a, aaaa)),
        }
    }

    #[tokio::test]
    async fn a_dot_lookup_walks_the_chain_once_for_both_queries() {
        let c = chain(&["plain", "tlsrec-host"]);
        let recorder = Recorder::default();
        let mut r = route(&c);
        r.feedback = Some(&recorder);
        let fake = Fake::new([
            hello(Event::RstBeforeData),
            both(answer(0, &["192.0.2.1"]), answer(0, &["2001:db8::1"])),
        ]);
        let l = fake.lookup(&r).await;
        assert_eq!(l.attempts, ["plain:rst", "tlsrec-host:ok"]);
        assert_eq!(l.strategy.as_deref(), Some("tlsrec-host"));
        assert_eq!(l.text(), "192.0.2.1, 2001:db8::1");
        assert_eq!(fake.sent(), sent(&[("both", "none"), ("both", TLSREC)]));
        // The success is reported once: one connection.
        assert_eq!(
            recorder.log(),
            [
                "plain_may_start=true",
                "rst plain=Some(Blocked)",
                "ok plain=Some(Blocked)",
                "answered tlsrec-host",
            ]
        );
    }

    #[tokio::test]
    async fn a_dot_lookup_with_one_answer_is_partial_and_a_success() {
        let c = chain(&["plain"]);
        let recorder = Recorder::default();
        let mut r = route(&c);
        r.feedback = Some(&recorder);
        let fake = Fake::new([both(
            answer(0, &["192.0.2.1"]),
            Err(Failure::new(Kind::BadResponse, "closed")),
        )]);
        let l = fake.lookup(&r).await;
        assert_eq!(
            l.text(),
            "192.0.2.1 (AAAA query failed: bad_response: closed)"
        );
        assert_eq!(l.attempts, ["plain:ok"]);
        assert!(recorder.log().contains(&"answered plain".to_owned()));
        // Neither answered: the hello was, but the connection did not
        // work. The A query's failure is the lookup's.
        let recorder = Recorder::default();
        let mut r = route(&c);
        r.feedback = Some(&recorder);
        let fake = Fake::new([both(failed(Kind::BadResponse), failed(Kind::BadMessage))]);
        let l = fake.lookup(&r).await;
        assert_eq!(l.text(), "failed (bad_response: x)");
        assert!(
            !recorder.log().iter().any(|l| l.starts_with("answered")),
            "{:?}",
            recorder.log()
        );
    }

    #[tokio::test]
    async fn a_dot_lookup_that_no_hello_got_through_fails_both_queries() {
        let c = chain(&["plain", "split-host"]);
        let fake = Fake::<Both>::new([hello(Event::RstBeforeData), hello(Event::RstBeforeData)]);
        let l = fake.lookup(&route(&c)).await;
        assert_eq!(l.attempts, ["plain:rst", "split-host:rst"]);
        assert_eq!((l.rcode, &l.partial, &l.strategy), (None, &None, &None));
        assert_eq!(
            l.text(),
            "failed (refused: rst in answer to the TLS hello; attempts \
             [plain:rst,split-host:rst]: every strategy of the chain failed)"
        );
        assert_eq!(fake.sent().len(), 2);
    }

    #[test]
    fn an_upstream_prints_as_it_is_read() {
        for s in [
            "https://dns.example/dns-query@10.0.2.7",
            "https://dns.example:8443/q?x=1@10.0.2.7",
            "https://dns.example./a@b@[2001:db8::1]",
            "https://dns.example:853/q@10.0.2.7",
            "tls://dns.example@10.0.2.7",
            "tls://dns.example:443@[2001:db8::1]",
            "tls://dns.example.:8853@10.0.2.7",
        ] {
            let u = upstream(s).unwrap();
            assert_eq!(u.to_string(), s);
            assert_eq!(upstream(&u.to_string()).unwrap(), u);
        }
        assert_eq!(
            upstream("HTTPS://DNS.example:443/q@2001:db8::1")
                .unwrap()
                .to_string(),
            "https://dns.example/q@[2001:db8::1]"
        );
        assert_eq!(
            upstream("TLS://DNS.example:853@10.0.2.7")
                .unwrap()
                .to_string(),
            "tls://dns.example@10.0.2.7"
        );
    }

    /// Names, each as a DoH URL's server and as a DoT `host`: the forms
    /// the guards below hold the two readers to.
    fn names() -> Vec<String> {
        let long3 = vec!["a".repeat(63); 3].join(".");
        let mut names: Vec<String> = [
            "dns.example",
            "DNS.Example",
            "dns.example.",
            "dns_x.example",
            "localhost",
            "a.b-c.d1",
            "xn--bcher-kva.example",
            "0x1f",
            "a.0x1f",
            "a.123",
            "123a.example",
            "a.123a",
            "-a.example",
            "a-.example",
            "a..example",
            ".example",
            "10.0.2.7",
            "[2001:db8::1]",
            "2001:db8::1",
            "",
            "dns example",
            "dné.example",
            "0",
            "a.0x",
            "a.0xg",
            "a.1-2",
        ]
        .map(str::to_owned)
        .to_vec();
        names.push(format!("{}.example", "a".repeat(63)));
        names.push(format!("{}.example", "a".repeat(64)));
        // 253 bytes, then 254; the trailing dot counts.
        names.push(format!("{}.{}", long3, "a".repeat(61)));
        names.push(format!("{}.{}", long3, "a".repeat(62)));
        names.push(format!("{}.{}.", long3, "a".repeat(60)));
        names.push(format!("{}.{}.", long3, "a".repeat(61)));
        names
    }

    /// The config crate reads `dns.upstream.url` by its own copy of
    /// [`Upstream::from_str`]'s rules: both must take the same URLs to the
    /// same server, port and path, and refuse the same ones.
    #[test]
    fn the_config_file_reads_an_upstream_url_as_the_command_line_does() {
        let mut urls: Vec<String> = names()
            .iter()
            .filter(|n| !n.contains(':'))
            .map(|n| format!("https://{n}/q"))
            .collect();
        urls.extend(
            [
                "https://dns.example/dns-query",
                "HTTPS://dns.example/dns-query",
                "https://dns.example:8443/dns-query",
                "https://dns.example:443/q?name=x&type=A",
                "https://dns.example/",
                "https://dns.example/a@b",
                "https://[2001:db8::1]/q",
                "https://user@dns.example/q",
                "https://dns.example:0/q",
                "https://dns.example:65536/q",
                "https://dns.example:/q",
                "https://dns.example:x/q",
                "https://dns.example",
                "http://dns.example/q",
                "tls://dns.example/q",
                "dns.example/q",
                "https:///q",
                "https://dns.example/q#frag",
                "https://dns.example/q r",
            ]
            .map(str::to_owned),
        );
        let mut accepted = Vec::new();
        for url in &urls {
            let cli = upstream(&format!("{url}@192.0.2.53"));
            let file = meltem_config::parse(&format!(
                "schema = 1\n[[dns.upstream]]\nname = \"u\"\nurl = '{url}'\nbootstrap = [\"192.0.2.53\"]\n"
            ));
            match (cli, file) {
                (Ok(cli), Ok(loaded)) => {
                    let dns = loaded.config.dns.expect("a [dns] section");
                    assert_eq!(upstreams(&dns.upstreams[0]), [cli], "{url}");
                    accepted.push(url);
                }
                (Err(_), Err(_)) => {}
                (cli, file) => panic!(
                    "{url}: the command line says {:?}, the file {:?}",
                    cli.map(|u| u.to_string()),
                    file.map(|l| l.config.dns.map(|d| upstreams(&d.upstreams[0])))
                ),
            }
        }
        // Not a list both refuse whole.
        assert_eq!(accepted.len(), 20, "{accepted:#?}");
    }

    /// The same for DNS over TLS: `tls://SERVER[:PORT]@IP` on the command
    /// line, `host` and `port` in the file.
    #[test]
    fn the_config_file_reads_a_dot_upstream_as_the_command_line_does() {
        let same = |cli: Result<Upstream, String>,
                    file: Result<meltem_config::Loaded, meltem_config::Error>,
                    what: &str| {
            match (cli, file) {
                (Ok(cli), Ok(loaded)) => {
                    let dns = loaded.config.dns.expect("a [dns] section");
                    assert_eq!(upstreams(&dns.upstreams[0]), [cli], "{what}");
                    true
                }
                (Err(_), Err(_)) => false,
                (cli, file) => panic!(
                    "{what}: the command line says {:?}, the file {:?}",
                    cli.map(|u| u.to_string()),
                    file.map(|l| l.config.dns.map(|d| upstreams(&d.upstreams[0])))
                ),
            }
        };
        let file = |host: &str, port: &str| {
            meltem_config::parse(&format!(
                "schema = 1\n[[dns.upstream]]\nname = \"u\"\nproto = \"dot\"\nhost = '{host}'\n{port}bootstrap = [\"192.0.2.53\"]\n"
            ))
        };
        // A port goes in `port` in the file: a host with a colon is not a
        // name there, and `SERVER:PORT` is the command line's form.
        let mut accepted = 0;
        for name in names().iter().filter(|n| !n.contains(':')) {
            let cli = upstream(&format!("tls://{name}@192.0.2.53"));
            accepted += usize::from(same(cli, file(name, ""), name));
        }
        assert_eq!(accepted, 14);
        for port in ["853", "8853", "443", "1", "65535", "0", "65536", "-1"] {
            let cli = upstream(&format!("tls://dns.example:{port}@192.0.2.53"));
            same(cli, file("dns.example", &format!("port = {port}\n")), port);
        }
    }

    #[test]
    fn a_profile_matches_the_upstream_as_a_tls_connection() {
        let config = meltem_config::parse(
            "schema = 1
[[strategy]]
name = \"t\"
ops = [ { op = \"tlsrec\", at = \"host+1\" } ]
[[profile]]
name = \"http\"
match = { proto = \"http\" }
chain = [\"t\"]
[[profile]]
name = \"doh\"
match = { hostlist = [\"dns.example\"], ipset = [\"10.0.2.0/24\"], ports = [443], proto = \"tls\" }
chain = [\"t\"]
[[profile]]
name = \"dot\"
match = { ports = [853] }
chain = [\"t\"]
",
        )
        .unwrap()
        .config;
        let profile = |s: &str| {
            let u = upstream(s).unwrap();
            config.profile_for(&facts(&u)).map(|p| p.name.clone())
        };
        assert_eq!(
            profile("https://dns.example/dns-query@10.0.2.7").as_deref(),
            Some("doh")
        );
        // An IPv4-mapped address is its IPv4 address.
        assert_eq!(
            profile("https://dns.example/dns-query@::ffff:10.0.2.7").as_deref(),
            Some("doh")
        );
        for other in [
            "https://other.example/dns-query@10.0.2.7",
            "https://dns.example/dns-query@10.0.3.7",
            "https://dns.example:8443/dns-query@10.0.2.7",
        ] {
            assert_eq!(profile(other), None, "{other}");
        }
        // DNS over TLS: port 853, TLS.
        assert_eq!(
            profile("tls://dns.example@10.0.2.7").as_deref(),
            Some("dot")
        );
        assert_eq!(
            profile("tls://dns.example:443@10.0.2.7").as_deref(),
            Some("doh")
        );
    }
}
