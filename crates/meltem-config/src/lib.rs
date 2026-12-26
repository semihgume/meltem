//! Schema 1 of the meltem configuration file.
//!
//! A key that is reserved but that this version of the proxy does not
//! implement is refused with a "not supported in this version" error instead
//! of being accepted and ignored, and unknown keys are errors too, so a typo
//! never passes silently. Operations are built with the same `Position::from_str` and
//! `Op::build` as the command-line short form, so both accept exactly the
//! same strategy language.
//!
//! The top-level `[[upstream]]` is a SOCKS5 proxy (`name`, `addr`, `auth`)
//! that a profile hands its connections to with `upstream = "NAME"` (or a
//! list of names) in place of `chain`, or with `on_unsolvable` when no
//! strategy can help. `[udp]` turns the UDP relay of SOCKS5 clients on.
//! `[dns]` takes up to [`DNS_UPSTREAMS_MAX`] `[[dns.upstream]]` (DNS over
//! HTTPS with `url`, or DNS over TLS with `proto = "dot"`, `host` and
//! `port`; each with up to [`DNS_BOOTSTRAP_MAX`] `bootstrap` addresses) and
//! `cacert`, `ipv6`, `happy_eyeballs_delay`, `fallback`, `bogus_ips` and
//! `cache`. The refused keys are the `Unsupported` fields of the raw
//! structs below.
#![forbid(unsafe_code)]

mod matching;

use core::str::FromStr;
use core::time::Duration;
use std::collections::HashSet;
use std::ffi::OsString;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::Range;
use std::path::{Path, PathBuf};

pub use matching::{BadHost, Facts, HostList, Match, MatchProto, NameRegex, list_entries};
pub use meltem_frontend::Protocol;
pub use meltem_frontend::acl::Cidr;
use meltem_strategy::{
    FakePayload, FakeTtl, Op, OpError, OpParams, Position, TlsMod, TtlParam, UdpPayload,
    check_strategy, fake_warnings, level,
};
use serde::Deserialize;
use toml::{Spanned, Value};

/// The only schema version this build understands.
pub const SCHEMA: i64 = 1;

/// The largest list file (`match.hostlist`, `match.ipset`) read.
pub const MAX_LIST_BYTES: u64 = 64 << 20;

/// Upper bound of `limits.max_connections` (and `--max-connections`): far
/// above any file-descriptor limit, and well below what tokio's semaphore
/// accepts (it panics above `Semaphore::MAX_PERMITS`).
pub const MAX_CONNECTIONS_LIMIT: usize = 1 << 20;

/// The largest `engine.first_data_max`: one whole TLS record (16 384 bytes
/// of payload and the 5-byte header).
pub const FIRST_DATA_MAX_LIMIT: usize = 16_389;

/// The smallest `engine.first_data_max`: a ClientHello padded as RFC 7685
/// suggests (512 bytes) in its record. Less cuts common ClientHellos short.
pub const FIRST_DATA_MAX_MIN: usize = 517;

/// Bounds of the `[engine]` values and of `limits.idle_timeout`. The lower
/// ones catch a slip such as `1ms` for `1s`, which would quietly relay
/// first data without a strategy or count every attempt as dropped.
const FIRST_DATA_WAIT_MIN: Duration = Duration::from_millis(50);
const FIRST_DATA_WAIT_MAX: Duration = Duration::from_secs(10);
const NO_RESPONSE_MIN: Duration = Duration::from_secs(1);
const ATTEMPTS_MAX: usize = 10;
const ATTEMPT_TOTAL_MIN: Duration = Duration::from_secs(2);
const ATTEMPT_TOTAL_MAX: Duration = Duration::from_secs(60);
const CACHE_TTL_MIN: Duration = Duration::from_secs(10);
const CACHE_TTL_MAX: Duration = Duration::from_secs(7 * 24 * 3600);
const IDLE_TIMEOUT_MIN: Duration = Duration::from_secs(10);
/// `engine.plain_interval`, unless it is zero (no limit).
const PLAIN_INTERVAL_MIN: Duration = Duration::from_secs(1);
const PLAIN_INTERVAL_MAX: Duration = Duration::from_secs(3600);
const IDLE_TIMEOUT_MAX: Duration = Duration::from_secs(24 * 3600);
/// The largest `udp.max_associations`: each holds up to four sockets.
pub const UDP_ASSOCIATIONS_MAX: usize = 4096;
/// The most `engine.block_hosts` entries.
pub const BLOCK_HOSTS_MAX: usize = 1024;
/// The most `[[dns.upstream]]`, and the most `bootstrap` addresses of one.
pub const DNS_UPSTREAMS_MAX: usize = 4;
pub const DNS_BOOTSTRAP_MAX: usize = 4;
/// The most `engine.block_marks` entries, and the longest one in bytes. The
/// marks are looked for in the first 4 KB of each plain HTTP answer.
pub const BLOCK_MARKS_MAX: usize = 32;
pub const BLOCK_MARK_LEN_MAX: usize = 256;

/// A validated configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    pub listen: Listen,
    pub acl: Acl,
    pub limits: Limits,
    pub udp: Udp,
    pub log: Log,
    pub engine: Engine,
    pub strategies: Vec<Strategy>,
    pub profiles: Vec<Profile>,
    /// `[[upstream]]`: the proxies a profile can hand its connections to.
    /// Their names differ.
    pub upstreams: Vec<Upstream>,
    /// `[dns]`; `None` (no section): names are looked up with the system
    /// resolver.
    pub dns: Option<Dns>,
}

/// The resolver (`[dns]`): names are looked up over DNS over HTTPS or DNS
/// over TLS. There is no default server, a failed lookup is an error, and
/// the system resolver is not asked unless `fallback` says so. The
/// connection to the server goes through the profiles like any other TLS
/// connection ([`DnsUpstream::facts`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dns {
    /// The `[[dns.upstream]]`, at least one, in file order: the order in
    /// which they are asked (ordered failover), each by its addresses in
    /// order. Their names differ.
    pub upstreams: Vec<DnsUpstream>,
    /// PEM files whose certificates are trusted for the connections to the
    /// servers besides the system roots (`dns.cacert`), in file order. Relative
    /// paths are taken from the config file's directory; the files are not
    /// read here.
    pub cacerts: Vec<PathBuf>,
    /// `dns.ipv6`: connect to the IPv6 addresses of a looked-up name too
    /// (the default). `false`: only to its IPv4 addresses.
    pub ipv6: bool,
    /// `dns.happy_eyeballs_delay`: how long a connect to one address of a
    /// name may stay unanswered before the next address is tried beside it
    /// (RFC 8305's connection attempt delay).
    pub happy_eyeballs_delay: Duration,
    /// `dns.fallback = "system"`: ask the system resolver for a name when
    /// no upstream answered. Off by default: it shows the name to the
    /// network and may bring a forged answer.
    pub fallback: bool,
    /// `dns.bogus_ips`: addresses that are never an answer of the system
    /// resolver (a network's block page), for `fallback`.
    pub bogus_ips: Vec<Cidr>,
    /// `dns.cache`: the answer cache.
    pub cache: DnsCache,
}

/// `dns.cache`: how many names the answer cache holds, and for how long.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsCache {
    pub max_entries: usize,
    /// The bounds of an answer's time to live.
    pub min_ttl: Duration,
    pub max_ttl: Duration,
    /// "No such name" and "no address" live this long.
    pub negative_ttl: Duration,
}

impl Default for DnsCache {
    fn default() -> Self {
        DnsCache {
            max_entries: 4096,
            min_ttl: Duration::from_secs(60),
            max_ttl: Duration::from_secs(24 * 3600),
            negative_ttl: Duration::from_secs(5 * 60),
        }
    }
}

/// The default of `dns.happy_eyeballs_delay`, also without `[dns]`.
pub const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);

/// A DNS server (`[[dns.upstream]]`): DNS over HTTPS (`proto = "doh"`, the
/// default, with `url`) or DNS over TLS (`proto = "dot"`, with `host` and
/// `port`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsUpstream {
    pub name: String,
    /// How the server is asked.
    pub proto: DnsProto,
    /// The server's name (from `url`, or `host`), in lower case (a trailing
    /// dot kept, as `--dns-upstream` keeps it): the SNI, the name the
    /// certificate must have, and DoH's `Host`. Never asked of a resolver.
    pub host: String,
    /// From `url` or `port`; else the protocol's port (443, 853).
    pub port: u16,
    /// The target of DoH's `POST`, from `url`: `/dns-query`, for example.
    /// Empty for DNS over TLS.
    pub path: String,
    /// The server's addresses (`bootstrap`), connected to instead of
    /// resolving `host`, tried in this order: at least one, at most
    /// [`DNS_BOOTSTRAP_MAX`], no two the same.
    pub bootstrap: Vec<IpAddr>,
}

/// How a DNS server is asked (`dns.upstream.proto`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DnsProto {
    /// DNS over HTTPS (RFC 8484), `doh`: the default.
    Doh,
    /// DNS over TLS (RFC 7858), `dot`.
    Dot,
}

impl DnsProto {
    /// Its name in the file, as the result line's `dns=` writes it.
    pub fn name(self) -> &'static str {
        match self {
            DnsProto::Doh => "doh",
            DnsProto::Dot => "dot",
        }
    }

    /// In words.
    pub fn title(self) -> &'static str {
        match self {
            DnsProto::Doh => "DNS over HTTPS",
            DnsProto::Dot => "DNS over TLS",
        }
    }

    /// Short.
    pub fn abbr(self) -> &'static str {
        match self {
            DnsProto::Doh => "DoH",
            DnsProto::Dot => "DoT",
        }
    }

    /// The server's port when none is given.
    pub fn default_port(self) -> u16 {
        match self {
            DnsProto::Doh => 443,
            DnsProto::Dot => 853,
        }
    }
}

impl DnsUpstream {
    /// What a profile's `match` sees of a connection to the server at
    /// `bootstrap` (one of its addresses): its name, that address, its port
    /// and TLS, as for a client's connection.
    pub fn facts(&self, bootstrap: IpAddr) -> Facts<'_> {
        Facts {
            port: self.port,
            name: Some(&self.host),
            ip: Some(bootstrap.to_canonical()),
            proto: Some(MatchProto::Tls),
        }
    }
}

/// The automatic engine (`[engine]`).
#[derive(Debug, Clone, PartialEq)]
pub struct Engine {
    /// How long the client's first data is buffered.
    pub first_data_wait: Duration,
    /// The most bytes of first data buffered.
    pub first_data_max: usize,
    /// The wait for the server's first bytes after an attempt.
    pub no_response_timeout: Duration,
    /// Attempts per connection (`attempt_budget.attempts`).
    pub attempts: usize,
    /// The time all attempts of a connection may take together
    /// (`attempt_budget.total`); longer than `no_response_timeout`.
    pub attempt_total: Duration,
    pub cache: EngineCache,
    /// The HTTP methods whose request may be sent again on a new
    /// connection: some of GET, HEAD and OPTIONS, in file order.
    pub replay_http_methods: Vec<ReplayMethod>,
    /// Hosts a censor redirects blocked plain HTTP requests to: a 3xx
    /// whose `Location` names one of them (or a name below one) is
    /// `http_block`. Lower case; IP addresses in canonical form.
    pub block_hosts: Vec<String>,
    /// Strings of a censor's block page: a plain HTTP answer whose first
    /// 4 KB contain one is `http_block`.
    pub block_marks: Vec<String>,
    /// The least time between two plain attempts to one (IP, port); zero:
    /// no limit.
    pub plain_interval: Duration,
    /// Where the working strategies of the cache are kept across restarts
    /// (`engine.cache_file`); `None`: nowhere. Relative paths are taken
    /// from the config file's directory.
    pub cache_file: Option<PathBuf>,
}

/// The result cache (`engine.cache`). It lives in memory; its working
/// strategies are written to `engine.cache_file` if that is set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineCache {
    pub max_entries: usize,
    /// A strategy that worked.
    pub ttl_ok: Duration,
    /// A strategy that failed, and a blocked plain connection.
    pub ttl_fail: Duration,
    /// A plain connection that worked.
    pub ttl_plain_ok: Duration,
    /// A tunnel record: how long a target the classifier called
    /// unsolvable goes to its profile's `on_unsolvable` upstream before
    /// the direct path is tried again.
    pub ttl_tunnel: Duration,
    /// Keep the cache in [`CACHE_FILE`] in the state directory, unless
    /// `engine.cache_file` or the command line names a file.
    pub persist: bool,
}

/// An HTTP method whose request is safe to send twice (RFC 9110, 9.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayMethod {
    Get,
    Head,
    Options,
}

impl ReplayMethod {
    pub const ALL: [ReplayMethod; 3] =
        [ReplayMethod::Get, ReplayMethod::Head, ReplayMethod::Options];

    /// The method as it appears in a request line.
    pub fn as_str(self) -> &'static str {
        match self {
            ReplayMethod::Get => "GET",
            ReplayMethod::Head => "HEAD",
            ReplayMethod::Options => "OPTIONS",
        }
    }

    fn from_name(name: &str) -> Option<ReplayMethod> {
        ReplayMethod::ALL.into_iter().find(|m| m.as_str() == name)
    }
}

/// `GET`, `GET and HEAD`, `GET, HEAD and OPTIONS`.
pub fn method_list(methods: &[ReplayMethod]) -> String {
    let names: Vec<&str> = methods.iter().map(|m| m.as_str()).collect();
    match names.as_slice() {
        [] => String::new(),
        [one] => (*one).to_owned(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// A duration in its largest whole unit: `5m`, `10s`, `1500ms`.
pub fn format_duration(d: Duration) -> String {
    let ms = d.as_millis();
    for (unit, size) in [("h", 3_600_000), ("m", 60_000), ("s", 1_000)] {
        if ms > 0 && ms.is_multiple_of(size) {
            return format!("{}{unit}", ms / size);
        }
    }
    format!("{ms}ms")
}

#[derive(Debug, Clone, PartialEq)]
pub struct Listen {
    pub addrs: Vec<SocketAddr>,
    /// Protocols served on every listener, each at most once; by default
    /// SOCKS5 and HTTP CONNECT.
    pub protocols: Vec<Protocol>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Acl {
    pub deny_private: bool,
    pub allow: Vec<Cidr>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Limits {
    pub max_connections: usize,
    /// Concurrent connections from one client address; `None` (the default)
    /// leaves only `max_connections`. Every client of a loopback-only proxy
    /// has the same address, so a default here would cap the whole proxy.
    pub max_per_source: Option<usize>,
    pub handshake_timeout: Duration,
    pub connect_timeout: Duration,
    /// A relayed connection with nothing either way this long is closed.
    pub idle_timeout: Duration,
}

/// The UDP relay of SOCKS5 clients (`[udp]`).
#[derive(Debug, Clone, PartialEq)]
pub struct Udp {
    /// Serve UDP ASSOCIATE; off by default.
    pub enable: bool,
    /// Clients' associations open at once.
    pub max_associations: usize,
    /// An association with nothing relayed either way this long is closed,
    /// and a destination not sent to this long can no longer answer.
    pub idle_timeout: Duration,
}

impl Default for Udp {
    fn default() -> Udp {
        Udp {
            enable: false,
            max_associations: 64,
            // RFC 4787, REQ-5: 5 minutes recommended, not under 2.
            idle_timeout: Duration::from_secs(300),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Log {
    pub level: LogLevel,
    pub log_hostnames: Hostnames,
    pub outcome_log: OutcomeLog,
    /// How the log is written (`log.format`).
    pub format: LogFormat,
}

/// The form of the log on standard error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogFormat {
    #[default]
    Text,
    /// One JSON object per line.
    Json,
}

impl LogFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            LogFormat::Text => "text",
            LogFormat::Json => "json",
        }
    }

    pub fn from_name(s: &str) -> Option<LogFormat> {
        [LogFormat::Text, LogFormat::Json]
            .into_iter()
            .find(|f| f.as_str() == s)
    }
}

/// How destination names and addresses appear in the result line and the
/// outcome log (`log.log_hostnames`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hostnames {
    /// `false`: `<redacted>`.
    Redacted,
    /// `true`: as they are.
    Plain,
    /// `"hash"`: a keyed hash whose key is new on every start and never
    /// written, so one run's records of a target can be linked.
    Hashed,
}

impl Hostnames {
    pub fn as_str(self) -> &'static str {
        match self {
            Hostnames::Redacted => "false",
            Hostnames::Plain => "true",
            Hostnames::Hashed => "hash",
        }
    }
}

/// The JSON lines outcome log (`log.outcome_log`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutcomeLog {
    /// `false`.
    Off,
    /// `true`: `outcomes.jsonl` in the state directory.
    Default,
    /// A path: relative ones are taken from the config file's directory.
    Path(PathBuf),
}

/// Why a path that starts with `~` is refused, in the config file and on
/// the command line.
pub const TILDE: &str = "`~` is not expanded here; write the full path";

/// The outcome log's file name in the state directory.
pub const OUTCOME_FILE: &str = "outcomes.jsonl";

/// The file `engine.cache.persist = true` keeps the cache in, in
/// [`state_dir`].
pub const CACHE_FILE: &str = "cache.v1.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl LogLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            LogLevel::Error => "error",
            LogLevel::Warn => "warn",
            LogLevel::Info => "info",
            LogLevel::Debug => "debug",
            LogLevel::Trace => "trace",
        }
    }
}

/// A named list of operations.
#[derive(Debug, Clone, PartialEq)]
pub struct Strategy {
    pub name: String,
    pub ops: Vec<Op>,
}

/// Picks strategies for connections, or (with `upstream`) hands them to
/// an upstream proxy.
#[derive(Debug, Clone, PartialEq)]
pub struct Profile {
    pub name: String,
    /// Which connections it takes; the default takes every connection.
    pub matcher: Match,
    /// Strategy names, all defined; non-empty unless `upstream` is set
    /// (then empty).
    pub chain: Vec<String>,
    /// The `[[upstream]]`s every connection of the profile goes through,
    /// without a strategy (`upstream = "NAME"` or a list: the next one is
    /// tried when one is down; never a direct connection). Such a profile
    /// is chosen before the connection is made ([`Config::upstream_for`]).
    pub upstream: Vec<String>,
    /// The `[[upstream]]`s, in order, a connection of the profile is handed
    /// to once the classifier calls its target unsolvable (`on_unsolvable =
    /// "NAME"` or a list); empty (or `fail`): such a connection fails.
    pub on_unsolvable: Vec<String>,
    /// Socket options of the profile's own connections to servers.
    pub socket: SocketOptions,
    /// Its strategy works on UDP datagrams: the profile is for the UDP relay
    /// and takes no TCP connection. A profile without this takes no
    /// datagram.
    pub udp: bool,
}

/// What a profile sets on every connection it makes, as soon as it is
/// chosen (after the first data: the connection's SYN has the system's
/// values).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SocketOptions {
    /// `default_ttl`: the TTL (hop limit) of what the connection sends, but
    /// for segments a strategy gives their own.
    pub ttl: Option<u8>,
    /// `tcp_user_timeout`: how long sent data may stay unacknowledged
    /// before the kernel ends the connection.
    pub user_timeout: Option<Duration>,
}

/// An upstream proxy (`[[upstream]]`): a SOCKS5 server, such as the local
/// entry of a tunnel client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    pub name: String,
    /// Where it listens (`addr`): an address, never a name.
    pub addr: SocketAddr,
    /// The user name and password it asks for (`auth`), if any.
    pub auth: Option<UpstreamAuth>,
}

/// An upstream's user name and password (`auth = { user = "...",
/// pass_env = "VAR" }`, RFC 1929). The password is not in the file: it
/// is read from the environment variable `pass_env` when the proxy starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamAuth {
    pub user: String,
    pub pass_env: String,
}

/// An upstream must not be one of the proxy's own listeners: every
/// connection sent there would come back in. `Err` names the upstream.
/// Not checked when the file is read: `--listen` may replace its
/// addresses.
pub fn check_upstream_loop(listen: &[SocketAddr], upstreams: &[Upstream]) -> Result<(), String> {
    for u in upstreams {
        let own = listen.iter().any(|l| {
            l.port() == u.addr.port()
                && (l.ip() == u.addr.ip()
                    || (l.ip().is_unspecified() && l.is_ipv4() == u.addr.is_ipv4()))
        });
        if own {
            return Err(format!(
                "upstream `{}`: addr {} is this proxy's own listen address: its connections would come back in a loop",
                u.name, u.addr
            ));
        }
    }
    Ok(())
}

impl Default for Config {
    fn default() -> Config {
        Config {
            listen: Listen {
                addrs: vec![
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1080),
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 1080),
                ],
                protocols: Protocol::ALL.to_vec(),
            },
            acl: Acl {
                deny_private: true,
                allow: Vec::new(),
            },
            limits: Limits {
                max_connections: 512,
                max_per_source: None,
                handshake_timeout: Duration::from_secs(10),
                connect_timeout: Duration::from_secs(5),
                idle_timeout: Duration::from_secs(300),
            },
            udp: Udp::default(),
            log: Log {
                level: LogLevel::Info,
                log_hostnames: Hostnames::Redacted,
                outcome_log: OutcomeLog::Off,
                format: LogFormat::Text,
            },
            engine: Engine {
                first_data_wait: Duration::from_millis(200),
                first_data_max: FIRST_DATA_MAX_LIMIT,
                no_response_timeout: Duration::from_secs(4),
                attempts: 3,
                attempt_total: Duration::from_secs(8),
                cache: EngineCache {
                    max_entries: 10_000,
                    ttl_ok: Duration::from_secs(6 * 3600),
                    ttl_fail: Duration::from_secs(30 * 60),
                    ttl_plain_ok: Duration::from_secs(15 * 60),
                    ttl_tunnel: Duration::from_secs(6 * 3600),
                    persist: false,
                },
                replay_http_methods: ReplayMethod::ALL.to_vec(),
                block_hosts: Vec::new(),
                block_marks: Vec::new(),
                plain_interval: Duration::from_secs(10),
                cache_file: None,
            },
            strategies: Vec::new(),
            profiles: Vec::new(),
            upstreams: Vec::new(),
            dns: None,
        }
    }
}

impl Config {
    /// The first profile, in file order, whose match accepts `facts`, a TCP
    /// connection.
    pub fn profile_for(&self, facts: &Facts<'_>) -> Option<&Profile> {
        self.profiles
            .iter()
            .find(|p| p.upstream.is_empty() && !p.udp && p.matcher.accepts(facts))
    }

    /// The upstream proxies a connection goes through, in the order they
    /// are tried (at least one), decided before it is made, from what the client asked for (`asked`: the port, and the
    /// name or the address). The profiles are looked at in file order: the
    /// first that takes the connection decides, an `upstream` profile for
    /// its proxy, any other for a direct connection (`None`). No first
    /// data is there yet, so `match.proto` is not looked at; a profile
    /// whose `hostlist` or `ipset` cannot be answered from `asked` (a
    /// name asked by address, an address asked by name) does not take it.
    pub fn upstream_for(&self, asked: &Facts<'_>) -> Option<(&Profile, Vec<&Upstream>)> {
        let profile = self
            .profiles
            .iter()
            .find(|p| !p.udp && p.matcher.accepts_before_data(asked))?;
        let upstreams: Vec<&Upstream> = profile
            .upstream
            .iter()
            .filter_map(|name| self.upstreams.iter().find(|u| u.name == *name))
            .collect();
        (!upstreams.is_empty()).then_some((profile, upstreams))
    }

    /// The strategy named `name`.
    pub fn strategy(&self, name: &str) -> Option<&Strategy> {
        self.strategies.iter().find(|s| s.name == name)
    }
}

/// A parsed file and the warnings it produced (each a full sentence, prefixed
/// with `line N: ` when a line is known).
#[derive(Debug, Clone, PartialEq)]
pub struct Loaded {
    pub config: Config,
    pub warnings: Vec<String>,
}

/// Why a configuration could not be loaded.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("cannot read {}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    /// Displayed as `{path}:{line}: {message}`, `{path}: {message}`,
    /// `line {line}: {message}` or `{message}`, depending on what is known.
    #[error("{}", invalid_text(.path, .line, .message))]
    Invalid {
        path: Option<PathBuf>,
        line: Option<usize>,
        message: String,
    },
}

fn invalid_text(path: &Option<PathBuf>, line: &Option<usize>, message: &str) -> String {
    match (path, line) {
        (Some(p), Some(l)) => format!("{}:{l}: {message}", p.display()),
        (Some(p), None) => format!("{}: {message}", p.display()),
        (None, Some(l)) => format!("line {l}: {message}"),
        (None, None) => message.to_owned(),
    }
}

/// Read and parse `path`; errors carry the path. Relative list paths are
/// taken from the file's directory.
pub fn load(path: &Path) -> Result<Loaded, Error> {
    let text = std::fs::read_to_string(path).map_err(|source| Error::Io {
        path: path.to_owned(),
        source,
    })?;
    let base = path.parent().unwrap_or(Path::new("."));
    parse_in(&text, Some(base)).map_err(|e| match e {
        Error::Invalid {
            line,
            message,
            path: None,
        } => Error::Invalid {
            path: Some(path.to_owned()),
            line,
            message,
        },
        other => other,
    })
}

/// `$XDG_CONFIG_HOME/meltem/config.toml`, else
/// `$HOME/.config/meltem/config.toml`.
pub fn default_path() -> Option<PathBuf> {
    default_path_from(
        std::env::var_os("XDG_CONFIG_HOME"),
        std::env::var_os("HOME"),
    )
}

/// Pure version of [`default_path`]. A value counts only if it is non-empty
/// and absolute (the XDG specification says relative paths are ignored).
pub fn default_path_from(
    xdg_config_home: Option<OsString>,
    home: Option<OsString>,
) -> Option<PathBuf> {
    let usable = |v: Option<OsString>| v.map(PathBuf::from).filter(|p| p.is_absolute());
    if let Some(xdg) = usable(xdg_config_home) {
        return Some(xdg.join("meltem").join("config.toml"));
    }
    usable(home).map(|h| h.join(".config").join("meltem").join("config.toml"))
}

/// meltem's state directory: `$XDG_STATE_HOME/meltem`, else
/// `~/.local/state/meltem`.
pub fn state_dir() -> Option<PathBuf> {
    state_dir_from(std::env::var_os("XDG_STATE_HOME"), std::env::var_os("HOME"))
}

/// Pure version of [`state_dir`], with the same rule as
/// [`default_path_from`]: only non-empty absolute values count.
pub fn state_dir_from(xdg_state_home: Option<OsString>, home: Option<OsString>) -> Option<PathBuf> {
    let usable = |v: Option<OsString>| v.map(PathBuf::from).filter(|p| p.is_absolute());
    if let Some(xdg) = usable(xdg_state_home) {
        return Some(xdg.join("meltem"));
    }
    usable(home).map(|h| h.join(".local").join("state").join("meltem"))
}

/// Listen addresses must be non-empty and all loopback: there is no client
/// authentication yet.
pub fn check_listen(addrs: &[SocketAddr]) -> Result<(), String> {
    if addrs.is_empty() {
        return Err("no listen address".to_owned());
    }
    match addrs.iter().find(|a| !a.ip().is_loopback()) {
        Some(addr) => Err(format!(
            "refusing to listen on {addr}: a non-loopback address requires client authentication, which this version does not have yet; use 127.0.0.1 or ::1"
        )),
        None => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// Raw (serde) layer. Every struct denies unknown fields; keys that are known
// but not implemented are captured as `Unsupported` and refused afterwards.

type Unsupported = Option<Spanned<Value>>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTop {
    #[serde(default)]
    #[allow(dead_code)]
    schema: Option<serde::de::IgnoredAny>,
    listen: Option<RawListen>,
    acl: Option<RawAcl>,
    limits: Option<RawLimits>,
    log: Option<RawLog>,
    #[serde(default, rename = "strategy")]
    strategies: Vec<RawStrategy>,
    #[serde(default, rename = "profile")]
    profiles: Vec<RawProfile>,
    udp: Option<RawUdp>,
    dns: Option<Spanned<RawDns>>,
    engine: Option<RawEngine>,
    #[serde(default)]
    upstream: Vec<RawUpstream>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUpstream {
    name: Spanned<String>,
    proto: Option<Spanned<String>>,
    addr: Spanned<String>,
    auth: Option<RawUpstreamAuth>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUpstreamAuth {
    user: Spanned<String>,
    pass_env: Option<Spanned<String>>,
    pass: Unsupported,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDns {
    #[serde(default)]
    upstream: Vec<Spanned<RawDnsUpstream>>,
    cacert: Option<Spanned<Vec<Spanned<String>>>>,
    fallback: Option<Spanned<String>>,
    bogus_ips: Option<Spanned<Vec<Spanned<String>>>>,
    cache: Option<RawDnsCache>,
    ipv6: Option<bool>,
    happy_eyeballs_delay: Option<Spanned<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDnsCache {
    max_entries: Option<Spanned<i64>>,
    min_ttl: Option<Spanned<String>>,
    max_ttl: Option<Spanned<String>>,
    negative_ttl: Option<Spanned<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDnsUpstream {
    name: Spanned<String>,
    /// DNS over HTTPS only.
    url: Option<Spanned<String>>,
    bootstrap: Option<Spanned<Vec<Spanned<String>>>>,
    proto: Option<Spanned<String>>,
    /// DNS over TLS only, as `port`.
    host: Option<Spanned<String>>,
    port: Option<Spanned<i64>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEngine {
    first_data_wait: Option<Spanned<String>>,
    first_data_max: Option<Spanned<i64>>,
    no_response_timeout: Option<Spanned<String>>,
    attempt_budget: Option<RawBudget>,
    cache: Option<RawCache>,
    replay_http_methods: Option<Spanned<Vec<Spanned<String>>>>,
    block_hosts: Option<Spanned<Vec<Spanned<String>>>>,
    block_marks: Option<Spanned<Vec<Spanned<String>>>>,
    plain_interval: Option<Spanned<String>>,
    cache_file: Option<Spanned<Value>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBudget {
    attempts: Option<Spanned<i64>>,
    total: Option<Spanned<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCache {
    persist: Option<Spanned<bool>>,
    max_entries: Option<Spanned<i64>>,
    ttl_ok: Option<Spanned<String>>,
    ttl_fail: Option<Spanned<String>>,
    ttl_plain_ok: Option<Spanned<String>>,
    ttl_tunnel: Option<Spanned<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawListen {
    addrs: Option<Spanned<Vec<Spanned<String>>>>,
    protocols: Option<Spanned<Vec<Spanned<String>>>>,
    auth: Unsupported,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAcl {
    deny_private: Option<Spanned<bool>>,
    allow: Option<Vec<Spanned<String>>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLimits {
    max_connections: Option<Spanned<i64>>,
    max_per_source: Option<Spanned<i64>>,
    handshake_timeout: Option<Spanned<String>>,
    connect_timeout: Option<Spanned<String>>,
    idle_timeout: Option<Spanned<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawUdp {
    enable: Option<bool>,
    max_associations: Option<Spanned<i64>>,
    idle_timeout: Option<Spanned<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLog {
    level: Option<Spanned<String>>,
    log_hostnames: Option<Spanned<Value>>,
    outcome_log: Option<Spanned<Value>>,
    format: Option<Spanned<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStrategy {
    name: Spanned<String>,
    ops: Vec<RawOp>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOp {
    op: Spanned<String>,
    at: Option<Spanned<String>>,
    ttl: Option<Spanned<Value>>,
    md5sig: Option<Spanned<bool>>,
    byte: Option<Spanned<i64>>,
    count: Option<Spanned<i64>>,
    value: Option<Spanned<i64>>,
    repeat: Option<Spanned<i64>>,
    step: Option<Spanned<i64>>,
    header_case: Option<Spanned<bool>>,
    domain_case: Option<Spanned<bool>>,
    remove_space: Option<Spanned<bool>>,
    payload: Option<Spanned<String>>,
    sni: Option<Spanned<String>>,
    tls_mod: Option<Spanned<String>>,
    offset: Option<Spanned<i64>>,
}

impl RawOp {
    /// Where to point at for an error about parameter `name`.
    fn span_of(&self, name: &str) -> Range<usize> {
        let int = |v: &Option<Spanned<i64>>| v.as_ref().map(Spanned::span);
        let flag = |v: &Option<Spanned<bool>>| v.as_ref().map(Spanned::span);
        let span = match name {
            "at" => self.at.as_ref().map(Spanned::span),
            "ttl" => self.ttl.as_ref().map(Spanned::span),
            "offset" => int(&self.offset),
            "md5sig" => flag(&self.md5sig),
            "byte" => int(&self.byte),
            "count" => int(&self.count),
            "value" => int(&self.value),
            "repeat" => int(&self.repeat),
            "step" => int(&self.step),
            "header_case" => flag(&self.header_case),
            "domain_case" => flag(&self.domain_case),
            "remove_space" => flag(&self.remove_space),
            "payload" => self.payload.as_ref().map(Spanned::span),
            "sni" => self.sni.as_ref().map(Spanned::span),
            "tls_mod" => self.tls_mod.as_ref().map(Spanned::span),
            _ => None,
        };
        span.unwrap_or_else(|| self.op.span())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProfile {
    name: Spanned<String>,
    #[serde(rename = "match")]
    matcher: Option<RawMatch>,
    #[serde(default)]
    chain: Vec<Spanned<String>>,
    /// One upstream's name or a list of them, both.
    on_unsolvable: Option<Spanned<Value>>,
    upstream: Option<Spanned<Value>>,
    default_ttl: Option<Spanned<i64>>,
    tcp_user_timeout: Option<Spanned<String>>,
    drop_sack: Unsupported,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMatch {
    ports: Option<Vec<Spanned<i64>>>,
    /// A list file's path, or the entries inline.
    hostlist: Option<Spanned<Value>>,
    ipset: Option<Spanned<Value>>,
    /// One protocol name or a list of them.
    proto: Option<Spanned<Value>>,
    sni_regex: Option<Spanned<String>>,
}

#[derive(Deserialize)]
struct RawSchema {
    schema: Option<Spanned<Value>>,
}

// ---------------------------------------------------------------------------
// Validation.

struct Fail {
    line: Option<usize>,
    message: String,
}

struct Cx<'a> {
    text: &'a str,
    /// The directory relative list paths are taken from; `None` when the
    /// text has no file.
    base: Option<&'a Path>,
}

type Res<T> = Result<T, Fail>;

impl Cx<'_> {
    fn line(&self, offset: usize) -> usize {
        self.text
            .bytes()
            .take(offset)
            .filter(|b| *b == b'\n')
            .count()
            + 1
    }

    fn fail(&self, span: &Range<usize>, message: impl Into<String>) -> Fail {
        Fail {
            line: Some(self.line(span.start)),
            message: message.into(),
        }
    }

    fn refuse(&self, key: &Unsupported, what: &str) -> Res<()> {
        match key {
            Some(v) => Err(self.fail(
                &v.span(),
                format!("`{what}` is not supported in this version"),
            )),
            None => Ok(()),
        }
    }
}

const UNSUPPORTED_OPS: &[&str] = &["quic-split"];

/// Parse and validate the text of a configuration file. List files must
/// be given with absolute paths: the text has no directory.
pub fn parse(text: &str) -> Result<Loaded, Error> {
    parse_in(text, None)
}

/// [`parse`], with relative list paths taken from `base`.
pub fn parse_in(text: &str, base: Option<&Path>) -> Result<Loaded, Error> {
    let cx = Cx { text, base };
    parse_inner(&cx).map_err(|f| Error::Invalid {
        path: None,
        line: f.line,
        message: f.message,
    })
}

fn check_schema(cx: &Cx<'_>) -> Res<()> {
    let pre: RawSchema = toml::from_str(cx.text).map_err(|e| toml_fail(cx, &e))?;
    let Some(v) = pre.schema else {
        return Err(Fail {
            line: None,
            message: "missing `schema = 1` (every meltem config file starts with it)".to_owned(),
        });
    };
    match v.get_ref() {
        Value::Integer(n) if *n == SCHEMA => Ok(()),
        Value::Integer(n) if *n > SCHEMA => Err(cx.fail(
            &v.span(),
            format!("schema {n} is newer than this meltem supports ({SCHEMA})"),
        )),
        Value::Integer(n) => Err(cx.fail(&v.span(), format!("invalid schema {n}"))),
        _ => Err(cx.fail(&v.span(), "`schema` must be an integer")),
    }
}

fn toml_fail(cx: &Cx<'_>, e: &toml::de::Error) -> Fail {
    Fail {
        line: e.span().map(|s| cx.line(s.start)),
        message: e.message().to_owned(),
    }
}

fn parse_inner(cx: &Cx<'_>) -> Res<Loaded> {
    check_schema(cx)?;
    let raw: RawTop = toml::from_str(cx.text).map_err(|e| toml_fail(cx, &e))?;
    let mut config = Config::default();
    let mut warnings = Vec::new();

    if let Some(l) = &raw.listen {
        convert_listen(cx, l, &mut config)?;
    }
    if let Some(a) = &raw.acl {
        convert_acl(cx, a, &mut config, &mut warnings)?;
    }
    if let Some(l) = &raw.limits {
        convert_limits(cx, l, &mut config, &mut warnings)?;
    }
    if let Some(u) = &raw.udp {
        convert_udp(cx, u, &mut config)?;
    }
    if let Some(l) = &raw.log {
        convert_log(cx, l, &mut config)?;
    }
    if let Some(e) = &raw.engine {
        convert_engine(cx, e, &mut config.engine)?;
    }
    convert_strategies(cx, &raw.strategies, &mut config, &mut warnings)?;
    convert_upstreams(cx, &raw.upstream, &mut config, &mut warnings)?;
    convert_profiles(cx, &raw.profiles, &mut config, &mut warnings)?;
    warnings.extend(udp_warnings(&config));
    // After the profiles: the warning asks them about the upstream.
    if let Some(d) = &raw.dns {
        convert_dns(cx, d, &mut config, &mut warnings)?;
    }
    Ok(Loaded { config, warnings })
}

fn convert_listen(cx: &Cx<'_>, raw: &RawListen, config: &mut Config) -> Res<()> {
    cx.refuse(&raw.auth, "listen.auth")?;
    if let Some(protocols) = &raw.protocols {
        let mut parsed = Vec::new();
        for p in protocols.get_ref() {
            let name = p.get_ref();
            let protocol = Protocol::from_name(name).ok_or_else(|| {
                cx.fail(
                    &p.span(),
                    format!("unknown protocol `{name}` (known: socks5, http-connect)"),
                )
            })?;
            if parsed.contains(&protocol) {
                return Err(cx.fail(&p.span(), format!("protocol `{name}` is listed twice")));
            }
            parsed.push(protocol);
        }
        if parsed.is_empty() {
            return Err(cx.fail(
                &protocols.span(),
                "listen.protocols must name at least one protocol",
            ));
        }
        config.listen.protocols = parsed;
    }
    if let Some(addrs) = &raw.addrs {
        let mut parsed = Vec::new();
        for a in addrs.get_ref() {
            let addr = SocketAddr::from_str(a.get_ref()).map_err(|_| {
                cx.fail(
                    &a.span(),
                    format!(
                        "invalid listen address `{}`: expected ip:port, e.g. 127.0.0.1:1080 or [::1]:1080",
                        a.get_ref()
                    ),
                )
            })?;
            parsed.push(addr);
        }
        check_listen(&parsed).map_err(|m| cx.fail(&addrs.span(), m))?;
        config.listen.addrs = parsed;
    }
    Ok(())
}

fn convert_acl(
    cx: &Cx<'_>,
    raw: &RawAcl,
    config: &mut Config,
    warnings: &mut Vec<String>,
) -> Res<()> {
    if let Some(d) = &raw.deny_private {
        config.acl.deny_private = *d.get_ref();
        if !config.acl.deny_private {
            warnings.push(format!(
                "line {}: acl.deny_private = false: loopback and private networks are reachable through the proxy",
                cx.line(d.span().start)
            ));
        }
    }
    if let Some(allow) = &raw.allow {
        config.acl.allow = allow
            .iter()
            .map(|c| Cidr::from_str(c.get_ref()).map_err(|e| cx.fail(&c.span(), e.to_string())))
            .collect::<Res<_>>()?;
    }
    Ok(())
}

fn convert_limits(
    cx: &Cx<'_>,
    raw: &RawLimits,
    config: &mut Config,
    warnings: &mut Vec<String>,
) -> Res<()> {
    let count = |n: &Spanned<i64>, key: &str| {
        usize::try_from(*n.get_ref())
            .ok()
            .filter(|v| (1..=MAX_CONNECTIONS_LIMIT).contains(v))
            .ok_or_else(|| {
                cx.fail(
                    &n.span(),
                    format!(
                        "limits.{key} must be 1 to {MAX_CONNECTIONS_LIMIT}, got {}",
                        n.get_ref()
                    ),
                )
            })
    };
    if let Some(n) = &raw.max_connections {
        config.limits.max_connections = count(n, "max_connections")?;
    }
    if let Some(n) = &raw.max_per_source {
        let per_source = count(n, "max_per_source")?;
        if per_source >= config.limits.max_connections {
            warnings.push(format!(
                "line {}: limits.max_per_source = {per_source} is not below limits.max_connections ({}), so it has no effect",
                cx.line(n.span().start),
                config.limits.max_connections
            ));
        }
        config.limits.max_per_source = Some(per_source);
    }
    for (value, slot) in [
        (&raw.handshake_timeout, &mut config.limits.handshake_timeout),
        (&raw.connect_timeout, &mut config.limits.connect_timeout),
    ] {
        if let Some(s) = value {
            *slot = parse_duration(s.get_ref()).map_err(|m| cx.fail(&s.span(), m))?;
        }
    }
    if let Some(s) = &raw.idle_timeout {
        config.limits.idle_timeout = duration_in(
            cx,
            s,
            "limits.idle_timeout",
            IDLE_TIMEOUT_MIN..=IDLE_TIMEOUT_MAX,
        )?;
    }
    Ok(())
}

fn convert_udp(cx: &Cx<'_>, raw: &RawUdp, config: &mut Config) -> Res<()> {
    if let Some(on) = raw.enable {
        config.udp.enable = on;
    }
    if let Some(n) = &raw.max_associations {
        config.udp.max_associations =
            count_in(cx, n, "udp.max_associations", 1..=UDP_ASSOCIATIONS_MAX)?;
    }
    if let Some(s) = &raw.idle_timeout {
        config.udp.idle_timeout = duration_in(
            cx,
            s,
            "udp.idle_timeout",
            IDLE_TIMEOUT_MIN..=IDLE_TIMEOUT_MAX,
        )?;
    }
    Ok(())
}

/// What the UDP relay cannot do with this configuration; when it is off,
/// which profiles are there for nothing.
pub fn udp_warnings(config: &Config) -> Vec<String> {
    let names = |profiles: &[&Profile]| {
        let names: Vec<String> = profiles.iter().map(|p| format!("`{}`", p.name)).collect();
        names.join(", ")
    };
    let for_udp: Vec<&Profile> = config.profiles.iter().filter(|p| p.udp).collect();
    if !config.udp.enable {
        if for_udp.is_empty() {
            return Vec::new();
        }
        return vec![format!(
            "udp: profile {} has no effect: its strategy works on UDP datagrams, and the UDP relay is off (udp.enable)",
            names(&for_udp)
        )];
    }
    let mut out = Vec::new();
    if !config.listen.protocols.contains(&Protocol::Socks5) {
        out.push(
            "udp.enable has no effect: only SOCKS5 clients can ask for a UDP relay, and listen.protocols has no \"socks5\"".to_owned(),
        );
    }
    let tunnelled: Vec<&Profile> = config
        .profiles
        .iter()
        .filter(|p| !p.upstream.is_empty())
        .collect();
    if !tunnelled.is_empty() {
        out.push(format!(
            "udp: UDP is not sent through an upstream; datagrams to the destinations of profile {} are dropped",
            names(&tunnelled)
        ));
    }
    let by_name: Vec<&Profile> = tunnelled
        .into_iter()
        .filter(|p| p.matcher.hosts.is_some() || p.matcher.name_regex.is_some())
        .collect();
    if !by_name.is_empty() {
        out.push(format!(
            "udp: profile {} matches names: of a client that sends its datagrams to addresses it looked up itself, only QUIC is recognised, by its server name; the rest goes out directly",
            names(&by_name)
        ));
    }
    out
}

/// A duration within `range`.
fn duration_in(
    cx: &Cx<'_>,
    s: &Spanned<String>,
    key: &str,
    range: std::ops::RangeInclusive<Duration>,
) -> Res<Duration> {
    let d = parse_duration(s.get_ref()).map_err(|m| cx.fail(&s.span(), m))?;
    if range.contains(&d) {
        return Ok(d);
    }
    Err(cx.fail(
        &s.span(),
        format!(
            "{key} must be {} to {}, got {}",
            format_duration(*range.start()),
            format_duration(*range.end()),
            s.get_ref()
        ),
    ))
}

/// A whole number within `range`.
fn count_in(
    cx: &Cx<'_>,
    n: &Spanned<i64>,
    key: &str,
    range: std::ops::RangeInclusive<usize>,
) -> Res<usize> {
    usize::try_from(*n.get_ref())
        .ok()
        .filter(|v| range.contains(v))
        .ok_or_else(|| {
            cx.fail(
                &n.span(),
                format!(
                    "{key} must be {} to {}, got {}",
                    range.start(),
                    range.end(),
                    n.get_ref()
                ),
            )
        })
}

fn convert_engine(cx: &Cx<'_>, raw: &RawEngine, engine: &mut Engine) -> Res<()> {
    if let Some(s) = &raw.first_data_wait {
        engine.first_data_wait = duration_in(
            cx,
            s,
            "engine.first_data_wait",
            FIRST_DATA_WAIT_MIN..=FIRST_DATA_WAIT_MAX,
        )?;
    }
    if let Some(n) = &raw.first_data_max {
        engine.first_data_max = count_in(
            cx,
            n,
            "engine.first_data_max",
            FIRST_DATA_MAX_MIN..=FIRST_DATA_MAX_LIMIT,
        )?;
    }
    if let Some(s) = &raw.no_response_timeout {
        engine.no_response_timeout = duration_in(
            cx,
            s,
            "engine.no_response_timeout",
            NO_RESPONSE_MIN..=ATTEMPT_TOTAL_MAX,
        )?;
    }
    if let Some(b) = &raw.attempt_budget {
        if let Some(n) = &b.attempts {
            engine.attempts = count_in(cx, n, "engine.attempt_budget.attempts", 1..=ATTEMPTS_MAX)?;
        }
        if let Some(s) = &b.total {
            engine.attempt_total = duration_in(
                cx,
                s,
                "engine.attempt_budget.total",
                ATTEMPT_TOTAL_MIN..=ATTEMPT_TOTAL_MAX,
            )?;
        }
    }
    if engine.no_response_timeout >= engine.attempt_total {
        // Point at whichever of the two the file gives (the later one if both).
        let total = raw.attempt_budget.as_ref().and_then(|b| b.total.as_ref());
        // (The defaults are in order, so the file gives at least one.)
        let span = [raw.no_response_timeout.as_ref(), total]
            .into_iter()
            .flatten()
            .map(Spanned::span)
            .max_by_key(|s| s.start)
            .unwrap_or(0..0);
        return Err(cx.fail(
            &span,
            format!(
                "engine.no_response_timeout ({}) must be shorter than engine.attempt_budget.total ({}), or a silent drop uses up the whole budget",
                format_duration(engine.no_response_timeout),
                format_duration(engine.attempt_total)
            ),
        ));
    }
    if let Some(c) = &raw.cache {
        if let Some(p) = &c.persist {
            if !p.get_ref() && raw.cache_file.is_some() {
                return Err(cx.fail(
                    &p.span(),
                    "engine.cache.persist = false contradicts engine.cache_file: leave one of them out",
                ));
            }
            engine.cache.persist = *p.get_ref();
        }
        if let Some(n) = &c.max_entries {
            engine.cache.max_entries =
                count_in(cx, n, "engine.cache.max_entries", 1..=MAX_CONNECTIONS_LIMIT)?;
        }
        for (value, key, slot) in [
            (&c.ttl_ok, "ttl_ok", &mut engine.cache.ttl_ok),
            (&c.ttl_fail, "ttl_fail", &mut engine.cache.ttl_fail),
            (
                &c.ttl_plain_ok,
                "ttl_plain_ok",
                &mut engine.cache.ttl_plain_ok,
            ),
            (&c.ttl_tunnel, "ttl_tunnel", &mut engine.cache.ttl_tunnel),
        ] {
            if let Some(s) = value {
                *slot = duration_in(
                    cx,
                    s,
                    &format!("engine.cache.{key}"),
                    CACHE_TTL_MIN..=CACHE_TTL_MAX,
                )?;
            }
        }
    }
    if let Some(list) = &raw.replay_http_methods {
        let mut methods = Vec::new();
        for m in list.get_ref() {
            let name = m.get_ref();
            let method = ReplayMethod::from_name(name).ok_or_else(|| {
                cx.fail(
                    &m.span(),
                    format!(
                        "engine.replay_http_methods: `{name}` cannot be replayed: only GET, HEAD and OPTIONS requests are safe to send twice"
                    ),
                )
            })?;
            if methods.contains(&method) {
                return Err(cx.fail(
                    &m.span(),
                    format!("engine.replay_http_methods: `{name}` is listed twice"),
                ));
            }
            methods.push(method);
        }
        engine.replay_http_methods = methods;
    }
    if let Some(list) = &raw.block_hosts {
        engine.block_hosts = block_list(cx, list, "engine.block_hosts", BLOCK_HOSTS_MAX, |h| {
            block_host(h).ok_or_else(|| {
                format!(
                    "`{h}` is not a host name or an IP address (non-ASCII names in their xn-- form)"
                )
            })
        })?;
    }
    if let Some(list) = &raw.block_marks {
        engine.block_marks = block_list(cx, list, "engine.block_marks", BLOCK_MARKS_MAX, |m| {
            if m.is_empty() {
                Err("a mark must not be empty".to_owned())
            } else if m.len() > BLOCK_MARK_LEN_MAX {
                Err(format!(
                    "a mark is at most {BLOCK_MARK_LEN_MAX} bytes, got {}",
                    m.len()
                ))
            } else {
                Ok(m.to_owned())
            }
        })?;
    }
    if let Some(s) = &raw.plain_interval {
        engine.plain_interval = if is_zero_duration(s.get_ref()) {
            Duration::ZERO
        } else {
            let d = parse_duration(s.get_ref()).map_err(|m| cx.fail(&s.span(), m))?;
            if !(PLAIN_INTERVAL_MIN..=PLAIN_INTERVAL_MAX).contains(&d) {
                return Err(cx.fail(
                    &s.span(),
                    format!(
                        "engine.plain_interval must be {} to {}, or 0s for no limit, got {}",
                        format_duration(PLAIN_INTERVAL_MIN),
                        format_duration(PLAIN_INTERVAL_MAX),
                        s.get_ref()
                    ),
                ));
            }
            d
        };
    }
    if let Some(f) = &raw.cache_file {
        engine.cache_file = match f.get_ref() {
            Value::String(p) if !p.is_empty() => {
                Some(file_path(cx, &f.span(), p, "engine.cache_file")?)
            }
            _ => return Err(cx.fail(&f.span(), "engine.cache_file must be a file path")),
        };
    }
    Ok(())
}

/// A file path of the config file: relative ones are taken from the
/// file's directory, so without one they are refused. A leading `~` is
/// refused: it is not expanded, and would be a directory named `~`.
fn file_path(cx: &Cx<'_>, at: &Range<usize>, p: &str, key: &str) -> Res<PathBuf> {
    if p.starts_with('~') {
        return Err(cx.fail(at, format!("{key}: {TILDE}")));
    }
    let given = Path::new(p);
    match (given.is_absolute(), cx.base) {
        (true, _) => Ok(given.to_owned()),
        (false, Some(base)) => Ok(base.join(given)),
        (false, None) => Err(cx.fail(
            at,
            format!(
                "{key}: the path `{p}` must be absolute here (relative paths are taken from the config file's directory)"
            ),
        )),
    }
}

/// A block host as `engine.block_hosts` stores it: an IP address in its
/// canonical form (an IPv6 one with or without brackets), or a host name
/// in lower case without a trailing dot.
fn block_host(entry: &str) -> Option<String> {
    let bare = entry
        .strip_prefix('[')
        .and_then(|e| e.strip_suffix(']'))
        .unwrap_or(entry);
    match bare.parse::<IpAddr>() {
        Ok(ip) => Some(ip.to_string()),
        Err(_) => matching::normalize(entry),
    }
}

/// A list of at most `max` distinct entries, each checked by `check`.
fn block_list(
    cx: &Cx<'_>,
    list: &Spanned<Vec<Spanned<String>>>,
    key: &str,
    max: usize,
    check: impl Fn(&str) -> Result<String, String>,
) -> Res<Vec<String>> {
    if list.get_ref().len() > max {
        return Err(cx.fail(
            &list.span(),
            format!("{key}: at most {max} entries, got {}", list.get_ref().len()),
        ));
    }
    let mut out: Vec<String> = Vec::new();
    for entry in list.get_ref() {
        let value = check(entry.get_ref())
            .map_err(|why| cx.fail(&entry.span(), format!("{key}: {why}")))?;
        if out.contains(&value) {
            return Err(cx.fail(
                &entry.span(),
                format!("{key}: `{}` is listed twice", entry.get_ref()),
            ));
        }
        out.push(value);
    }
    Ok(out)
}

/// A duration written as zero (`0s`, `0ms`, `00m`, ...): where zero turns
/// something off.
fn is_zero_duration(s: &str) -> bool {
    let unit = s.trim_start_matches('0');
    unit.len() < s.len() && matches!(unit, "ms" | "s" | "m" | "h")
}

/// `<digits><unit>` with unit `ms`, `s`, `m` or `h`; greater than zero.
/// The command line takes durations in the same form.
pub fn parse_duration(s: &str) -> Result<Duration, String> {
    let syntax =
        || format!("invalid duration `{s}`: expected a number and a unit (ms, s, m, h), e.g. 10s");
    let digits_end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (digits, unit) = s.split_at(digits_end);
    if digits.is_empty() {
        return Err(syntax());
    }
    let factor_ms: u64 = match unit {
        "ms" => 1,
        "s" => 1000,
        "m" => 60_000,
        "h" => 3_600_000,
        _ => return Err(syntax()),
    };
    let too_large = || format!("invalid duration `{s}`: value too large");
    let n: u64 = digits.parse().map_err(|_| too_large())?;
    if n == 0 {
        return Err(format!("invalid duration `{s}`: must be greater than zero"));
    }
    let ms = n.checked_mul(factor_ms).ok_or_else(too_large)?;
    Ok(Duration::from_millis(ms))
}

fn convert_log(cx: &Cx<'_>, raw: &RawLog, config: &mut Config) -> Res<()> {
    if let Some(o) = &raw.outcome_log {
        config.log.outcome_log = match o.get_ref() {
            Value::Boolean(false) => OutcomeLog::Off,
            Value::Boolean(true) => OutcomeLog::Default,
            Value::String(p) if !p.is_empty() => {
                OutcomeLog::Path(file_path(cx, &o.span(), p, "log.outcome_log")?)
            }
            _ => {
                return Err(cx.fail(
                    &o.span(),
                    "log.outcome_log must be true, false or a file path",
                ));
            }
        };
    }
    if let Some(f) = &raw.format {
        config.log.format = LogFormat::from_name(f.get_ref()).ok_or_else(|| {
            cx.fail(
                &f.span(),
                format!(
                    "log.format `{}` is unknown: use \"text\" or \"json\"",
                    f.get_ref()
                ),
            )
        })?;
    }
    if let Some(l) = &raw.level {
        config.log.level = match l.get_ref().as_str() {
            "error" => LogLevel::Error,
            "warn" => LogLevel::Warn,
            "info" => LogLevel::Info,
            "debug" => LogLevel::Debug,
            "trace" => LogLevel::Trace,
            other => {
                return Err(cx.fail(
                    &l.span(),
                    format!("invalid log level `{other}` (known: error, warn, info, debug, trace)"),
                ));
            }
        };
    }
    if let Some(h) = &raw.log_hostnames {
        config.log.log_hostnames = match h.get_ref() {
            Value::Boolean(false) => Hostnames::Redacted,
            Value::Boolean(true) => Hostnames::Plain,
            Value::String(s) if s == "hash" => Hostnames::Hashed,
            _ => {
                return Err(cx.fail(
                    &h.span(),
                    "log.log_hostnames must be true, false or \"hash\"",
                ));
            }
        };
    }
    Ok(())
}

fn check_name(cx: &Cx<'_>, what: &str, name: &Spanned<String>) -> Res<()> {
    let n = name.get_ref();
    // The first character is a letter or digit, so no name can be `-`,
    // which the result line prints for "no profile".
    let ok = (1..=64).contains(&n.chars().count())
        && n.starts_with(|c: char| c.is_ascii_alphanumeric())
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if ok {
        Ok(())
    } else {
        Err(cx.fail(
            &name.span(),
            format!(
                "invalid {what} name `{n}`: use 1 to 64 characters from A-Z a-z 0-9 . _ -, starting with a letter or digit"
            ),
        ))
    }
}

fn convert_strategies(
    cx: &Cx<'_>,
    raw: &[RawStrategy],
    config: &mut Config,
    warnings: &mut Vec<String>,
) -> Res<()> {
    let mut seen = HashSet::new();
    for s in raw {
        check_name(cx, "strategy", &s.name)?;
        let name = s.name.get_ref();
        if name == "none" {
            return Err(cx.fail(
                &s.name.span(),
                "the strategy name `none` is reserved (it means \"no strategy\" on the command line)",
            ));
        }
        if !seen.insert(name.clone()) {
            return Err(cx.fail(&s.name.span(), format!("duplicate strategy name `{name}`")));
        }
        let mut ops: Vec<Op> = Vec::new();
        // For each op, the raw op it came from (`repeat` makes several).
        let mut origin: Vec<&RawOp> = Vec::new();
        for r in &s.ops {
            for op in convert_op(cx, r)? {
                ops.push(op);
                origin.push(r);
            }
        }
        if let Err(e) = check_strategy(&ops) {
            let span = origin
                .get(e.index())
                .map_or_else(|| s.name.span(), |r| r.span_of("at"));
            return Err(cx.fail(&span, format!("strategy `{name}`: {e}")));
        }
        let line = cx.line(s.name.span().start);
        warnings
            .extend(fake_warnings(&ops).map(|w| format!("line {line}: strategy `{name}`: {w}")));
        config.strategies.push(Strategy {
            name: name.clone(),
            ops,
        });
    }
    Ok(())
}

/// A `[[strategy]]` and a `[[profile]]` that use it for `host` on `port`, as
/// `meltem search` prints them: valid schema-1 TOML that can be pasted into
/// the configuration file.
pub fn search_snippet(strategy: &str, ops: &[Op], host: &str, port: u16) -> String {
    use core::fmt::Write as _;
    let mut out = String::new();
    // Writing to a String cannot fail.
    let _ = writeln!(
        out,
        "[[strategy]]\nname = {}\nops = [",
        toml_string(strategy)
    );
    for op in ops {
        let _ = write!(out, "  {{ op = \"{}\"", op.name());
        if let Some(at) = op.at() {
            let _ = write!(out, ", at = \"{at}\"");
        }
        match *op {
            Op::Disorder { ttl, .. } => {
                let _ = write!(out, ", ttl = {ttl}");
            }
            Op::Oob { byte, .. } => {
                let _ = write!(out, ", byte = {byte}");
            }
            Op::Disoob { ttl, byte, .. } => {
                let _ = write!(out, ", ttl = {ttl}, byte = {byte}");
            }
            Op::Tlsminor { value } => {
                let _ = write!(out, ", value = {value}");
            }
            Op::HttpMod(m) => {
                for (on, key) in [
                    (m.header_case, "header_case"),
                    (m.domain_case, "domain_case"),
                    (m.remove_space, "remove_space"),
                ] {
                    if on {
                        let _ = write!(out, ", {key} = true");
                    }
                }
            }
            Op::Fake(ref fake) => {
                match fake.ttl {
                    None => {}
                    Some(FakeTtl::Fixed(ttl)) => {
                        let _ = write!(out, ", ttl = {ttl}");
                    }
                    Some(FakeTtl::Auto) => out.push_str(", ttl = \"auto\""),
                }
                if fake.md5sig {
                    out.push_str(", md5sig = true");
                }
                match &fake.payload {
                    FakePayload::Auto { sni: None } => {}
                    FakePayload::Auto { sni: Some(sni) } => {
                        let _ = write!(out, ", sni = {}", toml_string(sni));
                    }
                    FakePayload::Random => out.push_str(", payload = \"random\""),
                    FakePayload::File { path, offset, .. } => {
                        let _ = write!(out, ", payload = {}", toml_string(&format!("file:{path}")));
                        if let Some(offset) = offset {
                            let _ = write!(out, ", offset = {offset}");
                        }
                    }
                }
                if fake.tls_mod == TlsMod::Rand {
                    out.push_str(", tls_mod = \"rand\"");
                }
            }
            Op::UdpFake(ref fake) => {
                let _ = write!(out, ", count = {}, ttl = {}", fake.count, fake.ttl);
                if let UdpPayload::File { path, .. } = &fake.payload {
                    let _ = write!(out, ", payload = {}", toml_string(&format!("file:{path}")));
                }
            }
            Op::Split { .. } | Op::Tlsrec { .. } => {}
        }
        out.push_str(" },\n");
    }
    let host = toml_string(host);
    let _ = write!(
        out,
        "]\n\n[[profile]]\nname = {host}\nmatch = {{ ports = [{port}], hostlist = [{host}] }}\nchain = [{}]\n",
        toml_string(strategy)
    );
    out
}

/// A TOML basic string.
fn toml_string(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// One op table: usually one operation, several with `repeat`.
fn convert_op(cx: &Cx<'_>, raw: &RawOp) -> Res<Vec<Op>> {
    let name = raw.op.get_ref();
    if UNSUPPORTED_OPS.contains(&name.as_str()) {
        return Err(cx.fail(
            &raw.op.span(),
            format!("operation `{name}` is not supported in this version"),
        ));
    }
    let at = match &raw.at {
        Some(at) => {
            Some(Position::from_str(at.get_ref()).map_err(|e| cx.fail(&at.span(), e.to_string()))?)
        }
        None => None,
    };
    let int = |v: &Option<Spanned<i64>>| v.as_ref().map(|v| *v.get_ref());
    let flag = |v: &Option<Spanned<bool>>| v.as_ref().map(|v| *v.get_ref());
    let text = |v: &Option<Spanned<String>>| v.as_ref().map(|v| v.get_ref().clone());
    let ttl = match &raw.ttl {
        None => None,
        Some(v) => Some(match v.get_ref() {
            Value::Integer(n) => TtlParam::Number(*n),
            Value::String(s) if s == "auto" => TtlParam::Auto,
            _ => {
                return Err(cx.fail(
                    &v.span(),
                    "`ttl` must be a number or, for `fake`, \"auto\"".to_owned(),
                ));
            }
        }),
    };
    let params = OpParams {
        ttl,
        md5sig: flag(&raw.md5sig),
        byte: int(&raw.byte),
        count: int(&raw.count),
        value: int(&raw.value),
        repeat: int(&raw.repeat),
        step: int(&raw.step),
        header_case: flag(&raw.header_case),
        domain_case: flag(&raw.domain_case),
        remove_space: flag(&raw.remove_space),
        payload: raw
            .payload
            .as_ref()
            .map(|p| fake_file_path(cx, p.get_ref())),
        sni: text(&raw.sni),
        tls_mod: text(&raw.tls_mod),
        offset: int(&raw.offset),
    };
    Op::build(name, at, params).map_err(|e| {
        let span = match &e {
            OpError::ParamNotAllowed { param, .. } | OpError::BadValue { param, .. } => {
                raw.span_of(param)
            }
            OpError::BadPayload(_) | OpError::BadUdpPayload(_) | OpError::FakeFile { .. } => {
                raw.span_of("payload")
            }
            OpError::BadTlsMod(_) => raw.span_of("tls_mod"),
            OpError::OffsetWithoutFile => raw.span_of("offset"),
            OpError::AutoTtl(_) => raw.span_of("ttl"),
            OpError::BadSni(_) => raw.span_of("sni"),
            OpError::OnlyWithAuto(param) => raw.span_of(param),
            OpError::PositionNotAllowed(_) => raw.span_of("at"),
            OpError::StepWithoutRepeat(_) => raw.span_of("step"),
            _ => raw.op.span(),
        };
        cx.fail(&span, e.to_string())
    })
}

/// A `file:PATH` payload with a relative path taken from the directory of
/// the configuration file, as list files are; anything else unchanged.
fn fake_file_path(cx: &Cx<'_>, payload: &str) -> String {
    match (payload.strip_prefix("file:"), cx.base) {
        (Some(path), Some(base)) if !path.is_empty() && !Path::new(path).is_absolute() => {
            format!("file:{}", base.join(path).display())
        }
        _ => payload.to_owned(),
    }
}

fn convert_upstreams(
    cx: &Cx<'_>,
    raw: &[RawUpstream],
    config: &mut Config,
    warnings: &mut Vec<String>,
) -> Res<()> {
    for u in raw {
        check_name(cx, "upstream", &u.name)?;
        let name = u.name.get_ref();
        if config.upstreams.iter().any(|x| x.name == *name) {
            return Err(cx.fail(&u.name.span(), format!("duplicate upstream name `{name}`")));
        }
        let auth = match &u.auth {
            Some(a) => Some(convert_upstream_auth(cx, name, &u.name, a)?),
            None => None,
        };
        if let Some(p) = u.proto.as_ref().filter(|p| p.get_ref() != "socks5") {
            return Err(cx.fail(
                &p.span(),
                format!(
                    "upstream `{name}`: proto `{}` is not supported: use \"socks5\"",
                    p.get_ref()
                ),
            ));
        }
        let addr: SocketAddr = u.addr.get_ref().parse().map_err(|_| {
            cx.fail(
                &u.addr.span(),
                format!(
                    "upstream `{name}`: addr `{}` is not an address and a port, like 127.0.0.1:2080 (a name is never resolved)",
                    u.addr.get_ref()
                ),
            )
        })?;
        if addr.port() == 0 {
            return Err(cx.fail(
                &u.addr.span(),
                format!("upstream `{name}`: the port must not be 0"),
            ));
        }
        if auth.is_some() && !addr.ip().to_canonical().is_loopback() {
            warnings.push(format!(
                "line {}: upstream `{name}`: SOCKS5 sends the password in the clear, and {addr} is not on this machine: whoever is on the way reads it",
                cx.line(u.addr.span().start)
            ));
        }
        config.upstreams.push(Upstream {
            name: name.clone(),
            addr,
            auth,
        });
    }
    Ok(())
}

fn convert_upstream_auth(
    cx: &Cx<'_>,
    name: &str,
    at: &Spanned<String>,
    raw: &RawUpstreamAuth,
) -> Res<UpstreamAuth> {
    if let Some(p) = &raw.pass {
        return Err(cx.fail(
            &p.span(),
            format!(
                "upstream `{name}`: a password is not written in the file: put it in an environment variable and name the variable with auth.pass_env"
            ),
        ));
    }
    let user = raw.user.get_ref();
    if user.is_empty() || user.len() > 255 {
        return Err(cx.fail(
            &raw.user.span(),
            format!("upstream `{name}`: auth.user must be 1 to 255 bytes"),
        ));
    }
    let Some(var) = &raw.pass_env else {
        return Err(cx.fail(
            &at.span(),
            format!(
                "upstream `{name}`: auth needs pass_env, the name of the environment variable that holds the password"
            ),
        ));
    };
    let v = var.get_ref();
    let ok = !v.is_empty()
        && !v.starts_with(|c: char| c.is_ascii_digit())
        && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !ok {
        return Err(cx.fail(
            &var.span(),
            format!(
                "upstream `{name}`: auth.pass_env `{v}` is not the name of an environment variable (letters, digits and `_`; the password itself does not go here)"
            ),
        ));
    }
    Ok(UpstreamAuth {
        user: user.clone(),
        pass_env: v.clone(),
    })
}

fn convert_profiles(
    cx: &Cx<'_>,
    raw: &[RawProfile],
    config: &mut Config,
    warnings: &mut Vec<String>,
) -> Res<()> {
    let mut seen = HashSet::new();
    let mut tcp = Covered::default();
    let mut udp = Covered::default();
    for p in raw {
        check_name(cx, "profile", &p.name)?;
        let name = p.name.get_ref();
        let name_line = cx.line(p.name.span().start);
        if !seen.insert(name.clone()) {
            return Err(cx.fail(&p.name.span(), format!("duplicate profile name `{name}`")));
        }
        // `fail` is the default written out: no upstream for such a target.
        let on_unsolvable = p
            .on_unsolvable
            .as_ref()
            .filter(|u| u.get_ref().as_str() != Some("fail"));
        let mut unsolvable_to = Vec::new();
        if let Some(u) = on_unsolvable {
            if p.upstream.is_some() {
                return Err(cx.fail(
                    &u.span(),
                    format!(
                        "profile `{name}`: on_unsolvable cannot be used with `upstream`: every connection of the profile goes through its upstream already"
                    ),
                ));
            }
            unsolvable_to = upstream_names(cx, name, "on_unsolvable", u)?;
            if let Some(x) = undefined(config, &unsolvable_to) {
                return Err(cx.fail(
                    &u.span(),
                    format!(
                        "profile `{name}`: on_unsolvable names the upstream `{x}`, which is not defined (`fail` is the default: no upstream)"
                    ),
                ));
            }
        }
        let mut goes_to = Vec::new();
        if let Some(u) = &p.upstream {
            if let Some(c) = p.chain.first() {
                return Err(cx.fail(
                    &c.span(),
                    format!(
                        "profile `{name}`: give `chain` or `upstream`, not both: a connection through an upstream gets no strategy"
                    ),
                ));
            }
            goes_to = upstream_names(cx, name, "upstream", u)?;
            if let Some(x) = undefined(config, &goes_to) {
                return Err(cx.fail(
                    &u.span(),
                    format!("profile `{name}`: upstream `{x}` is not defined"),
                ));
            }
            if let Some(v) = p.matcher.as_ref().and_then(|m| m.proto.as_ref()) {
                return Err(cx.fail(
                    &v.span(),
                    format!(
                        "profile `{name}`: match.proto cannot be used with `upstream`: the profile is chosen before the connection is made, when its protocol is not known"
                    ),
                ));
            }
        }
        cx.refuse(&p.drop_sack, "drop_sack")?;
        let socket = socket_options(cx, name, p, warnings)?;

        let mut matcher = Match::default();
        if let Some(m) = &p.matcher {
            if let Some(r) = &m.sni_regex {
                matcher.name_regex = Some(NameRegex::new(r.get_ref()).map_err(|e| {
                    cx.fail(
                        &r.span(),
                        format!("profile `{name}`: match.sni_regex: {}", regex_error(&e)),
                    )
                })?);
            }
            if let Some(list) = &m.ports {
                matcher.ports = Some(convert_ports(cx, name, &p.name, list)?);
            }
            if let Some(v) = &m.hostlist {
                let hosts = convert_hostlist(cx, name, v)?;
                if hosts.is_empty() {
                    warnings.push(format!(
                        "line {}: profile `{name}`: match.hostlist has no entry, so the profile never matches",
                        cx.line(v.span().start)
                    ));
                }
                matcher.hosts = Some(hosts);
            }
            if let Some(v) = &m.ipset {
                let ips = convert_ipset(cx, name, v)?;
                if ips.is_empty() {
                    warnings.push(format!(
                        "line {}: profile `{name}`: match.ipset has no entry, so the profile never matches",
                        cx.line(v.span().start)
                    ));
                }
                matcher.ips = Some(ips);
            }
            if let Some(v) = &m.proto {
                matcher.protos = Some(convert_protos(cx, name, v)?);
            }
        }
        let ports = &matcher.ports;

        if p.chain.is_empty() && p.upstream.is_none() {
            return Err(cx.fail(
                &p.name.span(),
                format!(
                    "profile `{name}`: `chain` must name at least one strategy (or `upstream` an upstream)"
                ),
            ));
        }
        let mut chain: Vec<String> = Vec::new();
        for c in &p.chain {
            let cname = c.get_ref();
            if config.strategy(cname).is_none() {
                return Err(cx.fail(
                    &c.span(),
                    format!("profile `{name}`: strategy `{cname}` is not defined"),
                ));
            }
            if chain.contains(cname) {
                return Err(cx.fail(
                    &c.span(),
                    format!("profile `{name}`: strategy `{cname}` appears twice in `chain`"),
                ));
            }
            chain.push(cname.clone());
        }
        let on_udp = check_transport(cx, p, config, &matcher)?;
        if let [first, _, ..] = chain.as_slice() {
            let which = match config.engine.replay_http_methods.as_slice() {
                [] => "TLS connections fall".to_owned(),
                methods => format!("TLS and HTTP {} requests fall", method_list(methods)),
            };
            warnings.push(format!(
                "line {name_line}: profile `{name}`: only {which} back along the chain; other connections use the strategy that last worked for their target, or the first (`{first}`)"
            ));
        }
        warnings.extend(chain_order_warning(cx, p, config));
        if chain.len() > config.engine.attempts {
            warnings.push(format!(
                "line {name_line}: profile `{name}`: the chain has {} strategies but engine.attempt_budget.attempts is {}: one connection never gets past the first {}",
                chain.len(),
                config.engine.attempts,
                config.engine.attempts
            ));
        }

        let earlier = if on_udp { &udp } else { &tcp };
        if earlier.hides(ports.as_deref()) {
            warnings.push(format!(
                "line {name_line}: profile `{name}` can never match: earlier profiles cover all its ports"
            ));
        }
        if matcher.by_port_only() {
            // What goes through an upstream on TCP gets no datagram either.
            if !on_udp {
                tcp.add(ports.as_deref());
            }
            if on_udp || p.upstream.is_some() {
                udp.add(ports.as_deref());
            }
        }
        config.profiles.push(Profile {
            name: name.clone(),
            matcher,
            chain,
            upstream: goes_to,
            on_unsolvable: unsolvable_to,
            socket,
            udp: on_udp,
        });
    }
    Ok(())
}

/// The first strategy of the chain that is lighter than the one before it.
/// The engine goes by the order of the list alone, so a block would make it
/// try a lighter trick where a heavier one is meant.
fn chain_order_warning(cx: &Cx<'_>, p: &RawProfile, config: &Config) -> Option<String> {
    let level = |c: &Spanned<String>| config.strategy(c.get_ref()).map_or(0, |s| level(&s.ops));
    let pair = p.chain.windows(2).find(|w| level(&w[0]) > level(&w[1]))?;
    let [before, after] = [&pair[0], &pair[1]];
    Some(format!(
        "line {}: profile `{}`: `chain` is not ordered from the lightest strategy to the heaviest: `{}` (level {}) comes before `{}` (level {}); after a block the engine goes on to the next one in the list, here a lighter one",
        cx.line(after.span().start),
        p.name.get_ref(),
        before.get_ref(),
        level(before),
        after.get_ref(),
        level(after),
    ))
}

/// The ports the profiles so far take everything of. Only one that looks at
/// nothing but ports does: it hides later profiles, whatever they match.
#[derive(Default)]
struct Covered {
    all: bool,
    ports: HashSet<u16>,
}

impl Covered {
    /// `None`: every port.
    fn add(&mut self, ports: Option<&[u16]>) {
        match ports {
            None => self.all = true,
            Some(list) => self.ports.extend(list.iter().copied()),
        }
    }

    fn hides(&self, ports: Option<&[u16]>) -> bool {
        self.all
            || match ports {
                None => self.ports.len() == usize::from(u16::MAX),
                Some(list) => list.iter().all(|port| self.ports.contains(port)),
            }
    }
}

/// Whether the profile is for UDP datagrams: its strategy works on them.
/// Refuses what cannot be used with that, and a `match.proto` its strategies
/// never see.
fn check_transport(cx: &Cx<'_>, p: &RawProfile, config: &Config, matcher: &Match) -> Res<bool> {
    let name = p.name.get_ref();
    let on_udp = |c: &Spanned<String>| {
        config
            .strategy(c.get_ref())
            .is_some_and(|s| s.ops.iter().any(Op::is_udp))
    };
    let udp = p.chain.first().is_some_and(on_udp);
    if let Some(other) = p.chain.iter().find(|c| on_udp(c) != udp) {
        return Err(cx.fail(
            &other.span(),
            format!(
                "profile `{name}`: `chain` has strategies for TCP connections and for UDP datagrams: give each its own profile"
            ),
        ));
    }
    if let Some(proto) = matcher
        .protos
        .iter()
        .flatten()
        .find(|proto| proto.is_udp() != udp)
        && let Some(v) = p.matcher.as_ref().and_then(|m| m.proto.as_ref())
    {
        let why = if udp {
            "its strategy works on UDP datagrams (proto = \"quic\" or \"udp\")"
        } else {
            "only a profile with a strategy for UDP datagrams (`udp-fake`) takes them"
        };
        return Err(cx.fail(
            &v.span(),
            format!(
                "profile `{name}`: match.proto = \"{}\": {why}",
                proto.name()
            ),
        ));
    }
    if !udp {
        return Ok(false);
    }
    if let Some(second) = p.chain.get(1) {
        return Err(cx.fail(
            &second.span(),
            format!(
                "profile `{name}`: `chain` takes one strategy for UDP datagrams: nothing tells the relay that one failed"
            ),
        ));
    }
    for (key, span) in [
        ("on_unsolvable", p.on_unsolvable.as_ref().map(Spanned::span)),
        ("default_ttl", p.default_ttl.as_ref().map(Spanned::span)),
        (
            "tcp_user_timeout",
            p.tcp_user_timeout.as_ref().map(Spanned::span),
        ),
    ] {
        if let Some(span) = span {
            return Err(cx.fail(
                &span,
                format!(
                    "profile `{name}`: {key} is for TCP connections, and its strategy works on UDP datagrams"
                ),
            ));
        }
    }
    Ok(true)
}

/// The last line of a pattern's error: the first ones draw it with a caret,
/// which needs a terminal of its own.
fn regex_error(e: &impl std::fmt::Display) -> String {
    let text = e.to_string();
    let last = text.lines().last().unwrap_or_default().trim();
    last.strip_prefix("error: ").unwrap_or(last).to_owned()
}

/// Below this a TTL may not reach a server: few paths are longer.
const TTL_LOW: u8 = 32;

/// `tcp_user_timeout`: less than the retransmissions of one lost segment
/// need would end healthy connections.
const USER_TIMEOUT_MIN: Duration = Duration::from_secs(5);
const USER_TIMEOUT_MAX: Duration = Duration::from_secs(3600);

/// A profile's `default_ttl` and `tcp_user_timeout`.
fn socket_options(
    cx: &Cx<'_>,
    name: &str,
    p: &RawProfile,
    warnings: &mut Vec<String>,
) -> Res<SocketOptions> {
    let mut options = SocketOptions::default();
    let given = [
        ("default_ttl", p.default_ttl.as_ref().map(Spanned::span)),
        (
            "tcp_user_timeout",
            p.tcp_user_timeout.as_ref().map(Spanned::span),
        ),
    ];
    if p.upstream.is_some()
        && let Some((key, Some(span))) = given.into_iter().find(|(_, s)| s.is_some())
    {
        return Err(cx.fail(
            &span,
            format!(
                "profile `{name}`: {key} cannot be used with `upstream`: the connections to the servers are the upstream's"
            ),
        ));
    }
    if let Some(t) = &p.default_ttl {
        let ttl = u8::try_from(*t.get_ref()).ok().filter(|t| *t > 0);
        let ttl = ttl.ok_or_else(|| {
            cx.fail(
                &t.span(),
                format!(
                    "profile `{name}`: default_ttl must be 1 to 255, got {}",
                    t.get_ref()
                ),
            )
        })?;
        if ttl < TTL_LOW {
            warnings.push(format!(
                "line {}: profile `{name}`: default_ttl = {ttl} is low: servers more than {ttl} hops away get nothing",
                cx.line(t.span().start)
            ));
        }
        options.ttl = Some(ttl);
    }
    if let Some(d) = &p.tcp_user_timeout {
        options.user_timeout = Some(duration_in(
            cx,
            d,
            &format!("profile `{name}`: tcp_user_timeout"),
            USER_TIMEOUT_MIN..=USER_TIMEOUT_MAX,
        )?);
    }
    Ok(options)
}

/// The upstreams a profile's `key` names: one name, or a list of at least
/// one, none twice.
fn upstream_names(
    cx: &Cx<'_>,
    profile: &str,
    key: &str,
    value: &Spanned<Value>,
) -> Res<Vec<String>> {
    let bad = |why: &str| cx.fail(&value.span(), format!("profile `{profile}`: {key}: {why}"));
    let names: Vec<String> = match value.get_ref() {
        Value::String(name) => vec![name.clone()],
        Value::Array(list) => list
            .iter()
            .map(|v| v.as_str().map(str::to_owned))
            .collect::<Option<_>>()
            .ok_or_else(|| bad("a list holds the names of upstreams"))?,
        _ => return Err(bad("give the name of an upstream, or a list of names")),
    };
    if names.is_empty() {
        return Err(bad("the list is empty"));
    }
    if let Some((_, n)) = names
        .iter()
        .enumerate()
        .find(|&(i, n)| names[..i].contains(n))
    {
        return Err(bad(&format!("`{n}` is listed twice")));
    }
    Ok(names)
}

/// The first of `names` that is no `[[upstream]]`.
fn undefined<'a>(config: &Config, names: &'a [String]) -> Option<&'a String> {
    names
        .iter()
        .find(|n| config.upstreams.iter().all(|u| u.name != **n))
}

/// The entries of a `match.hostlist` or `match.ipset`: the lines of the
/// list file a string names, or the strings of an inline array. Each with
/// where it came from, for errors: `path:line` or `entry N`.
fn list_items(
    cx: &Cx<'_>,
    profile: &str,
    key: &str,
    value: &Spanned<Value>,
) -> Res<Vec<(String, String)>> {
    let fail = |m: String| cx.fail(&value.span(), format!("profile `{profile}`: {key}: {m}"));
    match value.get_ref() {
        Value::String(path) => {
            let given = Path::new(path);
            let full = match (given.is_absolute(), cx.base) {
                (true, _) => given.to_owned(),
                (false, Some(base)) => base.join(given),
                (false, None) => {
                    return Err(fail(format!(
                        "the list path `{path}` must be absolute here (relative paths are taken from the config file's directory)"
                    )));
                }
            };
            let size = std::fs::metadata(&full)
                .map_err(|e| fail(format!("cannot read `{path}`: {e}")))?
                .len();
            if size > MAX_LIST_BYTES {
                return Err(fail(format!(
                    "`{path}` is larger than {} MiB",
                    MAX_LIST_BYTES >> 20
                )));
            }
            let text = std::fs::read_to_string(&full)
                .map_err(|e| fail(format!("cannot read `{path}`: {e}")))?;
            Ok(list_entries(&text)
                .map(|(line, entry)| (entry.to_owned(), format!("{path}:{line}")))
                .collect())
        }
        Value::Array(items) => {
            if items.is_empty() {
                return Err(fail(
                    "must not be empty (omit it to match everything)".to_owned(),
                ));
            }
            items
                .iter()
                .enumerate()
                .map(|(i, item)| match item {
                    Value::String(s) => Ok((s.clone(), format!("entry {}", i + 1))),
                    _ => Err(fail(format!("entry {} is not a string", i + 1))),
                })
                .collect()
        }
        _ => Err(fail(
            "expected a list file path or an array of entries".to_owned(),
        )),
    }
}

fn convert_hostlist(cx: &Cx<'_>, profile: &str, value: &Spanned<Value>) -> Res<HostList> {
    let mut hosts = HostList::default();
    for (entry, at) in list_items(cx, profile, "match.hostlist", value)? {
        // The entry itself stays out of the message: a list may be private.
        hosts.insert(&entry).map_err(|e| {
            cx.fail(
                &value.span(),
                format!("profile `{profile}`: match.hostlist: {at}: {e}"),
            )
        })?;
    }
    Ok(hosts)
}

fn convert_ipset(cx: &Cx<'_>, profile: &str, value: &Spanned<Value>) -> Res<Vec<Cidr>> {
    let mut ips: Vec<Cidr> = Vec::new();
    for (entry, at) in list_items(cx, profile, "match.ipset", value)? {
        let cidr = Cidr::from_str(&entry).map_err(|_| {
            cx.fail(
                &value.span(),
                format!(
                    "profile `{profile}`: match.ipset: {at}: invalid address or network (expected e.g. 192.0.2.0/24, 2001:db8::/32 or 192.0.2.1)"
                ),
            )
        })?;
        if !ips.contains(&cidr) {
            ips.push(cidr);
        }
    }
    Ok(ips)
}

fn convert_protos(cx: &Cx<'_>, profile: &str, value: &Spanned<Value>) -> Res<Vec<MatchProto>> {
    let fail = |m: String| {
        cx.fail(
            &value.span(),
            format!("profile `{profile}`: match.proto: {m}"),
        )
    };
    let names: Vec<&str> = match value.get_ref() {
        Value::String(s) => vec![s.as_str()],
        Value::Array(items) if items.is_empty() => {
            return Err(fail(
                "must not be empty (omit it to match every protocol)".to_owned(),
            ));
        }
        Value::Array(items) => items
            .iter()
            .map(|v| {
                v.as_str()
                    .ok_or_else(|| fail("expected protocol names".to_owned()))
            })
            .collect::<Res<_>>()?,
        _ => {
            return Err(fail(
                "expected a protocol name or an array of them".to_owned(),
            ));
        }
    };
    let mut protos = Vec::new();
    for n in names {
        let proto = match n {
            "tls" => MatchProto::Tls,
            "http" => MatchProto::Http,
            "quic" => MatchProto::Quic,
            "udp" => MatchProto::Udp,
            other => {
                return Err(fail(format!(
                    "unknown protocol `{other}` (known: tls, http, quic, udp)"
                )));
            }
        };
        if protos.contains(&proto) {
            return Err(fail(format!("`{n}` is listed twice")));
        }
        protos.push(proto);
    }
    Ok(protos)
}

fn convert_ports(
    cx: &Cx<'_>,
    profile: &str,
    name: &Spanned<String>,
    list: &[Spanned<i64>],
) -> Res<Vec<u16>> {
    if list.is_empty() {
        return Err(cx.fail(
            &name.span(),
            format!("profile `{profile}`: `match.ports` must not be empty (omit `match` to match every port)"),
        ));
    }
    let mut ports: Vec<u16> = Vec::new();
    for v in list {
        let port = u16::try_from(*v.get_ref())
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| {
                cx.fail(
                    &v.span(),
                    format!(
                        "profile `{profile}`: port {} is out of range (1 to 65535)",
                        v.get_ref()
                    ),
                )
            })?;
        if ports.contains(&port) {
            return Err(cx.fail(
                &v.span(),
                format!("profile `{profile}`: port {port} is listed twice"),
            ));
        }
        ports.push(port);
    }
    Ok(ports)
}

/// `[dns]`, after the profiles: the warning asks them about each upstream.
fn convert_dns(
    cx: &Cx<'_>,
    raw: &Spanned<RawDns>,
    config: &mut Config,
    warnings: &mut Vec<String>,
) -> Res<()> {
    let d = raw.get_ref();
    let fallback = match &d.fallback {
        None => false,
        Some(s) => match s.get_ref().as_str() {
            "none" => false,
            "system" => true,
            other => {
                return Err(cx.fail(
                    &s.span(),
                    format!("dns.fallback: unknown value `{other}` (known: none, system)"),
                ));
            }
        },
    };
    let mut bogus_ips: Vec<Cidr> = Vec::new();
    for entry in d.bogus_ips.as_ref().map_or(&[][..], |l| l.get_ref()) {
        let range = Cidr::from_str(entry.get_ref())
            .map_err(|e| cx.fail(&entry.span(), format!("dns.bogus_ips: {e}")))?;
        if !bogus_ips.contains(&range) {
            bogus_ips.push(range);
        }
    }
    if let (Some(key), false) = (&d.bogus_ips, fallback) {
        warnings.push(format!(
            "line {}: dns.bogus_ips: only the system resolver's answers are checked against it, and without `fallback = \"system\"` it is never asked",
            cx.line(key.span().start)
        ));
    }
    let cache = convert_dns_cache(cx, d.cache.as_ref())?;
    let mut cacerts: Vec<PathBuf> = Vec::new();
    for entry in d.cacert.as_ref().map_or(&[][..], |l| l.get_ref()) {
        let p = entry.get_ref();
        if p.is_empty() {
            return Err(cx.fail(&entry.span(), "dns.cacert: a path must not be empty"));
        }
        let path = file_path(cx, &entry.span(), p, "dns.cacert")?;
        if cacerts.contains(&path) {
            return Err(cx.fail(&entry.span(), format!("dns.cacert: `{p}` is listed twice")));
        }
        cacerts.push(path);
    }
    if d.upstream.is_empty() {
        return Err(cx.fail(
            &raw.span(),
            "`[dns]` needs at least one `[[dns.upstream]]`: there is no default server",
        ));
    }
    let mut upstreams: Vec<DnsUpstream> = Vec::new();
    for (i, raw_upstream) in d.upstream.iter().enumerate() {
        if i == DNS_UPSTREAMS_MAX {
            return Err(cx.fail(
                &raw_upstream.span(),
                format!(
                    "`[dns]` takes at most {DNS_UPSTREAMS_MAX} `[[dns.upstream]]`, asked in file order"
                ),
            ));
        }
        let upstream = convert_dns_upstream(cx, raw_upstream)?;
        if upstreams.iter().any(|u| u.name == upstream.name) {
            return Err(cx.fail(
                &raw_upstream.get_ref().name.span(),
                format!("duplicate upstream name `{}`", upstream.name),
            ));
        }
        // The addresses no profile takes a TLS connection to the server at.
        let unmatched: Vec<String> = upstream
            .bootstrap
            .iter()
            .filter(|&&ip| {
                let facts = upstream.facts(ip);
                config.profile_for(&facts).is_none() && config.upstream_for(&facts).is_none()
            })
            .map(ToString::to_string)
            .collect();
        let line = cx.line(raw_upstream.span().start);
        let name = &upstream.name;
        let title = upstream.proto.title();
        // DNS over TLS goes to a port a profile for 443 does not take: the
        // warning names it.
        let on = match upstream.proto {
            DnsProto::Doh => String::new(),
            DnsProto::Dot => format!(" on port {}", upstream.port),
        };
        if unmatched.len() == upstream.bootstrap.len() {
            warnings.push(format!(
                "line {line}: dns.upstream `{name}`: no profile matches a TLS connection to the server{on}, so its {title} connections are sent plain, without a strategy"
            ));
        } else if !unmatched.is_empty() {
            warnings.push(format!(
                "line {line}: dns.upstream `{name}`: no profile matches a TLS connection to the server at {}{on}, so its {title} connections there are sent plain, without a strategy",
                unmatched.join(", ")
            ));
        }
        upstreams.push(upstream);
    }
    // RFC 8305: at least 10 ms, at most 2 s.
    let happy_eyeballs_delay = match &d.happy_eyeballs_delay {
        Some(s) => duration_in(
            cx,
            s,
            "dns.happy_eyeballs_delay",
            Duration::from_millis(10)..=Duration::from_secs(2),
        )?,
        None => HAPPY_EYEBALLS_DELAY,
    };
    config.dns = Some(Dns {
        upstreams,
        cacerts,
        ipv6: d.ipv6.unwrap_or(true),
        happy_eyeballs_delay,
        fallback,
        bogus_ips,
        cache,
    });
    Ok(())
}

/// `dns.cache`.
fn convert_dns_cache(cx: &Cx<'_>, raw: Option<&RawDnsCache>) -> Res<DnsCache> {
    let mut cache = DnsCache::default();
    let Some(raw) = raw else {
        return Ok(cache);
    };
    if let Some(n) = &raw.max_entries {
        cache.max_entries = count_in(cx, n, "dns.cache.max_entries", 1..=1_000_000)?;
    }
    let day = Duration::from_secs(24 * 3600);
    let ttl = |s: &Option<Spanned<String>>, key: &str, unset: Duration| match s {
        Some(s) => duration_in(cx, s, key, Duration::from_secs(1)..=7 * day),
        None => Ok(unset),
    };
    cache.min_ttl = ttl(&raw.min_ttl, "dns.cache.min_ttl", cache.min_ttl)?;
    cache.max_ttl = ttl(
        &raw.max_ttl,
        "dns.cache.max_ttl",
        cache.max_ttl.max(cache.min_ttl),
    )?;
    cache.negative_ttl = ttl(
        &raw.negative_ttl,
        "dns.cache.negative_ttl",
        cache.negative_ttl,
    )?;
    if let Some(s) = raw
        .max_ttl
        .as_ref()
        .filter(|_| cache.max_ttl < cache.min_ttl)
    {
        return Err(cx.fail(
            &s.span(),
            format!(
                "dns.cache.max_ttl ({}) is below dns.cache.min_ttl ({})",
                format_duration(cache.max_ttl),
                format_duration(cache.min_ttl)
            ),
        ));
    }
    Ok(cache)
}

fn convert_dns_upstream(cx: &Cx<'_>, raw: &Spanned<RawDnsUpstream>) -> Res<DnsUpstream> {
    let u = raw.get_ref();
    check_name(cx, "upstream", &u.name)?;
    let name = u.name.get_ref();
    let proto = match &u.proto {
        None => DnsProto::Doh,
        Some(p) => match p.get_ref().as_str() {
            "doh" => DnsProto::Doh,
            "dot" => DnsProto::Dot,
            other => {
                return Err(cx.fail(
                    &p.span(),
                    format!("dns.upstream `{name}`: unknown protocol `{other}` (known: doh, dot)"),
                ));
            }
        },
    };
    let (host, port, path) = match proto {
        DnsProto::Doh => doh_server(cx, raw, name)?,
        DnsProto::Dot => dot_server(cx, raw, name)?,
    };
    let Some(list) = &u.bootstrap else {
        return Err(cx.fail(
            &raw.span(),
            format!(
                "dns.upstream `{name}`: `bootstrap` is required: the server's IP address (its name is never asked of the system resolver)"
            ),
        ));
    };
    if list.get_ref().is_empty() {
        return Err(cx.fail(
            &list.span(),
            format!("dns.upstream `{name}`: `bootstrap` must give the server's IP address"),
        ));
    }
    let mut bootstrap: Vec<IpAddr> = Vec::new();
    for (i, entry) in list.get_ref().iter().enumerate() {
        if i == DNS_BOOTSTRAP_MAX {
            return Err(cx.fail(
                &entry.span(),
                format!(
                    "dns.upstream `{name}`: at most {DNS_BOOTSTRAP_MAX} `bootstrap` addresses, tried in order"
                ),
            ));
        }
        let ip = bootstrap_ip(entry.get_ref()).map_err(|why| {
            cx.fail(
                &entry.span(),
                format!("dns.upstream `{name}`: bootstrap: {why}"),
            )
        })?;
        // An IPv4-mapped address is its IPv4 address.
        if bootstrap
            .iter()
            .any(|b| b.to_canonical() == ip.to_canonical())
        {
            return Err(cx.fail(
                &entry.span(),
                format!(
                    "dns.upstream `{name}`: bootstrap: `{}` is listed twice",
                    entry.get_ref()
                ),
            ));
        }
        bootstrap.push(ip);
    }
    Ok(DnsUpstream {
        name: name.clone(),
        proto,
        host,
        port,
        path,
        bootstrap,
    })
}

/// The server, port and path of a DNS-over-HTTPS upstream: its `url`, and
/// neither `host` nor `port` (they are DNS over TLS's).
fn doh_server(
    cx: &Cx<'_>,
    raw: &Spanned<RawDnsUpstream>,
    name: &str,
) -> Res<(String, u16, String)> {
    let u = raw.get_ref();
    if let Some(host) = &u.host {
        return Err(cx.fail(
            &host.span(),
            format!(
                "dns.upstream `{name}`: `host` is for DNS over TLS (`proto = \"dot\"`); a DNS over HTTPS server is given by `url`"
            ),
        ));
    }
    if let Some(port) = &u.port {
        return Err(cx.fail(
            &port.span(),
            format!(
                "dns.upstream `{name}`: `port` is for DNS over TLS (`proto = \"dot\"`); the port of a DNS over HTTPS server goes in `url`"
            ),
        ));
    }
    let Some(url) = &u.url else {
        return Err(cx.fail(
            &raw.span(),
            format!("dns.upstream `{name}`: `url` is required: https://SERVER[:PORT]/PATH"),
        ));
    };
    doh_url(url.get_ref())
        .map_err(|why| cx.fail(&url.span(), format!("dns.upstream `{name}`: url: {why}")))
}

/// The server and port of a DNS-over-TLS upstream (`proto = "dot"`): its
/// `host`, its `port` (853 if none), no `url`. No path.
fn dot_server(
    cx: &Cx<'_>,
    raw: &Spanned<RawDnsUpstream>,
    name: &str,
) -> Res<(String, u16, String)> {
    let u = raw.get_ref();
    if let Some(url) = &u.url {
        return Err(cx.fail(
            &url.span(),
            format!(
                "dns.upstream `{name}`: `url` is for DNS over HTTPS; a DNS over TLS server (`proto = \"dot\"`) is given by `host` and `port`"
            ),
        ));
    }
    let Some(host) = &u.host else {
        return Err(cx.fail(
            &raw.span(),
            format!(
                "dns.upstream `{name}`: `host` is required: the DNS over TLS server's name (its IP address goes in `bootstrap`)"
            ),
        ));
    };
    let host = dot_host(host.get_ref())
        .map_err(|why| cx.fail(&host.span(), format!("dns.upstream `{name}`: host: {why}")))?;
    let port = match &u.port {
        None => DnsProto::Dot.default_port(),
        Some(p) => match u16::try_from(*p.get_ref()) {
            Ok(port) if port != 0 => port,
            _ => {
                return Err(cx.fail(
                    &p.span(),
                    format!(
                        "dns.upstream `{name}`: port: `{}` is not a TCP port (1 to 65535)",
                        p.get_ref()
                    ),
                ));
            }
        },
    };
    Ok((host, port, String::new()))
}

/// A DNS-over-TLS server's `host`, in lower case: a DNS name by the rules
/// of `doh_url` (and of `meltem run --dns-upstream tls://SERVER@IP`), not an
/// address, without a port (that is `port`).
fn dot_host(host: &str) -> Result<String, String> {
    if let Some(c) = host.chars().find(|c| !c.is_ascii_graphic()) {
        return Err(format!(
            "the name must be printable ASCII without spaces (a non-ASCII name in its xn-- form), found U+{:04X}",
            u32::from(c)
        ));
    }
    let host = host.to_ascii_lowercase();
    if !is_dns_name(&host) {
        return Err(format!(
            "`{host}` is not a host name (the server's IP address goes in `bootstrap`, its port in `port`)"
        ));
    }
    Ok(host)
}

/// The server (in lower case), port and path of `https://SERVER[:PORT]/PATH`.
/// The rules are those of `meltem diagnose --dns-upstream URL@IP`
/// (`impl FromStr for Upstream` in the binary's `lookup.rs`), so that the two
/// accept the same URLs: https only, a DNS name as rustls takes one for the
/// SNI (an IP address goes in `bootstrap`), a port 1 to 65535 (443 if none),
/// and a path. Some messages differ: printable ASCII is checked first here.
fn doh_url(url: &str) -> Result<(String, u16, String), String> {
    if let Some(c) = url.chars().find(|c| !c.is_ascii_graphic()) {
        return Err(format!(
            "the URL must be printable ASCII without spaces (a non-ASCII name in its xn-- form), found U+{:04X}",
            u32::from(c)
        ));
    }
    let rest = match url.split_once("://") {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("https") => rest,
        Some((scheme, _)) if scheme.eq_ignore_ascii_case("tls") => {
            return Err(format!(
                "`{scheme}`: only https is supported in `url` (DNS over TLS takes `proto = \"dot\"` and `host`)"
            ));
        }
        Some((scheme, _)) => return Err(format!("`{scheme}`: only https is supported")),
        None => return Err(format!("expected https://SERVER[:PORT]/PATH, got `{url}`")),
    };
    let (authority, path) = rest
        .find('/')
        .map(|i| rest.split_at(i))
        .ok_or_else(|| format!("`{url}` has no path (e.g. /dns-query)"))?;
    let not_a_name = |name: &str| {
        format!("`{name}` is not a host name (the server's IP address goes in `bootstrap`)")
    };
    if authority.starts_with('[') {
        return Err(not_a_name(authority));
    }
    let (name, port) = match authority.rsplit_once(':') {
        Some((name, port)) => match port.parse::<u16>() {
            Ok(port) if port != 0 => (name, port),
            _ => return Err(format!("`{port}` is not a TCP port")),
        },
        None => (authority, 443),
    };
    let name = name.to_ascii_lowercase();
    if !is_dns_name(&name) {
        return Err(not_a_name(&name));
    }
    if path.contains('#') {
        return Err(format!("`{path}`: the path must not contain #"));
    }
    Ok((name, port, path.to_owned()))
}

/// Whether rustls takes `name` as a DNS name for the SNI
/// (`rustls_pki_types::DnsName`, whose rules `doh.rs` applies): at most 253
/// bytes with an optional trailing dot; labels of 1 to 63 characters from
/// `[A-Za-z0-9_-]`, neither starting nor ending with `-`; and a last label
/// that is not a number (decimal, or hex after `0x`), so no IPv4 address
/// passes.
fn is_dns_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    let bare = name.strip_suffix('.').unwrap_or(name);
    let label_ok = |l: &str| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    let number = |l: &str| {
        l.bytes().all(|b| b.is_ascii_digit())
            || l.strip_prefix("0x")
                .or_else(|| l.strip_prefix("0X"))
                .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
    };
    bare.split('.').all(label_ok) && bare.rsplit('.').next().is_some_and(|last| !number(last))
}

/// A `bootstrap` entry: an IP address (an IPv6 one with or without
/// brackets, as `--dns-upstream` takes it), not the unspecified one.
fn bootstrap_ip(s: &str) -> Result<IpAddr, String> {
    let ip = match s.strip_prefix('[') {
        Some(v6) => v6
            .strip_suffix(']')
            .and_then(|v6| v6.parse::<Ipv6Addr>().ok())
            .map(IpAddr::V6),
        None => s.parse().ok(),
    }
    .ok_or_else(|| format!("`{s}` is not an IP address"))?;
    if ip.to_canonical().is_unspecified() {
        return Err(format!("`{s}` is the unspecified address, not a server's"));
    }
    Ok(ip)
}
