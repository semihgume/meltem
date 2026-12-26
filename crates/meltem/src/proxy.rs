//! Accept loop and the per-connection flow. For a profile's chain the engine
//! (meltem-engine) watches the decision window of a TLS connection and replays
//! the ClientHello with another strategy when an attempt fails; `--strategy`
//! and other first data keep one fixed strategy. Destination names go to the
//! system resolver, or with `[dns]` over DNS over HTTPS or DNS over TLS
//! ([`resolver`]).

mod live;
mod resolver;
mod status;
mod udp;

use std::collections::HashMap;
use std::fmt;
use std::hash::{BuildHasher, RandomState};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, SystemTime};

pub use self::live::Reload;
use self::live::{Current, Live, Process, Terminal};
use crate::cache_file;
use crate::ctl;
use crate::distance;
use crate::lookup::Upstream;
use crate::outcome::{self, OutcomeLog};
use crate::probe::{self, Sent, connect_any, is_path_error, read_answer_signs};
use crate::relay::{self, End, Side};
use crate::tunnel::{self, Tunnel};
use anyhow::{Context, Result, anyhow, bail};
use meltem_config::{Facts, Hostnames, Match, MatchProto, ReplayMethod, SocketOptions, Udp};
use meltem_engine::persist::{self, Skip, Unreadable};
use meltem_engine::{
    Attempts, BlockSigns, Budget, Cache, Choice, Class, Classifier, Decision, Event, GiveUp,
    Handoff, Handoffs, Key, PlainLimit, PlainState, Proto, Streaks, Thresholds, Ttls,
};
use meltem_exec_socket::{ExecConfig, ExecReport, TokioSocket, execute, tcp_info};
use meltem_frontend::acl::{Cidr, DestAcl};
use meltem_frontend::{Command, Protocol, Request};
use meltem_proto::http;
use meltem_proto::socks5::{self, Address, Reply};
use meltem_proto::tls::{self, RECORD_HEADER_LEN};
use meltem_strategy::{Op, Plan, UdpFake};
use resolver::{Resolution, Resolver};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::{Instant, interval_at, sleep, timeout_at};
use tracing::{debug, info, warn};

/// The pause after a failed accept, doubling up to the maximum.
const ACCEPT_BACKOFF_FIRST: Duration = Duration::from_millis(10);
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_secs(1);

/// Proxy settings: the configuration file with the command line over it.
#[derive(Debug)]
pub struct Config {
    pub listen: Vec<SocketAddr>,
    /// Client protocols served on every listener.
    pub protocols: Vec<Protocol>,
    /// Tried in order for every connection; the first whose ports include
    /// the destination port gives the strategy. No match: relay without a
    /// trick.
    pub rules: Vec<Rule>,
    /// Every profile of the file, in order, as it is asked before a
    /// connection is made: the first that takes what the client asked for
    /// decides whether the connection goes through an upstream proxy.
    /// Empty with `--strategy`. A profile for UDP datagrams is in neither.
    pub routes: Vec<Route>,
    /// What the UDP relay sends before the first datagram to a server: the
    /// first that takes it. None: nothing.
    pub datagrams: Vec<DatagramRule>,
    pub acl: DestAcl,
    /// Connect to the IPv6 addresses of a looked-up name too (`dns.ipv6`,
    /// `--no-ipv6`).
    pub ipv6: bool,
    /// `--resolve` entries, names lowercased.
    pub hosts: HashMap<String, IpAddr>,
    pub max_connections: usize,
    /// Concurrent connections per client address; `None`: no separate limit.
    pub max_per_source: Option<usize>,
    pub handshake_timeout: Duration,
    pub connect_timeout: Duration,
    /// How long a connect to one address of a name may stay unanswered
    /// before the next address is tried beside it
    /// (`dns.happy_eyeballs_delay`).
    pub connect_delay: Duration,
    /// How destination names and addresses appear in the `info` result
    /// line and the outcome log. By default they are `<redacted>` there and
    /// appear only at `debug` (gozlemlenebilirlik.md).
    pub names: Shown,
    /// The JSON lines outcome log, if on.
    pub outcome_log: Option<PathBuf>,
    /// The file the cache's working strategies are kept in, if any.
    pub cache_file: Option<PathBuf>,
    /// DNS over HTTPS or TLS for destination names; `None`: the system
    /// resolver.
    pub dns: Option<Dns>,
    pub engine: EngineSettings,
    pub relay: relay::Limits,
    /// The UDP relay of SOCKS5 clients.
    pub udp: Udp,
    pub selftest: Selftest,
}

/// What the kernel self-test found, for `meltem ctl status`.
#[derive(Debug, Default)]
pub struct Selftest {
    /// No capability was lost.
    pub ok: bool,
    /// Every check that failed, also one that nothing in use needs.
    pub failed: Vec<&'static str>,
    pub capabilities: Vec<&'static str>,
}

/// The DNS-over-HTTPS or DNS-over-TLS servers the proxy resolves
/// destination names with (`[dns]`, or `--dns-upstream`).
#[derive(Debug)]
pub struct Dns {
    /// In the order they are asked (ordered failover); at least one.
    pub upstreams: Vec<DnsUpstream>,
    /// PEM files trusted for their certificates besides the system's roots.
    pub cacerts: Vec<PathBuf>,
    /// Ask the system resolver when no server answered
    /// (`dns.fallback = "system"`).
    pub fallback: bool,
    /// Addresses that are no answer of the system resolver
    /// (`dns.bogus_ips`).
    pub bogus_ips: Vec<Cidr>,
    /// The answer cache (`dns.cache`).
    pub cache: meltem_dns::cache::Limits,
}

/// One DNS-over-HTTPS or DNS-over-TLS server, at each of its addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsUpstream {
    /// The upstream's name in the file, or `--dns-upstream` (with `#N`, its
    /// place, when the option is given more than once).
    pub label: String,
    /// The server at each of its addresses, in the order they are tried;
    /// at least one.
    pub addresses: Vec<Upstream>,
}

/// How names and addresses are shown (`log.log_hostnames`).
#[derive(Debug)]
pub enum Shown {
    Redacted,
    Plain,
    /// A keyed hash, `h-` and 12 hex digits. The key is drawn on every
    /// start and never written: one run's records of a target can be
    /// linked, the name cannot be guessed from them.
    Hashed(RandomState),
}

impl Shown {
    pub fn new(h: Hostnames) -> Shown {
        match h {
            Hostnames::Redacted => Shown::Redacted,
            Hostnames::Plain => Shown::Plain,
            Hostnames::Hashed => Shown::Hashed(RandomState::new()),
        }
    }

    fn plain(&self) -> bool {
        matches!(self, Shown::Plain)
    }

    /// A name or an address as shown; `None` for plain, which the caller
    /// writes (and escapes) itself. Names are compared in lower case
    /// without a trailing dot, so the SNI and the asked name hash alike.
    fn hidden(&self, s: &str) -> Option<String> {
        match self {
            Shown::Plain => None,
            Shown::Redacted => Some(REDACTED.to_owned()),
            Shown::Hashed(key) => {
                let s = s.strip_suffix('.').unwrap_or(s).to_ascii_lowercase();
                Some(format!("h-{:012x}", key.hash_one(&s) >> 16))
            }
        }
    }

    fn ip(&self, ip: IpAddr) -> Option<String> {
        self.hidden(&canonical(ip).to_string())
    }
}

/// Engine settings, from `[engine]`.
#[derive(Debug, Clone, PartialEq)]
pub struct EngineSettings {
    /// `first_data_wait` and `first_data_max`: how long and how much of the
    /// client's first data is buffered.
    pub first_data_wait: Duration,
    pub first_data_max: usize,
    /// `no_response_timeout`: the wait for the server's first bytes.
    pub no_response: Duration,
    pub budget: Budget,
    pub cache_entries: usize,
    pub ttls: Ttls,
    /// How long a tunnel record holds (`engine.cache.ttl_tunnel`).
    pub ttl_tunnel: Duration,
    /// HTTP methods whose request the engine may send again.
    pub replay_http: Vec<ReplayMethod>,
    /// The classifier's thresholds; it holds as many IPs as the cache
    /// holds targets.
    pub classify: Thresholds,
    /// `block_hosts` and `block_marks`: the configured signs of a block
    /// page in a plain HTTP answer.
    pub block: BlockSigns,
    /// The least time between two plain attempts to one (IP, port) (zero:
    /// no limit); as many targets are held as the cache holds.
    pub plain_interval: Duration,
}

impl EngineSettings {
    pub fn from_config(e: &meltem_config::Engine) -> Self {
        EngineSettings {
            first_data_wait: e.first_data_wait,
            first_data_max: e.first_data_max,
            no_response: e.no_response_timeout,
            budget: Budget {
                attempts: e.attempts,
                total: e.attempt_total,
            },
            cache_entries: e.cache.max_entries,
            ttls: Ttls {
                working: e.cache.ttl_ok,
                failure: e.cache.ttl_fail,
                plain_open: e.cache.ttl_plain_ok,
            },
            ttl_tunnel: e.cache.ttl_tunnel,
            replay_http: e.replay_http_methods.clone(),
            classify: Thresholds::default(),
            block: BlockSigns::new(&e.block_hosts, &e.block_marks),
            plain_interval: e.plain_interval,
        }
    }
}

impl Default for EngineSettings {
    fn default() -> Self {
        EngineSettings::from_config(&meltem_config::Config::default().engine)
    }
}

/// One profile as it is asked before a connection is made.
#[derive(Debug)]
pub struct Route {
    pub profile: String,
    pub matcher: Match,
    /// The upstream proxies of an `upstream` profile, in the order they are
    /// tried; empty: a direct connection (the profile's chain is chosen
    /// after the first data).
    pub upstream: Vec<Tunnel>,
    /// The upstreams of a direct profile's `on_unsolvable`: where its
    /// connections go once the classifier calls their target unsolvable.
    pub on_unsolvable: Vec<Tunnel>,
}

/// One profile (or `--strategy`) as the proxy applies it.
#[derive(Debug)]
pub struct Rule {
    /// The connections it takes; the default takes all.
    pub matcher: Match,
    pub selected: Selected,
}

/// What a connection gets: the profile that matched and its chain.
#[derive(Debug)]
pub struct Selected {
    /// `None` for `--strategy` and for connections no profile matched.
    pub profile: Option<String>,
    /// The strategies, lightest first. Empty: relay without a trick.
    pub chain: Vec<Entry>,
    /// Socket options of the profile's connections.
    pub socket: SocketOptions,
    /// Let the engine walk the chain. Off for `--strategy`: one fixed
    /// strategy, as given.
    pub engine: bool,
}

/// A profile whose strategy works on UDP datagrams.
#[derive(Debug, Clone)]
pub struct DatagramRule {
    /// The datagrams it takes; the default takes all.
    pub matcher: Match,
    /// `None` for `--strategy`.
    pub profile: Option<String>,
    pub fake: UdpFake,
}

/// One strategy of a chain.
#[derive(Debug)]
pub struct Entry {
    /// The strategy's name, or its short form for `--strategy`.
    pub name: String,
    pub ops: Vec<Op>,
}

/// Relay without a trick when no profile matches (written as `none`).
static NO_MATCH: Selected = Selected {
    profile: None,
    chain: Vec::new(),
    socket: SocketOptions {
        ttl: None,
        user_timeout: None,
    },
    engine: false,
};

/// The name of a strategy in the result line: `none` for no trick.
pub(crate) fn strategy_name(entry: Option<&Entry>) -> String {
    match entry {
        Some(e) if !e.name.is_empty() => e.name.clone(),
        _ => "none".to_owned(),
    }
}

impl Config {
    /// The selection for a connection: the first rule that takes it.
    fn select(&self, facts: &Facts<'_>) -> &Selected {
        self.rules
            .iter()
            .find(|r| r.matcher.accepts(facts))
            .map_or(&NO_MATCH, |r| &r.selected)
    }

    /// The profile for a connection before it is made, from what the
    /// client asked for (as `meltem_config::Config::upstream_for`): the
    /// first route that takes it.
    fn route_for(&self, asked: &Facts<'_>) -> Option<&Route> {
        self.routes
            .iter()
            .find(|r| r.matcher.accepts_before_data(asked))
    }

    /// The `on_unsolvable` upstreams of the profile named `profile`, at
    /// least one.
    fn on_unsolvable(&self, profile: &str) -> Option<&[Tunnel]> {
        let route = self.routes.iter().find(|r| r.profile == profile)?;
        Some(&route.on_unsolvable[..]).filter(|t| !t.is_empty())
    }

    /// What the ready line says about the strategy.
    fn describe(&self) -> String {
        if let [
            DatagramRule {
                profile: None,
                fake,
                ..
            },
        ] = &self.datagrams[..]
        {
            return format!("strategy={}", Op::UdpFake(fake.clone()));
        }
        let udp = self.datagrams.iter().filter_map(|r| r.profile.as_deref());
        if !self.routes.is_empty() || !self.datagrams.is_empty() {
            let tcp = self.routes.iter().map(|r| r.profile.as_str());
            let names: Vec<&str> = tcp.chain(udp).collect();
            return format!("profiles={}", names.join(","));
        }
        match self.rules.as_slice() {
            [
                Rule {
                    matcher,
                    selected:
                        Selected {
                            profile: None,
                            chain,
                            ..
                        },
                },
            ] if *matcher == Match::default() => {
                format!("strategy={}", strategy_name(chain.first()))
            }
            rules => {
                let names: Vec<&str> = rules
                    .iter()
                    .filter_map(|r| r.selected.profile.as_deref())
                    .collect();
                format!("profiles={}", names.join(","))
            }
        }
    }
}

/// Bind every listen address, serve until SIGINT (Ctrl-C) or SIGTERM;
/// then stop accepting and save the cache file, if there is one. `reload`
/// reads the configuration again on a SIGHUP; `None`: there is none to
/// read.
pub async fn serve(config: Config, reload: Option<Reload>) -> Result<()> {
    let outcomes = match &config.outcome_log {
        Some(path) => {
            let log = OutcomeLog::open(path)
                .with_context(|| format!("outcome log {}", path.display()))?;
            info!("outcome log: enabled");
            debug!("outcome log file: {}", path.display());
            Some(log)
        }
        None => None,
    };
    // The cache is filled from its file before any connection is taken. A
    // file that is not meltem's stops the start, and is left as it is.
    let mut cache = Cache::new(config.engine.cache_entries, config.engine.ttls);
    let mut handoffs = Handoffs::new(config.engine.ttl_tunnel, config.engine.cache_entries);
    let clean = match &config.cache_file {
        Some(path) => {
            cache_file::prepare(path).with_context(|| format!("cache file {}", path.display()))?;
            load_cache(path, &mut cache, &mut handoffs, &config)?
        }
        None => true,
    };
    // A file that was not read whole is rewritten on the next save.
    let counted = (cache.changes(), handoffs.changes());
    let process = Arc::new(Process::new(&config, outcomes));
    let current = Current::new(config, process, cache, handoffs)?;
    let config = Arc::clone(&current.config);
    let saved = clean.then(|| Saved::of(&current, counted));
    // Asked before the signal is taken over.
    let terminal = Terminal::new();
    // Each once: one that comes during a reload is not lost.
    let mut interrupt = signal(SignalKind::interrupt()).context("cannot wait for Ctrl-C")?;
    let mut terminate = signal(SignalKind::terminate()).context("cannot wait for SIGTERM")?;
    let mut hangup = signal(SignalKind::hangup()).context("cannot wait for SIGHUP")?;
    let mut listeners = Vec::new();
    for addr in &config.listen {
        match TcpListener::bind(addr).await {
            Ok(l) => listeners.push(l),
            Err(e) => warn!(%addr, error = %e, "cannot listen"),
        }
    }
    if listeners.is_empty() {
        bail!("could not listen on any address");
    }
    let bound: Vec<String> = listeners
        .iter()
        .filter_map(|l| l.local_addr().ok())
        .map(|a| a.to_string())
        .collect();
    let live = Arc::new(Live::new(current));
    // A help, not a need: the proxy runs without it too.
    let control = match ctl::Socket::bind() {
        Ok(Some(socket)) => {
            debug!("control socket: ready");
            let (live, listen) = (Arc::clone(&live), bound.clone());
            Some(tokio::spawn(socket.serve(move |request| {
                status::answer(&live, &listen, request)
            })))
        }
        Ok(None) => {
            debug!("control socket: none, XDG_RUNTIME_DIR is not set");
            None
        }
        Err(e) => {
            warn!("control socket: none, `meltem ctl` cannot be used: {e:#}");
            None
        }
    };
    let protocols: Vec<&str> = config.protocols.iter().map(|p| p.name()).collect();
    info!(
        "ready: listening on {} protocols={} {}",
        bound.join(","),
        protocols.join(","),
        config.describe()
    );

    let accepting: Vec<JoinHandle<()>> = listeners
        .into_iter()
        .map(|listener| tokio::spawn(accept_loop(listener, Arc::clone(&live))))
        .collect();
    let saver = config.cache_file.clone().map(|path| {
        let (stop, stopped) = oneshot::channel();
        let saver = Saver {
            path,
            saved,
            live: Arc::clone(&live),
        };
        (stop, tokio::spawn(saver.run(stopped)))
    });
    loop {
        tokio::select! {
            _ = interrupt.recv() => break,
            _ = terminate.recv() => break,
            _ = hangup.recv() => {
                if terminal.is_gone() {
                    info!("the terminal is closed");
                    break;
                }
                match &reload {
                    Some(reload) => {
                        if let Err(e) = live.reload(reload).await {
                            not_reloaded(&e);
                        }
                    }
                    None => info!("config: SIGHUP, but --no-config: nothing to read again"),
                }
            }
        }
    }
    info!("shutting down");
    for task in &accepting {
        task.abort();
    }
    if let Some(control) = control {
        control.abort();
        // Its file is gone when the task has ended.
        let _ = control.await;
    }
    if let Some((stop, saver)) = saver {
        let _ = stop.send(());
        let _ = saver.await;
    }
    Ok(())
}

/// Tell why the configuration was not read again. The file's path can
/// contain the user name: debug only.
fn not_reloaded(e: &anyhow::Error) {
    let why = match e.downcast_ref::<meltem_config::Error>() {
        Some(meltem_config::Error::Invalid { line, message, .. }) => match line {
            Some(line) => format!("line {line}: {message}"),
            None => message.clone(),
        },
        Some(meltem_config::Error::Io { source, .. }) => format!("cannot read the file: {source}"),
        None => format!("{e:#}"),
    };
    warn!("config: not reloaded, the old one stays in use: {why}");
    debug!("config: {e:#}");
}

/// How often the cache file is saved while something changes.
const SAVE_EVERY: Duration = Duration::from_secs(60);

/// The short form of every strategy in a chain, by name: what the cache
/// file stores with a strategy and checks it against.
fn configured_ops(config: &Config) -> HashMap<String, String> {
    config
        .rules
        .iter()
        .flat_map(|r| &r.selected.chain)
        .map(|e| (e.name.clone(), crate::short_form(&e.ops)))
        .collect()
}

/// Fill `cache` and `handoffs` (the tunnel records of profiles that still
/// have an `on_unsolvable`) from the file at `path`. `Ok(false)` when the file should
/// be rewritten: it is empty or meltem's but unusable, or entries were
/// left out. An error when it cannot be read or is not meltem's: it must
/// not be replaced. Names stay out of the log: a skipped entry is told by
/// its place in the file.
fn load_cache(
    path: &std::path::Path,
    cache: &mut Cache,
    handoffs: &mut Handoffs,
    config: &Config,
) -> Result<bool> {
    let ops = configured_ops(config);
    let working = config.engine.ttls.working;
    let bytes = match cache_file::read(path) {
        Ok(None) => {
            info!("cache file: none yet, starting empty");
            return Ok(true);
        }
        Ok(Some(bytes)) if bytes.is_empty() => {
            info!("cache file: empty, starting empty");
            return Ok(false);
        }
        Ok(Some(bytes)) => bytes,
        Err(e) => bail!("cache file {}: {e}", path.display()),
    };
    let (wall, mono) = (SystemTime::now(), Instant::now().into_std());
    let loaded = std::str::from_utf8(&bytes)
        .map_err(|_| Unreadable::Foreign)
        .and_then(|text| persist::decode(text, wall, working, |n| ops.get(n).cloned()));
    let loaded = match loaded {
        Ok(l) => l,
        Err(why) if !why.is_ours() => bail!(
            "cache file {}: not a meltem cache file; remove it or choose another path",
            path.display()
        ),
        Err(why) => {
            warn!(
                "cache file: {}, starting empty; it is replaced on the next save",
                why.name()
            );
            return Ok(false);
        }
    };
    for (entry, why) in &loaded.skipped {
        debug!(entry, reason = why.name(), "cache file: entry skipped");
    }
    cache.restore(&loaded.entries, wall, mono);
    // The text is UTF-8: it was decoded above.
    let tunnels = persist::decode_tunnels(
        std::str::from_utf8(&bytes).unwrap_or_default(),
        wall,
        |profile| config.on_unsolvable(profile).is_some(),
    );
    handoffs.restore(&tunnels, wall, mono);
    if !tunnels.is_empty() {
        info!("cache file: {} tunnel records restored", handoffs.len());
    }
    let skipped: Vec<String> = Skip::ALL
        .iter()
        .map(|&s| format!("{}={}", s.name(), loaded.count(s)))
        .collect();
    info!(
        "cache file: {} entries restored, skipped {}",
        cache.len(),
        skipped.join(" ")
    );
    Ok(loaded.skipped.is_empty())
}

/// Saves the cache file: every [`SAVE_EVERY`] if the cache changed, and
/// once more when told to stop. One task, so two saves never overlap.
struct Saver {
    path: PathBuf,
    /// What the file holds; `None`: save anyway.
    saved: Option<Saved>,
    live: Arc<Live>,
}

/// Which state the cache file holds: that of one configuration, at these
/// change counts of its cache and its tunnel records.
struct Saved {
    of: Weak<Shared>,
    counts: (u64, u64),
}

impl Saved {
    fn of(current: &Current, counts: (u64, u64)) -> Saved {
        Saved {
            of: Arc::downgrade(&current.shared),
            counts,
        }
    }

    fn is(&self, current: &Current) -> bool {
        std::ptr::eq(self.of.as_ptr(), Arc::as_ptr(&current.shared))
            && self.counts
                == (
                    current.shared.cache().changes(),
                    current.shared.handoffs().changes(),
                )
    }
}

impl Saver {
    async fn run(mut self, mut stop: oneshot::Receiver<()>) {
        let mut every = interval_at(Instant::now() + SAVE_EVERY, SAVE_EVERY);
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = every.tick() => {
                    let now = self.live.get();
                    if !self.saved.as_ref().is_some_and(|s| s.is(&now)) {
                        self.save().await;
                    }
                }
                _ = &mut stop => {
                    self.save().await;
                    return;
                }
            }
        }
    }

    /// Write what the cache knows now; a failure only warns.
    async fn save(&mut self) {
        let now = self.live.get();
        let ops = configured_ops(&now.config);
        let (changes, saved) = {
            let cache = now.shared.cache();
            let saved = cache.snapshot(Instant::now().into_std(), SystemTime::now(), |n| {
                ops.get(n).cloned()
            });
            (cache.changes(), saved)
        };
        let (tunnel_changes, tunnels) = {
            let handoffs = now.shared.handoffs();
            let tunnels = handoffs.snapshot(Instant::now().into_std(), SystemTime::now());
            (handoffs.changes(), tunnels)
        };
        let n = saved.len();
        let m = tunnels.len();
        let path = self.path.clone();
        // The disk is not waited for on the runtime's thread.
        let wrote = tokio::task::spawn_blocking(move || {
            cache_file::write(&path, &persist::encode(&saved, &tunnels))
        })
        .await;
        match wrote {
            Ok(Ok(())) => {
                self.saved = Some(Saved::of(&now, (changes, tunnel_changes)));
                debug!(entries = n, tunnels = m, "cache file: saved");
            }
            Ok(Err(e)) => warn!(error = %e, "cache file: save failed"),
            Err(e) => warn!(error = %e, "cache file: save failed"),
        }
    }
}

/// State the connections taken under one configuration share.
struct Shared {
    /// What outlives the configuration.
    process: Arc<Process>,
    /// The engine's result cache, in memory.
    cache: Mutex<Cache>,
    /// When the last plain attempt to each (IP, port) started.
    plain_limit: Mutex<PlainLimit>,
    /// The tunnel records: targets that go to an upstream at once.
    handoffs: Mutex<Handoffs>,
    /// DNS over HTTPS or TLS, if on, with its answer cache.
    resolver: Option<Resolver>,
}

impl Shared {
    /// The cache, also if a holder panicked (it stays consistent).
    fn cache(&self) -> std::sync::MutexGuard<'_, Cache> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The classifier, also if a holder panicked (it stays consistent).
    fn classifier(&self) -> std::sync::MutexGuard<'_, Classifier> {
        self.process
            .classifier
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The upstream failure streaks, also if a holder panicked.
    fn streaks(&self) -> std::sync::MutexGuard<'_, Streaks> {
        self.process
            .streaks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The tunnel records, also if a holder panicked.
    fn handoffs(&self) -> std::sync::MutexGuard<'_, Handoffs> {
        self.handoffs.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The plain-attempt rate limit, also if a holder panicked.
    fn plain_limit(&self) -> std::sync::MutexGuard<'_, PlainLimit> {
        self.plain_limit
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// Open connections per client address. IPv4-mapped IPv6 addresses count
/// as their IPv4 address.
struct PerSource {
    limit: usize,
    open: Mutex<HashMap<IpAddr, usize>>,
}

impl PerSource {
    fn new(limit: usize) -> PerSource {
        PerSource {
            limit,
            open: Mutex::new(HashMap::new()),
        }
    }

    /// Count one more connection from `ip`, unless it already has `limit`.
    fn acquire(process: &Process, ip: IpAddr) -> Result<Option<SourceSlot>, usize> {
        let Some(per) = &process.per_source else {
            return Ok(None);
        };
        let ip = canonical(ip);
        // The map stays consistent even if a holder panicked: recover it.
        let mut open = per.open.lock().unwrap_or_else(PoisonError::into_inner);
        let n = open.entry(ip).or_insert(0);
        if *n >= per.limit {
            return Err(per.limit);
        }
        *n += 1;
        Ok(Some(SourceSlot {
            per: Arc::clone(per),
            ip,
        }))
    }
}

/// One counted connection; uncounted on drop.
struct SourceSlot {
    per: Arc<PerSource>,
    ip: IpAddr,
}

impl Drop for SourceSlot {
    fn drop(&mut self) {
        let mut open = self.per.open.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = open.get_mut(&self.ip) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                open.remove(&self.ip);
            }
        }
    }
}

/// One connection being served; no more on drop.
struct Open<'a>(&'a Process);

impl Open<'_> {
    fn new(process: &Process) -> Open<'_> {
        process.stats().open += 1;
        Open(process)
    }
}

impl Drop for Open<'_> {
    fn drop(&mut self) {
        let mut stats = self.0.stats();
        stats.open = stats.open.saturating_sub(1);
    }
}

fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(a) => a.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// Accept connections; on errors such as EMFILE keep running and back off
/// exponentially instead of exiting. A connection runs to its end with the
/// configuration in use when it was taken.
async fn accept_loop(listener: TcpListener, live: Arc<Live>) {
    let process = Arc::clone(&live.get().shared.process);
    let mut backoff = ACCEPT_BACKOFF_FIRST;
    loop {
        let Ok(permit) = Arc::clone(&process.limit).acquire_owned().await else {
            return; // the semaphore is never closed
        };
        match listener.accept().await {
            Ok((stream, peer)) => {
                backoff = ACCEPT_BACKOFF_FIRST;
                let id = process.ids.fetch_add(1, Ordering::Relaxed);
                let slot = PerSource::acquire(&process, peer.ip());
                let Current { config, shared, .. } = live.get();
                tokio::spawn(async move {
                    let _permit = permit;
                    handle(id, stream, peer, &config, &shared, slot).await;
                });
            }
            Err(e) => {
                drop(permit);
                warn!(error = %e, delay = ?backoff, "accept failed; backing off");
                sleep(backoff).await;
                backoff = (backoff * 2).min(ACCEPT_BACKOFF_MAX);
            }
        }
    }
}

/// One connection, ending with exactly one result line. The `Arc`s go on to
/// a DNS lookup, which runs as a task of its own.
async fn handle(
    id: u64,
    mut client: TcpStream,
    peer: SocketAddr,
    config: &Arc<Config>,
    shared: &Arc<Shared>,
    slot: Result<Option<SourceSlot>, usize>,
) {
    let started = Instant::now();
    let ts = SystemTime::now();
    let _open = Open::new(&shared.process);
    let mut rec = Record {
        conn: id,
        client: Some(peer),
        ..Record::default()
    };
    rec.outcome = match slot {
        // Closed before the handshake: the client sees a reset or EOF.
        Err(limit) => format!("refused: {limit} connections from this address already open"),
        Ok(_slot) => match flow(&mut client, config, shared, &mut rec).await {
            Ok(()) => "ok".to_owned(),
            Err(e) => format!("{e:#}"),
        },
    };
    rec.ms = started.elapsed().as_millis();
    shared.process.stats().connection(&rec);
    info!("result {}", rec.line(&config.names));
    if !config.names.plain() {
        debug!("names {}", rec.names());
    }
    if let Some(log) = &shared.process.outcomes {
        log.send(rec.json(&config.names, ts));
    }
}

async fn flow(
    client: &mut TcpStream,
    config: &Arc<Config>,
    shared: &Arc<Shared>,
    rec: &mut Record,
) -> Result<()> {
    let Request {
        protocol,
        command,
        target,
        early_data,
    } = meltem_frontend::accept(
        client,
        config.handshake_timeout,
        &config.protocols,
        config.udp.enable,
    )
    .await
    .context("handshake")?;
    rec.front = Some(protocol);
    if command == Command::UdpAssociate {
        return udp::associate(client, &target, config, shared, rec).await;
    }
    let port = target.port;
    rec.port = Some(port);
    rec.target = Some(match &target.address {
        Address::V4(ip) => SocketAddr::from((*ip, port)).to_string(),
        Address::V6(ip) => SocketAddr::from((*ip, port)).to_string(),
        Address::Domain(name) => format!("{name}:{port}"),
    });
    rec.target_host = Some(match &target.address {
        Address::V4(ip) => ip.to_string(),
        Address::V6(ip) => ip.to_string(),
        Address::Domain(name) => name.clone(),
    });
    // The name the client asked for, for the cache and the classifier.
    let asked = match &target.address {
        Address::Domain(name) => Some(name.to_ascii_lowercase()),
        _ => None,
    };
    // The outcome log's `host` until the first data names one.
    rec.name.clone_from(&asked);

    // With encrypted DNS the line says how the address was found.
    rec.dns = shared.resolver.as_ref().map(|_| Resolution::Literal);

    // An `upstream` profile takes the connection before anything is
    // resolved or connected: the name goes to the upstream as a name.
    let literal = match &target.address {
        Address::V4(ip) => Some(IpAddr::V4(*ip)),
        Address::V6(ip) => Some(canonical(IpAddr::V6(*ip))),
        Address::Domain(_) => None,
    };
    let before = Facts {
        port,
        name: asked.as_deref(),
        ip: literal,
        proto: None,
    };
    let route = config.route_for(&before);
    // The target as the tunnel records know it.
    let host = rec.target_host.clone().unwrap_or_default();
    // A profile's `upstream`, or a tunnel record of a target the
    // classifier called unsolvable (its profile may be another now, if the
    // first data chose it).
    let fixed = route
        .filter(|r| !r.upstream.is_empty())
        .map(|r| (r.profile.as_str(), &r.upstream[..], "upstream"));
    let recorded = || {
        let record = shared
            .handoffs()
            .get(&host, port, Instant::now().into_std())
            .cloned()?;
        let profile = config.routes.iter().find(|r| r.profile == record.profile)?;
        Some((
            profile.profile.as_str(),
            config.on_unsolvable(&profile.profile)?,
            "tunnel",
        ))
    };
    if let Some((profile, upstreams, decision)) = fixed.or_else(recorded) {
        rec.profile = Some(profile.to_owned());
        rec.upstream = upstreams.first().map(|u| u.name.clone());
        rec.decision = Some(decision);
        if literal.is_none() {
            rec.dns = rec.dns.take().map(|_| Resolution::Upstream);
        }
        // An address the client gave is held to the ACL; a name is the
        // upstream's to resolve.
        if let Some(ip) = literal
            && let Err(denied) = config.acl.check(ip)
        {
            rec.ip = Some(SocketAddr::new(denied.ip, port));
            fail(client, protocol, Reply::NotAllowed).await;
            bail!(
                "destination is in the denied range {range}; allow it with --allow {range} if this is intended",
                range = denied.range
            );
        }
        return through(
            client,
            Some(protocol),
            &target,
            early_data,
            upstreams,
            config,
            shared,
            rec,
        )
        .await;
    }
    // Where the connection goes if its target turns out unsolvable; the
    // profile the first data chooses replaces it.
    let mut fallback =
        route.and_then(|r| Some((r.profile.clone(), config.on_unsolvable(&r.profile)?)));
    let candidates = match &target.address {
        Address::V4(ip) => vec![IpAddr::V4(*ip)],
        Address::V6(ip) => vec![IpAddr::V6(*ip)],
        Address::Domain(name) => match resolve(name, port, config, shared, rec).await {
            Ok(ips) => ips,
            Err(e) => {
                fail(client, protocol, Reply::HostUnreachable).await;
                return Err(e);
            }
        },
    };

    // The ACL applies to resolved addresses too (DNS rebinding).
    let mut first_denial = None;
    let allowed: Vec<IpAddr> = candidates
        .into_iter()
        .filter(|ip| match config.acl.check(*ip) {
            Ok(()) => true,
            Err(denied) => {
                first_denial.get_or_insert(denied);
                false
            }
        })
        .collect();
    if allowed.is_empty() {
        fail(client, protocol, Reply::NotAllowed).await;
        return Err(match first_denial {
            // The address goes to `ip` (redacted at info level), not into
            // the outcome text.
            Some(d) => {
                rec.ip = Some(SocketAddr::new(d.ip, port));
                anyhow!(
                    "destination is in the denied range {range}; allow it with --allow {range} if this is intended",
                    range = d.range
                )
            }
            None => anyhow!("no destination address"),
        });
    }
    if literal.is_some()
        && shared.resolver.is_some()
        && !shared
            .process
            .told_of_addresses
            .swap(true, Ordering::Relaxed)
    {
        warn!(
            conn = rec.conn,
            "a client asked for an IP address, not for a name: if it looks names up itself, those lookups do not go through [dns] (let it send names: socks5h://, remote DNS). Told once"
        );
    }

    // What the classifier already holds against the addresses. The ones it
    // calls blocked are tried last.
    let verdicts: Vec<Option<Class>> = {
        let now = Instant::now().into_std();
        let mut classifier = shared.classifier();
        allowed
            .iter()
            .map(|ip| classifier.verdict(canonical(*ip), port, now))
            .collect()
    };
    // Every address has a verdict that only another path solves: the first
    // one's.
    let known = verdicts
        .iter()
        .all(|v| v.is_some_and(Class::unsolvable))
        .then(|| verdicts.first().copied().flatten())
        .flatten();
    if let (Some(class), Some((profile, upstreams))) = (known, fallback.as_ref()) {
        // Nothing is tried first, and no record is written: this name was
        // not tried, and the verdict on the address ends sooner.
        rec.class = Some(class);
        rec.ip = allowed.first().map(|ip| SocketAddr::new(*ip, port));
        debug!(conn = rec.conn, %class, "the address is known to be unsolvable; handing over");
        goes_to(rec, profile, upstreams);
        return through(
            client,
            Some(protocol),
            &target,
            early_data,
            upstreams,
            config,
            shared,
            rec,
        )
        .await;
    }
    let blocked = |v: &Option<Class>| *v == Some(Class::IpBlock);
    let all_blocked = verdicts.iter().all(blocked);
    let mut allowed: Vec<(bool, IpAddr)> = verdicts.iter().map(blocked).zip(allowed).collect();
    allowed.sort_by_key(|(blocked, _)| *blocked);
    let allowed: Vec<IpAddr> = allowed.into_iter().map(|(_, ip)| ip).collect();

    let mut failed = Vec::new();
    let mut refused = false;
    let connect_started = Instant::now();
    let connected = connect_any(
        &allowed,
        port,
        // A blocked address gets the time a working path needs, so that
        // the client is told soon and the end of the block is noticed.
        if all_blocked {
            config.connect_timeout.min(BLOCKED_CONNECT)
        } else {
            config.connect_timeout
        },
        config.connect_delay,
        |ip, e| {
            debug!(conn = rec.conn, %ip, error = %e, "connect attempt failed");
            refused |= e.kind() == io::ErrorKind::ConnectionRefused;
            if is_path_error(e) {
                failed.push(ip);
            }
        },
    )
    .await;
    if connected.is_ok() {
        rec.connect_ms =
            Some(u64::try_from(connect_started.elapsed().as_millis()).unwrap_or(u64::MAX));
    }
    // Every address that failed on the path is a signal; the class goes to
    // the result line only when no address connected.
    let now = Instant::now().into_std();
    let mut class = None;
    {
        let mut classifier = shared.classifier();
        if refused {
            classifier.answered(now);
        }
        for ip in &failed {
            class = classifier
                .connect_error(*ip, port, asked.as_deref(), now)
                .or(class);
        }
        if connected.is_err() {
            for ip in &failed {
                class = classifier.unreached(*ip, port, now).or(class);
            }
        }
        if let Ok(s) = &connected
            && let Ok(peer) = s.peer_addr()
        {
            classifier.connected(peer.ip(), now);
        }
    }
    let server = match connected {
        Ok(s) => s,
        Err(e) => {
            rec.class = class;
            // The address goes to `ip` (redacted at info level).
            rec.ip = failed.last().map(|ip| SocketAddr::new(*ip, port));
            // An IP block: the client still waits for its reply, so this
            // connection can take the other path.
            if let Some((profile, upstreams)) = fallback.as_ref().filter(|_| unsolvable(rec)) {
                debug!(conn = rec.conn, error = %e, "connect failed; handing over");
                hand_over(rec, shared, &host, port, profile, upstreams);
                return through(
                    client,
                    Some(protocol),
                    &target,
                    early_data,
                    upstreams,
                    config,
                    shared,
                    rec,
                )
                .await;
            }
            fail(client, protocol, reply_for(&e)).await;
            if class == Some(Class::IpBlock) {
                bail!("connect: {e}; {NO_STRATEGY_HELPS}");
            }
            return Err(anyhow!(e).context("connect"));
        }
    };
    server.set_nodelay(true).context("TCP_NODELAY")?;
    rec.ip = server.peer_addr().ok();
    let bound = server
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
    meltem_frontend::reply(client, protocol, Reply::Succeeded, bound)
        .await
        .context("reply")?;

    let first = read_first(client, early_data, &config.engine)
        .await
        .context("reading the first data")?;
    let mut server = server;
    let proto = proto_of(&first);
    // The profile is chosen now: its match may look at the name the first
    // data sends and at what the first data is. Connections that end
    // earlier have no profile.
    let sent = sent_name(&first);
    let peer_ip = server.peer_addr().ok().map(|a| canonical(a.ip()));
    let selected = config.select(&Facts {
        port,
        name: sent.as_deref().or(asked.as_deref()),
        ip: peer_ip,
        proto: proto.map(|p| match p {
            Proto::Tls => MatchProto::Tls,
            Proto::Http => MatchProto::Http,
        }),
    });
    rec.profile = Some(selected.profile.clone().unwrap_or_else(|| "-".to_owned()));
    probe::apply(&selected.socket, &server)?;
    fallback = selected
        .profile
        .as_ref()
        .and_then(|p| Some((p.clone(), config.on_unsolvable(p)?)));
    rec.strategy = Some(strategy_name(selected.chain.first()));
    rec.name = sent.clone().or_else(|| asked.clone());
    rec.proto = proto;
    // The engine's path sets its own.
    rec.decision = Some(match (&selected.profile, selected.chain.is_empty()) {
        (Some(_), _) => "single",
        (None, true) => "no_profile",
        (None, false) => "fixed",
    });
    // In a profile's chain the engine replays what is safe to send twice
    // (replay_policy); anything else gets one attempt, with the strategy
    // that last worked for the same target. With `--strategy`, or no first
    // data (the server speaks first), the strategy is fixed.
    let mut entry = selected.chain.first();
    if selected.engine && !selected.chain.is_empty() && !first.is_empty() {
        let peer = rec.ip.context("server address")?;
        let key = Key {
            name: sent.or_else(|| asked.clone()),
            ip: peer.ip(),
            port: peer.port(),
        };
        if let Some(proto) = proto.filter(|_| replayable(&first, &config.engine.replay_http)) {
            let engine = Engine {
                selected,
                key,
                asked: asked.as_deref(),
                proto,
                config,
                shared,
                fallback: fallback.is_some(),
            };
            return match engine.run(client, server, peer, &first, rec).await {
                // Every attempt failed and the client has no server byte
                // yet: the request can still go the other path.
                Err(e) if rec.can_hand_over && fallback.is_some() => {
                    let Some((profile, upstreams)) = fallback else {
                        return Err(e);
                    };
                    debug!(conn = rec.conn, error = %e, "the engine gave up; handing over");
                    hand_over(rec, shared, &host, port, &profile, upstreams);
                    through(client, None, &target, first, upstreams, config, shared, rec).await
                }
                // A freeze on this connection sends the next ones there.
                end => {
                    note_unsolvable(rec, shared, &host, port, fallback.as_ref());
                    end
                }
            };
        }
        let names = names(selected);
        let now = Instant::now().into_std();
        let hint = shared.cache().hint(&key, &names, now);
        let single = Attempts::new(plains(selected), &hint, config.engine.budget, now);
        // The one attempt is not held back by the plain rate limit (there
        // is no fallback for it), but a plain one counts as started.
        if single
            .as_ref()
            .is_some_and(|a| a.plain_now() && a.plain_state() != PlainState::Open)
        {
            shared.plain_limit().start(key.ip, key.port, now);
        }
        entry = match single.map(|a| a.current()) {
            Some(Choice::Chain(i)) => selected.chain.get(i),
            Some(Choice::Plain) => None,
            None => selected.chain.first(),
        };
        rec.strategy = Some(strategy_name(entry));
    }
    if !first.is_empty() {
        let ops = entry.map_or(&[][..], |e| &e.ops[..]);
        let ready = distance::settle(ops, &server);
        rec.auto_ttl = ready.auto_ttl;
        let plan = crate::plan_for(&ready.ops, &first);
        rec.describe(&first, &plan);
        let report = execute(&TokioSocket::new(&server), &plan, &ExecConfig::default())
            .await
            .context("executing the plan")?;
        rec.report = Some(report);
        rec.up = plan.data.len() as u64;
        trace_plan(rec, &plan);
    }

    let tls = (proto == Some(Proto::Tls)).then_some(&first[..]);
    let report = relay::relay(client, &mut server, &[], tls, &config.relay, None).await;
    finish(rec, shared, &server, &report);
    note_unsolvable(rec, shared, &host, port, fallback.as_ref());
    // Nothing is learned on this path.
    ended(report, rec)
}

/// The classifier called this connection's target unsolvable.
fn unsolvable(rec: &Record) -> bool {
    rec.class.is_some_and(Class::unsolvable)
}

/// Write the tunnel record of (host, port) if the connection's target is
/// unsolvable and its profile names an upstream for that.
fn note_unsolvable(
    rec: &Record,
    shared: &Shared,
    host: &str,
    port: u16,
    fallback: Option<&(String, &[Tunnel])>,
) {
    if let Some((profile, _)) = fallback.filter(|_| unsolvable(rec)) {
        shared.handoffs().put(
            host,
            port,
            Handoff {
                profile: profile.clone(),
            },
            Instant::now().into_std(),
        );
    }
}

/// How long an address that is known to be blocked is tried: a working path
/// connects within a retransmission of the SYN (1 s).
const BLOCKED_CONNECT: Duration = Duration::from_secs(2);

/// What a failed connection to a blocked address is told to its user.
const NO_STRATEGY_HELPS: &str = "the address looks blocked: no strategy opens it, only another path does (on_unsolvable = an [[upstream]])";

/// This connection goes to `upstreams` (its target is unsolvable): write
/// the tunnel record and set what the result line says.
fn hand_over(
    rec: &mut Record,
    shared: &Shared,
    host: &str,
    port: u16,
    profile: &str,
    upstreams: &[Tunnel],
) {
    note_unsolvable(
        rec,
        shared,
        host,
        port,
        Some(&(profile.to_owned(), upstreams)),
    );
    goes_to(rec, profile, upstreams);
}

/// What the result line says of a connection handed over.
fn goes_to(rec: &mut Record, profile: &str, upstreams: &[Tunnel]) {
    rec.can_hand_over = false;
    rec.profile = Some(profile.to_owned());
    rec.upstream = upstreams.first().map(|u| u.name.clone());
    rec.decision = Some("handoff");
}

/// Hand the connection to an upstream SOCKS5 proxy: connect to it, ask it
/// for the destination as the client asked for it (a name stays a name;
/// nothing is resolved here), then relay. No strategy, no engine, nothing
/// learned: the path to the destination is the upstream's.
///
/// `upstreams`, at least one, are tried in order, the ones that are down
/// last ([`Streaks::order`]): the next one when an upstream is down or
/// could not connect. A destination that refused the connection is an
/// answer. There is never a direct connection instead.
///
/// `protocol`: the client still waits for the reply to its request, in
/// this protocol. `None`: it has the reply and sent `early_data` (a
/// connection handed over after its attempts failed), so a failure here
/// only closes the connection.
#[allow(clippy::too_many_arguments)]
async fn through(
    client: &mut TcpStream,
    protocol: Option<Protocol>,
    target: &meltem_frontend::Target,
    early_data: Vec<u8>,
    upstreams: &[Tunnel],
    config: &Config,
    shared: &Shared,
    rec: &mut Record,
) -> Result<()> {
    let started = Instant::now();
    let decision = rec.decision;
    let names: Vec<&str> = upstreams.iter().map(|u| u.name.as_str()).collect();
    let order = shared.streaks().order(&names, started.into_std());
    // How each upstream failed, and the reply the last one gives.
    let mut failures: Vec<String> = Vec::new();
    let mut reply = Reply::GeneralFailure;
    let mut connected = None;
    for upstream in order.iter().filter_map(|&i| upstreams.get(i)) {
        let name = &upstream.name;
        rec.upstream = Some(name.clone());
        rec.decision = decision;
        match tunnel::dial(upstream, target, config.connect_timeout).await {
            Ok((server, leftover)) => {
                connected = Some((name, server, leftover));
                break;
            }
            // The upstream's own answer about the destination.
            Err(tunnel::Failed::Reply(code)) => {
                let streak = upstream_failed(rec, shared, name);
                reply = reply_of(code);
                failures.push(format!(
                    "upstream `{name}` could not connect: {} (reply {code}){streak}",
                    socks5::reply_text(code)
                ));
                if code == REPLY_REFUSED {
                    break;
                }
            }
            // The upstream itself failed: nothing is said about the
            // destination.
            Err(tunnel::Failed::Down(e)) => {
                rec.decision = Some("upstream_down");
                reply = Reply::GeneralFailure;
                let why = format!("{e:#}");
                set_aside(shared, name, &why, upstreams.len() > 1);
                failures.push(why);
            }
        }
    }
    let Some((name, mut server, leftover)) = connected else {
        refuse(client, protocol, reply).await;
        bail!("{}", failures.join("; "));
    };
    if !failures.is_empty() {
        debug!(conn = rec.conn, upstream = %name, failed = %failures.join("; "), "another upstream took the connection");
    }
    rec.connect_ms = Some(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
    let bound = server
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
    if let Some(protocol) = protocol {
        meltem_frontend::reply(client, protocol, Reply::Succeeded, bound)
            .await
            .context("reply")?;
    }
    // What came with the request, and what the destination sent with the
    // upstream's reply.
    if !early_data.is_empty() {
        server
            .write_all(&early_data)
            .await
            .context("writing to the upstream")?;
        rec.up = early_data.len() as u64;
    }
    if !leftover.is_empty() {
        client
            .write_all(&leftover)
            .await
            .context("writing to the client")?;
    }
    let report = relay::relay(client, &mut server, &leftover, None, &config.relay, None).await;
    count(rec, &server, &report);
    if report.down > 0 {
        shared.streaks().worked(name);
    } else if rec.up > 0 {
        // The client sent its data and nothing came back. A tunnel client
        // may accept a request before its far side has connected, and
        // then only close: that is no working connection.
        let streak = upstream_failed(rec, shared, name);
        if matches!(report.end, End::Closed) {
            bail!(
                "upstream `{name}`: no data came back: the far side may have failed (the upstream's own log tells){streak}"
            );
        }
    }
    ended(report, rec)
}

/// Different destinations that must fail in a row through an upstream
/// before it is taken for down itself.
const UPSTREAM_STREAK: usize = 3;

/// The SOCKS5 reply code of a destination that refused the connection.
const REPLY_REFUSED: u8 = 5;

/// `upstream` is down: it is asked last for a while. Warns of it where
/// there is another (`several`), at most once per wait.
fn set_aside(shared: &Shared, upstream: &str, why: &str, several: bool) {
    let aside = shared.streaks().down(upstream, Instant::now().into_std());
    if several && aside.warn {
        warn!(
            "{why}: asked last for {}",
            meltem_config::format_duration(aside.cooldown)
        );
    }
}

/// A destination failed through `upstream`. When that makes a streak, the
/// upstream's own path is probably down: the decision says so and the
/// returned text is added to the outcome (empty otherwise).
fn upstream_failed(rec: &mut Record, shared: &Shared, upstream: &str) -> String {
    let host = rec.target_host.clone().unwrap_or_default();
    // The lock is let go before it is taken again below.
    let streak = shared
        .streaks()
        .failed(upstream, &host, Instant::now().into_std());
    match streak {
        Some(n) => {
            rec.decision = Some("upstream_down");
            shared.streaks().down(upstream, Instant::now().into_std());
            format!(
                "; {n} destinations in a row failed through it: the upstream's own path is probably down"
            )
        }
        None => String::new(),
    }
}

/// Tell a client that still waits for its reply that the request failed.
async fn refuse(client: &mut TcpStream, protocol: Option<Protocol>, reply: Reply) {
    if let Some(protocol) = protocol {
        fail(client, protocol, reply).await;
    }
}

/// The reply for the client when the upstream answered `code`.
fn reply_of(code: u8) -> Reply {
    match code {
        2 => Reply::NotAllowed,
        3 => Reply::NetworkUnreachable,
        4 => Reply::HostUnreachable,
        5 => Reply::ConnectionRefused,
        6 => Reply::TtlExpired,
        _ => Reply::GeneralFailure,
    }
}

/// The protocol of the first data, if the detectors know it.
fn proto_of(first: &[u8]) -> Option<Proto> {
    if tls::parse_client_hello(first).is_ok() {
        Some(Proto::Tls)
    } else if http::parse_request(first).is_ok() {
        Some(Proto::Http)
    } else {
        None
    }
}

/// The replay policy (baglanti-yasam-dongusu.md, step 10): a ClientHello
/// is safe to send again; of HTTP, one whole request head of a method in
/// `methods` (some of GET, HEAD and OPTIONS) and nothing after it (no body,
/// no pipelined request).
fn replayable(first: &[u8], methods: &[ReplayMethod]) -> bool {
    if tls::parse_client_hello(first).is_ok() {
        return true;
    }
    match http::parse_request(first) {
        Ok(req) => {
            let method = &first[req.method.clone()];
            methods.iter().any(|m| m.as_str().as_bytes() == method) && req.head_len == first.len()
        }
        Err(_) => false,
    }
}

/// The name the first data sends: the ClientHello's SNI or the request's
/// Host, in lower case. With the name the client asked for as a fallback,
/// it keys the cache and is what `match.hostlist` looks at.
fn sent_name(first: &[u8]) -> Option<String> {
    let sent = match tls::parse_client_hello(first) {
        Ok(hello) => hello.sni.map(|s| s.name.to_vec()),
        Err(_) => http::parse_request(first)
            .ok()
            .and_then(|req| req.host_name(first).map(<[u8]>::to_vec)),
    };
    sent.map(|n| String::from_utf8_lossy(&n).to_ascii_lowercase())
}

/// The chain's strategy names, for the cache.
fn names(selected: &Selected) -> Vec<&str> {
    selected.chain.iter().map(|e| e.name.as_str()).collect()
}

/// Per chain entry: it has no operations.
fn plains(selected: &Selected) -> Vec<bool> {
    selected.chain.iter().map(|e| e.ops.is_empty()).collect()
}

/// The relay's counts and the server socket's TCP state for the result
/// line. All there is to say about a connection through an upstream: the
/// destination's address was reached on another path, or not at all.
fn count(rec: &mut Record, server: &TcpStream, report: &relay::Report) {
    if let Ok(info) = tcp_info(server) {
        rec.retrans = Some(info.total_retrans);
        rec.segs_out = Some(info.segs_out);
    }
    rec.up += report.up;
    rec.down = report.down;
    rec.freeze = report.freeze;
    rec.stall = report.stall;
    rec.handshake = report.broken.then_some("broken");
}

/// [`count`], and what a direct connection teaches: a freeze goes to the
/// classifier, and a broken handshake to the table of `ttl=auto`. Whether
/// the next connection gets a lower TTL there.
fn finish(rec: &mut Record, shared: &Shared, server: &TcpStream, report: &relay::Report) -> bool {
    count(rec, server, report);
    let lowered = match (report.broken, rec.auto_ttl, rec.ip) {
        (true, Some(ttl), Some(peer)) => distance::reached(peer.ip(), ttl),
        _ => false,
    };
    if let (Some(bytes), Ok(peer)) = (report.freeze, server.peer_addr()) {
        rec.class = shared
            .classifier()
            .freeze(peer.ip(), bytes, Instant::now().into_std());
    } else if let Some(peer) = rec.ip {
        shared
            .classifier()
            .passed(canonical(peer.ip()), report.down, Instant::now().into_std());
    }
    lowered
}

/// The connection's outcome after the relay; the side of an I/O error
/// goes to `rec`. A client that drops a connection that works (a cancelled
/// download, a closed tab) ends it normally: the outcome is `ok`, and
/// `side` still says who ended it. This changes only the report, not what
/// is learned.
fn ended(report: relay::Report, rec: &mut Record) -> Result<()> {
    let met = report.works;
    match report.end {
        End::Closed => Ok(()),
        End::Error(e, side) => {
            rec.side = side;
            if met && side == Some(Side::Client) && client_dropped(e.kind()) {
                return Ok(());
            }
            Err(anyhow::Error::new(e).context("relay"))
        }
        End::Idle(d) => bail!("relay: idle for {} s", d.as_secs()),
        End::HalfClosed(d) => bail!(
            "relay: the client closed and the server sent nothing for {} s",
            d.as_secs()
        ),
    }
}

/// The error kinds of a peer that went away.
fn client_dropped(kind: io::ErrorKind) -> bool {
    matches!(
        kind,
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
    )
}

/// Write what the server sent in the decision window to the client: a
/// failure ends the connection as a relay error on the client's side.
async fn to_client(client: &mut TcpStream, bytes: &[u8], rec: &mut Record) -> Result<()> {
    client.write_all(bytes).await.map_err(|e| {
        rec.side = Some(Side::Client);
        anyhow::Error::new(e).context("relay")
    })
}

/// The engine's flow after the client's reply, for first data that is
/// safe to replay.
struct Engine<'a> {
    selected: &'a Selected,
    key: Key,
    /// The name the client asked for, for the classifier.
    asked: Option<&'a str>,
    proto: Proto,
    config: &'a Config,
    shared: &'a Shared,
    /// The profile names an upstream for an unsolvable target: when the
    /// engine gives up on one, the caller sends the request there.
    fallback: bool,
}

impl Engine<'_> {
    /// Attempts along the chain until one is answered, then the relay.
    async fn run(
        &self,
        client: &mut TcpStream,
        mut server: TcpStream,
        peer: SocketAddr,
        first: &[u8],
        rec: &mut Record,
    ) -> Result<()> {
        let Engine {
            selected,
            ref key,
            asked,
            proto,
            config,
            shared,
            fallback,
        } = *self;
        let names = names(selected);
        let started = Instant::now().into_std();
        let hint = {
            let mut cache = shared.cache();
            let counts = cache.counts(key);
            debug!(
                successes = counts.successes,
                failures = counts.failures,
                "cache counts"
            );
            cache.hint(key, &names, started)
        };
        // Set below once the engine decides; a local fault leaves none.
        rec.decision = None;
        let Some(mut attempts) =
            Attempts::new(plains(selected), &hint, config.engine.budget, started)
        else {
            bail!("empty chain (bug)");
        };
        let entry = |c: Choice| match c {
            Choice::Chain(i) => selected.chain.get(i),
            Choice::Plain => None,
        };
        let now = || Instant::now().into_std();
        // Waits and reconnects end with the time budget.
        let left = |a: &Attempts| a.deadline().saturating_duration_since(now());
        // Milliseconds of every finished attempt: from sending (or
        // reconnecting) to its event.
        let mut ms: Vec<u64> = Vec::new();
        let mut attempt_started = now();
        let lap = |from: std::time::Instant| {
            u64::try_from(from.elapsed().as_millis()).unwrap_or(u64::MAX)
        };
        let (answer, answered) = loop {
            // The per-target rate limit of plain attempts: where plain
            // sending is not known to work, a plain attempt to (IP, port)
            // right after another is skipped for the next heavier strategy,
            // on this same unused connection.
            if attempts.plain_now() && attempts.plain_state() != PlainState::Open {
                let mut limit = shared.plain_limit();
                if !limit.try_start(peer.ip(), peer.port(), now()) {
                    match attempts.skip_plain() {
                        // The next attempt's time still counts from the
                        // reconnect, if there was one.
                        Some(Decision::Retry(_)) => {
                            drop(limit);
                            ms.push(0);
                            rec.attempts = Some(tried(&attempts, &entry, &ms));
                            continue;
                        }
                        Some(Decision::GiveUp(why)) => {
                            drop(limit);
                            ms.push(0);
                            rec.attempts = Some(tried(&attempts, &entry, &ms));
                            rec.decision = Some("chain_exhausted");
                            bail!("engine: {why}");
                        }
                        // No attempt yet and nothing heavier: plain after
                        // all.
                        Some(Decision::Forward) | None => {
                            limit.start(peer.ip(), peer.port(), now());
                        }
                    }
                }
            }
            let choice = attempts.current();
            let ops = entry(choice).map_or(&[][..], |e| &e.ops[..]);
            rec.strategy = Some(strategy_name(entry(choice)));
            let ready = distance::settle(ops, &server);
            rec.auto_ttl = ready.auto_ttl;
            if ready.guessed {
                attempts.guessed();
            }
            let wait = config.engine.no_response.min(left(&attempts));
            let (mut event, bytes) = attempt(
                &mut server,
                &ready.ops,
                first,
                wait,
                proto,
                &config.engine.block,
                rec,
            )
            .await?;
            if event == Event::NoResponse && wait < config.engine.no_response {
                // The budget, not the path, ended the wait.
                event = Event::BudgetSpent;
            }
            if matches!(
                event,
                Event::RstBeforeData | Event::NoResponse | Event::HttpBlock(_)
            ) {
                // A censor may block (IP, port) for a while after this.
                shared.classifier().trigger(peer.ip(), peer.port(), now());
                shared.cache().failure(key, now());
            }
            let mut decision = attempts.record(event, now());
            ms.push(lap(attempt_started));
            if let Decision::Retry(_) = decision {
                // The abandoned connection closes with a reset when it is
                // replaced (or when the engine gives up).
                probe::abort(&server);
                let limit = config.connect_timeout.min(left(&attempts));
                attempt_started = now();
                match connect_any(&[peer.ip()], peer.port(), limit, Duration::ZERO, |_, _| {}).await
                {
                    Ok(s) => {
                        shared.classifier().connected(peer.ip(), now());
                        rec.attempts = Some(tried(&attempts, &entry, &ms));
                        s.set_nodelay(true).context("TCP_NODELAY")?;
                        probe::apply(&selected.socket, &s)?;
                        server = s;
                        continue;
                    }
                    Err(e) => {
                        debug!(error = %e, "reconnect failed");
                        // A timeout cut short by the budget says nothing of
                        // the path.
                        let cut =
                            e.kind() == io::ErrorKind::TimedOut && limit < config.connect_timeout;
                        if is_path_error(&e) && !cut {
                            rec.class = shared.classifier().connect_error(
                                peer.ip(),
                                peer.port(),
                                asked,
                                now(),
                            );
                        }
                        decision = attempts.record(Event::ConnectError, now());
                        ms.push(lap(attempt_started));
                    }
                }
            }
            rec.attempts = Some(tried(&attempts, &entry, &ms));
            shared.cache().learn(key, &names, attempts.learned(), now());
            // Every strategy failed with a censor's sign: a signal for the
            // classifier's whole-chain row, by the target's name.
            if decision == Decision::GiveUp(GiveUp::ChainExhausted) && attempts.whole_chain_failed()
            {
                let class = shared.classifier().chain_failed(
                    peer.ip(),
                    peer.port(),
                    key.name.as_deref(),
                    now(),
                );
                rec.class = class.or(rec.class);
            }
            match decision {
                Decision::Forward => {
                    let answered = event == Event::Answered;
                    // Started with what the cache knew to work: a strategy,
                    // or plain sending.
                    let from_cache = match attempts.made().next().map(|(c, _)| *c) {
                        Some(Choice::Chain(i)) => hint.working == Some(i),
                        Some(Choice::Plain) => hint.plain == PlainState::Open,
                        None => false,
                    };
                    rec.decision = Some(match attempts.made().count() {
                        _ if !answered => "alert_forwarded",
                        1 if from_cache => "cache_ok",
                        1 => "first_ok",
                        _ => "fallback_ok",
                    });
                    break (bytes, answered);
                }
                Decision::GiveUp(why) => {
                    rec.decision = Some(match why {
                        GiveUp::ChainExhausted => "chain_exhausted",
                        GiveUp::Budget => "budget_spent",
                        GiveUp::IpLevel => "unreachable",
                        GiveUp::EarlyFin => "early_fin",
                    });
                    // The client has no server byte yet: the caller may
                    // send the request through the profile's upstream.
                    if fallback && unsolvable(rec) {
                        rec.can_hand_over = true;
                        probe::abort(&server);
                        bail!("engine: {why}");
                    }
                    // A block page that every attempt got goes to the client:
                    // it tells the user what happened.
                    if let Some((_, Event::HttpBlock(_))) = attempts.tried().last() {
                        to_client(client, &bytes, rec).await?;
                        let report =
                            relay::relay(client, &mut server, &bytes, None, &config.relay, None)
                                .await;
                        finish(rec, shared, &server, &report);
                    } else {
                        probe::abort(&server);
                    }
                    bail!("engine: {why}")
                }
                // A failed reconnect gives up.
                Decision::Retry(_) => bail!("engine: unexpected decision (bug)"),
            }
        };

        // The success criterion (otomatik-motor.md): 4 KB from the server,
        // with what a TLS client sent after the handshake acknowledged, or a
        // normal close after an answer (a forwarded alert is none, and TLS
        // needs a handshake that ended). Only then
        // are the strategy and what the answer showed written, once per
        // connection. The 4 KB count as soon as they have come, not at the
        // close: a browser keeps its first connection to a site open for
        // minutes, and the connections it opens meanwhile should start with
        // what this one found. A connection that freezes after the
        // handshake counts as a failure of its strategy instead (developer
        // decision, 2026-12-22), and so does a handshake that broke after a
        // fake: the server took the fake for real, and would again
        // (2026-12-22). Other strategies send the client's own bytes only: a
        // broken handshake is not their doing and teaches nothing.
        let working = entry(attempts.current()).map(|e| e.name.as_str());
        let succeeded = || success(shared, key, &names, &attempts, working);
        let froze = || {
            debug!("the connection froze after the handshake");
            let now = now();
            shared.classifier().trigger(peer.ip(), peer.port(), now);
            let mut cache = shared.cache();
            cache.failure(key, now);
            cache.learn(key, &names, &attempts.frozen(), now);
        };
        let hooks = answered.then(|| relay::Hooks {
            works: Box::new(succeeded),
            stalled: Box::new(froze),
        });
        // The decision window closes with the first server bytes to the client.
        to_client(client, &answer, rec).await?;
        let tls = (proto == Proto::Tls).then_some(first);
        let report = relay::relay(client, &mut server, &answer, tls, &config.relay, hooks).await;
        let lowered = finish(rec, shared, &server, &report);
        let fake = entry(attempts.current())
            .is_some_and(|e| e.ops.iter().any(|op| matches!(op, Op::Fake(_))));
        if answered && report.broken && fake && !lowered {
            debug!("the handshake broke after a fake");
            shared.cache().learn(key, &names, &attempts.frozen(), now());
        } else if answered
            && !report.works
            && !report.unfinished
            && matches!(report.end, End::Closed)
        {
            succeeded();
        }
        ended(report, rec)
    }
}

/// A connection to `key` met the success criterion: write what its answer
/// showed and `working`, the strategy it was answered with (`None`: plain
/// sending, which counts as a success with no strategy). A connection that
/// skipped its plain attempt for the rate limit did not learn that plain
/// sending fails: its strategy is not written as the working one, or the
/// parallel connections a browser opens to an open site would put it on a
/// trick for hours. The success still counts.
fn success(shared: &Shared, key: &Key, names: &[&str], attempts: &Attempts, working: Option<&str>) {
    let now = Instant::now().into_std();
    let mut cache = shared.cache();
    cache.learn(key, names, attempts.confirmed(), now);
    let skipped = attempts
        .tried()
        .iter()
        .any(|(_, e)| *e == Event::RateLimited);
    cache.success(key, working.filter(|_| !skipped), now);
}

/// One finished attempt, for the result line and the outcome log.
#[derive(Debug, Clone, PartialEq, Serialize)]
struct Tried {
    strategy: String,
    /// The event (`ok`, `rst`, `tls_alert(50)`, ...).
    result: String,
    ms: u64,
}

/// Every finished attempt with its milliseconds (`ms`, in the same order).
fn tried<'a>(
    attempts: &Attempts,
    entry: &dyn Fn(Choice) -> Option<&'a Entry>,
    ms: &[u64],
) -> Vec<Tried> {
    attempts
        .tried()
        .iter()
        .enumerate()
        .map(|(i, (c, e))| Tried {
            strategy: strategy_name(entry(*c)),
            result: e.to_string(),
            ms: ms.get(i).copied().unwrap_or_default(),
        })
        .collect()
}

/// One attempt: send `first` with `ops`, then wait up to `wait` for the
/// server's first bytes. Returns how it ended and what the server sent
/// (for `Answered`, `TlsAlert` and `HttpBlock`). `Err` is a fault of meltem
/// or of this machine, not of the path.
async fn attempt(
    server: &mut TcpStream,
    ops: &[Op],
    first: &[u8],
    wait: Duration,
    proto: Proto,
    signs: &BlockSigns,
    rec: &mut Record,
) -> Result<(Event, Vec<u8>)> {
    let plan = crate::plan_for(ops, first);
    rec.describe(first, &plan);
    rec.report = None;
    // A failing socket option, an invalid plan: as without the engine.
    match probe::send(server, &plan).await? {
        Sent::Done(report) => rec.report = Some(report),
        Sent::Cut(event) => {
            trace_plan(rec, &plan);
            return Ok((event, Vec::new()));
        }
    }
    trace_plan(rec, &plan);
    rec.up = plan.data.len() as u64;
    Ok(read_answer_signs(server, wait, proto, signs).await)
}

/// The target of the lines [`trace_plan`] writes: `--trace-plan` turns them
/// on by it.
pub const PLAN_TARGET: &str = "meltem::plan";

/// Write the plan that was sent and how long each step took: offsets and
/// lengths only, nothing of what was sent.
fn trace_plan(rec: &Record, plan: &Plan) {
    if !tracing::enabled!(target: PLAN_TARGET, tracing::Level::TRACE) {
        return;
    }
    let took = rec.report.as_ref().map_or(&[][..], |r| &r.took[..]);
    let steps: Vec<String> = plan
        .steps
        .iter()
        .enumerate()
        .map(|(i, step)| match took.get(i) {
            Some(t) => format!("{step} {}us", t.as_micros()),
            None => step.to_string(),
        })
        .collect();
    tracing::trace!(
        target: PLAN_TARGET,
        "plan conn={} strategy={} bytes={} steps=[{}]{}",
        rec.conn,
        rec.strategy.as_deref().unwrap_or("-"),
        plan.data.len(),
        steps.join(", "),
        if rec.report.is_none() { " cut off" } else { "" }
    );
}

/// Send a failure reply; the connection is closed afterwards anyway, so a
/// write error is not worth reporting.
async fn fail(client: &mut TcpStream, protocol: Protocol, reply: Reply) {
    let unspecified = SocketAddr::from(([0, 0, 0, 0], 0));
    let _ = meltem_frontend::reply(client, protocol, reply, unspecified).await;
}

/// The addresses of a destination name, at least one ([`look_up`]); how it
/// was found goes to `rec`.
async fn resolve(
    name: &str,
    port: u16,
    config: &Arc<Config>,
    shared: &Arc<Shared>,
    rec: &mut Record,
) -> Result<Vec<IpAddr>> {
    let looked = look_up(name, port, config, shared, rec.conn).await;
    if looked.dns.is_some() {
        rec.dns = looked.dns;
    }
    if looked.class.is_some() {
        rec.class = looked.class;
    }
    looked.ips
}

/// What a name lookup gave.
struct Looked {
    /// At least one address. The error is the outcome; the name itself is
    /// in `target` (redacted at info level), never in it.
    ips: Result<Vec<IpAddr>>,
    /// How the name was resolved, with encrypted DNS only.
    dns: Option<Resolution>,
    /// The classifier's verdict when no server answered.
    class: Option<Class>,
}

/// Look a destination name up: `--resolve`, else encrypted DNS when it is
/// on, else the system resolver.
async fn look_up(
    name: &str,
    port: u16,
    config: &Arc<Config>,
    shared: &Arc<Shared>,
    conn: u64,
) -> Looked {
    let mut looked = Looked {
        ips: Ok(Vec::new()),
        dns: None,
        class: None,
    };
    let resolver = shared.resolver.as_ref();
    if let Some(ip) = config.hosts.get(&name.to_ascii_lowercase()) {
        looked.dns = resolver.map(|_| Resolution::Static);
        looked.ips = Ok(vec![*ip]);
        return looked;
    }
    if let Some(r) = resolver {
        let (how, mut ips) = r.resolve(name, config, shared, conn).await;
        let failed = how.outcome();
        // The classifier's DNS row: lookups that no server answered.
        match how.signal() {
            Some(resolver::Signal::Unanswered) => {
                looked.class = shared
                    .classifier()
                    .dns_unanswered(name, Instant::now().into_std());
            }
            Some(resolver::Signal::Answered) => shared.classifier().dns_answered(),
            None => {}
        }
        if matches!(how, Resolution::System { .. }) {
            warn!(
                conn,
                "dns: no encrypted DNS server answered, so the system resolver was asked for a name (dns.fallback)"
            );
        }
        let no_address = how.no_address();
        looked.dns = Some(how);
        looked.ips = if no_address && !config.ipv6 {
            Err(anyhow!(NO_IPV4))
        } else if let Some(why) = failed {
            Err(anyhow!(why))
        } else {
            // IPv6 first (RFC 8305); the connect lets the families take
            // turns.
            ips.sort_by_key(IpAddr::is_ipv4);
            of_family(ips, config.ipv6)
        };
        return looked;
    }
    looked.ips = match tokio::net::lookup_host((name, port)).await {
        Ok(addrs) => {
            let ips: Vec<IpAddr> = addrs.map(|a| a.ip()).collect();
            if ips.is_empty() {
                Err(anyhow!("cannot resolve the destination name"))
            } else {
                of_family(ips, config.ipv6)
            }
        }
        Err(_) => Err(anyhow!("cannot resolve the destination name")),
    };
    looked
}

/// The outcome when a name has no address left with IPv6 off.
const NO_IPV4: &str = "cannot resolve the destination name: it has no IPv4 address, and IPv6 is off (dns.ipv6, --no-ipv6)";

/// The addresses to connect to: with `ipv6` all of them, else the IPv4 ones.
fn of_family(mut ips: Vec<IpAddr>, ipv6: bool) -> Result<Vec<IpAddr>> {
    if !ipv6 {
        ips.retain(|ip| canonical(*ip).is_ipv4());
        if ips.is_empty() {
            bail!(NO_IPV4);
        }
    }
    Ok(ips)
}

fn reply_for(e: &io::Error) -> Reply {
    match e.kind() {
        io::ErrorKind::ConnectionRefused => Reply::ConnectionRefused,
        io::ErrorKind::NetworkUnreachable => Reply::NetworkUnreachable,
        io::ErrorKind::HostUnreachable | io::ErrorKind::TimedOut => Reply::HostUnreachable,
        _ => Reply::GeneralFailure,
    }
}

/// Whether `buf` may still grow into a ClientHello or an HTTP request head.
fn may_grow(buf: &[u8]) -> bool {
    matches!(
        tls::parse_client_hello(buf),
        Err(tls::Error::Incomplete { .. })
    ) || matches!(http::parse_request(buf), Err(http::Error::Incomplete))
}

/// Buffer the client's first data: until a complete ClientHello or HTTP
/// request head, or as soon as it can be neither, or `first_data_max`
/// bytes, or `first_data_wait`.
async fn read_first(
    client: &mut TcpStream,
    mut buf: Vec<u8>,
    engine: &EngineSettings,
) -> io::Result<Vec<u8>> {
    let deadline = Instant::now() + engine.first_data_wait;
    let mut chunk = [0u8; 4096];
    loop {
        if !buf.is_empty() && !may_grow(&buf) {
            return Ok(buf);
        }
        let room = engine
            .first_data_max
            .saturating_sub(buf.len())
            .min(chunk.len());
        if room == 0 {
            return Ok(buf);
        }
        match timeout_at(deadline, client.read(&mut chunk[..room])).await {
            Err(_) | Ok(Ok(0)) => return Ok(buf),
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
            Ok(Err(e)) => return Err(e),
        }
    }
}

/// The one-line result record of a connection (gozlemlenebilirlik.md).
#[derive(Debug, Default)]
struct Record {
    conn: u64,
    client: Option<SocketAddr>,
    /// The client's protocol, once the handshake told it.
    front: Option<Protocol>,
    /// `name:port` or `ip:port` as requested by the client.
    target: Option<String>,
    /// The requested name or address alone, for a hashed `target`.
    target_host: Option<String>,
    port: Option<u16>,
    /// How the destination name was resolved, with encrypted DNS only.
    dns: Option<Resolution>,
    /// The connected address (or the one the ACL refused).
    ip: Option<SocketAddr>,
    /// How long the connection to the server took (all addresses tried).
    connect_ms: Option<u64>,
    /// The matched profile (`-` for none), once the request is read.
    profile: Option<String>,
    /// The applied strategy (`none` for none), once the request is read;
    /// with the engine, the last attempt's. None through an upstream.
    strategy: Option<String>,
    /// The upstream proxy the connection went through, if any.
    upstream: Option<String>,
    /// Not written: the engine gave up on an unsolvable target before the
    /// client got a server byte, and the profile names an upstream.
    can_hand_over: bool,
    /// With the engine: every attempt, `[strategy:event,...]` in the line.
    attempts: Option<Vec<Tried>>,
    /// How the strategy was decided (`decision` in the outcome log), once
    /// the first data is read.
    decision: Option<&'static str>,
    /// The name of the SNI or Host, else the asked one, once the first
    /// data is read (`host` in the outcome log).
    name: Option<String>,
    proto: Option<Proto>,
    first_len: Option<usize>,
    sni: Option<String>,
    sni_at: Option<usize>,
    /// The Host header's name of an HTTP request, and its offset.
    host: Option<String>,
    host_at: Option<usize>,
    /// Payload lengths of the ClientHello records after transforms.
    records: Vec<usize>,
    applied: Vec<usize>,
    skipped: Vec<String>,
    report: Option<ExecReport>,
    retrans: Option<u32>,
    segs_out: Option<u32>,
    /// Server bytes when its TLS stream stopped inside a record (the
    /// `volume_freeze` candidate).
    freeze: Option<u64>,
    /// Server bytes when the connection froze after the TLS handshake: the
    /// server acknowledged nothing more of the client's.
    stall: Option<u64>,
    /// `broken`: [`relay::Report::broken`].
    handshake: Option<&'static str>,
    /// The TTL that went out for `ttl=auto` of the (last) strategy.
    auto_ttl: Option<u8>,
    /// What the classifier made of this connection's connect error or
    /// freeze.
    class: Option<Class>,
    /// The socket that failed, when the outcome is a relay I/O error.
    side: Option<Side>,
    /// A UDP relay (UDP ASSOCIATE): what it relayed.
    udp: Option<udp::Counts>,
    up: u64,
    down: u64,
    ms: u128,
    outcome: String,
}

impl Record {
    fn describe(&mut self, first: &[u8], plan: &Plan) {
        self.first_len = Some(first.len());
        if let Ok(hello) = tls::parse_client_hello(first)
            && let Some(sni) = &hello.sni
        {
            self.sni = Some(String::from_utf8_lossy(&sni.name).into_owned());
            self.sni_at = hello.stream_offset(sni.host.start);
        } else if let Ok(req) = http::parse_request(first)
            && let Some(name) = req.host_name(first)
        {
            self.host = Some(String::from_utf8_lossy(name).into_owned());
            self.host_at = req.host.as_ref().map(|h| h.name.start);
        }
        if let Ok(hello) = tls::parse_client_hello(&plan.data) {
            self.records = hello
                .records
                .iter()
                .map(|r| r.len().saturating_sub(RECORD_HEADER_LEN))
                .collect();
        }
        self.applied.clone_from(&plan.applied);
        self.skipped = plan
            .skipped
            .iter()
            .map(|(i, reason)| format!("{i}:{reason:?}").replace(' ', ""))
            .collect();
    }
}

fn list<T: fmt::Display>(items: &[T]) -> String {
    let inner: Vec<String> = items.iter().map(ToString::to_string).collect();
    format!("[{}]", inner.join(","))
}

/// A log value: as is if it is plainly printable, otherwise quoted with
/// escapes, so a name from the client cannot add fields or lines.
pub fn value(s: &str) -> String {
    let plain = !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']'));
    if plain {
        s.to_owned()
    } else {
        format!("{s:?}")
    }
}

const REDACTED: &str = "<redacted>";

impl Record {
    /// The result line, names and addresses shown as `shown` says.
    fn line(&self, shown: &Shown) -> String {
        Line { rec: self, shown }.to_string()
    }

    /// The outcome log's JSON line; `ts` is when the connection came.
    fn json(&self, shown: &Shown, ts: SystemTime) -> String {
        let hide = |s: &str| shown.hidden(s).unwrap_or_else(|| s.to_owned());
        let json = Json {
            ts: outcome::utc(ts),
            conn: self.conn,
            front: self.front.map(|p| p.name()),
            proto: match self.proto {
                Some(Proto::Tls) => Some("tls"),
                Some(Proto::Http) => Some("http"),
                None => self.udp.as_ref().map(|_| "udp"),
            },
            host: self.name.as_deref().map(hide),
            port: self.port,
            dns: self.dns.as_ref().map(ToString::to_string),
            ip: self
                .ip
                .map(|a| shown.ip(a.ip()).unwrap_or_else(|| a.ip().to_string())),
            connect_ms: self.connect_ms,
            profile: self.profile.as_deref(),
            strategy: self.strategy.as_deref(),
            upstream: self.upstream.as_deref(),
            attempts: self.attempts.as_deref(),
            decision: self.decision,
            class: self.class.map(|c| c.to_string()),
            freeze: self.freeze,
            stall: self.stall,
            handshake: self.handshake,
            auto_ttl: self.auto_ttl,
            side: self.side.map(Side::name),
            udp: self.udp.as_ref(),
            bytes_up: self.up,
            bytes_down: self.down,
            duration_ms: self.ms,
            outcome: &self.outcome,
        };
        // Plain data and string keys: serializing cannot fail.
        serde_json::to_string(&json).unwrap_or_default()
    }

    /// The fields that the redacted line leaves out.
    fn names(&self) -> String {
        let mut out = format!("conn={}", self.conn);
        if let Some(t) = &self.target {
            out.push_str(&format!(" target={}", value(t)));
        }
        if let Some(ip) = self.ip {
            out.push_str(&format!(" ip={ip}"));
        }
        if let Some(s) = &self.sni {
            out.push_str(&format!(" sni={}", value(s)));
        }
        if let Some(h) = &self.host {
            out.push_str(&format!(" host={}", value(h)));
        }
        out
    }
}

/// One record of the outcome log; absent values are left out.
#[derive(Serialize)]
struct Json<'a> {
    ts: String,
    conn: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    front: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    proto: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
    /// How the destination name was resolved (`doh`, `dot`, `cache`,
    /// `static`, `-`, `doh:KIND`, `dot:KIND`, `cache:no_address`), with
    /// encrypted DNS only.
    #[serde(skip_serializing_if = "Option::is_none")]
    dns: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    connect_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    strategy: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    upstream: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    attempts: Option<&'a [Tried]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    decision: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    class: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    freeze: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stall: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    handshake: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    auto_ttl: Option<u8>,
    /// `client` or `server`: the socket that failed, when the outcome is a
    /// relay I/O error (`relay: Broken pipe ...`).
    #[serde(skip_serializing_if = "Option::is_none")]
    side: Option<&'static str>,
    /// A UDP relay's datagrams; `bytes_up` and `bytes_down` are their
    /// payloads.
    #[serde(skip_serializing_if = "Option::is_none")]
    udp: Option<&'a udp::Counts>,
    bytes_up: u64,
    bytes_down: u64,
    duration_ms: u128,
    outcome: &'a str,
}

struct Line<'a> {
    rec: &'a Record,
    shown: &'a Shown,
}

impl fmt::Display for Line<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Line { rec: this, shown } = *self;
        // A client-supplied name: escaped when plain.
        let name = |s: &str| shown.hidden(s).unwrap_or_else(|| value(s));
        write!(f, "conn={}", this.conn)?;
        if let Some(c) = this.client {
            write!(f, " client={c}")?;
        }
        if let Some(p) = this.front {
            write!(f, " front={p}")?;
        }
        if let Some(t) = &this.target {
            let host = this.target_host.as_deref().unwrap_or_default();
            match (shown.hidden(host), this.port) {
                (None, _) => write!(f, " target={}", value(t))?,
                (Some(h), Some(port)) => write!(f, " target={h}:{port}")?,
                (Some(h), None) => write!(f, " target={h}")?,
            }
        }
        // A closed set of words, not a name.
        if let Some(d) = &this.dns {
            write!(f, " dns={d}")?;
        }
        if let Some(ip) = this.ip {
            match shown.ip(ip.ip()) {
                None => write!(f, " ip={ip}")?,
                Some(h) => write!(f, " ip={h}")?,
            }
        }
        // Both come from the operator (config names are restricted to
        // [A-Za-z0-9._-]), not from the client: written as they are.
        if let Some(p) = &this.profile {
            write!(f, " profile={p}")?;
        }
        if let Some(s) = &this.strategy {
            write!(f, " strategy={s}")?;
        }
        if let Some(u) = &this.upstream {
            write!(f, " upstream={u}")?;
        }
        if let Some(a) = &this.attempts {
            let items: Vec<String> = a
                .iter()
                .map(|t| format!("{}:{}", t.strategy, t.result))
                .collect();
            write!(f, " attempts={}", list(&items))?;
        }
        if let Some(n) = this.first_len {
            write!(f, " first={n}")?;
        }
        if let Some(s) = &this.sni {
            write!(f, " sni={}", name(s))?;
        }
        if let Some(at) = this.sni_at {
            write!(f, " sni_at={at}")?;
        }
        if let Some(h) = &this.host {
            write!(f, " host={}", name(h))?;
        }
        if let Some(at) = this.host_at {
            write!(f, " host_at={at}")?;
        }
        if !this.records.is_empty() {
            write!(f, " records={}", list(&this.records))?;
        }
        if !this.applied.is_empty() {
            write!(f, " applied={}", list(&this.applied))?;
        }
        if !this.skipped.is_empty() {
            write!(f, " skipped={}", list(&this.skipped))?;
        }
        if let Some(r) = &this.report {
            write!(
                f,
                " parts={} sends={} polls={} boundaries={}",
                list(&r.parts),
                list(&r.sends),
                list(&r.polls),
                if r.boundaries_guaranteed {
                    "ok"
                } else {
                    "not-guaranteed"
                }
            )?;
        }
        if let Some(n) = this.retrans {
            write!(f, " retrans={n}")?;
        }
        if let Some(n) = this.segs_out {
            write!(f, " segs_out={n}")?;
        }
        if let Some(n) = this.freeze {
            write!(f, " freeze={n}")?;
        }
        if let Some(n) = this.stall {
            write!(f, " stall={n}")?;
        }
        if let Some(n) = this.auto_ttl {
            write!(f, " auto_ttl={n}")?;
        }
        if let Some(h) = this.handshake {
            write!(f, " handshake={h}")?;
        }
        if let Some(c) = this.class {
            write!(f, " class={c}")?;
        }
        if let Some(s) = this.side {
            write!(f, " side={}", s.name())?;
        }
        if let Some(u) = &this.udp {
            write!(
                f,
                " udp_dests={} udp_up={} udp_down={}",
                u.destinations, u.datagrams_up, u.datagrams_down
            )?;
            if u.fakes > 0 {
                write!(f, " udp_fakes={}", u.fakes)?;
            }
            if !u.dropped.is_empty() {
                let items: Vec<String> =
                    u.dropped.iter().map(|(k, n)| format!("{k}:{n}")).collect();
                write!(f, " udp_dropped={}", list(&items))?;
            }
        }
        write!(
            f,
            " up={} down={} ms={} outcome={:?}",
            this.up, this.down, this.ms, this.outcome
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> Record {
        Record {
            conn: 7,
            client: Some(SocketAddr::from(([127, 0, 0, 1], 40000))),
            target: Some("blocked.example:443".to_owned()),
            port: Some(443),
            ip: Some(SocketAddr::from(([10, 0, 2, 2], 443))),
            profile: Some("default".to_owned()),
            strategy: Some("split@host+1".to_owned()),
            sni: Some("blocked.example".to_owned()),
            sni_at: Some(1574),
            outcome: "ok".to_owned(),
            ..Record::default()
        }
    }

    pub(super) fn config(rules: Vec<Rule>) -> Config {
        Config {
            listen: Vec::new(),
            protocols: Protocol::ALL.to_vec(),
            rules,
            routes: Vec::new(),
            datagrams: Vec::new(),
            ipv6: true,
            acl: DestAcl::new(true, Vec::new()),
            hosts: HashMap::new(),
            max_connections: 1,
            max_per_source: None,
            handshake_timeout: Duration::from_secs(1),
            connect_timeout: Duration::from_secs(1),
            connect_delay: Duration::from_millis(250),
            names: Shown::Redacted,
            outcome_log: None,
            cache_file: None,
            dns: None,
            engine: EngineSettings::default(),
            udp: Udp::default(),
            relay: relay::Limits::default(),
            selftest: Selftest::default(),
        }
    }

    fn rule(ports: Option<Vec<u16>>, profile: &str) -> Rule {
        Rule {
            matcher: Match {
                ports,
                ..Match::default()
            },
            selected: Selected {
                socket: SocketOptions::default(),
                profile: Some(profile.to_owned()),
                chain: vec![Entry {
                    name: format!("{profile}-strategy"),
                    ops: Vec::new(),
                }],
                engine: true,
            },
        }
    }

    #[test]
    fn per_source_slots_are_counted_and_released() {
        let mut c = config(Vec::new());
        c.max_per_source = Some(2);
        let process = Process::new(&c, None);
        let a: IpAddr = "127.0.0.1".parse().unwrap();
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let b: IpAddr = "::1".parse().unwrap();
        let first = PerSource::acquire(&process, a).unwrap();
        // The v4-mapped form is the same source.
        let second = PerSource::acquire(&process, mapped).unwrap();
        assert_eq!(PerSource::acquire(&process, a).err(), Some(2));
        // Another address has its own count.
        let other = PerSource::acquire(&process, b).unwrap();
        drop(first);
        let third = PerSource::acquire(&process, a).unwrap();
        drop((second, third, other));
        let open = process.per_source.as_ref().unwrap().open.lock().unwrap();
        assert!(open.is_empty(), "{open:?}");

        c.max_per_source = None;
        let off = Process::new(&c, None);
        assert!(matches!(PerSource::acquire(&off, a), Ok(None)));
    }

    #[test]
    fn the_first_matching_rule_wins() {
        let c = config(vec![
            rule(Some(vec![443]), "tls"),
            rule(Some(vec![80, 443]), "web"),
            rule(None, "rest"),
        ]);
        let port = |port| Facts {
            port,
            ..Facts::default()
        };
        assert_eq!(c.select(&port(443)).profile.as_deref(), Some("tls"));
        assert_eq!(c.select(&port(80)).profile.as_deref(), Some("web"));
        assert_eq!(c.select(&port(22)).profile.as_deref(), Some("rest"));
        assert_eq!(c.describe(), "profiles=tls,web,rest");

        // A strategy for datagrams, and profiles for them.
        let datagrams = |profile: Option<&str>| DatagramRule {
            matcher: Match::default(),
            profile: profile.map(str::to_owned),
            fake: UdpFake {
                count: 2,
                ttl: meltem_strategy::DEFAULT_FAKE_TTL,
                payload: meltem_strategy::UdpPayload::Zero64,
            },
        };
        let mut c = config(Vec::new());
        c.datagrams = vec![datagrams(None)];
        assert_eq!(c.describe(), "strategy=udp-fake;count=2");
        c.datagrams = vec![datagrams(Some("quic")), datagrams(Some("udp"))];
        assert_eq!(c.describe(), "profiles=quic,udp");

        let c = config(vec![rule(Some(vec![443]), "tls")]);
        let none = c.select(&port(80));
        assert_eq!(none.profile, None);
        assert!(none.chain.is_empty() && !none.engine);

        let c = config(vec![Rule {
            matcher: Match::default(),
            selected: Selected {
                socket: SocketOptions::default(),
                profile: None,
                chain: vec![Entry {
                    name: "split@host+1".to_owned(),
                    ops: Vec::new(),
                }],
                engine: false,
            },
        }]);
        assert_eq!(c.describe(), "strategy=split@host+1");
    }

    #[test]
    fn the_default_engine_settings_are_the_design_values() {
        let e = EngineSettings::default();
        assert_eq!(e.first_data_wait, Duration::from_millis(200));
        assert_eq!(e.first_data_max, 16_384 + RECORD_HEADER_LEN);
        assert_eq!(e.no_response, Duration::from_secs(4));
        assert_eq!(e.budget, Budget::default());
        assert_eq!(e.cache_entries, 10_000);
        assert_eq!(e.ttls, Ttls::default());
        assert_eq!(e.replay_http, ReplayMethod::ALL);
        assert_eq!(e.plain_interval, Duration::from_secs(10));
    }

    #[test]
    fn only_the_listed_http_methods_are_replayed() {
        let all = ReplayMethod::ALL;
        let head = b"HEAD / HTTP/1.1\r\nHost: blocked.example\r\n\r\n";
        assert!(replayable(head, &all));
        assert!(!replayable(head, &[ReplayMethod::Get]));
        assert!(!replayable(head, &[]));
        let post = b"POST / HTTP/1.1\r\nHost: blocked.example\r\nContent-Length: 0\r\n\r\n";
        assert!(!replayable(post, &all));
        // A ClientHello is always safe to send again.
        let hello = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../meltem-proto/testdata/client-hello/curl-8.24-openssl-4.1.1-default.bin"
        ))
        .unwrap();
        assert!(replayable(&hello, &[]));
    }

    #[test]
    fn first_data_waits_only_while_tls_or_http_can_complete() {
        assert!(may_grow(b"GET / HTTP/1.1\r\nHost: blocked.example\r\n"));
        assert!(!may_grow(
            b"GET / HTTP/1.1\r\nHost: blocked.example\r\n\r\n"
        ));
        assert!(may_grow(&[0x16, 0x03, 0x01, 0x02]));
        // Neither: an SSH banner, or a protocol starting with a lowercase byte.
        assert!(!may_grow(b"SSH-2.0-x\r\n"));
        assert!(!may_grow(b"hello"));
    }

    #[test]
    fn http_host_is_redacted_like_the_sni() {
        let mut rec = record();
        rec.sni = None;
        rec.sni_at = None;
        rec.host = Some("blocked.example".to_owned());
        rec.host_at = Some(22);
        let line = rec.line(&Shown::Redacted);
        assert!(!line.contains("blocked.example"), "{line}");
        assert!(line.contains(" host=<redacted> host_at=22 "), "{line}");
        assert!(
            rec.line(&Shown::Plain)
                .contains(" host=blocked.example host_at=22 ")
        );
        assert!(
            rec.names().ends_with(" host=blocked.example"),
            "{}",
            rec.names()
        );
    }

    #[test]
    fn names_are_redacted_unless_asked_for() {
        let rec = record();
        let line = rec.line(&Shown::Redacted);
        assert!(!line.contains("blocked.example"), "{line}");
        assert!(!line.contains("10.0.2.2"), "{line}");
        assert!(
            line.contains(" target=<redacted>:443 ip=<redacted> "),
            "{line}"
        );
        assert!(line.contains(" sni=<redacted> sni_at=1574 "), "{line}");
        assert!(line.contains(" client=127.0.0.1:40000 "), "{line}");

        let line = rec.line(&Shown::Plain);
        assert!(
            line.contains(" target=blocked.example:443 ip=10.0.2.2:443 "),
            "{line}"
        );
        assert!(line.contains(" sni=blocked.example "), "{line}");
        assert_eq!(
            rec.names(),
            "conn=7 target=blocked.example:443 ip=10.0.2.2:443 sni=blocked.example"
        );
    }

    #[test]
    fn the_dns_field_follows_the_target_only_with_encrypted_dns() {
        let mut rec = record();
        // Without it the line is as before.
        assert!(
            rec.line(&Shown::Redacted)
                .contains(" target=<redacted>:443 ip=<redacted> "),
        );
        rec.dns = Some(Resolution::Lookup(meltem_config::DnsProto::Doh));
        let line = rec.line(&Shown::Redacted);
        assert!(
            line.contains(" target=<redacted>:443 dns=doh ip=<redacted> "),
            "{line}"
        );
        rec.dns = Some(Resolution::Lookup(meltem_config::DnsProto::Dot));
        assert!(
            rec.line(&Shown::Redacted)
                .contains(" dns=dot ip=<redacted> ")
        );
        rec.dns = Some(Resolution::Failed {
            source: resolver::Source::Cache("DNS over HTTPS"),
            why: resolver::Failed::NoAddress,
        });
        assert!(
            rec.line(&Shown::Plain)
                .contains(" target=blocked.example:443 dns=cache:no_address ip=10.0.2.2:443 ")
        );
        let ts = std::time::UNIX_EPOCH + Duration::from_secs(1_798_070_400);
        let json = rec.json(&Shown::Redacted, ts);
        assert!(
            json.contains(r#""port":443,"dns":"cache:no_address","ip":"<redacted>","#),
            "{json}"
        );
    }

    /// An upstream that sends `n` bytes for whatever it is asked.
    async fn generous_upstream(n: usize) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut c, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            c.read_exact(&mut greeting).await.unwrap();
            c.write_all(&[5, 0]).await.unwrap();
            let mut request = [0; 10];
            c.read_exact(&mut request).await.unwrap();
            c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
            c.write_all(&vec![7; n]).await.unwrap();
            c.shutdown().await.unwrap();
            let _ = c.read_to_end(&mut Vec::new()).await;
        });
        addr
    }

    #[tokio::test]
    async fn what_an_upstream_carried_says_nothing_about_the_address() {
        const FROZE_AT: u64 = 15_000;
        let c = config(Vec::new());
        let cache = Cache::new(c.engine.cache_entries, c.engine.ttls);
        let handoffs = Handoffs::new(c.engine.ttl_tunnel, c.engine.cache_entries);
        let process = Arc::new(Process::new(&c, None));
        let current = Current::new(c, process, cache, handoffs).unwrap();
        let (config, shared) = (&current.config, &current.shared);
        // The direct path to the address cuts every download.
        let mut rec = record();
        let address = rec.ip.unwrap();
        let now = Instant::now().into_std();
        for _ in 0..2 {
            shared.classifier().freeze(address.ip(), FROZE_AT, now);
        }
        let verdict = || {
            shared
                .classifier()
                .verdict(address.ip(), address.port(), now)
        };
        assert_eq!(verdict(), Some(Class::Volume));

        // The same address through an upstream, handed over after a try.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap());
        let (peer, client) = tokio::join!(listener.accept(), client);
        let (mut peer, mut client) = (peer.unwrap().0, client.unwrap());
        let reads = tokio::spawn(async move {
            let mut got = Vec::new();
            client.read_to_end(&mut got).await.unwrap();
            got.len()
        });
        let upstream = Tunnel {
            name: "tunnel".to_owned(),
            addr: generous_upstream(100_000).await,
            auth: None,
        };
        let target = meltem_frontend::Target {
            address: Address::V4([10, 0, 2, 2].into()),
            port: 443,
        };
        through(
            &mut peer,
            None,
            &target,
            b"hello".to_vec(),
            &[upstream],
            config,
            shared,
            &mut rec,
        )
        .await
        .unwrap();
        assert_eq!(rec.down, 100_000);
        assert_eq!(verdict(), Some(Class::Volume));
        drop(peer);
        assert_eq!(reads.await.unwrap(), 100_000);

        // On the direct path it would have been a contradiction.
        shared.classifier().passed(address.ip(), rec.down, now);
        assert_eq!(verdict(), None);
    }

    #[test]
    fn the_class_follows_the_freeze_and_names_nothing() {
        let mut rec = record();
        rec.freeze = Some(15_208);
        rec.stall = Some(6000);
        rec.auto_ttl = Some(9);
        rec.class = Some(Class::Volume);
        let line = rec.line(&Shown::Redacted);
        assert!(
            line.contains(" freeze=15208 stall=6000 auto_ttl=9 class=volume up="),
            "{line}"
        );
        assert!(!line.contains("10.0.2.2"), "{line}");
        rec.class = Some(Class::IpBlock);
        assert!(rec.line(&Shown::Redacted).contains(" class=ip_block "));
        rec.class = Some(Class::Residual);
        assert!(rec.line(&Shown::Redacted).contains(" class=residual "));
    }

    #[test]
    fn only_path_errors_are_connect_errors() {
        use io::ErrorKind::*;
        for kind in [TimedOut, ConnectionRefused, HostUnreachable] {
            assert!(is_path_error(&io::Error::from(kind)), "{kind:?}");
        }
        for kind in [
            NetworkUnreachable,
            PermissionDenied,
            AddrNotAvailable,
            Other,
        ] {
            assert!(!is_path_error(&io::Error::from(kind)), "{kind:?}");
        }
    }

    #[test]
    fn client_supplied_names_cannot_forge_fields_or_lines() {
        let mut rec = record();
        rec.sni = Some("a b=c\nresult conn=99".to_owned());
        rec.target = Some("x\ry z:443".to_owned());
        for line in [rec.line(&Shown::Plain), rec.names()] {
            assert!(!line.contains('\n') && !line.contains('\r'), "{line:?}");
            assert!(line.contains(r#"sni="a b=c\nresult conn=99""#), "{line}");
            assert!(line.contains(r#"target="x\ry z:443""#), "{line}");
        }
        assert_eq!(value("blocked.example"), "blocked.example");
        assert_eq!(value("[::1]:443"), "[::1]:443");
        assert_eq!(value(""), "\"\"");
    }

    #[test]
    fn hashed_names_link_records_without_showing_names() {
        let shown = Shown::new(Hostnames::Hashed);
        let h = |s: &str| shown.hidden(s).unwrap();
        // The SNI and the asked name of one target hash alike.
        assert_eq!(h("blocked.example"), h("Blocked.Example."));
        assert_ne!(h("blocked.example"), h("other.example"));
        assert!(h("x").starts_with("h-") && h("x").len() == 14, "{}", h("x"));
        // An IPv4-mapped address is its IPv4 address.
        let v4: IpAddr = "10.0.2.2".parse().unwrap();
        let mapped: IpAddr = "::ffff:10.0.2.2".parse().unwrap();
        assert_eq!(shown.ip(v4), shown.ip(mapped));
        // A new start draws a new key.
        assert_ne!(Shown::new(Hostnames::Hashed).hidden("x"), shown.hidden("x"));

        let mut rec = record();
        rec.target_host = Some("blocked.example".to_owned());
        let line = rec.line(&shown);
        assert!(
            !line.contains("blocked.example") && !line.contains("10.0.2.2"),
            "{line}"
        );
        let name = h("blocked.example");
        assert!(
            line.contains(&format!(" target={name}:443 ip=h-")),
            "{line}"
        );
        assert!(line.contains(&format!(" sni={name} ")), "{line}");
        // Plain and redacted are unchanged.
        assert!(
            rec.line(&Shown::Plain)
                .contains(" target=blocked.example:443 ip=10.0.2.2:443 ")
        );
        assert!(
            rec.line(&Shown::Redacted)
                .contains(" target=<redacted>:443 ip=<redacted> ")
        );
        assert!(Shown::Plain.hidden("x").is_none());
    }

    #[test]
    fn the_outcome_record_is_one_json_line() {
        let mut rec = record();
        rec.front = Some(Protocol::Socks5);
        rec.proto = Some(Proto::Tls);
        rec.name = Some("blocked.example".to_owned());
        rec.attempts = Some(vec![
            Tried {
                strategy: "none".to_owned(),
                result: "rst".to_owned(),
                ms: 3,
            },
            Tried {
                strategy: "split@host+1".to_owned(),
                result: "ok".to_owned(),
                ms: 41,
            },
        ]);
        rec.decision = Some("fallback_ok");
        rec.up = 1607;
        rec.down = 5000;
        rec.ms = 52;
        let ts = std::time::UNIX_EPOCH + Duration::from_secs(1_798_070_400);
        let json = rec.json(&Shown::Redacted, ts);
        assert!(!json.contains('\n'), "{json}");
        assert_eq!(
            json,
            concat!(
                r#"{"ts":"2026-12-24T00:00:00.000Z","conn":7,"front":"socks5","proto":"tls","#,
                r#""host":"<redacted>","port":443,"ip":"<redacted>","profile":"default","#,
                r#""strategy":"split@host+1","attempts":[{"strategy":"none","result":"rst","ms":3},"#,
                r#"{"strategy":"split@host+1","result":"ok","ms":41}],"decision":"fallback_ok","#,
                r#""bytes_up":1607,"bytes_down":5000,"duration_ms":52,"outcome":"ok"}"#
            )
        );
        let plain = rec.json(&Shown::Plain, ts);
        assert!(
            plain.contains(r#""host":"blocked.example","port":443,"ip":"10.0.2.2","#),
            "{plain}"
        );

        // A connection that ended early: only what is known.
        let early = Record {
            conn: 8,
            outcome: "connect: Connection refused (os error 111)".to_owned(),
            ..Record::default()
        };
        assert_eq!(
            early.json(&Shown::Redacted, ts),
            r#"{"ts":"2026-12-24T00:00:00.000Z","conn":8,"bytes_up":0,"bytes_down":0,"duration_ms":0,"outcome":"connect: Connection refused (os error 111)"}"#
        );
        // A relay I/O error: the socket that failed, before the counts.
        rec.side = Some(Side::Client);
        rec.outcome = "relay: Broken pipe (os error 32)".to_owned();
        let json = rec.json(&Shown::Redacted, ts);
        assert!(
            json.contains(r#""decision":"fallback_ok","side":"client","bytes_up":1607,"#),
            "{json}"
        );
        let line = rec.line(&Shown::Redacted);
        assert!(
            line.contains(r#" side=client up=1607 down=5000 ms=52 outcome="relay: Broken"#),
            "{line}"
        );
        rec.side = Some(Side::Server);
        assert!(rec.line(&Shown::Redacted).contains(" side=server up="));
        assert!(
            rec.json(&Shown::Redacted, ts)
                .contains(r#""side":"server""#)
        );
        // A client name cannot break the line.
        rec.name = Some("a\"b\nc".to_owned());
        let json = rec.json(&Shown::Plain, ts);
        assert!(
            json.contains(r#""host":"a\"b\nc""#) && !json.contains('\n'),
            "{json}"
        );
    }
}
