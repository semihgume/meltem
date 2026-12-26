//! The `meltem` binary.
//!
//! `meltem run` is a SOCKS5 and HTTP CONNECT proxy that applies a strategy
//! to the first TLS ClientHello or HTTP request of every connection, chosen
//! by `--strategy` or by the profiles of the configuration file; with a
//! profile chain the automatic engine tries the next strategy when a censor
//! answers. `meltem diagnose` measures how a site is blocked, `meltem search`
//! looks for the lightest strategy that works, `meltem selftest` checks the
//! kernel assumptions, `meltem plan` prints the plan a strategy compiles to
//! for a captured first message, and `meltem config check` validates a
//! configuration file. With `[dns]` (or `--dns-upstream`) `meltem run`
//! resolves destination names over DNS over HTTPS or TLS, and asks the
//! system resolver only where `dns.fallback` says so; `meltem diagnose`
//! compares such an answer with the system resolver's. `meltem ctl` asks a
//! running proxy what it is doing.
#![forbid(unsafe_code)]

mod cache_file;
mod ctl;
mod diagnose;
mod distance;
mod doh;
mod dot;
mod fetch;
mod hops;
mod lookup;
mod out;
mod outcome;
mod pool;
mod probe;
mod proxy;
mod relay;
mod search;
mod selftest_state;
mod tunnel;

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, Parser, Subcommand};
use meltem_config::{Config, Hostnames, Loaded, LogFormat, OutcomeLog};
use meltem_exec_socket::selftest;
use meltem_frontend::Protocol;
use meltem_frontend::acl::{Cidr, DestAcl};
use meltem_strategy::{Capability, Op, Plan, UdpFake, compile, fake_warnings, parse_short};
use tracing::{debug, info, warn};
use tracing_subscriber::EnvFilter;

use crate::out::{out, outln};

#[derive(Debug, Parser)]
#[command(name = "meltem", version, about = "DPI circumvention proxy for Linux")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, clap::Args)]
struct SelftestArgs {
    /// Also run the deep tests: whether a peer drops a signed segment,
    /// whether a retransmission carries a rewritten page, and whether a TTL
    /// lands on the right segment (in a network namespace of its own; no
    /// privilege needed). Takes about half a second. The results are kept
    /// in selftest.v1.json in the state directory, for `meltem run`.
    #[arg(long)]
    deep: bool,

    /// Print the results as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the proxy (SOCKS5 and HTTP CONNECT).
    Run(RunArgs),
    /// Run the kernel self-tests and print the results.
    Selftest(SelftestArgs),
    /// Print the plan a strategy compiles to for a first message read from a file.
    Plan(PlanArgs),
    /// Work with the configuration file.
    #[command(subcommand)]
    Config(ConfigCommand),
    /// Measure why a site does not open: TCP, a harmless name, plain
    /// sending, a residual block, the server's tolerance, volume.
    Diagnose(diagnose::DiagnoseArgs),
    /// Find the lightest strategy that opens a site, verified on fresh
    /// connections; prints it as a configuration snippet. Exits with 1
    /// when nothing won.
    Search(search::SearchArgs),
    /// Ask a running `meltem run` of this user how it is doing, or make it
    /// forget what it has learned.
    Ctl(ctl::CtlArgs),
}

/// Where the settings come from: a file option given on the command line
/// overrides the same setting in the file.
#[derive(Debug, Clone, Args)]
struct ConfigSource {
    /// Configuration file to read instead of the default one
    /// ($XDG_CONFIG_HOME/meltem/config.toml, or ~/.config/meltem/config.toml).
    #[arg(long, value_name = "FILE", conflicts_with = "no_config")]
    config: Option<PathBuf>,

    /// Read no configuration file: built-in defaults and command-line options only.
    #[arg(long)]
    no_config: bool,
}

#[derive(Debug, Clone, Args)]
struct RunArgs {
    #[command(flatten)]
    source: ConfigSource,

    /// Address to listen on (repeatable; replaces listen.addrs of the file).
    /// Only loopback addresses are allowed until client authentication
    /// exists. Default: 127.0.0.1:1080 and [::1]:1080.
    #[arg(long = "listen", value_name = "ADDR")]
    listen: Vec<SocketAddr>,

    /// Protocols to serve, comma-separated: socks5, http-connect (replaces
    /// listen.protocols of the file). Default: both, on every address.
    #[arg(long, value_name = "LIST", value_delimiter = ',', value_parser = parse_protocol)]
    protocols: Vec<Protocol>,

    /// Relay UDP for SOCKS5 clients that ask for it (UDP ASSOCIATE), as with
    /// udp.enable = true in the file.
    #[arg(long)]
    udp: bool,

    /// Strategy in short form for every connection, e.g. "split@host+1" or
    /// "tlsrec@host+1,disorder@1"; "none" relays without any trick. "udp-fake"
    /// works on the datagrams of --udp and leaves TCP without a trick.
    /// Replaces the profiles of the file.
    #[arg(long, value_name = "STRATEGY", value_parser = parse_strategy)]
    strategy: Option<StrategyArg>,

    /// Allow a destination network that the default ACL denies (repeatable;
    /// replaces acl.allow of the file), e.g. a local test server:
    /// --allow 10.0.2.0/24.
    #[arg(long = "allow", value_name = "CIDR")]
    allow: Vec<Cidr>,

    /// Resolve NAME to IP without DNS (repeatable), e.g.
    /// --resolve blocked.example=10.0.2.2.
    #[arg(long = "resolve", value_name = "NAME=IP")]
    resolve: Vec<StaticHost>,

    /// Maximum number of concurrent client connections (replaces
    /// limits.max_connections of the file; default 512).
    #[arg(long)]
    max_connections: Option<usize>,

    /// Maximum number of concurrent connections from one client address
    /// (replaces limits.max_per_source of the file; default: no separate
    /// limit).
    #[arg(long, value_name = "N")]
    max_per_source: Option<usize>,

    /// Write destination names and addresses in the result line and the
    /// outcome log (replaces log.log_hostnames of the file). By default
    /// they are <redacted> there and logged only at debug level.
    #[arg(long)]
    log_hostnames: bool,

    /// How the log is written: text, or json for one JSON object per line
    /// (replaces log.format of the file).
    #[arg(long, value_name = "FORMAT", value_parser = parse_log_format)]
    log_format: Option<LogFormat>,

    /// For debugging: log the plan every connection's first data was sent
    /// with and how long each step took, whatever log.level says. Offsets
    /// and lengths only.
    #[arg(long)]
    trace_plan: bool,

    /// Append a JSON line per connection to FILE (replaces log.outcome_log
    /// of the file). Names in it follow log.log_hostnames.
    #[arg(long, value_name = "FILE")]
    outcome_log: Option<PathBuf>,

    /// Keep the strategies that worked, and the targets handed to an
    /// upstream, in FILE across restarts (replaces
    /// engine.cache_file of the file): read at start, written at most once
    /// a minute and on shutdown. It holds site names in the clear.
    #[arg(long, value_name = "FILE")]
    cache_file: Option<PathBuf>,

    /// Resolve destination names through this server instead of the
    /// system resolver (replaces the [dns] upstreams of the file), as for
    /// `diagnose --dns-upstream`: over DNS over HTTPS as
    /// https://SERVER[:PORT]/PATH@IP, e.g.
    /// https://dns.example/dns-query@10.0.2.7, or over DNS over TLS as
    /// tls://SERVER[:PORT]@IP (port 853 by default), e.g.
    /// tls://dns.example@10.0.2.7. SERVER is never resolved. Repeatable, up
    /// to 4, of either kind: the servers are asked in this order, one that
    /// fails is asked last for a while. A failed lookup fails the
    /// connection; the system resolver is not asked (unless the file's
    /// dns.fallback says so).
    #[arg(long, value_name = "URL@IP")]
    dns_upstream: Vec<lookup::Upstream>,

    /// Also trust the certificates of this PEM file for the DNS servers
    /// (repeatable; replaces dns.cacert of the file).
    #[arg(long = "dns-cacert", value_name = "FILE")]
    dns_cacert: Vec<PathBuf>,

    /// Connect only to the IPv4 addresses of a name (as dns.ipv6 = false in
    /// the file, also for names the system resolver looks up).
    #[arg(long)]
    no_ipv6: bool,

    /// How long a connect to one address of a name may stay unanswered
    /// before the next one is tried beside it, 10ms to 2s (replaces
    /// dns.happy_eyeballs_delay of the file; default 250ms).
    #[arg(long, value_name = "TIME", value_parser = parse_connect_delay)]
    happy_eyeballs_delay: Option<Duration>,

    /// For debugging: use a capability although its self-test failed or was
    /// not run (repeatable), e.g. SpliceFake. Strategies that need it then
    /// stay in use and may break connections.
    #[arg(long = "force-capability", value_name = "NAME", value_parser = parse_capability)]
    force_capability: Vec<Capability>,
}

#[derive(Debug, Args)]
struct PlanArgs {
    /// Strategy in short form.
    #[arg(long, value_name = "STRATEGY", value_parser = parse_strategy)]
    strategy: StrategyArg,

    /// File with the first bytes a client sends (e.g. a captured ClientHello).
    #[arg(value_name = "FILE")]
    input: PathBuf,
}

#[derive(Debug, Subcommand)]
enum ConfigCommand {
    /// Validate a configuration file and print the settings it gives.
    Check(CheckArgs),
}

#[derive(Debug, Args)]
struct CheckArgs {
    /// The file to check (default: the file `meltem run` reads).
    #[arg(value_name = "FILE")]
    file: Option<PathBuf>,

    /// Also print the plan of every strategy but the udp-fake ones for this
    /// first message (e.g. a captured ClientHello).
    #[arg(long, value_name = "FILE")]
    hello: Option<PathBuf>,
}

/// A parsed strategy and the text it came from.
#[derive(Debug, Clone)]
struct StrategyArg {
    text: String,
    ops: Vec<Op>,
}

/// `--force-capability`: a name as the self-test prints it.
fn parse_capability(s: &str) -> Result<Capability, String> {
    let known = selftest::PROVIDED;
    known
        .iter()
        .copied()
        .find(|c| c.name() == s)
        .ok_or_else(|| {
            let names: Vec<&str> = known.iter().map(|c| c.name()).collect();
            format!("expected one of {}", names.join(", "))
        })
}

fn parse_log_format(s: &str) -> Result<LogFormat, String> {
    LogFormat::from_name(s).ok_or_else(|| format!("unknown log format `{s}` (known: text, json)"))
}

fn parse_protocol(s: &str) -> Result<Protocol, String> {
    Protocol::from_name(s.trim())
        .ok_or_else(|| format!("unknown protocol `{s}` (known: socks5, http-connect)"))
}

fn parse_strategy(s: &str) -> Result<StrategyArg, String> {
    // `none` relays without any trick: the control case of a test.
    if s.trim() == "none" {
        return Ok(StrategyArg {
            text: "none".to_owned(),
            ops: Vec::new(),
        });
    }
    let ops = parse_short(s).map_err(|e| e.to_string())?;
    Ok(StrategyArg {
        text: short_form(&ops),
        ops,
    })
}

fn short_form(ops: &[Op]) -> String {
    if ops.is_empty() {
        return "none".to_owned();
    }
    ops.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// A `--resolve NAME=IP` entry.
#[derive(Debug, Clone)]
struct StaticHost {
    name: String,
    ip: IpAddr,
}

impl FromStr for StaticHost {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (name, ip) = s
            .split_once('=')
            .ok_or_else(|| format!("expected NAME=IP, got `{s}`"))?;
        let ip = ip
            .parse()
            .map_err(|_| format!("`{ip}` is not an IP address"))?;
        if name.is_empty() {
            return Err(format!("empty name in `{s}`"));
        }
        Ok(StaticHost {
            name: name.to_ascii_lowercase(),
            ip,
        })
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Run(args) => run(args),
        Command::Plan(args) => plan(args),
        Command::Selftest(args) => selftest(&args),
        Command::Config(ConfigCommand::Check(args)) => check(args),
        Command::Diagnose(args) => diagnose::diagnose(args),
        Command::Search(args) => search::search(args),
        Command::Ctl(args) => ctl::ctl(&args),
    }
}

/// Where a configuration came from.
enum Origin {
    File(PathBuf),
    Defaults,
}

/// Load the configuration `source` names. An explicit `--config` file must
/// exist; the default file is optional.
fn load_config(source: &ConfigSource) -> Result<(Loaded, Origin)> {
    if source.no_config {
        return Ok((defaults(), Origin::Defaults));
    }
    if let Some(path) = &source.config {
        return Ok((meltem_config::load(path)?, Origin::File(path.clone())));
    }
    match meltem_config::default_path() {
        Some(path)
            if path
                .try_exists()
                .with_context(|| format!("cannot check {}", path.display()))? =>
        {
            Ok((meltem_config::load(&path)?, Origin::File(path)))
        }
        _ => Ok((defaults(), Origin::Defaults)),
    }
}

fn defaults() -> Loaded {
    Loaded {
        config: Config::default(),
        warnings: Vec::new(),
    }
}

fn run(args: RunArgs) -> Result<()> {
    let (loaded, origin) = load_config(&args.source)?;
    let format = args.log_format.unwrap_or(loaded.config.log.format);
    let set_filter = init_log(log_filter(loaded.config.log.level, args.trace_plan), format);
    match &origin {
        // The path can contain the user name: debug only, like other names.
        Origin::File(path) => {
            info!("config: file loaded");
            debug!("config file: {}", path.display());
        }
        Origin::Defaults => info!("config: no file, built-in defaults"),
    }
    let proxy = assemble(loaded, &args)?;
    let udp = if proxy.udp.enable {
        proxy.udp.max_associations
    } else {
        0
    };
    raise_open_file_limit(proxy.max_connections, udp);
    let reload: Option<proxy::Reload> = if args.source.no_config {
        None
    } else {
        let had_file = AtomicBool::new(matches!(origin, Origin::File(_)));
        Some(Arc::new(move || {
            let (loaded, origin) = load_config(&args.source)?;
            let file = matches!(origin, Origin::File(_));
            // The defaults know nothing of the file's upstreams, for one.
            if !file && had_file.load(Ordering::Relaxed) {
                bail!("the file is gone");
            }
            let log = loaded.config.log.clone();
            let proxy = assemble(loaded, &args)?;
            had_file.store(file, Ordering::Relaxed);
            let filter = log_filter(log.level, args.trace_plan);
            let other_format = args.log_format.unwrap_or(log.format) != format;
            let set_filter = Arc::clone(&set_filter);
            let in_use = move || {
                set_filter(filter);
                if other_format {
                    warn!("config: changed, but only a restart applies it: log.format");
                }
            };
            Ok((proxy, Box::new(in_use) as _))
        }))
    };
    // One thread is enough for a local proxy, and it is the setup that
    // was verified on the wire. Plans were also tested on several threads
    // (crates/meltem-exec-socket/tests/load.rs).
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("cannot start the async runtime")?
        .block_on(proxy::serve(proxy, reload))
}

/// What the proxy runs with: the file with the command line over it, and
/// the strategies this machine can carry out (the self-test runs). Tells
/// the file's warnings.
fn assemble(loaded: Loaded, args: &RunArgs) -> Result<proxy::Config> {
    let Loaded {
        mut config,
        mut warnings,
    } = loaded;
    if args.udp && !config.udp.enable {
        // What the file says about a relay that is off is not so.
        let off = meltem_config::udp_warnings(&config);
        warnings.retain(|w| !off.contains(w));
        config.udp.enable = true;
        // `--strategy` replaces the profiles these are about.
        if args.strategy.is_none() {
            warnings.extend(meltem_config::udp_warnings(&config));
        }
    }
    // Whether a profile matches the DNS server is told by the resolver,
    // for the server and strategy in effect (`--dns-upstream`, `--strategy`).
    for w in warnings.iter().filter(|w| !is_dns_route_warning(w)) {
        warn!("config: {w}");
    }
    if let Some(s) = &args.strategy {
        for w in fake_warnings(&s.ops) {
            warn!("--strategy: {w}");
        }
    }
    check_executor(&config, selftest::PROVIDED)?;
    // The deep test (it waits for a retransmission) only when a strategy
    // has an operation that depends on it.
    let mut report = selftest_state::run_for(needs(
        config
            .strategies
            .iter()
            .flat_map(|s| &s.ops)
            .chain(args.strategy.iter().flat_map(|s| &s.ops)),
    ));
    log_selftest(&report);
    for cap in &args.force_capability {
        let why = match report.failure_for(*cap) {
            Some(c) => format!("self-test {} failed: {}", c.id, c.detail),
            None if report.available().contains(cap) => "its self-test passed".to_owned(),
            None => "its self-test was not run".to_owned(),
        };
        warn!(
            "--force-capability {cap}: used whatever the self-test says ({why}); for debugging only, connections may break"
        );
    }
    report.forced.clone_from(&args.force_capability);
    settings(config, args.clone(), &report)
}

/// What is logged: `MELTEM_LOG` wins over `log.level` of the file, and
/// `--trace-plan` adds the plans to either.
fn log_filter(level: meltem_config::LogLevel, trace_plan: bool) -> EnvFilter {
    let filter =
        EnvFilter::try_from_env("MELTEM_LOG").unwrap_or_else(|_| EnvFilter::new(level.as_str()));
    let plans = format!("{}=trace", proxy::PLAN_TARGET);
    match plans.parse() {
        Ok(directive) if trace_plan => filter.add_directive(directive),
        _ => filter,
    }
}

/// Changes what is logged from then on.
type SetFilter = Arc<dyn Fn(EnvFilter) + Send + Sync>;

/// Start logging to standard error.
fn init_log(filter: EnvFilter, format: LogFormat) -> SetFilter {
    let log = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_ansi(false);
    // Fails only when the subscriber is gone.
    match format {
        LogFormat::Text => {
            let log = log.with_filter_reloading();
            let handle = log.reload_handle();
            log.init();
            Arc::new(move |f| drop(handle.reload(f)))
        }
        LogFormat::Json => {
            let log = log.json().flatten_event(true).with_filter_reloading();
            let handle = log.reload_handle();
            log.init();
            Arc::new(move |f| drop(handle.reload(f)))
        }
    }
}

/// The config crate's warning that no profile matches the `[dns]`
/// upstream: `meltem run` tells it itself, for the upstream and the
/// strategy in effect.
fn is_dns_route_warning(w: &str) -> bool {
    w.contains(": dns.upstream `")
        && w.contains("no profile matches a TLS connection to the server")
}

/// The DNS servers in effect: `--dns-upstream` (each one server
/// at one address, in order) over the file's `[dns]` upstreams,
/// `--dns-cacert` over its `cacert`.
fn dns_settings(
    file: Option<&meltem_config::Dns>,
    cli: Vec<lookup::Upstream>,
    cacerts: Vec<PathBuf>,
) -> Result<Option<proxy::Dns>> {
    let one = |label: String, addresses| proxy::DnsUpstream { label, addresses };
    let upstreams = match (cli.len(), file) {
        (0, Some(d)) => d
            .upstreams
            .iter()
            .map(|u| one(u.name.clone(), lookup::upstreams(u)))
            .collect(),
        (0, None) if !cacerts.is_empty() => {
            bail!("--dns-cacert needs --dns-upstream or a [dns] section in the config file")
        }
        (0, None) => return Ok(None),
        (n, _) if n > meltem_config::DNS_UPSTREAMS_MAX => bail!(
            "--dns-upstream is given {n} times: at most {}",
            meltem_config::DNS_UPSTREAMS_MAX
        ),
        (1, _) => vec![one("--dns-upstream".to_owned(), cli)],
        _ => {
            if let Some((_, u)) = cli.iter().enumerate().find(|&(i, u)| cli[..i].contains(u)) {
                bail!("--dns-upstream {u} is given twice");
            }
            cli.into_iter()
                .enumerate()
                .map(|(i, u)| one(format!("--dns-upstream#{}", i + 1), vec![u]))
                .collect()
        }
    };
    let cacerts = match (cacerts.is_empty(), file) {
        (false, _) => cacerts,
        (true, Some(d)) => d.cacerts.clone(),
        (true, None) => Vec::new(),
    };
    Ok(Some(proxy::Dns {
        upstreams,
        cacerts,
        fallback: file.is_some_and(|d| d.fallback),
        bogus_ips: file.map(|d| d.bogus_ips.clone()).unwrap_or_default(),
        cache: file.map_or_else(Default::default, |d| meltem_dns::cache::Limits {
            max_entries: d.cache.max_entries,
            min_ttl: d.cache.min_ttl,
            max_ttl: d.cache.max_ttl,
            negative_ttl: d.cache.negative_ttl,
        }),
    }))
}

/// `--happy-eyeballs-delay`, within the bounds of the file's key.
fn parse_connect_delay(s: &str) -> Result<Duration, String> {
    let d = meltem_config::parse_duration(s)?;
    if (Duration::from_millis(10)..=Duration::from_secs(2)).contains(&d) {
        Ok(d)
    } else {
        Err(format!("must be 10ms to 2s, got {s}"))
    }
}

/// Merge the command line over the file: an option given on the command
/// line replaces the file's value (lists are replaced, not extended).
fn settings(config: Config, args: RunArgs, report: &selftest::Report) -> Result<proxy::Config> {
    let listen = if args.listen.is_empty() {
        config.listen.addrs.clone()
    } else {
        args.listen
    };
    meltem_config::check_listen(&listen).map_err(|e| anyhow!(e))?;
    let protocols = if args.protocols.is_empty() {
        config.listen.protocols.clone()
    } else {
        args.protocols
    };
    if let Some((_, p)) = protocols
        .iter()
        .enumerate()
        .find(|&(i, p)| protocols[..i].contains(p))
    {
        bail!("--protocols lists {p} twice");
    }
    let max_connections = args
        .max_connections
        .unwrap_or(config.limits.max_connections);
    if !(1..=meltem_config::MAX_CONNECTIONS_LIMIT).contains(&max_connections) {
        bail!(
            "--max-connections must be 1 to {}",
            meltem_config::MAX_CONNECTIONS_LIMIT
        );
    }
    let max_per_source = args.max_per_source.or(config.limits.max_per_source);
    if let Some(n) = max_per_source
        && !(1..=meltem_config::MAX_CONNECTIONS_LIMIT).contains(&n)
    {
        bail!(
            "--max-per-source must be 1 to {}",
            meltem_config::MAX_CONNECTIONS_LIMIT
        );
    }
    let allow = if args.allow.is_empty() {
        config.acl.allow.clone()
    } else {
        args.allow
    };
    let dns = dns_settings(config.dns.as_ref(), args.dns_upstream, args.dns_cacert)?;

    let available = report.available();
    // `--strategy` replaces every profile, the `upstream` ones too.
    let routes = match args.strategy {
        Some(_) => Vec::new(),
        None => {
            meltem_config::check_upstream_loop(&listen, &config.upstreams)
                .map_err(|e| anyhow!(e))?;
            routes(&config)?
        }
    };
    let mut datagrams = Vec::new();
    let rules = match args.strategy {
        Some(mut s) => {
            if !config.profiles.is_empty() {
                info!("--strategy replaces the profiles of the config file");
            }
            if let Some((op, cap)) = missing_capability(&s.ops, &available) {
                bail!("strategy {}: {}", s.text, unavailable(op, cap, report));
            }
            // One for UDP datagrams leaves TCP connections without a trick.
            if let Some(fake) = udp_fake(&s.ops) {
                if !config.udp.enable {
                    bail!(
                        "strategy {} works on UDP datagrams, and the UDP relay is off (--udp)",
                        s.text
                    );
                }
                datagrams.push(proxy::DatagramRule {
                    matcher: meltem_config::Match::default(),
                    profile: None,
                    fake,
                });
                s = StrategyArg {
                    text: short_form(&[]),
                    ops: Vec::new(),
                };
            }
            // One fixed strategy: the engine does not replace it.
            vec![proxy::Rule {
                matcher: meltem_config::Match::default(),
                selected: proxy::Selected {
                    profile: None,
                    chain: vec![proxy::Entry {
                        name: s.text,
                        ops: s.ops,
                    }],
                    socket: meltem_config::SocketOptions::default(),
                    engine: false,
                },
            }]
        }
        None if config.profiles.is_empty() => bail!(
            "no strategy: pass --strategy (e.g. --strategy split@host+1, or none) \
             or define a [[profile]] in the config file"
        ),
        None => {
            datagrams = datagram_rules(&config, &available, report)?;
            rules(&config, &available, report)?
        }
    };

    Ok(proxy::Config {
        listen,
        protocols,
        rules,
        routes,
        datagrams,
        acl: DestAcl::new(config.acl.deny_private, allow),
        hosts: args.resolve.into_iter().map(|h| (h.name, h.ip)).collect(),
        max_connections,
        max_per_source,
        handshake_timeout: config.limits.handshake_timeout,
        connect_timeout: config.limits.connect_timeout,
        connect_delay: args.happy_eyeballs_delay.unwrap_or_else(|| {
            config
                .dns
                .as_ref()
                .map_or(meltem_config::HAPPY_EYEBALLS_DELAY, |d| {
                    d.happy_eyeballs_delay
                })
        }),
        ipv6: !args.no_ipv6 && config.dns.as_ref().is_none_or(|d| d.ipv6),
        names: proxy::Shown::new(if args.log_hostnames {
            Hostnames::Plain
        } else {
            config.log.log_hostnames
        }),
        outcome_log: match args.outcome_log {
            Some(p) if p.as_os_str().as_encoded_bytes().starts_with(b"~") => {
                bail!("--outcome-log: {}", meltem_config::TILDE)
            }
            Some(p) => Some(p),
            None => outcome_log_path(&config.log.outcome_log)?,
        },
        cache_file: match args.cache_file {
            // The shell did not expand it (quoted, or `--cache-file=~/x`).
            Some(p) if p.as_os_str().as_encoded_bytes().starts_with(b"~") => {
                bail!("--cache-file: {}", meltem_config::TILDE)
            }
            Some(p) => Some(p),
            None => cache_file_path(&config.engine)?,
        },
        dns,
        engine: proxy::EngineSettings::from_config(&config.engine),
        relay: relay::Limits {
            idle: config.limits.idle_timeout,
            stall: config.engine.no_response_timeout,
            ..relay::Limits::default()
        },
        udp: config.udp,
        selftest: proxy::Selftest {
            ok: !report.lost_a_capability(),
            failed: report.failed().map(|c| c.id).collect(),
            capabilities: report.available().iter().map(|c| c.name()).collect(),
        },
    })
}

/// Where `log.outcome_log` writes: `true` is `outcomes.jsonl` in the state
/// directory.
fn outcome_log_path(setting: &OutcomeLog) -> Result<Option<PathBuf>> {
    Ok(match setting {
        OutcomeLog::Off => None,
        OutcomeLog::Path(p) => Some(p.clone()),
        OutcomeLog::Default => Some(
            meltem_config::state_dir()
                .ok_or_else(|| {
                    anyhow!(
                        "log.outcome_log = true needs a state directory: set XDG_STATE_HOME or HOME, or give a file path"
                    )
                })?
                .join(meltem_config::OUTCOME_FILE),
        ),
    })
}

/// Where the cache is kept: `engine.cache_file`, or `cache.v1.json` in the
/// state directory with `engine.cache.persist = true`.
fn cache_file_path(engine: &meltem_config::Engine) -> Result<Option<PathBuf>> {
    if engine.cache_file.is_some() || !engine.cache.persist {
        return Ok(engine.cache_file.clone());
    }
    let dir = meltem_config::state_dir().ok_or_else(|| {
        anyhow!(
            "engine.cache.persist = true needs a state directory: set XDG_STATE_HOME or HOME, or give engine.cache_file"
        )
    })?;
    Ok(Some(dir.join(meltem_config::CACHE_FILE)))
}

/// Raise the soft open-file limit to the hard one (lifecycle step 1) and warn
/// when it is still too low for `max_connections`, of which `udp` may be UDP
/// relays. A failure only warns: the proxy runs with the limit it has.
fn raise_open_file_limit(max_connections: usize, udp: usize) {
    match meltem_exec_socket::raise_nofile_limit() {
        Ok(lim) => {
            if lim.after > lim.before {
                info!(
                    "open-file limit raised from {} to {}",
                    lim.before, lim.after
                );
            } else {
                debug!("open-file limit {}", lim.after);
            }
            // Per connection the client's side, the server's and, while it
            // connects, a second address tried beside the first; then the
            // listeners, the DNS connections and some headroom. A UDP relay
            // holds one more: the client's connection and three sockets.
            let needed = u64::try_from(max_connections)
                .unwrap_or(u64::MAX)
                .saturating_mul(3)
                .saturating_add(u64::try_from(udp).unwrap_or(u64::MAX))
                .saturating_add(64);
            if lim.after < needed {
                warn!(
                    "open-file limit {} is below the {needed} that max_connections = {max_connections} \
                     may need; accept() backs off when it runs out",
                    lim.after
                );
            }
        }
        Err(e) => warn!(error = %e, "cannot raise the open-file limit"),
    }
}

/// One rule per profile, with the strategies of its chain whose operations
/// the executor can run here; a strategy that needs a missing capability is
/// left out with a warning. The engine walks what is left. A profile left
/// without a strategy relays without a trick.
fn rules(
    config: &Config,
    available: &[Capability],
    report: &selftest::Report,
) -> Result<Vec<proxy::Rule>> {
    let mut rules = Vec::new();
    // An `upstream` profile has no chain: it is a route, not a rule.
    for p in config
        .profiles
        .iter()
        .filter(|p| p.upstream.is_empty() && !p.udp)
    {
        let chain = chain(config, p, available, report)?;
        if chain.is_empty() {
            warn!(
                "profile `{}`: no usable strategy; its connections are relayed without a trick",
                p.name
            );
        }
        rules.push(proxy::Rule {
            matcher: p.matcher.clone(),
            selected: proxy::Selected {
                profile: Some(p.name.clone()),
                chain,
                socket: p.socket,
                engine: true,
            },
        });
    }
    Ok(rules)
}

/// The `udp-fake` of a strategy for UDP datagrams.
fn udp_fake(ops: &[Op]) -> Option<UdpFake> {
    ops.iter().find_map(|op| match op {
        Op::UdpFake(fake) => Some(fake.clone()),
        _ => None,
    })
}

/// The profiles for UDP datagrams, in file order.
fn datagram_rules(
    config: &Config,
    available: &[Capability],
    report: &selftest::Report,
) -> Result<Vec<proxy::DatagramRule>> {
    let mut rules = Vec::new();
    for p in config.profiles.iter().filter(|p| p.udp) {
        let chain = chain(config, p, available, report)?;
        let Some(fake) = chain.first().and_then(|s| udp_fake(&s.ops)) else {
            warn!(
                "profile `{}`: no usable strategy; its datagrams are relayed without a trick",
                p.name
            );
            continue;
        };
        rules.push(proxy::DatagramRule {
            matcher: p.matcher.clone(),
            profile: Some(p.name.clone()),
            fake,
        });
    }
    Ok(rules)
}

/// The upstream proxies, with their passwords from the environment.
fn tunnels(config: &Config) -> Result<Vec<tunnel::Tunnel>> {
    let mut tunnels = Vec::new();
    for u in &config.upstreams {
        let auth = match &u.auth {
            Some(a) => {
                let var = &a.pass_env;
                let pass = std::env::var(var).map_err(|_| {
                    anyhow!(
                        "upstream `{}`: the environment variable `{var}` (auth.pass_env) is not set, or is not text",
                        u.name
                    )
                })?;
                if pass.is_empty() || pass.len() > 255 {
                    bail!(
                        "upstream `{}`: the password in the environment variable `{var}` must be 1 to 255 bytes",
                        u.name
                    );
                }
                Some(tunnel::Credentials {
                    user: a.user.clone(),
                    pass,
                })
            }
            None => None,
        };
        tunnels.push(tunnel::Tunnel {
            name: u.name.clone(),
            addr: u.addr,
            auth,
        });
    }
    Ok(tunnels)
}

/// Every profile for connections as it is asked before one is made, in file
/// order; an `upstream` profile with its proxies.
fn routes(config: &Config) -> Result<Vec<proxy::Route>> {
    let tunnels = tunnels(config)?;
    let named = |names: &[String]| {
        names
            .iter()
            .filter_map(|name| tunnels.iter().find(|t| t.name == *name).cloned())
            .collect()
    };
    Ok(config
        .profiles
        .iter()
        .filter(|p| !p.udp)
        .map(|p| proxy::Route {
            profile: p.name.clone(),
            matcher: p.matcher.clone(),
            upstream: named(&p.upstream),
            on_unsolvable: named(&p.on_unsolvable),
        })
        .collect())
}

/// The strategies of `profile`'s chain whose operations the executor can
/// run here, in order; one that needs a missing capability is left out
/// with a warning.
fn chain(
    config: &Config,
    profile: &meltem_config::Profile,
    available: &[Capability],
    report: &selftest::Report,
) -> Result<Vec<proxy::Entry>> {
    let mut chain = Vec::new();
    for name in &profile.chain {
        let s = config.strategy(name).ok_or_else(|| {
            anyhow!(
                "profile `{}`: strategy `{name}` missing (bug)",
                profile.name
            )
        })?;
        match missing_capability(&s.ops, available) {
            None => chain.push(proxy::Entry {
                name: s.name.clone(),
                ops: s.ops.clone(),
            }),
            Some((op, cap)) => warn!(
                "profile `{}`: strategy `{name}` disabled: {}",
                profile.name,
                unavailable(op, cap, report)
            ),
        }
    }
    Ok(chain)
}

/// The static capability check: refuse a file whose strategy has an
/// operation the executor can never run, whatever the self-test finds. Every
/// operation of this version passes with the socket executor.
fn check_executor(config: &Config, provided: &[Capability]) -> Result<()> {
    for s in &config.strategies {
        if let Some((op, cap)) = missing_capability(&s.ops, provided) {
            bail!(
                "strategy `{}`: `{op}` needs {cap}, which the socket executor does not provide",
                s.name
            );
        }
    }
    Ok(())
}

/// What `ops` need from the executor.
pub(crate) fn needs<'a>(ops: impl Iterator<Item = &'a Op>) -> impl Iterator<Item = &'a Capability> {
    ops.flat_map(|op| op.requires())
}

/// The plan of `ops` for the first bytes of a connection, with the random
/// parts of its fake bytes filled.
pub(crate) fn plan_for(ops: &[Op], first: &[u8]) -> Plan {
    let mut plan = compile(ops, first);
    if !plan.fake_random.is_empty() {
        use std::io::Read as _;
        let mut source = std::fs::File::open("/dev/urandom");
        plan.fill_random(|part| {
            // Without random bytes the placeholders stay: the fake is then
            // the same every time, not wrong.
            let filled = source.as_mut().map(|f| f.read_exact(part));
            if !matches!(filled, Ok(Ok(()))) {
                warn!("no random bytes for the fake payload");
            }
        });
    }
    plan
}

/// The first operation of `ops` that needs a capability outside
/// `available`, with that capability.
fn missing_capability<'a>(ops: &'a [Op], available: &[Capability]) -> Option<(&'a Op, Capability)> {
    ops.iter().find_map(|op| {
        op.requires()
            .iter()
            .find(|cap| !available.contains(cap))
            .map(|cap| (op, *cap))
    })
}

/// Why `op` cannot run: the self-test that took `cap` away, or the executor
/// not providing it at all.
fn unavailable(op: &Op, cap: Capability, report: &selftest::Report) -> String {
    match report.failure_for(cap) {
        Some(c) => format!(
            "`{op}` needs {cap}, but self-test {} ({}) failed: {}",
            c.id, c.title, c.detail
        ),
        None => format!("`{op}` needs {cap}, which the socket executor does not provide"),
    }
}

/// Log the self-test: failures that take a capability away as warnings, the
/// rest at debug level (ST10 lists system settings).
fn log_selftest(report: &selftest::Report) {
    // A deep report is only made when a strategy needs what it shows, and
    // what it shows needs ST4 and ST5.
    let deep = report.checks.iter().any(|c| c.deep);
    for c in &report.checks {
        let wanted = c.needed() || c.deep || (deep && c.capability.is_some());
        if c.status == selftest::Status::Fail && wanted {
            warn!("self-test {} failed: {}: {}", c.id, c.title, c.detail);
        } else {
            debug!("self-test {} {}: {}: {}", c.id, c.status, c.title, c.detail);
        }
    }
    let caps: Vec<&str> = report.available().iter().map(|c| c.name()).collect();
    info!(
        "self-test: {} in {} ms; capabilities {}",
        if report.lost_a_capability() {
            "some checks failed"
        } else {
            "ok"
        },
        report.elapsed.as_millis(),
        caps.join(",")
    );
}

/// `meltem selftest`: print every check; exit 1 if a capability is missing.
fn selftest(args: &SelftestArgs) -> Result<()> {
    let report = if args.deep {
        selftest_state::run_all()
    } else {
        selftest::run_basic()
    };
    if args.json {
        outln!("{}", serde_json::to_string_pretty(&selftest_json(&report))?);
        return selftest_result(&report);
    }
    for c in &report.checks {
        let note = match (c.status, c.capability) {
            (selftest::Status::Fail, None) => " (no operation of this version needs it)",
            (selftest::Status::Fail, Some(Capability::SpliceFake)) => " (only `fake` needs it)",
            (selftest::Status::Fail, Some(Capability::Md5Sig)) => {
                " (only `fake` with `md5sig` needs it)"
            }
            _ => "",
        };
        outln!(
            "{:<5} {:<4}  {}: {}{note}",
            c.id,
            c.status,
            c.title,
            c.detail
        );
    }
    let caps: Vec<&str> = report.available().iter().map(|c| c.name()).collect();
    outln!(
        "# capabilities: {} ({} ms)",
        caps.join(", "),
        report.elapsed.as_millis()
    );
    selftest_result(&report)
}

/// `meltem selftest --json`. `ok` is what the exit status says.
fn selftest_json(report: &selftest::Report) -> serde_json::Value {
    let checks: Vec<_> = report
        .checks
        .iter()
        .map(|c| {
            serde_json::json!({
                "id": c.id,
                "title": c.title,
                "status": c.status.to_string().to_ascii_lowercase(),
                "capability": c.capability.map(Capability::name),
                "deep": c.deep,
                "detail": c.detail,
            })
        })
        .collect();
    serde_json::json!({
        "ok": !report.lost_a_capability(),
        "kernel": selftest_state::kernel(),
        "elapsed_ms": u64::try_from(report.elapsed.as_millis()).unwrap_or(u64::MAX),
        "capabilities": report.available().iter().map(|c| c.name()).collect::<Vec<_>>(),
        "checks": checks,
    })
}

fn selftest_result(report: &selftest::Report) -> Result<()> {
    if report.lost_a_capability() {
        bail!("a self-test failed: strategies that need the missing capability are disabled");
    }
    Ok(())
}

fn plan(args: PlanArgs) -> Result<()> {
    if udp_fake(&args.strategy.ops).is_some() {
        bail!(
            "strategy {} works on UDP datagrams: only a TCP connection has a plan",
            args.strategy.text
        );
    }
    let input = read_input(&args.input)?;
    outln!("# strategy: {}", args.strategy.text);
    outln!("# input: {} ({} bytes)", args.input.display(), input.len());
    for w in fake_warnings(&args.strategy.ops) {
        outln!("# note: {w}");
    }
    print_plan(&args.strategy.ops, &input)
}

fn read_input(path: &Path) -> Result<Vec<u8>> {
    std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))
}

fn print_plan(ops: &[Op], input: &[u8]) -> Result<()> {
    let plan = compile(ops, input);
    plan.validate().context("compiled plan is invalid (bug)")?;
    out!("{}", plan.listing());
    Ok(())
}

fn check(args: CheckArgs) -> Result<()> {
    let path = match args.file {
        Some(p) => p,
        None => meltem_config::default_path().ok_or_else(|| {
            anyhow!("no default config path: neither XDG_CONFIG_HOME nor HOME is set")
        })?,
    };
    // Read the first message before printing anything, so a bad --hello
    // fails cleanly.
    let hello = args.hello.as_deref().map(read_input).transpose()?;
    let Loaded { config, warnings } = meltem_config::load(&path)?;
    check_executor(&config, selftest::PROVIDED)?;
    meltem_config::check_upstream_loop(&config.listen.addrs, &config.upstreams)
        .map_err(|e| anyhow!(e))?;

    for w in &warnings {
        outln!("warning: {w}");
    }
    outln!(
        "# {}: ok (schema {})",
        path.display(),
        meltem_config::SCHEMA
    );
    out!("{}", summary(&config));
    if let Some(hello) = hello {
        let tcp = |s: &&meltem_config::Strategy| udp_fake(&s.ops).is_none();
        for s in config.strategies.iter().filter(tcp) {
            outln!();
            outln!("# plan of strategy {} ({} bytes in)", s.name, hello.len());
            print_plan(&s.ops, &hello)?;
        }
    }
    Ok(())
}

/// The effective settings, one `key value` per line.
fn summary(c: &Config) -> String {
    use std::fmt::Write as _;
    let join = |items: Vec<String>| {
        if items.is_empty() {
            "-".to_owned()
        } else {
            items.join(",")
        }
    };
    let mut out = String::new();
    // Writing to a String cannot fail. A long key still gets one space.
    let mut line = |key: &str, val: String| {
        let _ = writeln!(out, "{key:<25} {val}");
    };
    line(
        "listen.addrs",
        join(c.listen.addrs.iter().map(ToString::to_string).collect()),
    );
    line(
        "listen.protocols",
        join(c.listen.protocols.iter().map(ToString::to_string).collect()),
    );
    line("acl.deny_private", c.acl.deny_private.to_string());
    line(
        "acl.allow",
        join(c.acl.allow.iter().map(ToString::to_string).collect()),
    );
    line(
        "limits.max_connections",
        c.limits.max_connections.to_string(),
    );
    line(
        "limits.max_per_source",
        c.limits
            .max_per_source
            .map_or_else(|| "-".to_owned(), |n| n.to_string()),
    );
    line(
        "limits.handshake_timeout",
        duration(c.limits.handshake_timeout),
    );
    line("limits.connect_timeout", duration(c.limits.connect_timeout));
    line("limits.idle_timeout", duration(c.limits.idle_timeout));
    line("udp.enable", c.udp.enable.to_string());
    line("udp.max_associations", c.udp.max_associations.to_string());
    line("udp.idle_timeout", duration(c.udp.idle_timeout));
    line("log.level", c.log.level.as_str().to_owned());
    line("log.format", c.log.format.as_str().to_owned());
    line("log.log_hostnames", c.log.log_hostnames.as_str().to_owned());
    line(
        "log.outcome_log",
        match &c.log.outcome_log {
            OutcomeLog::Off => "false".to_owned(),
            OutcomeLog::Default => format!("true ({})", meltem_config::OUTCOME_FILE),
            OutcomeLog::Path(p) => p.display().to_string(),
        },
    );
    let e = &c.engine;
    line("engine.first_data_wait", duration(e.first_data_wait));
    line("engine.first_data_max", e.first_data_max.to_string());
    line(
        "engine.no_response_timeout",
        duration(e.no_response_timeout),
    );
    line(
        "engine.attempt_budget",
        format!(
            "attempts={} total={}",
            e.attempts,
            duration(e.attempt_total)
        ),
    );
    line(
        "engine.cache",
        format!(
            "max_entries={} ttl_ok={} ttl_fail={} ttl_plain_ok={} ttl_tunnel={} persist={}",
            e.cache.max_entries,
            duration(e.cache.ttl_ok),
            duration(e.cache.ttl_fail),
            duration(e.cache.ttl_plain_ok),
            duration(e.cache.ttl_tunnel),
            e.cache.persist
        ),
    );
    line(
        "engine.replay_http_methods",
        join(
            e.replay_http_methods
                .iter()
                .map(|m| m.as_str().to_owned())
                .collect(),
        ),
    );
    // By size only, like the profiles' lists.
    line("engine.block_hosts", e.block_hosts.len().to_string());
    line("engine.block_marks", e.block_marks.len().to_string());
    line(
        "engine.plain_interval",
        if e.plain_interval.is_zero() {
            "0s (no limit)".to_owned()
        } else {
            duration(e.plain_interval)
        },
    );
    line(
        "engine.cache_file",
        e.cache_file
            .as_ref()
            .map_or_else(|| "-".to_owned(), |p| p.display().to_string()),
    );
    match &c.dns {
        None => line("dns.upstream", "- (the system resolver)".to_owned()),
        Some(d) => {
            // In the order they are asked, a line per address, in the form
            // `--dns-upstream` takes, to try it with `diagnose`.
            for u in &d.upstreams {
                for a in lookup::upstreams(u) {
                    let text = match a.proto {
                        meltem_config::DnsProto::Doh => format!("{} {a}", u.name),
                        meltem_config::DnsProto::Dot => {
                            format!("{} {a} (DNS over TLS, port {})", u.name, a.port)
                        }
                    };
                    line("dns.upstream", text);
                }
            }
            line(
                "dns.cacert",
                join(d.cacerts.iter().map(|p| p.display().to_string()).collect()),
            );
            line("dns.ipv6", d.ipv6.to_string());
            line("dns.happy_eyeballs_delay", duration(d.happy_eyeballs_delay));
            line(
                "dns.fallback",
                if d.fallback { "system" } else { "none" }.to_owned(),
            );
            line(
                "dns.bogus_ips",
                join(d.bogus_ips.iter().map(ToString::to_string).collect()),
            );
            line(
                "dns.cache",
                format!(
                    "max_entries {}, min_ttl {}, max_ttl {}, negative_ttl {}",
                    d.cache.max_entries,
                    duration(d.cache.min_ttl),
                    duration(d.cache.max_ttl),
                    duration(d.cache.negative_ttl)
                ),
            );
        }
    }
    for s in &c.strategies {
        line(&format!("strategy {}", s.name), short_form(&s.ops));
    }
    for u in &c.upstreams {
        let auth = match &u.auth {
            Some(a) => {
                let set = match std::env::var_os(&a.pass_env) {
                    Some(_) => "set",
                    None => "not set",
                };
                format!(" auth={} pass_env={} ({set})", a.user, a.pass_env)
            }
            None => String::new(),
        };
        line(
            &format!("upstream {}", u.name),
            format!("socks5 {}{auth}", u.addr),
        );
    }
    for p in &c.profiles {
        let m = &p.matcher;
        let ports = match &m.ports {
            None => "any".to_owned(),
            Some(ports) => join(ports.iter().map(ToString::to_string).collect()),
        };
        // Lists by size only: their entries may be private.
        let mut fields = format!("ports={ports}");
        if let Some(h) = &m.hosts {
            fields.push_str(&format!(" hostlist={}", h.len()));
        }
        if let Some(ips) = &m.ips {
            fields.push_str(&format!(" ipset={}", ips.len()));
        }
        if let Some(protos) = &m.protos {
            let names = protos.iter().map(|p| p.name().to_owned()).collect();
            fields.push_str(&format!(" proto={}", join(names)));
        }
        if let Some(r) = &m.name_regex {
            fields.push_str(&format!(" sni_regex={:?}", r.as_str()));
        }
        if let Some(ttl) = p.socket.ttl {
            fields.push_str(&format!(" default_ttl={ttl}"));
        }
        if let Some(d) = p.socket.user_timeout {
            fields.push_str(&format!(" tcp_user_timeout={}", duration(d)));
        }
        let to = match (&p.upstream[..], &p.on_unsolvable[..]) {
            ([], []) => format!("chain={}", p.chain.join(",")),
            ([], u) => format!("chain={} on_unsolvable={}", p.chain.join(","), u.join(",")),
            (u, _) => format!("upstream={}", u.join(",")),
        };
        line(&format!("profile {}", p.name), format!("{fields} {to}"));
    }
    out
}

/// A duration in the largest unit that keeps it whole, as in the file.
fn duration(d: Duration) -> String {
    meltem_config::format_duration(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_print_in_whole_units() {
        assert_eq!(duration(Duration::from_secs(10)), "10s");
        assert_eq!(duration(Duration::from_secs(300)), "5m");
        assert_eq!(duration(Duration::from_secs(7200)), "2h");
        assert_eq!(duration(Duration::from_millis(250)), "250ms");
        assert_eq!(duration(Duration::from_millis(1500)), "1500ms");
    }

    /// A self-test report in which ST3 (MSG_OOB) failed.
    fn without_oob() -> selftest::Report {
        let mut report = selftest::run_basic();
        for c in &mut report.checks {
            c.status = if c.id == "ST3" {
                selftest::Status::Fail
            } else {
                selftest::Status::Pass
            };
        }
        report
    }

    #[test]
    fn a_missing_capability_disables_the_strategy() {
        let config = meltem_config::parse(
            "schema = 1
[[strategy]]
name = \"urgent\"
ops = [ { op = \"split\", at = \"1\" }, { op = \"oob\", at = \"host+1\" } ]
[[strategy]]
name = \"plain-split\"
ops = [ { op = \"split\", at = \"host+1\" } ]
[[profile]]
name = \"web\"
match = { ports = [443] }
chain = [\"urgent\", \"plain-split\"]
[[profile]]
name = \"only-oob\"
chain = [\"urgent\"]
",
        )
        .unwrap()
        .config;
        let report = without_oob();
        let available = report.available();
        let (op, cap) = missing_capability(&config.strategies[0].ops, &available).unwrap();
        assert_eq!(op.to_string(), "oob@host+1");
        assert_eq!(cap, Capability::Oob);
        let why = unavailable(op, cap, &report);
        assert!(
            why.starts_with("`oob@host+1` needs Oob, but self-test ST3"),
            "{why}"
        );

        let rules = rules(&config, &available, &report).unwrap();
        // The rest of the chain, or no trick at all.
        let names = |r: &proxy::Rule| -> Vec<String> {
            r.selected.chain.iter().map(|e| e.name.clone()).collect()
        };
        assert_eq!(names(&rules[0]), ["plain-split"]);
        assert!(rules[1].selected.chain.is_empty());
        assert_eq!(rules[1].selected.profile.as_deref(), Some("only-oob"));
        assert!(rules.iter().all(|r| r.selected.engine));

        // With every capability the whole chain is kept.
        let all = selftest::CAPABILITIES;
        let rules = rules_for(&config, all);
        assert_eq!(names(&rules[0]), ["urgent", "plain-split"]);
        assert!(missing_capability(&config.strategies[0].ops, all).is_none());
    }

    #[test]
    fn the_static_check_refuses_what_the_executor_cannot_run() {
        let config = meltem_config::parse(
            "schema = 1
[[strategy]]
name = \"plain\"
ops = [ { op = \"split\", at = \"1\" } ]
[[strategy]]
name = \"urgent\"
ops = [ { op = \"oob\", at = \"host+1\" } ]
[[profile]]
name = \"web\"
chain = [\"plain\"]
",
        )
        .unwrap()
        .config;
        assert!(check_executor(&config, selftest::CAPABILITIES).is_ok());
        // An executor without Oob: `urgent` is refused even though no
        // profile uses it, as `meltem config check` checks every strategy.
        let without_oob: Vec<Capability> = selftest::CAPABILITIES
            .iter()
            .copied()
            .filter(|c| *c != Capability::Oob)
            .collect();
        let e = check_executor(&config, &without_oob)
            .unwrap_err()
            .to_string();
        assert_eq!(
            e,
            "strategy `urgent`: `oob@host+1` needs Oob, which the socket executor does not provide"
        );
    }

    const DNS: &str = "schema = 1
[dns]
cacert = [\"/etc/meltem/a.pem\"]
[[dns.upstream]]
name = \"home\"
url = \"https://dns.example/dns-query\"
bootstrap = [\"192.0.2.53\"]
";

    #[test]
    fn run_drops_exactly_the_config_crates_dns_route_warning() {
        // No profile matches the upstream: the crate warns, run tells it
        // itself for the upstream and strategy in effect.
        let loaded = meltem_config::parse(DNS).unwrap();
        let dns: Vec<&String> = loaded
            .warnings
            .iter()
            .filter(|w| is_dns_route_warning(w))
            .collect();
        assert_eq!(dns.len(), 1, "{:?}", loaded.warnings);
        // A profile that matches it: no such warning.
        let matched = format!(
            "{DNS}[[strategy]]\nname = \"t\"\nops = [ {{ op = \"tlsrec\", at = \"host+1\" }} ]\n\
             [[profile]]\nname = \"doh\"\nmatch = {{ hostlist = [\"dns.example\"] }}\nchain = [\"t\"]\n"
        );
        let loaded = meltem_config::parse(&matched).unwrap();
        assert!(
            !loaded.warnings.iter().any(|w| is_dns_route_warning(w)),
            "{:?}",
            loaded.warnings
        );
        // Other warnings pass.
        assert!(!is_dns_route_warning(
            "line 15: profile `echo`: only TLS and HTTP GET, HEAD and OPTIONS requests fall back along the chain"
        ));
    }

    #[test]
    fn the_command_line_replaces_the_files_dns_server_and_roots() {
        let file = meltem_config::parse(DNS).unwrap().config.dns.unwrap();
        let cli: lookup::Upstream = "https://other.example/q@10.0.2.7".parse().unwrap();
        let pem = || vec![PathBuf::from("/tmp/b.pem")];

        let shown = |d: &proxy::Dns| -> Vec<String> {
            d.upstreams
                .iter()
                .flat_map(|u| u.addresses.iter().map(|a| format!("{} {a}", u.label)))
                .collect()
        };

        let d = dns_settings(Some(&file), Vec::new(), Vec::new())
            .unwrap()
            .unwrap();
        assert_eq!(shown(&d), ["home https://dns.example/dns-query@192.0.2.53"]);
        assert_eq!(d.cacerts, [PathBuf::from("/etc/meltem/a.pem")]);

        let d = dns_settings(Some(&file), vec![cli.clone()], Vec::new())
            .unwrap()
            .unwrap();
        assert_eq!(
            d.upstreams,
            [proxy::DnsUpstream {
                label: "--dns-upstream".to_owned(),
                addresses: vec![cli.clone()]
            }]
        );
        assert_eq!(d.cacerts, [PathBuf::from("/etc/meltem/a.pem")]);

        let d = dns_settings(Some(&file), Vec::new(), pem())
            .unwrap()
            .unwrap();
        assert_eq!(d.cacerts, pem());
        let d = dns_settings(None, vec![cli.clone()], pem())
            .unwrap()
            .unwrap();
        assert_eq!(
            (&d.upstreams[0].addresses, d.cacerts),
            (&vec![cli.clone()], pem())
        );

        // Nothing to resolve with: no DNS over HTTPS, and a root alone is
        // refused rather than ignored.
        assert!(
            dns_settings(None, Vec::new(), Vec::new())
                .unwrap()
                .is_none()
        );
        let e = dns_settings(None, Vec::new(), pem())
            .unwrap_err()
            .to_string();
        assert!(e.contains("--dns-cacert needs --dns-upstream"), "{e}");
    }

    #[test]
    fn several_servers_keep_their_order() {
        // The file's upstreams, every address of one before the next.
        let file = meltem_config::parse(
            "schema = 1
[[dns.upstream]]
name = \"home\"
url = \"https://dns.example/dns-query\"
bootstrap = [\"192.0.2.53\", \"2001:db8::53\"]
[[dns.upstream]]
name = \"work\"
url = \"https://dns.work.example:8443/q\"
bootstrap = [\"198.51.100.53\"]
",
        )
        .unwrap()
        .config
        .dns
        .unwrap();
        let d = dns_settings(Some(&file), Vec::new(), Vec::new())
            .unwrap()
            .unwrap();
        let shown: Vec<String> = d
            .upstreams
            .iter()
            .flat_map(|u| u.addresses.iter().map(|a| format!("{} {a}", u.label)))
            .collect();
        assert_eq!(
            shown,
            [
                "home https://dns.example/dns-query@192.0.2.53",
                "home https://dns.example/dns-query@[2001:db8::53]",
                "work https://dns.work.example:8443/q@198.51.100.53"
            ]
        );

        // `--dns-upstream` given more than once: one upstream each, by its
        // place; they replace the file's.
        let cli: Vec<lookup::Upstream> = ["10.0.2.99", "10.0.2.7"]
            .iter()
            .map(|ip| {
                format!("https://dns.example/dns-query@{ip}")
                    .parse()
                    .unwrap()
            })
            .collect();
        let d = dns_settings(Some(&file), cli.clone(), Vec::new())
            .unwrap()
            .unwrap();
        let labels: Vec<&str> = d.upstreams.iter().map(|u| u.label.as_str()).collect();
        assert_eq!(labels, ["--dns-upstream#1", "--dns-upstream#2"]);
        assert_eq!(d.upstreams[1].addresses, [cli[1].clone()]);
        // At most four; none twice.
        let five = vec![cli[0].clone(); 5];
        let e = dns_settings(None, five, Vec::new())
            .unwrap_err()
            .to_string();
        assert_eq!(e, "--dns-upstream is given 5 times: at most 4");
        let twice = vec![cli[0].clone(), cli[1].clone(), cli[0].clone()];
        let e = dns_settings(None, twice, Vec::new())
            .unwrap_err()
            .to_string();
        assert_eq!(
            e,
            "--dns-upstream https://dns.example/dns-query@10.0.2.99 is given twice"
        );
    }

    #[test]
    fn a_profile_acts_on_tcp_or_on_datagrams() {
        // Neither profile has a `match`: only the transport tells them apart.
        let config = meltem_config::parse(
            r#"schema = 1
[udp]
enable = true
[[strategy]]
name = "fakes"
ops = [{ op = "udp-fake" }]
[[strategy]]
name = "plain"
ops = []
[[profile]]
name = "datagrams"
chain = ["fakes"]
[[profile]]
name = "connections"
chain = ["plain"]
"#,
        )
        .unwrap()
        .config;
        let all = [Capability::PerSendTtl];
        let tcp = rules_for(&config, &all);
        let tcp: Vec<_> = tcp.iter().map(|r| r.selected.profile.as_deref()).collect();
        assert_eq!(tcp, [Some("connections")]);
        let udp = datagram_rules(&config, &all, &without_oob()).unwrap();
        let udp: Vec<_> = udp.iter().map(|r| r.profile.as_deref()).collect();
        assert_eq!(udp, [Some("datagrams")]);
        // Without a TTL of its own a fake would reach the server.
        let udp = datagram_rules(&config, &[], &without_oob()).unwrap();
        assert!(udp.is_empty());
    }

    fn rules_for(config: &Config, available: &[Capability]) -> Vec<proxy::Rule> {
        rules(config, available, &without_oob()).unwrap()
    }
}
