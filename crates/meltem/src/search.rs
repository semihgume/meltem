//! `meltem search`: the lightest strategy that opens the target, each
//! candidate fetched on fresh connections until it passed `--tries` times.
//! Plain sending comes first (level 0), then the presets of meltem-strategy,
//! lightest first. The order and the waits are meltem-engine's [`Search`];
//! this module runs the probes. Nothing is written to disk: the winner is
//! printed as a configuration snippet.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use anyhow::Result;
use clap::Args;
use meltem_engine::Event;
use meltem_engine::diagnose::{SUCCESS_BYTES, reached};
use meltem_engine::search::{Found, Search, Settings, Step};
use meltem_strategy::{Candidate, DEFAULT_FAKE_TTL, candidates, has_auto_ttl, level};
use serde::Serialize;
use tokio::time::sleep;

use crate::diagnose::{
    Dns, DnsServer, Setup, TargetArgs, Tcp, Text, fetch_text, ms, proto_name, runtime,
};
use crate::distance;

#[derive(Debug, Args)]
pub struct SearchArgs {
    #[command(flatten)]
    pub target: TargetArgs,

    /// Passing tries a strategy needs, each on a fresh connection.
    #[arg(long, default_value_t = 3, value_parser = clap::value_parser!(u32).range(1..=10))]
    pub tries: u32,

    /// Give up after this long in all.
    #[arg(long, value_name = "DURATION", value_parser = meltem_config::parse_duration, default_value = "10m")]
    pub max_time: Duration,
}

#[derive(Debug, Serialize)]
struct Report {
    name: String,
    port: u16,
    proto: &'static str,
    address: Option<String>,
    /// The addresses of the name and where they came from, as in the report
    /// of `diagnose`.
    dns: Dns,
    tcp: Vec<Tcp>,
    /// `winner`, `nothing`, `no_tcp` (no connection from the start to the
    /// end of `--residual-max`), `blocked_at_start`, `blocked` or `time_up`.
    result: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    winner: Option<Winner>,
    /// How long a block found at the start lasted before the first try.
    #[serde(skip_serializing_if = "Option::is_none")]
    start_secs: Option<u64>,
    /// The longest residual block seen after a failed try.
    #[serde(skip_serializing_if = "Option::is_none")]
    residual_secs: Option<u64>,
    /// The hop distance to the target, measured before the first try with
    /// `ttl=auto`; `null` when it could not be found.
    #[serde(skip_serializing_if = "Option::is_none")]
    distance: Option<Option<u8>>,
    probes: Vec<Probe>,
    #[serde(skip_serializing_if = "Option::is_none")]
    snippet: Option<String>,
}

#[derive(Debug, Serialize)]
struct Winner {
    name: &'static str,
    /// The short form (`none` for plain sending).
    strategy: String,
    level: u8,
}

/// One probe, in order.
#[derive(Debug, Serialize)]
struct Probe {
    /// Milliseconds from the start of the search to the probe's start.
    t_ms: u64,
    /// `control` or `try`.
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    strategy: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    try_no: Option<u32>,
    result: String,
    /// For a try: it works; for a control: it reached the server.
    ok: bool,
    ms: u64,
}

/// Run the search; exits with status 1 when no candidate won (developer
/// decision, 2026-12-18), so a script can tell.
pub fn search(args: SearchArgs) -> Result<()> {
    let (mut setup, config, selftest) = Setup::load(&args.target)?;
    let asked = setup.dns_server(&args.target, &config, &selftest)?;
    let report = runtime()?.block_on(run(&mut setup, &args, &asked))?;
    if args.target.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    }
    if report.winner.is_none() {
        use std::io::Write as _;
        let _ = std::io::stdout().flush();
        std::process::exit(1);
    }
    Ok(())
}

fn short(ops: &[meltem_strategy::Op]) -> String {
    if ops.is_empty() {
        return "none".to_owned();
    }
    ops.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

async fn run(setup: &mut Setup, args: &SearchArgs, asked: &DnsServer) -> Result<Report> {
    // Without a TCP connection the search still starts: its first step, the
    // harmless-name probe, waits for a block left from earlier.
    let (connected, tcp) = setup.address(&args.target.resolve, asked).await?;
    let mut text = Text::new(!args.target.json);
    text.line(
        "target",
        format!(
            "{}:{} {} ({})",
            setup.target.name,
            setup.target.port,
            proto_name(setup.target.proto),
            setup.target.ip
        ),
    );
    text.line("dns", setup.dns_text.clone());
    let mut report = Report {
        name: setup.target.name.clone(),
        port: setup.target.port,
        proto: proto_name(setup.target.proto),
        address: connected.then(|| setup.target.ip.to_string()),
        dns: setup.dns.clone(),
        tcp,
        result: "",
        winner: None,
        start_secs: None,
        residual_secs: None,
        distance: None,
        probes: Vec::new(),
        snippet: None,
    };
    let mut list = vec![Candidate {
        name: "plain",
        ops: Vec::new(),
    }];
    list.extend(candidates(setup.kind(), &setup.available));
    let settings = Settings {
        tries: args.tries,
        gap: setup.gap,
        recheck: setup.recheck,
        residual_max: setup.residual_max,
        max_time: args.max_time,
    };
    let t0 = Instant::now();
    let mut search = Search::new(list.len(), settings, t0);
    // A block at the start: when the first control failed, and the last
    // control's event.
    let mut start_block: Option<Instant> = None;
    let mut tried = false;
    let mut last_control = None;
    let found = loop {
        match search.next(Instant::now()) {
            Step::Wait(d) => sleep(d).await,
            Step::Done(found) => break found,
            Step::Control => {
                let started = Instant::now();
                let e = setup.control().await?;
                let ok = reached(e);
                last_control = Some(e);
                text.line("control", format!("{}: {e}", setup.control));
                if !tried {
                    match (ok, start_block) {
                        (false, None) => {
                            start_block = Some(started);
                            text.line(
                                "wait",
                                format!(
                                    "blocked before any try; rechecking every {} for up to {}",
                                    meltem_config::format_duration(setup.recheck),
                                    meltem_config::format_duration(setup.residual_max)
                                ),
                            );
                        }
                        (true, Some(since)) => {
                            let d = started - since;
                            report.start_secs = Some(d.as_secs());
                            report.address = Some(setup.target.ip.to_string());
                            text.line(
                                "start",
                                format!(
                                    "blocked for about {} s at the start, then open: a residual block left from earlier",
                                    d.as_secs()
                                ),
                            );
                        }
                        _ => {}
                    }
                }
                report.probes.push(Probe {
                    t_ms: ms(started - t0),
                    kind: "control",
                    strategy: None,
                    try_no: None,
                    result: e.to_string(),
                    ok,
                    ms: ms(started.elapsed()),
                });
                search.controlled(ok, Instant::now());
            }
            Step::Try { index, try_no } => {
                tried = true;
                let c = &list[index];
                // The hop distance for `ttl=auto`, once, while the address
                // is open: a try with a guessed TTL would tell nothing.
                if report.distance.is_none() && has_auto_ttl(&c.ops) {
                    let server = SocketAddr::new(setup.target.ip, setup.target.port);
                    let distance = distance::measure_and_store(server).await;
                    text.line(
                        "hops",
                        match distance {
                            Some(d) => format!("{} (ttl=auto is {})", d.hops, d.fake_ttl),
                            None => format!("unknown (ttl=auto is {DEFAULT_FAKE_TTL})"),
                        },
                    );
                    report.distance = Some(distance.map(|d| d.hops));
                }
                let started = Instant::now();
                let fetch = setup
                    .client
                    .fetch(&setup.target, &c.ops, &setup.limits, SUCCESS_BYTES)
                    .await?;
                let ok = fetch.works();
                text.line(
                    "try",
                    format!(
                        "{} ({}) {try_no}/{}: {}",
                        c.name,
                        short(&c.ops),
                        args.tries,
                        fetch_text(&fetch)
                    ),
                );
                report.probes.push(Probe {
                    t_ms: ms(started - t0),
                    kind: "try",
                    strategy: Some(c.name),
                    try_no: Some(try_no),
                    result: fetch_text(&fetch),
                    ok,
                    ms: ms(started.elapsed()),
                });
                search.tried(ok, Instant::now());
            }
        }
    };

    report.residual_secs = search.residual().map(|d| d.as_secs());
    if let Some(d) = search.residual() {
        text.line(
            "residual",
            format!(
                "the address stayed blocked for about {} s after a failed try",
                d.as_secs()
            ),
        );
    }
    match found {
        Found::Winner(i) => {
            let c = &list[i];
            report.result = "winner";
            report.winner = Some(Winner {
                name: c.name,
                strategy: short(&c.ops),
                level: level(&c.ops),
            });
            if c.ops.is_empty() {
                text.line(
                    "result",
                    "plain sending works: no strategy needed".to_owned(),
                );
            } else {
                text.line(
                    "result",
                    format!(
                        "{} (level {}): {}, passed {} of {} tries",
                        c.name,
                        level(&c.ops),
                        short(&c.ops),
                        args.tries,
                        args.tries
                    ),
                );
                let snippet = meltem_config::search_snippet(
                    c.name,
                    &c.ops,
                    &setup.target.name,
                    setup.target.port,
                );
                text.raw("\n# For the configuration file:\n");
                text.raw(&snippet);
                report.snippet = Some(snippet);
            }
        }
        Found::Nothing => {
            report.result = "nothing";
            text.line(
                "result",
                format!("none of the {} candidates opens the target", list.len()),
            );
        }
        Found::Blocked { at_start, waited } => {
            report.result = match (at_start, last_control) {
                (true, Some(Event::ConnectError)) => "no_tcp",
                (true, _) => "blocked_at_start",
                _ => "blocked",
            };
            text.line(
                "result",
                if at_start && last_control == Some(Event::ConnectError) {
                    format!(
                        "no TCP connection for {} s: an IP-level block, the server is down, or a residual block longer than that; no trick helps an IP-level block",
                        waited.as_secs()
                    )
                } else if at_start {
                    format!(
                        "{} does not get through either (for {} s): an IP-level block, a residual block longer than that, or a server that refuses that name (give --control-name a name it serves); no trick helps an IP-level block",
                        setup.control,
                        waited.as_secs()
                    )
                } else {
                    format!(
                        "the address stayed blocked for {} s after a failed try; try again later or give a longer --residual-max",
                        waited.as_secs()
                    )
                },
            );
        }
        Found::TimeUp => {
            report.result = "time_up";
            text.line("result", "--max-time ran out".to_owned());
        }
    }
    Ok(report)
}
