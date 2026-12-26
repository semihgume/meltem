//! What the proxy counts, and its answers to `meltem ctl` ([`crate::ctl`]).

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime};

use serde_json::{Value, json};
use tokio::time::Instant;

use super::Record;
use super::live::{Current, Live};
use super::resolver::Resolution;
use crate::outcome;

/// Counts since the process started. The keys are few: names from the
/// configuration and kinds of events, never a site's.
#[derive(Debug, Default)]
pub(super) struct Stats {
    /// Connections being served.
    pub open: usize,
    ends: Ends,
    up: u64,
    down: u64,
    /// Per strategy, what its attempts ended with. Without the engine
    /// (`--strategy`, a profile of another protocol) nothing judges them:
    /// `unjudged`.
    strategies: BTreeMap<String, BTreeMap<String, u64>>,
    decisions: BTreeMap<&'static str, u64>,
    classes: BTreeMap<String, u64>,
    /// How the names were resolved, with encrypted DNS.
    names: BTreeMap<String, u64>,
    servers: BTreeMap<String, Server>,
    upstreams: BTreeMap<String, Ends>,
    udp: Datagrams,
}

/// What the UDP relays that ended had relayed.
#[derive(Debug, Default)]
struct Datagrams {
    relays: u64,
    up: u64,
    down: u64,
    fakes: u64,
    dropped: BTreeMap<&'static str, u64>,
}

#[derive(Debug, Default)]
struct Ends {
    ok: u64,
    failed: u64,
}

impl Ends {
    fn add(&mut self, ok: bool) {
        *(if ok { &mut self.ok } else { &mut self.failed }) += 1;
    }
}

/// The lookups of one DNS server (at one of its addresses).
#[derive(Debug, Default)]
struct Server {
    lookups: u64,
    failed: u64,
    took: Duration,
}

impl Stats {
    /// A connection ended.
    pub fn connection(&mut self, rec: &Record) {
        let ok = rec.outcome == "ok";
        self.ends.add(ok);
        self.up += rec.up;
        self.down += rec.down;
        let mut attempt = |strategy: &str, result: &str| {
            let of = self.strategies.entry(strategy.to_owned()).or_default();
            *of.entry(result.to_owned()).or_default() += 1;
        };
        match (&rec.attempts, &rec.strategy) {
            (Some(attempts), _) => {
                for a in attempts {
                    attempt(&a.strategy, &a.result);
                }
            }
            (None, Some(strategy)) => attempt(strategy, "unjudged"),
            (None, None) => {}
        }
        if let Some(d) = rec.decision {
            *self.decisions.entry(d).or_default() += 1;
        }
        if let Some(c) = rec.class {
            *self.classes.entry(c.name().to_owned()).or_default() += 1;
        }
        if let Some(dns) = &rec.dns {
            self.name(dns);
        }
        if let Some(u) = &rec.upstream {
            self.upstreams.entry(u.clone()).or_default().add(ok);
        }
        if let Some(u) = &rec.udp {
            self.udp.relays += 1;
            self.udp.up += u.datagrams_up;
            self.udp.down += u.datagrams_down;
            self.udp.fakes += u.fakes;
            for (why, n) in &u.dropped {
                *self.udp.dropped.entry(why).or_default() += n;
            }
        }
    }

    /// A name was resolved, with encrypted DNS on.
    pub fn name(&mut self, dns: &Resolution) {
        *self.names.entry(dns.to_string()).or_default() += 1;
    }

    /// A DNS server was asked. `answered`: also with "no such name".
    pub fn lookup(&mut self, server: &str, answered: bool, took: Duration) {
        let s = self.servers.entry(server.to_owned()).or_default();
        s.lookups += 1;
        s.failed += u64::from(!answered);
        s.took += took;
    }

    fn json(&self) -> Value {
        let ends = |e: &Ends| json!({"ok": e.ok, "failed": e.failed});
        let servers: serde_json::Map<String, Value> = self
            .servers
            .iter()
            .map(|(name, s)| {
                let average = s.took.as_millis() / u128::from(s.lookups.max(1));
                let average = u64::try_from(average).unwrap_or(u64::MAX);
                (
                    name.clone(),
                    json!({"lookups": s.lookups, "failed": s.failed, "average_ms": average}),
                )
            })
            .collect();
        let upstreams: serde_json::Map<String, Value> = self
            .upstreams
            .iter()
            .map(|(name, e)| (name.clone(), ends(e)))
            .collect();
        json!({
            "connections": {"ok": self.ends.ok, "failed": self.ends.failed, "open": self.open},
            "bytes": {"up": self.up, "down": self.down},
            "strategies": self.strategies,
            "decisions": self.decisions,
            "classes": self.classes,
            "names": self.names,
            "dns": servers,
            "upstreams": upstreams,
            "udp": {
                "relays": self.udp.relays,
                "datagrams": {"up": self.udp.up, "down": self.udp.down, "fakes": self.udp.fakes},
                "dropped": self.udp.dropped,
            },
        })
    }
}

/// The answer to a request of `meltem ctl`.
pub(super) fn answer(live: &Live, listen: &[String], request: &str) -> Value {
    let now = live.get();
    match request {
        "status" => status(&now, listen),
        "stats" => {
            let mut v = now.shared.process.stats().json();
            v["uptime_s"] = json!(now.shared.process.started.elapsed().as_secs());
            v
        }
        "cache ls" => learned(&now),
        "cache flush" => {
            let shared = &now.shared;
            json!({"flushed": {
                "strategies": shared.cache().clear(),
                "tunnels": shared.handoffs().clear(),
                "verdicts": shared.classifier().clear(),
                "dns_answers": shared.resolver.as_ref().map_or(0, |r| r.clear()),
            }})
        }
        _ => json!({"error": "unknown request (known: status, stats, cache ls, cache flush)"}),
    }
}

/// A server or an upstream by its name, with the seconds it is still set
/// aside for.
fn named(name: &str, aside: Option<Duration>) -> Value {
    match aside {
        Some(left) => json!({"name": name, "set_aside_s": left.as_secs().max(1)}),
        None => json!({"name": name}),
    }
}

fn status(now: &Current, listen: &[String]) -> Value {
    let (config, shared) = (&now.config, &now.shared);
    let process = &shared.process;
    let mut names: Vec<&str> = Vec::new();
    for t in config
        .routes
        .iter()
        .flat_map(|r| r.upstream.iter().chain(&r.on_unsolvable))
    {
        if !names.contains(&t.name.as_str()) {
            names.push(&t.name);
        }
    }
    let at = Instant::now().into_std();
    let streaks = shared.streaks();
    let upstreams: Vec<Value> = names
        .iter()
        .map(|name| named(name, streaks.set_aside(name, at)))
        .collect();
    drop(streaks);
    let profiles: Vec<&str> = config
        .rules
        .iter()
        .filter_map(|r| r.selected.profile.as_deref())
        .chain(config.datagrams.iter().filter_map(|r| r.profile.as_deref()))
        .collect();
    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "pid": std::process::id(),
        "uptime_s": process.started.elapsed().as_secs(),
        "config": {"read_at": outcome::utc(now.read_at), "reloads": now.reloads},
        "listen": listen,
        "protocols": config.protocols.iter().map(|p| p.name()).collect::<Vec<_>>(),
        "connections": {"open": process.stats().open, "max": config.max_connections},
        "udp": {
            "enabled": config.udp.enable,
            "open": process.udp_open.load(Ordering::Relaxed),
            "max": config.udp.max_associations,
        },
        "profiles": profiles,
        "dns": shared.resolver.as_ref().map(|r| r.servers()).unwrap_or_default()
            .iter().map(|(name, aside)| named(name, *aside)).collect::<Vec<_>>(),
        "upstreams": upstreams,
        "learned": {
            "strategies": shared.cache().snapshot(at, SystemTime::now(), |_| Some(String::new())).len(),
            "tunnels": shared.handoffs().len(),
            "dns_answers": shared.resolver.as_ref().map_or(0, |r| r.kept()),
        },
        "selftest": {
            "ok": config.selftest.ok,
            "failed": config.selftest.failed,
            "capabilities": config.selftest.capabilities,
        },
    })
}

/// The strategies that worked and the tunnel records, with their names:
/// the answer goes to the user alone.
fn learned(now: &Current) -> Value {
    let (at, wall) = (Instant::now().into_std(), SystemTime::now());
    let left = |t: SystemTime| t.duration_since(wall).unwrap_or_default().as_secs();
    let strategies: Vec<Value> = now
        .shared
        .cache()
        .snapshot(at, wall, |_| Some(String::new()))
        .iter()
        .map(|s| {
            json!({
                "name": s.key.name,
                "ip": s.key.ip.to_string(),
                "port": s.key.port,
                "strategy": s.strategy,
                "expires_in_s": left(s.expires),
                "successes": s.counts.successes,
                "failures": s.counts.failures,
            })
        })
        .collect();
    let tunnels: Vec<Value> = now
        .shared
        .handoffs()
        .snapshot(at, wall)
        .iter()
        .map(|t| {
            json!({
                "host": t.host,
                "port": t.port,
                "profile": t.profile,
                "expires_in_s": left(t.expires),
            })
        })
        .collect();
    json!({"strategies": strategies, "tunnels": tunnels})
}
