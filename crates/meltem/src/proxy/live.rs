//! What of the proxy outlives its configuration, and the change to another one
//! while it runs (`SIGHUP`).
//!
//! The configuration and everything that depends on it (the result cache,
//! the tunnel records, the DNS resolver) form a [`Current`]. A reload
//! builds a new one beside the old and swaps it in whole; a connection
//! keeps the one it started with to its end. An error leaves the old one in
//! place.

use std::fs::File;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::SystemTime;

use anyhow::{Context, Result};
use meltem_engine::{Cache, Classifier, Handoffs, PlainLimit, Streaks};
use tokio::sync::Semaphore;
use tokio::time::Instant;
use tracing::{debug, info, warn};

use super::resolver::Resolver;
use super::status::Stats;
use super::{Config, PerSource, Shared, Shown, UPSTREAM_STREAK, configured_ops};
use crate::outcome::OutcomeLog;

/// Reads the configuration again, as it was read at the start: the file
/// with the command line over it. The second part is called once the new
/// configuration is in use.
pub type Reload = Arc<dyn Fn() -> Result<(Config, Box<dyn FnOnce() + Send>)> + Send + Sync>;

/// State that lives as long as the process.
pub(super) struct Process {
    /// `max_connections`.
    pub limit: Arc<Semaphore>,
    /// `max_per_source`, if set.
    pub per_source: Option<Arc<PerSource>>,
    pub ids: AtomicU64,
    /// UDP relays being served.
    pub udp_open: AtomicUsize,
    /// The "desync cannot solve" classifier, in memory: what it knows of
    /// the addresses holds under any configuration.
    pub classifier: Mutex<Classifier>,
    /// The destinations that failed in a row through each upstream, and
    /// which ones are down.
    pub streaks: Mutex<Streaks>,
    /// The JSON lines outcome log, if on.
    pub outcomes: Option<OutcomeLog>,
    /// The warning about clients that send addresses was given.
    pub told_of_addresses: AtomicBool,
    pub started: Instant,
    /// For `meltem ctl stats`.
    stats: Mutex<Stats>,
}

impl Process {
    pub fn new(config: &Config, outcomes: Option<OutcomeLog>) -> Process {
        Process {
            limit: Arc::new(Semaphore::new(config.max_connections)),
            per_source: config.max_per_source.map(|n| Arc::new(PerSource::new(n))),
            ids: AtomicU64::new(1),
            udp_open: AtomicUsize::new(0),
            classifier: Mutex::new(Classifier::new(
                config.engine.cache_entries,
                config.engine.classify,
            )),
            streaks: Mutex::new(Streaks::new(
                UPSTREAM_STREAK,
                config.engine.classify.evidence,
            )),
            outcomes,
            told_of_addresses: AtomicBool::new(false),
            started: Instant::now(),
            stats: Mutex::new(Stats::default()),
        }
    }

    /// The counts, also if a holder panicked.
    pub fn stats(&self) -> MutexGuard<'_, Stats> {
        self.stats.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A configuration in use, with the state that depends on it.
#[derive(Clone)]
pub(super) struct Current {
    pub config: Arc<Config>,
    pub shared: Arc<Shared>,
    /// When the configuration was read, and how many came before it.
    pub read_at: SystemTime,
    pub reloads: u64,
}

impl Current {
    /// `cache` and `handoffs`: empty, or filled from the cache file.
    pub fn new(
        config: Config,
        process: Arc<Process>,
        cache: Cache,
        handoffs: Handoffs,
    ) -> Result<Current> {
        // Its trust roots are read now: a missing file is an error here.
        let resolver = match &config.dns {
            Some(dns) => Some(Resolver::new(dns, &config)?),
            None => None,
        };
        Ok(Current {
            shared: Arc::new(Shared {
                process,
                cache: Mutex::new(cache),
                plain_limit: Mutex::new(PlainLimit::new(
                    config.engine.plain_interval,
                    config.engine.cache_entries,
                )),
                handoffs: Mutex::new(handoffs),
                resolver,
            }),
            config: Arc::new(config),
            read_at: SystemTime::now(),
            reloads: 0,
        })
    }

    /// What follows this one with `config`: the strategies that worked are
    /// kept where the new configuration has the same strategy under the
    /// same name, the tunnel records where their profile still has an
    /// upstream for them.
    fn after(&self, config: Config) -> Result<Current> {
        let (wall, mono) = (SystemTime::now(), Instant::now().into_std());
        let old = configured_ops(&self.config);
        let new = configured_ops(&config);
        let saved = self.shared.cache().snapshot(mono, wall, |name| {
            old.get(name)
                .filter(|ops| new.get(name) == Some(ops))
                .cloned()
        });
        let mut cache = Cache::new(config.engine.cache_entries, config.engine.ttls);
        cache.restore(&saved, wall, mono);
        let mut tunnels = self.shared.handoffs().snapshot(mono, wall);
        tunnels.retain(|t| config.on_unsolvable(&t.profile).is_some());
        let mut handoffs = Handoffs::new(config.engine.ttl_tunnel, config.engine.cache_entries);
        handoffs.restore(&tunnels, wall, mono);
        debug!(
            strategies = saved.len(),
            tunnels = tunnels.len(),
            "config: kept what was learned"
        );
        let process = Arc::clone(&self.shared.process);
        Ok(Current {
            reloads: self.reloads + 1,
            ..Current::new(config, process, cache, handoffs)?
        })
    }
}

/// The configuration in use, for whoever takes the next connection.
pub(super) struct Live(RwLock<Current>);

impl Live {
    pub fn new(current: Current) -> Live {
        Live(RwLock::new(current))
    }

    /// The one in use now, also if a holder panicked.
    pub fn get(&self) -> Current {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn set(&self, next: Current) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = next;
    }

    /// Read the configuration again and put it in use. Returns the settings
    /// that changed and stay as they were until a restart.
    pub async fn reload(&self, reload: &Reload) -> Result<Vec<&'static str>> {
        let old = self.get();
        let again = Arc::clone(reload);
        // Files, trust roots, perhaps a self-test: not on the runtime's
        // thread.
        let (next, fixed, done) = tokio::task::spawn_blocking(move || {
            let (mut config, done) = again()?;
            let fixed = keep(&old.config, &mut config);
            anyhow::Ok((old.after(config)?, fixed, done))
        })
        .await
        .context("the reload failed")??;
        let what = next.config.describe();
        self.set(next);
        done();
        info!("config: reloaded, for new connections: {what}");
        if !fixed.is_empty() {
            warn!(
                "config: changed, but only a restart applies it: {}",
                fixed.join(", ")
            );
        }
        Ok(fixed)
    }
}

/// Keep what cannot change while the proxy runs: the values of `old` go to
/// `new`. Returns the names of those that differed.
fn keep(old: &Config, new: &mut Config) -> Vec<&'static str> {
    fn one<T: Clone + PartialEq>(
        name: &'static str,
        old: &T,
        new: &mut T,
        differed: &mut Vec<&'static str>,
    ) {
        if old != new {
            differed.push(name);
            new.clone_from(old);
        }
    }
    let mut d = Vec::new();
    one("listen.addrs", &old.listen, &mut new.listen, &mut d);
    one(
        "limits.max_connections",
        &old.max_connections,
        &mut new.max_connections,
        &mut d,
    );
    one(
        "limits.max_per_source",
        &old.max_per_source,
        &mut new.max_per_source,
        &mut d,
    );
    one(
        "log.outcome_log",
        &old.outcome_log,
        &mut new.outcome_log,
        &mut d,
    );
    one(
        "engine.cache_file",
        &old.cache_file,
        &mut new.cache_file,
        &mut d,
    );
    // The hashes of one run stay comparable.
    if let (Shown::Hashed(key), Shown::Hashed(fresh)) = (&old.names, &mut new.names) {
        fresh.clone_from(key);
    }
    d
}

/// Whether the process had a controlling terminal, to tell a `SIGHUP` that
/// asks for a reload from the one of a terminal that is closed: that one
/// ends the proxy, as it ends any program started there. One started with
/// `nohup` runs on.
pub(super) struct Terminal {
    ends_with: bool,
}

impl Terminal {
    /// Before the process has a handler for `SIGHUP`.
    pub fn new() -> Terminal {
        let ignored = std::fs::read_to_string("/proc/self/status")
            .is_ok_and(|status| ignores_hangup(&status));
        Terminal {
            ends_with: !ignored && Self::there(),
        }
    }

    fn there() -> bool {
        File::open("/dev/tty").is_ok()
    }

    pub fn is_gone(&self) -> bool {
        self.ends_with && !Self::there()
    }
}

/// Whether `/proc/PID/status` lists `SIGHUP` (signal 1, the lowest bit of
/// the mask) as ignored.
fn ignores_hangup(status: &str) -> bool {
    status
        .lines()
        .find_map(|l| l.strip_prefix("SigIgn:"))
        .and_then(|mask| u64::from_str_radix(mask.trim(), 16).ok())
        .is_some_and(|mask| mask & 1 != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nohup_is_seen_in_the_ignored_signals() {
        let status = |mask: &str| format!("Name:\tx\nSigBlk:\t0000000000000001\nSigIgn:\t{mask}\n");
        assert!(ignores_hangup(&status("0000000000000001")));
        assert!(ignores_hangup(&status("0000000000001007")));
        assert!(!ignores_hangup(&status("0000000000001000")));
        assert!(!ignores_hangup("Name:\tx\n"));
    }
}
