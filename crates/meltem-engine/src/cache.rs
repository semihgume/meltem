//! The result cache: what worked and what broke, per (name, IP, port), with
//! expiry and a bound on the number of targets.
//!
//! What is learned for a named target is also learned for the unnamed one
//! on the same (IP, port): a connection without a name (an IP request
//! without SNI or Host) takes that as its hint. A named connection reads
//! only its own entry: on a shared IP (a CDN) one site's verdict must not
//! pass to another name.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::time::{Duration, Instant, SystemTime};

use crate::PlainState;
use crate::attempts::Learned;
use crate::persist::Saved;

/// A target. `name` is the SNI or Host name, or the name the client asked
/// for; `None` when no name is known.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Key {
    pub name: Option<String>,
    pub ip: IpAddr,
    pub port: u16,
}

/// How long each kind of entry lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ttls {
    /// A strategy that worked.
    pub working: Duration,
    /// A strategy that broke the target, and a blocked plain state.
    pub failure: Duration,
    /// An open plain state: short, so a network change is noticed.
    pub plain_open: Duration,
}

impl Default for Ttls {
    fn default() -> Self {
        Ttls {
            working: Duration::from_secs(6 * 3600),
            failure: Duration::from_secs(30 * 60),
            plain_open: Duration::from_secs(15 * 60),
        }
    }
}

/// How often a target worked and failed, while its entry lives. Nothing
/// depends on them yet; they are saved with the working strategy
/// ([`crate::persist`]) and logged at debug level.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    /// Connections that met the success criterion.
    pub successes: u64,
    /// Attempts that ended with a censor's sign (a reset, silence, a block
    /// page).
    pub failures: u64,
}

/// What the cache knows about a target, as indexes into one profile's
/// chain.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hint {
    /// The chain entry that last worked.
    pub working: Option<usize>,
    /// Chain entries that broke the target.
    pub incompatible: Vec<usize>,
    /// Chain entries whose last connection froze after the handshake.
    pub frozen: Vec<usize>,
    pub plain: PlainState,
}

#[derive(Debug, Default)]
struct Entry {
    /// Strategy name and expiry.
    working: Option<(String, Instant)>,
    incompatible: Vec<(String, Instant)>,
    /// As `incompatible`: names and expiry.
    frozen: Vec<(String, Instant)>,
    plain: Option<(PlainState, Instant)>,
    counts: Counts,
    /// Until when the counts alone keep the entry: as long as a failure
    /// from the last count. With any other fact the entry lives anyway.
    counted: Option<Instant>,
    /// Position in the LRU order.
    tick: u64,
}

impl Entry {
    fn expire(&mut self, now: Instant) {
        if self
            .working
            .as_ref()
            .is_some_and(|(_, until)| *until <= now)
        {
            self.working = None;
        }
        self.incompatible.retain(|(_, until)| *until > now);
        self.frozen.retain(|(_, until)| *until > now);
        if self.plain.is_some_and(|(_, until)| until <= now) {
            self.plain = None;
        }
        if self.counted.is_some_and(|until| until <= now) && self.has_no_facts() {
            self.counted = None;
            self.counts = Counts::default();
        }
    }

    fn has_no_facts(&self) -> bool {
        self.working.is_none()
            && self.incompatible.is_empty()
            && self.frozen.is_empty()
            && self.plain.is_none()
    }

    fn is_empty(&self) -> bool {
        self.has_no_facts() && self.counted.is_none()
    }
}

/// The unnamed key on the same (IP, port), if `key` has a name.
fn unnamed(key: &Key) -> Option<Key> {
    key.name.as_ref().map(|_| Key {
        name: None,
        ..key.clone()
    })
}

/// The result cache. Strategies are stored by name, so an entry outlives a
/// change of the chain's order.
#[derive(Debug)]
pub struct Cache {
    entries: HashMap<Key, Entry>,
    /// tick → key, oldest first.
    order: BTreeMap<u64, Key>,
    tick: u64,
    max: usize,
    ttls: Ttls,
    /// Writes so far: a saver compares it with the count it last saved.
    changes: u64,
}

impl Cache {
    /// A cache of at most `max` targets (at least one).
    pub fn new(max: usize, ttls: Ttls) -> Self {
        Cache {
            entries: HashMap::new(),
            order: BTreeMap::new(),
            tick: 0,
            max: max.max(1),
            ttls,
            changes: 0,
        }
    }

    /// How many writes the cache has taken: it differs from an earlier
    /// reading when something may have changed.
    pub fn changes(&self) -> u64 {
        self.changes
    }

    /// The working strategies to save, newest first, at most as many as
    /// the cache holds. `ops_of` gives the short form of a configured
    /// strategy's operations by name; a strategy it does not know is left
    /// out. Expiry times are moved from `mono_now` to `wall_now`. Does not
    /// touch the LRU order.
    pub fn snapshot(
        &self,
        mono_now: Instant,
        wall_now: SystemTime,
        ops_of: impl Fn(&str) -> Option<String>,
    ) -> Vec<Saved> {
        let mut saved = Vec::new();
        for key in self.order.values().rev() {
            let Some(entry) = self.entries.get(key) else {
                continue;
            };
            let Some((name, until)) = &entry.working else {
                continue;
            };
            if *until <= mono_now {
                continue;
            }
            let Some(ops) = ops_of(name) else {
                continue;
            };
            saved.push(Saved {
                key: key.clone(),
                strategy: name.clone(),
                ops,
                expires: wall_now + (*until - mono_now),
                counts: entry.counts,
            });
            if saved.len() == self.max {
                break;
            }
        }
        saved
    }

    /// Put back what [`Cache::snapshot`] saved (newest first): each key as
    /// it is, with no unnamed copy, its strategy until the same wall-clock
    /// time (moved from `wall_now` to `mono_now`) and its counts. Entries
    /// past the cache's size are left out, then the oldest. Not counted as
    /// a change.
    pub fn restore(&mut self, saved: &[Saved], wall_now: SystemTime, mono_now: Instant) {
        for s in saved.iter().take(self.max).rev() {
            let Some(until) = s
                .expires
                .duration_since(wall_now)
                .ok()
                .filter(|left| !left.is_zero())
                .and_then(|left| mono_now.checked_add(left))
            else {
                continue;
            };
            self.touch(s.key.clone());
            if let Some(entry) = self.entries.get_mut(&s.key) {
                entry.working = Some((s.strategy.clone(), until));
                entry.counts = s.counts;
                // The counts go when the strategy does.
                entry.counted = Some(until);
            }
        }
        self.trim();
    }

    /// Forget everything; how many targets had a strategy that worked.
    /// Counted as a change.
    pub fn clear(&mut self) -> usize {
        let working = self.entries.values().filter(|e| e.working.is_some());
        let n = working.count();
        self.entries.clear();
        self.order.clear();
        self.changes += 1;
        n
    }

    /// The number of targets held.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// What is known about `key` for a chain of strategies named `names`.
    /// Expired parts are dropped.
    pub fn hint(&mut self, key: &Key, names: &[&str], now: Instant) -> Hint {
        let Some(entry) = self.entries.get_mut(key) else {
            return Hint::default();
        };
        entry.expire(now);
        if entry.is_empty() {
            let tick = entry.tick;
            self.entries.remove(key);
            self.order.remove(&tick);
            return Hint::default();
        }
        let index = |name: &str| names.iter().position(|n| *n == name);
        let indexes =
            |marks: &[(String, Instant)]| marks.iter().filter_map(|(n, _)| index(n)).collect();
        let hint = Hint {
            working: entry.working.as_ref().and_then(|(n, _)| index(n)),
            incompatible: indexes(&entry.incompatible),
            frozen: indexes(&entry.frozen),
            plain: entry.plain.map_or(PlainState::Unknown, |(p, _)| p),
        };
        self.touch(key.clone());
        hint
    }

    /// Write what a connection learned; `names` is its chain.
    pub fn learn(&mut self, key: &Key, names: &[&str], learned: &Learned, now: Instant) {
        if *learned == Learned::default() {
            return;
        }
        self.each(key, |c, k| c.learn_one(k, names, learned, now));
    }

    fn learn_one(&mut self, key: Key, names: &[&str], learned: &Learned, now: Instant) {
        let ttls = self.ttls;
        let entry = self.entry(key);
        entry.expire(now);
        if let Some(p) = learned.plain {
            entry.plain = match p {
                PlainState::Unknown => None,
                PlainState::Open => Some((p, now + ttls.plain_open)),
                PlainState::Blocked => Some((p, now + ttls.failure)),
            };
        }
        for (from, to) in [
            (&learned.incompatible, &mut entry.incompatible),
            (&learned.frozen, &mut entry.frozen),
        ] {
            for name in from.iter().filter_map(|&i| names.get(i)) {
                to.retain(|(n, _)| n != name);
                to.push(((*name).to_owned(), now + ttls.failure));
                if entry.working.as_ref().is_some_and(|(n, _)| n == name) {
                    entry.working = None;
                }
            }
        }
    }

    /// Record that a connection to `key` worked, with the strategy named
    /// `working` (`None`: plain sending): called only once the success
    /// criterion is met.
    pub fn success(&mut self, key: &Key, working: Option<&str>, now: Instant) {
        self.each(key, |c, k| {
            let until = now + c.ttls.working;
            let counted = now + c.ttls.failure;
            let entry = c.entry(k);
            entry.expire(now);
            if let Some(name) = working {
                entry.incompatible.retain(|(n, _)| n != name);
                entry.frozen.retain(|(n, _)| n != name);
                entry.working = Some((name.to_owned(), until));
            }
            entry.counts.successes = entry.counts.successes.saturating_add(1);
            entry.counted = Some(counted);
        });
    }

    /// Count an attempt to `key` that ended with a censor's sign.
    pub fn failure(&mut self, key: &Key, now: Instant) {
        self.each(key, |c, k| {
            let counted = now + c.ttls.failure;
            let entry = c.entry(k);
            entry.expire(now);
            entry.counts.failures = entry.counts.failures.saturating_add(1);
            entry.counted = Some(counted);
        });
    }

    /// The counts of `key`'s entry (zero if there is none). Does not touch
    /// the LRU order.
    pub fn counts(&self, key: &Key) -> Counts {
        self.entries.get(key).map(|e| e.counts).unwrap_or_default()
    }

    /// Apply `write` to the unnamed key of `key`'s (IP, port), then to
    /// `key`: the named entry is written last, so it is the most recent.
    /// Only then is the cache brought back to its bound: the first write
    /// cannot push out the second's entry.
    fn each(&mut self, key: &Key, mut write: impl FnMut(&mut Self, Key)) {
        if let Some(k) = unnamed(key) {
            write(self, k);
        }
        write(self, key.clone());
        self.changes = self.changes.wrapping_add(1);
        self.trim();
    }

    /// Drop the least recently used targets down to the bound.
    fn trim(&mut self) {
        while self.entries.len() > self.max {
            let Some((_, oldest)) = self.order.pop_first() else {
                break;
            };
            self.entries.remove(&oldest);
        }
    }

    /// The entry of `key`, created if missing, as the most recent one.
    /// The caller ([`Cache::each`]) keeps the bound.
    fn entry(&mut self, key: Key) -> &mut Entry {
        self.touch(key.clone());
        self.entries.entry(key).or_default()
    }

    /// Make `key` the most recently used, creating its entry if missing.
    fn touch(&mut self, key: Key) {
        self.tick += 1;
        let tick = self.tick;
        let entry = self.entries.entry(key.clone()).or_default();
        self.order.remove(&entry.tick);
        entry.tick = tick;
        self.order.insert(tick, key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAMES: &[&str] = &["plain", "split", "tlsrec"];

    fn key(name: &str) -> Key {
        Key {
            name: Some(name.to_owned()),
            ip: IpAddr::from([10, 0, 2, 2]),
            port: 443,
        }
    }

    fn unnamed_key() -> Key {
        Key {
            name: None,
            ..key("a")
        }
    }

    fn cache() -> Cache {
        Cache::new(100, Ttls::default())
    }

    #[test]
    fn a_working_strategy_is_remembered_until_it_expires() {
        let mut c = cache();
        let t = Instant::now();
        assert_eq!(c.hint(&key("a"), NAMES, t), Hint::default());
        c.success(&key("a"), Some("split"), t);
        assert_eq!(c.hint(&key("a"), NAMES, t).working, Some(1));
        let ttl = Ttls::default().working;
        assert_eq!(
            c.hint(&key("a"), NAMES, t + ttl - Duration::from_secs(1))
                .working,
            Some(1)
        );
        assert_eq!(c.hint(&key("a"), NAMES, t + ttl), Hint::default());
        assert_eq!(c.hint(&unnamed_key(), NAMES, t + ttl), Hint::default());
        // The expired entries are gone, not just hidden.
        assert!(c.is_empty());
    }

    #[test]
    fn names_ips_and_ports_are_separate_targets() {
        let mut c = cache();
        let t = Instant::now();
        c.success(&key("a"), Some("split"), t);
        assert_eq!(c.hint(&key("b"), NAMES, t), Hint::default());
        let other_ip = Key {
            ip: IpAddr::from([10, 0, 2, 3]),
            ..key("a")
        };
        assert_eq!(c.hint(&other_ip, NAMES, t), Hint::default());
        let other_port = Key {
            port: 80,
            ..key("a")
        };
        assert_eq!(c.hint(&other_port, NAMES, t), Hint::default());
    }

    /// The `(-, IP, port)` hint: what a named target learns, the unnamed one
    /// on its (IP, port) learns too, with the same lifetimes.
    #[test]
    fn a_connection_without_a_name_takes_the_hint_of_its_ip_and_port() {
        let mut c = cache();
        let t = Instant::now();
        let ttls = Ttls::default();
        c.success(&key("a"), Some("split"), t);
        c.learn(
            &key("a"),
            NAMES,
            &Learned {
                plain: Some(PlainState::Blocked),
                incompatible: vec![2],
                ..Learned::default()
            },
            t,
        );
        assert_eq!(c.len(), 2);
        let want = Hint {
            working: Some(1),
            incompatible: vec![2],
            plain: PlainState::Blocked,
            ..Hint::default()
        };
        assert_eq!(c.hint(&unnamed_key(), NAMES, t), want);
        // The failures expire with the named entry's.
        let h = c.hint(&unnamed_key(), NAMES, t + ttls.failure);
        assert_eq!((h.working, h.plain), (Some(1), PlainState::Unknown));
        assert!(h.incompatible.is_empty());
        // The latest name wins.
        c.success(&key("b"), Some("tlsrec"), t + ttls.failure);
        assert_eq!(
            c.hint(&unnamed_key(), NAMES, t + ttls.failure).working,
            Some(2)
        );
        // What an unnamed connection learns stays with it: no name takes
        // it, and no other name takes another's.
        let mut c = cache();
        c.success(&unnamed_key(), Some("split"), t);
        assert_eq!(c.len(), 1);
        assert_eq!(c.hint(&key("a"), NAMES, t), Hint::default());
        c.success(&key("b"), Some("tlsrec"), t);
        assert_eq!(c.hint(&key("a"), NAMES, t), Hint::default());
    }

    #[test]
    fn the_named_entry_is_written_last() {
        // Room for one: the named entry stays, not its unnamed copy, and
        // writing the copy does not push out what the entry held.
        let mut c = Cache::new(1, Ttls::default());
        let t = Instant::now();
        c.success(&key("a"), Some("split"), t);
        let learned = Learned {
            plain: Some(PlainState::Blocked),
            incompatible: Vec::new(),
            ..Learned::default()
        };
        c.learn(&key("a"), NAMES, &learned, t);
        assert_eq!(c.len(), 1);
        let h = c.hint(&key("a"), NAMES, t);
        assert_eq!((h.working, h.plain), (Some(1), PlainState::Blocked));
    }

    #[test]
    fn successes_and_failures_are_counted_per_entry() {
        let mut c = cache();
        let t = Instant::now();
        c.failure(&key("a"), t);
        c.failure(&key("a"), t);
        c.success(&key("a"), Some("split"), t);
        // A plain success counts too.
        c.success(&key("a"), None, t);
        let want = Counts {
            successes: 2,
            failures: 2,
        };
        assert_eq!(c.counts(&key("a")), want);
        assert_eq!(c.counts(&unnamed_key()), want);
        assert_eq!(c.counts(&key("b")), Counts::default());
        // A plain success writes no working strategy, and keeps it.
        assert_eq!(c.hint(&key("a"), NAMES, t).working, Some(1));
        // The counts live as long as the entry's facts.
        let late = t + Ttls::default().working - Duration::from_secs(1);
        assert_eq!(c.hint(&key("a"), NAMES, late).working, Some(1));
        assert_eq!(c.counts(&key("a")), want);
    }

    #[test]
    fn counts_alone_keep_an_entry_as_long_as_a_failure() {
        let mut c = cache();
        let t = Instant::now();
        let ttl = Ttls::default().failure;
        c.failure(&key("a"), t);
        assert_eq!(c.hint(&key("a"), NAMES, t), Hint::default());
        assert_eq!(c.counts(&key("a")).failures, 1);
        // Renewed by the next count.
        c.failure(&key("a"), t + ttl - Duration::from_secs(1));
        c.hint(&key("a"), NAMES, t + ttl);
        assert_eq!(c.counts(&key("a")).failures, 2);
        let gone = t + ttl - Duration::from_secs(1) + ttl;
        c.hint(&key("a"), NAMES, gone);
        c.hint(&unnamed_key(), NAMES, gone);
        assert!(c.is_empty());
    }

    #[test]
    fn learned_facts_have_their_own_lifetimes() {
        let mut c = cache();
        let t = Instant::now();
        let ttls = Ttls::default();
        c.success(&key("a"), Some("tlsrec"), t);
        c.learn(
            &key("a"),
            NAMES,
            &Learned {
                plain: Some(PlainState::Open),
                incompatible: vec![2],
                ..Learned::default()
            },
            t,
        );
        let h = c.hint(&key("a"), NAMES, t);
        // Incompatible replaces working for the same strategy.
        assert_eq!(h.working, None);
        assert_eq!(h.incompatible, [2]);
        assert_eq!(h.plain, PlainState::Open);
        // "Plain open" expires first (15 min), then the failure (30 min).
        let h = c.hint(&key("a"), NAMES, t + ttls.plain_open);
        assert_eq!((h.plain, h.incompatible.len()), (PlainState::Unknown, 1));
        assert_eq!(c.hint(&key("a"), NAMES, t + ttls.failure), Hint::default());
        // A blocked plain state lives as long as a failure.
        c.learn(
            &key("b"),
            NAMES,
            &Learned {
                plain: Some(PlainState::Blocked),
                incompatible: Vec::new(),
                ..Learned::default()
            },
            t,
        );
        let late = t + ttls.plain_open;
        assert_eq!(c.hint(&key("b"), NAMES, late).plain, PlainState::Blocked);
    }

    #[test]
    fn a_strategy_that_works_again_is_no_longer_incompatible() {
        let mut c = cache();
        let t = Instant::now();
        let learned = Learned {
            plain: None,
            incompatible: vec![1],
            ..Learned::default()
        };
        c.learn(&key("a"), NAMES, &learned, t);
        c.success(&key("a"), Some("split"), t);
        let h = c.hint(&key("a"), NAMES, t);
        assert_eq!((h.working, h.incompatible.len()), (Some(1), 0));
    }

    #[test]
    fn hints_follow_names_not_positions() {
        let mut c = cache();
        let t = Instant::now();
        c.success(&key("a"), Some("split"), t);
        // The chain was reordered; a strategy no longer in it is not hinted.
        assert_eq!(c.hint(&key("a"), &["split", "plain"], t).working, Some(0));
        assert_eq!(c.hint(&key("a"), &["tlsrec"], t).working, None);
    }

    #[test]
    fn the_least_recently_used_target_goes_first() {
        // Unnamed targets on three ports: no copies to count.
        let at = |port| Key {
            port,
            ..unnamed_key()
        };
        let mut c = Cache::new(2, Ttls::default());
        let t = Instant::now();
        c.success(&at(1), Some("split"), t);
        c.success(&at(2), Some("split"), t);
        // Reading 1 refreshes it; 3 pushes out 2.
        assert_eq!(c.hint(&at(1), NAMES, t).working, Some(1));
        c.success(&at(3), Some("split"), t);
        assert_eq!(c.len(), 2);
        assert_eq!(c.hint(&at(2), NAMES, t), Hint::default());
        assert_eq!(c.hint(&at(1), NAMES, t).working, Some(1));
        assert_eq!(c.hint(&at(3), NAMES, t).working, Some(1));
    }

    #[test]
    fn unnamed_copies_count_as_entries() {
        let mut c = Cache::new(3, Ttls::default());
        let t = Instant::now();
        // a and its copy, then b, which refreshes the copy: a goes first.
        c.success(&key("a"), Some("split"), t);
        c.success(&key("b"), Some("split"), t);
        assert_eq!(c.len(), 3);
        c.success(&key("c"), Some("split"), t);
        assert_eq!(c.len(), 3);
        assert_eq!(c.hint(&key("a"), NAMES, t), Hint::default());
        assert_eq!(c.hint(&unnamed_key(), NAMES, t).working, Some(1));
    }

    #[test]
    fn nothing_learned_writes_nothing() {
        let mut c = cache();
        c.learn(&key("a"), NAMES, &Learned::default(), Instant::now());
        assert!(c.is_empty());
    }

    #[test]
    fn a_frozen_strategy_is_marked_until_it_works_or_the_mark_expires() {
        let mut c = cache();
        let t = Instant::now();
        let ttls = Ttls::default();
        let froze = Learned {
            frozen: vec![1],
            ..Learned::default()
        };
        c.success(&key("a"), Some("split"), t);
        c.learn(&key("a"), NAMES, &froze, t);
        let h = c.hint(&key("a"), NAMES, t);
        assert_eq!((h.working, &h.frozen[..]), (None, &[1][..]));
        assert_eq!((h.incompatible.len(), h.plain), (0, PlainState::Unknown));
        // The mark alone keeps the entry, as long as a failure.
        let last = t + ttls.failure - Duration::from_secs(1);
        assert_eq!(c.hint(&key("a"), NAMES, last).frozen, [1]);
        assert_eq!(c.hint(&key("a"), NAMES, t + ttls.failure), Hint::default());
        // The same strategy works later: the mark goes.
        c.learn(&key("a"), NAMES, &froze, t);
        c.success(&key("a"), Some("split"), t);
        let h = c.hint(&key("a"), NAMES, t);
        assert_eq!((h.working, h.frozen.len()), (Some(1), 0));
    }
}
