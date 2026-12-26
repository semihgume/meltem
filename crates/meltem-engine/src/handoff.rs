//! The tunnel records. Once the classifier calls a target unsolvable and its
//! profile names an upstream for that, the target is written here: later
//! connections to it go to the upstream at once, with nothing resolved or
//! tried. A record lasts `ttl`; after that the direct path is tried again.
//!
//! The key is what the client asked for: the name (lower case) or the
//! address as text, and the port. With a cache file the records are kept
//! in it across restarts ([`crate::persist`]).

use std::collections::HashMap;
use std::time::{Duration, Instant, SystemTime};

/// Where the connections to a target go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handoff {
    /// The profile whose `on_unsolvable` names the upstreams.
    pub profile: String,
}

/// One record as the cache file holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedHandoff {
    pub host: String,
    pub port: u16,
    pub profile: String,
    /// When the record ends, by the wall clock.
    pub expires: SystemTime,
}

/// The tunnel records, for at most `max` targets (the record that ends
/// first is dropped first).
#[derive(Debug)]
pub struct Handoffs {
    ttl: Duration,
    max: usize,
    records: HashMap<(String, u16), (Handoff, Instant)>,
    /// Counts the writes, so that a saver knows whether there is something
    /// new.
    changes: u64,
}

impl Handoffs {
    pub fn new(ttl: Duration, max: usize) -> Self {
        Handoffs {
            ttl,
            max: max.max(1),
            records: HashMap::new(),
            changes: 0,
        }
    }

    /// Forget every record; how many there were. Counted as a write.
    pub fn clear(&mut self) -> usize {
        let n = self.records.len();
        self.records.clear();
        self.changes += 1;
        n
    }

    /// The number of writes so far.
    pub fn changes(&self) -> u64 {
        self.changes
    }

    /// The records that hold at `now`, the one that ends last first.
    /// `wall_now` is the same moment by the wall clock.
    pub fn snapshot(&self, now: Instant, wall_now: SystemTime) -> Vec<SavedHandoff> {
        let mut saved: Vec<SavedHandoff> = self
            .records
            .iter()
            .filter(|(_, (_, until))| *until > now)
            .filter_map(|((host, port), (h, until))| {
                Some(SavedHandoff {
                    host: host.clone(),
                    port: *port,
                    profile: h.profile.clone(),
                    expires: wall_now.checked_add(until.saturating_duration_since(now))?,
                })
            })
            .collect();
        saved.sort_by(|a, b| (b.expires, &a.host, a.port).cmp(&(a.expires, &b.host, b.port)));
        saved
    }

    /// Take the records of a file back; a record never lasts longer than a
    /// new one would. Not counted as a change.
    pub fn restore(&mut self, saved: &[SavedHandoff], wall_now: SystemTime, now: Instant) {
        for s in saved.iter().take(self.max) {
            let left = s.expires.duration_since(wall_now).unwrap_or_default();
            let left = left.min(self.ttl);
            if left.is_zero() {
                continue;
            }
            let handoff = Handoff {
                profile: s.profile.clone(),
            };
            let key = (s.host.to_ascii_lowercase(), s.port);
            self.records
                .insert(key, (handoff, now.checked_add(left).unwrap_or(now)));
        }
    }

    /// The number of targets held (ended records included until dropped).
    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Write (or renew) the record of (host, port).
    pub fn put(&mut self, host: &str, port: u16, handoff: Handoff, now: Instant) {
        let key = (host.to_ascii_lowercase(), port);
        if !self.records.contains_key(&key) && self.records.len() >= self.max {
            self.records.retain(|_, (_, until)| *until > now);
            if self.records.len() >= self.max {
                let first = self
                    .records
                    .iter()
                    .min_by_key(|(_, (_, until))| *until)
                    .map(|(k, _)| k.clone());
                if let Some(k) = first {
                    self.records.remove(&k);
                }
            }
        }
        self.changes = self.changes.wrapping_add(1);
        // A time too far to add to: the record ends now.
        let until = now.checked_add(self.ttl).unwrap_or(now);
        self.records.insert(key, (handoff, until));
    }

    /// The record of (host, port), if one holds.
    pub fn get(&mut self, host: &str, port: u16, now: Instant) -> Option<&Handoff> {
        let key = (host.to_ascii_lowercase(), port);
        if self
            .records
            .get(&key)
            .is_some_and(|(_, until)| *until <= now)
        {
            self.records.remove(&key);
        }
        self.records.get(&key).map(|(h, _)| h)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to(profile: &str) -> Handoff {
        Handoff {
            profile: profile.to_owned(),
        }
    }

    const HOUR: Duration = Duration::from_secs(3600);

    #[test]
    fn a_record_holds_for_its_time_and_for_its_port() {
        let t0 = Instant::now();
        let mut h = Handoffs::new(6 * HOUR, 10);
        assert!(h.is_empty());
        h.put("Blocked.Example", 443, to("tunnel"), t0);
        assert_eq!(h.get("blocked.example", 443, t0), Some(&to("tunnel")));
        assert_eq!(
            h.get("BLOCKED.example", 443, t0 + 5 * HOUR),
            Some(&to("tunnel"))
        );
        assert_eq!(h.get("blocked.example", 80, t0), None);
        assert_eq!(h.get("other.example", 443, t0), None);
        assert_eq!(h.get("blocked.example", 443, t0 + 6 * HOUR), None);
        assert!(h.is_empty());
    }

    #[test]
    fn writing_again_renews_and_replaces() {
        let t0 = Instant::now();
        let mut h = Handoffs::new(6 * HOUR, 10);
        h.put("a.example", 443, to("one"), t0);
        h.put("a.example", 443, to("two"), t0 + 4 * HOUR);
        assert_eq!(h.len(), 1);
        assert_eq!(h.get("a.example", 443, t0 + 9 * HOUR), Some(&to("two")));
        assert_eq!(h.get("a.example", 443, t0 + 10 * HOUR), None);
    }

    #[test]
    fn a_full_table_drops_ended_records_then_the_one_that_ends_first() {
        let t0 = Instant::now();
        let mut h = Handoffs::new(6 * HOUR, 2);
        h.put("a.example", 443, to("t"), t0);
        h.put("b.example", 443, to("t"), t0 + HOUR);
        h.put("c.example", 443, to("t"), t0 + 2 * HOUR);
        assert_eq!(h.len(), 2);
        assert_eq!(h.get("a.example", 443, t0 + 2 * HOUR), None);
        assert!(h.get("b.example", 443, t0 + 2 * HOUR).is_some());
        // Both ended: the new record is alone.
        h.put("d.example", 443, to("t"), t0 + 9 * HOUR);
        assert_eq!(h.len(), 1);
    }

    #[test]
    fn records_survive_a_restart_for_the_time_they_had_left() {
        let (t0, w0) = (Instant::now(), SystemTime::UNIX_EPOCH + 1_000_000 * HOUR);
        let mut h = Handoffs::new(6 * HOUR, 10);
        assert_eq!(h.changes(), 0);
        h.put("a.example", 443, to("web"), t0);
        h.put("b.example", 443, to("web"), t0 + 2 * HOUR);
        assert_eq!(h.changes(), 2);
        // a ended; b has 4 hours left.
        let (t1, w1) = (t0 + 7 * HOUR, w0 + 7 * HOUR);
        let saved = h.snapshot(t1, w1);
        assert_eq!(saved.len(), 1);
        assert_eq!((saved[0].host.as_str(), saved[0].port), ("b.example", 443));
        assert_eq!(saved[0].expires, w1 + HOUR);

        let t2 = Instant::now();
        let mut back = Handoffs::new(6 * HOUR, 10);
        back.restore(&saved, w1 + HOUR / 2, t2);
        assert_eq!(back.changes(), 0);
        assert_eq!(back.get("B.example", 443, t2), Some(&to("web")));
        assert_eq!(back.get("b.example", 443, t2 + HOUR / 2), None);
        // Never longer than a record of its own, and no ended one.
        let mut short = Handoffs::new(HOUR / 4, 10);
        short.restore(&saved, w1, t2);
        assert_eq!(short.get("b.example", 443, t2 + HOUR / 4), None);
        let mut late = Handoffs::new(6 * HOUR, 10);
        late.restore(&saved, w1 + 2 * HOUR, t2);
        assert!(late.is_empty());
    }
}
