//! The answer cache of the proxy's DNS-over-HTTPS lookups: what a lookup
//! found for a name, kept for a while so that the next connection to the same
//! site does not pay for two more TLS connections.
//!
//! Only answers are stored. A failed lookup (a timeout, a reset, a bad
//! response) has no API here on purpose: a passing network fault is not
//! remembered as if the name were gone. (The proxy's resolver remembers a
//! failure for some seconds by itself.)
//!
//! Like the result cache of the engine, this one never reads the clock: the
//! caller passes the time in as an [`Instant`]. Entries live for the TTL of the
//! answer, clamped to [[`MIN_TTL`], [`MAX_TTL`]] so that a zero TTL does not
//! turn every connection into a lookup and a huge one does not outlive a
//! network change; "no such name" and "no address" live for [`NEGATIVE_TTL`].

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// A positive answer lives at least this long.
pub const MIN_TTL: Duration = Duration::from_secs(60);
/// A positive answer lives at most this long.
pub const MAX_TTL: Duration = Duration::from_secs(24 * 3600);
/// An answer with no address lives this long, whatever TTL the server gave.
pub const NEGATIVE_TTL: Duration = Duration::from_secs(5 * 60);
/// How many names the cache holds unless told otherwise.
pub const DEFAULT_MAX_ENTRIES: usize = 4096;

/// How much the cache holds and for how long; the default is the constants
/// above.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// At most this many names (a 0 counts as 1).
    pub max_entries: usize,
    /// A positive answer lives at least this long.
    pub min_ttl: Duration,
    /// A positive answer lives at most this long (at least `min_ttl`).
    pub max_ttl: Duration,
    /// An answer with no address lives this long.
    pub negative_ttl: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_entries: DEFAULT_MAX_ENTRIES,
            min_ttl: MIN_TTL,
            max_ttl: MAX_TTL,
            negative_ttl: NEGATIVE_TTL,
        }
    }
}

/// What a lookup found for a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cached {
    /// At least one address, in the order to try.
    Addresses(Vec<IpAddr>),
    /// The server says the name does not exist, or has no address.
    NoAddress,
}

#[derive(Debug)]
struct Entry {
    found: Cached,
    expires: Instant,
    /// Position in the use order: the cache's counter at the last hit or put.
    used: u64,
}

/// The answer cache, keyed by the name in lower case without a trailing dot.
///
/// Eviction scans every entry (O(n)). At [`DEFAULT_MAX_ENTRIES`] that is
/// cheap next to the two TLS connections a lookup costs, and it needs no
/// linked list or second index.
#[derive(Debug)]
pub struct Cache {
    entries: HashMap<String, Entry>,
    counter: u64,
    limits: Limits,
}

/// The key of a name: ASCII lower case, one trailing dot dropped. Two
/// names with the same key are one name to the cache (and to the proxy's
/// lookups in flight).
pub fn normalise(name: &str) -> String {
    name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase()
}

impl Cache {
    /// A cache of at most `max_entries` names (a 0 counts as 1).
    pub fn new(max_entries: usize) -> Cache {
        Cache::with_limits(Limits {
            max_entries,
            ..Limits::default()
        })
    }

    /// A cache that holds what `limits` say.
    pub fn with_limits(limits: Limits) -> Cache {
        Cache {
            entries: HashMap::new(),
            counter: 0,
            limits: Limits {
                max_entries: limits.max_entries.max(1),
                max_ttl: limits.max_ttl.max(limits.min_ttl),
                ..limits
            },
        }
    }

    /// Forget every answer; how many there were.
    pub fn clear(&mut self) -> usize {
        let n = self.entries.len();
        self.entries.clear();
        n
    }

    fn next_use(&mut self) -> u64 {
        self.counter = self.counter.wrapping_add(1);
        self.counter
    }

    /// The entry for `name` if it has not expired at `now`; an expired entry
    /// is removed. A hit marks the entry as recently used.
    pub fn get(&mut self, name: &str, now: Instant) -> Option<Cached> {
        let key = normalise(name);
        if self.entries.get(&key)?.expires <= now {
            self.entries.remove(&key);
            return None;
        }
        let used = self.next_use();
        let entry = self.entries.get_mut(&key)?;
        entry.used = used;
        Some(entry.found.clone())
    }

    /// Store what a lookup found. `ttl` is the smallest TTL of the records
    /// used, in seconds (`None` when the answer had none). An empty address
    /// list is stored as [`Cached::NoAddress`].
    pub fn put(&mut self, name: &str, found: Cached, ttl: Option<u32>, now: Instant) {
        let found = match found {
            Cached::Addresses(list) if list.is_empty() => Cached::NoAddress,
            other => other,
        };
        let life = match found {
            Cached::NoAddress => self.limits.negative_ttl,
            Cached::Addresses(_) => ttl
                .map_or(self.limits.min_ttl, |s| Duration::from_secs(u64::from(s)))
                .clamp(self.limits.min_ttl, self.limits.max_ttl),
        };
        // Past the end of what an Instant can hold, the entry is already
        // expired rather than a panic.
        let expires = now.checked_add(life).unwrap_or(now);
        let key = normalise(name);
        if !self.entries.contains_key(&key) && self.entries.len() >= self.limits.max_entries {
            self.entries.retain(|_, e| e.expires > now);
            if self.entries.len() >= self.limits.max_entries {
                let oldest = self
                    .entries
                    .iter()
                    .min_by_key(|(_, e)| e.used)
                    .map(|(k, _)| k.clone());
                if let Some(oldest) = oldest {
                    self.entries.remove(&oldest);
                }
            }
        }
        let used = self.next_use();
        self.entries.insert(
            key,
            Entry {
                found,
                expires,
                used,
            },
        );
    }

    /// How many names are held, expired ones not yet removed included.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no name is held.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl Default for Cache {
    fn default() -> Cache {
        Cache::new(DEFAULT_MAX_ENTRIES)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn addr(n: u8) -> Cached {
        Cached::Addresses(vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, n))])
    }

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    #[test]
    fn names_match_without_case_and_one_trailing_dot() {
        let t = Instant::now();
        let mut c = Cache::new(8);
        c.put("Example.COM.", addr(1), Some(300), t);
        assert_eq!(c.get("example.com", t), Some(addr(1)));
        assert_eq!(c.get("EXAMPLE.com.", t), Some(addr(1)));
        c.put("example.com", addr(2), Some(300), t);
        assert_eq!(c.len(), 1);
        assert!(c.entries.contains_key("example.com"));
    }

    #[test]
    fn addresses_live_for_the_ttl_clamped() {
        let t = Instant::now();
        let mut c = Cache::new(8);
        c.put("mid", addr(1), Some(300), t);
        c.put("low", addr(1), Some(1), t);
        c.put("zero", addr(1), Some(0), t);
        c.put("none", addr(1), None, t);
        c.put("high", addr(1), Some(u32::MAX), t);
        assert!(c.get("mid", t + secs(299)).is_some());
        assert!(c.get("mid", t + secs(300)).is_none());
        for name in ["low", "zero", "none"] {
            assert!(c.get(name, t + secs(59)).is_some(), "{name}");
            assert!(c.get(name, t + secs(60)).is_none(), "{name}");
        }
        assert!(c.get("high", t + MAX_TTL - secs(1)).is_some());
        assert!(c.get("high", t + MAX_TTL).is_none());
    }

    #[test]
    fn an_empty_address_list_is_stored_as_no_address() {
        let t = Instant::now();
        let mut c = Cache::new(8);
        c.put("a", Cached::Addresses(vec![]), Some(3600), t);
        assert_eq!(c.get("a", t), Some(Cached::NoAddress));
        assert!(c.get("a", t + NEGATIVE_TTL).is_none());
    }

    #[test]
    fn no_address_lives_for_the_negative_ttl_whatever_the_ttl() {
        let t = Instant::now();
        let mut c = Cache::new(8);
        c.put("a", Cached::NoAddress, Some(86_400), t);
        c.put("b", Cached::NoAddress, Some(0), t);
        c.put("c", Cached::NoAddress, None, t);
        for name in ["a", "b", "c"] {
            assert!(c.get(name, t + NEGATIVE_TTL - secs(1)).is_some(), "{name}");
            assert!(c.get(name, t + NEGATIVE_TTL).is_none(), "{name}");
        }
    }

    #[test]
    fn an_entry_is_returned_before_its_expiry_and_gone_at_it() {
        let t = Instant::now();
        let mut c = Cache::new(8);
        c.put("a", addr(1), Some(100), t);
        assert!(c.get("a", t + secs(99)).is_some());
        assert_eq!(c.len(), 1);
        assert!(c.get("a", t + secs(100)).is_none());
        assert_eq!(c.len(), 0);
        assert!(c.is_empty());
    }

    #[test]
    fn put_replaces_value_and_expiry() {
        let t = Instant::now();
        let mut c = Cache::new(8);
        c.put("a", addr(1), Some(100), t);
        c.put("a", Cached::NoAddress, None, t + secs(50));
        assert_eq!(c.len(), 1);
        assert_eq!(c.get("a", t + secs(100)), Some(Cached::NoAddress));
        assert!(c.get("a", t + secs(50) + NEGATIVE_TTL).is_none());
    }

    #[test]
    fn a_full_cache_drops_expired_entries_before_a_live_one() {
        let t = Instant::now();
        let mut c = Cache::new(2);
        c.put("old", addr(1), Some(60), t);
        c.put("live", addr(2), Some(3600), t);
        // "live" is the less recently used, but "old" has expired.
        assert!(c.get("live", t).is_some());
        c.put("new", addr(3), Some(60), t + secs(61));
        assert_eq!(c.len(), 2);
        assert!(c.get("live", t + secs(61)).is_some());
        assert!(c.get("new", t + secs(61)).is_some());
        assert!(!c.entries.contains_key("old"));
    }

    #[test]
    fn eviction_follows_use_not_insertion_with_two_entries() {
        let t = Instant::now();
        let mut c = Cache::new(2);
        c.put("a", addr(1), Some(3600), t);
        c.put("b", addr(2), Some(3600), t);
        assert!(c.get("a", t).is_some());
        c.put("c", addr(3), Some(3600), t);
        assert!(c.get("b", t).is_none());
        assert!(c.get("a", t).is_some());
        assert!(c.get("c", t).is_some());
    }

    #[test]
    fn eviction_follows_use_not_insertion_with_three_entries() {
        let t = Instant::now();
        let mut c = Cache::new(3);
        c.put("a", addr(1), Some(3600), t);
        c.put("b", addr(2), Some(3600), t);
        c.put("c", addr(3), Some(3600), t);
        // Use order now: b (put), c (put), then a and b hit; c is the oldest.
        assert!(c.get("a", t).is_some());
        assert!(c.get("b", t).is_some());
        c.put("d", addr(4), Some(3600), t);
        assert!(!c.entries.contains_key("c"));
        // Replacing "a" is a use, and needs no eviction.
        c.put("a", addr(9), Some(3600), t);
        assert_eq!(c.len(), 3);
        // Oldest use is now "b".
        c.put("e", addr(5), Some(3600), t);
        assert!(!c.entries.contains_key("b"));
        assert!(c.entries.contains_key("a"));
        assert!(c.entries.contains_key("d"));
        assert!(c.entries.contains_key("e"));
    }

    #[test]
    fn a_zero_maximum_counts_as_one() {
        let t = Instant::now();
        let mut c = Cache::new(0);
        c.put("a", addr(1), Some(60), t);
        c.put("b", addr(2), Some(60), t);
        assert_eq!(c.len(), 1);
        assert!(c.get("b", t).is_some());
    }

    #[test]
    fn a_time_that_goes_backwards_does_not_panic() {
        let t = Instant::now();
        let later = t + secs(1000);
        let mut c = Cache::new(2);
        c.put("a", addr(1), Some(60), later);
        // `t` is before the time of the put: the entry is simply live.
        assert!(c.get("a", t).is_some());
        c.put("b", addr(2), Some(60), t);
        c.put("c", addr(3), Some(60), t);
        assert_eq!(c.len(), 2);
        // Far past anything an Instant can add to: expired at once, no panic.
        c.put("d", addr(4), Some(u32::MAX), t);
    }
}
