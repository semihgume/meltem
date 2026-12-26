//! Failures in a row through an upstream proxy. An upstream such as a tunnel
//! client answers for its own next hop too: when the tunnel's server is down,
//! the client still accepts the connection and then fails every destination.
//! One failed destination says nothing; several different ones in a row, with
//! none that worked in between, say that the upstream's own path is down.
//!
//! An upstream that is down is set aside for a while ([`FIRST_WAIT`],
//! doubling with every further failure up to [`MAX_WAIT`]): where a profile
//! lists several, it is asked after the others. A connection that worked
//! ends that.

use std::collections::HashMap;
use std::time::{Duration, Instant};

/// At most this many failed destinations are kept per upstream.
const KEEP: usize = 16;

/// How long an upstream is set aside after its first failure, and at most.
pub const FIRST_WAIT: Duration = Duration::from_secs(30);
pub const MAX_WAIT: Duration = Duration::from_secs(5 * 60);

/// An upstream that is down, as [`Streaks::down`] recorded it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetAside {
    /// How long it is set aside from now.
    pub cooldown: Duration,
    /// It was not set aside before: worth a warning.
    pub warn: bool,
}

/// The destinations that failed in a row, per upstream.
#[derive(Debug)]
pub struct Streaks {
    /// Different destinations that make a streak.
    names: usize,
    /// How long a failure counts.
    evidence: Duration,
    failed: HashMap<String, Vec<(String, Instant)>>,
    /// The upstreams that are down: the failures so far, and until when
    /// they are asked last.
    down: HashMap<String, (u32, Instant)>,
}

impl Streaks {
    pub fn new(names: usize, evidence: Duration) -> Self {
        Streaks {
            names: names.max(1),
            evidence,
            failed: HashMap::new(),
            down: HashMap::new(),
        }
    }

    /// `upstream` itself is down: it is set aside. Failures while it is
    /// (connections made at the same time) do not make it longer.
    pub fn down(&mut self, upstream: &str, now: Instant) -> SetAside {
        let slot = self.down.entry(upstream.to_owned()).or_insert((0, now));
        if slot.0 > 0 && now < slot.1 {
            return SetAside {
                cooldown: slot.1.saturating_duration_since(now),
                warn: false,
            };
        }
        // 30 s doubled 4 times is past 5 minutes already.
        let cooldown = FIRST_WAIT.saturating_mul(1 << slot.0.min(4)).min(MAX_WAIT);
        *slot = (
            slot.0.saturating_add(1),
            now.checked_add(cooldown).unwrap_or(now),
        );
        SetAside {
            cooldown,
            warn: true,
        }
    }

    /// How long `upstream` is still set aside for, if it is.
    pub fn set_aside(&self, upstream: &str, now: Instant) -> Option<Duration> {
        let (_, until) = self.down.get(upstream)?;
        until.checked_duration_since(now).filter(|d| !d.is_zero())
    }

    /// The order in which `upstreams` are asked, as indexes: as given, the
    /// ones set aside last.
    pub fn order(&self, upstreams: &[&str], now: Instant) -> Vec<usize> {
        let aside = |i: &usize| {
            upstreams
                .get(*i)
                .and_then(|u| self.down.get(*u))
                .is_some_and(|(_, until)| now < *until)
        };
        let (last, first): (Vec<usize>, Vec<usize>) = (0..upstreams.len()).partition(aside);
        first.into_iter().chain(last).collect()
    }

    /// A connection to `host` failed through `upstream`. `Some(n)` when
    /// that makes `n` different destinations in a row, at least the
    /// threshold: the upstream itself is probably down.
    pub fn failed(&mut self, upstream: &str, host: &str, now: Instant) -> Option<usize> {
        let host = host.to_ascii_lowercase();
        let list = self.failed.entry(upstream.to_owned()).or_default();
        list.retain(|(h, at)| *h != host && now.saturating_duration_since(*at) < self.evidence);
        list.push((host, now));
        if list.len() > KEEP {
            list.remove(0);
        }
        (list.len() >= self.names).then_some(list.len())
    }

    /// A connection through `upstream` got data back: the streak ends.
    pub fn worked(&mut self, upstream: &str) {
        self.failed.remove(upstream);
        self.down.remove(upstream);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: Duration = Duration::from_secs(60);

    #[test]
    fn different_destinations_in_a_row_make_a_streak() {
        let t = Instant::now();
        let mut s = Streaks::new(3, 10 * MIN);
        assert_eq!(s.failed("tunnel", "a.example", t), None);
        // The same destination again is still one.
        assert_eq!(s.failed("tunnel", "A.example", t + MIN), None);
        assert_eq!(s.failed("tunnel", "b.example", t + MIN), None);
        // Another upstream has its own count.
        assert_eq!(s.failed("other", "c.example", t + MIN), None);
        assert_eq!(s.failed("tunnel", "c.example", t + 2 * MIN), Some(3));
        assert_eq!(s.failed("tunnel", "d.example", t + 2 * MIN), Some(4));
    }

    #[test]
    fn an_upstream_that_is_down_is_asked_last_for_a_while() {
        const SEC: Duration = Duration::from_secs(1);
        let t = Instant::now();
        let mut s = Streaks::new(3, 10 * MIN);
        let both = ["one", "two"];
        assert_eq!(s.order(&both, t), [0, 1]);
        let first = s.down("one", t);
        assert_eq!((first.cooldown, first.warn), (FIRST_WAIT, true));
        // Another connection that failed with it changes nothing.
        assert!(!s.down("one", t + SEC).warn);
        assert_eq!(s.order(&both, t + 29 * SEC), [1, 0]);
        assert_eq!(s.order(&both, t + 30 * SEC), [0, 1]);
        // Down again: longer.
        assert_eq!(s.down("one", t + 30 * SEC).cooldown, 2 * FIRST_WAIT);
        for i in 1..=6 {
            s.down("one", t + MAX_WAIT * i);
        }
        assert_eq!(s.down("one", t + MAX_WAIT * 7).cooldown, MAX_WAIT);
        // Both down: in the order given.
        s.down("two", t + MAX_WAIT * 7);
        assert_eq!(s.order(&both, t + MAX_WAIT * 7), [0, 1]);
        s.worked("one");
        assert_eq!(s.order(&["two", "one"], t + MAX_WAIT * 7), [1, 0]);
    }

    #[test]
    fn a_connection_that_worked_ends_the_streak() {
        let t = Instant::now();
        let mut s = Streaks::new(2, 10 * MIN);
        assert_eq!(s.failed("tunnel", "a.example", t), None);
        s.worked("tunnel");
        assert_eq!(s.failed("tunnel", "b.example", t), None);
        assert_eq!(s.failed("tunnel", "c.example", t), Some(2));
    }

    #[test]
    fn old_failures_do_not_count() {
        let t = Instant::now();
        let mut s = Streaks::new(2, 10 * MIN);
        assert_eq!(s.failed("tunnel", "a.example", t), None);
        assert_eq!(s.failed("tunnel", "b.example", t + 10 * MIN), None);
        assert_eq!(s.failed("tunnel", "c.example", t + 11 * MIN), Some(2));
    }
}
