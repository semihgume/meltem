//! The per-target rate limit of plain attempts. A plain attempt may trigger a
//! censor that then blocks (client IP, server IP, server port) for minutes; a
//! browser opens several connections at once. So a plain attempt to (IP, port)
//! may start only if none to the same (IP, port) started within `interval`;
//! one in flight counts as started.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// When the last plain attempt to each (IP, port) started, for at most
/// `max` targets: older starts are forgotten first, and a start older than
/// `interval` is forgotten anyway.
#[derive(Debug)]
pub struct PlainLimit {
    interval: Duration,
    max: usize,
    last: HashMap<(IpAddr, u16), Instant>,
    /// Starts in the order they were stamped; an item whose time is no
    /// longer the target's last start is stale and skipped.
    order: VecDeque<((IpAddr, u16), Instant)>,
}

impl PlainLimit {
    /// `interval` zero: no limit.
    pub fn new(interval: Duration, max: usize) -> Self {
        PlainLimit {
            interval,
            max: max.max(1),
            last: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// The number of targets held.
    pub fn len(&self) -> usize {
        self.last.len()
    }

    pub fn is_empty(&self) -> bool {
        self.last.is_empty()
    }

    /// A plain attempt to (ip, port) is about to start: `true` and the start
    /// is stamped if the limit allows it, `false` (nothing stamped) if
    /// another one started less than `interval` ago.
    pub fn try_start(&mut self, ip: IpAddr, port: u16, now: Instant) -> bool {
        if self.interval.is_zero() {
            return true;
        }
        self.forget(now);
        if self
            .last
            .get(&(ip, port))
            .is_some_and(|at| now.saturating_duration_since(*at) < self.interval)
        {
            return false;
        }
        self.stamp(ip, port, now);
        true
    }

    /// A plain attempt to (ip, port) starts whatever the limit says (there
    /// was nothing else to try): stamp it, so the next ones wait for it.
    pub fn start(&mut self, ip: IpAddr, port: u16, now: Instant) {
        if self.interval.is_zero() {
            return;
        }
        self.forget(now);
        self.stamp(ip, port, now);
    }

    fn stamp(&mut self, ip: IpAddr, port: u16, now: Instant) {
        self.last.insert((ip, port), now);
        self.order.push_back(((ip, port), now));
        // Restamped targets leave stale items behind: rebuild the queue
        // from the map once they outnumber the live ones.
        if self.order.len() > 2 * self.max.min(self.last.len()).max(1) + 16 {
            let mut live: Vec<_> = self.last.iter().map(|(k, at)| (*k, *at)).collect();
            live.sort_by_key(|(_, at)| *at);
            self.order = live.into();
        }
        while self.last.len() > self.max {
            let Some((key, at)) = self.order.pop_front() else {
                break;
            };
            if self.last.get(&key) == Some(&at) {
                self.last.remove(&key);
            }
        }
    }

    /// Drop the starts that no longer hold anything back.
    fn forget(&mut self, now: Instant) {
        while let Some((key, at)) = self.order.front().copied() {
            let current = self.last.get(&key) == Some(&at);
            if current && now.saturating_duration_since(at) < self.interval {
                break;
            }
            self.order.pop_front();
            if current {
                self.last.remove(&key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEC: Duration = Duration::from_secs(1);

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([10, 0, 2, last])
    }

    fn limit() -> (PlainLimit, Instant) {
        (PlainLimit::new(10 * SEC, 100), Instant::now())
    }

    #[test]
    fn one_plain_attempt_per_target_and_interval() {
        let (mut l, t) = limit();
        assert!(l.try_start(ip(2), 443, t));
        // Started (perhaps still in flight): the next one waits.
        assert!(!l.try_start(ip(2), 443, t));
        assert!(!l.try_start(ip(2), 443, t + 9 * SEC));
        // Other ports and IPs are their own targets.
        assert!(l.try_start(ip(2), 80, t));
        assert!(l.try_start(ip(3), 443, t));
        // A refused start stamps nothing: 10 s after the first, it may go.
        assert!(l.try_start(ip(2), 443, t + 10 * SEC));
        assert!(!l.try_start(ip(2), 443, t + 19 * SEC));
    }

    #[test]
    fn a_forced_start_holds_the_next_ones_back() {
        let (mut l, t) = limit();
        assert!(l.try_start(ip(2), 443, t));
        l.start(ip(2), 443, t + 5 * SEC);
        assert!(!l.try_start(ip(2), 443, t + 12 * SEC));
        assert!(l.try_start(ip(2), 443, t + 15 * SEC));
    }

    #[test]
    fn zero_turns_the_limit_off() {
        let mut l = PlainLimit::new(Duration::ZERO, 100);
        let t = Instant::now();
        assert!(l.try_start(ip(2), 443, t));
        assert!(l.try_start(ip(2), 443, t));
        l.start(ip(2), 443, t);
        assert!(l.is_empty());
    }

    #[test]
    fn old_starts_are_forgotten() {
        let (mut l, t) = limit();
        for port in 0..50 {
            l.try_start(ip(2), port, t);
        }
        assert_eq!(l.len(), 50);
        l.try_start(ip(3), 443, t + 10 * SEC);
        assert_eq!(l.len(), 1);
        assert_eq!(l.order.len(), 1);
    }

    #[test]
    fn the_oldest_target_goes_first_when_full() {
        let mut l = PlainLimit::new(10 * SEC, 2);
        let t = Instant::now();
        assert!(l.try_start(ip(1), 443, t));
        assert!(l.try_start(ip(2), 443, t + SEC));
        // ip 1 again (forced): now ip 2 is the oldest.
        l.start(ip(1), 443, t + 2 * SEC);
        assert!(l.try_start(ip(3), 443, t + 3 * SEC));
        assert_eq!(l.len(), 2);
        assert!(l.try_start(ip(2), 443, t + 3 * SEC));
        assert!(!l.try_start(ip(3), 443, t + 3 * SEC));
        assert!(l.order.len() <= 4);
    }

    #[test]
    fn restamping_one_target_does_not_grow_the_queue() {
        let (mut l, t) = limit();
        for i in 0..1000 {
            l.start(ip(2), 443, t + Duration::from_millis(i));
        }
        assert_eq!(l.len(), 1);
        assert!(l.order.len() <= 2 + 16, "{}", l.order.len());
    }
}
