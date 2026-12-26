//! The hop distance to a server, for `ttl = "auto"` of a fake: a search
//! with few TTL-limited probes ([`Bisect`]) and what is known of each
//! address ([`Distances`]). Pure and time-free, as the rest of this crate:
//! the binary sends the probes.
//!
//! The fake goes out with less than the distance: it passes the routers
//! before the server, and so a DPI box at any of them, and dies on the last
//! one, or the last but one where the paths differ.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::hops::MAX_TTL;

/// How long a measured distance is used: routes change, but seldom.
const KNOWN_FOR: Duration = Duration::from_secs(6 * 3600);

/// How long an address that could not be measured is left alone: longer
/// than most residual blocks, which silence every probe.
const UNKNOWN_FOR: Duration = Duration::from_secs(10 * 60);

/// A measurement that has not ended after this long is taken for lost.
const MEASURING_FOR: Duration = Duration::from_secs(60);

/// Addresses kept; the one that expires first makes room.
const MAX_ENTRIES: usize = 1024;

/// Probes of the check: none of them may reach the server.
const CHECKS: u8 = 3;

/// The most hops a fake is kept from the server ([`Distances::reached`]).
const MAX_MARGIN: u8 = 3;

/// The check may fail this often before the search gives up.
const RETRIES: u8 = 4;

/// The search for the smallest TTL that reaches an open address, by
/// halving: about five probes. Then the check: [`CHECKS`] probes with one
/// less, the TTL the fake would get. Paths differ in length from one
/// connection to the next (routers share the load by port; seen in the
/// field on 2026-12-22, where 3 of 5 connections were a hop shorter), and a
/// packet may be lost; either way a probe of the check may reach the
/// server, and then the search goes on below it, and the fake keeps one
/// more hop away. A probe that reaches costs the server a connection that
/// is reset at once.
///
/// Where only few connections take the shorter path the check can miss it
/// (in the tests 6 searches in 100 when it is every second one, 40 in 100
/// when it is one in five);
/// [`Distances::reached`] is for that.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bisect {
    /// The largest TTL that did not reach.
    short: u8,
    /// The smallest TTL that did.
    reached: Option<u8>,
    /// Probes of the check at `short` that did not reach.
    checked: u8,
    /// Checks that failed.
    failed: u8,
}

/// The hop distance to a server and what follows for a fake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Distance {
    /// The smallest TTL that reached the server.
    pub hops: u8,
    /// The TTL of a fake: the largest that keeps it from the server, or one
    /// less when the paths seem to differ. At least 1 (nothing dies before
    /// a server one hop away).
    pub fake_ttl: u8,
}

impl Bisect {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Bisect {
        Bisect {
            short: 0,
            reached: None,
            checked: 0,
            failed: 0,
        }
    }

    fn halving(&self) -> bool {
        self.reached.unwrap_or(MAX_TTL + 1) - self.short > 1
    }

    /// The TTL of the next probe; `None` once the search is over.
    pub fn next_ttl(&self) -> Option<u8> {
        if self.failed > RETRIES {
            return None;
        }
        if self.halving() {
            let end = self.reached.unwrap_or(MAX_TTL + 1);
            return Some(self.short + (end - self.short) / 2);
        }
        (self.reached.is_some() && self.short > 0 && self.checked < CHECKS).then_some(self.short)
    }

    /// Record whether the probe of [`Bisect::next_ttl`] reached the server
    /// (a connection or a reset; silence and Time Exceeded are not).
    pub fn record(&mut self, reached: bool) {
        let Some(ttl) = self.next_ttl() else {
            return;
        };
        match (self.halving(), reached) {
            (true, true) => self.reached = Some(ttl),
            (true, false) => self.short = ttl,
            (false, false) => self.checked += 1,
            // All over again below it: if a packet was lost, the distance
            // may be much smaller.
            (false, true) => {
                self.short = 0;
                self.reached = Some(ttl);
                self.checked = 0;
                self.failed += 1;
            }
        }
    }

    /// The hop distance, once the search has ended with one.
    pub fn distance(&self) -> Option<Distance> {
        if self.failed > RETRIES || self.next_ttl().is_some() {
            return None;
        }
        self.reached.map(|hops| Distance {
            hops,
            fake_ttl: hops.saturating_sub(1 + u8::from(self.failed > 0)).max(1),
        })
    }
}

/// What to do for a connection that needs the distance to an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Asked {
    /// The hop distance, if it is known.
    pub distance: Option<Distance>,
    /// Nothing is known and nobody is measuring: the caller measures, and
    /// tells [`Distances::store`].
    pub measure: bool,
}

/// The hop distances of the addresses `ttl = "auto"` was used on, in memory.
#[derive(Debug, Default)]
pub struct Distances {
    /// The distance (`None`: being measured, or it could not be), and until
    /// when that holds.
    entries: HashMap<IpAddr, (Option<Distance>, Instant)>,
}

impl Distances {
    /// What is known about `ip`; the first caller of an unknown address is
    /// asked to measure it.
    pub fn ask(&mut self, ip: IpAddr, now: Instant) -> Asked {
        if let Some((distance, until)) = self.entries.get(&ip)
            && *until > now
        {
            return Asked {
                distance: *distance,
                measure: false,
            };
        }
        self.put(ip, None, now, MEASURING_FOR);
        Asked {
            distance: None,
            measure: true,
        }
    }

    /// The result of a measurement (`None`: it found no distance).
    pub fn store(&mut self, ip: IpAddr, distance: Option<Distance>, now: Instant) {
        let ttl = distance.map_or(UNKNOWN_FOR, |_| KNOWN_FOR);
        self.put(ip, distance, now, ttl);
    }

    /// A fake with the measured TTL `ttl` may have reached the server: the
    /// next ones to `ip` get one less, but stay within [`MAX_MARGIN`] hops
    /// of it, for the sign has other causes too (a client that refuses the
    /// certificate). The new TTL, if it changed.
    pub fn reached(&mut self, ip: IpAddr, ttl: u8) -> Option<u8> {
        let d = self.entries.get_mut(&ip)?.0.as_mut()?;
        let lower = ttl.checked_sub(1).filter(|t| *t > 0)?;
        if d.fake_ttl != ttl || lower + MAX_MARGIN < d.hops {
            return None;
        }
        d.fake_ttl = lower;
        Some(lower)
    }

    fn put(&mut self, ip: IpAddr, distance: Option<Distance>, now: Instant, ttl: Duration) {
        if self.entries.len() >= MAX_ENTRIES && !self.entries.contains_key(&ip) {
            self.entries.retain(|_, (_, until)| *until > now);
            if self.entries.len() >= MAX_ENTRIES
                && let Some(first) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, (_, until))| *until)
                    .map(|(ip, _)| *ip)
            {
                self.entries.remove(&first);
            }
        }
        self.entries.insert(ip, (distance, now + ttl));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The probes of a search; `reaches` tells from the probe's number and
    /// its TTL whether it gets to the server.
    fn search(reaches: impl Fn(usize, u8) -> bool) -> (Option<Distance>, Vec<u8>) {
        let mut b = Bisect::new();
        let mut sent = Vec::new();
        while let Some(ttl) = b.next_ttl() {
            assert_eq!(b.distance(), None);
            b.record(reaches(sent.len(), ttl));
            sent.push(ttl);
            assert!(sent.len() < 50, "{sent:?}");
        }
        (b.distance(), sent)
    }

    #[test]
    fn the_search_finds_every_distance_with_few_probes() {
        for d in 1..=MAX_TTL {
            let (found, sent) = search(|_, ttl| ttl >= d);
            let fake_ttl = (d - 1).max(1);
            assert_eq!(found, Some(Distance { hops: d, fake_ttl }));
            assert!(sent.len() <= 8, "{d}: {sent:?}");
            // The last probes are the check at the fake's TTL.
            if d > 1 {
                assert_eq!(sent[sent.len() - 3..], [fake_ttl; 3], "{sent:?}");
            }
        }
        // Farther than the largest TTL, or nothing answers at all.
        assert_eq!(search(|_, ttl| ttl > MAX_TTL).0, None);
        assert_eq!(search(|_, _| false).0, None);
    }

    #[test]
    fn a_lost_probe_never_lets_the_fake_reach_the_server() {
        for d in 2..=MAX_TTL {
            for lost in 0..8 {
                let (found, sent) = search(|i, ttl| ttl >= d && i != lost);
                assert!(
                    found.is_none_or(|f| f.fake_ttl < d),
                    "distance {d}, probe {lost} lost: {found:?} {sent:?}"
                );
            }
        }
        // The first probe (TTL 15) to a server 10 hops away is lost: the
        // check finds it out and the search begins again.
        let found = search(|i, ttl| ttl >= 10 && i != 0).0;
        assert_eq!(found.map(|f| (f.hops, f.fake_ttl)), Some((10, 8)));
    }

    /// Some connections take a path that is a hop shorter.
    #[test]
    fn paths_of_different_length_leave_a_margin() {
        // Every second probe has 20 hops, the others 21.
        let (found, sent) = search(|i, ttl| ttl >= 20 + (i % 2) as u8);
        assert!(found.is_some_and(|f| f.fake_ttl < 20), "{found:?} {sent:?}");
        // Every fourth one: the check sends three.
        for start in 0..4 {
            let (found, sent) = search(|i, ttl| ttl >= 21 - u8::from(i % 4 == start));
            assert!(
                found.is_some_and(|f| f.fake_ttl <= 20),
                "{start}: {found:?} {sent:?}"
            );
        }
        // By chance, in `short` of 10 connections: how often the check
        // misses the shorter path, and the fake would sometimes arrive.
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut chance = |of_ten: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % 10 < of_ten
        };
        for (short, at_most) in [(5, 10), (2, 50)] {
            let mut missed = 0;
            for _ in 0..1000 {
                let mut b = Bisect::new();
                while let Some(ttl) = b.next_ttl() {
                    b.record(ttl >= 21 - u8::from(chance(short)));
                }
                missed += usize::from(b.distance().is_some_and(|d| d.fake_ttl >= 20));
            }
            assert!(
                (1..at_most * 10).contains(&missed),
                "{short} of 10 shorter: {missed} of 1000 missed"
            );
        }
        // An address where nothing holds: given up, not for ever.
        let (found, sent) = search(|i, _| i % 2 == 1);
        assert!(found.is_none_or(|f| f.fake_ttl == 1), "{found:?} {sent:?}");
    }

    #[test]
    fn a_fake_that_arrived_lowers_the_ttl_within_bounds() {
        let now = Instant::now();
        let ip = IpAddr::from([192, 0, 2, 1]);
        let mut d = Distances::default();
        assert_eq!(d.reached(ip, 8), None);
        d.ask(ip, now);
        assert_eq!(d.reached(ip, 8), None, "being measured");
        let store = |d: &mut Distances, hops, fake_ttl| {
            d.store(ip, Some(Distance { hops, fake_ttl }), now);
        };
        store(&mut d, 14, 13);
        // Sent before the measurement ended, with the default.
        assert_eq!(d.reached(ip, 8), None);
        assert_eq!(d.reached(ip, 13), Some(12));
        // A connection that was open at the same time says nothing new.
        assert_eq!(d.reached(ip, 13), None);
        assert_eq!(d.reached(ip, 12), Some(11));
        assert_eq!(d.reached(ip, 11), None, "far enough");
        let known = d.ask(ip, now).distance.unwrap();
        assert_eq!((known.hops, known.fake_ttl), (14, 11));
        // Never 0.
        store(&mut d, 2, 1);
        assert_eq!(d.reached(ip, 1), None);
    }

    #[test]
    fn an_address_is_measured_once_until_it_expires() {
        let mut d = Distances::default();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let other: IpAddr = "192.0.2.2".parse().unwrap();
        let t = Instant::now();
        let nine = Distance {
            hops: 9,
            fake_ttl: 8,
        };
        let asked = |distance, measure| Asked { distance, measure };
        assert_eq!(d.ask(ip, t), asked(None, true));
        // While it is being measured nobody else is asked to.
        assert_eq!(d.ask(ip, t), asked(None, false));
        assert_eq!(d.ask(other, t), asked(None, true));
        d.store(ip, Some(nine), t);
        assert_eq!(d.ask(ip, t), asked(Some(nine), false));
        assert_eq!(d.ask(ip, t + KNOWN_FOR), asked(None, true));
        // A failed measurement is not repeated at once; a lost one is.
        d.store(other, None, t);
        assert_eq!(d.ask(other, t + MEASURING_FOR), asked(None, false));
        assert_eq!(d.ask(other, t + UNKNOWN_FOR), asked(None, true));
        let late = t + UNKNOWN_FOR + MEASURING_FOR;
        assert_eq!(d.ask(other, late), asked(None, true));
    }

    #[test]
    fn the_table_is_bounded() {
        let mut d = Distances::default();
        let t = Instant::now();
        let ip = |i: usize| IpAddr::from((i as u128).to_be_bytes());
        let five = Distance {
            hops: 5,
            fake_ttl: 4,
        };
        for i in 0..MAX_ENTRIES + 10 {
            d.store(ip(i), Some(five), t + Duration::from_millis(i as u64));
        }
        assert_eq!(d.entries.len(), MAX_ENTRIES);
        assert!(!d.entries.contains_key(&ip(0)));
        assert!(d.entries.contains_key(&ip(MAX_ENTRIES + 9)));
    }
}
