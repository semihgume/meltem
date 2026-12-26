//! Which DNS-over-HTTPS server to ask first: the proxy's upstreams with
//! their bootstrap addresses make an ordered list of candidates (every
//! address of the first upstream, then the second upstream's, and so on),
//! and a lookup asks them in that order until one gives a DNS answer.
//!
//! A candidate that failed is set aside for a while (its cooldown):
//! [`FIRST_COOLDOWN`] after the first failure, doubling on each further
//! consecutive failure up to [`MAX_COOLDOWN`]; an answer clears it. A
//! candidate set aside is asked after those that are not, as a last resort,
//! so a lookup never fails while there is one it has not asked.
//!
//! [`share`] cuts a lookup's time between the candidates, so that a silent
//! first one cannot use all of it.
//!
//! Like [`crate::cache`], this never reads the clock: the caller passes the
//! time in, and a time that goes backwards does not panic.

use std::time::{Duration, Instant};

/// How long a candidate is set aside after its first failure.
pub const FIRST_COOLDOWN: Duration = Duration::from_secs(30);
/// The longest a candidate is set aside.
pub const MAX_COOLDOWN: Duration = Duration::from_secs(5 * 60);
/// The least time a candidate that is not the last one gets, if that much
/// is left.
pub const MIN_SHARE: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Default)]
struct Slot {
    /// Failures since the last answer.
    failures: u32,
    /// Set aside until then.
    until: Option<Instant>,
    /// No warning about it until then.
    quiet_until: Option<Instant>,
}

impl Slot {
    fn set_aside(&self, now: Instant) -> bool {
        self.until.is_some_and(|until| now < until)
    }
}

/// A candidate's failure as [`Health::failed`] recorded it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetAside {
    /// How long the candidate is set aside from now.
    pub cooldown: Duration,
    /// Whether to warn about it: at most once per cooldown per candidate.
    pub warn: bool,
}

/// The state of a list of candidates, by their index in the list.
#[derive(Debug, Clone)]
pub struct Health {
    slots: Vec<Slot>,
}

/// The cooldown after `failures` consecutive failures (at least one).
fn cooldown(failures: u32) -> Duration {
    // 30 s doubled 4 times is past 5 minutes already.
    let doublings = failures.saturating_sub(1).min(4);
    FIRST_COOLDOWN
        .saturating_mul(1 << doublings)
        .min(MAX_COOLDOWN)
}

impl Health {
    /// `candidates` candidates, none set aside.
    pub fn new(candidates: usize) -> Health {
        Health {
            slots: vec![Slot::default(); candidates],
        }
    }

    /// The candidates to ask at `now`, in order: those not set aside, then
    /// those set aside.
    pub fn order(&self, now: Instant) -> Vec<usize> {
        let (ready, aside): (Vec<usize>, Vec<usize>) =
            (0..self.slots.len()).partition(|&i| !self.is_set_aside(i, now));
        ready.into_iter().chain(aside).collect()
    }

    /// How long `candidate` is still set aside for, if it is.
    pub fn left(&self, candidate: usize, now: Instant) -> Option<Duration> {
        let until = self.slots.get(candidate)?.until?;
        until.checked_duration_since(now).filter(|d| !d.is_zero())
    }

    pub fn is_set_aside(&self, candidate: usize, now: Instant) -> bool {
        self.slots.get(candidate).is_some_and(|s| s.set_aside(now))
    }

    /// `candidate` gave no usable answer at `now`: it is set aside for its
    /// cooldown, counted from now. An unknown candidate is ignored (a
    /// cooldown of zero, no warning).
    pub fn failed(&mut self, candidate: usize, now: Instant) -> SetAside {
        let Some(slot) = self.slots.get_mut(candidate) else {
            return SetAside {
                cooldown: Duration::ZERO,
                warn: false,
            };
        };
        slot.failures = slot.failures.saturating_add(1);
        let cooldown = cooldown(slot.failures);
        // Past what an Instant can hold, the time itself: not set aside,
        // rather than a panic.
        let until = now.checked_add(cooldown).unwrap_or(now);
        slot.until = Some(until);
        let warn = slot.quiet_until.is_none_or(|quiet| now >= quiet);
        if warn {
            slot.quiet_until = Some(until);
        }
        SetAside { cooldown, warn }
    }

    /// `candidate` answered: it is no longer set aside. Whether it had
    /// failed since its last answer (it was set aside, and answers again).
    pub fn answered(&mut self, candidate: usize) -> bool {
        let Some(slot) = self.slots.get_mut(candidate) else {
            return false;
        };
        let was = slot.failures > 0;
        *slot = Slot::default();
        was
    }
}

/// The time a candidate gets of the `left` of a lookup: all of it when it is
/// the `last` one to ask, else half, but at least [`MIN_SHARE`] (or all of
/// `left`, if that is less).
pub fn share(left: Duration, last: bool) -> Duration {
    if last {
        left
    } else {
        (left / 2).max(MIN_SHARE.min(left))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    #[test]
    fn candidates_are_asked_in_their_order() {
        let t = Instant::now();
        let h = Health::new(4);
        assert_eq!(h.order(t), [0, 1, 2, 3]);
        assert!(Health::new(0).order(t).is_empty());
    }

    #[test]
    fn a_failed_candidate_is_skipped_for_its_cooldown() {
        let t = Instant::now();
        let mut h = Health::new(3);
        let a = h.failed(0, t);
        assert_eq!(
            a,
            SetAside {
                cooldown: FIRST_COOLDOWN,
                warn: true
            }
        );
        assert_eq!(h.order(t), [1, 2, 0]);
        assert_eq!(h.order(t + secs(29)), [1, 2, 0]);
        assert!(h.is_set_aside(0, t + secs(29)));
        // At the end of the cooldown it is asked first again.
        assert_eq!(h.order(t + secs(30)), [0, 1, 2]);
        assert!(!h.is_set_aside(0, t + secs(30)));
        // Another in the middle: the order of the rest holds.
        h.failed(1, t);
        assert_eq!(h.order(t + secs(1)), [2, 0, 1]);
    }

    #[test]
    fn the_cooldown_doubles_up_to_its_cap() {
        let t = Instant::now();
        let mut h = Health::new(1);
        let mut got = Vec::new();
        for _ in 0..8 {
            got.push(h.failed(0, t).cooldown.as_secs());
        }
        assert_eq!(got, [30, 60, 120, 240, 300, 300, 300, 300]);
        // Counted from the last failure.
        let later = t + secs(100);
        h.failed(0, later);
        assert!(h.is_set_aside(0, later + MAX_COOLDOWN - secs(1)));
        assert!(!h.is_set_aside(0, later + MAX_COOLDOWN));
        // Very many failures stay at the cap.
        let mut h = Health::new(1);
        h.slots[0].failures = u32::MAX;
        assert_eq!(h.failed(0, t).cooldown, MAX_COOLDOWN);
    }

    #[test]
    fn an_answer_clears_the_failures() {
        let t = Instant::now();
        let mut h = Health::new(2);
        h.failed(0, t);
        h.failed(0, t);
        assert!(h.answered(0));
        assert_eq!(h.order(t), [0, 1]);
        // The count starts again.
        assert_eq!(h.failed(0, t).cooldown, FIRST_COOLDOWN);
        // A candidate that had not failed: nothing to tell.
        assert!(!h.answered(1));
        assert!(h.answered(0));
        assert!(!h.answered(0));
    }

    #[test]
    fn when_every_candidate_is_set_aside_all_are_asked_in_order() {
        let t = Instant::now();
        let mut h = Health::new(3);
        h.failed(2, t);
        h.failed(0, t);
        assert_eq!(h.order(t), [1, 0, 2]);
        h.failed(1, t);
        assert_eq!(h.order(t + secs(1)), [0, 1, 2]);
        assert_eq!(h.order(t + secs(30)), [0, 1, 2]);
        // Two of them failed again: the one whose cooldown ends first is
        // asked first.
        h.failed(0, t + secs(1));
        h.failed(1, t + secs(1));
        assert_eq!(h.order(t + secs(30)), [2, 0, 1]);
    }

    #[test]
    fn a_warning_is_given_at_most_once_per_cooldown() {
        let t = Instant::now();
        let mut h = Health::new(2);
        assert!(h.failed(0, t).warn);
        // Failing again within the cooldown (every candidate set aside, so
        // it is still asked): no new warning, a longer cooldown.
        let a = h.failed(0, t + secs(10));
        assert_eq!((a.cooldown, a.warn), (secs(60), false));
        assert!(!h.failed(0, t + secs(29)).warn);
        // The first cooldown is over: warned again.
        let a = h.failed(0, t + secs(30));
        assert_eq!((a.cooldown, a.warn), (secs(240), true));
        assert!(!h.failed(0, t + secs(31)).warn);
        assert!(h.failed(0, t + secs(30 + 240)).warn);
        // Per candidate.
        assert!(h.failed(1, t + secs(31)).warn);
        // After an answer, the next failure is told at once.
        h.answered(0);
        assert!(h.failed(0, t + secs(32)).warn);
    }

    #[test]
    fn a_time_that_goes_backwards_does_not_panic() {
        let t = Instant::now();
        let later = t + secs(1000);
        let mut h = Health::new(2);
        h.failed(0, later);
        // Before the failure: simply still set aside.
        assert!(h.is_set_aside(0, t));
        assert_eq!(h.order(t), [1, 0]);
        let a = h.failed(0, t);
        assert!(!a.warn);
        assert!(h.is_set_aside(0, t));
        h.answered(0);
        assert_eq!(h.order(t), [0, 1]);
    }

    #[test]
    fn unknown_candidates_are_ignored() {
        let t = Instant::now();
        let mut h = Health::new(1);
        assert_eq!(
            h.failed(5, t),
            SetAside {
                cooldown: Duration::ZERO,
                warn: false
            }
        );
        assert!(!h.answered(5));
        assert!(!h.is_set_aside(5, t));
        assert_eq!(h.order(t), [0]);
    }

    #[test]
    fn a_candidate_that_is_not_the_last_gets_half_of_the_time_left() {
        assert_eq!(share(secs(8), false), secs(4));
        assert_eq!(share(secs(8), true), secs(8));
        // But at least a second, if there is one.
        assert_eq!(share(secs(2), false), secs(1));
        assert_eq!(
            share(Duration::from_millis(1500), false),
            Duration::from_secs(1)
        );
        assert_eq!(
            share(Duration::from_millis(800), false),
            Duration::from_millis(800)
        );
        assert_eq!(share(Duration::ZERO, false), Duration::ZERO);
        // Four silent candidates in the default 8 s: 4, 2, 1 and 1.
        let mut left = secs(8);
        let mut got = Vec::new();
        for n in 0..4 {
            let s = share(left, n == 3);
            got.push(s.as_secs());
            left -= s;
        }
        assert_eq!(got, [4, 2, 1, 1]);
        assert_eq!(left, Duration::ZERO);
    }
}
