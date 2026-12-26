//! The order and pacing of `meltem search`. Pure: the binary runs each
//! [`Step`] and reports back; the time is passed in.
//!
//! Candidates are tried lightest first; one that passes is tried again on
//! fresh connections until it passed `tries` times, and the first to do so
//! wins. Before the first try and after every failed one, a hello with a
//! harmless name must get through to the same address: a censor's residual
//! block (every name of an address blocked for a while after a trigger)
//! would otherwise fail the next candidates for nothing. While it is
//! blocked, no candidate is tried.

use std::time::{Duration, Instant};

/// Pacing and limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// Passing tries a candidate needs, each on a fresh connection.
    pub tries: u32,
    /// Pause between two probes of the same address.
    pub gap: Duration,
    /// Pause between two harmless-name probes while the address is blocked.
    pub recheck: Duration,
    /// Give up when the address stays blocked this long.
    pub residual_max: Duration,
    /// Give up after this long in all.
    pub max_time: Duration,
}

/// What to do next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Fetch the target with candidate `index`; `try_no` counts from 1.
    Try {
        index: usize,
        try_no: u32,
    },
    /// Send a hello with the harmless name to the same address.
    Control,
    /// Nothing to do before this long.
    Wait(Duration),
    Done(Found),
}

/// How the search ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Found {
    /// The lightest candidate that passed every try.
    Winner(usize),
    /// Every candidate failed.
    Nothing,
    /// The harmless name stayed blocked for `waited`: from the start
    /// (`at_start`: a block that is not about the name, or a residual block
    /// left from earlier) or after a failed try.
    Blocked { at_start: bool, waited: Duration },
    /// The total time ran out.
    TimeUp,
}

/// The state of one search.
#[derive(Debug)]
pub struct Search {
    settings: Settings,
    count: usize,
    started: Instant,
    index: usize,
    passes: u32,
    winner: Option<usize>,
    /// When the address last needed the harmless name to get through (the
    /// start, or a failed try); `None` while it is known open.
    blocked_since: Option<Instant>,
    at_start: bool,
    /// When the last harmless-name probe after `blocked_since` failed.
    control_failed: Option<Instant>,
    /// When the last probe of any kind ended.
    last: Option<Instant>,
    /// The longest time the address stayed blocked after a failed try.
    residual: Option<Duration>,
}

impl Search {
    /// A search over `count` candidates, starting with a harmless-name
    /// probe.
    pub fn new(count: usize, settings: Settings, now: Instant) -> Search {
        Search {
            settings,
            count,
            started: now,
            index: 0,
            passes: 0,
            winner: None,
            blocked_since: Some(now),
            at_start: true,
            control_failed: None,
            last: None,
            residual: None,
        }
    }

    pub fn next(&self, now: Instant) -> Step {
        if let Some(i) = self.winner {
            return Step::Done(Found::Winner(i));
        }
        let deadline = self.started + self.settings.max_time;
        if now >= deadline {
            return Step::Done(Found::TimeUp);
        }
        if self.index >= self.count && !self.at_start {
            // The last candidate failed: nothing left to wait for.
            return Step::Done(Found::Nothing);
        }
        let due = if let Some(since) = self.blocked_since {
            match self.control_failed {
                Some(t) if t.saturating_duration_since(since) >= self.settings.residual_max => {
                    return Step::Done(Found::Blocked {
                        at_start: self.at_start,
                        waited: t.saturating_duration_since(since),
                    });
                }
                Some(t) => t + self.settings.recheck,
                None => self.after_gap(now),
            }
        } else {
            if self.index >= self.count {
                return Step::Done(Found::Nothing);
            }
            self.after_gap(now)
        };
        if due > now {
            return Step::Wait(due.min(deadline) - now);
        }
        if self.blocked_since.is_some() {
            Step::Control
        } else {
            Step::Try {
                index: self.index,
                try_no: self.passes + 1,
            }
        }
    }

    fn after_gap(&self, now: Instant) -> Instant {
        self.last.map_or(now, |l| l + self.settings.gap)
    }

    /// The result of a [`Step::Try`].
    pub fn tried(&mut self, works: bool, now: Instant) {
        self.last = Some(now);
        if works {
            self.passes += 1;
            if self.passes >= self.settings.tries {
                self.winner = Some(self.index);
            }
        } else {
            // Any failure may have triggered a block: the next try waits
            // until the harmless name gets through.
            self.index += 1;
            self.passes = 0;
            self.blocked_since = Some(now);
            self.at_start = false;
            self.control_failed = None;
        }
    }

    /// The result of a [`Step::Control`]: whether the hello reached the
    /// server.
    pub fn controlled(&mut self, reached: bool, now: Instant) {
        self.last = Some(now);
        if !reached {
            self.control_failed = Some(now);
            return;
        }
        if let (Some(since), Some(_)) = (self.blocked_since, self.control_failed)
            && !self.at_start
        {
            let lasted = now.saturating_duration_since(since);
            self.residual = Some(self.residual.map_or(lasted, |r| r.max(lasted)));
        }
        self.blocked_since = None;
        self.control_failed = None;
    }

    /// The longest residual block seen after a failed try.
    pub fn residual(&self) -> Option<Duration> {
        self.residual
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Duration = Duration::from_secs(1);

    fn settings() -> Settings {
        Settings {
            tries: 3,
            gap: S,
            recheck: 5 * S,
            residual_max: 30 * S,
            max_time: 600 * S,
        }
    }

    /// Runs a search to its end: `try_ok(index, try_no)` and `control_ok(t)`
    /// (seconds since the start) answer the probes; each probe takes 100 ms.
    /// Returns the end and the probes in order.
    fn run(
        count: usize,
        settings: Settings,
        try_ok: impl Fn(usize, u32) -> bool,
        control_ok: impl Fn(f64) -> bool,
    ) -> (Found, Vec<(f64, Step)>, Option<Duration>) {
        let t0 = Instant::now();
        let mut now = t0;
        let mut s = Search::new(count, settings, now);
        let mut log = Vec::new();
        loop {
            let step = s.next(now);
            match step {
                Step::Wait(d) => {
                    assert!(d > Duration::ZERO);
                    now += d;
                }
                Step::Done(found) => return (found, log, s.residual()),
                Step::Try { index, try_no } => {
                    log.push(((now - t0).as_secs_f64(), step));
                    now += Duration::from_millis(100);
                    s.tried(try_ok(index, try_no), now);
                }
                Step::Control => {
                    log.push(((now - t0).as_secs_f64(), step));
                    now += Duration::from_millis(100);
                    s.controlled(control_ok((now - t0).as_secs_f64()), now);
                }
            }
            assert!(log.len() < 1000, "runaway search");
        }
    }

    #[test]
    fn the_first_candidate_that_passes_every_try_wins() {
        // Candidate 0 fails, 1 passes twice then fails, 2 passes.
        let (found, log, residual) = run(
            4,
            settings(),
            |i, n| match i {
                0 => false,
                1 => n < 3,
                _ => true,
            },
            |_| true,
        );
        assert_eq!(found, Found::Winner(2));
        let steps: Vec<Step> = log.iter().map(|(_, s)| *s).collect();
        use Step::*;
        assert_eq!(
            steps,
            [
                Control,
                Try {
                    index: 0,
                    try_no: 1
                },
                Control,
                Try {
                    index: 1,
                    try_no: 1
                },
                Try {
                    index: 1,
                    try_no: 2
                },
                Try {
                    index: 1,
                    try_no: 3
                },
                Control,
                Try {
                    index: 2,
                    try_no: 1
                },
                Try {
                    index: 2,
                    try_no: 2
                },
                Try {
                    index: 2,
                    try_no: 3
                },
            ]
        );
        assert_eq!(residual, None);
        // Probes are at least `gap` apart.
        for w in log.windows(2) {
            assert!(w[1].0 - w[0].0 >= 1.0 - 1e-9, "{w:?}");
        }
    }

    #[test]
    fn no_candidate_is_tried_while_the_address_is_blocked() {
        // A residual block from the first failure (t = 1.1 s) until 16 s.
        let (found, log, residual) =
            run(3, settings(), |i, _| i == 1, |t| !(1.0..16.0).contains(&t));
        assert_eq!(found, Found::Winner(1));
        let first_retry = log
            .iter()
            .find(|(_, s)| matches!(s, Step::Try { index: 1, .. }))
            .unwrap()
            .0;
        assert!(first_retry >= 16.0, "{log:?}");
        // Controls while blocked are `recheck` apart.
        let controls: Vec<f64> = log
            .iter()
            .filter(|(_, s)| *s == Step::Control)
            .map(|(t, _)| *t)
            .collect();
        assert_eq!(controls.len(), 5, "{controls:?}");
        for w in controls[1..].windows(2) {
            assert!((w[1] - w[0] - 5.1).abs() < 1e-6, "{controls:?}");
        }
        let r = residual.unwrap();
        assert!(
            r >= Duration::from_secs(14) && r <= Duration::from_secs(20),
            "{r:?}"
        );
    }

    #[test]
    fn a_lasting_block_ends_the_search() {
        let (found, log, _) = run(3, settings(), |_, _| false, |t| t < 1.0);
        let Found::Blocked { at_start, waited } = found else {
            panic!("{found:?}");
        };
        assert!(!at_start);
        assert!(waited >= Duration::from_secs(30), "{waited:?}");
        // Only the first candidate was tried.
        let tries = log
            .iter()
            .filter(|(_, s)| matches!(s, Step::Try { .. }))
            .count();
        assert_eq!(tries, 1);
    }

    #[test]
    fn a_blocked_start_tries_nothing() {
        let (found, log, residual) = run(3, settings(), |_, _| true, |_| false);
        assert!(
            matches!(found, Found::Blocked { at_start: true, .. }),
            "{found:?}"
        );
        assert!(log.iter().all(|(_, s)| *s == Step::Control));
        assert_eq!(residual, None);
    }

    #[test]
    fn every_candidate_failing_is_nothing() {
        let (found, _, _) = run(3, settings(), |_, _| false, |_| true);
        assert_eq!(found, Found::Nothing);
        // After the last failure there is nothing to wait for, even while
        // the address is blocked.
        let (found, log, _) = run(1, settings(), |_, _| false, |t| t < 1.0);
        assert_eq!(found, Found::Nothing);
        assert_eq!(log.len(), 2, "{log:?}");
        let (found, _, _) = run(0, settings(), |_, _| true, |_| true);
        assert_eq!(found, Found::Nothing);
    }

    #[test]
    fn the_total_time_is_a_limit() {
        let mut s = settings();
        s.max_time = 20 * S;
        // Blocked for good after the first failure; residual_max is longer
        // than the total time.
        s.residual_max = 60 * S;
        let (found, _, _) = run(3, s, |_, _| false, |t| t < 1.0);
        assert_eq!(found, Found::TimeUp);
    }
}
