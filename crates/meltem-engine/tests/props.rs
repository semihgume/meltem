//! Properties of the connection engine and of the result cache under
//! arbitrary sequences of events. Time is a parameter, so every `Instant`
//! is one base plus a `Duration`.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant, SystemTime};

use meltem_engine::{
    Attempts, Budget, Cache, Choice, Decision, Event, Hint, Key, Learned, PlainState, Ttls,
};
use proptest::prelude::*;

// ---- Attempts ----

/// What the flow does before or for one attempt.
#[derive(Debug, Clone)]
struct Turn {
    /// The strategy goes out with a guessed parameter.
    guessed: bool,
    /// The rate limit refuses a plain attempt.
    limited: bool,
    event: Event,
    /// Milliseconds the attempt took.
    took: u64,
}

/// The events after which another attempt may follow get more weight, so
/// that the chains are really walked.
fn event() -> impl Strategy<Value = Event> {
    prop_oneof![
        4 => Just(Event::RstBeforeData),
        3 => Just(Event::NoResponse),
        3 => any::<u8>().prop_map(Event::TlsAlert),
        2 => Just(Event::HttpBlock(451)),
        1 => Just(Event::RateLimited),
        1 => Just(Event::Answered),
        1 => Just(Event::ConnectError),
        1 => Just(Event::EarlyFin),
        1 => Just(Event::BudgetSpent),
    ]
}

fn turn() -> impl Strategy<Value = Turn> {
    (
        proptest::bool::weighted(0.2),
        proptest::bool::weighted(0.2),
        event(),
        0u64..400,
    )
        .prop_map(|(guessed, limited, event, took)| Turn {
            guessed,
            limited,
            event,
            took,
        })
}

fn plain_state() -> impl Strategy<Value = PlainState> {
    prop_oneof![
        Just(PlainState::Unknown),
        Just(PlainState::Open),
        Just(PlainState::Blocked),
    ]
}

/// Indexes may point past the chain, as a stale hint would.
fn hint() -> impl Strategy<Value = Hint> {
    (
        proptest::option::of(0usize..10),
        proptest::collection::vec(0usize..10, 0..5),
        proptest::collection::vec(0usize..10, 0..5),
        plain_state(),
    )
        .prop_map(|(working, incompatible, frozen, plain)| Hint {
            working,
            incompatible,
            frozen,
            plain,
        })
}

proptest! {
    /// Any run of events reaches `Forward` or `GiveUp`; the flow is asked
    /// for no further attempt after that. Until then every `Retry` names a
    /// strategy not tried before, within the attempt and time budgets.
    ///
    /// The engine does not latch its last decision: that no `record` follows
    /// it is the caller's part, so the driver here stops there.
    ///
    /// A budget of no attempts is left out: the first one is always made.
    #[test]
    fn every_connection_ends_within_its_budget(
        plain in proptest::collection::vec(proptest::bool::weighted(0.25), 1..8),
        hint in hint(),
        attempts in 1usize..8,
        total in 1u64..2000,
        turns in proptest::collection::vec(turn(), 24),
    ) {
        let base = Instant::now();
        let budget = Budget { attempts, total: Duration::from_millis(total) };
        let mut conn = Attempts::new(plain.clone(), &hint, budget, base).unwrap();
        prop_assert_eq!(conn.deadline(), base + budget.total);
        let mut now = base;
        let mut asked = vec![conn.current()];
        let mut last = None;
        for turn in turns {
            if let Choice::Chain(i) = conn.current() {
                prop_assert!(i < plain.len());
            }
            if turn.guessed {
                conn.guessed();
            }
            let skipped = if turn.limited { conn.skip_plain() } else { None };
            let decision = match skipped {
                Some(decision) => decision,
                None => {
                    now += Duration::from_millis(turn.took);
                    let decision = conn.record(turn.event, now);
                    if matches!(decision, Decision::Retry(_)) {
                        prop_assert!(now < conn.deadline(), "a retry past the deadline");
                    }
                    decision
                }
            };
            prop_assert!(conn.made().count() <= attempts, "{:?}", conn.tried());
            match decision {
                Decision::Retry(next) => {
                    prop_assert_eq!(conn.current(), next);
                    prop_assert!(!asked.contains(&next), "{:?} again after {:?}", next, asked);
                    // An attempt is left to make it with.
                    prop_assert!(conn.made().count() < attempts);
                    asked.push(next);
                }
                end => {
                    last = Some(end);
                    break;
                }
            }
        }
        // Each entry once, and the one plain probe.
        prop_assert!(asked.len() <= plain.len() + 1, "{:?}", asked);
        prop_assert!(last.is_some(), "no end: {:?}", conn.tried());
    }
}

// ---- Cache ----

/// The chain the hints are asked for.
const CHAIN: [&str; 3] = ["plain", "split", "tlsrec"];
/// What `success` may name: one more, which the chain does not have.
const NAMES: [&str; 4] = ["plain", "split", "tlsrec", "removed"];

/// Few targets, so that the operations meet each other: two names and no
/// name, on two ports.
fn key() -> impl Strategy<Value = Key> {
    (0usize..3, 0u16..2).prop_map(|(name, port)| Key {
        name: [None, Some("a.example"), Some("b.example")][name].map(str::to_owned),
        ip: IpAddr::from([192, 0, 2, 1]),
        port: 443 + port,
    })
}
const KEYS: usize = 6;

#[derive(Debug, Clone)]
enum Act {
    Learn(Learned),
    Failure,
    Success(Option<usize>),
    Hint,
}

fn learned() -> impl Strategy<Value = Learned> {
    (
        proptest::option::of(plain_state()),
        proptest::collection::vec(0usize..4, 0..3),
        proptest::collection::vec(0usize..4, 0..3),
    )
        .prop_map(|(plain, incompatible, frozen)| Learned {
            plain,
            incompatible,
            frozen,
        })
}

/// An operation on a key, some seconds after the one before.
fn step() -> impl Strategy<Value = (u64, Key, Act)> {
    let act = prop_oneof![
        2 => learned().prop_map(Act::Learn),
        1 => Just(Act::Failure),
        3 => proptest::option::weighted(0.8, 0usize..NAMES.len()).prop_map(Act::Success),
        3 => Just(Act::Hint),
    ];
    // Mostly short steps, now and then one past every lifetime.
    let after = prop_oneof![5 => 0u64..12, 1 => 12u64..90];
    (after, key(), act)
}

/// On the scale of the steps, so entries expire during a run.
const TTLS: Ttls = Ttls {
    working: Duration::from_secs(60),
    failure: Duration::from_secs(30),
    plain_open: Duration::from_secs(15),
};

fn apply(cache: &mut Cache, key: &Key, act: &Act, now: Instant) {
    match act {
        Act::Learn(learned) => cache.learn(key, &CHAIN, learned, now),
        Act::Failure => cache.failure(key, now),
        Act::Success(name) => cache.success(key, name.map(|i| NAMES[i]), now),
        Act::Hint => {
            cache.hint(key, &CHAIN, now);
        }
    }
}

/// The working strategy and its expiry per key, as `success` and `learn`
/// leave it. A write to a named key also goes to the unnamed one.
#[derive(Default)]
struct Model(HashMap<Key, (&'static str, Instant)>);

impl Model {
    fn apply(&mut self, key: &Key, act: &Act, now: Instant) {
        let mut targets = vec![key.clone()];
        if key.name.is_some() {
            targets.push(Key {
                name: None,
                ..key.clone()
            });
        }
        for target in targets {
            match act {
                Act::Success(Some(i)) => {
                    self.0.insert(target, (NAMES[*i], now + TTLS.working));
                }
                Act::Learn(learned) => {
                    let broke = self.0.get(&target).is_some_and(|(name, _)| {
                        learned
                            .incompatible
                            .iter()
                            .chain(&learned.frozen)
                            .any(|&i| CHAIN.get(i) == Some(name))
                    });
                    if broke {
                        self.0.remove(&target);
                    }
                }
                Act::Success(None) | Act::Failure | Act::Hint => {}
            }
        }
    }

    fn working(&self, key: &Key, now: Instant) -> Option<usize> {
        let (name, until) = self.0.get(key)?;
        CHAIN
            .iter()
            .position(|n| n == name)
            .filter(|_| *until > now)
    }
}

proptest! {
    /// A working strategy is hinted only if `success` named it for that key
    /// (or for a named key of the same address and port), and since then it
    /// has not expired or broken. With room for every target nothing is
    /// evicted, and then the cache and the model agree exactly.
    #[test]
    fn a_working_strategy_comes_only_from_a_success(
        max in prop_oneof![1 => 0usize..KEYS, 2 => Just(KEYS)],
        steps in proptest::collection::vec(step(), 1..40),
        probe in key(),
    ) {
        let mut cache = Cache::new(max, TTLS);
        let mut model = Model::default();
        let mut now = Instant::now();
        for (after, key, act) in steps {
            now += Duration::from_secs(after);
            apply(&mut cache, &key, &act, now);
            model.apply(&key, &act, now);
            // The key just used, then another one.
            for target in [&key, &probe] {
                let got = cache.hint(target, &CHAIN, now).working;
                let want = model.working(target, now);
                if max >= KEYS {
                    prop_assert_eq!(got, want, "{:?}", target);
                } else {
                    prop_assert!(got.is_none() || got == want, "{:?}: {:?}, {:?}", target, got, want);
                }
            }
        }
    }

    /// The cache never holds more targets than its bound (at least one),
    /// whether they were written or restored from a snapshot.
    #[test]
    fn the_cache_stays_within_its_bound(
        max in 0usize..5,
        smaller in 0usize..5,
        steps in proptest::collection::vec(step(), 1..40),
    ) {
        let mut cache = Cache::new(max, TTLS);
        let base = Instant::now();
        let mut now = base;
        for (after, key, act) in steps {
            now += Duration::from_secs(after);
            apply(&mut cache, &key, &act, now);
            prop_assert!(cache.len() <= max.max(1), "{} entries", cache.len());
        }
        let wall = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let saved = cache.snapshot(now, wall, |name| Some(name.to_owned()));
        let mut restored = Cache::new(smaller, TTLS);
        restored.restore(&saved, wall, now);
        prop_assert!(restored.len() <= smaller.max(1), "{} entries", restored.len());
    }
}
