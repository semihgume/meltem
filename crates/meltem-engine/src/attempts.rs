//! The decisions of one connection: which strategy each attempt uses and what
//! a failed attempt leads to.

use std::fmt;
use std::time::{Duration, Instant};

use crate::PlainState;
use crate::cache::Hint;

/// What one attempt ended with, as the connection flow saw it in the
/// decision window (before any server byte reached the client).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// The server's first bytes arrived and are not a refusal.
    Answered,
    /// A new connection to the server could not be made.
    ConnectError,
    /// The connection was reset before any server byte arrived.
    RstBeforeData,
    /// No server byte arrived within the no-response timeout.
    NoResponse,
    /// The server answered with a TLS alert (its description byte).
    TlsAlert(u8),
    /// An HTTP block page (its status).
    HttpBlock(u16),
    /// The server closed the connection before sending anything.
    EarlyFin,
    /// The time budget ended the wait before the no-response timeout: it
    /// says nothing of the path.
    BudgetSpent,
    /// Not an attempt: a plain attempt skipped because another one to the
    /// same (IP, port) started too recently ([`crate::PlainLimit`]).
    RateLimited,
}

impl fmt::Display for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Event::Answered => f.write_str("ok"),
            Event::ConnectError => f.write_str("connect_error"),
            Event::RstBeforeData => f.write_str("rst"),
            Event::NoResponse => f.write_str("no_response"),
            Event::TlsAlert(d) => write!(f, "tls_alert({d})"),
            Event::HttpBlock(status) => write!(f, "http_block({status})"),
            Event::EarlyFin => f.write_str("early_fin"),
            Event::BudgetSpent => f.write_str("budget"),
            Event::RateLimited => f.write_str("rate_limited"),
        }
    }
}

/// The strategy of one attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    /// The chain entry at this index.
    Chain(usize),
    /// No trick: the plain probe of the RST rule, or the fallback when no
    /// lighter strategy is left.
    Plain,
}

/// What the flow does after an attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Keep this server connection and relay; what it sent goes to the
    /// client.
    Forward,
    /// Drop this server connection; send the first data again with this
    /// strategy on a new one.
    Retry(Choice),
    /// Close the client connection.
    GiveUp(GiveUp),
}

/// Why a connection was given up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GiveUp {
    /// No strategy of the chain is left to try.
    ChainExhausted,
    /// The attempt budget is spent.
    Budget,
    /// The server could not be reached: a block below the TLS layer that no
    /// trick opens.
    IpLevel,
    /// The server closed before answering: not counted as a failure.
    EarlyFin,
}

impl fmt::Display for GiveUp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            GiveUp::ChainExhausted => "every strategy of the chain failed",
            GiveUp::Budget => "the attempt budget is spent",
            GiveUp::IpLevel => "the server cannot be reached",
            GiveUp::EarlyFin => "the server closed the connection before answering",
        })
    }
}

/// How many attempts one connection may take, and for how long.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    pub attempts: usize,
    pub total: Duration,
}

impl Default for Budget {
    fn default() -> Self {
        Budget {
            attempts: 3,
            total: Duration::from_secs(8),
        }
    }
}

/// What a connection found out about its target, for the cache.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Learned {
    /// A new plain state, if an attempt showed one.
    pub plain: Option<PlainState>,
    /// Chain entries that broke the connection (a TLS alert, or a reset
    /// while plain sending works).
    pub incompatible: Vec<usize>,
    /// Chain entries whose connection the server answered and then froze
    /// ([`Attempts::frozen`]).
    pub frozen: Vec<usize>,
}

/// The attempts of one connection.
#[derive(Debug)]
pub struct Attempts {
    /// Per chain entry: it has no operations (sends plainly).
    plain: Vec<bool>,
    /// Per chain entry: known to break this target.
    incompatible: Vec<bool>,
    plain_state: PlainState,
    budget: Budget,
    started: Instant,
    current: Choice,
    tried: Vec<(Choice, Event)>,
    /// The chain entry that led to the current plain attempt; heavier and
    /// lighter count from it.
    plain_from: Option<usize>,
    learned: Learned,
    /// What the answer showed: for the cache only once the connection meets
    /// the success criterion.
    confirmed: Learned,
    /// A plain attempt was skipped by the rate limit: plain sending is out
    /// for the rest of this connection.
    plain_skipped: bool,
    /// Chain entries sent with a guessed parameter ([`Attempts::guessed`]).
    guessed: Vec<usize>,
}

impl Attempts {
    /// Start a connection whose profile has a chain of `plain.len()`
    /// strategies (`plain[i]`: entry `i` has no operations). `None` for an
    /// empty chain.
    pub fn new(plain: Vec<bool>, hint: &Hint, budget: Budget, now: Instant) -> Option<Self> {
        if plain.is_empty() {
            return None;
        }
        let mut incompatible = vec![false; plain.len()];
        for &i in &hint.incompatible {
            if let Some(slot) = incompatible.get_mut(i) {
                *slot = true;
            }
        }
        let mut this = Attempts {
            plain,
            incompatible,
            plain_state: hint.plain,
            budget,
            started: now,
            current: Choice::Chain(0),
            tried: Vec::new(),
            plain_from: None,
            learned: Learned::default(),
            confirmed: Learned::default(),
            plain_skipped: false,
            guessed: Vec::new(),
        };
        // An entry whose last connection froze is passed over while another
        // is left. When none is, the marks say nothing (the network itself
        // may have been down): never a reason to send plainly.
        let fresh = |i: usize| this.usable(i) && !hint.frozen.contains(&i);
        let all = || 0..this.plain.len();
        this.current = match hint.working {
            Some(i) if fresh(i) => Choice::Chain(i),
            // A trick broke this target and plain sending worked: the other
            // tricks are not tried first.
            None if hint.plain == PlainState::Open && !hint.incompatible.is_empty() => {
                Choice::Plain
            }
            _ => match all()
                .find(|&i| fresh(i))
                .or_else(|| all().find(|&i| this.usable(i)))
            {
                Some(i) => Choice::Chain(i),
                // Every entry is known to break this target.
                None if this.plain_state != PlainState::Blocked => Choice::Plain,
                None => Choice::Chain(0),
            },
        };
        Some(this)
    }

    /// The strategy of the attempt being made.
    pub fn current(&self) -> Choice {
        self.current
    }

    /// The current attempt's strategy goes out with a guess in place of a
    /// value that is still being measured (`ttl = "auto"`): its failure is
    /// the guess's, so nothing against the strategy is learned from this
    /// connection. The attempts go on as after any failure.
    pub fn guessed(&mut self) {
        if let Choice::Chain(i) = self.current {
            self.guessed.push(i);
        }
    }

    /// The finished attempts, in order, with the skipped plain attempt
    /// (`Event::RateLimited`) where it was skipped.
    pub fn tried(&self) -> &[(Choice, Event)] {
        &self.tried
    }

    /// The attempts made: the skipped one is not counted.
    pub fn made(&self) -> impl Iterator<Item = &(Choice, Event)> {
        self.tried.iter().filter(|(_, e)| *e != Event::RateLimited)
    }

    /// The attempt being made sends without a trick.
    pub fn plain_now(&self) -> bool {
        self.is_plain(self.current)
    }

    /// The plain state as this connection knows it: the cache's, or what an
    /// attempt showed.
    pub fn plain_state(&self) -> PlainState {
        self.plain_state
    }

    /// The per-target rate limit holds for the current, plain attempt:
    /// skip it as if plain sending were blocked for this connection only.
    /// Nothing is learned. The next heavier strategy is tried on the same
    /// (unused) server connection: `Retry` with it. With nothing heavier
    /// left the connection gives up (`ChainExhausted`), unless no attempt
    /// was made yet (a chain of plain sending only, say): then, as for an
    /// attempt that is not plain, `None` and nothing changes; the plain
    /// attempt is made after all.
    pub fn skip_plain(&mut self) -> Option<Decision> {
        if !self.plain_now() {
            return None;
        }
        self.plain_skipped = true;
        match self.heavier() {
            Some(next) => {
                self.tried.push((self.current, Event::RateLimited));
                self.current = next;
                Some(Decision::Retry(next))
            }
            None if self.made().next().is_none() => {
                self.plain_skipped = false;
                None
            }
            None => {
                self.tried.push((self.current, Event::RateLimited));
                Some(Decision::GiveUp(GiveUp::ChainExhausted))
            }
        }
    }

    /// The connection ran through the whole chain: every entry was tried
    /// here, or is a plain entry where plain sending is blocked, and every
    /// attempt ended with a censor's sign (a reset, silence, a block page).
    /// An alert, a mark from the cache or a skipped plain attempt leaves
    /// doubt, and then it is `false`.
    pub fn whole_chain_failed(&self) -> bool {
        let censor = |e: &Event| {
            matches!(
                e,
                Event::RstBeforeData | Event::NoResponse | Event::HttpBlock(_)
            )
        };
        let blocked = self.plain_state == PlainState::Blocked;
        !self.tried.is_empty()
            && self.tried.iter().all(|(_, e)| censor(e))
            && (0..self.plain.len())
                .all(|i| self.was_tried(Choice::Chain(i)) || (self.plain[i] && blocked))
    }

    /// What the failed attempts showed, for the cache at once.
    pub fn learned(&self) -> &Learned {
        &self.learned
    }

    /// What the answered attempt showed (plain sending is open; the trick
    /// that was reset is incompatible), for the cache once the connection
    /// meets the success criterion: a censor that loses the race with its
    /// reset by a few ms must not leave an entry in the wrong direction.
    pub fn confirmed(&self) -> &Learned {
        &self.confirmed
    }

    /// What it shows when the answered connection froze right after the
    /// handshake: the server's side went through, and then nothing the
    /// client sent was acknowledged. A censor does that instead of a reset.
    /// The strategy counts as failed: the next connection starts with
    /// another. Plain sending is then blocked.
    pub fn frozen(&self) -> Learned {
        match self.current {
            Choice::Chain(i) if self.guessed.contains(&i) => Learned::default(),
            Choice::Chain(i) if !self.is_plain(self.current) => Learned {
                frozen: vec![i],
                ..Learned::default()
            },
            _ => Learned {
                plain: Some(PlainState::Blocked),
                ..Learned::default()
            },
        }
    }

    /// When the time budget runs out: waits and reconnects end by then.
    pub fn deadline(&self) -> Instant {
        self.started + self.budget.total
    }

    /// Record how the current attempt ended and decide what comes next.
    pub fn record(&mut self, event: Event, now: Instant) -> Decision {
        let current = self.current;
        self.tried.push((current, event));
        let next = match event {
            Event::Answered => {
                if self.is_plain(current) {
                    self.confirmed.plain = Some(PlainState::Open);
                    // Plain sending works where the trick was reset: the
                    // trick, not a censor, broke the connection.
                    if let (Choice::Plain, Some(i)) = (current, self.plain_from)
                        && !self.guessed.contains(&i)
                        && self
                            .tried
                            .iter()
                            .any(|(c, e)| *c == Choice::Chain(i) && *e == Event::RstBeforeData)
                    {
                        self.confirmed.incompatible.push(i);
                    }
                }
                return Decision::Forward;
            }
            Event::EarlyFin => return Decision::GiveUp(GiveUp::EarlyFin),
            Event::BudgetSpent => return Decision::GiveUp(GiveUp::Budget),
            // A reconnect cut short by the budget says nothing of the path.
            Event::ConnectError if now >= self.deadline() => {
                return Decision::GiveUp(GiveUp::Budget);
            }
            Event::ConnectError => return Decision::GiveUp(GiveUp::IpLevel),
            // A block page is a censor's answer, as silence is.
            Event::NoResponse | Event::HttpBlock(_) => {
                if self.is_plain(current) {
                    self.set_plain(PlainState::Blocked);
                }
                self.heavier()
            }
            Event::TlsAlert(_) => {
                if self.is_plain(current) {
                    // Plain sending is refused too: the server's own answer
                    // (to the client's ciphers or name, say), not a trick's
                    // fault. It goes to the client.
                    self.unmark_alerted();
                    return Decision::Forward;
                }
                if let Choice::Chain(i) = current {
                    self.mark_incompatible(i);
                }
                self.lighter()
            }
            // Not an attempt (`skip_plain` is the way to skip one): plain
            // sending is out for this connection, as there.
            Event::RateLimited => {
                self.plain_skipped = true;
                self.heavier()
            }
            Event::RstBeforeData => {
                if self.is_plain(current) {
                    self.set_plain(PlainState::Blocked);
                    self.heavier()
                } else {
                    match self.plain_state {
                        // The censor resets plain sending too: a censor
                        // reset, so a heavier trick.
                        PlainState::Blocked => self.heavier(),
                        // Plain sending works: the trick broke it.
                        PlainState::Open => {
                            if let Choice::Chain(i) = current {
                                self.mark_incompatible(i);
                            }
                            self.plain_or(Self::heavier)
                        }
                        // Ambiguous: compare with one plain attempt.
                        PlainState::Unknown => self.plain_or(Self::heavier),
                    }
                }
            }
        };
        match next {
            Some(choice) if self.made().count() < self.budget.attempts => {
                if now.saturating_duration_since(self.started) >= self.budget.total {
                    return Decision::GiveUp(GiveUp::Budget);
                }
                if choice == Choice::Plain {
                    self.plain_from = self.anchor();
                }
                self.current = choice;
                Decision::Retry(choice)
            }
            Some(_) => Decision::GiveUp(GiveUp::Budget),
            None => Decision::GiveUp(GiveUp::ChainExhausted),
        }
    }

    fn is_plain(&self, c: Choice) -> bool {
        match c {
            Choice::Plain => true,
            Choice::Chain(i) => self.plain.get(i).copied().unwrap_or(false),
        }
    }

    fn was_tried(&self, c: Choice) -> bool {
        self.tried.iter().any(|(t, _)| *t == c)
    }

    /// Entry `i` may be attempted: not known to break the target, not a
    /// plain entry where plain sending is blocked, not tried already.
    fn usable(&self, i: usize) -> bool {
        let plain = self.plain.get(i).copied().unwrap_or(false);
        !self.incompatible.get(i).copied().unwrap_or(true)
            && !(plain && (self.plain_state == PlainState::Blocked || self.plain_skipped))
            && !(plain && self.was_tried(Choice::Plain))
            && !self.was_tried(Choice::Chain(i))
    }

    /// The chain entry heavier and lighter count from.
    fn anchor(&self) -> Option<usize> {
        match self.current {
            Choice::Chain(i) => Some(i),
            Choice::Plain => self.plain_from,
        }
    }

    fn heavier(&self) -> Option<Choice> {
        let from = self.anchor().map_or(0, |i| i.saturating_add(1));
        (from..self.plain.len())
            .find(|&i| self.usable(i))
            .map(Choice::Chain)
    }

    fn lighter(&self) -> Option<Choice> {
        let below = self.anchor().unwrap_or(0);
        (0..below)
            .rev()
            .find(|&i| self.usable(i))
            .map(Choice::Chain)
            .or_else(|| self.plain_allowed().then_some(Choice::Plain))
    }

    /// One plain attempt per connection, and none where it is blocked.
    fn plain_allowed(&self) -> bool {
        self.plain_state != PlainState::Blocked
            && !self.plain_skipped
            && !self.was_tried(Choice::Plain)
            && !self
                .tried
                .iter()
                .any(|(c, _)| matches!(c, Choice::Chain(i) if self.plain.get(*i).copied().unwrap_or(false)))
    }

    /// Plain if allowed, otherwise `fallback`.
    fn plain_or(&self, fallback: fn(&Self) -> Option<Choice>) -> Option<Choice> {
        if self.plain_allowed() {
            Some(Choice::Plain)
        } else {
            fallback(self)
        }
    }

    fn set_plain(&mut self, state: PlainState) {
        self.plain_state = state;
        self.learned.plain = Some(state);
    }

    /// Take back the marks of the entries that got an alert.
    fn unmark_alerted(&mut self) {
        let alerted: Vec<usize> = self
            .tried
            .iter()
            .filter_map(|(c, e)| match (c, e) {
                (Choice::Chain(i), Event::TlsAlert(_)) => Some(*i),
                _ => None,
            })
            .collect();
        for i in alerted {
            if let Some(slot) = self.incompatible.get_mut(i) {
                *slot = false;
            }
            self.learned.incompatible.retain(|&j| j != i);
        }
    }

    fn mark_incompatible(&mut self, i: usize) {
        if let Some(slot) = self.incompatible.get_mut(i) {
            *slot = true;
        }
        if !self.learned.incompatible.contains(&i) && !self.guessed.contains(&i) {
            self.learned.incompatible.push(i);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEC: Duration = Duration::from_secs(1);

    fn start(plain: &[bool], hint: Hint) -> (Attempts, Instant) {
        let now = Instant::now();
        let a = Attempts::new(plain.to_vec(), &hint, Budget::default(), now).unwrap();
        (a, now)
    }

    fn hint(plain: PlainState) -> Hint {
        Hint {
            plain,
            ..Hint::default()
        }
    }

    use Choice::{Chain, Plain};
    use Decision::{Forward, GiveUp as Stop, Retry};

    #[test]
    fn an_empty_chain_has_no_attempts() {
        assert!(
            Attempts::new(
                Vec::new(),
                &Hint::default(),
                Budget::default(),
                Instant::now()
            )
            .is_none()
        );
    }

    /// A frozen connection: the next one starts with another entry, also
    /// where the frozen one is the entry that last worked.
    #[test]
    fn a_frozen_strategy_is_passed_over_at_the_start() {
        let frozen = |marks: &[usize], working| Hint {
            working,
            frozen: marks.to_vec(),
            ..Hint::default()
        };
        let first = |hint: Hint| start(&[false, false, false], hint).0.current();
        assert_eq!(first(frozen(&[], None)), Chain(0));
        assert_eq!(first(frozen(&[0], None)), Chain(1));
        assert_eq!(first(frozen(&[0], Some(0))), Chain(1));
        assert_eq!(first(frozen(&[0], Some(2))), Chain(2));
        assert_eq!(first(frozen(&[0, 1], None)), Chain(2));
        // Every entry froze: from the first again, never plainly.
        assert_eq!(first(frozen(&[0, 1, 2], None)), Chain(0));
        // An entry that breaks the target stays out.
        let hint = Hint {
            incompatible: vec![0],
            ..frozen(&[1, 2], None)
        };
        assert_eq!(first(hint), Chain(1));
    }

    #[test]
    fn what_a_frozen_connection_shows() {
        // A trick: its entry. Plain sending: blocked, as after a reset.
        let (mut a, t) = start(&[true, false], Hint::default());
        assert_eq!(a.record(Event::Answered, t), Forward);
        let plain = Learned {
            plain: Some(PlainState::Blocked),
            ..Learned::default()
        };
        assert_eq!(a.frozen(), plain);
        let (mut a, t) = start(&[true, false], hint(PlainState::Blocked));
        assert_eq!(a.record(Event::Answered, t), Forward);
        let trick = Learned {
            frozen: vec![1],
            ..Learned::default()
        };
        assert_eq!(a.frozen(), trick);
        // The plain probe of the RST rule.
        let (mut a, t) = start(&[false, false], Hint::default());
        assert_eq!(a.record(Event::RstBeforeData, t), Retry(Plain));
        assert_eq!(a.record(Event::Answered, t), Forward);
        assert_eq!(a.frozen(), plain);
    }

    /// A guessed TTL: the attempts go on as usual, but nothing is learned
    /// against the strategy.
    #[test]
    fn a_guess_that_fails_says_nothing_of_the_strategy() {
        // An alert: a lighter entry, and the entry stays usable next time.
        let (mut a, t) = start(
            &[false, false],
            Hint {
                working: Some(1),
                ..Hint::default()
            },
        );
        a.guessed();
        assert_eq!(a.record(Event::TlsAlert(50), t), Retry(Chain(0)));
        assert_eq!(a.record(Event::Answered, t), Forward);
        assert_eq!(a.learned(), &Learned::default());
        // A reset where plain sending works.
        let (mut a, t) = start(&[false], Hint::default());
        a.guessed();
        assert_eq!(a.record(Event::RstBeforeData, t), Retry(Plain));
        assert_eq!(a.record(Event::Answered, t), Forward);
        assert_eq!(a.confirmed().plain, Some(PlainState::Open));
        assert!(a.confirmed().incompatible.is_empty());
        // A freeze.
        let (mut a, t) = start(&[false, false], Hint::default());
        a.guessed();
        assert_eq!(a.record(Event::Answered, t), Forward);
        assert_eq!(a.frozen(), Learned::default());
    }

    /// The basic case: [none, split]; the censor resets plain.
    #[test]
    fn a_reset_plain_attempt_moves_to_a_heavier_trick() {
        let (mut a, t) = start(&[true, false], Hint::default());
        assert_eq!(a.current(), Chain(0));
        assert_eq!(a.record(Event::RstBeforeData, t), Retry(Chain(1)));
        assert_eq!(a.record(Event::Answered, t + SEC), Forward);
        assert_eq!(a.learned().plain, Some(PlainState::Blocked));
        assert!(a.learned().incompatible.is_empty());
    }

    #[test]
    fn a_block_page_moves_to_a_heavier_trick() {
        let (mut a, t) = start(&[true, false], Hint::default());
        assert_eq!(a.record(Event::HttpBlock(451), t), Retry(Chain(1)));
        assert_eq!(a.learned().plain, Some(PlainState::Blocked));
        assert_eq!(Event::HttpBlock(451).to_string(), "http_block(451)");
    }

    #[test]
    fn silence_moves_to_a_heavier_trick() {
        let (mut a, t) = start(&[true, false, false], Hint::default());
        assert_eq!(a.record(Event::NoResponse, t + 4 * SEC), Retry(Chain(1)));
        // A trick that is also dropped: the next one.
        assert_eq!(a.record(Event::NoResponse, t + 5 * SEC), Retry(Chain(2)));
        assert_eq!(a.learned().plain, Some(PlainState::Blocked));
    }

    /// The RST rule with an unknown plain state: one plain probe decides.
    #[test]
    fn a_reset_trick_is_compared_with_plain_sending() {
        // Plain works: the trick broke the connection.
        let (mut a, t) = start(&[false, false], Hint::default());
        assert_eq!(a.record(Event::RstBeforeData, t), Retry(Plain));
        assert_eq!(a.record(Event::Answered, t + SEC), Forward);
        // Only once the connection succeeds.
        assert_eq!(a.learned(), &Learned::default());
        assert_eq!(a.confirmed().plain, Some(PlainState::Open));
        assert_eq!(a.confirmed().incompatible, [0]);

        // Plain is reset too: a censor; heavier than the trick.
        let (mut a, t) = start(&[false, false], Hint::default());
        assert_eq!(a.record(Event::RstBeforeData, t), Retry(Plain));
        assert_eq!(a.record(Event::RstBeforeData, t + SEC), Retry(Chain(1)));
        assert_eq!(a.record(Event::Answered, t + 2 * SEC), Forward);
        assert_eq!(a.learned().plain, Some(PlainState::Blocked));
        assert!(a.learned().incompatible.is_empty());

        // Plain is dropped: blocked as well.
        let (mut a, t) = start(&[false, false], Hint::default());
        a.record(Event::RstBeforeData, t);
        assert_eq!(a.record(Event::NoResponse, t + 4 * SEC), Retry(Chain(1)));
        assert_eq!(a.learned().plain, Some(PlainState::Blocked));
    }

    #[test]
    fn a_known_plain_state_settles_a_reset() {
        // Blocked: straight to a heavier trick, no probe.
        let (mut a, t) = start(&[false, false], hint(PlainState::Blocked));
        assert_eq!(a.record(Event::RstBeforeData, t), Retry(Chain(1)));
        // Open: the trick is incompatible; send plainly.
        let (mut a, t) = start(&[false, false], hint(PlainState::Open));
        assert_eq!(a.record(Event::RstBeforeData, t), Retry(Plain));
        assert_eq!(a.learned().incompatible, [0]);
    }

    #[test]
    fn an_alert_moves_to_a_lighter_strategy_or_plain() {
        // [split, tlsrec]: tlsrec (started from the cache) gets an alert.
        let h = Hint {
            working: Some(1),
            ..Hint::default()
        };
        let (mut a, t) = start(&[false, false], h);
        assert_eq!(a.current(), Chain(1));
        assert_eq!(a.record(Event::TlsAlert(50), t), Retry(Chain(0)));
        assert_eq!(a.learned().incompatible, [1]);
        // Nothing lighter than the first entry: plain.
        let (mut a, t) = start(&[false], Hint::default());
        assert_eq!(a.record(Event::TlsAlert(50), t), Retry(Plain));
        assert_eq!(a.record(Event::Answered, t + SEC), Forward);
        // The alert counts at once; that plain is open, on success.
        assert_eq!(a.learned().incompatible, [0]);
        assert_eq!(a.learned().plain, None);
        assert_eq!(a.confirmed().plain, Some(PlainState::Open));
    }

    #[test]
    fn an_alert_on_plain_sending_is_the_servers_answer() {
        let (mut a, t) = start(&[false], Hint::default());
        assert_eq!(a.record(Event::TlsAlert(50), t), Retry(Plain));
        assert_eq!(a.record(Event::TlsAlert(50), t + SEC), Forward);
        // The trick is not to blame, and nothing is known of plain.
        assert_eq!(a.learned(), &Learned::default());
        // A plain chain entry: forwarded at once.
        let (mut a, t) = start(&[true, false], Hint::default());
        assert_eq!(a.record(Event::TlsAlert(40), t), Forward);
    }

    #[test]
    fn neutral_and_ip_level_events_give_up_at_once() {
        let (mut a, t) = start(&[true, false], Hint::default());
        assert_eq!(a.record(Event::EarlyFin, t), Stop(GiveUp::EarlyFin));
        let (mut a, t) = start(&[true, false], Hint::default());
        assert_eq!(a.record(Event::ConnectError, t), Stop(GiveUp::IpLevel));
        assert_eq!(a.learned(), &Learned::default());
        // A wait that the budget cut short: nothing is learned.
        let (mut a, t) = start(&[true, false], Hint::default());
        assert_eq!(
            a.record(Event::BudgetSpent, t + 8 * SEC),
            Stop(GiveUp::Budget)
        );
        assert_eq!(a.learned(), &Learned::default());
        // A reconnect that the budget cut short.
        let (mut a, t) = start(&[true, false], Hint::default());
        assert_eq!(a.deadline(), t + 8 * SEC);
        a.record(Event::RstBeforeData, t + 7 * SEC);
        assert_eq!(
            a.record(Event::ConnectError, t + 8 * SEC),
            Stop(GiveUp::Budget)
        );
    }

    #[test]
    fn the_chain_runs_out() {
        let (mut a, t) = start(&[true, false], Hint::default());
        a.record(Event::RstBeforeData, t);
        assert_eq!(
            a.record(Event::RstBeforeData, t + SEC),
            Stop(GiveUp::ChainExhausted)
        );
    }

    #[test]
    fn the_budget_limits_attempts_and_time() {
        // Three attempts: trick, plain probe, next trick; a fourth is not made.
        let (mut a, t) = start(&[false, false, false], Hint::default());
        assert_eq!(a.record(Event::RstBeforeData, t), Retry(Plain));
        assert_eq!(a.record(Event::RstBeforeData, t + SEC), Retry(Chain(1)));
        assert_eq!(
            a.record(Event::RstBeforeData, t + 2 * SEC),
            Stop(GiveUp::Budget)
        );
        // Eight seconds: no retry after them.
        let (mut a, t) = start(&[true, false], Hint::default());
        assert_eq!(
            a.record(Event::NoResponse, t + 8 * SEC),
            Stop(GiveUp::Budget)
        );
    }

    #[test]
    fn plain_is_tried_once() {
        // [none, split]: plain is reset (chain entry 0), split is reset too.
        // No plain probe for split: plain was already tried.
        let (mut a, t) = start(&[true, false, false], Hint::default());
        a.record(Event::RstBeforeData, t);
        assert_eq!(a.record(Event::RstBeforeData, t + SEC), Retry(Chain(2)));
        // An alert on the trick after plain was reset: nothing is left.
        let (mut a, t) = start(&[true, false], Hint::default());
        a.record(Event::RstBeforeData, t);
        assert_eq!(
            a.record(Event::TlsAlert(40), t + SEC),
            Stop(GiveUp::ChainExhausted)
        );
    }

    #[test]
    fn the_cache_hint_picks_the_start() {
        // A working strategy from the cache.
        let h = Hint {
            working: Some(1),
            ..Hint::default()
        };
        assert_eq!(start(&[true, false], h).0.current(), Chain(1));
        // Plain known blocked: the plain entry is skipped.
        assert_eq!(
            start(&[true, false], hint(PlainState::Blocked)).0.current(),
            Chain(1)
        );
        // An incompatible entry is skipped, also as the working one.
        let h = Hint {
            working: Some(0),
            incompatible: vec![0],
            ..Hint::default()
        };
        assert_eq!(start(&[false, false], h).0.current(), Chain(1));
        // Every entry incompatible: plain, unless it is blocked.
        let h = Hint {
            incompatible: vec![0],
            ..Hint::default()
        };
        assert_eq!(start(&[false], h.clone()).0.current(), Plain);
        let h = Hint {
            plain: PlainState::Blocked,
            ..h
        };
        assert_eq!(start(&[false], h).0.current(), Chain(0));
        // An index past the chain (the config changed) is ignored.
        let h = Hint {
            working: Some(5),
            incompatible: vec![7],
            ..Hint::default()
        };
        assert_eq!(start(&[false], h).0.current(), Chain(0));
    }

    #[test]
    fn a_rate_limited_plain_entry_moves_to_a_heavier_one() {
        let (mut a, t) = start(&[true, false], Hint::default());
        assert!(a.plain_now());
        assert_eq!(a.skip_plain(), Some(Retry(Chain(1))));
        assert!(!a.plain_now());
        assert_eq!(a.record(Event::Answered, t), Forward);
        assert_eq!(
            a.tried(),
            [(Chain(0), Event::RateLimited), (Chain(1), Event::Answered)]
        );
        assert_eq!(a.made().count(), 1);
        // Nothing about plain sending is learned.
        assert_eq!(a.learned(), &Learned::default());
        assert_eq!(a.confirmed(), &Learned::default());
        assert_eq!(Event::RateLimited.to_string(), "rate_limited");
    }

    /// The RST rule with the plain probe rate limited: the "DPI" branch.
    #[test]
    fn a_rate_limited_plain_probe_takes_the_heavier_branch() {
        let (mut a, t) = start(&[false, false, false], Hint::default());
        assert_eq!(a.record(Event::RstBeforeData, t), Retry(Plain));
        assert_eq!(a.skip_plain(), Some(Retry(Chain(1))));
        // The skip costs no attempt of the budget, and plain stays out.
        assert_eq!(a.record(Event::RstBeforeData, t + SEC), Retry(Chain(2)));
        assert_eq!(a.record(Event::Answered, t + 2 * SEC), Forward);
        assert_eq!(a.made().count(), 3);
        assert_eq!(a.learned(), &Learned::default());
        assert_eq!(a.confirmed(), &Learned::default());
        assert_eq!(a.plain_state(), PlainState::Unknown);
    }

    #[test]
    fn a_rate_limited_plain_fallback_after_an_alert_goes_heavier() {
        let (mut a, t) = start(&[false, false], Hint::default());
        assert_eq!(a.record(Event::TlsAlert(50), t), Retry(Plain));
        assert_eq!(a.skip_plain(), Some(Retry(Chain(1))));
        assert_eq!(a.learned().incompatible, [0]);
    }

    #[test]
    fn with_nothing_heavier_a_skipped_plain_attempt_ends_the_chain() {
        // The plain probe after the last strategy: given up, as if plain
        // were blocked; nothing is learned.
        let (mut a, t) = start(&[false], Hint::default());
        assert_eq!(a.record(Event::RstBeforeData, t), Retry(Plain));
        assert_eq!(a.skip_plain(), Some(Stop(GiveUp::ChainExhausted)));
        assert_eq!(
            a.tried(),
            [
                (Chain(0), Event::RstBeforeData),
                (Plain, Event::RateLimited)
            ]
        );
        assert_eq!(a.learned(), &Learned::default());
        // The plain fallback after an alert, too.
        let (mut a, t) = start(&[false], Hint::default());
        assert_eq!(a.record(Event::TlsAlert(50), t), Retry(Plain));
        assert_eq!(a.skip_plain(), Some(Stop(GiveUp::ChainExhausted)));
    }

    #[test]
    fn a_first_plain_attempt_with_nothing_heavier_is_made() {
        // A chain of plain sending only.
        let (mut a, t) = start(&[true], Hint::default());
        assert_eq!(a.skip_plain(), None);
        assert_eq!(a.current(), Chain(0));
        assert!(a.tried().is_empty());
        // And it is a plain attempt, judged as one.
        assert_eq!(
            a.record(Event::RstBeforeData, t),
            Stop(GiveUp::ChainExhausted)
        );
        assert_eq!(a.learned().plain, Some(PlainState::Blocked));
        // Every trick incompatible: plain from the start.
        let h = Hint {
            incompatible: vec![0],
            ..Hint::default()
        };
        let (mut a, _) = start(&[false], h);
        assert_eq!(a.current(), Plain);
        assert_eq!(a.skip_plain(), None);
        // A trick is never skipped.
        let (mut a, _) = start(&[false, true], Hint::default());
        assert_eq!(a.skip_plain(), None);
        assert_eq!(a.current(), Chain(0));
    }

    #[test]
    fn a_whole_chain_fails_only_with_censor_signs_on_every_entry() {
        // [plain, split]: both reset.
        let (mut a, t) = start(&[true, false], Hint::default());
        a.record(Event::RstBeforeData, t);
        assert_eq!(
            a.record(Event::NoResponse, t + SEC),
            Stop(GiveUp::ChainExhausted)
        );
        assert!(a.whole_chain_failed());
        // Plain known blocked: the plain entry counts as failed.
        let (mut a, t) = start(&[true, false], hint(PlainState::Blocked));
        assert_eq!(
            a.record(Event::HttpBlock(451), t),
            Stop(GiveUp::ChainExhausted)
        );
        assert!(a.whole_chain_failed());
        // The RST rule's probe failed too: plain is blocked, a censor.
        let (mut a, t) = start(&[false], Hint::default());
        a.record(Event::RstBeforeData, t);
        a.record(Event::RstBeforeData, t + SEC);
        assert!(a.whole_chain_failed());
        // An alert is the server's, not a censor's.
        let (mut a, t) = start(&[true, false], Hint::default());
        a.record(Event::RstBeforeData, t);
        assert_eq!(
            a.record(Event::TlsAlert(40), t + SEC),
            Stop(GiveUp::ChainExhausted)
        );
        assert!(!a.whole_chain_failed());
        // An entry the cache marked was not tried here.
        let h = Hint {
            incompatible: vec![1],
            ..Hint::default()
        };
        let (mut a, t) = start(&[true, false], h);
        assert_eq!(
            a.record(Event::RstBeforeData, t),
            Stop(GiveUp::ChainExhausted)
        );
        assert!(!a.whole_chain_failed());
        // A skipped plain probe leaves the resets ambiguous.
        let (mut a, t) = start(&[false, false], Hint::default());
        a.record(Event::RstBeforeData, t);
        a.skip_plain();
        assert_eq!(
            a.record(Event::RstBeforeData, t + SEC),
            Stop(GiveUp::ChainExhausted)
        );
        assert!(!a.whole_chain_failed());
    }

    #[test]
    fn tried_lists_every_attempt() {
        let (mut a, t) = start(&[true, false], Hint::default());
        a.record(Event::RstBeforeData, t);
        a.record(Event::Answered, t + SEC);
        assert_eq!(
            a.tried(),
            [
                (Chain(0), Event::RstBeforeData),
                (Chain(1), Event::Answered)
            ]
        );
        assert_eq!(Event::TlsAlert(50).to_string(), "tls_alert(50)");
    }
}
