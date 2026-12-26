//! The "desync cannot solve" classifier. The flow writes the class into the
//! result line; for a class that no trick solves ([`Class::unsolvable`]) the
//! profile's `on_unsolvable` upstream takes the connection.
//!
//! Signals are kept per server IP, in memory, for a while (`evidence`):
//! - a connect error to the IP counts toward an **IP block** once at least
//!   `names` different names failed (a connection without a name counts as
//!   one name) and another host answered in between (so the network was
//!   up), unless a censor was triggered on the same (IP, port) less
//!   than `residual` before: then it is a **residual** block; a site that
//!   is alone on its IP needs more: at least `alone` connections that
//!   reached no address, over at least `alone_over`, while a connection to
//!   another IP worked in between. An IP whose block verdict ended is
//!   suspect for `suspect` more: one connect error renews the verdict;
//! - a TLS stream that stopped inside a record counts toward a **volume**
//!   rule once at least `freezes` such stops have similar byte counts, with
//!   any strategy (a trick changes only the client's first packets);
//! - a connection on which every strategy of the chain failed with a
//!   censor's sign counts toward a **whole chain** verdict for its name on
//!   the IP once that happened on at least `ports` different ports (the
//!   "at least one alternative port" of the rule): a reassembling DPI or a
//!   whitelist.
//!
//! One signal is not per IP: a lookup over encrypted DNS that no server
//! answered counts toward a **DNS block** once the lookups of at least
//! `names` different names ended so; a lookup that a server answered
//! clears it. A **DNS mismatch** is not counted here at all: it is the
//! name of what `meltem diagnose` finds when the system resolver's answer
//! is suspect next to the encrypted one.
//!
//! A verdict lasts `verdict` and every new signal of its kind renews it. A
//! connect that succeeds clears the IP's connect errors and IP-block
//! verdict; a connection that brought far more than the freezes did clears
//! the volume verdict.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// What the classifier made of a signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// The IP cannot be reached with any name.
    IpBlock,
    /// A block that a censor left on (IP, port) after it was triggered.
    Residual,
    /// The server's data stops after a similar amount on every connection.
    Volume,
    /// Every strategy of the chain failed on more than one port: a DPI
    /// that reassembles the stream, or a whitelist.
    ChainFailed,
    /// The system resolver's answer is suspect next to the answer over
    /// encrypted DNS (`meltem diagnose` only).
    DnsMismatch,
    /// No encrypted DNS server answers: the lookups of several names
    /// ended without a DNS answer.
    DnsBlock,
}

impl Class {
    pub fn name(self) -> &'static str {
        match self {
            Class::IpBlock => "ip_block",
            Class::Residual => "residual",
            Class::Volume => "volume",
            Class::ChainFailed => "chain_failed",
            Class::DnsMismatch => "dns_mismatch",
            Class::DnsBlock => "dns_block",
        }
    }
}

impl Class {
    /// No trick opens such a target: only another path does (an upstream,
    /// `on_unsolvable`). A residual block ends by itself, and the DNS
    /// classes are about the lookup, not the target.
    pub fn unsolvable(self) -> bool {
        matches!(self, Class::IpBlock | Class::Volume | Class::ChainFailed)
    }
}

impl fmt::Display for Class {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Thresholds and durations. Starting values, approved 2026-12-18, not
/// configurable yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Thresholds {
    /// How long a signal counts.
    pub evidence: Duration,
    /// How long a verdict holds without a new signal.
    pub verdict: Duration,
    /// How long after a trigger a connect error counts as residual.
    pub residual: Duration,
    /// Different names whose connect errors make an IP block, or whose
    /// unanswered lookups make a DNS block.
    pub names: usize,
    /// Similar freezes that make a volume rule.
    pub freezes: usize,
    /// Two freezes are similar if the smaller is at least this percentage
    /// of the larger.
    pub similar_percent: u64,
    /// Different ports on which the whole chain failed for one name.
    pub ports: usize,
    /// Failed connections that make an IP block whatever their names, and
    /// the least time from the first to the last.
    pub alone: u32,
    pub alone_over: Duration,
    /// How long after an IP block's verdict one connect error is enough for
    /// the next.
    pub suspect: Duration,
}

impl Default for Thresholds {
    fn default() -> Self {
        Thresholds {
            evidence: Duration::from_secs(10 * 60),
            verdict: Duration::from_secs(30 * 60),
            residual: Duration::from_secs(180),
            names: 2,
            freezes: 2,
            similar_percent: 75,
            ports: 2,
            alone: 4,
            alone_over: Duration::from_secs(60),
            suspect: Duration::from_secs(6 * 3600),
        }
    }
}

/// At most this many signals of one kind are kept per IP (the newest).
const KEEP: usize = 8;

/// What is known about one server IP.
#[derive(Debug, Default)]
struct Signals {
    /// The last trigger per port.
    triggers: Vec<(u16, Instant)>,
    /// Connect errors that count toward an IP block: the last per name
    /// (`None`: no name).
    errors: Vec<(Option<String>, Instant)>,
    /// Connections to the IP that reached no address at all, in a row.
    alone: Option<Alone>,
    /// Server bytes of each freeze.
    freezes: Vec<(u64, Instant)>,
    /// Connections whose whole chain failed: the last per (name, port).
    chains: Vec<(Option<String>, u16, Instant)>,
    ip_block: Option<Instant>,
    /// Until when the IP is suspect: its verdict ended without a connect
    /// that succeeded.
    suspect: Option<Instant>,
    /// The port of the last failure behind it.
    block_port: u16,
    /// The verdict's end, and the server bytes of the largest freeze.
    volume: Option<(Instant, u64)>,
    /// Whole-chain verdicts, per name.
    chain_failed: Vec<(Option<String>, Instant)>,
    /// Position in the LRU order.
    tick: u64,
}

/// Failed connections to one IP, with none that worked in between.
#[derive(Debug, Clone, Copy)]
struct Alone {
    first: Instant,
    last: Instant,
    count: u32,
}

impl Signals {
    fn expire(&mut self, now: Instant, t: &Thresholds) {
        let fresh = |at: &Instant| now.saturating_duration_since(*at) < t.evidence;
        self.triggers
            .retain(|(_, at)| now.saturating_duration_since(*at) < t.residual);
        self.errors.retain(|(_, at)| fresh(at));
        self.freezes.retain(|(_, at)| fresh(at));
        self.chains.retain(|(_, _, at)| fresh(at));
        self.chain_failed.retain(|(_, until)| *until > now);
        if let Some(until) = self.ip_block.filter(|until| *until <= now) {
            self.ip_block = None;
            self.suspect = until.checked_add(t.suspect);
        }
        if self.suspect.is_some_and(|until| until <= now) {
            self.suspect = None;
        }
        if self.volume.is_some_and(|(until, _)| until <= now) {
            self.volume = None;
        }
        if self.alone.is_some_and(|a| !fresh(&a.last)) {
            self.alone = None;
        }
    }

    fn is_empty(&self) -> bool {
        self.triggers.is_empty()
            && self.errors.is_empty()
            && self.alone.is_none()
            && self.freezes.is_empty()
            && self.chains.is_empty()
            && self.ip_block.is_none()
            && self.suspect.is_none()
            && self.volume.is_none()
            && self.chain_failed.is_empty()
    }
}

/// Keep the newest `KEEP` items of `v` (pushed in time order).
fn trim<T>(v: &mut Vec<T>) {
    if v.len() > KEEP {
        v.drain(..v.len() - KEEP);
    }
}

/// The classifier's state, for at most `max` IPs (least recently used
/// dropped first).
#[derive(Debug)]
pub struct Classifier {
    ips: HashMap<IpAddr, Signals>,
    /// tick → IP, oldest first.
    order: BTreeMap<u64, IpAddr>,
    tick: u64,
    max: usize,
    t: Thresholds,
    /// Lookups over encrypted DNS that no server answered: the last per
    /// name.
    dns_errors: Vec<(String, Instant)>,
    dns_block: Option<Instant>,
    /// When a connection to any destination last worked.
    worked: Option<Instant>,
    /// When any host last answered a connect, also with a refusal: the
    /// network was up.
    up: Option<Instant>,
}

impl Classifier {
    pub fn new(max: usize, thresholds: Thresholds) -> Self {
        Classifier {
            ips: HashMap::new(),
            order: BTreeMap::new(),
            tick: 0,
            max: max.max(1),
            t: thresholds,
            dns_errors: Vec::new(),
            dns_block: None,
            worked: None,
            up: None,
        }
    }

    /// Forget what is known of every IP and of the DNS servers; how many IPs
    /// there were. That the network was up is kept: it is about no target.
    pub fn clear(&mut self) -> usize {
        let n = self.ips.len();
        self.ips.clear();
        self.order.clear();
        self.dns_errors.clear();
        self.dns_block = None;
        n
    }

    /// The number of IPs held.
    pub fn len(&self) -> usize {
        self.ips.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ips.is_empty()
    }

    /// An attempt to (ip, port) ended in a way a censor causes (a reset,
    /// silence, a block page): a residual block may follow.
    pub fn trigger(&mut self, ip: IpAddr, port: u16, now: Instant) {
        let s = self.signals(ip, now);
        s.triggers.retain(|(p, _)| *p != port);
        s.triggers.push((port, now));
        trim(&mut s.triggers);
    }

    /// A connect to a destination, `ip`, succeeded: it is not blocked, and
    /// the network is up.
    pub fn connected(&mut self, ip: IpAddr, now: Instant) {
        self.worked = Some(now);
        self.answered(now);
        self.reachable(ip, now);
    }

    /// A host answered a connect, be it with a refusal: the network is up,
    /// so connects that fail beside it are about their targets.
    pub fn answered(&mut self, now: Instant) {
        self.up = self.up.max(Some(now));
    }

    /// `ip` can be reached: it is not blocked. As [`Self::connected`] for a
    /// server that is no destination (a DNS server, which may be on the
    /// local network and says nothing of the way out).
    pub fn reachable(&mut self, ip: IpAddr, now: Instant) {
        // Only touches an IP already held: a working connect adds nothing.
        let t = self.t;
        let Some(s) = self.ips.get_mut(&ip) else {
            return;
        };
        s.errors.clear();
        s.alone = None;
        s.ip_block = None;
        s.suspect = None;
        s.expire(now, &t);
        if s.is_empty() {
            self.remove(ip);
        }
    }

    /// A connect to (ip, port) failed on the path (a timeout, a refusal, an
    /// unreachable host); `name` is the one the client asked for.
    pub fn connect_error(
        &mut self,
        ip: IpAddr,
        port: u16,
        name: Option<&str>,
        now: Instant,
    ) -> Option<Class> {
        let t = self.t;
        let up = self.up;
        let s = self.signals(ip, now);
        if s.triggers.iter().any(|(p, _)| *p == port) {
            return Some(Class::Residual);
        }
        let name = name.map(str::to_ascii_lowercase);
        s.errors.retain(|(n, _)| *n != name);
        s.errors.push((name, now));
        trim(&mut s.errors);
        let network_up = |since: Instant| up.is_some_and(|u| u >= since);
        let several = s.errors.len() >= t.names
            && s.errors
                .iter()
                .map(|(_, at)| *at)
                .min()
                .is_some_and(network_up);
        let again = s.suspect.is_some() && now.checked_sub(t.alone_over).is_some_and(network_up);
        if s.ip_block.is_some() || several || again {
            s.ip_block = Some(now + t.verdict);
            s.block_port = port;
            return Some(Class::IpBlock);
        }
        None
    }

    /// A client's connection reached none of its addresses, and `ip` was one
    /// of them (after its [`Self::connect_error`]). The verdict for a site
    /// that is alone on its IP, whose failures all have one name.
    pub fn unreached(&mut self, ip: IpAddr, port: u16, now: Instant) -> Option<Class> {
        let t = self.t;
        let worked = self.worked;
        let s = self.signals(ip, now);
        // A block that a censor left after a trigger ends by itself.
        if !s.triggers.is_empty() {
            return None;
        }
        let a = s.alone.get_or_insert(Alone {
            first: now,
            last: now,
            count: 0,
        });
        a.last = now;
        a.count = a.count.saturating_add(1);
        let long = a.last.saturating_duration_since(a.first) >= t.alone_over;
        let network_up = worked.is_some_and(|w| w >= a.first);
        if s.ip_block.is_some() || (a.count >= t.alone && long && network_up) {
            s.ip_block = Some(now + t.verdict);
            s.block_port = port;
            return Some(Class::IpBlock);
        }
        None
    }

    /// A connection to `ip` brought `bytes` server bytes and did not
    /// freeze. Twice what every freeze brought contradicts a volume rule.
    pub fn passed(&mut self, ip: IpAddr, bytes: u64, now: Instant) {
        let t = self.t;
        let Some(s) = self.ips.get_mut(&ip) else {
            return;
        };
        s.expire(now, &t);
        let largest = s
            .freezes
            .iter()
            .map(|(b, _)| *b)
            .chain(s.volume.map(|(_, b)| b))
            .max();
        if largest.is_some_and(|b| bytes >= b.saturating_mul(2)) {
            s.freezes.clear();
            s.volume = None;
        }
        if s.is_empty() {
            self.remove(ip);
        }
    }

    /// A relay ended with the server's TLS stream stopped inside a record
    /// after `bytes` server bytes.
    pub fn freeze(&mut self, ip: IpAddr, bytes: u64, now: Instant) -> Option<Class> {
        let t = self.t;
        let s = self.signals(ip, now);
        s.freezes.push((bytes, now));
        trim(&mut s.freezes);
        let similar = s
            .freezes
            .iter()
            .filter(|(b, _)| similar(*b, bytes, t.similar_percent))
            .count();
        if s.volume.is_some() || similar >= t.freezes {
            let before = s.volume.map_or(0, |(_, b)| b);
            s.volume = Some((now + t.verdict, bytes.max(before)));
            return Some(Class::Volume);
        }
        None
    }

    /// Every strategy of the chain failed with a censor's sign on a
    /// connection to (ip, port); `name` is the one the client asked for.
    pub fn chain_failed(
        &mut self,
        ip: IpAddr,
        port: u16,
        name: Option<&str>,
        now: Instant,
    ) -> Option<Class> {
        let t = self.t;
        let s = self.signals(ip, now);
        let name = name.map(str::to_ascii_lowercase);
        s.chains.retain(|(n, p, _)| !(*n == name && *p == port));
        s.chains.push((name.clone(), port, now));
        trim(&mut s.chains);
        let ports = s.chains.iter().filter(|(n, _, _)| *n == name).count();
        let held = s.chain_failed.iter().any(|(n, _)| *n == name);
        if held || ports >= t.ports {
            s.chain_failed.retain(|(n, _)| *n != name);
            s.chain_failed.push((name, now + t.verdict));
            trim(&mut s.chain_failed);
            return Some(Class::ChainFailed);
        }
        None
    }

    /// A lookup of `name` over encrypted DNS ended without a DNS answer
    /// from any server (none could be reached, or none completed TLS).
    pub fn dns_unanswered(&mut self, name: &str, now: Instant) -> Option<Class> {
        let t = self.t;
        self.dns_errors
            .retain(|(_, at)| now.saturating_duration_since(*at) < t.evidence);
        if self.dns_block.is_some_and(|until| until <= now) {
            self.dns_block = None;
        }
        let name = name.to_ascii_lowercase();
        self.dns_errors.retain(|(n, _)| *n != name);
        self.dns_errors.push((name, now));
        trim(&mut self.dns_errors);
        if self.dns_block.is_some() || self.dns_errors.len() >= t.names {
            self.dns_block = Some(now + t.verdict);
            return Some(Class::DnsBlock);
        }
        None
    }

    /// An encrypted DNS server answered a lookup (also with "no such
    /// name" or an error code): encrypted DNS is not blocked.
    pub fn dns_answered(&mut self) {
        self.dns_errors.clear();
        self.dns_block = None;
    }

    /// The verdict held for `ip`, if any (an IP block before a volume
    /// rule): what a connection to `port` of it can expect. An IP block was
    /// seen on one port: another may still answer (a server that is not
    /// blocked, with that port closed), so it is no verdict for that one.
    pub fn verdict(&mut self, ip: IpAddr, port: u16, now: Instant) -> Option<Class> {
        let t = self.t;
        let s = self.ips.get_mut(&ip)?;
        s.expire(now, &t);
        let verdict = if s.ip_block.is_some() && s.block_port == port {
            Some(Class::IpBlock)
        } else if s.volume.is_some() {
            Some(Class::Volume)
        } else {
            None
        };
        if s.is_empty() {
            self.remove(ip);
        }
        verdict
    }

    /// The signals of `ip`, expired parts dropped, created if missing, as
    /// the most recently used.
    fn signals(&mut self, ip: IpAddr, now: Instant) -> &mut Signals {
        self.tick += 1;
        let tick = self.tick;
        if !self.ips.contains_key(&ip) {
            while self.ips.len() >= self.max {
                let Some((_, oldest)) = self.order.pop_first() else {
                    break;
                };
                self.ips.remove(&oldest);
            }
        }
        let t = self.t;
        let s = self.ips.entry(ip).or_default();
        self.order.remove(&s.tick);
        s.tick = tick;
        self.order.insert(tick, ip);
        s.expire(now, &t);
        s
    }

    fn remove(&mut self, ip: IpAddr) {
        if let Some(s) = self.ips.remove(&ip) {
            self.order.remove(&s.tick);
        }
    }
}

/// Whether two byte counts are within `percent` of each other.
fn similar(a: u64, b: u64, percent: u64) -> bool {
    let (small, large) = if a <= b { (a, b) } else { (b, a) };
    // u128: no overflow for any u64.
    u128::from(small) * 100 >= u128::from(large) * u128::from(percent)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([10, 0, 2, last])
    }

    /// A classifier on a network that is up all the time.
    fn classifier() -> (Classifier, Instant) {
        let mut c = Classifier::new(100, Thresholds::default());
        let t0 = Instant::now();
        c.answered(t0 + Duration::from_secs(24 * 3600));
        (c, t0)
    }

    const SEC: Duration = Duration::from_secs(1);

    #[test]
    fn unanswered_lookups_of_two_names_make_a_dns_block() {
        let (mut c, t0) = classifier();
        assert_eq!(c.dns_unanswered("a.example", t0), None);
        // The same name again, also with other case: still one name.
        assert_eq!(c.dns_unanswered("A.example", t0 + SEC), None);
        assert_eq!(
            c.dns_unanswered("b.example", t0 + 2 * SEC),
            Some(Class::DnsBlock)
        );
        // The verdict holds for a name seen before, and each signal renews it.
        let later = t0 + Duration::from_secs(25 * 60);
        assert_eq!(c.dns_unanswered("a.example", later), Some(Class::DnsBlock));
        let renewed = later + Duration::from_secs(25 * 60);
        assert_eq!(
            c.dns_unanswered("a.example", renewed),
            Some(Class::DnsBlock)
        );
        // It ends without a signal, and one name alone does not bring it back.
        let over = renewed + Duration::from_secs(30 * 60);
        assert_eq!(c.dns_unanswered("a.example", over), None);
        assert_eq!(Class::DnsBlock.to_string(), "dns_block");
        assert_eq!(Class::DnsMismatch.to_string(), "dns_mismatch");
    }

    #[test]
    fn old_unanswered_lookups_do_not_count_and_an_answer_clears_them() {
        let (mut c, t0) = classifier();
        assert_eq!(c.dns_unanswered("a.example", t0), None);
        // Past the evidence time the first name no longer counts.
        let late = t0 + Duration::from_secs(10 * 60);
        assert_eq!(c.dns_unanswered("b.example", late), None);
        assert_eq!(
            c.dns_unanswered("c.example", late + SEC),
            Some(Class::DnsBlock)
        );
        // An answered lookup clears the names and the verdict.
        c.dns_answered();
        assert_eq!(c.dns_unanswered("d.example", late + 2 * SEC), None);
        // The DNS row holds no IP.
        assert!(c.is_empty());
    }

    #[test]
    fn one_name_is_not_an_ip_block() {
        let (mut c, t0) = classifier();
        assert_eq!(c.connect_error(ip(4), 443, Some("a.example"), t0), None);
        // The same name again, also with other case: still one name.
        assert_eq!(
            c.connect_error(ip(4), 443, Some("A.example"), t0 + SEC),
            None
        );
        assert_eq!(
            c.connect_error(ip(4), 80, Some("a.example"), t0 + SEC),
            None
        );
    }

    #[test]
    fn two_names_make_an_ip_block_that_holds_and_renews() {
        let (mut c, t0) = classifier();
        assert_eq!(c.connect_error(ip(4), 443, Some("a.example"), t0), None);
        assert_eq!(
            c.connect_error(ip(4), 443, Some("b.example"), t0 + SEC),
            Some(Class::IpBlock)
        );
        // Another IP is not affected.
        assert_eq!(
            c.connect_error(ip(5), 443, Some("a.example"), t0 + SEC),
            None
        );
        // The verdict holds: the next error with the first name is a block.
        let later = t0 + Duration::from_secs(20 * 60);
        assert_eq!(c.verdict(ip(4), 443, later), Some(Class::IpBlock));
        // Another port may answer; when it does not, that is a block too.
        assert_eq!(c.verdict(ip(4), 80, later), None);
        assert_eq!(
            c.connect_error(ip(4), 443, Some("a.example"), later),
            Some(Class::IpBlock)
        );
        // Renewed at `later`: still held 29 min after it, gone at 30.
        assert_eq!(
            c.verdict(ip(4), 443, later + Duration::from_secs(29 * 60)),
            Some(Class::IpBlock)
        );
        assert_eq!(
            c.verdict(ip(4), 443, later + Duration::from_secs(30 * 60)),
            None
        );
    }

    #[test]
    fn a_connection_without_a_name_counts_as_one_name() {
        let (mut c, t0) = classifier();
        assert_eq!(c.connect_error(ip(4), 443, None, t0), None);
        assert_eq!(c.connect_error(ip(4), 443, None, t0 + SEC), None);
        assert_eq!(
            c.connect_error(ip(4), 443, Some("a.example"), t0 + SEC),
            Some(Class::IpBlock)
        );
    }

    #[test]
    fn connect_errors_expire_after_the_evidence_window() {
        let (mut c, t0) = classifier();
        assert_eq!(c.connect_error(ip(4), 443, Some("a.example"), t0), None);
        let late = t0 + Duration::from_secs(10 * 60);
        assert_eq!(c.connect_error(ip(4), 443, Some("b.example"), late), None);
        assert_eq!(
            c.connect_error(ip(4), 443, Some("c.example"), late + SEC),
            Some(Class::IpBlock)
        );
    }

    #[test]
    fn a_connect_error_after_a_trigger_is_residual_and_not_counted() {
        let (mut c, t0) = classifier();
        c.trigger(ip(2), 443, t0);
        assert_eq!(
            c.connect_error(ip(2), 443, Some("a.example"), t0 + SEC),
            Some(Class::Residual)
        );
        assert_eq!(
            c.connect_error(ip(2), 443, Some("b.example"), t0 + 2 * SEC),
            Some(Class::Residual)
        );
        // The residual window ends after 180 s; the residual errors did not
        // count, so one more name is still no block.
        let after = t0 + Duration::from_secs(180);
        assert_eq!(c.connect_error(ip(2), 443, Some("c.example"), after), None);
        // A new trigger on 443 leaves port 80 out: an error there counts.
        c.trigger(ip(2), 443, after + SEC);
        assert_eq!(
            c.connect_error(ip(2), 443, Some("d.example"), after + 2 * SEC),
            Some(Class::Residual)
        );
        assert_eq!(
            c.connect_error(ip(2), 80, Some("d.example"), after + 2 * SEC),
            Some(Class::IpBlock)
        );
    }

    #[test]
    fn a_working_connect_clears_the_ip_block() {
        let (mut c, t0) = classifier();
        c.connect_error(ip(4), 443, Some("a.example"), t0);
        assert_eq!(
            c.connect_error(ip(4), 443, Some("b.example"), t0),
            Some(Class::IpBlock)
        );
        c.connected(ip(4), t0 + SEC);
        assert_eq!(c.verdict(ip(4), 443, t0 + SEC), None);
        assert!(c.is_empty());
        assert_eq!(
            c.connect_error(ip(4), 443, Some("a.example"), t0 + 2 * SEC),
            None
        );
    }

    #[test]
    fn a_working_connect_keeps_triggers_and_volume() {
        let (mut c, t0) = classifier();
        c.trigger(ip(2), 443, t0);
        c.freeze(ip(2), 16_000, t0);
        c.freeze(ip(2), 15_000, t0);
        c.connected(ip(2), t0 + SEC);
        assert_eq!(c.verdict(ip(2), 443, t0 + SEC), Some(Class::Volume));
        assert_eq!(
            c.connect_error(ip(2), 443, None, t0 + 2 * SEC),
            Some(Class::Residual)
        );
    }

    #[test]
    fn a_connect_to_an_unknown_ip_adds_nothing() {
        let (mut c, t0) = classifier();
        c.connected(ip(2), t0);
        assert!(c.is_empty());
    }

    #[test]
    fn two_similar_freezes_make_a_volume_rule() {
        let (mut c, t0) = classifier();
        assert_eq!(c.freeze(ip(4), 14_000, t0), None);
        // 10 000 is less than 75 % of 14 000: not similar.
        assert_eq!(c.freeze(ip(4), 10_000, t0 + SEC), None);
        assert_eq!(c.freeze(ip(4), 12_000, t0 + 2 * SEC), Some(Class::Volume));
        assert_eq!(c.verdict(ip(4), 443, t0 + 2 * SEC), Some(Class::Volume));
        // Held: any later freeze is classified.
        assert_eq!(c.freeze(ip(4), 100, t0 + 3 * SEC), Some(Class::Volume));
    }

    #[test]
    fn freezes_on_different_ips_do_not_add_up() {
        let (mut c, t0) = classifier();
        assert_eq!(c.freeze(ip(4), 14_000, t0), None);
        assert_eq!(c.freeze(ip(5), 14_000, t0), None);
    }

    #[test]
    fn freezes_expire_after_the_evidence_window() {
        let (mut c, t0) = classifier();
        assert_eq!(c.freeze(ip(4), 14_000, t0), None);
        let late = t0 + Duration::from_secs(10 * 60);
        assert_eq!(c.freeze(ip(4), 14_000, late), None);
        assert_eq!(c.freeze(ip(4), 14_000, late + SEC), Some(Class::Volume));
        assert_eq!(
            c.verdict(ip(4), 443, late + SEC + Duration::from_secs(30 * 60)),
            None
        );
    }

    #[test]
    fn a_whole_chain_failed_on_two_ports_is_classified() {
        let (mut c, t0) = classifier();
        let a = Some("a.example");
        // One port, also twice: not yet.
        assert_eq!(c.chain_failed(ip(4), 443, a, t0), None);
        assert_eq!(c.chain_failed(ip(4), 443, a, t0 + SEC), None);
        // Another name, another IP: their own.
        assert_eq!(c.chain_failed(ip(4), 80, Some("b.example"), t0 + SEC), None);
        assert_eq!(c.chain_failed(ip(5), 80, a, t0 + SEC), None);
        // An alternative port for the same name (case ignored).
        assert_eq!(
            c.chain_failed(ip(4), 80, Some("A.example"), t0 + 2 * SEC),
            Some(Class::ChainFailed)
        );
        // Held: the next failure on the first port is classified; renewed
        // at `later`, gone 30 min after it.
        let later = t0 + Duration::from_secs(20 * 60);
        assert_eq!(
            c.chain_failed(ip(4), 443, a, later),
            Some(Class::ChainFailed)
        );
        let gone = later + Duration::from_secs(30 * 60);
        assert_eq!(c.chain_failed(ip(4), 443, a, gone), None);
        // b.example on 80 is older than the evidence window by now.
        assert_eq!(c.chain_failed(ip(4), 443, Some("b.example"), gone), None);
    }

    #[test]
    fn whole_chain_failures_expire_after_the_evidence_window() {
        let (mut c, t0) = classifier();
        assert_eq!(c.chain_failed(ip(4), 443, None, t0), None);
        let late = t0 + Duration::from_secs(10 * 60);
        assert_eq!(c.chain_failed(ip(4), 80, None, late), None);
        assert_eq!(
            c.chain_failed(ip(4), 443, None, late + SEC),
            Some(Class::ChainFailed)
        );
        // A working connect does not clear it, and it is no IP verdict.
        c.connected(ip(4), late + SEC);
        assert_eq!(
            c.chain_failed(ip(4), 443, None, late + 2 * SEC),
            Some(Class::ChainFailed)
        );
        assert_eq!(c.verdict(ip(4), 443, late + 2 * SEC), None);
    }

    #[test]
    fn similarity_is_symmetric_and_overflow_free() {
        assert!(similar(75, 100, 75));
        assert!(similar(100, 75, 75));
        assert!(!similar(74, 100, 75));
        assert!(similar(u64::MAX, u64::MAX, 75));
        assert!(similar(0, 0, 75));
        assert!(!similar(0, 1, 75));
    }

    #[test]
    fn the_least_recently_used_ip_goes_first() {
        let mut c = Classifier::new(2, Thresholds::default());
        let t0 = Instant::now();
        c.answered(t0);
        c.connect_error(ip(1), 443, Some("a.example"), t0);
        c.connect_error(ip(2), 443, Some("a.example"), t0);
        // Touch ip 1, so ip 2 is the oldest.
        c.connect_error(ip(1), 443, Some("a.example"), t0);
        c.connect_error(ip(3), 443, Some("a.example"), t0);
        assert_eq!(c.len(), 2);
        assert_eq!(
            c.connect_error(ip(1), 443, Some("b.example"), t0),
            Some(Class::IpBlock)
        );
        // ip 2 was dropped: its first name is gone.
        assert_eq!(c.connect_error(ip(2), 443, Some("b.example"), t0), None);
    }

    #[test]
    fn signals_per_ip_are_bounded() {
        let (mut c, t0) = classifier();
        for i in 0..100u16 {
            c.trigger(ip(4), i, t0);
            c.freeze(ip(4), u64::from(i) * 1_000_000, t0);
        }
        for i in 0..100 {
            c.connect_error(ip(5), 443, Some(&format!("n{i}.example")), t0);
            c.chain_failed(ip(6), 443, Some(&format!("n{i}.example")), t0);
            c.chain_failed(ip(6), 80, Some(&format!("n{i}.example")), t0);
        }
        let s = &c.ips[&ip(4)];
        assert_eq!((s.triggers.len(), s.freezes.len()), (KEEP, KEEP));
        assert_eq!(c.ips[&ip(5)].errors.len(), KEEP);
        let s = &c.ips[&ip(6)];
        assert_eq!((s.chains.len(), s.chain_failed.len()), (KEEP, KEEP));
    }

    #[test]
    fn a_site_alone_on_its_ip_needs_more_failures_over_a_minute() {
        let name = Some("only.example");
        let fail = |c: &mut Classifier, at: Instant| {
            assert_eq!(c.connect_error(ip(9), 443, name, at), None);
            c.unreached(ip(9), 443, at)
        };
        let (mut c, t0) = classifier();
        // A burst is one event, however many connections it has.
        for _ in 0..6 {
            assert_eq!(fail(&mut c, t0), None);
        }
        c.connected(ip(1), t0 + 10 * SEC);
        assert_eq!(fail(&mut c, t0 + 59 * SEC), None);
        assert_eq!(fail(&mut c, t0 + 60 * SEC), Some(Class::IpBlock));
        assert_eq!(c.verdict(ip(9), 443, t0 + 60 * SEC), Some(Class::IpBlock));
        // It works again.
        c.connected(ip(9), t0 + 61 * SEC);
        assert_eq!(c.verdict(ip(9), 443, t0 + 61 * SEC), None);
        assert_eq!(fail(&mut c, t0 + 62 * SEC), None);
    }

    #[test]
    fn a_short_outage_is_no_ip_block() {
        let (_, t0) = classifier();
        let mut c = Classifier::new(16, Thresholds::default());
        c.connected(ip(1), t0);
        // The network goes down: everything on one address fails.
        for (i, name) in ["a.example", "b.example", "c.example"].iter().enumerate() {
            let at = t0 + (i as u32 + 1) * SEC;
            assert_eq!(c.connect_error(ip(4), 443, Some(name), at), None);
        }
        assert_eq!(c.verdict(ip(4), 443, t0 + 4 * SEC), None);
        // Up again (a refusal shows it too), and it still fails: a block.
        c.answered(t0 + 5 * SEC);
        assert_eq!(
            c.connect_error(ip(4), 443, Some("a.example"), t0 + 6 * SEC),
            Some(Class::IpBlock)
        );
    }

    #[test]
    fn after_a_block_one_error_is_enough_for_the_next() {
        let (_, t0) = classifier();
        let mut c = Classifier::new(16, Thresholds::default());
        let block = |c: &mut Classifier, at: Instant| {
            c.answered(at);
            c.connect_error(ip(4), 443, Some("a.example"), at);
            c.connect_error(ip(4), 443, Some("b.example"), at)
        };
        assert_eq!(block(&mut c, t0), Some(Class::IpBlock));
        let later = t0 + Duration::from_secs(40 * 60);
        assert_eq!(c.verdict(ip(4), 443, later), None);
        // Not while nothing else answers.
        assert_eq!(c.connect_error(ip(4), 443, Some("c.example"), later), None);
        c.answered(later + SEC);
        assert_eq!(
            c.connect_error(ip(4), 443, Some("c.example"), later + 2 * SEC),
            Some(Class::IpBlock)
        );
        // A connect that succeeds ends the suspicion.
        c.connected(ip(4), later + 3 * SEC);
        assert_eq!(
            c.connect_error(ip(4), 443, Some("c.example"), later + 4 * SEC),
            None
        );
        // And so does time.
        let (_, t0) = classifier();
        let mut c = Classifier::new(16, Thresholds::default());
        assert_eq!(block(&mut c, t0), Some(Class::IpBlock));
        let late = t0 + Duration::from_secs(7 * 3600);
        c.answered(late);
        assert_eq!(c.connect_error(ip(4), 443, Some("a.example"), late), None);
    }

    #[test]
    fn a_dead_network_is_no_block_of_a_lone_site() {
        let name = Some("only.example");
        let (mut c, t0) = classifier();
        // Another address worked, but before the failures.
        c.connected(ip(1), t0);
        for i in 1..=20 {
            let at = t0 + 10 * i * SEC;
            assert_eq!(c.connect_error(ip(9), 443, name, at), None);
            assert_eq!(c.unreached(ip(9), 443, at), None);
            // A server on the local network says nothing.
            c.reachable(ip(2), at);
        }
        // Too few, though over a long time.
        let (mut c, t0) = classifier();
        for i in 0..3 {
            let at = t0 + 100 * i * SEC;
            c.connected(ip(1), at);
            assert_eq!(c.unreached(ip(9), 443, at), None);
        }
        // Residual blocks do not count.
        let (mut c, t0) = classifier();
        for i in 0..6 {
            let at = t0 + 20 * i * SEC;
            c.trigger(ip(9), 443, at);
            c.connected(ip(1), at);
            assert_eq!(c.connect_error(ip(9), 443, name, at), Some(Class::Residual));
            assert_eq!(c.unreached(ip(9), 443, at), None);
        }
    }

    #[test]
    fn a_large_answer_clears_the_volume_verdict() {
        let (mut c, t0) = classifier();
        assert_eq!(c.freeze(ip(9), 16_000, t0), None);
        assert_eq!(c.freeze(ip(9), 18_000, t0 + SEC), Some(Class::Volume));
        // As much again as the freezes: that says nothing.
        c.passed(ip(9), 18_000, t0 + 2 * SEC);
        assert_eq!(c.verdict(ip(9), 443, t0 + 2 * SEC), Some(Class::Volume));
        c.passed(ip(9), 36_000, t0 + 3 * SEC);
        assert_eq!(c.verdict(ip(9), 443, t0 + 3 * SEC), None);
        assert!(c.is_empty());
        // One freeze alone is forgotten the same way.
        assert_eq!(c.freeze(ip(9), 16_000, t0 + 4 * SEC), None);
        c.passed(ip(9), 1_000_000, t0 + 5 * SEC);
        assert_eq!(c.freeze(ip(9), 16_000, t0 + 6 * SEC), None);
    }
}
