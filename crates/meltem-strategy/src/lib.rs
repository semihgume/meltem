//! Strategy language and plan compilation.
//!
//! A strategy is a list of [`Op`]s. [`compile`] turns it and the first bytes
//! of a connection into a [`Plan`]: the (possibly transformed) bytes to send
//! and the exact [`Step`]s an executor performs. Plans are pure data and are
//! tested without a network.
//!
//! Ops: `split`, `disorder`, `oob`, `disoob`, `fake`, `tlsrec`, `tlsminor`
//! and `http-mod`; the CLI short form (`op@pos`, comma-separated, with
//! `:repeat:step`), and markers of a TLS ClientHello or an HTTP request.
//! `udp-fake` is the one operation on UDP datagrams: it has no part in a
//! plan, and a strategy with it has no other.
#![forbid(unsafe_code)]

use core::fmt;
use core::ops::Range;
use std::sync::Arc;

pub use meltem_proto::marker::Marker;

mod build;
mod compile;
mod presets;
mod short;

pub use build::{
    BadPosition, KNOWN_OPS, MAX_FAKE_DATAGRAM, MAX_FAKE_DATAGRAMS, MAX_FAKE_FILE, MAX_REPEAT,
    MAX_STEP, OP_NAMES, OpError, OpParams, StrategyError, TtlParam, check_strategy,
};
pub use compile::compile;
pub use presets::{Candidate, FirstData, candidates};
pub use short::{ShortFormError, parse_short};

/// Default TTL of `disorder` and `disoob`.
pub const DEFAULT_DISORDER_TTL: u8 = 1;

/// Default TTL of `fake` and `udp-fake` (as in byedpi): far enough to pass a DPI box near
/// the client, not far enough to reach a server.
pub const DEFAULT_FAKE_TTL: u8 = 8;

/// Default urgent byte of `oob` and `disoob` (`a`, as in byedpi).
pub const DEFAULT_OOB_BYTE: u8 = b'a';

/// A position expression: `base [+|- delta]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    pub base: Base,
    pub delta: i64,
}

/// Base of a position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Base {
    /// Absolute offset from the start (`5`), or from the end when negative
    /// (`-1` = the last byte).
    Abs(i64),
    /// A named marker (`host`, `midsld`, ...).
    Marker(Marker),
}

impl fmt::Display for Position {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.base {
            Base::Abs(n) => write!(f, "{n}")?,
            Base::Marker(m) => write!(f, "{m}")?,
        }
        match self.delta {
            0 => Ok(()),
            d if d > 0 => write!(f, "+{d}"),
            d => write!(f, "{d}"),
        }
    }
}

/// One operation of a strategy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// Split the TCP stream at `at`: separate segments on each side.
    Split { at: Position },
    /// Send the part that ends at `at` with a low TTL, wait until the kernel
    /// has sent it, restore the TTL; the kernel later retransmits that part
    /// with the normal TTL.
    Disorder { at: Position, ttl: u8 },
    /// Send the part that ends at `at` with one extra byte `byte` as TCP
    /// urgent data (`MSG_OOB`). The receiver drops that byte from the stream;
    /// a DPI box that ignores the urgent pointer sees it inside the name.
    Oob { at: Position, byte: u8 },
    /// `disorder` and `oob` together: the part with its urgent byte goes out
    /// with a low TTL.
    Disoob { at: Position, ttl: u8, byte: u8 },
    /// Send other bytes in place of the part that ends at `at`, in a segment
    /// the server does not take: with a low TTL, or with a TCP MD5 signature
    /// it has no key for. The real bytes of the part reach the server as the
    /// kernel's retransmission of the same sequence range.
    Fake(Fake),
    /// Split the TLS record that carries the ClientHello into two records at
    /// `at` (stage 1: a payload transform; inserts a 5-byte record header).
    Tlsrec { at: Position },
    /// Set the minor byte of the record-layer version of every record of the
    /// ClientHello (stage 1; byedpi `--tlsminor`).
    Tlsminor { value: u8 },
    /// Rewrite the Host header of an HTTP request (stage 1; byedpi
    /// `--mod-http`). The length of the request does not change.
    HttpMod(HttpMod),
    /// Send other datagrams before the first one to a server, with a TTL
    /// that ends on the way (byedpi `--udp-fake`): a DPI box that judges a
    /// flow by its first datagram judges these.
    UdpFake(UdpFake),
}

/// The `udp-fake` operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpFake {
    /// How many: 1 to [`MAX_FAKE_DATAGRAMS`].
    pub count: u8,
    pub ttl: u8,
    pub payload: UdpPayload,
}

/// What the datagrams of `udp-fake` carry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UdpPayload {
    /// 64 zero bytes (as in byedpi): no protocol's packet, so a server that
    /// gets one ignores it.
    Zero64,
    /// The bytes of a file, read when the operation was built: one datagram.
    File { path: String, bytes: Arc<[u8]> },
}

impl UdpPayload {
    pub fn bytes(&self) -> &[u8] {
        match self {
            UdpPayload::Zero64 => &[0; 64],
            UdpPayload::File { bytes, .. } => bytes,
        }
    }
}

/// The `fake` operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fake {
    pub at: Position,
    /// TTL of the fake segment: it has to pass the DPI box and die before
    /// the server. `None` is the socket's own TTL, only with `md5sig`: the
    /// segment reaches the server, which drops it for its signature.
    pub ttl: Option<FakeTtl>,
    /// Sign the fake segment (`TCP_MD5SIG`, RFC 2385): a server that checks
    /// the option and has no key for the connection, as Linux does, drops it.
    pub md5sig: bool,
    pub payload: FakePayload,
    pub tls_mod: TlsMod,
}

impl Fake {
    /// Whether the position alone tells that the segment holds no fake name:
    /// an `auto` payload is the real message but for the name, and the last
    /// byte of a part that ends inside the name is the real one.
    pub fn ends_before_the_name(&self) -> bool {
        let ends_early = match self.at.base {
            Base::Marker(Marker::Host) => self.at.delta <= 1,
            Base::Marker(Marker::SniExt | Marker::Method) => self.at.delta <= 0,
            _ => false,
        };
        ends_early && matches!(self.payload, FakePayload::Auto { .. })
    }
}

/// What `config check`, `run` and `plan` say of the strategy's `fake`s that
/// change nothing ([`Fake::ends_before_the_name`]).
pub fn fake_warnings(ops: &[Op]) -> impl Iterator<Item = String> {
    ops.iter().filter_map(|op| match op {
        Op::Fake(f) if f.ends_before_the_name() => Some(format!(
            "the fake at `{}` holds no fake name: with an `auto` payload it is the real message up to there (`midsld` or `endhost` reach into the name)",
            f.at
        )),
        _ => None,
    })
}

/// The TTL of a fake segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FakeTtl {
    Fixed(u8),
    /// One less than the hop distance to the server, which the program
    /// measures; [`compile`] takes [`DEFAULT_FAKE_TTL`] ([`with_auto_ttl`]
    /// puts the measured one in).
    Auto,
}

impl fmt::Display for FakeTtl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FakeTtl::Fixed(ttl) => write!(f, "{ttl}"),
            FakeTtl::Auto => f.write_str("auto"),
        }
    }
}

/// Whether an operation of `ops` has `ttl=auto`.
pub fn has_auto_ttl(ops: &[Op]) -> bool {
    ops.iter()
        .any(|op| matches!(op, Op::Fake(f) if f.ttl == Some(FakeTtl::Auto)))
}

/// `ops` with `ttl` in place of every `ttl=auto`.
pub fn with_auto_ttl(ops: &[Op], ttl: u8) -> Vec<Op> {
    let mut ops = ops.to_vec();
    for op in &mut ops {
        if let Op::Fake(f) = op
            && f.ttl == Some(FakeTtl::Auto)
        {
            f.ttl = Some(FakeTtl::Fixed(ttl));
        }
    }
    ops
}

/// Where the bytes of a fake segment come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FakePayload {
    /// The real first message with another host name in it, of the same
    /// length: `sni` fitted to the length of the real name, or random
    /// letters in place of the real ones when `None`. Random bytes when the
    /// message is neither a ClientHello nor an HTTP request.
    Auto { sni: Option<String> },
    /// Random bytes.
    Random,
    /// The bytes of a file, read when the operation was built; zeros past
    /// its end. The fake segment begins with byte `offset` of the file
    /// (byedpi `--fake-offset`); without one, with the byte at the
    /// segment's own place in the message, so the file reads like a whole
    /// first message.
    File {
        path: String,
        bytes: Arc<[u8]>,
        offset: Option<usize>,
    },
}

/// `tls_mod` of a `fake` with an `auto` payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TlsMod {
    /// Every field but the name is the real ClientHello's.
    #[default]
    Orig,
    /// The client random and the session id are random too.
    Rand,
}

/// The changes `http-mod` makes to the Host header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HttpMod {
    /// The header name becomes `hOsT`.
    pub header_case: bool,
    /// Every other byte of the host name, from the first, becomes upper
    /// case (`blocked.example` -> `BlOcKeD.ExAmPlE`).
    pub domain_case: bool,
    /// The whitespace between `Host:` and the value is moved after the
    /// value as tabs (`Host: x` -> `Host:x\t`).
    pub remove_space: bool,
}

/// What an operation needs from the executor (strateji-dili.md, "Yetenek
/// modeli"). The socket executor provides all of these; the basic self-test
/// checks the ones that depend on the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Capability {
    /// A separate `send()` produces a separate segment.
    SegmentBoundary,
    /// Per-send `IP_TTL` / `IPV6_UNICAST_HOPS` (self-test ST2).
    PerSendTtl,
    /// "The kernel has sent these bytes" via `TCP_INFO` (self-test ST1).
    SendConfirm,
    /// `MSG_OOB` (self-test ST3).
    Oob,
    /// A retransmission carries what was written to a spliced page after
    /// its first transmission (deep self-test ST7); `fake` needs it.
    SpliceFake,
    /// A peer without the key drops a `TCP_MD5SIG`-signed segment (deep
    /// self-test ST8); `fake` with `md5sig` needs it.
    Md5Sig,
}

impl Capability {
    /// The capability's name in logs and messages.
    pub fn name(self) -> &'static str {
        match self {
            Capability::SegmentBoundary => "SegmentBoundary",
            Capability::PerSendTtl => "PerSendTtl",
            Capability::SendConfirm => "SendConfirm",
            Capability::Oob => "Oob",
            Capability::SpliceFake => "SpliceFake",
            Capability::Md5Sig => "Md5Sig",
        }
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl Op {
    /// The operation's name in the strategy language.
    pub fn name(&self) -> &'static str {
        match self {
            Op::Split { .. } => "split",
            Op::Disorder { .. } => "disorder",
            Op::Oob { .. } => "oob",
            Op::Disoob { .. } => "disoob",
            Op::Fake(_) => "fake",
            Op::Tlsrec { .. } => "tlsrec",
            Op::Tlsminor { .. } => "tlsminor",
            Op::HttpMod(_) => "http-mod",
            Op::UdpFake(_) => "udp-fake",
        }
    }

    /// The operation's position; `None` for `tlsminor` and `http-mod`.
    pub fn at(&self) -> Option<Position> {
        match *self {
            Op::Split { at }
            | Op::Disorder { at, .. }
            | Op::Oob { at, .. }
            | Op::Disoob { at, .. }
            | Op::Tlsrec { at }
            | Op::Fake(Fake { at, .. }) => Some(at),
            Op::Tlsminor { .. } | Op::HttpMod(_) | Op::UdpFake(_) => None,
        }
    }

    /// A stage-2 operation: it cuts the stream into segments.
    pub fn is_segment(&self) -> bool {
        matches!(
            self,
            Op::Split { .. }
                | Op::Disorder { .. }
                | Op::Oob { .. }
                | Op::Disoob { .. }
                | Op::Fake(_)
        )
    }

    /// Sends urgent data.
    pub fn is_oob(&self) -> bool {
        matches!(self, Op::Oob { .. } | Op::Disoob { .. })
    }

    /// Sends fake bytes.
    pub fn is_fake(&self) -> bool {
        matches!(self, Op::Fake(_))
    }

    /// Whether the operation works on UDP datagrams; every other one works
    /// on a TCP connection.
    pub fn is_udp(&self) -> bool {
        matches!(self, Op::UdpFake(_))
    }

    /// The operation's intervention level: 1 (`split`, `tlsminor`,
    /// `http-mod`), 2 (`oob`, `tlsrec`), 3 (`disorder`, `disoob`) or 4
    /// (`fake`, `udp-fake`). A
    /// strategy's level is the highest of its operations; `meltem search`
    /// prefers the lowest.
    pub fn level(&self) -> u8 {
        match self {
            Op::Split { .. } | Op::Tlsminor { .. } | Op::HttpMod(_) => 1,
            Op::Oob { .. } | Op::Tlsrec { .. } => 2,
            Op::Disorder { .. } | Op::Disoob { .. } => 3,
            Op::Fake(_) | Op::UdpFake(_) => 4,
        }
    }

    /// What the operation needs from the executor. Every segment operation
    /// waits until a part has left before sending the next one.
    pub fn requires(&self) -> &'static [Capability] {
        use Capability::*;
        match self {
            Op::Split { .. } => &[SegmentBoundary, SendConfirm],
            Op::Disorder { .. } => &[SegmentBoundary, SendConfirm, PerSendTtl],
            Op::Oob { .. } => &[SegmentBoundary, SendConfirm, Oob],
            Op::Disoob { .. } => &[SegmentBoundary, SendConfirm, PerSendTtl, Oob],
            Op::Fake(Fake { md5sig: false, .. }) => {
                &[SegmentBoundary, SendConfirm, PerSendTtl, SpliceFake]
            }
            Op::Fake(Fake { ttl: None, .. }) => &[SegmentBoundary, SendConfirm, SpliceFake, Md5Sig],
            Op::Fake(_) => &[SegmentBoundary, SendConfirm, PerSendTtl, SpliceFake, Md5Sig],
            Op::Tlsrec { .. } | Op::Tlsminor { .. } | Op::HttpMod(_) => &[],
            Op::UdpFake(_) => &[PerSendTtl],
        }
    }
}

/// The intervention level of a strategy: the highest level of its
/// operations, 0 for none (plain sending).
pub fn level(ops: &[Op]) -> u8 {
    ops.iter().map(Op::level).max().unwrap_or(0)
}

impl fmt::Display for Op {
    /// The short form: `split@host+1`, `disorder@1;ttl=3`, `oob@host+1`,
    /// `tlsminor;value=1`, `http-mod;header_case;remove_space`,
    /// `fake@endhost;ttl=5;sni=www.example.org`, `fake@endhost;md5sig`,
    /// `udp-fake;count=3`.
    /// Parameters are written only when they differ from the default (of the
    /// `ttl` of a `fake` with `md5sig`: none).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())?;
        if let Some(at) = self.at() {
            write!(f, "@{at}")?;
        }
        match *self {
            Op::Disorder { ttl, .. } | Op::Disoob { ttl, .. } if ttl != DEFAULT_DISORDER_TTL => {
                write!(f, ";ttl={ttl}")?;
            }
            _ => {}
        }
        if let Op::Fake(fake) = self {
            if let Some(ttl) = fake.ttl
                && (fake.md5sig || ttl != FakeTtl::Fixed(DEFAULT_FAKE_TTL))
            {
                write!(f, ";ttl={ttl}")?;
            }
            if fake.md5sig {
                f.write_str(";md5sig")?;
            }
            match &fake.payload {
                FakePayload::Auto { sni: None } => {}
                FakePayload::Auto { sni: Some(sni) } => write!(f, ";sni={sni}")?,
                FakePayload::Random => f.write_str(";payload=random")?,
                FakePayload::File { path, offset, .. } => {
                    write!(f, ";payload=file:{path}")?;
                    if let Some(offset) = offset {
                        write!(f, ";offset={offset}")?;
                    }
                }
            }
            if fake.tls_mod == TlsMod::Rand {
                f.write_str(";tls_mod=rand")?;
            }
        }
        if let Op::UdpFake(fake) = self {
            if fake.count != 1 {
                write!(f, ";count={}", fake.count)?;
            }
            if fake.ttl != DEFAULT_FAKE_TTL {
                write!(f, ";ttl={}", fake.ttl)?;
            }
            if let UdpPayload::File { path, .. } = &fake.payload {
                write!(f, ";payload=file:{path}")?;
            }
        }
        match *self {
            Op::Oob { byte, .. } | Op::Disoob { byte, .. } if byte != DEFAULT_OOB_BYTE => {
                write!(f, ";byte={byte}")?;
            }
            Op::Tlsminor { value } => write!(f, ";value={value}")?,
            Op::HttpMod(m) => {
                for (on, flag) in [
                    (m.header_case, "header_case"),
                    (m.domain_case, "domain_case"),
                    (m.remove_space, "remove_space"),
                ] {
                    if on {
                        write!(f, ";{flag}")?;
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
}

/// Why an operation was left out of a plan. Skipping is not an error: the
/// plan stays valid and the reason goes to the connection's result record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkipReason {
    /// The first bytes are not a complete TLS ClientHello, so no record
    /// operation (`tlsrec`) applies.
    NotTls,
    /// The first bytes are neither a complete TLS ClientHello nor a complete
    /// HTTP request head, so no marker can be resolved.
    NoMarkers,
    /// The first bytes are not an HTTP request head with a Host header, so
    /// `http-mod` does not apply.
    NotHttp,
    /// The marker does not exist in this message (for example no SNI).
    MarkerMissing(Marker),
    /// The resolved offset is `<= 0` or `>= len` of the buffer it applies to.
    OutOfRange { offset: i64, len: usize },
    /// Another segment operation already ends at this offset.
    DuplicateOffset(usize),
    /// `tlsrec` offset is outside the ClientHello's record payload.
    OutsideRecord(usize),
}

/// One step for an executor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Set the socket's TTL / hop limit for the following sends.
    SetTtl(u8),
    /// Sign the following sends (`TCP_MD5SIG`) with a key the peer does not
    /// have.
    SetMd5Sig,
    /// Write `data[range]` with one `send()`.
    Send(Range<usize>),
    /// Write `data[range]` followed by the extra byte as urgent data
    /// (`MSG_OOB`). The byte is not part of `data`: the receiver's
    /// TCP removes it from the stream.
    SendOob(Range<usize>, u8),
    /// Queue `fake[range]` of the plan from a page of memory, without a
    /// copy. The next `WaitSent` waits until the kernel has sent it and then
    /// writes `data[range]` over the page: the real bytes go out as the
    /// retransmission of the same sequence range. Only under a `SetTtl` or a
    /// `SetMd5Sig`.
    SendFake(Range<usize>),
    /// Wait until the kernel has no unsent bytes (`tcpi_notsent_bytes == 0`).
    WaitSent,
    /// Restore the TTL saved before the first `SetTtl` and stop signing.
    Restore,
}

/// The step on one line, as [`Plan::listing`] names it: `send 0..120`.
impl core::fmt::Display for Step {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Step::SetTtl(t) => write!(f, "set_ttl {t}"),
            Step::SetMd5Sig => f.write_str("set_md5sig"),
            Step::Send(r) => write!(f, "send {}..{}", r.start, r.end),
            Step::SendOob(r, b) => write!(f, "send_oob {}..{} +{b}", r.start, r.end),
            Step::SendFake(r) => write!(f, "send_fake {}..{}", r.start, r.end),
            Step::WaitSent => f.write_str("wait_sent"),
            Step::Restore => f.write_str("restore"),
        }
    }
}

/// A compiled plan for one connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The bytes to send, after stage-1 transforms.
    pub data: Vec<u8>,
    /// Executor steps. Invariants (checked by [`Plan::validate`]):
    /// - the ranges of the sends (`Send`, `SendOob`, `SendFake`) are
    ///   non-empty, in order, and cover `0..data.len()` exactly once;
    /// - a `WaitSent` comes between any two sends and before every
    ///   `Restore`, `SetTtl` and `SetMd5Sig` that follows a send;
    /// - every `SetTtl` and `SetMd5Sig` is matched by a later `Restore`;
    /// - a `SendFake` comes only between a `SetTtl` or a `SetMd5Sig` and its
    ///   `Restore` (unsigned and with the socket's own TTL the server would
    ///   take the fake bytes), and `fake` is then as long as `data`.
    pub steps: Vec<Step>,
    /// The bytes the `SendFake` steps send, at the offsets of the real
    /// bytes they stand in for. Empty without a `SendFake`; else as long as
    /// `data`, zero outside the `SendFake` ranges. Where a part ends before
    /// the name does, its last byte is the real one (not with
    /// `payload=file`, whose bytes are sent as they are): the executor then
    /// marks the end of the segment, so that the kernel does not join it
    /// with the rest of the name when it has to send both again.
    pub fake: Vec<u8>,
    /// The parts of `fake` that are to be random: [`Plan::fill_random`]
    /// fills them. Until then they hold placeholders (`0`, or `x` for a
    /// letter), so that a plan is the same for the same input.
    pub fake_random: Vec<(Range<usize>, RandomKind)>,
    /// Stage-1 transforms that were applied, as indexes into the op list.
    pub applied: Vec<usize>,
    /// Operations left out, as (index into the op list, reason).
    pub skipped: Vec<(usize, SkipReason)>,
}

/// What a random part of [`Plan::fake`] holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RandomKind {
    /// Any bytes.
    Bytes,
    /// Lower-case letters (part of a host name).
    Letters,
}

/// A violated plan invariant.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid plan: {0}")]
pub struct InvalidPlan(pub &'static str);

impl Plan {
    /// A plan that sends `data` unchanged in one part.
    pub fn passthrough(data: Vec<u8>) -> Plan {
        let steps = if data.is_empty() {
            Vec::new()
        } else {
            vec![Step::Send(0..data.len())]
        };
        Plan {
            data,
            steps,
            fake: Vec::new(),
            fake_random: Vec::new(),
            applied: Vec::new(),
            skipped: Vec::new(),
        }
    }

    /// Fill the random parts of the fake bytes: `random` is called once per
    /// part and must fill the slice it gets with random bytes.
    pub fn fill_random(&mut self, mut random: impl FnMut(&mut [u8])) {
        for (range, kind) in &self.fake_random {
            let Some(part) = self.fake.get_mut(range.clone()) else {
                continue;
            };
            random(part);
            if *kind == RandomKind::Letters {
                for b in part {
                    *b = b'a'.saturating_add(*b % 26);
                }
            }
        }
    }

    /// Whether the plan sends fake bytes.
    pub fn has_fake(&self) -> bool {
        self.steps.iter().any(|s| matches!(s, Step::SendFake(_)))
    }

    /// Lengths of the parts the plan sends, in order.
    pub fn part_lengths(&self) -> Vec<usize> {
        self.steps
            .iter()
            .filter_map(|s| match s {
                Step::Send(r) | Step::SendOob(r, _) | Step::SendFake(r) => Some(r.len()),
                _ => None,
            })
            .collect()
    }

    /// A stable text listing of the plan, one item per line: `data N`, then
    /// `applied I` / `skipped I REASON` per op index, then the steps
    /// (`set_ttl N`, `set_md5sig`, `send A..B`, `send_oob A..B +BYTE`,
    /// `send_fake A..B`, `wait_sent`, `restore`), then
    /// `fake_random A..B KIND` per random part of the fake bytes. Golden
    /// tests and `meltem plan` use it.
    pub fn listing(&self) -> String {
        use core::fmt::Write as _;
        let mut out = String::new();
        // Writing to a String cannot fail.
        let _ = writeln!(out, "{:<16}{}", "data", self.data.len());
        for i in &self.applied {
            let _ = writeln!(out, "{:<16}{i}", "applied");
        }
        for (i, reason) in &self.skipped {
            let _ = writeln!(out, "{:<16}{i} {reason:?}", "skipped");
        }
        for step in &self.steps {
            let _ = match step {
                Step::SetTtl(t) => writeln!(out, "{:<16}{t}", "set_ttl"),
                Step::SetMd5Sig => writeln!(out, "set_md5sig"),
                Step::Send(r) => writeln!(out, "{:<16}{}..{}", "send", r.start, r.end),
                Step::SendOob(r, b) => {
                    writeln!(out, "{:<16}{}..{} +{b}", "send_oob", r.start, r.end)
                }
                Step::SendFake(r) => {
                    writeln!(out, "{:<16}{}..{}", "send_fake", r.start, r.end)
                }
                Step::WaitSent => writeln!(out, "wait_sent"),
                Step::Restore => writeln!(out, "restore"),
            };
        }
        for (r, kind) in &self.fake_random {
            let kind = match kind {
                RandomKind::Bytes => "bytes",
                RandomKind::Letters => "letters",
            };
            let _ = writeln!(out, "{:<16}{}..{} {kind}", "fake_random", r.start, r.end);
        }
        out
    }

    /// Check the invariants documented on [`Plan::steps`].
    pub fn validate(&self) -> Result<(), InvalidPlan> {
        let mut next = 0usize;
        // Bytes were sent since the last WaitSent.
        let mut unconfirmed = false;
        // A SetTtl or a SetMd5Sig is waiting for its Restore.
        let mut changed = false;
        for step in &self.steps {
            if matches!(step, Step::SendFake(_)) {
                if !changed {
                    return Err(InvalidPlan("SendFake without a SetTtl or a SetMd5Sig"));
                }
                if self.fake.len() != self.data.len() {
                    return Err(InvalidPlan("fake bytes are not as long as the data"));
                }
            }
            match step {
                Step::Send(r) | Step::SendOob(r, _) | Step::SendFake(r) => {
                    if unconfirmed {
                        return Err(InvalidPlan("two sends without a WaitSent between them"));
                    }
                    if r.start != next {
                        return Err(InvalidPlan("send ranges are not contiguous from 0"));
                    }
                    if r.end <= r.start {
                        return Err(InvalidPlan("empty send range"));
                    }
                    next = r.end;
                    unconfirmed = true;
                }
                Step::WaitSent => unconfirmed = false,
                Step::SetTtl(_) | Step::SetMd5Sig => {
                    if unconfirmed {
                        return Err(InvalidPlan(
                            "SetTtl or SetMd5Sig after a send without a WaitSent",
                        ));
                    }
                    changed = true;
                }
                Step::Restore => {
                    if unconfirmed {
                        return Err(InvalidPlan("Restore after a send without a WaitSent"));
                    }
                    if !changed {
                        return Err(InvalidPlan("Restore without a SetTtl or a SetMd5Sig"));
                    }
                    changed = false;
                }
            }
        }
        if next != self.data.len() {
            return Err(InvalidPlan("send ranges do not cover the whole buffer"));
        }
        if changed {
            return Err(InvalidPlan("SetTtl or SetMd5Sig without a later Restore"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(len: usize, steps: Vec<Step>) -> Plan {
        Plan {
            data: vec![0; len],
            steps,
            fake: Vec::new(),
            fake_random: Vec::new(),
            applied: Vec::new(),
            skipped: Vec::new(),
        }
    }

    #[test]
    fn valid_plans() {
        assert_eq!(Plan::passthrough(vec![1, 2, 3]).validate(), Ok(()));
        assert_eq!(Plan::passthrough(Vec::new()).validate(), Ok(()));
        let split = plan(
            10,
            vec![Step::Send(0..4), Step::WaitSent, Step::Send(4..10)],
        );
        assert_eq!(split.validate(), Ok(()));
        let disorder = plan(
            10,
            vec![
                Step::SetTtl(1),
                Step::Send(0..4),
                Step::WaitSent,
                Step::Restore,
                Step::Send(4..10),
            ],
        );
        assert_eq!(disorder.validate(), Ok(()));
        assert_eq!(disorder.part_lengths(), vec![4, 6]);
        for before in [
            vec![Step::SetMd5Sig],
            vec![Step::SetTtl(8)],
            vec![Step::SetTtl(8), Step::SetMd5Sig],
        ] {
            let mut steps = before;
            steps.extend([
                Step::SendFake(0..4),
                Step::WaitSent,
                Step::Restore,
                Step::Send(4..10),
            ]);
            let mut fake = plan(10, steps);
            fake.fake = vec![1; 10];
            assert_eq!(fake.validate(), Ok(()), "{:?}", fake.steps);
        }
    }

    #[test]
    fn invalid_plans() {
        let cases = [
            plan(10, vec![Step::Send(0..4), Step::Send(4..10)]),
            plan(
                10,
                vec![Step::Send(0..4), Step::WaitSent, Step::Send(5..10)],
            ),
            plan(10, vec![Step::Send(0..4)]),
            plan(
                10,
                vec![Step::Send(0..0), Step::WaitSent, Step::Send(0..10)],
            ),
            plan(
                10,
                vec![
                    Step::SetTtl(1),
                    Step::Send(0..4),
                    Step::Restore,
                    Step::Send(4..10),
                ],
            ),
            plan(10, vec![Step::SetTtl(1), Step::Send(0..10), Step::WaitSent]),
            plan(10, vec![Step::Restore, Step::Send(0..10)]),
            // The signature is never removed.
            plan(10, vec![Step::SetMd5Sig, Step::Send(0..10), Step::WaitSent]),
            // Set while the bytes before it may still be unsent.
            plan(
                10,
                vec![
                    Step::Send(0..4),
                    Step::SetMd5Sig,
                    Step::WaitSent,
                    Step::Send(4..10),
                    Step::WaitSent,
                    Step::Restore,
                ],
            ),
            // Fake bytes the server would take: the Restore came before.
            Plan {
                fake: vec![1; 10],
                ..plan(
                    10,
                    vec![
                        Step::SetMd5Sig,
                        Step::Restore,
                        Step::SendFake(0..4),
                        Step::WaitSent,
                        Step::Send(4..10),
                    ],
                )
            },
            plan(
                10,
                vec![
                    Step::Send(0..4),
                    Step::SetTtl(1),
                    Step::WaitSent,
                    Step::Send(4..10),
                ],
            ),
        ];
        for (i, p) in cases.iter().enumerate() {
            assert!(
                p.validate().is_err(),
                "case {i} should be invalid: {:?}",
                p.steps
            );
        }
    }

    #[test]
    fn display_short_form() {
        let host1 = Position {
            base: Base::Marker(Marker::Host),
            delta: 1,
        };
        assert_eq!(Op::Split { at: host1 }.to_string(), "split@host+1");
        let one = Position {
            base: Base::Abs(1),
            delta: 0,
        };
        assert_eq!(Op::Disorder { at: one, ttl: 1 }.to_string(), "disorder@1");
        assert_eq!(
            Op::Disorder { at: one, ttl: 3 }.to_string(),
            "disorder@1;ttl=3"
        );
        let back = Position {
            base: Base::Abs(-1),
            delta: -2,
        };
        assert_eq!(Op::Tlsrec { at: back }.to_string(), "tlsrec@-1-2");
    }

    #[test]
    fn op_levels() {
        let levels = [
            ("split@1", 1),
            ("tlsminor;value=1", 1),
            ("http-mod;header_case", 1),
            ("oob@1", 2),
            ("tlsrec@1", 2),
            ("disorder@1", 3),
            ("disoob@1", 3),
            ("udp-fake", 4),
            ("fake@1", 4),
            ("fake@1;md5sig", 4),
        ];
        for (s, want) in levels {
            let ops = parse_short(s).unwrap();
            assert_eq!(ops[0].level(), want, "{s}");
            assert_eq!(level(&ops), want, "{s}");
        }
    }

    #[test]
    fn what_a_fake_requires_follows_its_parameters() {
        use Capability::*;
        for (s, want) in [
            (
                "fake@1",
                &[SegmentBoundary, SendConfirm, PerSendTtl, SpliceFake][..],
            ),
            (
                "fake@1;md5sig",
                &[SegmentBoundary, SendConfirm, SpliceFake, Md5Sig],
            ),
            (
                "fake@1;ttl=8;md5sig",
                &[SegmentBoundary, SendConfirm, PerSendTtl, SpliceFake, Md5Sig],
            ),
        ] {
            assert_eq!(parse_short(s).unwrap()[0].requires(), want, "{s}");
        }
    }

    #[test]
    fn strategy_level_is_the_heaviest_op() {
        assert_eq!(level(&[]), 0);
        let level_of = |s: &str| level(&parse_short(s).unwrap());
        assert_eq!(level_of("tlsrec@sniext,split@host+1"), 2);
        assert_eq!(level_of("split@1,disorder@host+1"), 3);
        assert_eq!(level_of("split@1,split@5"), 1);
    }
}
