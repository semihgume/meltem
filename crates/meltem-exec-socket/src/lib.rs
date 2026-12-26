//! Linux socket executor: puts a [`Plan`] on the wire through ordinary socket
//! calls on a connected tokio `TcpStream`.
//!
//! - every `Send` step is one `send(MSG_EOR)` after `writable().await`; the
//!   flag keeps the parts apart also when the kernel sends them again;
//! - a `SendOob` step is one `send(MSG_OOB)` of the part plus its urgent
//!   byte, so the urgent pointer marks that extra byte; of a part longer than
//!   4096 bytes only the last 512 go out that way, after the rest was sent;
//! - `WaitSent` polls `TCP_INFO` until `tcpi_notsent_bytes == 0`, starting at
//!   1 ms and doubling up to 10 ms between polls; after 500 ms the plan fails
//!   with [`ExecError::WaitSentTimeout`] and the caller closes the connection;
//! - a `SendFake` step queues its fake bytes from a page of memory without a
//!   copy; the `WaitSent` after it also waits until the interface has let
//!   go of the segment (the socket's send memory is back to what it was
//!   before the plan) and then writes the real bytes over the page, so the
//!   kernel's retransmission carries them, and the first transmission did
//!   not;
//! - `SetMd5Sig` signs the sends after it (`TCP_MD5SIG`) with a random key,
//!   so a peer that checks the option drops them;
//! - the TTL saved before the first `SetTtl` is restored and the signature
//!   removed by a guard on every path, errors and cancellation included; the
//!   guard first writes the real bytes over a fake page that still holds
//!   fake ones.
//!
//! The system calls sit behind the [`Socket`] trait so the step sequence can
//! be tested against a recording fake. This is the only crate that may use
//! `unsafe`; every block has a `// SAFETY:` comment. It also holds the one
//! process-level call meltem needs, [`raise_nofile_limit`], the kernel
//! self-tests ([`selftest`]), the primitive behind fake packets
//! ([`FakePage`], [`set_md5`]), the datagrams with a TTL of their own behind
//! `udp-fake` ([`send_with_ttl`]) and the hop-distance probes of
//! `meltem diagnose` ([`syn_probe`], [`udp_probe`], with the socket error
//! queue: [`set_recv_err`], [`recv_err`]).
#![deny(unsafe_op_in_unsafe_fn)]

use std::io;
use std::time::Duration;

pub use meltem_strategy::{Plan, Step};

mod exec;
mod fake;
mod rlimit;
pub mod selftest;
mod sys;
mod trace;
mod udp;
mod wire;

pub use exec::execute;
pub use fake::{FakePage, set_md5};
pub use rlimit::{NOFILE_TARGET_MAX, NofileLimit, raise_nofile_limit};
pub use sys::{
    TcpInfo, TokioSocket, set_recv_err, set_recv_err_sock, set_user_timeout, tcp_info, try_peek,
};
pub use trace::{IcmpError, Origin, SynProbe, UdpProbe, recv_err, syn_probe, udp_probe};
pub use udp::send_with_ttl;

/// The socket operations an executor needs.
pub trait Socket {
    /// Current unicast TTL (IPv4) or hop limit (IPv6) of the socket.
    fn ttl(&self) -> io::Result<u8>;
    /// Set the unicast TTL / hop limit. On an IPv6 socket that may carry
    /// v4-mapped traffic, both `IP_TTL` and `IPV6_UNICAST_HOPS` are set.
    fn set_ttl(&self, ttl: u8) -> io::Result<()>;
    /// Sign the segments sent from now on with a key the peer does not have
    /// (`TCP_MD5SIG`), or stop signing. A retransmission is signed or not
    /// by what holds when it is sent, not when it was queued.
    fn set_md5sig(&self, on: bool) -> io::Result<()>;
    /// `tcpi_notsent_bytes` from `TCP_INFO`. Fails with
    /// `io::ErrorKind::Unsupported` if the kernel's `tcp_info` is too short to
    /// contain the field (a zero there would mean "all sent" and silently
    /// break the wait).
    fn notsent_bytes(&self) -> io::Result<u32>;
    /// Write all of `data`; returns how many `send()` calls it took (1 unless
    /// the send buffer was full). What is sent afterwards never joins the
    /// last segment, not even when the kernel sends both again.
    fn send_part(&self, data: &[u8]) -> impl Future<Output = io::Result<u32>>;
    /// Write all of `data` followed by `byte` as TCP urgent data
    /// (`MSG_OOB`): the urgent pointer marks `byte`, which the peer removes
    /// from the stream. Returns the number of `send()` calls, as
    /// [`Socket::send_part`].
    fn send_oob(&self, data: &[u8], byte: u8) -> impl Future<Output = io::Result<u32>>;

    /// The send memory that packets below TCP still hold (`sk_wmem_alloc`):
    /// it falls back to what it was before a send once the driver has sent
    /// the segment and freed it. `notsent_bytes` reaches zero as soon as
    /// TCP has handed a segment down, which is before that.
    fn send_memory(&self) -> io::Result<u32>;

    /// Memory whose bytes can be queued without a copy and rewritten
    /// afterwards.
    type Page;
    /// A page that holds `fake`.
    fn fake_page(&self, fake: &[u8]) -> io::Result<Self::Page>;
    /// Send the first `len` bytes of `page` by reference; returns the number
    /// of pieces they went out in, as [`Socket::send_part`]. With `last`,
    /// the last one is copied from there into the same segment instead:
    /// only a copied byte can carry the mark that keeps the next part out
    /// of the segment, and it is never rewritten.
    fn splice_page(
        &self,
        page: &Self::Page,
        len: usize,
        last: Option<u8>,
    ) -> impl Future<Output = io::Result<u32>>;
    /// Write `real` over the start of `page`: what the kernel retransmits
    /// from now on.
    fn rewrite_page(&self, page: &mut Self::Page, real: &[u8]) -> io::Result<()>;
}

/// Executor timing. The defaults are starting values, not measured limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecConfig {
    pub wait_timeout: Duration,
    pub poll_first: Duration,
    pub poll_max: Duration,
}

impl Default for ExecConfig {
    fn default() -> Self {
        ExecConfig {
            wait_timeout: Duration::from_millis(500),
            poll_first: Duration::from_millis(1),
            poll_max: Duration::from_millis(10),
        }
    }
}

/// What an execution did, for the connection's result record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecReport {
    /// Length of each part, in order.
    pub parts: Vec<usize>,
    /// `send()` calls per part, in order.
    pub sends: Vec<u32>,
    /// `TCP_INFO` polls per `WaitSent`, in order.
    pub polls: Vec<u32>,
    /// False if some part took more than one `send()`: its segment boundary
    /// is then not guaranteed ("boundary not guaranteed" in the log).
    pub boundaries_guaranteed: bool,
    /// How long each step took, in the order of the plan.
    pub took: Vec<Duration>,
}

/// Why an execution stopped.
#[derive(Debug, thiserror::Error)]
pub enum ExecError {
    #[error("socket error: {0}")]
    Io(#[from] io::Error),
    #[error("wait-sent timeout: {notsent} bytes still unsent after {waited:?}")]
    WaitSentTimeout { notsent: u32, waited: Duration },
    #[error("the fake bytes had not left the interface after {waited:?}")]
    FakeNotOut { waited: Duration },
    #[error("plan rejected: {0}")]
    InvalidPlan(#[from] meltem_strategy::InvalidPlan),
}
