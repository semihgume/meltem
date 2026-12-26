//! Kernel self-tests: checks on loopback that the socket calls the executor
//! relies on work on this kernel, so a technique that would silently do
//! nothing is turned off instead.
//!
//! Basic ([`run_basic`], quick): ST1 (`TCP_INFO` covers
//! `tcpi_notsent_bytes`), ST2 (per-send TTL / hop limit), ST3 (`MSG_OOB`,
//! and the peer removes the urgent byte), ST4 (`TCP_MD5SIG` can be set),
//! ST5 (`vmsplice` + `splice` into a socket), ST9 (`SO_ATTACH_FILTER`) and
//! ST10 (system settings, information only).
//!
//! Deep ([`run_deep`], a few hundred milliseconds: it waits for a
//! retransmission): ST8 (a peer without the key drops a signed segment) and
//! ST7 (the retransmission carries what was written to the spliced page
//! afterwards).
//!
//! All ([`run_all`]): also ST6 (the TTL lands on the right segment), which
//! needs a network namespace and a TUN device and is not a loopback test.
//!
//! The tests use blocking sockets with short timeouts and never panic.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsFd;
use std::thread;
use std::time::{Duration, Instant};

use meltem_strategy::Capability;
use socket2::{Domain, SockFilter, SockRef, Socket, Type};

use crate::fake::{FakePage, set_md5};
use crate::{sys, wire};

/// Capabilities the socket executor provides when the kernel passes the
/// self-test. `SegmentBoundary` has no self-test: one `send()` per part with
/// `TCP_NODELAY` and a wait in between, and `MSG_EOR` for what is sent
/// again, were checked on the wire of a test network.
pub const CAPABILITIES: &[Capability] = &[
    Capability::SegmentBoundary,
    Capability::PerSendTtl,
    Capability::SendConfirm,
    Capability::Oob,
];

/// Capabilities only the deep self-test can show ([`run_deep`]): `fake`
/// needs `SpliceFake`, and with `md5sig` also `Md5Sig`.
pub const DEEP_CAPABILITIES: &[Capability] = &[Capability::SpliceFake, Capability::Md5Sig];

/// Everything the socket executor provides on a kernel that passes every
/// self-test: [`CAPABILITIES`] and [`DEEP_CAPABILITIES`].
pub const PROVIDED: &[Capability] = &[
    Capability::SegmentBoundary,
    Capability::PerSendTtl,
    Capability::SendConfirm,
    Capability::Oob,
    Capability::SpliceFake,
    Capability::Md5Sig,
];

/// Limit for every blocking step of a test.
const STEP_TIMEOUT: Duration = Duration::from_millis(500);

/// Limit for the retransmission of the deep test: the first one comes after
/// the kernel's minimum retransmission timeout (200 ms), later ones after
/// twice the wait before.
const RETRANSMIT_TIMEOUT: Duration = Duration::from_secs(3);

/// How long the deep test gives a signed segment to show up at a peer that
/// should drop it. Shorter than the first retransmission.
const DROP_WAIT: Duration = Duration::from_millis(50);

/// Bytes the deep test sends.
const FAKE_LEN: usize = 64;

/// The outcome of one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Pass,
    Fail,
    /// Information only (ST10).
    Info,
    /// It could not be run here (ST6): nothing is taken away.
    Skipped,
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Status::Pass => "pass",
            Status::Fail => "FAIL",
            Status::Info => "info",
            Status::Skipped => "skip",
        })
    }
}

/// One check and its result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    /// `ST1`, `ST2`, ...
    pub id: &'static str,
    pub title: &'static str,
    /// The capability a failure takes away, if any.
    pub capability: Option<Capability>,
    pub status: Status,
    /// What was measured, or why it failed.
    pub detail: String,
    /// A deep check: passing it is what shows its capability, if that is
    /// one of [`DEEP_CAPABILITIES`].
    pub deep: bool,
}

/// The results of [`run_basic`] or [`run_deep`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub checks: Vec<Check>,
    pub elapsed: Duration,
    /// Capabilities taken for granted whatever the checks say
    /// (`--force-capability`, for debugging).
    pub forced: Vec<Capability>,
}

impl Report {
    /// The checks that failed.
    pub fn failed(&self) -> impl Iterator<Item = &Check> {
        self.checks.iter().filter(|c| c.status == Status::Fail)
    }

    /// Whether a failed check took away one of [`CAPABILITIES`], or in a
    /// deep report one of [`DEEP_CAPABILITIES`]. A failure of a check that
    /// no operation of this version needs (ST9), or of ST4 or ST5 in a basic
    /// report, does not count.
    pub fn lost_a_capability(&self) -> bool {
        let deep = self.is_deep();
        self.failed()
            .any(|c| c.needed() || (deep && c.capability.is_some()))
    }

    /// [`CAPABILITIES`] without the ones a failed check took away, then the
    /// [`DEEP_CAPABILITIES`] a deep check showed and no check took away;
    /// and the forced ones.
    pub fn available(&self) -> Vec<Capability> {
        let lost = |cap: &Capability| self.failed().any(|c| c.capability == Some(*cap));
        let shown = |cap: &Capability| {
            self.checks
                .iter()
                .any(|c| c.deep && c.status == Status::Pass && c.capability == Some(*cap))
        };
        let forced = |cap: &Capability| self.forced.contains(cap);
        let basic = CAPABILITIES.iter().filter(|cap| forced(cap) || !lost(cap));
        let deep = DEEP_CAPABILITIES
            .iter()
            .filter(|cap| forced(cap) || (shown(cap) && !lost(cap)));
        basic.chain(deep).copied().collect()
    }

    /// Whether the deep checks that show a deep capability are in the
    /// report.
    pub fn is_deep(&self) -> bool {
        self.checks
            .iter()
            .any(|c| c.deep && c.capability.is_some_and(|c| DEEP_CAPABILITIES.contains(&c)))
    }

    /// The failed check that took `cap` away, if any.
    pub fn failure_for(&self, cap: Capability) -> Option<&Check> {
        self.failed().find(|c| c.capability == Some(cap))
    }
}

/// The deep checks: id, title, capability.
const DEEP_CHECKS: &[(&str, &str, Capability)] = &[
    (
        "ST8",
        "a peer without the key drops a signed segment",
        Capability::Md5Sig,
    ),
    (
        "ST7",
        "the retransmission carries the rewritten page",
        Capability::SpliceFake,
    ),
    (
        "ST6",
        "the TTL lands on the right segment",
        Capability::PerSendTtl,
    ),
];

impl Check {
    /// The deep check `id` with this result; `None` if there is no such.
    pub fn deep(id: &str, status: Status, detail: String) -> Option<Check> {
        let (id, title, capability) = *DEEP_CHECKS.iter().find(|c| c.0 == id)?;
        Some(Check {
            id,
            title,
            capability: Some(capability),
            status,
            detail,
            deep: true,
        })
    }

    /// Whether an operation of this version depends on the check whatever
    /// the strategies are.
    pub fn needed(&self) -> bool {
        self.capability
            .is_some_and(|cap| CAPABILITIES.contains(&cap))
    }
}

/// Run the basic self-tests.
pub fn run_basic() -> Report {
    let start = Instant::now();
    let checks = vec![
        check(
            "ST1",
            "TCP_INFO covers tcpi_notsent_bytes",
            Some(Capability::SendConfirm),
            st1_tcp_info(),
        ),
        check(
            "ST2",
            "per-send TTL and hop limit",
            Some(Capability::PerSendTtl),
            st2_ttl(),
        ),
        check(
            "ST3",
            "MSG_OOB, urgent byte removed by the peer",
            Some(Capability::Oob),
            st3_oob(),
        ),
        check(
            "ST4",
            "TCP_MD5SIG can be set",
            Some(Capability::Md5Sig),
            st4_md5(),
        ),
        check(
            "ST5",
            "vmsplice and splice into a socket",
            Some(Capability::SpliceFake),
            st5_splice(),
        ),
        // For `drop_sack`, which is left to v2: no operation needs it yet.
        check("ST9", "SO_ATTACH_FILTER on TCP", None, st9_filter()),
        Check {
            id: "ST10",
            title: "system settings",
            capability: None,
            status: Status::Info,
            detail: st10_settings(),
            deep: false,
        },
    ];
    Report {
        checks,
        elapsed: start.elapsed(),
        forced: Vec::new(),
    }
}

/// Run the basic self-tests and then the deep ones. Takes a few hundred
/// milliseconds: the deep test waits for a retransmission.
pub fn run_deep() -> Report {
    let start = Instant::now();
    let mut checks = run_basic().checks;
    let (st8, st7) = deep_rewrite(Queue::Spliced);
    for (id, result) in [("ST8", st8), ("ST7", st7)] {
        let (status, detail) = match result {
            Ok(d) => (Status::Pass, d),
            Err(d) => (Status::Fail, d),
        };
        checks.extend(Check::deep(id, status, detail));
    }
    Report {
        checks,
        elapsed: start.elapsed(),
        forced: Vec::new(),
    }
}

/// [`run_deep`] and ST6 (another 200 ms and more). ST6 is skipped in a
/// process with threads, and where it cannot be set up: no unprivileged
/// user namespaces, no `/dev/net/tun`.
pub fn run_all() -> Report {
    let mut report = run_deep();
    let start = Instant::now();
    let (status, detail) = match wire::ttl_on_the_wire() {
        wire::Outcome::Pass(d) => (Status::Pass, d),
        wire::Outcome::Fail(d) => (Status::Fail, d),
        wire::Outcome::Skipped(d) => (Status::Skipped, d),
    };
    report.checks.extend(Check::deep("ST6", status, detail));
    report.elapsed += start.elapsed();
    report
}

fn check(
    id: &'static str,
    title: &'static str,
    capability: Option<Capability>,
    result: Result<String, String>,
) -> Check {
    let (status, detail) = match result {
        Ok(d) => (Status::Pass, d),
        Err(d) => (Status::Fail, d),
    };
    Check {
        id,
        title,
        capability,
        status,
        detail,
        deep: false,
    }
}

/// `context: error` as a failure detail.
fn err(context: &str) -> impl FnOnce(io::Error) -> String + '_ {
    move |e| format!("{context}: {e}")
}

/// A connected loopback pair (client, server) with read and write timeouts.
fn pair() -> Result<(TcpStream, TcpStream), String> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(err("bind"))?;
    let addr: SocketAddr = listener.local_addr().map_err(err("local_addr"))?;
    let client = TcpStream::connect_timeout(&addr, STEP_TIMEOUT).map_err(err("connect"))?;
    // The handshake has completed into the backlog, so this returns at once.
    let (server, _) = listener.accept().map_err(err("accept"))?;
    for s in [&client, &server] {
        s.set_read_timeout(Some(STEP_TIMEOUT))
            .map_err(err("read timeout"))?;
        s.set_write_timeout(Some(STEP_TIMEOUT))
            .map_err(err("write timeout"))?;
    }
    Ok((client, server))
}

fn st1_tcp_info() -> Result<String, String> {
    let (client, _server) = pair()?;
    let len = sys::tcp_info_len(client.as_fd()).map_err(err("TCP_INFO"))?;
    Ok(format!("tcp_info is {len} bytes"))
}

/// Set a TTL and read it back.
fn ttl_round_trip(
    set: impl Fn(u32) -> io::Result<()>,
    get: impl Fn() -> io::Result<u32>,
    what: &str,
) -> Result<(), String> {
    const PROBE: u32 = 7;
    set(PROBE).map_err(|e| format!("set {what}: {e}"))?;
    match get() {
        Ok(PROBE) => Ok(()),
        Ok(other) => Err(format!("{what} set to {PROBE} reads back as {other}")),
        Err(e) => Err(format!("get {what}: {e}")),
    }
}

fn st2_ttl() -> Result<String, String> {
    let v4 = Socket::new(Domain::IPV4, Type::STREAM, None).map_err(err("IPv4 socket"))?;
    ttl_round_trip(|t| v4.set_ttl_v4(t), || v4.ttl_v4(), "IP_TTL")?;
    let Ok(v6) = Socket::new(Domain::IPV6, Type::STREAM, None) else {
        return Ok("IP_TTL; no IPv6 sockets here".to_owned());
    };
    ttl_round_trip(
        |t| v6.set_unicast_hops_v6(t),
        || v6.unicast_hops_v6(),
        "IPV6_UNICAST_HOPS",
    )?;
    // An AF_INET6 socket carrying v4-mapped traffic uses IP_TTL.
    ttl_round_trip(|t| v6.set_ttl_v4(t), || v6.ttl_v4(), "IP_TTL on AF_INET6")?;
    Ok("IP_TTL, IPV6_UNICAST_HOPS, IP_TTL on AF_INET6".to_owned())
}

fn st3_oob() -> Result<String, String> {
    let (mut client, mut server) = pair()?;
    // As the executor does: the part and one extra byte in one send.
    let sent = SockRef::from(&client)
        .send_with_flags(b"dataX", libc::MSG_OOB)
        .map_err(err("send(MSG_OOB)"))?;
    if sent != 5 {
        return Err(format!("send(MSG_OOB) took {sent} of 5 bytes"));
    }
    client.write_all(b"end").map_err(err("send"))?;
    client.shutdown(Shutdown::Write).map_err(err("shutdown"))?;
    let mut got = Vec::new();
    server.read_to_end(&mut got).map_err(err("receive"))?;
    if got == b"dataend" {
        Ok("the peer read the stream without the urgent byte".to_owned())
    } else {
        Err(format!(
            "the peer read {:?}, expected \"dataend\"",
            String::from_utf8_lossy(&got)
        ))
    }
}

/// The key of the self-tests' signatures. Not a secret: it only has to be
/// one the peer does not have.
const MD5_KEY: &[u8] = b"meltem-selftest";

fn st4_md5() -> Result<String, String> {
    let (client, _server) = pair()?;
    let peer = client.peer_addr().map_err(err("peer_addr"))?;
    set_md5(client.as_fd(), peer, MD5_KEY).map_err(err("set TCP_MD5SIG"))?;
    set_md5(client.as_fd(), peer, &[]).map_err(err("remove TCP_MD5SIG"))?;
    Ok("a key set and removed on a connected socket".to_owned())
}

fn st5_splice() -> Result<String, String> {
    let (client, mut server) = pair()?;
    // The executor waits on this before it rewrites a page.
    sys::send_memory(client.as_fd()).map_err(err("SO_MEMINFO"))?;
    let mut page = FakePage::new(FAKE_LEN).map_err(err("mmap"))?;
    page.write(&[b'F'; FAKE_LEN]).map_err(err("write"))?;
    page.splice_to(client.as_fd(), FAKE_LEN, false)
        .map_err(err("vmsplice + splice"))?;
    let mut got = [0u8; FAKE_LEN];
    server.read_exact(&mut got).map_err(err("receive"))?;
    if got == [b'F'; FAKE_LEN] {
        Ok(format!("the peer read the {FAKE_LEN} spliced bytes"))
    } else {
        Err("the peer read other bytes than the spliced ones".to_owned())
    }
}

/// The deep test of "send, then rewrite", as (ST8, ST7).
///
/// A page of `F` bytes is spliced into a connection that signs its segments
/// with a key the peer does not have, so the peer drops the segment. Once
/// the kernel has sent it, the page is overwritten with `R` bytes and the
/// signature removed. The kernel then retransmits the unacknowledged range:
/// the peer must receive `R` bytes only. As in the executor, the last byte is
/// a real one from the start, copied into the same segment.
///
/// On loopback the receiver reads from the very page the sender spliced, so
/// what this shows is that the kernel kept a reference and not a copy, for
/// the retransmission too. It cannot show that the first transmission had
/// left a real network card before the page was rewritten.
fn deep_rewrite(queue: Queue) -> (Result<String, String>, Result<String, String>) {
    let untested = |why: &str| Err(format!("not tested: {why}"));
    let (client, mut server) = match pair() {
        Ok(p) => p,
        Err(e) => return (Err(e.clone()), Err(e)),
    };
    let setup = (|| {
        client.set_nodelay(true).map_err(err("TCP_NODELAY"))?;
        let peer = client.peer_addr().map_err(err("peer_addr"))?;
        let mut page = FakePage::new(FAKE_LEN).map_err(err("mmap"))?;
        page.write(&[b'F'; FAKE_LEN]).map_err(err("write"))?;
        set_md5(client.as_fd(), peer, MD5_KEY).map_err(err("set TCP_MD5SIG"))?;
        match queue {
            Queue::Spliced => {
                page.splice_to(client.as_fd(), FAKE_LEN - 1, true)
                    .map_err(err("vmsplice + splice"))?;
                SockRef::from(&client)
                    .send_with_flags(b"R", sys::PART_END)
                    .map_err(err("send(MSG_EOR)"))?;
            }
            Queue::Copied => (&client)
                .write_all(&[b'F'; FAKE_LEN])
                .map_err(err("send"))?,
        }
        wait_sent(&client)?;
        Ok::<_, String>((page, peer))
    })();
    let (mut page, peer) = match setup {
        Ok(v) => v,
        Err(e) => return (untested(&e), untested(&e)),
    };

    // ST8: the signed segment must not reach the peer's application.
    thread::sleep(DROP_WAIT);
    let st8 = match peeked(&server) {
        Ok(0) => Ok(format!(
            "nothing reached the peer in {} ms",
            DROP_WAIT.as_millis()
        )),
        Ok(n) => Err(format!("the peer accepted {n} signed bytes")),
        Err(e) => Err(e),
    };

    // The rewrite and the restore, as an executor would do them.
    let restored = page
        .write(&[b'R'; FAKE_LEN])
        .map_err(err("rewrite"))
        .and_then(|()| set_md5(client.as_fd(), peer, &[]).map_err(err("remove TCP_MD5SIG")));
    if let Err(e) = restored {
        return (st8, untested(&e));
    }
    if st8.is_err() {
        return (st8, untested("the first transmission was not dropped"));
    }

    let waited = Instant::now();
    let mut got = [0u8; FAKE_LEN];
    let st7 = server
        .set_read_timeout(Some(RETRANSMIT_TIMEOUT))
        .and_then(|()| server.read_exact(&mut got))
        .map_err(err("no retransmission received"))
        .and_then(|()| {
            let old = got.iter().filter(|b| **b == b'F').count();
            if got == [b'R'; FAKE_LEN] {
                Ok(format!(
                    "the peer read only the rewritten bytes, {} ms after the rewrite",
                    waited.elapsed().as_millis()
                ))
            } else {
                Err(format!(
                    "the retransmission carried {old} of {FAKE_LEN} bytes as first sent"
                ))
            }
        });
    (st8, st7)
}

/// How the deep test puts its bytes on the socket.
#[derive(Clone, Copy)]
enum Queue {
    /// By reference to the page: what the test is about.
    Spliced,
    /// As a copy, the way a kernel without the trick would behave: the
    /// test must fail then. Only the unit tests use it.
    #[cfg_attr(not(test), expect(dead_code))]
    Copied,
}

/// Wait until the kernel has sent everything queued on `stream`.
fn wait_sent(stream: &TcpStream) -> Result<(), String> {
    let start = Instant::now();
    loop {
        match sys::notsent(stream.as_fd()).map_err(err("TCP_INFO"))? {
            0 => return Ok(()),
            n if start.elapsed() > STEP_TIMEOUT => {
                return Err(format!("{n} bytes still unsent after {STEP_TIMEOUT:?}"));
            }
            _ => thread::sleep(Duration::from_millis(1)),
        }
    }
}

/// How many bytes wait to be read on `stream`, without waiting for any.
fn peeked(stream: &TcpStream) -> Result<usize, String> {
    stream
        .set_nonblocking(true)
        .map_err(err("set non-blocking"))?;
    let mut buf = [0u8; FAKE_LEN];
    let seen = match stream.peek(&mut buf) {
        Ok(n) => Ok(n),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(0),
        Err(e) => Err(format!("peek: {e}")),
    };
    stream.set_nonblocking(false).map_err(err("set blocking"))?;
    seen
}

fn st9_filter() -> Result<String, String> {
    // BPF_RET | BPF_K with k = all ones: accept every packet in full.
    const ACCEPT_ALL: u16 = 0x06;
    let sock = Socket::new(Domain::IPV4, Type::STREAM, None).map_err(err("socket"))?;
    sock.attach_filter(&[SockFilter::new(ACCEPT_ALL, 0, 0, u32::MAX)])
        .map_err(attach_error)?;
    sock.detach_filter().map_err(err("detach"))?;
    Ok("classic BPF attached and detached".to_owned())
}

/// Since the fix for CVE-2026-53236 (June 2026, also in stable kernels)
/// `SO_ATTACH_FILTER` on a TCP socket takes `CAP_NET_ADMIN` in the user
/// namespace of the socket's network. Without the reason the refusal reads
/// like a fault of this machine.
fn attach_error(e: io::Error) -> String {
    let refused = e.kind() == io::ErrorKind::PermissionDenied;
    let text = err("attach")(e);
    if refused {
        format!("{text}; recent kernels want CAP_NET_ADMIN for this (CVE-2026-53236)")
    } else {
        text
    }
}

/// The sysctls that change what the executor's sends look like on the wire.
const SETTINGS: &[&str] = &[
    "net/ipv4/tcp_autocorking",
    "net/ipv4/tcp_sack",
    "net/ipv4/tcp_timestamps",
    "net/ipv4/ip_default_ttl",
];

fn st10_settings() -> String {
    SETTINGS
        .iter()
        .map(|path| {
            let value = std::fs::read_to_string(format!("/proc/sys/{path}"))
                .map(|v| v.trim().to_owned())
                .unwrap_or_else(|_| "?".to_owned());
            let name = path.rsplit('/').next().unwrap_or(path);
            format!("{name}={value}")
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ST9 fails without `CAP_NET_ADMIN` on recent kernels
    /// ([`attach_error`]); nothing depends on it yet.
    #[test]
    fn basic_tests_pass_here() {
        let report = run_basic();
        let ids: Vec<&str> = report.checks.iter().map(|c| c.id).collect();
        assert_eq!(ids, ["ST1", "ST2", "ST3", "ST4", "ST5", "ST9", "ST10"]);
        let failed: Vec<&Check> = report.failed().filter(|c| c.id != "ST9").collect();
        assert!(failed.is_empty(), "{failed:?}");
        assert!(!report.lost_a_capability());
        assert!(!report.is_deep());
        // Passing ST4 and ST5 does not show the deep capabilities.
        assert_eq!(report.available(), CAPABILITIES);
        assert!(report.elapsed < Duration::from_secs(2), "{report:?}");
    }

    #[test]
    fn a_refused_filter_names_the_capability() {
        let refused = attach_error(io::Error::from_raw_os_error(libc::EPERM));
        assert!(refused.starts_with("attach: "), "{refused}");
        assert!(refused.contains("CAP_NET_ADMIN"), "{refused}");
        let other = attach_error(io::Error::from_raw_os_error(libc::ENOMEM));
        assert!(!other.contains("CAP_NET_ADMIN"), "{other}");
    }

    /// The trick itself, on the kernel the tests run on.
    #[test]
    fn deep_tests_pass_here() {
        let report = run_deep();
        let ids: Vec<&str> = report.checks.iter().map(|c| c.id).collect();
        assert_eq!(
            ids,
            [
                "ST1", "ST2", "ST3", "ST4", "ST5", "ST9", "ST10", "ST8", "ST7"
            ]
        );
        let failed: Vec<&Check> = report.failed().filter(|c| c.id != "ST9").collect();
        assert!(failed.is_empty(), "{failed:?}");
        assert!(report.is_deep());
        let mut all = CAPABILITIES.to_vec();
        all.extend_from_slice(DEEP_CAPABILITIES);
        assert_eq!(report.available(), all);
    }

    /// If the kernel held a copy of the bytes, the retransmission would
    /// carry them as first sent: ST7 has to notice.
    #[test]
    fn the_deep_test_fails_when_the_bytes_were_copied() {
        let (st8, st7) = deep_rewrite(Queue::Copied);
        assert!(st8.is_ok(), "{st8:?}");
        let why = st7.unwrap_err();
        assert!(why.contains("64 of 64 bytes as first sent"), "{why}");
    }

    #[test]
    fn a_failed_deep_or_basic_check_takes_the_deep_capability_away() {
        let fail = |id: &str| {
            let mut report = run_deep();
            for c in &mut report.checks {
                if c.id == id {
                    c.status = Status::Fail;
                }
            }
            report
        };
        // The deep check itself.
        let report = fail("ST7");
        assert!(!report.available().contains(&Capability::SpliceFake));
        assert!(report.available().contains(&Capability::Md5Sig));
        // The basic check of the same capability.
        let report = fail("ST4");
        assert!(!report.available().contains(&Capability::Md5Sig));
        assert!(report.available().contains(&Capability::SpliceFake));
        assert!(report.lost_a_capability());
        assert_eq!(
            report.failure_for(Capability::Md5Sig).map(|c| c.id),
            Some("ST4")
        );
    }

    #[test]
    fn a_failure_takes_its_capability_away() {
        let mut report = run_basic();
        for c in &mut report.checks {
            if c.id == "ST3" {
                c.status = Status::Fail;
            }
        }
        assert!(report.lost_a_capability());
        assert!(!report.available().contains(&Capability::Oob));
        assert_eq!(report.available().len(), CAPABILITIES.len() - 1);
        assert_eq!(
            report.failure_for(Capability::Oob).map(|c| c.id),
            Some("ST3")
        );
        assert!(report.failure_for(Capability::PerSendTtl).is_none());
    }
}
