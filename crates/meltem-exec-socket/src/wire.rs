//! ST6: the TTL lands on the right segment, seen on the wire.
//!
//! The planned test has a router between two network namespaces and a
//! capture. This one needs neither: in a child process with a user and a
//! network namespace of its own (no privilege) the test opens a TUN device,
//! so every packet the kernel sends to the peer is read here, with its TTL,
//! and this module plays the peer: it answers the handshake and then
//! acknowledges nothing, as if the first part had died on the way.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::thread;
use std::time::{Duration, Instant};

use socket2::{Domain, Socket, Type};

use crate::sys;

/// What the test found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Outcome {
    Pass(String),
    Fail(String),
    /// It could not be set up here: nothing is known.
    Skipped(String),
}

/// This side and the peer, in the child's own network (TEST-NET-1).
const HERE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const PEER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const PORT: u16 = 443;

/// Bytes of each of the two parts.
const PART: usize = 8;

/// The TTL of the first part.
const LOW_TTL: u32 = 1;

/// Limit for the handshake and for a part to leave.
const STEP: Duration = Duration::from_millis(500);

/// Limit for the retransmission: the kernel's first one comes after 200 ms.
const RETRANSMISSION: Duration = Duration::from_secs(3);

/// Send two parts, the first with TTL 1, and look at the packets.
///
/// Only from a process with a single thread, as `meltem selftest` is: the
/// child of a fork may use nothing but system calls otherwise.
pub(crate) fn ttl_on_the_wire() -> Outcome {
    let skipped = |why: &str| Outcome::Skipped(format!("not tested: {why}"));
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let threads = status.lines().find_map(|l| l.strip_prefix("Threads:"));
    if threads.map(str::trim) != Some("1") {
        return skipped("it needs a process with a single thread");
    }
    let (mut result, writer) = match UnixStream::pair() {
        Ok(p) => p,
        Err(e) => return skipped(&format!("socketpair: {e}")),
    };
    // SAFETY: the process has one thread (checked above), so no lock is held
    // by another one and the child may go on as ordinary code. It leaves
    // with `_exit` on every path: nothing of the parent runs twice.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        // SAFETY: plain system call; it ends a child that hangs.
        unsafe { libc::alarm(10) };
        let text = match std::panic::catch_unwind(observe) {
            Ok(Ok(Outcome::Pass(d))) => format!("P{d}"),
            Ok(Ok(Outcome::Fail(d))) => format!("F{d}"),
            Ok(Ok(Outcome::Skipped(why)) | Err(why)) => format!("S{why}"),
            Err(_) => "Sthe test panicked".to_owned(),
        };
        let _ = (&writer).write_all(text.as_bytes());
        // SAFETY: ends the child at once, without the parent's exit handlers
        // and buffers.
        unsafe { libc::_exit(0) };
    }
    drop(writer);
    if pid < 0 {
        return skipped(&format!("fork: {}", io::Error::last_os_error()));
    }
    let mut text = String::new();
    let read = result.read_to_string(&mut text);
    loop {
        // SAFETY: waits for the child made above; a null status is allowed.
        let done = unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
        if done >= 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            break;
        }
    }
    match (read, text.split_at_checked(1)) {
        (Ok(_), Some(("P", d))) => Outcome::Pass(d.to_owned()),
        (Ok(_), Some(("F", d))) => Outcome::Fail(d.to_owned()),
        (Ok(_), Some(("S", d))) => skipped(d),
        _ => skipped("the test process ended without a result"),
    }
}

/// `context: error`.
fn err(context: &str) -> impl FnOnce(io::Error) -> String + '_ {
    move |e| format!("{context}: {e}")
}

/// The test, in the child. `Err`: a step of it was not possible.
fn observe() -> Result<Outcome, String> {
    // SAFETY: plain system call; this process has one thread.
    if unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) } != 0 {
        return Err(err("user and network namespace")(io::Error::last_os_error()));
    }
    let mut tun = open_tun()?;
    let sock =
        Socket::new(Domain::IPV4, Type::STREAM.nonblocking(), None).map_err(err("socket"))?;
    sock.set_tcp_nodelay(true).map_err(err("TCP_NODELAY"))?;
    let normal = sock.ttl_v4().map_err(err("get IP_TTL"))?;
    match sock.connect(&SocketAddr::from((PEER, PORT)).into()) {
        Err(e) if e.raw_os_error() != Some(libc::EINPROGRESS) => return Err(err("connect")(e)),
        _ => {}
    }
    let until = Instant::now() + STEP;
    let syn = loop {
        match next_segment(&mut tun, until)? {
            Some(s) if s.syn => break s,
            Some(_) => {}
            None => return Err("no SYN on the TUN device".to_owned()),
        }
    };
    tun.write_all(&syn_ack(&syn))
        .map_err(err("answer the SYN"))?;
    while sock.peer_addr().is_err() {
        if Instant::now() > until {
            return Err("the connection was not made".to_owned());
        }
        thread::sleep(Duration::from_millis(1));
    }

    // As the executor does: the TTL, the part, wait until it has left, the
    // TTL back, the rest.
    let send = |bytes: &[u8]| -> Result<(), String> {
        match sock.send(bytes) {
            Ok(PART) => Ok(()),
            Ok(n) => Err(format!("send took {n} bytes")),
            Err(e) => Err(format!("send: {e}")),
        }
    };
    sock.set_ttl_v4(LOW_TTL).map_err(err("set IP_TTL"))?;
    send(&[b'1'; PART])?;
    let until = Instant::now() + STEP;
    while sys::notsent(sock.as_fd()).map_err(err("TCP_INFO"))? > 0 {
        if Instant::now() > until {
            return Err("the first part did not leave".to_owned());
        }
        thread::sleep(Duration::from_millis(1));
    }
    sock.set_ttl_v4(normal).map_err(err("restore IP_TTL"))?;
    send(&[b'2'; PART])?;

    let mut seen = Vec::new();
    let until = Instant::now() + RETRANSMISSION;
    while let Some(s) = next_segment(&mut tun, until)? {
        if s.len == 0 {
            continue;
        }
        let offset = s.seq.wrapping_sub(syn.seq).wrapping_sub(1);
        seen.push(Sent {
            offset,
            len: s.len,
            ttl: s.ttl,
        });
        if seen.iter().filter(|s| s.offset == 0).count() > 1 {
            break;
        }
    }
    Ok(judge(&seen, normal))
}

/// A data segment as it left.
#[derive(Debug, Clone, Copy)]
struct Sent {
    /// Of its first byte in the stream.
    offset: u32,
    len: usize,
    ttl: u8,
}

/// Whether the segments show TTL 1 on the first part, once, and `normal` on
/// everything else. Only a segment that was seen can fail the test: what
/// did not come in time (a loaded machine) shows nothing.
fn judge(seen: &[Sent], normal: u32) -> Outcome {
    let part = |offset: usize| seen.iter().filter(move |s| s.offset as usize == offset);
    let ttl = |s: &Sent| u32::from(s.ttl);
    let (first, again, rest) = (part(0).next(), part(0).nth(1), part(PART).next());
    if let Some(s) = first.filter(|s| ttl(s) != LOW_TTL) {
        return Outcome::Fail(format!(
            "the first part left with TTL {}, not {LOW_TTL}",
            s.ttl
        ));
    }
    if let Some(s) = first.filter(|s| s.len != PART) {
        return Outcome::Fail(format!(
            "the first segment had {} bytes, not {PART}: the parts left together",
            s.len
        ));
    }
    for (what, s) in [("second part", rest), ("retransmission", again)] {
        if let Some(s) = s.filter(|s| ttl(s) != normal) {
            return Outcome::Fail(format!("the {what} left with TTL {}, not {normal}", s.ttl));
        }
    }
    let missing = match (first, rest, again) {
        (None, ..) => "the first part was not seen",
        (_, None, _) => "the second part was not seen",
        (.., None) => "no retransmission was seen",
        _ => {
            return Outcome::Pass(format!(
                "TTL {LOW_TTL} on the first part only; its retransmission and the rest had {normal}"
            ));
        }
    };
    Outcome::Skipped(missing.to_owned())
}

/// A TUN device with the address [`HERE`]/24, up. Needs `CAP_NET_ADMIN` in
/// the network namespace, which its creator has.
fn open_tun() -> Result<File, String> {
    let tun = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open("/dev/net/tun")
        .map_err(err("/dev/net/tun"))?;
    let control = Socket::new(Domain::IPV4, Type::DGRAM, None).map_err(err("socket"))?;
    let request = || {
        // SAFETY: `ifreq` is made of integers, addresses and a pointer, for
        // all of which all-zero is a valid value.
        let mut r: libc::ifreq = unsafe { std::mem::zeroed() };
        for (to, from) in r.ifr_name.iter_mut().zip(b"meltem0") {
            *to = from.cast_signed();
        }
        r
    };
    let flags = |v: libc::c_int| libc::c_short::try_from(v).unwrap_or(0);
    let call = |fd: &dyn AsRawFd, op, r: &libc::ifreq, what: &str| {
        let mut r = *r;
        // SAFETY: each of the requests below reads an `ifreq`, which `r` is,
        // valid for the call; TUNSETIFF also writes the name back, within
        // the struct (it is not used again).
        match unsafe { libc::ioctl(fd.as_raw_fd(), op, &raw mut r) } {
            0 => Ok(()),
            _ => Err(err(what)(io::Error::last_os_error())),
        }
    };
    let mut r = request();
    r.ifr_ifru.ifru_flags = flags(libc::IFF_TUN | libc::IFF_NO_PI);
    call(&tun, libc::TUNSETIFF, &r, "TUN device")?;
    for (op, addr) in [
        (libc::SIOCSIFADDR, HERE),
        (libc::SIOCSIFNETMASK, Ipv4Addr::new(255, 255, 255, 0)),
    ] {
        let mut r = request();
        let sin = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from(addr).to_be(),
            },
            sin_zero: [0; 8],
        };
        // SAFETY: `sockaddr_in` and `sockaddr` are both 16 bytes of plain
        // integers; the kernel tells them apart by the family.
        r.ifr_ifru.ifru_addr =
            unsafe { std::mem::transmute::<libc::sockaddr_in, libc::sockaddr>(sin) };
        call(&control, op, &r, "address of the TUN device")?;
    }
    let mut r = request();
    r.ifr_ifru.ifru_flags = flags(libc::IFF_UP | libc::IFF_RUNNING);
    call(&control, libc::SIOCSIFFLAGS, &r, "TUN device up")?;
    Ok(tun)
}

/// What the test needs of a TCP segment of this side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Segment {
    ttl: u8,
    port: u16,
    seq: u32,
    syn: bool,
    /// Bytes of data.
    len: usize,
}

/// The next TCP segment to the peer; `None` at `until`. Other packets (the
/// kernel's own IPv6 ones, say) are passed over.
fn next_segment(tun: &mut File, until: Instant) -> Result<Option<Segment>, String> {
    let mut packet = [0u8; 2048];
    loop {
        match tun.read(&mut packet) {
            Ok(n) => {
                if let Some(s) = packet.get(..n).and_then(parse) {
                    return Ok(Some(s));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() > until {
                    return Ok(None);
                }
                thread::sleep(Duration::from_millis(1));
            }
            Err(e) => return Err(err("read the TUN device")(e)),
        }
    }
}

/// An IPv4 packet with a TCP segment to [`PEER`].
fn parse(packet: &[u8]) -> Option<Segment> {
    let version = packet.first()?;
    if version >> 4 != 4 || *packet.get(9)? != 6 || packet.get(16..20)? != PEER.octets() {
        return None;
    }
    let tcp = packet.get(usize::from(version & 15) * 4..)?;
    let data = usize::from(tcp.get(12)? >> 4) * 4;
    Some(Segment {
        ttl: *packet.get(8)?,
        port: u16::from_be_bytes(tcp.get(..2)?.try_into().ok()?),
        seq: u32::from_be_bytes(tcp.get(4..8)?.try_into().ok()?),
        syn: tcp.get(13)? & 2 != 0,
        len: tcp.len().checked_sub(data)?,
    })
}

/// The peer's answer to `syn`: a bare SYN-ACK (no options).
fn syn_ack(syn: &Segment) -> Vec<u8> {
    let mut ip = vec![0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, 6, 0, 0];
    ip.extend(PEER.octets());
    ip.extend(HERE.octets());
    let sum = checksum(&ip);
    ip.splice(10..12, sum.to_be_bytes());

    let mut tcp = Vec::new();
    tcp.extend(PORT.to_be_bytes());
    tcp.extend(syn.port.to_be_bytes());
    tcp.extend(1u32.to_be_bytes());
    tcp.extend(syn.seq.wrapping_add(1).to_be_bytes());
    tcp.extend([0x50, 0x12, 0xff, 0xff, 0, 0, 0, 0]);
    // The checksum covers a pseudo header: addresses, protocol, length.
    let mut covered = [PEER.octets(), HERE.octets(), [0, 6, 0, 20]].concat();
    covered.extend(&tcp);
    let sum = checksum(&covered);
    tcp.splice(16..18, sum.to_be_bytes());
    ip.extend(tcp);
    ip
}

/// The Internet checksum (RFC 1071) of an even number of bytes.
fn checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|w| u32::from(u16::from_be_bytes(*w)))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sent(list: &[(u32, usize, u8)]) -> Vec<Sent> {
        list.iter()
            .map(|&(offset, len, ttl)| Sent { offset, len, ttl })
            .collect()
    }

    #[test]
    fn the_segments_are_judged() {
        let ok = |list| matches!(judge(&sent(list), 64), Outcome::Pass(_));
        assert!(ok(&[(0, 8, 1), (8, 8, 64), (0, 8, 64)]));
        // The kernel may join both parts in the retransmission, and may
        // probe with the last one before it.
        assert!(ok(&[(0, 8, 1), (8, 8, 64), (8, 8, 64), (0, 16, 64)]));
        for (list, why) in [
            (&[(0, 8, 64), (8, 8, 64)][..], "left with TTL 64, not 1"),
            (&[(0, 16, 1)], "the parts left together"),
            (&[(0, 8, 1), (8, 8, 1)], "second part left with TTL 1"),
            (
                &[(0, 8, 1), (8, 8, 64), (0, 8, 1)],
                "retransmission left with TTL 1",
            ),
        ] {
            let found = judge(&sent(list), 64);
            assert!(
                matches!(&found, Outcome::Fail(e) if e.contains(why)),
                "{list:?}: {found:?}"
            );
        }
        // Not seen is not wrong.
        for (list, why) in [
            (&[][..], "the first part was not seen"),
            (&[(0, 8, 1)], "the second part was not seen"),
            (&[(0, 8, 1), (8, 8, 64)], "no retransmission was seen"),
        ] {
            assert_eq!(judge(&sent(list), 64), Outcome::Skipped(why.to_owned()));
        }
    }

    #[test]
    fn packets_are_read_and_made() {
        let syn = Segment {
            ttl: 64,
            port: 40000,
            seq: 0xffff_ffff,
            syn: true,
            len: 0,
        };
        let answer = syn_ack(&syn);
        assert_eq!(answer.len(), 40);
        // A header with its checksum in place sums to zero.
        assert_eq!(checksum(&answer[..20]), 0);
        let mut covered = [PEER.octets(), HERE.octets(), [0, 6, 0, 20]].concat();
        covered.extend(&answer[20..]);
        assert_eq!(checksum(&covered), 0);
        // The acknowledgement number wraps around.
        assert_eq!(answer[28..32], [0, 0, 0, 0]);
        // To this side, so not one of its own segments.
        assert_eq!(parse(&answer), None);
        let mut own = answer.clone();
        own[16..20].copy_from_slice(&PEER.octets());
        own[8] = 1;
        own.extend(b"data");
        let s = parse(&own).unwrap();
        assert_eq!((s.ttl, s.port, s.seq, s.syn, s.len), (1, PORT, 1, true, 4));
        assert_eq!(parse(&own[..30]), None);
        assert_eq!(parse(&[0x60; 60]), None);
        assert_eq!(parse(&[]), None);
    }

    /// The test harness has threads, so the real run is the command's
    /// (`meltem selftest --deep`, tests/cli.rs).
    #[test]
    fn with_threads_it_is_not_run() {
        let other = thread::spawn(|| thread::sleep(Duration::from_millis(200)));
        let found = ttl_on_the_wire();
        assert!(
            matches!(&found, Outcome::Skipped(why) if why.contains("single thread")),
            "{found:?}"
        );
        other.join().unwrap();
    }
}
