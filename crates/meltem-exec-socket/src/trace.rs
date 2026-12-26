//! Hop-distance probes: a TCP SYN or a UDP datagram with a small TTL, whose
//! ICMP answer is read from the socket's error queue (`IP_RECVERR`), with
//! the address of the router that sent it. No privileges needed.
//!
//! Safe code: the system calls are in `sys`; the error queue's control
//! bytes are parsed here by a bounds-checked byte parser.

use std::io;
use std::mem::{offset_of, size_of};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsFd;
use std::time::Duration;

use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::io::Interest;
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::{Instant, timeout_at};

use crate::sys::{recv_errqueue, set_recv_err_sock, tcp_info_fd};

/// Where a queued error came from (`ee_origin`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// This host (`SO_EE_ORIGIN_LOCAL`).
    Local,
    /// An ICMP message (`SO_EE_ORIGIN_ICMP`).
    Icmp,
    /// An ICMPv6 message (`SO_EE_ORIGIN_ICMP6`).
    Icmp6,
    /// Any other origin value.
    Other(u8),
}

/// One entry of a socket's error queue: a `sock_extended_err` and the
/// address of the host that sent the ICMP message (`SO_EE_OFFENDER`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IcmpError {
    /// The error the entry stands for (`EHOSTUNREACH` for a Time Exceeded,
    /// `ECONNREFUSED` for a port unreachable).
    pub errno: u32,
    pub origin: Origin,
    pub icmp_type: u8,
    pub icmp_code: u8,
    /// `None` when the kernel gave no address (family `AF_UNSPEC`) or the
    /// bytes were cut short.
    pub offender: Option<IpAddr>,
}

impl IcmpError {
    /// An ICMP Time Exceeded (IPv4 type 11, ICMPv6 type 3): the TTL ran
    /// out at the offender.
    pub fn time_exceeded(&self) -> bool {
        matches!(
            (self.origin, self.icmp_type),
            (Origin::Icmp, 11) | (Origin::Icmp6, 3)
        )
    }

    /// An ICMP port unreachable (IPv4 3/3, ICMPv6 1/4).
    pub fn port_unreachable(&self) -> bool {
        matches!(
            (self.origin, self.icmp_type, self.icmp_code),
            (Origin::Icmp, 3, 3) | (Origin::Icmp6, 1, 4)
        )
    }
}

// The Linux cmsg layout (bits/socket.h): `cmsg_len` is a `size_t` at the
// start, then `cmsg_level` and `cmsg_type`; the data starts at
// CMSG_ALIGN(sizeof(struct cmsghdr)) and the next header at
// CMSG_ALIGN(cmsg_len), aligned to `size_t`.
const CMSG_ALIGN: usize = size_of::<usize>();
const CMSG_LEN_AT: usize = offset_of!(libc::cmsghdr, cmsg_len);
const CMSG_LEVEL_AT: usize = offset_of!(libc::cmsghdr, cmsg_level);
const CMSG_TYPE_AT: usize = offset_of!(libc::cmsghdr, cmsg_type);
const CMSG_HDR: usize = size_of::<libc::cmsghdr>();
const CMSG_DATA_AT: usize = align(CMSG_HDR);
const _: () = assert!(CMSG_LEVEL_AT == CMSG_LEN_AT + size_of::<usize>());

// `struct sock_extended_err` (linux/errqueue.h): 16 bytes, the offender
// sockaddr right after it.
const EE_LEN: usize = size_of::<libc::sock_extended_err>();
const EE_ERRNO_AT: usize = offset_of!(libc::sock_extended_err, ee_errno);
const EE_ORIGIN_AT: usize = offset_of!(libc::sock_extended_err, ee_origin);
const EE_TYPE_AT: usize = offset_of!(libc::sock_extended_err, ee_type);
const EE_CODE_AT: usize = offset_of!(libc::sock_extended_err, ee_code);
const _: () = assert!(EE_LEN == 16);

const SA_FAMILY_AT: usize = offset_of!(libc::sockaddr_in, sin_family);
const SIN_ADDR_AT: usize = offset_of!(libc::sockaddr_in, sin_addr);
const SIN6_ADDR_AT: usize = offset_of!(libc::sockaddr_in6, sin6_addr);

const fn align(n: usize) -> usize {
    (n + CMSG_ALIGN - 1) & !(CMSG_ALIGN - 1)
}

fn bytes<const N: usize>(buf: &[u8], at: usize) -> Option<[u8; N]> {
    buf.get(at..at.checked_add(N)?)?.try_into().ok()
}

/// The first `IP_RECVERR` / `IPV6_RECVERR` entry in the control bytes of an
/// error-queue `recvmsg`. `None` if there is none, or if the bytes are cut
/// short (a header or `sock_extended_err` that does not fit).
pub(crate) fn parse_errqueue(control: &[u8]) -> Option<IcmpError> {
    let mut at = 0usize;
    while at.checked_add(CMSG_HDR)? <= control.len() {
        let len = usize::from_ne_bytes(bytes(control, at + CMSG_LEN_AT)?);
        let level = i32::from_ne_bytes(bytes(control, at + CMSG_LEVEL_AT)?);
        let kind = i32::from_ne_bytes(bytes(control, at + CMSG_TYPE_AT)?);
        // A length shorter than the header, or past the end: truncated or
        // corrupt; stop rather than guess.
        if len < CMSG_DATA_AT || len > control.len() - at {
            return None;
        }
        let data = &control[at + CMSG_DATA_AT..at + len];
        let ours = (level == libc::SOL_IP && kind == libc::IP_RECVERR)
            || (level == libc::SOL_IPV6 && kind == libc::IPV6_RECVERR);
        if ours {
            return parse_ee(data);
        }
        at = at.checked_add(align(len))?;
    }
    None
}

/// A `sock_extended_err` and the offender after it.
fn parse_ee(data: &[u8]) -> Option<IcmpError> {
    if data.len() < EE_LEN {
        return None;
    }
    let origin = match data[EE_ORIGIN_AT] {
        libc::SO_EE_ORIGIN_LOCAL => Origin::Local,
        libc::SO_EE_ORIGIN_ICMP => Origin::Icmp,
        libc::SO_EE_ORIGIN_ICMP6 => Origin::Icmp6,
        o => Origin::Other(o),
    };
    Some(IcmpError {
        errno: u32::from_ne_bytes(bytes(data, EE_ERRNO_AT)?),
        origin,
        icmp_type: data[EE_TYPE_AT],
        icmp_code: data[EE_CODE_AT],
        offender: parse_sockaddr(&data[EE_LEN..]),
    })
}

/// An IPv4 or IPv6 socket address's IP; `None` for another family or too
/// few bytes.
fn parse_sockaddr(sa: &[u8]) -> Option<IpAddr> {
    let family = u16::from_ne_bytes(bytes(sa, SA_FAMILY_AT)?);
    match libc::c_int::from(family) {
        libc::AF_INET => Some(Ipv4Addr::from(bytes::<4>(sa, SIN_ADDR_AT)?).into()),
        libc::AF_INET6 => Some(Ipv6Addr::from(bytes::<16>(sa, SIN6_ADDR_AT)?).into()),
        _ => None,
    }
}

/// Read one entry of the socket's error queue without blocking
/// (`recvmsg(MSG_ERRQUEUE | MSG_DONTWAIT)`); `None` when it is empty. Reading
/// an entry also clears the pending socket error it set. Fails with
/// `InvalidData` for an entry without a `sock_extended_err`.
pub fn recv_err(sock: SockRef<'_>) -> io::Result<Option<IcmpError>> {
    let Some(control) = recv_errqueue(sock)? else {
        return Ok(None);
    };
    parse_errqueue(&control).map(Some).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "error-queue entry without a sock_extended_err",
        )
    })
}

/// What a TTL-limited SYN found.
#[derive(Debug)]
pub enum SynProbe {
    /// Time Exceeded: the SYN expired at the offender.
    Expired(IcmpError),
    /// The connection was made: the target is within the TTL.
    Reached,
    /// The target answered with a RST: it is within the TTL too.
    Refused,
    /// Another ICMP error (a destination unreachable, for one).
    Unreachable(IcmpError),
    /// Nothing within the wait.
    Silent,
    /// A local error (no route, for one).
    Error(io::Error),
}

const TCP_ESTABLISHED: u8 = 1;
const TCP_SYN_SENT: u8 = 2;

/// Connect to `addr` from a fresh socket with `IP_RECVERR` and the TTL (hop
/// limit) `ttl`, and wait up to `wait` for the connection or an error. The
/// error queue is read first: dequeuing the ICMP entry clears `SO_ERROR`,
/// so the TCP state decides the rest. The socket is closed with a reset
/// (zero linger), its TTL restored first if it connected, so the reset
/// reaches the server.
///
/// `Err` only when the socket cannot be set up. IPv6 is untested.
pub async fn syn_probe(addr: SocketAddr, ttl: u8, wait: Duration) -> io::Result<SynProbe> {
    let sock = Socket::new(
        Domain::for_address(addr),
        Type::STREAM.nonblocking(),
        Some(Protocol::TCP),
    )?;
    let default = if addr.is_ipv4() {
        let d = sock.ttl_v4()?;
        sock.set_ttl_v4(ttl.into())?;
        d
    } else {
        let d = sock.unicast_hops_v6()?;
        sock.set_unicast_hops_v6(ttl.into())?;
        d
    };
    set_recv_err_sock(SockRef::from(&sock), true)?;
    match sock.connect(&addr.into()) {
        Ok(()) => {}
        Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => {}
        Err(e) => return Ok(SynProbe::Error(e)),
    }
    // A tokio stream over the connecting socket, as tokio's own connect
    // does; only its readiness is used.
    let stream = TcpStream::from_std(std::net::TcpStream::from(sock))?;
    let deadline = Instant::now() + wait;
    let found = loop {
        match timeout_at(deadline, stream.ready(Interest::WRITABLE | Interest::ERROR)).await {
            // The wait is over: an entry that came at the last moment still
            // counts.
            Err(_) => break syn_state(&stream)?.unwrap_or(SynProbe::Silent),
            Ok(ready) => {
                ready?;
                if let Some(found) = syn_state(&stream)? {
                    break found;
                }
                // Nothing yet: clear the readiness before waiting again.
                let _ = stream.try_io(Interest::WRITABLE | Interest::ERROR, || {
                    Err::<(), _>(io::ErrorKind::WouldBlock.into())
                });
            }
        }
    };
    let sock = SockRef::from(&stream);
    if matches!(found, SynProbe::Reached) {
        let _ = if addr.is_ipv4() {
            sock.set_ttl_v4(default)
        } else {
            sock.set_unicast_hops_v6(default)
        };
    }
    let _ = sock.set_linger(Some(Duration::ZERO));
    Ok(found)
}

/// The SYN probe's result so far; `None` while the SYN is unanswered.
fn syn_state(stream: &TcpStream) -> io::Result<Option<SynProbe>> {
    let sock = SockRef::from(stream);
    match recv_err(SockRef::from(stream)) {
        Ok(Some(e)) if e.time_exceeded() => return Ok(Some(SynProbe::Expired(e))),
        Ok(Some(e)) => return Ok(Some(SynProbe::Unreachable(e))),
        Ok(None) => {}
        Err(e) => return Ok(Some(SynProbe::Error(e))),
    }
    let state = tcp_info_fd(sock.as_fd())?.state;
    if state == TCP_ESTABLISHED {
        return Ok(Some(SynProbe::Reached));
    }
    match sock.take_error()? {
        Some(e) if e.kind() == io::ErrorKind::ConnectionRefused => Ok(Some(SynProbe::Refused)),
        Some(e) => Ok(Some(SynProbe::Error(e))),
        None if state == TCP_SYN_SENT => Ok(None),
        None => Ok(Some(SynProbe::Error(io::Error::other(format!(
            "connect ended in TCP state {state} without an error"
        ))))),
    }
}

/// What a TTL-limited UDP datagram found.
#[derive(Debug)]
pub enum UdpProbe {
    /// Time Exceeded: the datagram expired at the offender.
    Expired(IcmpError),
    /// Port unreachable: the offender is the host the datagram was for,
    /// if the offender is that address.
    PortUnreachable(IcmpError),
    /// Another ICMP error.
    Unreachable(IcmpError),
    /// Nothing within the wait.
    Silent,
}

/// Send one 32-byte datagram to `addr` from a fresh socket with
/// `IP_RECVERR` and the TTL (hop limit) `ttl`, and wait up to `wait` for an
/// ICMP answer on the error queue (tracepath's method; pick a port nothing
/// listens on). IPv6 is untested.
pub async fn udp_probe(addr: SocketAddr, ttl: u8, wait: Duration) -> io::Result<UdpProbe> {
    let any: IpAddr = if addr.is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        Ipv6Addr::UNSPECIFIED.into()
    };
    let sock = UdpSocket::bind((any, 0)).await?;
    {
        let s = SockRef::from(&sock);
        if addr.is_ipv4() {
            s.set_ttl_v4(ttl.into())?;
        } else {
            s.set_unicast_hops_v6(ttl.into())?;
        }
        set_recv_err_sock(s, true)?;
    }
    sock.send_to(&[0u8; 32], addr).await?;
    let deadline = Instant::now() + wait;
    loop {
        let entry = recv_err(SockRef::from(&sock))?;
        if let Some(e) = entry {
            return Ok(if e.time_exceeded() {
                UdpProbe::Expired(e)
            } else if e.port_unreachable() {
                UdpProbe::PortUnreachable(e)
            } else {
                UdpProbe::Unreachable(e)
            });
        }
        // Clear the ERROR readiness of an entry already read, or a spurious
        // one, before waiting again.
        let _ = sock.try_io(Interest::ERROR, || {
            Err::<(), _>(io::ErrorKind::WouldBlock.into())
        });
        if timeout_at(deadline, sock.ready(Interest::ERROR))
            .await
            .is_err()
        {
            return Ok(match recv_err(SockRef::from(&sock))? {
                Some(e) if e.time_exceeded() => UdpProbe::Expired(e),
                Some(e) if e.port_unreachable() => UdpProbe::PortUnreachable(e),
                Some(e) => UdpProbe::Unreachable(e),
                None => UdpProbe::Silent,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One cmsg in the native layout, padded to the next header.
    fn cmsg(level: i32, kind: i32, data: &[u8]) -> Vec<u8> {
        let len = CMSG_DATA_AT + data.len();
        let mut out = vec![0u8; align(len)];
        out[CMSG_LEN_AT..CMSG_LEN_AT + size_of::<usize>()].copy_from_slice(&len.to_ne_bytes());
        out[CMSG_LEVEL_AT..CMSG_LEVEL_AT + 4].copy_from_slice(&level.to_ne_bytes());
        out[CMSG_TYPE_AT..CMSG_TYPE_AT + 4].copy_from_slice(&kind.to_ne_bytes());
        out[CMSG_DATA_AT..len].copy_from_slice(data);
        out
    }

    fn ee(errno: u32, origin: u8, icmp_type: u8, code: u8) -> Vec<u8> {
        let mut out = vec![0u8; EE_LEN];
        out[EE_ERRNO_AT..EE_ERRNO_AT + 4].copy_from_slice(&errno.to_ne_bytes());
        out[EE_ORIGIN_AT] = origin;
        out[EE_TYPE_AT] = icmp_type;
        out[EE_CODE_AT] = code;
        out
    }

    fn sin(ip: Ipv4Addr) -> Vec<u8> {
        let mut out = vec![0u8; size_of::<libc::sockaddr_in>()];
        let family = libc::AF_INET as u16;
        out[SA_FAMILY_AT..SA_FAMILY_AT + 2].copy_from_slice(&family.to_ne_bytes());
        out[SIN_ADDR_AT..SIN_ADDR_AT + 4].copy_from_slice(&ip.octets());
        out
    }

    fn sin6(ip: Ipv6Addr) -> Vec<u8> {
        let mut out = vec![0u8; size_of::<libc::sockaddr_in6>()];
        let family = libc::AF_INET6 as u16;
        out[SA_FAMILY_AT..SA_FAMILY_AT + 2].copy_from_slice(&family.to_ne_bytes());
        out[SIN6_ADDR_AT..SIN6_ADDR_AT + 16].copy_from_slice(&ip.octets());
        out
    }

    fn v4_time_exceeded(offender: Ipv4Addr) -> Vec<u8> {
        let data = [
            ee(libc::EHOSTUNREACH as u32, libc::SO_EE_ORIGIN_ICMP, 11, 0),
            sin(offender),
        ]
        .concat();
        cmsg(libc::SOL_IP, libc::IP_RECVERR, &data)
    }

    #[test]
    fn layout_matches_the_kernel() {
        assert_eq!(CMSG_LEN_AT, 0);
        assert_eq!(EE_ORIGIN_AT, 4);
        assert_eq!((EE_TYPE_AT, EE_CODE_AT), (5, 6));
        assert_eq!((SIN_ADDR_AT, SIN6_ADDR_AT), (4, 8));
    }

    #[test]
    fn a_v4_time_exceeded_with_its_offender() {
        let e = parse_errqueue(&v4_time_exceeded(Ipv4Addr::new(10, 0, 1, 1))).unwrap();
        assert_eq!(e.errno, libc::EHOSTUNREACH as u32);
        assert_eq!(e.origin, Origin::Icmp);
        assert!(e.time_exceeded());
        assert!(!e.port_unreachable());
        assert_eq!(e.offender, Some(IpAddr::from([10, 0, 1, 1])));
    }

    #[test]
    fn a_v6_port_unreachable_with_its_offender() {
        let ip: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let data = [
            ee(libc::ECONNREFUSED as u32, libc::SO_EE_ORIGIN_ICMP6, 1, 4),
            sin6(ip),
        ]
        .concat();
        let e = parse_errqueue(&cmsg(libc::SOL_IPV6, libc::IPV6_RECVERR, &data)).unwrap();
        assert_eq!(e.origin, Origin::Icmp6);
        assert!(e.port_unreachable());
        assert!(!e.time_exceeded());
        assert_eq!(e.offender, Some(IpAddr::V6(ip)));
        // ICMPv6 Time Exceeded is type 3.
        let data = [ee(113, libc::SO_EE_ORIGIN_ICMP6, 3, 0), sin6(ip)].concat();
        let e = parse_errqueue(&cmsg(libc::SOL_IPV6, libc::IPV6_RECVERR, &data)).unwrap();
        assert!(e.time_exceeded());
    }

    #[test]
    fn other_cmsgs_are_skipped() {
        let first = cmsg(libc::SOL_SOCKET, libc::SO_TIMESTAMP, &[7u8; 13]);
        let buf = [first, v4_time_exceeded(Ipv4Addr::new(10, 0, 3, 2))].concat();
        let e = parse_errqueue(&buf).unwrap();
        assert_eq!(e.offender, Some(IpAddr::from([10, 0, 3, 2])));
        // The right type at the wrong level, the right level with the wrong
        // type: not an error-queue entry.
        let data = [
            ee(113, libc::SO_EE_ORIGIN_ICMP, 11, 0),
            sin(Ipv4Addr::LOCALHOST),
        ]
        .concat();
        assert_eq!(
            parse_errqueue(&cmsg(libc::SOL_IPV6, libc::IP_RECVERR, &data)),
            None
        );
        assert_eq!(
            parse_errqueue(&cmsg(libc::SOL_IP, libc::IP_TTL, &data)),
            None
        );
        assert_eq!(parse_errqueue(&[]), None);
    }

    #[test]
    fn truncated_bytes_give_nothing() {
        let whole = v4_time_exceeded(Ipv4Addr::new(10, 0, 1, 1));
        // Cut inside the header, inside the data (cmsg_len past the end).
        for cut in [1, CMSG_HDR - 1, CMSG_DATA_AT + 3, CMSG_DATA_AT + EE_LEN] {
            assert_eq!(parse_errqueue(&whole[..cut]), None, "cut at {cut}");
        }
        // A cmsg_len shorter than the header: no endless loop, nothing.
        let mut bad = whole.clone();
        bad[CMSG_LEN_AT..CMSG_LEN_AT + size_of::<usize>()].copy_from_slice(&3usize.to_ne_bytes());
        assert_eq!(parse_errqueue(&bad), None);
        // A huge cmsg_len: no overflow.
        bad[CMSG_LEN_AT..CMSG_LEN_AT + size_of::<usize>()]
            .copy_from_slice(&usize::MAX.to_ne_bytes());
        assert_eq!(parse_errqueue(&bad), None);
        // A sock_extended_err cut short inside a well-formed cmsg.
        let short = cmsg(libc::SOL_IP, libc::IP_RECVERR, &[0u8; EE_LEN - 1]);
        assert_eq!(parse_errqueue(&short), None);
    }

    #[test]
    fn a_missing_or_short_offender_is_none() {
        // AF_UNSPEC (a local error has no offender).
        let data = [
            ee(90, libc::SO_EE_ORIGIN_LOCAL, 0, 0),
            vec![0u8; size_of::<libc::sockaddr_in>()],
        ]
        .concat();
        let e = parse_errqueue(&cmsg(libc::SOL_IP, libc::IP_RECVERR, &data)).unwrap();
        assert_eq!(e.origin, Origin::Local);
        assert_eq!(e.offender, None);
        // An AF_INET6 offender cut short, no offender bytes at all.
        let data = [
            ee(113, libc::SO_EE_ORIGIN_ICMP6, 3, 0),
            sin6(Ipv6Addr::LOCALHOST)[..12].to_vec(),
        ]
        .concat();
        let e = parse_errqueue(&cmsg(libc::SOL_IPV6, libc::IPV6_RECVERR, &data)).unwrap();
        assert_eq!(e.offender, None);
        let e = parse_errqueue(&cmsg(
            libc::SOL_IP,
            libc::IP_RECVERR,
            &ee(113, libc::SO_EE_ORIGIN_ICMP, 11, 0),
        ))
        .unwrap();
        assert_eq!(e.offender, None);
        assert_eq!(
            parse_errqueue(&cmsg(libc::SOL_IP, libc::IP_RECVERR, &ee(1, 9, 0, 0)))
                .unwrap()
                .origin,
            Origin::Other(9)
        );
    }
}
