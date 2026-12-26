//! Linux system-call layer: the real [`Socket`] on a tokio `TcpStream`.
//!
//! The `unsafe` code of the crate lives here, in [`zeroed_tcp_info`],
//! [`getsockopt_tcp_info`], [`send_memory`], [`setsockopt_int`] and
//! [`recv_errqueue`], and in
//! the `fake` module. TTL options go through `socket2::SockRef`.

use std::io;
use std::mem::{self, MaybeUninit};
use std::net::SocketAddr;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};

use socket2::{Domain, MaybeUninitSlice, MsgHdrMut, SockRef};
use tokio::io::Interest;
use tokio::net::TcpStream;

use crate::Socket;
use crate::fake::{FakePage, random_key, set_md5};

/// The `TCP_INFO` fields meltem logs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TcpInfo {
    pub state: u8,
    pub notsent_bytes: u32,
    pub unacked: u32,
    pub total_retrans: u32,
    pub segs_out: u32,
    /// Bytes of ours the peer has acknowledged so far (it counts the SYN).
    pub bytes_acked: u64,
}

/// Bytes of `struct tcp_info` the kernel must return for
/// `tcpi_notsent_bytes` to be present (the field was added in Linux 4.6).
const NOTSENT_END: usize =
    mem::offset_of!(libc::tcp_info, tcpi_notsent_bytes) + mem::size_of::<u32>();

// The kernel ABI (include/uapi/linux/tcp.h) puts tcpi_notsent_bytes at byte
// 144; a different offset means libc's struct does not match the kernel.
const _: () = assert!(mem::offset_of!(libc::tcp_info, tcpi_notsent_bytes) == 144);

/// Size passed to `getsockopt`; `tcp_info` is a few hundred bytes, so the
/// conversion cannot truncate.
const TCP_INFO_LEN: libc::socklen_t = mem::size_of::<libc::tcp_info>() as libc::socklen_t;

/// Read `TCP_INFO` (via `libc::tcp_info`). Fails with `Unsupported` if the
/// returned length does not cover `tcpi_notsent_bytes`.
pub fn tcp_info(stream: &TcpStream) -> io::Result<TcpInfo> {
    tcp_info_fd(stream.as_fd())
}

/// [`tcp_info`] for any TCP socket, not only a tokio stream (the SYN probe's
/// socket2 socket).
pub(crate) fn tcp_info_fd(fd: BorrowedFd<'_>) -> io::Result<TcpInfo> {
    let (raw, len) = getsockopt_tcp_info(fd)?;
    check_tcp_info_len(len)?;
    Ok(TcpInfo {
        state: raw.tcpi_state,
        notsent_bytes: raw.tcpi_notsent_bytes,
        unacked: raw.tcpi_unacked,
        total_retrans: raw.tcpi_total_retrans,
        segs_out: raw.tcpi_segs_out,
        bytes_acked: raw.tcpi_bytes_acked,
    })
}

/// `tcpi_notsent_bytes` of `fd`, as [`Socket::notsent_bytes`].
pub(crate) fn notsent(fd: BorrowedFd<'_>) -> io::Result<u32> {
    let (info, len) = getsockopt_tcp_info(fd)?;
    check_tcp_info_len(len)?;
    Ok(info.tcpi_notsent_bytes)
}

/// `SO_MEMINFO` (`linux/socket.h`) and, in what it returns, the index of
/// `SK_MEMINFO_WMEM_ALLOC` (`linux/sock_diag.h`).
const SO_MEMINFO: libc::c_int = 55;
const WMEM_ALLOC: usize = 2;
/// More than the kernel has values (`SK_MEMINFO_VARS` is 9), so a later
/// kernel with more still fits.
const MEMINFO_VARS: usize = 16;

/// The bytes of send memory that `fd`'s packets below TCP still hold
/// (`sk_wmem_alloc`): a queueing discipline and the driver keep a segment
/// charged to the socket until the driver has sent it and freed it. An
/// idle socket has a small constant here, not zero.
pub(crate) fn send_memory(fd: BorrowedFd<'_>) -> io::Result<u32> {
    let mut vars = [0u32; MEMINFO_VARS];
    // The array is 64 bytes, so the conversion cannot truncate.
    let mut len = mem::size_of_val(&vars) as libc::socklen_t;
    // SAFETY: `fd` is a valid open descriptor for the borrow's lifetime;
    // `vars` and `len` are live, writable locals, and `len` holds the size
    // of `vars`, so the kernel writes at most that many bytes into it.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_MEMINFO,
            (&raw mut vars).cast(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let needed = WMEM_ALLOC
        .saturating_add(1)
        .saturating_mul(mem::size_of::<u32>());
    if (len as usize) < needed {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "SO_MEMINFO does not cover the send memory in use",
        ));
    }
    Ok(vars[WMEM_ALLOC])
}

/// The length of `tcp_info` the kernel returns for `fd`, checked to cover
/// `tcpi_notsent_bytes` (self-test ST1).
pub(crate) fn tcp_info_len(fd: BorrowedFd<'_>) -> io::Result<usize> {
    let (_, len) = getsockopt_tcp_info(fd)?;
    check_tcp_info_len(len)?;
    Ok(len)
}

/// A `tcp_info` that is shorter than [`NOTSENT_END`] leaves
/// `tcpi_notsent_bytes` at its zero initial value, which would read as
/// "everything sent" and end every wait at once.
fn check_tcp_info_len(len: usize) -> io::Result<()> {
    if len < NOTSENT_END {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "kernel tcp_info is {len} bytes; tcpi_notsent_bytes needs {NOTSENT_END} \
                 (Linux 4.6 or later)"
            ),
        ));
    }
    Ok(())
}

/// An all-zero `tcp_info` (libc's struct has no `Default`).
fn zeroed_tcp_info() -> libc::tcp_info {
    // SAFETY: `libc::tcp_info` is a repr(C) struct made only of integer
    // fields, for which the all-zero bit pattern is a valid value.
    unsafe { mem::zeroed() }
}

/// `getsockopt(fd, IPPROTO_TCP, TCP_INFO)`. Returns the struct and the
/// length the kernel reported; fields past that length stay zero.
fn getsockopt_tcp_info(fd: BorrowedFd<'_>) -> io::Result<(libc::tcp_info, usize)> {
    let mut info = zeroed_tcp_info();
    let mut len = TCP_INFO_LEN;
    // SAFETY: `fd` is a valid open descriptor for the borrow's lifetime;
    // `info` and `len` are live, writable locals, and `len` holds the size of
    // `info`, so the kernel writes at most that many bytes into it and then
    // stores the written length in `len`.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            (&raw mut info).cast(),
            &raw mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((info, len as usize))
}

/// `setsockopt(fd, level, name, &value)` for an `int` option.
pub(crate) fn setsockopt_int(
    fd: BorrowedFd<'_>,
    level: libc::c_int,
    name: libc::c_int,
    value: libc::c_int,
) -> io::Result<()> {
    // `int` is 4 bytes, so the conversion cannot truncate.
    const LEN: libc::socklen_t = mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `fd` is a valid open descriptor for the borrow's lifetime;
    // `value` is a live local of exactly `LEN` bytes that the kernel only
    // reads.
    let rc =
        unsafe { libc::setsockopt(fd.as_raw_fd(), level, name, (&raw const value).cast(), LEN) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Turn the socket's error queue on or off (`IP_RECVERR`, and on an
/// `AF_INET6` socket `IPV6_RECVERR` too, since a v4-mapped peer sends IPv4
/// packets, as [`Socket::set_ttl`] does for the TTL). With it on, ICMP
/// errors for the socket's packets are queued with their offender address
/// (read them with [`recv_err`](crate::recv_err)), and on an established
/// TCP connection each one becomes a pending socket error (`SO_ERROR`,
/// `EHOSTUNREACH` for a Time Exceeded).
///
/// Only for throwaway probe sockets: a pending error fails the next read or
/// write of a relay. The IPv6 options are untested.
pub fn set_recv_err_sock(sock: SockRef<'_>, on: bool) -> io::Result<()> {
    let value = libc::c_int::from(on);
    let fd = sock.as_fd();
    if sock.domain()? == Domain::IPV6 {
        let v4 = setsockopt_int(fd, libc::SOL_IP, libc::IP_RECVERR, value);
        let v6 = setsockopt_int(fd, libc::SOL_IPV6, libc::IPV6_RECVERR, value);
        return v4.and(v6);
    }
    setsockopt_int(fd, libc::SOL_IP, libc::IP_RECVERR, value)
}

/// [`set_recv_err_sock`] on a tokio stream.
pub fn set_recv_err(stream: &TcpStream, on: bool) -> io::Result<()> {
    set_recv_err_sock(SockRef::from(stream), on)
}

/// Control bytes read for one error-queue entry: a `sock_extended_err` (16
/// bytes) and a `sockaddr_in6` (28) in one cmsg, with room to spare.
const ERRQUEUE_CONTROL: usize = 512;

/// `recvmsg(fd, MSG_ERRQUEUE | MSG_DONTWAIT)`: the control bytes of one
/// queued error, or `None` when the queue is empty. The returned packet
/// payload itself is not kept.
pub(crate) fn recv_errqueue(sock: SockRef<'_>) -> io::Result<Option<Vec<u8>>> {
    let mut data = [MaybeUninit::<u8>::uninit(); 64];
    let mut control = [MaybeUninit::<u8>::uninit(); ERRQUEUE_CONTROL];
    let mut bufs = [MaybeUninitSlice::new(&mut data)];
    let mut msg = MsgHdrMut::new()
        .with_buffers(&mut bufs)
        .with_control(&mut control);
    match sock.recvmsg(&mut msg, libc::MSG_ERRQUEUE | libc::MSG_DONTWAIT) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = msg.control_len().min(ERRQUEUE_CONTROL);
    // SAFETY: recvmsg returned successfully, so the kernel wrote the first
    // `control_len()` bytes of `control` (and `len` is at most its size);
    // `MaybeUninit<u8>` has the layout of `u8`, so those bytes are read as
    // initialized `u8`s and copied out before `control` goes away.
    let bytes = unsafe { std::slice::from_raw_parts(control.as_ptr().cast::<u8>(), len) };
    Ok(Some(bytes.to_vec()))
}

/// `TCP_USER_TIMEOUT`: how long sent data may stay unacknowledged before
/// the kernel ends the connection.
pub fn set_user_timeout(stream: &TcpStream, timeout: std::time::Duration) -> io::Result<()> {
    SockRef::from(stream).set_tcp_user_timeout(Some(timeout))
}

/// Without blocking, whether the stream has something to read: `Ok(0)` at
/// the end (FIN), `Ok(n)` with `n > 0` when data is waiting (nothing is
/// consumed), `WouldBlock` when nothing is there, and a pending socket
/// error (consumed) otherwise. Clears tokio's read readiness on
/// `WouldBlock`.
pub fn try_peek(stream: &TcpStream) -> io::Result<usize> {
    stream.try_io(Interest::READABLE, || {
        SockRef::from(stream).peek(&mut [MaybeUninit::uninit(); 1])
    })
}

/// True if the connection's packets are IPv4: an `AF_INET` socket, or an
/// `AF_INET6` socket whose peer is a v4-mapped address.
fn carries_ipv4(stream: &TcpStream) -> io::Result<bool> {
    if stream.local_addr()?.is_ipv4() {
        return Ok(true);
    }
    Ok(match stream.peer_addr()? {
        SocketAddr::V4(_) => true,
        SocketAddr::V6(peer) => peer.ip().to_ipv4_mapped().is_some(),
    })
}

/// A TTL / hop limit read from the kernel (an `int` in 1..=255).
fn ttl_to_u8(value: u32) -> io::Result<u8> {
    u8::try_from(value).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("kernel returned TTL {value}, which does not fit in a u8"),
        )
    })
}

/// [`Socket`] over a connected tokio `TcpStream`.
#[derive(Debug, Clone, Copy)]
pub struct TokioSocket<'a> {
    stream: &'a TcpStream,
}

impl<'a> TokioSocket<'a> {
    pub fn new(stream: &'a TcpStream) -> Self {
        TokioSocket { stream }
    }
}

impl TokioSocket<'_> {
    /// [`write_all`] with `flags`.
    async fn send_flagged(&self, data: &[u8], flags: libc::c_int) -> io::Result<u32> {
        write_all(self.stream, data, |rest| {
            self.stream.try_io(Interest::WRITABLE, || {
                SockRef::from(self.stream).send_with_flags(rest, flags)
            })
        })
        .await
    }
}

impl Socket for TokioSocket<'_> {
    fn ttl(&self) -> io::Result<u8> {
        let sock = SockRef::from(self.stream);
        let value = if carries_ipv4(self.stream)? {
            sock.ttl_v4()?
        } else {
            sock.unicast_hops_v6()?
        };
        ttl_to_u8(value)
    }

    fn set_ttl(&self, ttl: u8) -> io::Result<()> {
        let sock = SockRef::from(self.stream);
        if self.stream.local_addr()?.is_ipv4() {
            return sock.set_ttl_v4(ttl.into());
        }
        // An AF_INET6 socket: Linux accepts IPPROTO_IP options on it, and a
        // v4-mapped connection sends IPv4 packets with IP_TTL. Set both so
        // the right one is in force whatever the peer is; either failing is
        // unexpected, so it is reported rather than ignored.
        let v4 = sock.set_ttl_v4(ttl.into());
        let v6 = sock.set_unicast_hops_v6(ttl.into());
        v4.and(v6)
    }

    fn set_md5sig(&self, on: bool) -> io::Result<()> {
        // Of an AF_INET6 socket a v4-mapped address, which the kernel takes
        // for the key of an IPv4 peer.
        let peer = self.stream.peer_addr()?;
        if on {
            set_md5(self.stream.as_fd(), peer, &random_key())
        } else {
            set_md5(self.stream.as_fd(), peer, &[])
        }
    }

    fn notsent_bytes(&self) -> io::Result<u32> {
        tcp_info(self.stream).map(|i| i.notsent_bytes)
    }

    async fn send_part(&self, data: &[u8]) -> io::Result<u32> {
        self.send_flagged(data, PART_END).await
    }

    async fn send_oob(&self, data: &[u8], byte: u8) -> io::Result<u32> {
        let mut buf = Vec::with_capacity(data.len().saturating_add(1));
        buf.extend_from_slice(data);
        buf.push(byte);
        // One send() marks its last byte as urgent. If the kernel takes only
        // a prefix, a data byte is marked; the next send(MSG_OOB) moves the
        // mark to `byte` and the peer then keeps the earlier byte in the
        // stream, unless it already read up to it. So the executor gives
        // only parts here that the kernel takes whole.
        self.send_flagged(&buf, PART_END | libc::MSG_OOB).await
    }

    fn send_memory(&self) -> io::Result<u32> {
        send_memory(self.stream.as_fd())
    }

    type Page = FakePage;

    fn fake_page(&self, fake: &[u8]) -> io::Result<FakePage> {
        let mut page = FakePage::new(fake.len())?;
        page.write(fake)?;
        Ok(page)
    }

    async fn splice_page(&self, page: &FakePage, len: usize, last: Option<u8>) -> io::Result<u32> {
        let more = last.is_some();
        let spliced_len = len.saturating_sub(usize::from(more));
        let mut done = 0usize;
        let mut sends = 0u32;
        while done < spliced_len {
            self.stream.writable().await?;
            let spliced = self.stream.try_io(Interest::WRITABLE, || {
                page.splice_some(self.stream.as_fd(), done..spliced_len, more)
            });
            match spliced {
                Ok(n) => {
                    sends += 1;
                    done += n;
                }
                // As in `write_all`: nothing was queued.
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(e),
            }
        }
        if let Some(last) = last {
            self.send_flagged(&[last], PART_END).await?;
            // The kernel held the segment back for this byte: no new piece.
            sends = sends.max(1);
        }
        Ok(sends)
    }

    fn rewrite_page(&self, page: &mut FakePage, real: &[u8]) -> io::Result<()> {
        page.write(real)
    }
}

/// Flags of a send that ends a part. `MSG_EOR`: nothing is added to the last
/// segment later. `TCP_NODELAY` keeps parts apart only the first time; when
/// two small neighbours are lost, the kernel sends them again as one segment
/// (`tcp_retrans_collapse`), which would show a censor the name in one piece.
pub(crate) const PART_END: libc::c_int = libc::MSG_EOR | libc::MSG_NOSIGNAL;

/// Write all of `data` with `write`, a non-blocking send; returns the number
/// of sends that wrote something.
async fn write_all(
    stream: &TcpStream,
    data: &[u8],
    write: impl Fn(&[u8]) -> io::Result<usize>,
) -> io::Result<u32> {
    let mut written = 0;
    let mut sends = 0u32;
    while written < data.len() {
        stream.writable().await?;
        match write(&data[written..]) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => {
                sends += 1;
                written += n;
            }
            // Readiness was a false positive, or a signal arrived before
            // anything was copied: no bytes went out, so no send counts.
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(sends)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_info_length_check() {
        assert_eq!(NOTSENT_END, 148);
        let short = check_tcp_info_len(NOTSENT_END - 1).unwrap_err();
        assert_eq!(short.kind(), io::ErrorKind::Unsupported);
        assert!(check_tcp_info_len(0).is_err());
        assert!(check_tcp_info_len(NOTSENT_END).is_ok());
        assert!(check_tcp_info_len(mem::size_of::<libc::tcp_info>()).is_ok());
    }

    #[test]
    fn ttl_conversion() {
        assert_eq!(ttl_to_u8(64).unwrap(), 64);
        assert_eq!(ttl_to_u8(255).unwrap(), 255);
        let err = ttl_to_u8(256).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
