//! Datagrams with a TTL of their own, for `udp-fake`.

use std::io::{self, IoSlice};
use std::mem::{offset_of, size_of, size_of_val};
use std::net::SocketAddr;

use socket2::{MsgHdr, SockAddr, SockRef};
use tokio::io::Interest;
use tokio::net::UdpSocket;

/// The kernel's `CMSG_SPACE` of an `int`, on every target at most this.
const CONTROL_MAX: usize = 32;

/// Send `data` to `to` with `ttl` as the TTL or hop limit of this datagram
/// alone (`IP_TTL`, `IPV6_HOPLIMIT` as ancillary data of `sendmsg`). The
/// socket keeps its own, so what is sent next needs nothing restored.
pub async fn send_with_ttl(
    socket: &UdpSocket,
    data: &[u8],
    to: SocketAddr,
    ttl: u8,
) -> io::Result<()> {
    let (control, len) = ttl_control(to.is_ipv6(), ttl)?;
    let control = control.get(..len).ok_or(io::ErrorKind::InvalidInput)?;
    let to = SockAddr::from(to);
    let data = [IoSlice::new(data)];
    socket
        .async_io(Interest::WRITABLE, || {
            let message = MsgHdr::new()
                .with_addr(&to)
                .with_buffers(&data)
                .with_control(control);
            SockRef::from(socket).sendmsg(&message, 0)
        })
        .await
        .map(|_| ())
}

/// One control message with an `int`: its bytes and how many there are.
fn ttl_control(v6: bool, ttl: u8) -> io::Result<([u8; CONTROL_MAX], usize)> {
    let value = libc::c_int::from(ttl);
    let size = size_of_val(&value) as libc::c_uint;
    // SAFETY: `cmsghdr` is a C struct of integers, for which zeros are valid;
    // the two macros only compute with their argument.
    let (mut header, space, data) = unsafe {
        (
            std::mem::zeroed::<libc::cmsghdr>(),
            libc::CMSG_SPACE(size) as usize,
            libc::CMSG_LEN(0) as usize,
        )
    };
    header.cmsg_len = (data + size_of_val(&value)) as _;
    (header.cmsg_level, header.cmsg_type) = if v6 {
        (libc::IPPROTO_IPV6, libc::IPV6_HOPLIMIT)
    } else {
        (libc::IPPROTO_IP, libc::IP_TTL)
    };
    let mut control = [0; CONTROL_MAX];
    for (at, bytes) in [
        (
            offset_of!(libc::cmsghdr, cmsg_len),
            &header.cmsg_len.to_ne_bytes()[..],
        ),
        (
            offset_of!(libc::cmsghdr, cmsg_level),
            &header.cmsg_level.to_ne_bytes(),
        ),
        (
            offset_of!(libc::cmsghdr, cmsg_type),
            &header.cmsg_type.to_ne_bytes(),
        ),
        (data, &value.to_ne_bytes()),
    ] {
        control
            .get_mut(at..at + bytes.len())
            .ok_or(io::ErrorKind::InvalidInput)?
            .copy_from_slice(bytes);
    }
    debug_assert!(size_of::<libc::cmsghdr>() <= data && space <= CONTROL_MAX);
    Ok((control, space))
}

#[cfg(test)]
mod tests {
    use super::*;
    use socket2::{MaybeUninitSlice, MsgHdrMut};
    use std::mem::MaybeUninit;
    use std::os::fd::AsFd as _;

    use crate::sys::setsockopt_int;

    /// The payload and the TTL of the next datagram at `socket`.
    async fn next(socket: &UdpSocket) -> (Vec<u8>, i32) {
        let mut data = [MaybeUninit::new(0u8); 100];
        let mut control = [MaybeUninit::new(0u8); 64];
        let (n, control_len) = socket
            .async_io(Interest::READABLE, || {
                let mut data = [MaybeUninitSlice::new(&mut data)];
                let mut message = MsgHdrMut::new()
                    .with_buffers(&mut data)
                    .with_control(&mut control);
                let n = SockRef::from(socket).recvmsg(&mut message, 0)?;
                Ok((n, message.control_len()))
            })
            .await
            .unwrap();
        // SAFETY: both arrays were initialized with zeros.
        let (data, control) = unsafe {
            (
                data.map(|b| b.assume_init()),
                control.map(|b| b.assume_init()),
            )
        };
        assert!(control_len > 0, "no TTL came with the datagram");
        // SAFETY: only computes.
        let at = unsafe { libc::CMSG_LEN(0) } as usize;
        let ttl = i32::from_ne_bytes(control[at..at + 4].try_into().unwrap());
        (data[..n].to_vec(), ttl)
    }

    #[tokio::test]
    async fn the_ttl_is_one_datagrams_own() {
        for any in ["127.0.0.1:0", "[::1]:0"] {
            let to = UdpSocket::bind(any).await.unwrap();
            let from = UdpSocket::bind(any).await.unwrap();
            let addr = to.local_addr().unwrap();
            let own = SockRef::from(&from);
            if addr.is_ipv6() {
                SockRef::from(&to).set_recv_hoplimit_v6(true).unwrap();
                own.set_unicast_hops_v6(77).unwrap();
            } else {
                setsockopt_int(to.as_fd(), libc::SOL_IP, libc::IP_RECVTTL, 1).unwrap();
                own.set_ttl_v4(77).unwrap();
            }
            from.send_to(b"before", addr).await.unwrap();
            send_with_ttl(&from, b"fake", addr, 3).await.unwrap();
            send_with_ttl(&from, b"", addr, 255).await.unwrap();
            from.send_to(b"after", addr).await.unwrap();
            assert_eq!(next(&to).await, (b"before".to_vec(), 77), "{addr}");
            assert_eq!(next(&to).await, (b"fake".to_vec(), 3), "{addr}");
            assert_eq!(next(&to).await, (Vec::new(), 255), "{addr}");
            assert_eq!(next(&to).await, (b"after".to_vec(), 77), "{addr}");
        }
    }
}
