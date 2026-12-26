//! HTTP CONNECT handshake (RFC 9110, section 9.3.6) over an async stream.
//! The request head is parsed by `meltem_proto::http`.
//!
//! Only `CONNECT host:port` is served; any other method (a plain proxy
//! request such as `GET http://...`) is answered `501 Not Implemented`.
//! Request headers, `Proxy-Authorization` included, are ignored: the
//! destination is the request target alone.

use core::net::Ipv6Addr;
use std::io;
use std::time::Duration;

use meltem_proto::http::{self, MAX_HEAD};
use meltem_proto::socks5::Reply;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use crate::{Accepted, Address, Command, HandshakeError, Target};

/// Longest domain name accepted in a target.
const MAX_DOMAIN: usize = 255;

/// Run the server side of the handshake up to (not including) the reply,
/// bounded by `timeout`.
pub async fn accept<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    timeout: Duration,
) -> Result<Accepted, HandshakeError> {
    match tokio::time::timeout(timeout, handshake(stream, Vec::new())).await {
        Ok(r) => r,
        Err(_) => Err(HandshakeError::Timeout(timeout)),
    }
}

/// The handshake, starting with the bytes already read into `buf`. A
/// request that cannot be served gets an error status before the error
/// returns.
pub(crate) async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    mut buf: Vec<u8>,
) -> Result<Accepted, HandshakeError> {
    let request = loop {
        match http::parse_request(&buf) {
            Ok(r) => break r,
            // The parser answers TooLarge once the buffer reaches MAX_HEAD,
            // so the buffer is still shorter here.
            Err(http::Error::Incomplete) => crate::fill(stream, &mut buf, MAX_HEAD).await?,
            Err(e) => {
                let status = match e {
                    http::Error::TooLarge => Status::HeaderTooLarge,
                    _ => Status::BadRequest,
                };
                send_status(stream, status).await;
                return Err(HandshakeError::Http(e));
            }
        }
    };
    let method = buf.get(request.method.clone()).unwrap_or_default();
    if method != b"CONNECT" {
        send_status(stream, Status::NotImplemented).await;
        // The method is 1 to 20 upper-case letters.
        return Err(HandshakeError::UnsupportedMethod(
            String::from_utf8_lossy(method).into_owned(),
        ));
    }
    let target = match parse_authority(buf.get(request.target.clone()).unwrap_or_default()) {
        Ok(t) => t,
        Err(reason) => {
            send_status(stream, Status::BadRequest).await;
            return Err(HandshakeError::BadTarget(reason));
        }
    };
    let early_data = buf.split_off(request.head_len.min(buf.len()));
    Ok(Accepted {
        command: Command::Connect,
        target,
        early_data,
    })
}

/// Parse a CONNECT target in authority form: `host:port`, `1.2.3.4:port`
/// or `[v6]:port`. The port is required (1 to 65535). A host name may hold
/// letters, digits, `-`, `.` and `_` (1 to 255 bytes); anything else, such
/// as user info or a scheme, is refused with a reason.
pub fn parse_authority(target: &[u8]) -> Result<Target, &'static str> {
    let (address, port) = if let Some(rest) = target.strip_prefix(b"[") {
        let close = rest.iter().position(|&b| b == b']').ok_or("unclosed `[`")?;
        let (inside, after) = rest.split_at(close);
        let port = after.strip_prefix(b"]:").ok_or("missing port")?;
        let ip: Ipv6Addr = core::str::from_utf8(inside)
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or("invalid IPv6 address")?;
        (Address::V6(ip), port)
    } else {
        let colon = target
            .iter()
            .rposition(|&b| b == b':')
            .ok_or("missing port")?;
        let (host, port) = target.split_at(colon);
        let port = port.get(1..).unwrap_or_default();
        if host.contains(&b':') {
            return Err("an IPv6 address needs brackets");
        }
        if host.is_empty() || host.len() > MAX_DOMAIN {
            return Err("host name must be 1 to 255 bytes");
        }
        if !host
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
        {
            return Err("host name holds a character other than A-Z a-z 0-9 - . _");
        }
        // Only those ASCII bytes remain, so this cannot fail.
        let host = core::str::from_utf8(host).map_err(|_| "host name is not ASCII")?;
        let address = Address::named(host).ok_or("a name that ends in a number is no host name")?;
        (address, port)
    };
    if port.is_empty() || port.len() > 5 || !port.iter().all(u8::is_ascii_digit) {
        return Err("invalid port");
    }
    let port = core::str::from_utf8(port)
        .ok()
        .and_then(|p| p.parse::<u16>().ok())
        .filter(|&p| p != 0)
        .ok_or("invalid port")?;
    Ok(Target { address, port })
}

/// The status lines meltem sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    Established,
    BadRequest,
    Forbidden,
    HeaderTooLarge,
    NotImplemented,
    BadGateway,
}

impl Status {
    fn line(self) -> &'static [u8] {
        match self {
            Status::Established => b"HTTP/1.1 200 Connection established\r\n\r\n",
            Status::BadRequest => {
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            }
            Status::Forbidden => {
                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            }
            Status::HeaderTooLarge => {
                b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            }
            Status::NotImplemented => {
                b"HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            }
            Status::BadGateway => {
                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            }
        }
    }

    /// The status for a SOCKS5 reply code: success is 200, an ACL refusal
    /// 403, a malformed or unsupported request 400 or 501, and every
    /// failure to reach the destination 502.
    fn for_reply(reply: Reply) -> Status {
        match reply {
            Reply::Succeeded => Status::Established,
            Reply::NotAllowed => Status::Forbidden,
            Reply::CommandNotSupported => Status::NotImplemented,
            Reply::AddressTypeNotSupported => Status::BadRequest,
            Reply::GeneralFailure
            | Reply::NetworkUnreachable
            | Reply::HostUnreachable
            | Reply::ConnectionRefused
            | Reply::TtlExpired => Status::BadGateway,
        }
    }
}

/// Best-effort error status; the connection is dropped right after.
async fn send_status<S: AsyncWrite + Unpin>(stream: &mut S, status: Status) {
    let _ = stream.write_all(status.line()).await;
    let _ = stream.flush().await;
}

/// Answer the request: `200 Connection established`, or the error status
/// for `reply` (see [`Status::for_reply`]).
pub async fn reply<S: AsyncWrite + Unpin>(stream: &mut S, reply: Reply) -> io::Result<()> {
    stream.write_all(Status::for_reply(reply).line()).await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_status_line_is_a_complete_response_head() {
        for s in [
            Status::Established,
            Status::BadRequest,
            Status::Forbidden,
            Status::HeaderTooLarge,
            Status::NotImplemented,
            Status::BadGateway,
        ] {
            let line = s.line();
            assert!(line.starts_with(b"HTTP/1.1 "), "{s:?}");
            assert!(line.ends_with(b"\r\n\r\n"), "{s:?}");
        }
    }
}
