//! Client-facing side of meltem: the SOCKS5 and HTTP CONNECT handshakes
//! and the destination ACL.
//!
//! [`accept`] tells the two protocols apart by the first byte (SOCKS5
//! starts with its version 0x05, an HTTP request with an upper-case method
//! letter), so one listener serves both. [`reply`] answers the request in
//! the client's protocol; the outcome is given as a SOCKS5 [`Reply`] code.
//! A SOCKS5 client may also ask for a UDP relay ([`Command::UdpAssociate`]),
//! where the caller offers one.
#![forbid(unsafe_code)]

use core::fmt;
use core::net::SocketAddr;
use std::io;
use std::time::Duration;

pub use meltem_proto::socks5::{Address, Command, Reply};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};

pub mod acl;
pub mod http_connect;
pub mod socks5;

/// A client protocol of the listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Protocol {
    Socks5,
    HttpConnect,
}

impl Protocol {
    /// Every protocol, in the order of the default `listen.protocols`.
    pub const ALL: [Protocol; 2] = [Protocol::Socks5, Protocol::HttpConnect];

    /// The protocol's name in the configuration and the result line.
    pub fn name(self) -> &'static str {
        match self {
            Protocol::Socks5 => "socks5",
            Protocol::HttpConnect => "http-connect",
        }
    }

    /// The protocol called `name`, if any.
    pub fn from_name(name: &str) -> Option<Protocol> {
        Protocol::ALL.into_iter().find(|p| p.name() == name)
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The destination a client asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub address: Address,
    pub port: u16,
}

/// A completed handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accepted {
    /// [`Command::Connect`] or [`Command::UdpAssociate`].
    pub command: Command,
    /// Where to connect to; for a UDP relay, where the client will send its
    /// datagrams from (all zeros when it does not know).
    pub target: Target,
    /// Bytes the client sent after the request without waiting for the
    /// reply. They belong to the proxied stream and must not be dropped.
    pub early_data: Vec<u8>,
}

/// A completed handshake and the protocol it used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub protocol: Protocol,
    /// As in [`Accepted`].
    pub command: Command,
    pub target: Target,
    pub early_data: Vec<u8>,
}

/// Why a handshake failed. When a reply is still possible, the handshake
/// has already sent it before returning the error.
#[derive(Debug, thiserror::Error)]
pub enum HandshakeError {
    #[error("client I/O: {0}")]
    Io(#[from] io::Error),
    #[error("handshake timed out after {0:?}")]
    Timeout(Duration),
    #[error("client closed the connection during the handshake")]
    Closed,
    #[error("first byte 0x{0:02x} starts neither a SOCKS5 nor an HTTP request")]
    UnknownProtocol(u8),
    #[error("{0} is not enabled on this listener (listen.protocols)")]
    ProtocolDisabled(Protocol),
    #[error("protocol error: {0:?}")]
    Protocol(meltem_proto::socks5::Error),
    #[error("client offers no acceptable authentication method (only no-auth is supported)")]
    NoAcceptableMethod,
    #[error("unsupported command {0:?} (only CONNECT and UDP ASSOCIATE are supported)")]
    UnsupportedCommand(Command),
    #[error("the client asked for a UDP relay, which is off (udp.enable, --udp)")]
    UdpDisabled,
    #[error("HTTP: {0}")]
    Http(meltem_proto::http::Error),
    #[error("unsupported HTTP method `{0}` (only CONNECT is supported)")]
    UnsupportedMethod(String),
    #[error("invalid CONNECT target: {0}")]
    BadTarget(&'static str),
}

/// Run the server side of the handshake of whichever enabled protocol the
/// client speaks, up to (not including) the reply to the request. The
/// whole exchange is bounded by `timeout`. `udp`: a SOCKS5 client may ask
/// for a UDP relay.
pub async fn accept<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    timeout: Duration,
    enabled: &[Protocol],
    udp: bool,
) -> Result<Request, HandshakeError> {
    let handshake = async {
        let mut buf = Vec::with_capacity(socks5::MAX_MESSAGE);
        fill(stream, &mut buf, socks5::MAX_MESSAGE).await?;
        let protocol = match buf.first().copied() {
            Some(meltem_proto::socks5::VERSION) => Protocol::Socks5,
            Some(b) if b.is_ascii_uppercase() => Protocol::HttpConnect,
            Some(b) => return Err(HandshakeError::UnknownProtocol(b)),
            None => return Err(HandshakeError::Closed),
        };
        if !enabled.contains(&protocol) {
            return Err(HandshakeError::ProtocolDisabled(protocol));
        }
        let Accepted {
            command,
            target,
            early_data,
        } = match protocol {
            Protocol::Socks5 => socks5::handshake(stream, buf, udp).await?,
            Protocol::HttpConnect => http_connect::handshake(stream, buf).await?,
        };
        Ok(Request {
            protocol,
            command,
            target,
            early_data,
        })
    };
    match tokio::time::timeout(timeout, handshake).await {
        Ok(r) => r,
        Err(_) => Err(HandshakeError::Timeout(timeout)),
    }
}

/// Answer the request in the client's protocol. `bound` is the local
/// address of the outgoing connection, or the one the UDP relay takes the
/// client's datagrams at (0.0.0.0:0 on failure); only SOCKS5 reports it.
pub async fn reply<S: AsyncWrite + Unpin>(
    stream: &mut S,
    protocol: Protocol,
    reply: Reply,
    bound: SocketAddr,
) -> io::Result<()> {
    match protocol {
        Protocol::Socks5 => socks5::reply(stream, reply, bound).await,
        Protocol::HttpConnect => http_connect::reply(stream, reply).await,
    }
}

/// Read more bytes into `buf`, keeping it at or below `max`. The caller
/// makes sure `buf` is shorter than `max`.
async fn fill<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    max: usize,
) -> Result<(), HandshakeError> {
    let start = buf.len();
    if start >= max {
        return Err(HandshakeError::Protocol(
            meltem_proto::socks5::Error::Malformed("message too large"),
        ));
    }
    buf.resize(max, 0);
    let res = stream.read(&mut buf[start..]).await;
    let n = match res {
        Ok(n) => n,
        Err(e) => {
            buf.truncate(start);
            return Err(e.into());
        }
    };
    buf.truncate(start + n);
    if n == 0 {
        return Err(HandshakeError::Closed);
    }
    Ok(())
}
