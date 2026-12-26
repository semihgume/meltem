//! SOCKS5 handshake over an async stream (RFC 1928). The message
//! parsing itself is in `meltem_proto::socks5`.

use core::net::SocketAddr;
use std::io;
use std::time::Duration;

use meltem_proto::socks5::{
    self, Command, Error as ProtoError, METHOD_NO_AUTH, METHOD_NONE_ACCEPTABLE, Reply, VERSION,
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

pub use crate::{Accepted, HandshakeError, Target};

/// Largest greeting or request we buffer (a request with a 255-byte domain
/// is 262 bytes).
pub const MAX_MESSAGE: usize = 512;

/// Run the server side of the handshake up to (not including) the reply to
/// the request: greeting, method selection (no authentication only), request.
/// CONNECT is accepted, and with `udp` UDP ASSOCIATE; other commands get
/// "command not supported". The whole exchange is bounded by `timeout`.
pub async fn accept<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    timeout: Duration,
    udp: bool,
) -> Result<Accepted, HandshakeError> {
    match tokio::time::timeout(timeout, handshake(stream, Vec::new(), udp)).await {
        Ok(r) => r,
        Err(_) => Err(HandshakeError::Timeout(timeout)),
    }
}

async fn fill<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut Vec<u8>,
) -> Result<(), HandshakeError> {
    crate::fill(stream, buf, MAX_MESSAGE).await
}

/// The handshake, starting with the bytes already read into `buf`.
pub(crate) async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    mut buf: Vec<u8>,
    udp: bool,
) -> Result<Accepted, HandshakeError> {
    buf.reserve(MAX_MESSAGE.saturating_sub(buf.len()));

    // Greeting and method selection.
    let greeting = loop {
        match socks5::parse_greeting(&buf) {
            Ok(g) => break g,
            Err(ProtoError::Incomplete { needed }) if needed <= MAX_MESSAGE => {
                fill(stream, &mut buf).await?;
            }
            Err(ProtoError::Incomplete { .. }) => {
                return Err(HandshakeError::Protocol(ProtoError::Malformed(
                    "message too large",
                )));
            }
            Err(e) => return Err(HandshakeError::Protocol(e)),
        }
    };
    buf.drain(..greeting.len);
    if greeting.methods.contains(&METHOD_NO_AUTH) {
        stream.write_all(&[VERSION, METHOD_NO_AUTH]).await?;
        stream.flush().await?;
    } else {
        stream.write_all(&[VERSION, METHOD_NONE_ACCEPTABLE]).await?;
        stream.flush().await?;
        return Err(HandshakeError::NoAcceptableMethod);
    }

    // Request. Bytes already buffered after the greeting are its start.
    let request = loop {
        match socks5::parse_request(&buf) {
            Ok(r) => break r,
            Err(ProtoError::Incomplete { needed }) if needed <= MAX_MESSAGE => {
                fill(stream, &mut buf).await?;
            }
            Err(ProtoError::Incomplete { .. }) => {
                let e = ProtoError::Malformed("message too large");
                send_failure(stream, Reply::GeneralFailure).await;
                return Err(HandshakeError::Protocol(e));
            }
            Err(e) => {
                let rep = match e {
                    ProtoError::UnsupportedAddressType(_) => Reply::AddressTypeNotSupported,
                    _ => Reply::GeneralFailure,
                };
                send_failure(stream, rep).await;
                return Err(HandshakeError::Protocol(e));
            }
        }
    };
    let refused = match request.command {
        Command::Connect => None,
        Command::UdpAssociate if udp => None,
        Command::UdpAssociate => Some(HandshakeError::UdpDisabled),
        other => Some(HandshakeError::UnsupportedCommand(other)),
    };
    if let Some(e) = refused {
        send_failure(stream, Reply::CommandNotSupported).await;
        return Err(e);
    }
    let early_data = buf.split_off(request.len);
    Ok(Accepted {
        command: request.command,
        target: Target {
            address: request.address,
            port: request.port,
        },
        early_data,
    })
}

/// Best-effort failure reply; the error being reported matters more than a
/// write failure on a connection we are about to drop.
async fn send_failure<S: AsyncWrite + Unpin>(stream: &mut S, rep: Reply) {
    let unspecified = SocketAddr::from(([0, 0, 0, 0], 0));
    let _ = reply(stream, rep, unspecified).await;
}

/// Send the reply to the request; `bound` as in [`crate::reply`].
pub async fn reply<S: AsyncWrite + Unpin>(
    stream: &mut S,
    reply: Reply,
    bound: SocketAddr,
) -> io::Result<()> {
    stream
        .write_all(&socks5::encode_reply(reply, bound))
        .await?;
    stream.flush().await
}
