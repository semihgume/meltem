//! The connection through an upstream SOCKS5 proxy (`[[upstream]]`): for a
//! client's connection ([`crate::proxy`]) and for the connection to a DNS
//! server whose profile has an upstream ([`crate::fetch`]).

use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use meltem_frontend::Target;
use meltem_proto::socks5;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout_at};

/// An upstream SOCKS5 proxy (`[[upstream]]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tunnel {
    pub name: String,
    pub addr: SocketAddr,
    /// The user name and password it asks for (`auth`), if any.
    pub auth: Option<Credentials>,
}

/// A user name and password; the password is never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct Credentials {
    pub user: String,
    pub pass: String,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("user", &self.user)
            .field("pass", &"<hidden>")
            .finish()
    }
}

/// Why there is no connection through an upstream.
#[derive(Debug)]
pub enum Failed {
    /// The upstream itself: it cannot be reached, or what it says is no
    /// SOCKS5. Nothing is known of the destination.
    Down(anyhow::Error),
    /// The upstream's own answer about the destination: its reply code.
    Reply(u8),
}

/// Connect to `target` through `tunnel`, which is asked for it as it is (a
/// name stays a name). `connect` is the time for the connection to the
/// upstream; the exchange with it gets twice that, since the upstream makes
/// its own connection before it replies. Also what followed the reply.
pub async fn dial(
    tunnel: &Tunnel,
    target: &Target,
    connect: Duration,
) -> std::result::Result<(TcpStream, Vec<u8>), Failed> {
    let name = &tunnel.name;
    let connected = timeout_at(Instant::now() + connect, TcpStream::connect(tunnel.addr)).await;
    let mut server = match connected {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return Err(Failed::Down(anyhow!(
                "upstream `{name}` is down: cannot connect to {}: {e}",
                tunnel.addr
            )));
        }
        Err(_) => {
            return Err(Failed::Down(anyhow!(
                "upstream `{name}` is down: connecting to {} timed out",
                tunnel.addr
            )));
        }
    };
    let _ = server.set_nodelay(true);
    let exchange = ask_upstream(&mut server, target, tunnel.auth.as_ref());
    match timeout_at(Instant::now() + 2 * connect, exchange).await {
        Ok(Ok(Ok(leftover))) => Ok((server, leftover)),
        Ok(Ok(Err(code))) => Err(Failed::Reply(code)),
        Ok(Err(e)) => Err(Failed::Down(e.context(format!("upstream `{name}`")))),
        Err(_) => Err(Failed::Down(
            anyhow!("no reply in time").context(format!("upstream `{name}`")),
        )),
    }
}

/// At most this much is read of an upstream's reply before it is taken
/// for something else (the longest reply is 262 bytes).
const UPSTREAM_REPLY_MAX: usize = 512;

/// The SOCKS5 exchange with an upstream: "no authentication", then a
/// CONNECT for `target`. `Ok(Ok(bytes))`: connected, with what followed
/// the reply; `Ok(Err(code))`: the upstream's reply code; `Err`: no SOCKS5
/// exchange.
async fn ask_upstream(
    server: &mut TcpStream,
    target: &Target,
    auth: Option<&Credentials>,
) -> Result<std::result::Result<Vec<u8>, u8>> {
    let request = socks5::encode_connect(&target.address, target.port)
        .ok_or_else(|| anyhow!("the destination name cannot be sent in a SOCKS5 request"))?;
    // With a user name and password both ways are offered: the upstream
    // chooses.
    let login = match auth {
        Some(a) => Some(
            socks5::encode_auth(&a.user, &a.pass)
                .ok_or_else(|| anyhow!("its user name or password is empty or too long"))?,
        ),
        None => None,
    };
    let methods: &[u8] = match login {
        Some(_) => &[socks5::METHOD_NO_AUTH, socks5::METHOD_USER_PASS],
        None => &[socks5::METHOD_NO_AUTH],
    };
    server
        .write_all(&socks5::encode_greeting(methods))
        .await
        .context("writing the greeting")?;
    let mut method = [0u8; 2];
    server
        .read_exact(&mut method)
        .await
        .context("reading the answer to the greeting")?;
    match socks5::parse_method(&method) {
        Ok(socks5::METHOD_NO_AUTH) => {}
        Ok(socks5::METHOD_USER_PASS) if login.is_some() => {
            server
                .write_all(login.as_deref().unwrap_or_default())
                .await
                .context("writing the user name and password")?;
            let mut status = [0u8; 2];
            server
                .read_exact(&mut status)
                .await
                .context("reading the answer to the user name and password")?;
            match socks5::parse_auth_status(&status) {
                Ok(true) => {}
                Ok(false) => bail!("it refused the user name and password"),
                Err(_) => bail!("its answer to the user name and password is not SOCKS5"),
            }
        }
        Ok(socks5::METHOD_NONE_ACCEPTABLE) if login.is_some() => {
            bail!("it accepts neither no authentication nor a user name and password")
        }
        Ok(socks5::METHOD_NONE_ACCEPTABLE) => bail!(
            "it wants authentication: give the upstream `auth = {{ user = \"...\", pass_env = \"...\" }}`"
        ),
        Ok(m) => bail!("it chose an authentication method that was not offered ({m:#04x})"),
        Err(_) => bail!("it does not speak SOCKS5"),
    }
    server
        .write_all(&request)
        .await
        .context("writing the request")?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 512];
    loop {
        match socks5::parse_reply(&buf) {
            Ok(head) if head.code == 0 => return Ok(Ok(buf.split_off(head.len))),
            Ok(head) => return Ok(Err(head.code)),
            Err(socks5::Error::Incomplete { .. }) if buf.len() < UPSTREAM_REPLY_MAX => {}
            Err(_) => bail!("its reply is not a SOCKS5 reply"),
        }
        let n = server.read(&mut chunk).await.context("reading the reply")?;
        if n == 0 {
            bail!("it closed the connection before its reply");
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}
