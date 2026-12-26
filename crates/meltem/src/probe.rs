//! Sending a first message with a strategy and reading how the path and
//! the server answer. Shared by the proxy's engine and by `meltem diagnose`
//! and `meltem search`, so all of them tell a reset, a silent drop or an
//! alert the same way.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow};
use meltem_config::SocketOptions;
use meltem_engine::{BlockSigns, Event, Look, Proto};
use meltem_exec_socket::{ExecConfig, ExecError, ExecReport, Socket as _, TokioSocket, execute};
use meltem_strategy::Plan;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout, timeout_at};
use tracing::debug;

/// How sending a plan ended.
#[derive(Debug)]
pub enum Sent {
    /// Every part left the socket.
    Done(ExecReport),
    /// The path ended the attempt while sending: a reset, or bytes that
    /// never leave the socket.
    Cut(Event),
}

/// Send `plan` on `server`. `Err` is a fault of meltem or of this machine
/// (a failing socket option, an invalid plan), not of the path.
pub async fn send(server: &TcpStream, plan: &Plan) -> Result<Sent> {
    match execute(&TokioSocket::new(server), plan, &ExecConfig::default()).await {
        Ok(report) => Ok(Sent::Done(report)),
        // A reset (or a broken pipe after one) while the plan is sent: a
        // censor that injects on the first segment.
        Err(ExecError::Io(e)) if is_reset(&e) => {
            debug!(error = %e, "send failed");
            Ok(Sent::Cut(Event::RstBeforeData))
        }
        // The bytes do not leave the socket: nothing gets through.
        Err(ExecError::WaitSentTimeout { .. } | ExecError::FakeNotOut { .. }) => {
            Ok(Sent::Cut(Event::NoResponse))
        }
        Err(e) => Err(anyhow!(e).context("executing the plan")),
    }
}

/// Set what the profile sets on its connections. The segments of a strategy
/// that has a TTL of its own return to this one.
pub fn apply(options: &SocketOptions, server: &TcpStream) -> Result<()> {
    if let Some(ttl) = options.ttl {
        TokioSocket::new(server)
            .set_ttl(ttl)
            .context("default_ttl")?;
    }
    if let Some(timeout) = options.user_timeout {
        meltem_exec_socket::set_user_timeout(server, timeout).context("tcp_user_timeout")?;
    }
    Ok(())
}

/// An error that means the peer (or a censor) reset the connection.
pub fn is_reset(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::NotConnected
    )
}

/// The server's first bytes within `wait` and what they are, or the event
/// that ended the wait with nothing. Read until the bytes tell (an alert
/// record whole, an HTTP status line up to its code).
pub async fn read_answer(server: &mut TcpStream, wait: Duration, proto: Proto) -> (Event, Vec<u8>) {
    let deadline = Instant::now() + wait;
    let mut buf = vec![0u8; 16 * 1024];
    let mut n = 0;
    loop {
        // After some bytes, a timeout, close or error ends the wait with
        // what has arrived.
        match timeout_at(deadline, server.read(&mut buf[n..])).await {
            Err(_) if n == 0 => return (Event::NoResponse, Vec::new()),
            Ok(Ok(0)) if n == 0 => return (Event::EarlyFin, Vec::new()),
            // Any error before the first byte: a reset, as far as the
            // decision is concerned.
            Ok(Err(_)) if n == 0 => return (Event::RstBeforeData, Vec::new()),
            Ok(Ok(k)) if k > 0 => {
                n += k;
                if let Some(event) = meltem_engine::answer(proto, &buf[..n]) {
                    buf.truncate(n);
                    return (event, buf);
                }
                continue;
            }
            Err(_) | Ok(Ok(_)) | Ok(Err(_)) => {}
        }
        // Cut short before the bytes told: forward what came.
        buf.truncate(n);
        return (Event::Answered, buf);
    }
}

/// How long the server may pause in the body of a plain HTTP answer before
/// the block marks are looked for in what has come.
pub const BODY_PAUSE: Duration = Duration::from_millis(200);

/// [`read_answer`] with the configured block signs. For a plain HTTP
/// answer with signs, the bytes are read until [`BlockSigns::look`]
/// decides: a 3xx until the end of its header block, any answer until the
/// end of its body (at most [`meltem_engine::BLOCK_WINDOW`] bytes looked at) or a pause of
/// [`BODY_PAUSE`] when there are marks. All within `wait`. Without signs,
/// or for TLS, exactly [`read_answer`].
pub async fn read_answer_signs(
    server: &mut TcpStream,
    wait: Duration,
    proto: Proto,
    signs: &BlockSigns,
) -> (Event, Vec<u8>) {
    if proto != Proto::Http || signs.is_empty() {
        return read_answer(server, wait, proto).await;
    }
    let deadline = Instant::now() + wait;
    let mut buf = vec![0u8; 16 * 1024];
    let mut n = 0;
    let mut body = false;
    loop {
        let until = if body {
            deadline.min(Instant::now() + BODY_PAUSE)
        } else {
            deadline
        };
        let ended = match timeout_at(until, server.read(&mut buf[n..])).await {
            Err(_) if n == 0 => return (Event::NoResponse, Vec::new()),
            Ok(Ok(0)) if n == 0 => return (Event::EarlyFin, Vec::new()),
            Ok(Err(_)) if n == 0 => return (Event::RstBeforeData, Vec::new()),
            // A close, a full buffer: decide on what came.
            Ok(Ok(k)) => {
                n += k;
                k == 0 || n == buf.len()
            }
            // A pause, the end of the wait, a reset after some bytes: the
            // same (the reset itself is not seen by the relay).
            Err(_) | Ok(Err(_)) => true,
        };
        match signs.look(&buf[..n], ended) {
            Look::Done(event) => {
                buf.truncate(n);
                return (event, buf);
            }
            Look::Body => body = true,
            Look::More => {}
        }
        if ended {
            // (`look` decides once nothing more is read.)
            buf.truncate(n);
            return (Event::Answered, buf);
        }
    }
}

/// The order the addresses of a name are tried in (RFC 8305, section 4):
/// the families take turns, the family of the first address first; within
/// a family the order given is kept.
pub fn interleave(ips: &[IpAddr]) -> Vec<IpAddr> {
    let Some(first) = ips.first() else {
        return Vec::new();
    };
    let (mut same, mut other): (Vec<IpAddr>, Vec<IpAddr>) =
        ips.iter().partition(|ip| ip.is_ipv4() == first.is_ipv4());
    same.reverse();
    other.reverse();
    let mut order = Vec::with_capacity(ips.len());
    while !same.is_empty() || !other.is_empty() {
        order.extend(same.pop());
        order.extend(other.pop());
    }
    order
}

/// Connect to one of the addresses (RFC 8305, "Happy Eyeballs"): they are
/// tried in the order of [`interleave`]; the next one starts beside the
/// others when `delay` passed since the last start, or at once when an
/// attempt failed. The first that connects wins and the others are
/// dropped. Each attempt gets at most `limit`. `failed` sees every address
/// that failed before one connected, with its error; the error returned is
/// that of the attempt that failed last. One address: a plain connect.
pub async fn connect_any(
    ips: &[IpAddr],
    port: u16,
    limit: Duration,
    delay: Duration,
    mut failed: impl FnMut(IpAddr, &io::Error),
) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "no address to connect to");
    let mut queue = interleave(ips).into_iter();
    // Dropped on return: the attempts still running end with it.
    let mut running = JoinSet::new();
    let start = |running: &mut JoinSet<(IpAddr, io::Result<TcpStream>)>, ip: IpAddr| {
        running.spawn(async move {
            let addr = SocketAddr::new(ip, port);
            let result = match timeout(limit, TcpStream::connect(addr)).await {
                Ok(r) => r,
                Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "connect timed out")),
            };
            (ip, result)
        });
    };
    loop {
        match queue.next() {
            Some(ip) => start(&mut running, ip),
            None if running.is_empty() => return Err(last),
            None => {}
        }
        // Until the next start: an attempt that ends, or the delay.
        tokio::select! {
            ended = running.join_next() => match ended {
                Some(Ok((_, Ok(stream)))) => return Ok(stream),
                Some(Ok((ip, Err(e)))) => {
                    failed(ip, &e);
                    last = e;
                }
                // A panic of the attempt's task.
                Some(Err(e)) => last = io::Error::other(e),
                None => {}
            },
            () = sleep(delay), if queue.len() > 0 => {}
        }
    }
}

/// A connect error that the path caused (`connect_error`): no answer, a
/// refusal, an unreachable host. Not "network unreachable", which is
/// mostly this machine's routing (an address family without a route).
pub fn is_path_error(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::ConnectionRefused | io::ErrorKind::HostUnreachable
    )
}

/// Make the coming close of an abandoned attempt's connection a reset (zero
/// linger). A plain close leaves the kernel retransmitting a ClientHello
/// that a censor dropped, and the censor can see it again later (in a test
/// it set off the censor's residual block during the next probe). Only for a
/// connection that nothing reached the client from: a reset discards data
/// still in flight.
pub fn abort(server: &TcpStream) {
    let _ = server.set_zero_linger();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn ips(list: &[&str]) -> Vec<IpAddr> {
        list.iter().map(|a| a.parse().unwrap()).collect()
    }

    #[tokio::test]
    async fn a_profile_sets_its_options_on_the_socket() {
        for listen in ["127.0.0.1:0", "[::1]:0"] {
            let l = tokio::net::TcpListener::bind(listen).await.unwrap();
            let s = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
            let before = TokioSocket::new(&s).ttl().unwrap();
            apply(&SocketOptions::default(), &s).unwrap();
            assert_eq!(TokioSocket::new(&s).ttl().unwrap(), before);
            let options = SocketOptions {
                ttl: Some(100),
                user_timeout: Some(Duration::from_secs(30)),
            };
            apply(&options, &s).unwrap();
            assert_eq!(TokioSocket::new(&s).ttl().unwrap(), 100, "{listen}");
            let set = socket2::SockRef::from(&s).tcp_user_timeout().unwrap();
            assert_eq!(set, Some(Duration::from_secs(30)), "{listen}");
        }
    }

    #[test]
    fn the_families_take_turns_starting_with_the_first() {
        assert_eq!(interleave(&[]), ips(&[]));
        assert_eq!(interleave(&ips(&["192.0.2.1"])), ips(&["192.0.2.1"]));
        assert_eq!(
            interleave(&ips(&[
                "2001:db8::1",
                "2001:db8::2",
                "192.0.2.1",
                "192.0.2.2",
                "192.0.2.3"
            ])),
            ips(&[
                "2001:db8::1",
                "192.0.2.1",
                "2001:db8::2",
                "192.0.2.2",
                "192.0.2.3"
            ])
        );
        // The resolver's first family stays first.
        assert_eq!(
            interleave(&ips(&["192.0.2.1", "192.0.2.2", "2001:db8::1"])),
            ips(&["192.0.2.1", "2001:db8::1", "192.0.2.2"])
        );
    }

    /// A port that listens on 127.0.0.2 only (the listener is returned to
    /// keep it open).
    fn second_loopback() -> (TcpListener, u16) {
        loop {
            let l = TcpListener::bind("127.0.0.2:0").unwrap();
            let port = l.local_addr().unwrap().port();
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
                return (l, port);
            }
        }
    }

    const LIMIT: Duration = Duration::from_secs(5);

    #[tokio::test]
    async fn a_refused_address_starts_the_next_one_at_once() {
        let (_l, port) = second_loopback();
        let mut failed = Vec::new();
        let started = Instant::now();
        // A delay that would fail the test if it were waited for.
        let stream = connect_any(
            &ips(&["127.0.0.1", "127.0.0.2"]),
            port,
            LIMIT,
            Duration::from_secs(4),
            |ip, e| failed.push((ip, e.kind())),
        )
        .await
        .unwrap();
        assert_eq!(stream.peer_addr().unwrap().ip(), ips(&["127.0.0.2"])[0]);
        assert_eq!(
            failed,
            [(ips(&["127.0.0.1"])[0], io::ErrorKind::ConnectionRefused)]
        );
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn the_first_address_wins_when_it_answers() {
        let (_l, port) = second_loopback();
        let mut failed = Vec::new();
        let stream = connect_any(
            &ips(&["127.0.0.2", "127.0.0.1"]),
            port,
            LIMIT,
            Duration::from_secs(4),
            |ip, _| failed.push(ip),
        )
        .await
        .unwrap();
        assert_eq!(stream.peer_addr().unwrap().ip(), ips(&["127.0.0.2"])[0]);
        // The second address was never tried.
        assert_eq!(failed, ips(&[]));
    }

    #[tokio::test]
    async fn every_address_failing_gives_the_last_error() {
        let (l, port) = second_loopback();
        drop(l);
        let mut failed = Vec::new();
        let e = connect_any(
            &ips(&["127.0.0.1", "127.0.0.2"]),
            port,
            LIMIT,
            Duration::from_secs(4),
            |ip, _| failed.push(ip),
        )
        .await
        .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::ConnectionRefused);
        assert_eq!(failed, ips(&["127.0.0.1", "127.0.0.2"]));
        let e = connect_any(&[], port, LIMIT, Duration::ZERO, |_, _| {})
            .await
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
    }
}
