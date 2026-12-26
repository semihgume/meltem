//! The relay after the decision window. It copies both ways like
//! `tokio::io::copy_bidirectional`, and also:
//!
//! - counts what passed, also when the relay ends with an error;
//! - ends a connection whose client has closed once the server stays
//!   silent for `half_closed`, and any connection silent both ways for
//!   `idle` (a black-holed server would otherwise hold it forever);
//! - notices a TLS stream from the server that stopped inside a record:
//!   the `volume_freeze` candidate (otomatik-motor.md). It is only a
//!   signal: the connection is not touched;
//! - tells whether the connection works, or froze after the handshake
//!   ([`Report::works`], [`Report::stall`]), with one call each
//!   ([`Hooks`]) as soon as it shows, while the connection goes on;
//! - tells which socket failed when it ends with an I/O error.

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use meltem_exec_socket::tcp_info;
use meltem_proto::tls::parse_client_hello;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{Instant, Interval, MissedTickBehavior, interval};

/// When the relay gives up on a quiet connection, and what counts as a
/// freeze, a stall and a working connection. `idle` is
/// `limits.idle_timeout`, `stall` is `engine.no_response_timeout`; the
/// others are fixed starting values.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Nothing either way (`idle_timeout`).
    pub idle: Duration,
    /// The client has closed its side, the server sends nothing.
    pub half_closed: Duration,
    /// The server's TLS stream stopped inside a record this long ago.
    pub freeze: Duration,
    /// This long without an acknowledgement of what the client sent, and
    /// without a byte from the server ([`Report::stall`]).
    pub stall: Duration,
    /// Server bytes of a working connection ([`Report::works`]).
    pub works_at: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            idle: Duration::from_secs(300),
            half_closed: Duration::from_secs(30),
            freeze: Duration::from_secs(10),
            stall: Duration::from_secs(4),
            works_at: 4096,
        }
    }
}

/// How the relay ended.
#[derive(Debug)]
pub enum End {
    /// Both sides closed.
    Closed,
    /// A read or write failed, on the socket of this side (`None`: the
    /// copy itself failed, not a socket).
    Error(io::Error, Option<Side>),
    /// Nothing either way for `idle`.
    Idle(Duration),
    /// The client closed, the server sent nothing for `half_closed`.
    HalfClosed(Duration),
}

/// One of the two sockets of a relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// The client's (a browser's) connection to meltem.
    Client,
    /// meltem's connection to the server.
    Server,
}

impl Side {
    /// `client` or `server`, as the result line and the outcome log write it.
    pub fn name(self) -> &'static str {
        match self {
            Side::Client => "client",
            Side::Server => "server",
        }
    }
}

/// Calls the relay makes, each at most once.
pub struct Hooks<'a> {
    /// The connection works ([`Report::works`]): made at once if `already`
    /// shows it, else mostly on the read that does, before those bytes go
    /// to the client. It can follow `stalled`, when a frozen connection
    /// comes back.
    pub works: Box<dyn FnOnce() + Send + 'a>,
    /// The connection froze ([`Report::stall`]).
    pub stalled: Box<dyn FnOnce() + Send + 'a>,
}

#[derive(Debug)]
pub struct Report {
    /// Bytes from the client to the server.
    pub up: u64,
    /// Bytes from the server to the client, `already` included.
    pub down: u64,
    pub end: End,
    /// The server bytes so far, if its TLS stream stopped inside a record
    /// at least `freeze` before the end. Not while the client took nothing
    /// (a paused download): the server is not read then.
    pub freeze: Option<u64>,
    /// The connection works: `works_at` bytes came from the server and, for
    /// TLS, the server acknowledged what the client sent after the
    /// handshake (its first application-data record). The bytes alone do
    /// not show it: a certificate chain can be longer, and a censor may let
    /// the handshake pass and then drop what the client sends.
    pub works: bool,
    /// The server bytes so far, when the connection froze before it
    /// worked: a TLS server that had sent something acknowledged nothing of
    /// the client's for `stall`, and sent nothing.
    pub stall: Option<u64>,
    /// The TLS server answered, and the client never sent application data:
    /// the handshake broke, or the client left before its end.
    pub unfinished: bool,
    /// The handshake broke: unfinished, and one side sent an alert. The
    /// server may have read another ClientHello than the client sent (a
    /// `fake` it took for real), or the client refused the certificate.
    pub broken: bool,
}

/// Relay until both sides close, an error, or a limit. `already` is what
/// the server sent before (the answer of the decision window), already
/// written to the client. `tls`: both sides speak TLS records, and this is
/// what the client sent before (its ClientHello, and what came with it).
pub async fn relay(
    client: &mut TcpStream,
    server: &mut TcpStream,
    already: &[u8],
    tls: Option<&[u8]>,
    limits: &Limits,
    hooks: Option<Hooks<'_>>,
) -> Report {
    let start = Instant::now();
    let up = Flow::default();
    let down = Flow::default();
    let sent = tls.map(Records::after);
    let tls = tls.is_some();
    let mut records = tls.then(Records::default);
    if let Some(r) = &mut records {
        r.feed(already);
        down.inside.store(r.inside(), Relaxed);
    }
    let before = already.len() as u64;
    let mut progress = Progress::new(&up, &down, before, tls, limits, start, hooks);
    progress.check(server);
    let end = {
        let mut c = Watched {
            io: client,
            flow: &up,
            from: &down,
            start,
            records: sent,
            progress: None,
        };
        let mut s = Watched {
            io: server,
            flow: &down,
            from: &up,
            start,
            records,
            progress: Some(progress),
        };
        tokio::select! {
            r = tokio::io::copy_bidirectional(&mut c, &mut s) => match r {
                Ok(_) => End::Closed,
                // The copy stops at the first failure: one side at most.
                Err(e) => End::Error(e, if up.failed.load(Relaxed) {
                    Some(Side::Client)
                } else if down.failed.load(Relaxed) {
                    Some(Side::Server)
                } else {
                    None
                }),
            },
            end = watch(&up, &down, start, limits) => end,
        }
    };
    let quiet = down.quiet(start);
    let unfinished = tls && before + down.bytes.load(Relaxed) > 0 && !up.data.load(Relaxed);
    Report {
        up: up.bytes.load(Relaxed),
        down: already.len() as u64 + down.bytes.load(Relaxed),
        freeze: (down.inside.load(Relaxed) && !down.held.load(Relaxed) && quiet >= limits.freeze)
            .then(|| already.len() as u64 + down.bytes.load(Relaxed)),
        works: down.works.load(Relaxed),
        stall: Some(down.stall.load(Relaxed)).filter(|n| *n > 0),
        unfinished,
        broken: unfinished && (up.alert.load(Relaxed) || down.alert.load(Relaxed)),
        end,
    }
}

/// What one direction's reads have shown, for the watchdog, and whether
/// the socket they come from failed.
#[derive(Debug, Default)]
struct Flow {
    bytes: AtomicU64,
    /// Milliseconds from the start of the relay to the last byte.
    last: AtomicU64,
    eof: AtomicBool,
    /// The stream stands inside a TLS record.
    inside: AtomicBool,
    /// The other side does not take what this side sent: nothing more is
    /// read here until it does, so this side's silence is no sign.
    held: AtomicBool,
    /// A read or write on this socket failed.
    failed: AtomicBool,
    /// A TLS application-data record has started: what a client sends once
    /// its side of the handshake is done (in TLS 1.3 its `Finished` too).
    data: AtomicBool,
    /// [`Records::alert`].
    alert: AtomicBool,
    /// [`Report::works`] and [`Report::stall`] (0: none), on the server's
    /// flow.
    works: AtomicBool,
    stall: AtomicU64,
}

impl Flow {
    /// How long ago the last byte came.
    fn quiet(&self, start: Instant) -> Duration {
        start
            .elapsed()
            .saturating_sub(Duration::from_millis(self.last.load(Relaxed)))
    }

    /// Something happened now.
    fn touch(&self, start: Instant) {
        let ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last.store(ms, Relaxed);
    }
}

/// End the relay on a limit. Checked once a second.
async fn watch(up: &Flow, down: &Flow, start: Instant, limits: &Limits) -> End {
    let mut tick = interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let server = down.quiet(start);
        if up.quiet(start).min(server) >= limits.idle {
            return End::Idle(limits.idle);
        }
        if up.eof.load(Relaxed) && server >= limits.half_closed {
            return End::HalfClosed(limits.half_closed);
        }
    }
}

/// Whether the connection works or froze, followed from the reads of the
/// server's socket and once a second. The kernel tells what the server has
/// acknowledged.
struct Progress<'a> {
    client: &'a Flow,
    server: &'a Flow,
    /// Server bytes from before the relay.
    before: u64,
    tls: bool,
    works_at: u64,
    stall: Duration,
    start: Instant,
    hooks: Option<Hooks<'a>>,
    tick: Interval,
    /// The bytes acknowledged at the last change, and when that was (or
    /// when nothing was outstanding last).
    acked: (u64, Instant),
}

impl<'a> Progress<'a> {
    fn new(
        client: &'a Flow,
        server: &'a Flow,
        before: u64,
        tls: bool,
        limits: &Limits,
        start: Instant,
        hooks: Option<Hooks<'a>>,
    ) -> Self {
        let mut tick = interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        Progress {
            client,
            server,
            before,
            tls,
            works_at: limits.works_at,
            stall: limits.stall,
            start,
            hooks,
            tick,
            acked: (0, start),
        }
    }

    fn bytes(&self) -> u64 {
        self.before + self.server.bytes.load(Relaxed)
    }

    /// Look whether the connection works by now; `true` once it does.
    fn check(&mut self, io: &TcpStream) -> bool {
        let works = self.bytes() >= self.works_at
            && (!self.tls
                || (self.client.data.load(Relaxed)
                    && tcp_info(io).is_ok_and(|i| i.unacked == 0 && i.notsent_bytes == 0)));
        if works {
            self.server.works.store(true, Relaxed);
            if let Some(h) = self.hooks.take() {
                (h.works)();
            }
        }
        works
    }

    /// Once a second: [`Progress::check`], then look for a stall.
    fn poll(&mut self, io: &TcpStream, cx: &mut Context<'_>) -> bool {
        while self.tick.poll_tick(cx).is_ready() {
            if self.check(io) {
                return true;
            }
            let Ok(info) = tcp_info(io) else { continue };
            let now = Instant::now();
            if info.unacked == 0 || info.bytes_acked != self.acked.0 {
                self.acked = (info.bytes_acked, now);
            } else if self.tls
                && self.bytes() > 0
                && self.server.stall.load(Relaxed) == 0
                && now - self.acked.1 >= self.stall
                && self.server.quiet(self.start) >= self.stall
            {
                self.server.stall.store(self.bytes(), Relaxed);
                if let Some(h) = &mut self.hooks {
                    std::mem::replace(&mut h.stalled, Box::new(|| {}))();
                }
            }
        }
        false
    }
}

/// A socket whose reads, and whether it failed, are recorded in `flow`.
struct Watched<'a> {
    io: &'a mut TcpStream,
    flow: &'a Flow,
    /// The other side's flow, which is written to this socket.
    from: &'a Flow,
    start: Instant,
    records: Option<Records>,
    /// On the server's socket, until the connection works.
    progress: Option<Progress<'a>>,
}

impl Watched<'_> {
    /// Note a failed read or write; an interrupted one is tried again.
    fn note<T>(&self, r: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if let Poll::Ready(Err(e)) = &r
            && e.kind() != io::ErrorKind::Interrupted
        {
            self.flow.failed.store(true, Relaxed);
        }
        r
    }

    /// Note whether this socket takes what comes from the other side.
    fn written(&self, r: Poll<io::Result<usize>>) -> Poll<io::Result<usize>> {
        if r.is_pending() {
            self.from.held.store(true, Relaxed);
        } else if self.from.held.swap(false, Relaxed) {
            // The other side is read again only from now on.
            self.from.touch(self.start);
        }
        self.note(r)
    }
}

impl AsyncRead for Watched<'_> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some(p) = &mut this.progress
            && p.poll(this.io, cx)
        {
            this.progress = None;
        }
        let before = buf.filled().len();
        let read = Pin::new(&mut *this.io).poll_read(cx, buf);
        ready!(this.note(read))?;
        let new = &buf.filled()[before..];
        if new.is_empty() {
            this.flow.eof.store(true, Relaxed);
        } else {
            let n = new.len() as u64;
            this.flow.bytes.fetch_add(n, Relaxed);
            this.flow.touch(this.start);
            if let Some(r) = &mut this.records {
                r.feed(new);
                this.flow.inside.store(r.inside(), Relaxed);
                this.flow.data.fetch_or(r.data, Relaxed);
                this.flow.alert.fetch_or(r.alert, Relaxed);
            }
            if let Some(p) = &mut this.progress
                && p.check(this.io)
            {
                this.progress = None;
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Watched<'_> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let r = Pin::new(&mut *this.io).poll_write(cx, buf);
        this.written(r)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let r = Pin::new(&mut *this.io).poll_flush(cx);
        this.note(r)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let r = Pin::new(&mut *this.io).poll_shutdown(cx);
        this.note(r)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let r = Pin::new(&mut *this.io).poll_write_vectored(cx, bufs);
        this.written(r)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }
}

/// Where a stream of TLS records stands: inside a record or between two.
#[derive(Debug, Default)]
struct Records {
    header: [u8; 5],
    /// Header bytes of the next record seen so far.
    have: usize,
    /// Body bytes of the current record still to come.
    body: usize,
    /// The client offered early data: records of type 23 can come before
    /// its handshake ends, which its `Finished` shows then.
    early: bool,
    /// An application-data record (type 23) of an ended handshake has
    /// started: one too long for an alert.
    data: bool,
    /// Before that an alert has: a plain one (type 21, two bytes), or a
    /// record of type 23 of at most [`SEALED_ALERT`] bytes. A longer record
    /// of type 21 is an alert that TLS 1.2 encrypts, which it does only
    /// after the handshake: a normal end.
    alert: bool,
}

/// The length of an encrypted TLS 1.3 alert: two bytes, the content type
/// and the 16 bytes of the tag. It goes out as application data (type 23),
/// and most clients (Firefox, Chromium, GnuTLS, rustls; not OpenSSL) seal
/// the alert of a broken handshake that way (measured, 2026-12-22). A
/// `Finished`, the first such record of a client whose handshake ended well,
/// has 53 bytes or more.
const SEALED_ALERT: usize = 19;

/// The lengths of an encrypted TLS 1.3 `Finished`: the header (4), a hash
/// (SHA-256 or SHA-384), the content type and the tag.
const FINISHED: [usize; 2] = [4 + 32 + 17, 4 + 48 + 17];

impl Records {
    /// The client's records after its first data, `first`.
    fn after(first: &[u8]) -> Self {
        let mut this = Records {
            early: parse_client_hello(first).is_ok_and(|h| h.early_data),
            ..Records::default()
        };
        this.feed(first);
        this
    }

    fn feed(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.body > 0 {
                let k = self.body.min(data.len());
                self.body -= k;
                data = &data[k..];
                continue;
            }
            let k = (5 - self.have).min(data.len());
            self.header[self.have..self.have + k].copy_from_slice(&data[..k]);
            self.have += k;
            data = &data[k..];
            if self.have == 5 {
                self.body = usize::from(u16::from_be_bytes([self.header[3], self.header[4]]));
                self.have = 0;
                match self.header[0] {
                    23 if self.body <= SEALED_ALERT => self.alert |= !self.data,
                    23 => self.data |= !self.early || FINISHED.contains(&self.body),
                    21 if self.body == 2 => self.alert |= !self.data,
                    _ => {}
                }
            }
        }
    }

    fn inside(&self) -> bool {
        self.have > 0 || self.body > 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn records_are_followed_across_reads() {
        let mut r = Records::default();
        assert!(!r.inside());
        // A 5-byte record and the first 2 bytes of the next header.
        r.feed(&[23, 3, 3, 0, 5, 1, 2, 3, 4, 5, 23, 3]);
        assert!(r.inside());
        r.feed(&[3, 0, 2]);
        assert!(r.inside());
        r.feed(&[9]);
        assert!(r.inside());
        r.feed(&[9]);
        assert!(!r.inside());
        // An empty record ends where its header does.
        r.feed(&[23, 3, 3, 0, 0]);
        assert!(!r.inside());
    }

    /// Two connected loopback sockets.
    async fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (b, _) = l.accept().await.unwrap();
        (a, b)
    }

    #[tokio::test]
    async fn bytes_are_counted_both_ways() {
        let (mut app, mut client) = pair().await;
        let (mut server, mut far) = pair().await;
        let far_end = tokio::spawn(async move {
            let mut got = Vec::new();
            far.read_to_end(&mut got).await.unwrap();
            far.write_all(b"answer").await.unwrap();
            got
        });
        app.write_all(b"request").await.unwrap();
        app.shutdown().await.unwrap();
        let r = relay(
            &mut client,
            &mut server,
            b"first",
            None,
            &Limits::default(),
            None,
        )
        .await;
        assert!(matches!(r.end, End::Closed), "{:?}", r.end);
        assert_eq!((r.up, r.down), (7, 11));
        assert_eq!(far_end.await.unwrap(), b"request");
        let mut back = Vec::new();
        app.read_to_end(&mut back).await.unwrap();
        assert_eq!(back, b"answer");
    }

    /// A client that stops reading (a paused video) stops the server too,
    /// mostly inside a record: that is no freeze, also not when the client
    /// then goes away or reads on.
    #[tokio::test(start_paused = true)]
    async fn a_client_that_does_not_read_is_no_freeze() {
        for reads_on in [false, true] {
            let (mut app, mut client) = pair().await;
            let (mut server, mut far) = pair().await;
            // Records of 16 KiB, more than the sockets hold.
            let sender = tokio::spawn(async move {
                let mut record = vec![7u8; 5 + 0x4000];
                record[..5].copy_from_slice(&[23, 3, 3, 0x40, 0]);
                for _ in 0..2048 {
                    if far.write_all(&record).await.is_err() {
                        break;
                    }
                }
                far
            });
            let viewer = tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(20)).await;
                if reads_on {
                    let mut some = vec![0u8; 100_000];
                    app.read_exact(&mut some).await.unwrap();
                }
            });
            let r = relay(
                &mut client,
                &mut server,
                &[],
                Some(b""),
                &Limits::default(),
                None,
            )
            .await;
            viewer.await.unwrap();
            sender.abort();
            assert!(r.down > 100_000, "{r:?}");
            assert_eq!(r.freeze, None, "reads_on={reads_on}: {r:?}");
        }
    }

    /// The client is gone and the server is a black hole that stopped
    /// inside a TLS record: the relay ends and reports the freeze.
    #[tokio::test(start_paused = true)]
    async fn a_silent_server_after_the_client_closed_ends_the_relay() {
        let (mut app, mut client) = pair().await;
        let (mut server, _far) = pair().await;
        app.shutdown().await.unwrap();
        let header_only = [23, 3, 3, 0x40, 0];
        let r = relay(
            &mut client,
            &mut server,
            &header_only,
            Some(b""),
            &Limits::default(),
            None,
        )
        .await;
        assert!(matches!(r.end, End::HalfClosed(_)), "{:?}", r.end);
        assert_eq!(r.freeze, Some(5));
        // Between two records: no freeze.
        let (mut app, mut client) = pair().await;
        let (mut server, _far) = pair().await;
        app.shutdown().await.unwrap();
        let whole = [23, 3, 3, 0, 1, 7];
        let r = relay(
            &mut client,
            &mut server,
            &whole,
            Some(b""),
            &Limits::default(),
            None,
        )
        .await;
        assert!(matches!(r.end, End::HalfClosed(_)), "{:?}", r.end);
        assert_eq!(r.freeze, None);
    }

    /// The shortest idle limit the config allows equals the freeze wait:
    /// a server frozen inside a record is still reported.
    #[tokio::test(start_paused = true)]
    async fn the_shortest_idle_limit_still_reports_a_freeze() {
        let (_app, mut client) = pair().await;
        let (mut server, _far) = pair().await;
        let limits = Limits {
            idle: Duration::from_secs(10),
            ..Limits::default()
        };
        assert_eq!(limits.idle, limits.freeze);
        let header_only = [23, 3, 3, 0x40, 0];
        let r = relay(
            &mut client,
            &mut server,
            &header_only,
            Some(b""),
            &limits,
            None,
        )
        .await;
        assert!(matches!(r.end, End::Idle(_)), "{:?}", r.end);
        assert_eq!(r.freeze, Some(5));
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_silent_both_ways_ends_after_the_idle_limit() {
        let (_app, mut client) = pair().await;
        let (mut server, _far) = pair().await;
        let limits = Limits::default();
        let r = relay(&mut client, &mut server, b"", None, &limits, None).await;
        assert!(matches!(r.end, End::Idle(_)), "{:?}", r.end);
    }

    /// Hooks that count their calls: works, stalled.
    fn counting(calls: &[AtomicU64; 2]) -> Hooks<'_> {
        Hooks {
            works: Box::new(|| {
                calls[0].fetch_add(1, Relaxed);
            }),
            stalled: Box::new(|| {
                calls[1].fetch_add(1, Relaxed);
            }),
        }
    }

    fn counted(calls: &[AtomicU64; 2]) -> (u64, u64) {
        (calls[0].load(Relaxed), calls[1].load(Relaxed))
    }

    /// Without TLS the bytes tell: `already` (5 bytes) and 12 from the
    /// server reach a mark up to 17, once, and not one past it.
    #[tokio::test]
    async fn a_connection_works_once_the_server_bytes_reach_the_mark() {
        for (at, want) in [(3, 1), (11, 1), (17, 1), (18, 0)] {
            let (mut app, mut client) = pair().await;
            let (mut server, mut far) = pair().await;
            let far_end = tokio::spawn(async move {
                far.write_all(b"answer").await.unwrap();
                far.write_all(b"second").await.unwrap();
                let mut got = Vec::new();
                far.read_to_end(&mut got).await.unwrap();
            });
            app.shutdown().await.unwrap();
            let calls = Default::default();
            let limits = Limits {
                works_at: at,
                ..Limits::default()
            };
            let hooks = Some(counting(&calls));
            let r = relay(&mut client, &mut server, b"first", None, &limits, hooks).await;
            assert!(matches!(r.end, End::Closed), "{:?}", r.end);
            assert_eq!(r.down, 17);
            assert_eq!((r.works, r.stall), (want == 1, None), "mark {at}");
            assert_eq!(counted(&calls), (want, 0), "mark {at}");
            far_end.await.unwrap();
        }
    }

    /// A first answer that reaches the mark: the call comes before the
    /// relay reads anything (here the server never sends more).
    #[tokio::test(start_paused = true)]
    async fn a_mark_the_first_answer_reaches_is_called_at_once() {
        let (mut app, mut client) = pair().await;
        let (mut server, _far) = pair().await;
        app.shutdown().await.unwrap();
        let calls = Default::default();
        let limits = Limits {
            works_at: 5,
            ..Limits::default()
        };
        let hooks = Some(counting(&calls));
        let r = relay(&mut client, &mut server, b"first", None, &limits, hooks).await;
        assert!(matches!(r.end, End::HalfClosed(_)), "{:?}", r.end);
        assert_eq!(counted(&calls), (1, 0));
    }

    /// A TLS record of `n` bytes in all, of type `t`.
    /// An alert is told from data also when it is encrypted, and whatever
    /// pieces it comes in; one after data (a normal end) is none.
    #[test]
    fn alerts_are_told_from_data() {
        let seen = |list: &[(u8, usize)]| {
            let bytes: Vec<u8> = list.iter().flat_map(|&(t, n)| record(t, 5 + n)).collect();
            let mut whole = Records::default();
            whole.feed(&bytes);
            let mut pieces = Records::default();
            bytes.iter().for_each(|b| pieces.feed(&[*b]));
            assert_eq!((whole.data, whole.alert), (pieces.data, pieces.alert));
            (whole.data, whole.alert)
        };
        // As measured with clients whose handshake broke, and one that ended.
        assert_eq!(seen(&[(21, 2)]), (false, true), "OpenSSL");
        assert_eq!(
            seen(&[(20, 1), (23, 19)]),
            (false, true),
            "Chromium, GnuTLS"
        );
        assert_eq!(seen(&[(23, 19)]), (false, true), "Firefox");
        assert_eq!(
            seen(&[(22, 70), (20, 1), (22, 40)]),
            (false, false),
            "TLS 1.2"
        );
        assert_eq!(seen(&[(20, 1), (23, 53), (23, 19)]), (true, false));
        assert_eq!(seen(&[(20, 1), (23, 69), (23, 102)]), (true, false));
        // TLS 1.2: the server refuses the client's `Finished` before it
        // encrypts itself; an encrypted alert is the end of a handshake that
        // went well.
        assert_eq!(seen(&[(22, 90), (22, 900), (21, 2)]), (false, true));
        assert_eq!(
            seen(&[(22, 70), (20, 1), (22, 40), (21, 26)]),
            (false, false),
            "a connection opened in advance and not used"
        );
    }

    /// Early data is application data of a handshake that has not ended.
    #[test]
    fn early_data_is_not_the_end_of_a_handshake() {
        // TLS 1.2 fields, one cipher suite, one extension.
        let hello = |ext: u8| {
            let body = [
                &[3, 3][..],
                &[7; 32],
                &[0, 0, 2, 0x13, 1, 1, 0, 0, 4, 0, ext, 0, 0],
            ]
            .concat();
            let n = u8::try_from(body.len()).unwrap();
            [&[22, 3, 1, 0, n + 4, 1, 0, 0, n][..], &body].concat()
        };
        let seen = |ext: u8, list: &[(u8, usize)]| {
            let rest: Vec<u8> = list.iter().flat_map(|&(t, n)| record(t, 5 + n)).collect();
            let whole = [&hello(ext)[..], &rest].concat();
            // What comes with the hello may end inside a record.
            let mut all = Vec::new();
            for cut in [
                hello(ext).len(),
                hello(ext).len() + 3,
                whole.len() - 1,
                whole.len(),
            ] {
                let mut r = Records::after(&whole[..cut]);
                r.feed(&whole[cut..]);
                all.push((r.data, r.alert, r.inside()));
            }
            assert!(all.iter().all(|a| *a == all[0]), "{all:?}");
            assert!(!all[0].2);
            (all[0].0, all[0].1)
        };
        const EARLY: u8 = 42;
        let early = [(20, 1), (23, 300)];
        assert_eq!(seen(EARLY, &early), (false, false));
        assert_eq!(
            seen(EARLY, &[&early[..], &[(23, 19)]].concat()),
            (false, true)
        );
        assert_eq!(
            seen(EARLY, &[&early[..], &[(21, 2)]].concat()),
            (false, true)
        );
        // Taken by the server (the end of early data first), and not taken.
        assert_eq!(
            seen(EARLY, &[&early[..], &[(23, 21), (23, 53)]].concat()),
            (true, false)
        );
        assert_eq!(
            seen(EARLY, &[&early[..], &[(23, 69), (23, 19)]].concat()),
            (true, false)
        );
        // Without the offer the first long record shows the end.
        assert_eq!(seen(43, &early), (true, false));
    }

    fn record(t: u8, n: usize) -> Vec<u8> {
        let body = u16::try_from(n - 5).unwrap().to_be_bytes();
        let mut r = vec![t, 3, 3, body[0], body[1]];
        r.resize(n, 7);
        r
    }

    /// Limits for the TLS tests, in real time: the kernel's
    /// acknowledgements do not follow tokio's paused clock.
    fn quick() -> Limits {
        Limits {
            half_closed: Duration::from_secs(3),
            stall: Duration::from_millis(900),
            ..Limits::default()
        }
    }

    /// The server's side of the handshake alone can pass the mark: a TLS
    /// connection works only once the server has what the client sent
    /// after it.
    #[tokio::test]
    async fn a_long_handshake_alone_is_no_working_connection() {
        let answer = record(22, 6000);
        for (data, want) in [(None, false), (Some(22), false), (Some(23), true)] {
            let (mut app, mut client) = pair().await;
            let (mut server, mut far) = pair().await;
            let far_end = tokio::spawn(async move {
                if data.is_some() {
                    let mut got = [0; 50];
                    far.read_exact(&mut got).await.unwrap();
                }
                far.write_all(&record(23, 40)).await.unwrap();
                let mut rest = Vec::new();
                far.read_to_end(&mut rest).await.unwrap();
            });
            if let Some(t) = data {
                app.write_all(&record(t, 50)).await.unwrap();
            }
            let mut got = [0; 40];
            let calls = Default::default();
            let app_end = async {
                app.read_exact(&mut got).await.unwrap();
                app.shutdown().await.unwrap();
            };
            let (limits, hooks) = (quick(), Some(counting(&calls)));
            let (r, ()) = tokio::join!(
                relay(&mut client, &mut server, &answer, Some(b""), &limits, hooks),
                app_end
            );
            assert!(matches!(r.end, End::Closed), "{:?}", r.end);
            assert_eq!((r.works, r.stall), (want, None), "{data:?}");
            assert_eq!(r.unfinished, data != Some(23), "{data:?}");
            assert!(!r.broken, "{data:?}: no alert");
            assert_eq!(counted(&calls), (u64::from(want), 0), "{data:?}");
            far_end.await.unwrap();
        }
    }

    /// The far side's kernel drops what the client sends after the
    /// handshake, as a censor does that lets the handshake pass: `far` gets
    /// an MD5 key, and `server` signs nothing.
    fn deaf(far: &TcpStream) {
        meltem_exec_socket::set_md5(far.as_fd(), far.peer_addr().unwrap(), b"key").unwrap();
    }

    #[tokio::test]
    async fn a_connection_that_freezes_after_the_handshake_is_told() {
        let answer = record(22, 6000);
        let (mut app, mut client) = pair().await;
        let (mut server, far) = pair().await;
        deaf(&far);
        app.write_all(&record(23, 50)).await.unwrap();
        app.shutdown().await.unwrap();
        let calls = Default::default();
        let (limits, hooks) = (quick(), Some(counting(&calls)));
        let r = relay(&mut client, &mut server, &answer, Some(b""), &limits, hooks).await;
        assert!(matches!(r.end, End::HalfClosed(_)), "{:?}", r.end);
        assert_eq!((r.works, r.stall), (false, Some(6000)));
        assert_eq!(counted(&calls), (0, 1));
        // Not for a server that had sent nothing (that is no response), and
        // not without TLS.
        let quiet = async |answer: &[u8], tls: Option<&[u8]>| {
            let (mut app, mut client) = pair().await;
            let (mut server, far) = pair().await;
            deaf(&far);
            app.write_all(&record(23, 50)).await.unwrap();
            app.shutdown().await.unwrap();
            let r = relay(&mut client, &mut server, answer, tls, &quick(), None).await;
            assert_eq!((r.works, r.stall), (false, None), "tls={tls:?}");
        };
        tokio::join!(quiet(b"", Some(b"")), quiet(b"HTTP/1.1 200 OK", None));
    }

    /// A slow server is not a frozen connection: its kernel acknowledges
    /// the request at once.
    #[tokio::test]
    async fn a_slow_server_is_no_stall() {
        let answer = record(22, 6000);
        let (mut app, mut client) = pair().await;
        let (mut server, mut far) = pair().await;
        app.write_all(&record(23, 50)).await.unwrap();
        let far_end = async {
            tokio::time::sleep(Duration::from_millis(3500)).await;
            far.write_all(&record(23, 40)).await.unwrap();
            far.shutdown().await.unwrap();
        };
        let app_end = async {
            let mut rest = Vec::new();
            app.read_to_end(&mut rest).await.unwrap();
            app.shutdown().await.unwrap();
        };
        let calls = Default::default();
        let (limits, hooks) = (quick(), Some(counting(&calls)));
        let (r, (), ()) = tokio::join!(
            relay(&mut client, &mut server, &answer, Some(b""), &limits, hooks),
            far_end,
            app_end
        );
        assert_eq!((r.works, r.stall), (true, None));
        assert_eq!(counted(&calls), (1, 0));
    }

    /// A frozen connection that comes back is one that works.
    #[tokio::test]
    async fn a_stall_that_ends_is_followed_by_success() {
        let answer = record(22, 6000);
        let (mut app, mut client) = pair().await;
        let (mut server, mut far) = pair().await;
        deaf(&far);
        app.write_all(&record(23, 50)).await.unwrap();
        let far_end = async {
            tokio::time::sleep(Duration::from_millis(3200)).await;
            meltem_exec_socket::set_md5(far.as_fd(), far.peer_addr().unwrap(), b"").unwrap();
            let mut got = [0; 50];
            far.read_exact(&mut got).await.unwrap();
            far.write_all(&record(23, 40)).await.unwrap();
            far.shutdown().await.unwrap();
        };
        let app_end = async {
            let mut rest = Vec::new();
            app.read_to_end(&mut rest).await.unwrap();
            app.shutdown().await.unwrap();
        };
        let calls = Default::default();
        let (limits, hooks) = (quick(), Some(counting(&calls)));
        let (r, (), ()) = tokio::join!(
            relay(&mut client, &mut server, &answer, Some(b""), &limits, hooks),
            far_end,
            app_end
        );
        assert_eq!((r.works, r.stall), (true, Some(6000)));
        assert_eq!(counted(&calls), (1, 1));
    }

    /// A reset on one socket: the relay ends with an error on that side.
    #[tokio::test]
    async fn an_error_names_the_socket_that_failed() {
        let limits = Limits::default();
        let (app, mut client) = pair().await;
        let (mut server, _far) = pair().await;
        app.set_zero_linger().unwrap();
        drop(app);
        let r = relay(&mut client, &mut server, b"", None, &limits, None).await;
        assert!(
            matches!(r.end, End::Error(_, Some(Side::Client))),
            "{:?}",
            r.end
        );

        let (_app, mut client) = pair().await;
        let (mut server, far) = pair().await;
        far.set_zero_linger().unwrap();
        drop(far);
        let r = relay(&mut client, &mut server, b"", None, &limits, None).await;
        assert!(
            matches!(r.end, End::Error(_, Some(Side::Server))),
            "{:?}",
            r.end
        );
        assert_eq!(
            (Side::Client.name(), Side::Server.name()),
            ("client", "server")
        );
    }
}
