//! The client of `meltem diagnose` and `meltem search`: the first message
//! (a TLS ClientHello made by rustls, or an HTTP request) goes out with a
//! strategy's plan, as the proxy sends a client's, and its answer is read
//! as the engine reads it at run time ([`probe`]). A whole fetch then goes
//! on like any client: the TLS handshake, `GET`, the response.
//! [`Client::exchange`] goes the same way with the caller's request and
//! keeps the response whole: the client of DNS over HTTPS and DNS over TLS
//! ([`Speak`]).
//! [`Client::handshake`] stops after a plain, verifying handshake: the TLS
//! check of the DNS comparison.

use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use meltem_config::SocketOptions;
use meltem_engine::Proto;
use meltem_engine::diagnose::{End, Fetch};
use meltem_engine::{BlockSigns, Event};
use meltem_proto::dns_stream;
use meltem_proto::http_response::{self, expected_len, status};
use meltem_proto::socks5::{self, Address};
use meltem_strategy::Op;
use rustls::client::Resumption;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tracing::{debug, warn};

use crate::probe::{self, Sent};
use crate::tunnel::{self, Tunnel};

/// Where and what to fetch.
#[derive(Debug, Clone)]
pub struct Target {
    /// The name in the SNI or `Host`.
    pub name: String,
    pub ip: IpAddr,
    pub port: u16,
    pub proto: Proto,
    /// The path of the `GET`.
    pub path: String,
}

/// Waits.
#[derive(Debug, Clone)]
pub struct Limits {
    pub connect: Duration,
    /// For the first answer, as the engine's `no_response_timeout`.
    pub answer: Duration,
    /// For every later read: no byte this long is a stall.
    pub stall: Duration,
    /// The configured block signs of a plain HTTP answer, read as the
    /// engine reads them (a redirect to a block host is a block, not a
    /// working answer).
    pub signs: BlockSigns,
    /// Make the TCP connection through this upstream proxy.
    pub via: Option<Tunnel>,
    /// What the profile of the connection sets on it (not through `via`).
    pub socket: SocketOptions,
}

/// A response read whole by [`Client::exchange`].
#[derive(Debug)]
pub struct Exchange {
    /// How the connection went, told as for a fetch. In a
    /// `Fetch::Response`, `end` is `Enough` when the response was longer
    /// than the bytes kept (the rest was not read).
    pub fetch: Fetch,
    /// The response as it came (status line, header, body), at most the
    /// bytes asked to keep; empty when the connection failed before it.
    pub response: Vec<u8>,
    /// The server ended its TLS stream with `close_notify`: a body that
    /// ends with the connection is whole only then.
    pub close_notify: bool,
    /// Why there was no TCP connection (`Fetch::Refused(ConnectError)`).
    pub unreached: Option<io::Error>,
    /// The connection, when the response of [`Client::exchange`] came whole
    /// and the server keeps it open.
    pub session: Option<Session>,
}

/// A verified TLS connection on which the server answered every request so
/// far. Dropped, it ends with `close_notify`.
#[derive(Debug)]
pub struct Session {
    read: Reader,
    conn: ClientConnection,
    /// It ends in order: neither side broke it off.
    open: bool,
}

impl Exchange {
    /// The server sent nothing in answer to a request on an open
    /// connection ([`Session::ask`]): it had closed it.
    pub fn no_byte(&self) -> bool {
        matches!(self.fetch, Fetch::Response { bytes: 0, .. })
    }

    /// A connection that failed before a response.
    fn failed(fetch: Fetch) -> Exchange {
        Exchange {
            fetch,
            response: Vec::new(),
            close_notify: false,
            unreached: None,
            session: None,
        }
    }
}

/// What [`Client::exchange`] speaks once the TLS handshake is done: the
/// protocol its hello offers (ALPN) and where its response ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Speak {
    /// An HTTP/1.1 request and its response (DNS over HTTPS): ALPN
    /// `http/1.1`, the response's end told by its header.
    Http,
    /// DNS messages with a two-byte length prefix (DNS over TLS, RFC
    /// 7858): the response is `count` messages. Once the one with the id
    /// `first` is in and holds records, the others get only [`patience`].
    /// No ALPN: the `dot` of
    /// RFC 9103 is left out, as a server that enforces ALPN (Go's
    /// crypto/tls since 1.17, nginx since 1.21.4) refuses a client whose
    /// list holds none of its own protocols, such as a server that shares
    /// its TLS settings with DNS over HTTPS (`h2`, `http/1.1`); without the
    /// extension every server takes the connection.
    DnsMessages { count: usize, first: u16 },
}

impl Speak {
    /// The protocols the hello offers.
    fn alpn(self) -> Vec<Vec<u8>> {
        match self {
            Speak::Http => vec![b"http/1.1".to_vec()],
            Speak::DnsMessages { .. } => Vec::new(),
        }
    }

    /// The length of the whole response once `head` (its first bytes)
    /// tells it.
    fn length(self, head: &[u8]) -> Option<u64> {
        match self {
            Speak::Http => expected_len(head),
            Speak::DnsMessages { count, .. } => dns_stream::span(head, count).map(|l| l as u64),
        }
    }

    /// The message the others are not to hold up is in `head`, whole, and
    /// has records.
    fn first_is_in(self, head: &[u8]) -> bool {
        let Speak::DnsMessages { first, .. } = self else {
            return false;
        };
        let mut rest = head;
        while let Ok(dns_stream::Frame::Message {
            message,
            rest: next,
        }) = dns_stream::decode(rest)
        {
            // A message holds at least a header; ANCOUNT is in bytes 6, 7.
            if message[..2] == first.to_be_bytes() {
                return message[6..8] != [0, 0];
            }
            rest = next;
        }
        false
    }
}

/// How long the answer to the second query of a lookup (AAAA) may take once
/// the first (A) brought addresses after `took`: some servers never answer
/// it, and the connection waits for the lookup. RFC 8305 gives it 50 ms on a
/// path of its own; here it can need a round trip of the same connection.
/// At most a second: `took` can hold a handshake that was tried several
/// times.
pub fn patience(took: Duration) -> Duration {
    (took.saturating_mul(2) + Duration::from_millis(50)).min(Duration::from_secs(1))
}

/// When to stop reading a response, and how much of it to keep.
#[derive(Debug, Clone, Copy)]
enum Want {
    /// A fetch: stop once the server sent this many bytes in all (the
    /// handshake's included) and the status line is in; keep [`HEAD`]
    /// bytes.
    Total(u64),
    /// An exchange: keep `keep` response bytes, and stop once more came,
    /// or once the response is whole as `speak` tells it.
    Whole { keep: usize, speak: Speak },
}

/// A TLS client configuration shared by every probe.
pub struct Client {
    tls: Arc<ClientConfig>,
}

impl Client {
    /// Trust roots: the system's, and every certificate of the PEM files in
    /// `cacerts`.
    pub fn new(cacerts: &[PathBuf]) -> Result<Client> {
        let mut roots = RootCertStore::empty();
        let native = rustls_native_certs::load_native_certs();
        for e in &native.errors {
            debug!(error = %e, "a system trust root could not be read");
        }
        let (added, _) = roots.add_parsable_certificates(native.certs);
        for path in cacerts {
            let certs = CertificateDer::pem_file_iter(path)
                .with_context(|| format!("reading {}", path.display()))?
                .collect::<Result<Vec<_>, _>>()
                .with_context(|| format!("reading {}", path.display()))?;
            if certs.is_empty() {
                bail!("{}: no certificate", path.display());
            }
            for cert in certs {
                roots
                    .add(cert)
                    .with_context(|| format!("{}: not a usable trust root", path.display()))?;
            }
        }
        if roots.is_empty() {
            warn!("no trust root: every certificate will fail; give --cacert");
        }
        debug!(system = added, total = roots.len(), "trust roots");
        // ring is deprecated in rustls for lacking post-quantum key
        // exchange; it still works, and it is the provider chosen for
        // meltem. Without a hybrid key share the ClientHello is small (about 250 bytes, one segment).
        #[allow(deprecated)]
        let mut provider = rustls::crypto::ring::default_provider();
        // The key share goes out for the first group only. ring's default
        // list starts with P-384, for which common servers (OpenSSL among
        // them) answer with a HelloRetryRequest; the second ClientHello
        // then leaves without the strategy, the name whole. Browsers lead
        // with X25519.
        use rustls::crypto::ring::kx_group::{SECP256R1, SECP384R1, X25519};
        provider.kx_groups = vec![X25519, SECP256R1, SECP384R1];
        let provider = Arc::new(provider);
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .context("TLS versions")?
            .with_root_certificates(roots)
            .with_no_client_auth();
        // Every probe is a fresh first contact: no session ticket. The
        // protocols the hello offers are given per connection ([`Speak`]).
        config.resumption = Resumption::disabled();
        Ok(Client {
            tls: Arc::new(config),
        })
    }

    /// The first answer only: the hello (or request) for `name` sent to the
    /// target's address with `ops`, then the answer as the engine tells it.
    /// `Event::ConnectError` when no TCP connection is made.
    pub async fn hello(
        &self,
        target: &Target,
        name: &str,
        ops: &[Op],
        limits: &Limits,
    ) -> Result<Event> {
        let (first, _) = self.first(target, name, Speak::Http)?;
        let Ok(mut server) = connect(target, limits).await? else {
            return Ok(Event::ConnectError);
        };
        let (event, _) = send_first(&mut server, ops, &first, target.proto, limits).await?;
        if !meltem_engine::diagnose::reached(event) {
            probe::abort(&server);
        }
        Ok(event)
    }

    /// [`Client::hello`] with a fake among `ops` (TLS only). A server that
    /// takes the fake answers as well, but to a hello this client did not
    /// make, and the handshake breaks on it; so this reads on to the end of
    /// the server's handshake. `Err` tells how it broke. A certificate that
    /// is not valid for `name` is no break: the harmless name is seldom one
    /// the address serves.
    pub async fn hello_past_a_fake(
        &self,
        target: &Target,
        name: &str,
        ops: &[Op],
        limits: &Limits,
    ) -> Result<Result<Event, String>> {
        let (first, Some(mut conn)) = self.first(target, name, Speak::Http)? else {
            bail!("a TLS handshake needs a TLS target");
        };
        let Ok(mut server) = connect(target, limits).await? else {
            return Ok(Ok(Event::ConnectError));
        };
        let (event, bytes) = send_first(&mut server, ops, &first, target.proto, limits).await?;
        if event != Event::Answered {
            if !meltem_engine::diagnose::reached(event) {
                probe::abort(&server);
            }
            return Ok(Ok(event));
        }
        let mut read = Reader {
            server,
            total: bytes.len() as u64,
            stall: limits.stall,
        };
        let end = finish_handshake(&mut read, &mut conn, &bytes).await;
        probe::abort(&read.server);
        Ok(match end {
            None | Some(Fetch::Certificate(_)) => Ok(event),
            Some(Fetch::Handshake(why)) => Err(why),
            Some(_) => Err("the server stopped in the handshake".to_owned()),
        })
    }

    /// A whole fetch of the target with `ops`, read until `want` server
    /// bytes, the end or a stall.
    pub async fn fetch(
        &self,
        target: &Target,
        ops: &[Op],
        limits: &Limits,
        want: u64,
    ) -> Result<Fetch> {
        let request = request(&target.name, &target.path);
        let exchange = self
            .send_request(target, ops, limits, &request, Want::Total(want))
            .await?;
        Ok(exchange.fetch)
    }

    /// One request of the caller's on a fresh connection to the target, the
    /// hello sent with `ops`, and its response kept whole up to `keep`
    /// bytes, read as `speak` says: the client of DNS over HTTPS
    /// ([`crate::doh`]) and DNS over TLS ([`crate::dot`]). The certificate
    /// is checked as for a fetch; the waits are the same. The connection is
    /// in [`Exchange::session`] if another request can follow.
    pub async fn exchange(
        &self,
        target: &Target,
        ops: &[Op],
        request: &[u8],
        limits: &Limits,
        keep: usize,
        speak: Speak,
    ) -> Result<Exchange> {
        self.send_request(target, ops, limits, request, Want::Whole { keep, speak })
            .await
    }

    /// Fill `buf` from the TLS provider's secure random source.
    pub fn random(&self, buf: &mut [u8]) -> Result<()> {
        self.tls
            .crypto_provider()
            .secure_random
            .fill(buf)
            .map_err(|_| anyhow!("no random bytes from the TLS provider"))
    }

    /// A verifying TLS handshake with the target, its hello sent plain, and
    /// nothing after it: does the address serve the name? `None` when the
    /// handshake completed (the certificate is valid for the name), else
    /// how it failed, told as for a fetch (`Fetch::Certificate` when the
    /// certificate did not verify). The waits are a fetch's.
    pub async fn handshake(&self, target: &Target, limits: &Limits) -> Result<Option<Fetch>> {
        let (first, Some(mut conn)) = self.first(target, &target.name, Speak::Http)? else {
            bail!("a TLS handshake needs a TLS target");
        };
        let Ok(mut server) = connect(target, limits).await? else {
            return Ok(Some(Fetch::Refused(Event::ConnectError)));
        };
        let (event, bytes) = send_first(&mut server, &[], &first, Proto::Tls, limits).await?;
        if event != Event::Answered {
            probe::abort(&server);
            return Ok(Some(Fetch::Refused(event)));
        }
        let mut read = Reader {
            server,
            total: bytes.len() as u64,
            stall: limits.stall,
        };
        if let Some(fetch) = finish_handshake(&mut read, &mut conn, &bytes).await {
            probe::abort(&read.server);
            return Ok(Some(fetch));
        }
        // The client's last flight, then a clean end.
        conn.send_close_notify();
        if let Err(e) = flush(&mut read.server, &mut conn).await {
            debug!(error = %e, "write failed after the handshake");
        }
        Ok(None)
    }

    /// `request` to the target, the TLS handshake first (its hello sent
    /// with `ops`) or as the first message itself, then the response.
    async fn send_request(
        &self,
        target: &Target,
        ops: &[Op],
        limits: &Limits,
        request: &[u8],
        want: Want,
    ) -> Result<Exchange> {
        let speak = match want {
            Want::Total(_) => Speak::Http,
            Want::Whole { speak, .. } => speak,
        };
        let (first, conn) = match target.proto {
            Proto::Tls => self.first(target, &target.name, speak)?,
            Proto::Http => (request.to_vec(), None),
        };
        let mut server = match connect(target, limits).await? {
            Ok(server) => server,
            Err(e) => {
                return Ok(Exchange {
                    unreached: Some(e),
                    ..Exchange::failed(Fetch::Refused(Event::ConnectError))
                });
            }
        };
        let (event, bytes) = send_first(&mut server, ops, &first, target.proto, limits).await?;
        if event != Event::Answered {
            probe::abort(&server);
            return Ok(Exchange::failed(Fetch::Refused(event)));
        }
        let mut read = Reader {
            server,
            total: bytes.len() as u64,
            stall: limits.stall,
        };
        let Some(conn) = conn else {
            let (fetch, response) = read.response(bytes, want, None).await;
            if !fetch.works() {
                probe::abort(&read.server);
            }
            return Ok(Exchange {
                response,
                ..Exchange::failed(fetch)
            });
        };
        let mut session = Session {
            read,
            conn,
            open: false,
        };
        if let Some(fetch) = finish_handshake(&mut session.read, &mut session.conn, &bytes).await {
            probe::abort(&session.read.server);
            return Ok(Exchange::failed(fetch));
        }
        session.round(request, want).await
    }

    /// The plain first message for `name` (a fresh ClientHello, or the
    /// request), as [`Client::hello`] sends it.
    pub fn first_message(&self, target: &Target, name: &str) -> Result<Vec<u8>> {
        self.first(target, name, Speak::Http)
            .map(|(first, _)| first)
    }

    /// The first message for `name`: a ClientHello offering what `speak`
    /// speaks and the TLS connection that continues it, or an HTTP request.
    fn first(
        &self,
        target: &Target,
        name: &str,
        speak: Speak,
    ) -> Result<(Vec<u8>, Option<ClientConnection>)> {
        match target.proto {
            Proto::Tls => {
                let server_name = ServerName::try_from(name.to_owned())
                    .with_context(|| format!("{name}: not a valid TLS server name"))?;
                let mut conn =
                    ClientConnection::new_with_alpn(self.tls.clone(), server_name, speak.alpn())
                        .context("starting TLS")?;
                let mut hello = Vec::new();
                while conn.wants_write() {
                    conn.write_tls(&mut hello)
                        .context("writing the ClientHello")?;
                }
                Ok((hello, Some(conn)))
            }
            Proto::Http => Ok((request(name, &target.path), None)),
        }
    }
}

/// The `GET` request of a fetch.
fn request(name: &str, path: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: {name}\r\nAccept: */*\r\nConnection: close\r\n\r\n")
        .into_bytes()
}

/// A TCP connection to the target, or why there is none.
async fn connect(target: &Target, limits: &Limits) -> Result<io::Result<TcpStream>> {
    if let Some(tunnel) = &limits.via {
        return Ok(through(tunnel, target, limits.connect).await);
    }
    match probe::connect_any(
        &[target.ip],
        target.port,
        limits.connect,
        Duration::ZERO,
        |_, _| {},
    )
    .await
    {
        Ok(s) => {
            s.set_nodelay(true).context("TCP_NODELAY")?;
            probe::apply(&limits.socket, &s)?;
            Ok(Ok(s))
        }
        Err(e) => {
            debug!(error = %e, "connect failed");
            Ok(Err(e))
        }
    }
}

/// The TCP connection to `target`'s address through `tunnel`.
async fn through(tunnel: &Tunnel, target: &Target, limit: Duration) -> io::Result<TcpStream> {
    let to = meltem_frontend::Target {
        address: match target.ip {
            IpAddr::V4(ip) => Address::V4(ip),
            IpAddr::V6(ip) => Address::V6(ip),
        },
        port: target.port,
    };
    match tunnel::dial(tunnel, &to, limit).await {
        Ok((server, leftover)) if leftover.is_empty() => Ok(server),
        Ok(_) => Err(io::Error::other(format!(
            "upstream `{}`: data came before anything was asked",
            tunnel.name
        ))),
        Err(tunnel::Failed::Reply(code)) => Err(io::Error::other(format!(
            "upstream `{}` could not connect: {}",
            tunnel.name,
            socks5::reply_text(code)
        ))),
        Err(tunnel::Failed::Down(e)) => Err(io::Error::other(format!("{e:#}"))),
    }
}

/// Send `first` with `ops` and read the first answer.
async fn send_first(
    server: &mut TcpStream,
    ops: &[Op],
    first: &[u8],
    proto: Proto,
    limits: &Limits,
) -> Result<(Event, Vec<u8>)> {
    let plan = crate::plan_for(&crate::distance::settle(ops, server).ops, first);
    match probe::send(server, &plan).await? {
        Sent::Done(_) => {
            Ok(probe::read_answer_signs(server, limits.answer, proto, &limits.signs).await)
        }
        Sent::Cut(event) => Ok((event, Vec::new())),
    }
}

impl Session {
    /// Another request on the connection, as [`Client::exchange`] makes
    /// one; of `limits` only the stall counts. A connection the server had
    /// closed by then gives a response of 0 bytes.
    pub async fn ask(
        mut self,
        request: &[u8],
        limits: &Limits,
        keep: usize,
        speak: Speak,
    ) -> Result<Exchange> {
        self.read.total = 0;
        self.read.stall = limits.stall;
        self.round(request, Want::Whole { keep, speak }).await
    }

    /// The server has not closed the connection, as far as is known here.
    pub fn alive(&mut self) -> bool {
        let mut buf = [0u8; 4096];
        loop {
            match self.read.server.try_read(&mut buf) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return true,
                Ok(n) if n > 0 => {
                    // Nothing was asked: a session ticket at most.
                    let mut plain = Vec::new();
                    if feed(&mut self.conn, &buf[..n], &mut plain).is_err()
                        || !plain.is_empty()
                        || self.closed_by_peer()
                    {
                        self.open = false;
                        return false;
                    }
                }
                _ => {
                    self.open = false;
                    return false;
                }
            }
        }
    }

    /// `close_notify` came. Nothing new to process: an earlier TLS error
    /// stays an error, which is no such end.
    fn closed_by_peer(&mut self) -> bool {
        self.conn
            .process_new_packets()
            .is_ok_and(|state| state.peer_has_closed())
    }

    /// One request and its response.
    async fn round(mut self, request: &[u8], want: Want) -> Result<Exchange> {
        self.open = false;
        self.conn
            .writer()
            .write_all(request)
            .context("writing the request")?;
        if let Err(e) = flush(&mut self.read.server, &mut self.conn).await {
            debug!(error = %e, "write failed after the handshake");
            probe::abort(&self.read.server);
            return Ok(Exchange::failed(cut(&self.read, End::Cut)));
        }
        // Plaintext that came with the last handshake bytes.
        let mut head = Vec::new();
        drain(&mut self.conn, &mut head);
        let (fetch, response) = self.read.response(head, want, Some(&mut self.conn)).await;
        let close_notify = self.closed_by_peer();
        let whole = matches!(
            fetch,
            Fetch::Response {
                end: End::Complete,
                ..
            }
        );
        let kept = match want {
            Want::Total(_) => false,
            Want::Whole { speak, .. } => {
                whole && !close_notify && speak.length(&response) == Some(response.len() as u64)
            }
        };
        // Every answer of a DNS-over-TLS exchange came, though no status
        // line.
        let answered = whole
            && matches!(
                want,
                Want::Whole {
                    speak: Speak::DnsMessages { .. },
                    ..
                }
            );
        let session = if kept && !closes(&response) {
            self.open = true;
            Some(self)
        } else {
            if !fetch.works() && !answered {
                probe::abort(&self.read.server);
            }
            None
        };
        Ok(Exchange {
            fetch,
            response,
            close_notify,
            unreached: None,
            session,
        })
    }
}

impl Drop for Session {
    /// A clean end: the server need not wait for more. Best effort.
    fn drop(&mut self) {
        if !self.open {
            return;
        }
        self.conn.send_close_notify();
        let mut out = Vec::new();
        while self.conn.wants_write() {
            if self.conn.write_tls(&mut out).is_err() {
                return;
            }
        }
        let _ = self.read.server.try_write(&out);
    }
}

/// An HTTP response after which the server closes the connection: HTTP/1.0,
/// or `Connection: close`.
fn closes(response: &[u8]) -> bool {
    if response.starts_with(b"HTTP/1.0") {
        return true;
    }
    http_response::has(response, "connection", "close")
}

/// The server side of a fetch, counting its bytes.
#[derive(Debug)]
struct Reader {
    server: TcpStream,
    /// Every server byte so far, as the relay counts.
    total: u64,
    stall: Duration,
}

impl Reader {
    /// The next server bytes, or how reading ended: a close (FIN), a
    /// reset or a stall.
    async fn more(&mut self, buf: &mut [u8]) -> Result<usize, End> {
        match timeout(self.stall, self.server.read(buf)).await {
            Ok(Ok(0)) => Err(End::Complete),
            Ok(Ok(n)) => {
                self.total += n as u64;
                Ok(n)
            }
            Ok(Err(e)) => {
                debug!(error = %e, "read failed");
                Err(End::Cut)
            }
            Err(_) => Err(End::Stalled),
        }
    }

    /// Read a response until `want` says, the end or a stall; return it
    /// and the bytes of it kept. `head` is what already arrived of it;
    /// `tls` decrypts the server bytes (without it they are the response).
    async fn response(
        &mut self,
        mut head: Vec<u8>,
        want: Want,
        mut tls: Option<&mut ClientConnection>,
    ) -> (Fetch, Vec<u8>) {
        let (keep, speak) = match want {
            Want::Total(_) => (HEAD, Speak::Http),
            Want::Whole { keep, speak } => (keep, speak),
        };
        let mut buf = vec![0u8; 16 * 1024];
        let mut plain = Vec::new();
        // Response bytes so far, and how many the whole response has once
        // its header tells (`Content-Length`): a server that ignores
        // `Connection: close` would look stalled otherwise.
        let mut seen = head.len() as u64;
        head.truncate(keep);
        let mut length = speak.length(&head);
        // The last bytes, where a chunked body ends.
        let mut tail = head.clone();
        let started = std::time::Instant::now();
        let end = loop {
            if length.is_some_and(|l| seen >= l) || (tail.ends_with(LAST_CHUNK) && chunked(&head)) {
                break End::Complete;
            }
            if speak.first_is_in(&head) {
                self.stall = self.stall.min(patience(started.elapsed()));
            }
            let enough = match want {
                // Only with the status line: a long certificate chain
                // alone can pass `want`.
                Want::Total(want) => self.total >= want && status(&head).is_some(),
                Want::Whole { keep, .. } => seen > keep as u64,
            };
            if enough {
                break End::Enough;
            }
            match self.more(&mut buf).await {
                Ok(n) => {
                    plain.clear();
                    let bytes = match tls.as_deref_mut() {
                        None => &buf[..n],
                        Some(conn) => match feed(conn, &buf[..n], &mut plain) {
                            Ok(()) => &plain[..],
                            Err(e) => {
                                debug!(error = %e, "TLS error in the response");
                                break End::Cut;
                            }
                        },
                    };
                    seen += bytes.len() as u64;
                    tail.extend_from_slice(bytes);
                    tail.drain(..tail.len().saturating_sub(LAST_CHUNK.len()));
                    if head.len() < keep {
                        head.extend_from_slice(&bytes[..bytes.len().min(keep - head.len())]);
                    }
                    if length.is_none() {
                        length = speak.length(&head);
                    }
                }
                // A close before the end the header tells is a cut. One that
                // tells no end ends with the connection: whether that was a
                // cut only `close_notify` shows, which many servers leave
                // out ([`Exchange::close_notify`]).
                Err(End::Complete) if length.is_some() || chunked(&head) => {
                    break End::Cut;
                }
                Err(end) => break end,
            }
        };
        let fetch = Fetch::Response {
            status: status(&head),
            bytes: self.total,
            end,
        };
        (fetch, head)
    }
}

/// Response bytes kept for the status line and the header.
const HEAD: usize = 16 * 1024;

/// The end of a chunked body without trailers (the line end before it is the
/// one of the last chunk, or of the header).
const LAST_CHUNK: &[u8] = b"\r\n0\r\n\r\n";

/// The header in `head` is complete and says the body comes in chunks.
fn chunked(head: &[u8]) -> bool {
    http_response::has(head, "transfer-encoding", "chunked")
}

/// The TLS handshake from the first answer on: `None` once it completed
/// (the client's last flight not yet sent), else how it failed.
async fn finish_handshake(
    read: &mut Reader,
    conn: &mut ClientConnection,
    first_answer: &[u8],
) -> Option<Fetch> {
    if let Err(e) = feed(conn, first_answer, &mut Vec::new()) {
        return Some(failed(read, conn, e).await);
    }
    let mut buf = vec![0u8; 16 * 1024];
    while conn.is_handshaking() {
        if let Err(e) = flush(&mut read.server, conn).await {
            debug!(error = %e, "write failed in the handshake");
            return Some(cut(read, End::Cut));
        }
        if !conn.is_handshaking() {
            break;
        }
        match read.more(&mut buf).await {
            Ok(n) => {
                if let Err(e) = feed(conn, &buf[..n], &mut Vec::new()) {
                    return Some(failed(read, conn, e).await);
                }
            }
            Err(end) => return Some(cut(read, end)),
        }
    }
    None
}

/// A connection that ended before the response: no status line. A close
/// there is a cut too, not a complete response.
fn cut(read: &Reader, end: End) -> Fetch {
    Fetch::Response {
        status: None,
        bytes: read.total,
        end: if end == End::Complete { End::Cut } else { end },
    }
}

/// A TLS error: the certificate, an alert, another error. The alert rustls
/// queued for the server is sent on a best-effort basis.
async fn failed(read: &mut Reader, conn: &mut ClientConnection, e: rustls::Error) -> Fetch {
    let _ = flush(&mut read.server, conn).await;
    match e {
        rustls::Error::InvalidCertificate(c) => Fetch::Certificate(c.to_string()),
        rustls::Error::AlertReceived(a) => Fetch::Handshake(format!("tls_alert({})", u8::from(a))),
        e => Fetch::Handshake(e.to_string()),
    }
}

/// Give server bytes to rustls; plaintext that comes out goes to `out`.
fn feed(
    conn: &mut ClientConnection,
    mut data: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), rustls::Error> {
    while !data.is_empty() {
        conn.read_tls(&mut data)
            .map_err(|e| rustls::Error::General(e.to_string()))?;
        conn.process_new_packets()?;
        drain(conn, out);
    }
    Ok(())
}

/// Move the plaintext rustls holds into `out`.
fn drain(conn: &mut ClientConnection, out: &mut Vec<u8>) {
    let mut buf = [0u8; 4096];
    loop {
        match conn.reader().read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => out.extend_from_slice(&buf[..n]),
        }
    }
}

/// Send what rustls wants to send.
async fn flush(server: &mut TcpStream, conn: &mut ClientConnection) -> io::Result<()> {
    while conn.wants_write() {
        let mut out = Vec::new();
        conn.write_tls(&mut out)?;
        server.write_all(&out).await?;
    }
    Ok(())
}

/// The loopback servers of the command tests.
#[cfg(test)]
#[path = "../tests/common/mod.rs"]
mod common;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hello_offers_an_x25519_key_share_first() {
        let client = Client::new(&[]).unwrap();
        let target = Target {
            name: "a.example".to_owned(),
            ip: IpAddr::from([127, 0, 0, 1]),
            port: 443,
            proto: Proto::Tls,
            path: "/".to_owned(),
        };
        let (hello, conn) = client.first(&target, "a.example", Speak::Http).unwrap();
        assert!(conn.is_some());
        let ch = meltem_proto::tls::parse_client_hello(&hello).unwrap();
        assert_eq!(
            ch.sni.as_ref().map(|s| s.name.as_slice()),
            Some(&b"a.example"[..])
        );
        // key_share (51): extension length, client_shares length, then the
        // first entry's group: x25519 (29).
        let ks = hello
            .windows(8)
            .find(|w| w[..2] == [0, 51] && w[6..8] == [0, 29]);
        assert!(ks.is_some(), "{hello:02x?}");
    }

    #[test]
    fn a_dns_over_tls_hello_offers_no_protocol() {
        let client = Client::new(&[]).unwrap();
        let target = Target {
            name: "a.example".to_owned(),
            ip: IpAddr::from([127, 0, 0, 1]),
            port: 853,
            proto: Proto::Tls,
            path: String::new(),
        };
        let (http, _) = client.first(&target, "a.example", Speak::Http).unwrap();
        let (dot, _) = client
            .first(
                &target,
                "a.example",
                Speak::DnsMessages { count: 2, first: 1 },
            )
            .unwrap();
        let has = |hello: &[u8], what: &[u8]| hello.windows(what.len()).any(|w| w == what);
        assert!(has(&http, b"http/1.1"));
        assert!(!has(&dot, b"http/1.1") && !has(&dot, b"\x03dot"));
        // The same hello otherwise: the SNI, one record.
        let ch = meltem_proto::tls::parse_client_hello(&dot).unwrap();
        assert_eq!(
            ch.sni.as_ref().map(|s| s.name.as_slice()),
            Some(&b"a.example"[..])
        );
    }

    #[test]
    fn a_dns_over_tls_response_ends_with_its_messages() {
        let two = Speak::DnsMessages { count: 2, first: 1 };
        assert_eq!(two.length(&[0, 12]), None);
        assert_eq!(two.length(&[0, 12, 0, 0]), None);
        let mut head = vec![0, 12];
        head.extend_from_slice(&[0; 12]);
        head.extend_from_slice(&[0, 20]);
        assert_eq!(two.length(&head), Some(36));
        assert_eq!(
            Speak::DnsMessages { count: 1, first: 1 }.length(&head),
            Some(14)
        );
        assert_eq!(
            Speak::Http.length(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n"),
            Some(39)
        );
    }

    /// The answer to the harmless name behind a signed fake, from a TLS
    /// server on loopback. Its kernel drops the fake; with `takes` the
    /// server plays one that took it, and answers another hello than the
    /// client's (the first byte of the client random differs).
    async fn past_a_fake(takes: bool) -> Result<Event, String> {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut c, _) = listener.accept().await.unwrap();
            let mut conn = rustls::ServerConnection::new(common::server_config()).unwrap();
            let mut buf = vec![0; 16 * 1024];
            let mut first = true;
            while conn.is_handshaking() {
                let n = c.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                if std::mem::take(&mut first) && takes {
                    // After the record header, the message header and the
                    // version.
                    buf[5 + 4 + 2] ^= 1;
                }
                let mut data = &buf[..n];
                while !data.is_empty() {
                    conn.read_tls(&mut data).unwrap();
                    if conn.process_new_packets().is_err() {
                        return;
                    }
                }
                let mut out = Vec::new();
                while conn.wants_write() {
                    conn.write_tls(&mut out).unwrap();
                }
                c.write_all(&out).await.unwrap();
            }
        });
        let client = Client::new(&[common::fixture("ca.pem")]).unwrap();
        let target = Target {
            name: common::BLOCKED.to_owned(),
            ip: IpAddr::from([127, 0, 0, 1]),
            port,
            proto: Proto::Tls,
            path: "/".to_owned(),
        };
        let second = Duration::from_secs(5);
        let limits = Limits {
            connect: second,
            answer: second,
            stall: second,
            signs: BlockSigns::default(),
            via: None,
            socket: SocketOptions::default(),
        };
        let ops = meltem_strategy::parse_short("fake@endhost;md5sig").unwrap();
        let result = client
            .hello_past_a_fake(&target, common::ALLOWED, &ops, &limits)
            .await
            .unwrap();
        server.await.unwrap();
        result
    }

    #[tokio::test]
    async fn a_server_that_takes_the_fake_is_told_from_one_that_drops_it() {
        assert_eq!(past_a_fake(false).await, Ok(Event::Answered));
        let taken = past_a_fake(true).await;
        assert!(taken.is_err(), "{taken:?}");
    }

    /// How a plain HTTP fetch of 64 KiB ends when the server sends
    /// `response` and closes.
    async fn end_of(response: &'static [u8]) -> Fetch {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut c, _) = listener.accept().await.unwrap();
            let _ = c.read(&mut [0u8; 1024]).await.unwrap();
            c.write_all(response).await.unwrap();
        });
        let target = Target {
            name: common::ALLOWED.to_owned(),
            ip: IpAddr::from([127, 0, 0, 1]),
            port,
            proto: Proto::Http,
            path: "/".to_owned(),
        };
        let second = Duration::from_secs(5);
        let limits = Limits {
            connect: second,
            answer: second,
            stall: second,
            signs: BlockSigns::default(),
            via: None,
            socket: SocketOptions::default(),
        };
        let client = Client::new(&[]).unwrap();
        client.fetch(&target, &[], &limits, 65536).await.unwrap()
    }

    /// A close before the end that the header tells is a cut.
    #[tokio::test]
    async fn a_response_cut_short_is_not_complete() {
        for (response, end) in [
            (
                &b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody"[..],
                End::Complete,
            ),
            (
                b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nbody",
                End::Cut,
            ),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\n\r\n",
                End::Complete,
            ),
            (
                b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n4\r\nbody\r\n",
                End::Cut,
            ),
            // The header tells no end: the close is it.
            (b"HTTP/1.1 200 OK\r\n\r\nbody", End::Complete),
        ] {
            let fetch = end_of(response).await;
            assert!(
                matches!(fetch, Fetch::Response { status: Some(200), end: e, .. } if e == end),
                "{}: {fetch:?}",
                String::from_utf8_lossy(response)
            );
            assert_eq!(fetch.works(), end == End::Complete);
        }
    }

    #[test]
    fn random_bytes_come_from_the_tls_provider() {
        let client = Client::new(&[]).unwrap();
        let (mut a, mut b) = ([0u8; 16], [0u8; 16]);
        client.random(&mut a).unwrap();
        client.random(&mut b).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn the_request_closes_the_connection() {
        let r = String::from_utf8(request("a.example", "/x")).unwrap();
        assert!(
            r.starts_with("GET /x HTTP/1.1\r\nHost: a.example\r\n"),
            "{r}"
        );
        assert!(r.ends_with("Connection: close\r\n\r\n"), "{r}");
    }
}
