//! The loopback servers `tests/probe.rs` and `tests/cli.rs` share: a TLS
//! server configuration with the certificate of `tests/fixtures` (for the
//! names [`BLOCKED`] and [`ALLOWED`]), and a DNS-over-HTTPS and a
//! DNS-over-TLS server that can sit behind a censor of the first TLS
//! record.

// Each test file uses its own part of this module.
#![allow(dead_code)]

use std::io::{self, Cursor, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection};

/// The name the censor looks for.
pub const BLOCKED: &str = "blocked.example";
/// The harmless name of the control probes.
pub const ALLOWED: &str = "allowed.example";

/// No server thread waits longer than this for the client.
pub const IO_TIMEOUT: Duration = Duration::from_secs(10);

pub fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

pub fn server_config() -> Arc<ServerConfig> {
    let certs = CertificateDer::pem_file_iter(fixture("server.pem"))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_file(fixture("server.key")).unwrap();
    // The provider the client uses too.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    Arc::new(config)
}

/// Accept connections on loopback, each in its own thread running `handle`;
/// return the port.
pub fn serve(handle: impl Fn(TcpStream) + Send + Sync + 'static) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = Arc::new(handle);
    thread::spawn(move || {
        for c in listener.incoming() {
            let Ok(c) = c else { continue };
            let handle = handle.clone();
            thread::spawn(move || {
                if c.set_read_timeout(Some(IO_TIMEOUT)).is_ok()
                    && c.set_write_timeout(Some(IO_TIMEOUT)).is_ok()
                {
                    handle(c);
                }
            });
        }
    });
    port
}

pub fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Reset the connection: RST instead of FIN.
pub fn reset(c: TcpStream) {
    let _ = socket2::SockRef::from(&c).set_linger(Some(Duration::ZERO));
}

/// Close gracefully: FIN, then read until the client closes too, so that
/// unread client bytes do not turn the close into a reset.
pub fn close(mut c: TcpStream) {
    let _ = c.shutdown(Shutdown::Write);
    let _ = io::copy(&mut c, &mut io::sink());
}

/// Read an HTTP request head (up to the empty line).
pub fn read_head(s: &mut impl Read) -> Option<Vec<u8>> {
    let mut head = Vec::new();
    let mut buf = [0u8; 4096];
    while !contains(&head, b"\r\n\r\n") {
        let n = s.read(&mut buf).ok()?;
        if n == 0 || head.len() > 64 * 1024 {
            return None;
        }
        head.extend_from_slice(&buf[..n]);
    }
    Some(head)
}

/// The first TLS record, its header and its body, read before TLS starts:
/// what a censor sees.
pub fn first_record(c: &mut TcpStream) -> Option<([u8; 5], Vec<u8>)> {
    let mut header = [0u8; 5];
    c.read_exact(&mut header).ok()?;
    let mut body = vec![0u8; usize::from(u16::from_be_bytes([header[3], header[4]]))];
    c.read_exact(&mut body).ok()?;
    Some((header, body))
}

/// Start TLS with a record read before it; `false` when it fails there
/// (the alert rustls has for the client is sent).
pub fn feed_record(
    conn: &mut ServerConnection,
    c: &mut TcpStream,
    header: &[u8],
    body: &[u8],
) -> bool {
    let mut first = Cursor::new([header, body].concat());
    while first.position() < first.get_ref().len() as u64 {
        match conn.read_tls(&mut first) {
            Ok(0) | Err(_) => return false,
            Ok(_) => {}
        }
        if conn.process_new_packets().is_err() {
            let _ = conn.write_tls(c);
            return false;
        }
    }
    true
}

/// What the DNS-over-HTTPS test server answers.
#[derive(Debug, Clone, Copy)]
pub enum Doh {
    /// 192.0.2.1 for A, 2001:db8::1 for AAAA, with `Content-Length`.
    Answer,
    /// NXDOMAIN, the type in another case and with a parameter, the body
    /// ending with the connection (after `close_notify`).
    NoSuchName,
    /// HTTP 500.
    ServerError,
    /// The answer as `text/plain`.
    WrongType,
    /// The A answer of [`Doh::Answer`]; HTTP 500 for AAAA.
    NoAaaa,
    /// A zone, as [`Doh::Answer`] sends it: the A record of a listed name
    /// (lower case, no trailing dot), no AAAA record; NXDOMAIN for any
    /// other name.
    Zone(&'static [(&'static str, [u8; 4])]),
}

/// A request the DoH server got: its head and its body.
pub type Request = (String, Vec<u8>);

/// A DNS-over-HTTPS server on loopback, with the test certificate (so its
/// name is [`ALLOWED`] or [`BLOCKED`]); returns its port and the requests
/// it gets.
pub fn doh_server(doh: Doh) -> (u16, Arc<Mutex<Vec<Request>>>) {
    doh_server_with(doh, false, Duration::ZERO, None)
}

/// [`doh_server`] that keeps its connections open until none of their
/// requests came for `idle`, as servers do; also the number of connections
/// so far.
pub fn kept_doh_server(
    doh: Doh,
    idle: Duration,
) -> (u16, Arc<Mutex<Vec<Request>>>, Arc<AtomicUsize>) {
    let connections = Arc::new(AtomicUsize::new(0));
    let (port, requests) = doh_server_with(
        doh,
        false,
        Duration::ZERO,
        Some((idle, connections.clone())),
    );
    (port, requests, connections)
}

/// [`doh_server`] behind the censor of `tests/probe.rs`'s TLS server: a
/// first record that holds [`BLOCKED`] (the server's own name in the SNI)
/// is reset.
pub fn censored_doh_server(doh: Doh) -> (u16, Arc<Mutex<Vec<Request>>>) {
    doh_server_with(doh, true, Duration::ZERO, None)
}

/// [`doh_server`] that waits `delay` after each request (counted when it
/// comes) before it answers.
pub fn slow_doh_server(doh: Doh, delay: Duration) -> (u16, Arc<Mutex<Vec<Request>>>) {
    doh_server_with(doh, false, delay, None)
}

fn doh_server_with(
    doh: Doh,
    censor: bool,
    delay: Duration,
    kept: Option<(Duration, Arc<AtomicUsize>)>,
) -> (u16, Arc<Mutex<Vec<Request>>>) {
    let tls = server_config();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = requests.clone();
    let port = serve(move |mut c| {
        let Ok(mut conn) = ServerConnection::new(tls.clone()) else {
            return;
        };
        if censor {
            let Some((header, body)) = first_record(&mut c) else {
                return;
            };
            if contains(&body, BLOCKED.as_bytes()) {
                reset(c);
                return;
            }
            if !feed_record(&mut conn, &mut c, &header, &body) {
                return;
            }
        }
        if let Some((idle, connections)) = &kept {
            connections.fetch_add(1, SeqCst);
            c.set_read_timeout(Some(*idle)).unwrap();
        }
        let mut s = rustls::Stream::new(&mut conn, &mut c);
        loop {
            let Some((head, query)) = read_request(&mut s) else {
                if kept.is_some() {
                    s.conn.send_close_notify();
                    let _ = s.flush();
                }
                return;
            };
            let aaaa = qtype(&query) == 28;
            let (rcode, rdata): (u8, &[u8]) = match doh {
                Doh::NoSuchName => (3, &[]),
                Doh::Zone(zone) => match zone.iter().find(|(n, _)| *n == qname(&query)) {
                    Some(_) if aaaa => (0, &[]),
                    Some((_, ip)) => (0, ip),
                    None => (3, &[]),
                },
                _ if aaaa => (
                    0,
                    &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                ),
                _ => (0, &[192, 0, 2, 1]),
            };
            let message = dns_response(&query, rcode, rdata);
            seen.lock().unwrap().push((head, query));
            thread::sleep(delay);
            let doh = match doh {
                Doh::NoAaaa if aaaa => Doh::ServerError,
                Doh::NoAaaa | Doh::Zone(_) => Doh::Answer,
                doh => doh,
            };
            let head = match doh {
                Doh::Answer => format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n",
                    message.len()
                ),
                Doh::NoSuchName => {
                    "HTTP/1.1 200 OK\r\nContent-Type: Application/DNS-Message; x=1\r\n\
                 Connection: close\r\n\r\n"
                        .to_owned()
                }
                Doh::ServerError => {
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n".to_owned()
                }
                Doh::WrongType => format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n",
                    message.len()
                ),
                Doh::NoAaaa | Doh::Zone(_) => unreachable!(),
            };
            let head = if kept.is_some() {
                head.replace("Connection: close\r\n", "")
            } else {
                head
            };
            let body: &[u8] = if matches!(doh, Doh::ServerError) {
                b""
            } else {
                &message
            };
            if s.write_all(head.as_bytes()).is_err() || s.write_all(body).is_err() {
                return;
            }
            if kept.is_none() {
                s.conn.send_close_notify();
                if s.flush().is_ok() {
                    close(c);
                }
                return;
            }
        }
    });
    (port, requests)
}

/// What the DNS-over-TLS test server does. The default answers any name
/// with 192.0.2.1 (A) and 2001:db8::1 (AAAA), in the order asked, and
/// keeps the connection open until the client closes it.
#[derive(Debug, Clone, Copy, Default)]
pub struct Dot {
    /// A zone, as [`Doh::Zone`]: the A record of a listed name, no AAAA
    /// record; NXDOMAIN for any other name.
    pub zone: Option<&'static [(&'static str, [u8; 4])]>,
    /// Answer the second query first.
    pub reversed: bool,
    /// Close the connection (`close_notify`, FIN) after the first answer.
    pub one_answer: bool,
    /// Close the connection after both answers: the next lookup needs a new
    /// one.
    pub closes: bool,
    /// The first answer carries an id no query has.
    pub wrong_id: bool,
    /// Behind the censor of [`censored_doh_server`].
    pub censor: bool,
    /// Wait this long once both queries came (counted then).
    pub delay: Duration,
}

/// The queries of one DNS-over-TLS lookup, in the order they came.
pub type Queries = Vec<Vec<u8>>;

/// A DNS-over-TLS server on loopback, with the test certificate (so its
/// name is [`ALLOWED`] or [`BLOCKED`]): it reads two length-prefixed
/// queries per lookup (one, if no second follows at once) and answers them as
/// `dot` says. Returns its port and the queries of each lookup.
pub fn dot_server(dot: Dot) -> (u16, Arc<Mutex<Vec<Queries>>>) {
    let tls = server_config();
    let connections = Arc::new(Mutex::new(Vec::new()));
    let seen = connections.clone();
    let port = serve(move |mut c| {
        let Ok(mut conn) = ServerConnection::new(tls.clone()) else {
            return;
        };
        if dot.censor {
            let Some((header, body)) = first_record(&mut c) else {
                return;
            };
            if contains(&body, BLOCKED.as_bytes()) {
                reset(c);
                return;
            }
            if !feed_record(&mut conn, &mut c, &header, &body) {
                return;
            }
        }
        let mut s = rustls::Stream::new(&mut conn, &mut c);
        // Open for more queries, as a DoT server keeps it: until the
        // client closes it (or resets it).
        loop {
            let mut queries = Vec::new();
            for i in 0..2 {
                let mut len = [0u8; 2];
                let wait = (i == 1).then_some(Duration::from_millis(300));
                s.sock.set_read_timeout(wait).unwrap();
                if s.read_exact(&mut len).is_err() {
                    if i == 1 {
                        break;
                    }
                    return;
                }
                let mut query = vec![0u8; usize::from(u16::from_be_bytes(len))];
                if s.read_exact(&mut query).is_err() {
                    return;
                }
                queries.push(query);
            }
            seen.lock().unwrap().push(queries.clone());
            thread::sleep(dot.delay);
            if dot.reversed {
                queries.reverse();
            }
            let mut answers = Vec::new();
            for query in &queries {
                let aaaa = qtype(query) == 28;
                let (rcode, rdata): (u8, &[u8]) = match dot.zone {
                    Some(zone) => match zone.iter().find(|(n, _)| *n == qname(query)) {
                        Some(_) if aaaa => (0, &[]),
                        Some((_, ip)) => (0, ip),
                        None => (3, &[]),
                    },
                    None if aaaa => (
                        0,
                        &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                    ),
                    None => (0, &[192, 0, 2, 1]),
                };
                answers.push(dns_response(query, rcode, rdata));
            }
            if dot.wrong_id {
                let id = u16::from_be_bytes([answers[0][0], answers[0][1]]);
                let other = u16::from_be_bytes([queries[1][0], queries[1][1]]);
                let mut wrong = id ^ 0x5a5a;
                if wrong == other {
                    wrong ^= 1;
                }
                answers[0][..2].copy_from_slice(&wrong.to_be_bytes());
            }
            if dot.one_answer {
                answers.truncate(1);
            }
            let mut out = Vec::new();
            for answer in &answers {
                out.extend_from_slice(&u16::try_from(answer.len()).unwrap().to_be_bytes());
                out.extend_from_slice(answer);
            }
            if s.write_all(&out).is_err() || s.flush().is_err() {
                return;
            }
            if dot.one_answer || dot.closes {
                s.conn.send_close_notify();
                if s.flush().is_ok() {
                    close(c);
                }
                return;
            }
        }
    });
    (port, connections)
}

/// An HTTP request: its head, and its body by `Content-Length`.
fn read_request(s: &mut impl Read) -> Option<Request> {
    let mut data = read_head(s)?;
    let end = data.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let head = String::from_utf8(data[..end].to_vec()).ok()?;
    let length: usize = head.split("\r\n").find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse().ok())?
    })?;
    let mut body = data.split_off(end);
    let mut buf = [0u8; 4096];
    while body.len() < length {
        let n = s.read(&mut buf).ok()?;
        if n == 0 {
            return None;
        }
        body.extend_from_slice(&buf[..n]);
    }
    body.truncate(length);
    Some((head, body))
}

/// The name a DNS query (a header and one question) asks for, in lower
/// case, without a trailing dot.
pub fn qname(query: &[u8]) -> String {
    let mut labels = Vec::new();
    let mut at = 12;
    while let Some(&n) = query.get(at)
        && n != 0
    {
        let label = query
            .get(at + 1..at + 1 + usize::from(n))
            .unwrap_or_default();
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        at += 1 + usize::from(n);
    }
    labels.join(".")
}

/// Where the question of a DNS query ends (an EDNS record can follow).
fn question_end(query: &[u8]) -> usize {
    let mut at = 12;
    while let Some(&n) = query.get(at)
        && n != 0
    {
        at += 1 + usize::from(n);
    }
    at + 5
}

/// The record type a DNS query asks for (1: A, 28: AAAA).
pub fn qtype(query: &[u8]) -> u16 {
    let end = question_end(query);
    u16::from_be_bytes([query[end - 4], query[end - 3]])
}

/// The response to a DNS `query`: `rcode` and,
/// when `rdata` is not empty, one record of the asked type with it.
fn dns_response(query: &[u8], rcode: u8, rdata: &[u8]) -> Vec<u8> {
    let mut m = query[..2].to_vec();
    m.extend_from_slice(&(0x8180 | u16::from(rcode)).to_be_bytes());
    m.extend_from_slice(&[0, 1, 0, u8::from(!rdata.is_empty()), 0, 0, 0, 0]);
    m.extend_from_slice(&query[12..question_end(query)]);
    if !rdata.is_empty() {
        // The question's name by pointer, the type, IN, TTL 60.
        m.extend_from_slice(&[0xc0, 12]);
        m.extend_from_slice(&qtype(query).to_be_bytes());
        m.extend_from_slice(&[0, 1, 0, 0, 0, 60, 0, rdata.len() as u8]);
        m.extend_from_slice(rdata);
    }
    m
}
