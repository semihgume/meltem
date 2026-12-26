//! End-to-end tests of `meltem diagnose` and `meltem search` on loopback,
//! against a test server built here with rustls.
//!
//! The server can play a censor on the client's first TLS record: when the
//! record holds the name `blocked.example` it resets the connection or
//! drops it silently, and it can keep resetting every new connection for a
//! while after (a residual block). A userspace server cannot see TCP
//! segment boundaries, but it sees TLS record boundaries: `tlsrec@host+1`
//! puts the name across two records, so the censor misses it, and the
//! TCP-level splits do not. The certificates are in `tests/fixtures`. A
//! DNS-over-HTTPS server with the same certificate (in `tests/common`)
//! answers the lookups of `diagnose --dns-upstream`; behind the same
//! censor, named `blocked.example`, it is reached only through a profile's
//! strategy.
//!
//! Every command runs with `XDG_CONFIG_HOME` and `XDG_STATE_HOME` set to a
//! directory of the test, so nothing of the developer's is read or written.

mod common;

use std::io::{self, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{
    ALLOWED, BLOCKED, Doh, Dot, censored_doh_server, close, contains, doh_server, dot_server,
    feed_record, first_record, fixture, read_head, reset, serve, server_config,
};
use rustls::{ServerConfig, ServerConnection};
use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_meltem");

/// A fatal `decode_error` alert, as a server that takes no split record
/// sends it.
const DECODE_ERROR: &[u8] = &[0x15, 3, 3, 0, 2, 2, 50];

/// A fresh, empty directory for one test.
fn test_dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("probe-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The empty config home most tests run with.
fn empty_xdg() -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("probe-empty-xdg");
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// `meltem` with `XDG_CONFIG_HOME=xdg`.
fn meltem(xdg: &Path) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.env("XDG_CONFIG_HOME", xdg)
        .env("XDG_STATE_HOME", xdg.join("state"))
        .env_remove("MELTEM_LOG")
        .stdin(Stdio::null());
    cmd
}

/// A loopback port nothing listens on: connects to it are refused.
fn refused_port() -> u16 {
    // Bound and never listening: connects are refused, and the port is not
    // given to another test's listener while this test runs (a closed
    // port could be: its connect would then reach that listener).
    let s = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
    s.bind(&std::net::SocketAddr::from(([127, 0, 0, 1], 0)).into())
        .unwrap();
    let port = s.local_addr().unwrap().as_socket().unwrap().port();
    std::mem::forget(s);
    port
}

// ---------------------------------------------------------------------------
// The test servers

/// What the censor does to a first record that holds [`BLOCKED`].
#[derive(Debug, Clone, Copy)]
enum Action {
    /// Reset the connection (SO_LINGER 0, then close).
    Reset,
    /// Never answer: read and discard until the client closes.
    Drop,
}

/// How a test server behaves.
#[derive(Debug, Clone, Copy, Default)]
struct Behaviour {
    /// The censor on the first TLS record.
    censor: Option<Action>,
    /// After a censor action, reset every new connection at once for this
    /// long.
    residual: Option<Duration>,
    /// Answer a ClientHello split over several records with a
    /// `decode_error` alert.
    reject_fragmented: bool,
    /// Reset every connection at once.
    reset_all: bool,
    /// The residual block is already on when the server starts (left by an
    /// earlier client, as after a browser's attempt).
    residual_at_start: bool,
}

struct Shared {
    behaviour: Behaviour,
    tls: Arc<ServerConfig>,
    /// The end of the residual block, once a censor action armed it.
    residual_until: Mutex<Option<Instant>>,
}

impl Shared {
    fn in_residual(&self) -> bool {
        self.residual_until
            .lock()
            .unwrap()
            .is_some_and(|until| Instant::now() < until)
    }
}

/// A TLS server on loopback that behaves as `b` says; returns its port.
fn tls_server(b: Behaviour) -> u16 {
    let armed = match (b.residual_at_start, b.residual) {
        (true, Some(r)) => Some(Instant::now() + r),
        _ => None,
    };
    let shared = Arc::new(Shared {
        behaviour: b,
        tls: server_config(),
        residual_until: Mutex::new(armed),
    });
    serve(move |c| tls_connection(c, &shared))
}

/// A plain-HTTP server on loopback: a request for [`BLOCKED`] gets a 451
/// block page, any other a 200.
fn http_server() -> u16 {
    serve(|mut c| {
        let Some(head) = read_head(&mut c) else {
            return;
        };
        let page: &[u8] = if contains(&head.to_ascii_lowercase(), BLOCKED.as_bytes()) {
            b"HTTP/1.1 451 Unavailable For Legal Reasons\r\nContent-Length: 10\r\nConnection: close\r\n\r\nblock-page"
        } else {
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
        };
        if c.write_all(page).is_ok() {
            close(c);
        }
    })
}

/// A plain-HTTP server on loopback that answers a request for [`BLOCKED`]
/// with a redirect to a censor's warning page, any other with a 200.
fn redirect_server() -> u16 {
    serve(|mut c| {
        let Some(head) = read_head(&mut c) else {
            return;
        };
        let page: &[u8] = if contains(&head.to_ascii_lowercase(), BLOCKED.as_bytes()) {
            b"HTTP/1.1 302 Found\r\nLocation: http://warning.example/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        } else {
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
        };
        if c.write_all(page).is_ok() {
            close(c);
        }
    })
}

fn tls_connection(mut c: TcpStream, shared: &Shared) {
    let b = shared.behaviour;
    if b.reset_all || shared.in_residual() {
        reset(c);
        return;
    }
    let Some((header, body)) = first_record(&mut c) else {
        return;
    };
    if let Some(action) = b.censor
        && contains(&body, BLOCKED.as_bytes())
    {
        if let Some(r) = b.residual {
            *shared.residual_until.lock().unwrap() = Some(Instant::now() + r);
        }
        match action {
            Action::Reset => reset(c),
            Action::Drop => {
                let _ = io::copy(&mut c, &mut io::sink());
            }
        }
        return;
    }
    if b.reject_fragmented && header[0] == 22 && body.len() >= 4 && body[0] == 1 {
        let length = usize::from(body[1]) << 16 | usize::from(body[2]) << 8 | usize::from(body[3]);
        if body.len() < length + 4 {
            if c.write_all(DECODE_ERROR).is_ok() {
                close(c);
            }
            return;
        }
    }

    // TLS, from the record already read on.
    let Ok(mut conn) = ServerConnection::new(shared.tls.clone()) else {
        return;
    };
    if !feed_record(&mut conn, &mut c, &header, &body) {
        return;
    }
    let mut tls = rustls::Stream::new(&mut conn, &mut c);
    let Some(head) = read_head(&mut tls) else {
        return;
    };
    let path = head
        .split(|&b| b == b' ')
        .nth(1)
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .unwrap_or_default();
    let ok = match path.as_str() {
        "/" => respond(&mut tls, "200 OK", b"hello from the test server\n"),
        "/big" => respond(&mut tls, "200 OK", &[b'x'; 40_000]),
        "/freeze" => {
            // 20000 of the 100000 bytes the header promises, then nothing
            // until the client gives up.
            let head = "HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n";
            if tls.write_all(head.as_bytes()).is_ok()
                && tls.write_all(&[b'x'; 20_000]).is_ok()
                && tls.flush().is_ok()
            {
                let _ = io::copy(&mut tls, &mut io::sink());
            }
            return;
        }
        _ => respond(&mut tls, "404 Not Found", b"not found\n"),
    };
    if ok {
        tls.conn.send_close_notify();
        if tls.flush().is_ok() {
            close(c);
        }
    }
}

/// Write a whole response with `Content-Length`.
fn respond(s: &mut impl Write, status: &str, body: &[u8]) -> bool {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes()).is_ok() && s.write_all(body).is_ok() && s.flush().is_ok()
}

// ---------------------------------------------------------------------------
// Running meltem

/// The options every probe runs with, except the configuration source and
/// the trust root.
fn common(port: u16) -> Vec<String> {
    [
        "--resolve",
        &format!("{BLOCKED}=127.0.0.1"),
        "--port",
        &port.to_string(),
        "--control-name",
        ALLOWED,
        "--gap",
        "10ms",
        "--recheck",
        "200ms",
        "--json",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect()
}

fn cacert() -> Vec<String> {
    vec![
        "--cacert".to_owned(),
        fixture("ca.pem").to_str().unwrap().to_owned(),
    ]
}

/// Run `meltem SUB blocked.example ARGS` to its end. `diagnose` must
/// succeed; `search` exits with 0 or 1 (no winner), checked in [`probe`].
fn run(sub: &str, args: &[String]) -> Output {
    let mut named = vec![BLOCKED.to_owned()];
    named.extend_from_slice(args);
    run_named(sub, &named)
}

/// [`run`] with the name to test among `args`.
fn run_named(sub: &str, args: &[String]) -> Output {
    let out = meltem(&empty_xdg())
        .arg(sub)
        .args(args)
        .output()
        .expect("run meltem");
    let expected = if sub == "search" {
        &[0, 1][..]
    } else {
        &[0][..]
    };
    assert!(
        out.status.code().is_some_and(|c| expected.contains(&c)),
        "meltem {sub} failed: {}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn json(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "not JSON ({e}):\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

/// `meltem SUB` with the common options, `--no-config`, the test CA and
/// `extra`; the parsed JSON report.
fn probe(sub: &str, port: u16, extra: &[&str]) -> Value {
    let mut args = common(port);
    args.push("--no-config".to_owned());
    args.extend(cacert());
    args.extend(extra.iter().map(|s| (*s).to_owned()));
    let out = run(sub, &args);
    let report = json(&out);
    if sub == "search" {
        let code = if report["result"] == "winner" { 0 } else { 1 };
        assert_eq!(out.status.code(), Some(code), "{report:#}");
    }
    report
}

/// The tolerance entry of `family`.
fn tolerance<'a>(report: &'a Value, family: &str) -> &'a Value {
    report["tolerance"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["family"] == family)
        .unwrap_or_else(|| panic!("no {family} in {report:#}"))
}

/// The `try` probes of a search report.
fn tries(report: &Value) -> Vec<&Value> {
    report["probes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| p["kind"] == "try")
        .collect()
}

// ---------------------------------------------------------------------------
// diagnose

#[test]
fn diagnose_an_open_site() {
    let port = tls_server(Behaviour::default());
    let r = probe("diagnose", port, &["--path", "/big"]);
    assert_eq!(r["verdict"]["result"], "open", "{r:#}");
    assert_eq!(r["volume"]["result"], "clear", "{r:#}");
    assert_eq!(r["plain"]["status"], 200, "{r:#}");
    assert_eq!(r["control"]["result"], "ok", "{r:#}");
    assert_eq!(r["control"]["name"], ALLOWED, "{r:#}");
    let families = r["tolerance"].as_array().unwrap();
    assert!(families.iter().all(|t| t["tolerated"] == true), "{r:#}");
    // Both families are there (tolerance() panics otherwise).
    tolerance(&r, "split");
    tolerance(&r, "tlsrec");
    // The server's kernel drops the signed fake, and the handshake goes on
    // with the real hello.
    let fake = tolerance(&r, "fake");
    assert_eq!(fake["strategy"], "fake@endhost;md5sig", "{r:#}");
    assert_eq!(fake["tolerated"], true, "{r:#}");
    assert_eq!(r["residual"]["result"], "not_checked", "{r:#}");
    assert_eq!(r["dns"]["source"], "resolve", "{r:#}");
    assert_eq!(r["dns"]["compared"], false, "{r:#}");
    // No DoH lookup without --dns-upstream.
    assert!(r["dns"].get("lookup").is_none(), "{r:#}");
    assert_eq!(r["address"], "127.0.0.1", "{r:#}");
    // Loopback: the SYN with TTL 1 reaches the server; nothing to locate.
    let hops = &r["hops"];
    assert_eq!(hops["method"], "tcp_syn", "{r:#}");
    assert_eq!(hops["distance"], 1, "{r:#}");
    assert_eq!(hops["path"], serde_json::json!(["127.0.0.1"]), "{r:#}");
    assert_eq!(hops["dpi"]["result"], "skipped", "{r:#}");
    assert_eq!(
        hops["dpi"]["reason"], "not a name block (verdict open)",
        "{r:#}"
    );
}

#[test]
fn diagnose_a_reset_on_the_name() {
    let port = tls_server(Behaviour {
        censor: Some(Action::Reset),
        ..Behaviour::default()
    });
    let r = probe("diagnose", port, &[]);
    assert_eq!(r["verdict"]["result"], "name_based", "{r:#}");
    assert_eq!(r["verdict"]["event"], "rst", "{r:#}");
    assert_eq!(r["residual"]["result"], "none", "{r:#}");
    assert_eq!(r["volume"]["result"], "not_measured", "{r:#}");
    assert_eq!(r["plain"]["result"], "refused", "{r:#}");
    // The test server is the censor: it resets the hello with TTL 1, at
    // the server's own distance.
    let hops = &r["hops"];
    assert_eq!(hops["distance"], 1, "{r:#}");
    let dpi = &hops["dpi"];
    assert_eq!(dpi["result"], "located", "{r:#}");
    assert_eq!(dpi["reaction"], "rst", "{r:#}");
    assert_eq!(dpi["ttl"], 1, "{r:#}");
    assert_eq!(dpi["nearest_hop"], 1, "{r:#}");
    assert_eq!(dpi["last_expired_hop"], 0, "{r:#}");
    assert_eq!(dpi["last_expired"], Value::Null, "{r:#}");
    assert_eq!(dpi["next_hop"], "127.0.0.1", "{r:#}");
    assert_eq!(dpi["icmp_at_reaction"], false, "{r:#}");
    assert_eq!(dpi["ttl_trick"], false, "{r:#}");
    assert_eq!(
        dpi["probes"],
        serde_json::json!([{"ttl": 1, "result": "rst", "ms": dpi["probes"][0]["ms"]}]),
        "{r:#}"
    );
    assert_eq!(dpi["residual"]["result"], "none", "{r:#}");
}

#[test]
fn diagnose_without_the_hop_step() {
    let port = tls_server(Behaviour {
        censor: Some(Action::Reset),
        ..Behaviour::default()
    });
    let r = probe("diagnose", port, &["--no-hops"]);
    assert_eq!(r["verdict"]["result"], "name_based", "{r:#}");
    assert_eq!(
        r["hops"],
        serde_json::json!({
            "method": null,
            "distance": null,
            "path": [],
            "dpi": {"result": "skipped", "reason": "--no-hops"}
        }),
        "{r:#}"
    );
}

#[test]
fn diagnose_a_silent_drop_on_the_name() {
    let port = tls_server(Behaviour {
        censor: Some(Action::Drop),
        ..Behaviour::default()
    });
    let dir = test_dir("silent-drop");
    let config = dir.join("config.toml");
    std::fs::write(
        &config,
        "schema = 1\n\n[engine]\nno_response_timeout = \"1s\"\n",
    )
    .unwrap();
    let mut args = common(port);
    args.extend(cacert());
    args.extend(["--config".to_owned(), config.to_str().unwrap().to_owned()]);
    let started = Instant::now();
    let r = json(&run("diagnose", &args));
    assert_eq!(r["verdict"]["result"], "name_based", "{r:#}");
    assert_eq!(r["verdict"]["event"], "no_response", "{r:#}");
    // Silent with the name at TTL 1, an answer with the harmless one.
    let dpi = &r["hops"]["dpi"];
    assert_eq!(dpi["result"], "located", "{r:#}");
    assert_eq!(dpi["reaction"], "drop", "{r:#}");
    assert_eq!(dpi["ttl"], 1, "{r:#}");
    assert_eq!(dpi["probes"][1]["control"], true, "{r:#}");
    assert_eq!(dpi["probes"][1]["result"], "reached", "{r:#}");
    // Then the name once more: a second silence confirms the drop.
    assert_eq!(dpi["probes"][2]["result"], "silent", "{r:#}");
    assert_eq!(dpi["probes"].as_array().unwrap().len(), 3, "{r:#}");
    // The file's 1 s, not the default 4 s (the hop step adds its own two
    // 1 s silent probes; the run takes about 3 s).
    assert!(started.elapsed() < Duration::from_secs(5), "{r:#}");
}

#[test]
fn diagnose_measures_a_residual_block() {
    let port = tls_server(Behaviour {
        censor: Some(Action::Reset),
        residual: Some(Duration::from_secs(2)),
        ..Behaviour::default()
    });
    let r = probe("diagnose", port, &[]);
    assert_eq!(r["verdict"]["result"], "name_based", "{r:#}");
    assert_eq!(r["residual"]["result"], "cleared", "{r:#}");
    let secs = r["residual"]["secs"].as_u64().unwrap();
    assert!((1..=4).contains(&secs), "{r:#}");
    // The address got through again: tolerance was measured.
    assert!(tolerance(&r, "split")["tolerated"] == true, "{r:#}");
    // The located probe set the block off again; it is waited out too.
    let dpi = &r["hops"]["dpi"];
    assert_eq!(dpi["result"], "located", "{r:#}");
    assert_eq!(dpi["residual"]["result"], "cleared", "{r:#}");
}

#[test]
fn diagnose_waits_out_a_block_left_from_earlier() {
    // The address is blocked when the run starts: not an IP block.
    let port = tls_server(Behaviour {
        censor: Some(Action::Reset),
        residual: Some(Duration::from_secs(2)),
        residual_at_start: true,
        ..Behaviour::default()
    });
    let r = probe("diagnose", port, &[]);
    assert_eq!(r["start"]["result"], "cleared", "{r:#}");
    let secs = r["start"]["secs"].as_u64().unwrap();
    assert!(secs <= 3, "{r:#}");
    assert_eq!(r["control"]["result"], "ok", "{r:#}");
    assert_eq!(r["verdict"]["result"], "name_based", "{r:#}");
    assert_eq!(r["residual"]["result"], "cleared", "{r:#}");
}

#[test]
fn diagnose_finds_a_server_that_rejects_tlsrec() {
    let port = tls_server(Behaviour {
        reject_fragmented: true,
        ..Behaviour::default()
    });
    let r = probe("diagnose", port, &[]);
    let tlsrec = tolerance(&r, "tlsrec");
    assert_eq!(tlsrec["tolerated"], false, "{r:#}");
    assert_eq!(tlsrec["result"], "tls_alert(50)", "{r:#}");
    assert_eq!(tolerance(&r, "split")["tolerated"], true, "{r:#}");
    assert_eq!(r["verdict"]["result"], "open", "{r:#}");
}

#[test]
fn diagnose_sees_a_frozen_response() {
    let port = tls_server(Behaviour::default());
    let r = probe("diagnose", port, &["--path", "/freeze", "--stall", "500ms"]);
    assert_eq!(r["volume"]["result"], "frozen", "{r:#}");
    assert_eq!(r["plain"]["end"], "stalled", "{r:#}");

    let r = probe("diagnose", port, &["--path", "/"]);
    assert_eq!(r["volume"]["result"], "small", "{r:#}");
    assert_eq!(r["plain"]["end"], "complete", "{r:#}");
}

#[test]
fn diagnose_without_the_ca_reports_the_certificate() {
    let port = tls_server(Behaviour::default());
    let mut args = common(port);
    args.push("--no-config".to_owned());
    let r = json(&run("diagnose", &args));
    assert_eq!(r["verdict"]["result"], "certificate", "{r:#}");
    assert_eq!(r["plain"]["result"], "certificate", "{r:#}");
}

#[test]
fn diagnose_a_closed_port() {
    let r = probe("diagnose", refused_port(), &["--residual-max", "1s"]);
    assert_eq!(r["verdict"]["result"], "no_tcp", "{r:#}");
    assert_eq!(r["tcp"][0]["result"], "refused", "{r:#}");
    // The control probe waited for a block left from earlier.
    assert_eq!(r["start"]["result"], "lasting", "{r:#}");
    assert_eq!(r["control"]["result"], "connect_error", "{r:#}");
    assert!(r["address"].is_null(), "{r:#}");
    let text = r["verdict"]["text"].as_str().unwrap();
    assert!(text.contains("residual block longer than"), "{r:#}");
}

#[test]
fn diagnose_plain_http_block_page() {
    let port = http_server();
    let r = probe("diagnose", port, &["--proto", "http"]);
    assert_eq!(r["proto"], "http", "{r:#}");
    assert_eq!(r["control"]["result"], "ok", "{r:#}");
    assert_eq!(r["verdict"]["result"], "name_based", "{r:#}");
    assert_eq!(r["verdict"]["event"], "http_block(451)", "{r:#}");
    assert_eq!(r["hops"]["dpi"]["reaction"], "http_block", "{r:#}");
    assert_eq!(r["hops"]["dpi"]["ttl"], 1, "{r:#}");
}

#[test]
fn diagnose_reads_a_redirect_to_a_block_host_as_the_engine_does() {
    let port = redirect_server();
    // No list: the redirect is the site's answer.
    let r = probe("diagnose", port, &["--proto", "http"]);
    assert_eq!(r["verdict"]["result"], "open", "{r:#}");
    // With engine.block_hosts: a block on the name, as in `meltem run`.
    let dir = test_dir("redirect");
    let config = dir.join("config.toml");
    std::fs::write(
        &config,
        "schema = 1\n\n[engine]\nblock_hosts = [\"warning.example\"]\n",
    )
    .unwrap();
    let mut args = common(port);
    args.extend(["--proto".to_owned(), "http".to_owned()]);
    args.extend(["--config".to_owned(), config.to_str().unwrap().to_owned()]);
    let r = json(&run("diagnose", &args));
    assert_eq!(r["verdict"]["result"], "name_based", "{r:#}");
    assert_eq!(r["verdict"]["event"], "http_block(302)", "{r:#}");
}

#[test]
fn diagnose_prints_text_without_json() {
    let port = tls_server(Behaviour::default());
    let args: Vec<String> = common(port)
        .into_iter()
        .filter(|a| a != "--json")
        .chain(["--no-config".to_owned()])
        .chain(cacert())
        .collect();
    let out = run("diagnose", &args);
    let text = String::from_utf8(out.stdout).unwrap();
    for key in ["target", "verdict", "next"] {
        assert!(
            text.lines()
                .any(|l| l.split_whitespace().next() == Some(key)),
            "no {key} line:\n{text}"
        );
    }
    let verdict = text.lines().find(|l| l.starts_with("verdict")).unwrap();
    assert!(verdict.contains("open"), "{text}");
    let hops = text.lines().find(|l| l.starts_with("hops")).unwrap();
    assert!(hops.ends_with("1: 127.0.0.1 (TCP SYN trace)"), "{text}");
    assert_eq!(
        dns_line(&text),
        "127.0.0.1 (--resolve); not compared with a DNS server of yours ([dns] or --dns-upstream)"
    );
}

/// The value of the text report's `dns` line.
fn dns_line(text: &str) -> &str {
    text.lines()
        .find_map(|l| l.strip_prefix("dns "))
        .unwrap_or_else(|| panic!("no dns line:\n{text}"))
        .trim_start()
}

/// `diagnose --dns-upstream` with the DoH server at `doh_port`, named
/// [`ALLOWED`], and no configuration: the JSON report's `dns` object and
/// the text report's `dns` line.
fn diagnose_doh(doh_port: u16) -> (Value, String) {
    diagnose_doh_via(doh_port, ALLOWED, &["--no-config"])
}

/// [`diagnose_doh`] with the server named `name` and the configuration
/// `source` gives (`--no-config`, or `--config FILE`).
fn diagnose_doh_via(doh_port: u16, name: &str, source: &[&str]) -> (Value, String) {
    let port = tls_server(Behaviour::default());
    let upstream = format!("https://{name}:{doh_port}/dns-query@127.0.0.1");
    let mut args = common(port);
    args.extend(cacert());
    args.extend(source.iter().map(|s| (*s).to_owned()));
    args.extend(["--no-hops", "--dns-upstream", upstream.as_str()].map(String::from));
    let r = json(&run("diagnose", &args));
    // The rest of the report is there as without the lookup.
    assert_eq!(r["verdict"]["result"], "open", "{r:#}");
    args.retain(|a| a != "--json");
    let text = String::from_utf8(run("diagnose", &args).stdout).unwrap();
    // The address is --resolve's: the system resolver is not asked and
    // nothing is compared.
    let dns = &r["dns"];
    assert_eq!(dns["source"], "resolve", "{dns:#}");
    assert_eq!(dns["compared"], false, "{dns:#}");
    for absent in ["verdict", "system", "check"] {
        assert!(dns.get(absent).is_none(), "{absent}: {dns:#}");
    }
    (dns.clone(), dns_line(&text).to_owned())
}

#[test]
fn diagnose_looks_the_name_up_over_doh() {
    let (doh, requests) = doh_server(Doh::Answer);
    let (dns, line) = diagnose_doh(doh);
    assert_eq!(
        dns["lookup"],
        serde_json::json!({
            "upstream": ALLOWED,
            "transport": "doh",
            "addresses": ["192.0.2.1", "2001:db8::1"],
            "rcode": 0,
            "error": null
        }),
        "{dns:#}"
    );
    assert_eq!(dns["compared"], false, "{dns:#}");
    assert_eq!(
        line,
        "127.0.0.1 (--resolve); DoH allowed.example: 192.0.2.1, 2001:db8::1"
    );
    // An A and an AAAA query per run, each a POST.
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 4, "{requests:?}");
    let mut types: Vec<u16> = Vec::new();
    for (head, query) in requests.iter() {
        assert!(head.starts_with("POST /dns-query HTTP/1.1\r\n"), "{head}");
        for field in [
            format!("Host: {ALLOWED}:{doh}"),
            "Content-Type: application/dns-message".to_owned(),
            "Accept: application/dns-message".to_owned(),
            format!("Content-Length: {}", query.len()),
        ] {
            assert!(
                head.contains(&format!("\r\n{field}\r\n")),
                "{field}: {head}"
            );
        }
        // Id 0, one question for blocked.example.
        assert_eq!(query[..2], [0, 0], "{query:02x?}");
        assert_eq!(
            query[12..29],
            *b"\x07blocked\x07example\x00",
            "{query:02x?}"
        );
        types.push(u16::from_be_bytes([query[29], query[30]]));
    }
    types.sort_unstable();
    assert_eq!(types, [1, 1, 28, 28]);
}

/// The first server of the file's `[dns]` is asked without an option, and
/// the report names it as the file does, not by its host name.
#[test]
fn diagnose_and_search_ask_the_dns_server_of_the_configuration() {
    let (doh, requests) = doh_server(Doh::Answer);
    let port = http_server();
    let file = test_dir("diagnose-dns").join("config.toml");
    std::fs::write(
        &file,
        format!(
            "schema = 1\n[dns]\ncacert = [\"{}\"]\n[[dns.upstream]]\nname = \"home\"\n\
             url = \"https://{ALLOWED}:{doh}/dns-query\"\nbootstrap = [\"127.0.0.1\"]\n",
            fixture("ca.pem").display()
        ),
    )
    .unwrap();
    let port = port.to_string();
    let with = |name: &str, more: &[&str]| {
        let mut args: Vec<String> = [
            name,
            "--proto",
            "http",
            "--port",
            &port,
            "--gap",
            "10ms",
            "--json",
            "--config",
            file.to_str().unwrap(),
        ]
        .map(String::from)
        .to_vec();
        args.extend(more.iter().map(|s| (*s).to_owned()));
        args
    };
    let mut asked = 0;
    for (command, more) in [("diagnose", &["--no-hops"][..]), ("search", &[])] {
        let r = json(&run_named(command, &with("localhost", more)));
        assert_eq!(r["dns"]["lookup"]["upstream"], "home", "{r:#}");
        assert_eq!(r["dns"]["lookup"]["addresses"][0], "192.0.2.1", "{r:#}");
        assert!(!r.to_string().contains(ALLOWED), "{r:#}");
        let before = std::mem::replace(&mut asked, requests.lock().unwrap().len());
        assert!(asked > before, "{command}");
        // Not for a name whose address is given.
        let given = [more, &["--resolve", "localhost=127.0.0.1"]].concat();
        let r = json(&run_named(command, &with("localhost", &given)));
        assert!(r["dns"].get("lookup").is_none(), "{r:#}");
        assert_eq!(r["dns"]["source"], "resolve", "{r:#}");
        assert_eq!(requests.lock().unwrap().len(), asked, "{command}");
    }
}

#[test]
fn diagnose_reports_a_doh_query_that_failed_alone() {
    let (doh, _) = doh_server(Doh::NoAaaa);
    let (dns, line) = diagnose_doh(doh);
    assert_eq!(
        dns["lookup"],
        serde_json::json!({
            "upstream": ALLOWED,
            "transport": "doh",
            "addresses": ["192.0.2.1"],
            "rcode": 0,
            "error": null,
            "partial": {"type": "AAAA", "error": "http_status", "detail": "HTTP 500"}
        }),
        "{dns:#}"
    );
    assert_eq!(
        line,
        "127.0.0.1 (--resolve); DoH allowed.example: 192.0.2.1 (AAAA query failed: http_status: HTTP 500)"
    );
}

#[test]
fn diagnose_reports_a_name_doh_does_not_know() {
    let (doh, _) = doh_server(Doh::NoSuchName);
    let (dns, line) = diagnose_doh(doh);
    assert_eq!(
        dns["lookup"],
        serde_json::json!({
            "upstream": ALLOWED,
            "transport": "doh",
            "addresses": [],
            "rcode": 3,
            "error": null
        }),
        "{dns:#}"
    );
    assert_eq!(
        line,
        "127.0.0.1 (--resolve); DoH allowed.example: no such name"
    );
}

#[test]
fn diagnose_reports_a_doh_server_error() {
    let (doh, _) = doh_server(Doh::ServerError);
    let (dns, line) = diagnose_doh(doh);
    assert_eq!(
        dns["lookup"],
        serde_json::json!({
            "upstream": ALLOWED,
            "transport": "doh",
            "addresses": [],
            "rcode": null,
            "error": "http_status",
            "detail": "HTTP 500"
        }),
        "{dns:#}"
    );
    assert_eq!(
        line,
        "127.0.0.1 (--resolve); DoH allowed.example: failed (http_status: HTTP 500)"
    );
}

#[test]
fn diagnose_refuses_a_doh_answer_of_another_type() {
    let (doh, _) = doh_server(Doh::WrongType);
    let (dns, line) = diagnose_doh(doh);
    assert_eq!(dns["lookup"]["error"], "bad_content_type", "{dns:#}");
    assert_eq!(dns["lookup"]["addresses"], serde_json::json!([]), "{dns:#}");
    assert_eq!(
        line,
        "127.0.0.1 (--resolve); DoH allowed.example: failed (bad_content_type: Content-Type text/plain)"
    );
}

#[test]
fn diagnose_reports_a_doh_server_it_cannot_reach() {
    let doh = refused_port();
    let (dns, line) = diagnose_doh(doh);
    assert_eq!(dns["lookup"]["error"], "connect_error", "{dns:#}");
    assert_eq!(dns["lookup"]["rcode"], Value::Null, "{dns:#}");
    assert_eq!(
        line,
        format!(
            "127.0.0.1 (--resolve); DoH allowed.example: failed (connect_error: no TCP connection to 127.0.0.1:{doh}: refused)"
        )
    );
}

/// A configuration whose profile `doh` takes TLS connections to
/// [`BLOCKED`] (the censored DoH server's name) with `chain`, in a file of
/// the test `test`.
fn doh_profile(test: &str, chain: &str) -> PathBuf {
    let file = test_dir(test).join("config.toml");
    let config = format!(
        "schema = 1\n\n\
         [[strategy]]\nname = \"plain\"\nops = []\n\n\
         [[strategy]]\nname = \"split-host\"\nops = [ {{ op = \"split\", at = \"host+1\" }} ]\n\n\
         [[strategy]]\nname = \"tlsrec-host\"\nops = [ {{ op = \"tlsrec\", at = \"host+1\" }} ]\n\n\
         [[profile]]\nname = \"doh\"\n\
         match = {{ hostlist = [\"{BLOCKED}\"], proto = \"tls\" }}\nchain = [{chain}]\n"
    );
    std::fs::write(&file, config).unwrap();
    file
}

#[test]
fn diagnose_reaches_a_blocked_doh_server_with_a_strategy() {
    let config = doh_profile("doh-strategy", r#""plain", "tlsrec-host""#);
    let source = ["--config", config.to_str().unwrap()];
    // Without the censor plain sending works: the attempt is listed, the
    // line is as without a profile.
    let (doh, _) = doh_server(Doh::Answer);
    let (dns, line) = diagnose_doh_via(doh, BLOCKED, &source);
    assert_eq!(
        dns["lookup"]["attempts"],
        serde_json::json!(["plain:ok"]),
        "{dns:#}"
    );
    assert!(dns["lookup"].get("strategy").is_none(), "{dns:#}");
    assert_eq!(
        line,
        "127.0.0.1 (--resolve); DoH blocked.example: 192.0.2.1, 2001:db8::1"
    );

    let (doh, requests) = censored_doh_server(Doh::Answer);
    let (dns, line) = diagnose_doh_via(doh, BLOCKED, &source);
    assert_eq!(
        dns["lookup"],
        serde_json::json!({
            "upstream": BLOCKED,
            "transport": "doh",
            "strategy": "tlsrec-host",
            "attempts": ["plain:rst", "tlsrec-host:ok"],
            "addresses": ["192.0.2.1", "2001:db8::1"],
            "rcode": 0,
            "error": null
        }),
        "{dns:#}"
    );
    assert_eq!(
        line,
        "127.0.0.1 (--resolve); DoH blocked.example (with tlsrec-host): 192.0.2.1, 2001:db8::1"
    );
    // Per run, the A query's plain attempt is reset before any request;
    // then one request per query, the AAAA one at once with tlsrec.
    assert_eq!(requests.lock().unwrap().len(), 4);
}

#[test]
fn diagnose_names_the_attempts_when_no_strategy_reaches_the_doh_server() {
    let (doh, requests) = censored_doh_server(Doh::Answer);
    // A TCP split does not hide the name from a censor of the first record.
    let config = doh_profile("doh-blocked", r#""plain", "split-host""#);
    let (dns, line) = diagnose_doh_via(doh, BLOCKED, &["--config", config.to_str().unwrap()]);
    let detail = "rst in answer to the TLS hello; attempts [plain:rst,split-host:rst]: every \
                  strategy of the chain failed";
    assert_eq!(
        dns["lookup"],
        serde_json::json!({
            "upstream": BLOCKED,
            "transport": "doh",
            "attempts": ["plain:rst", "split-host:rst"],
            "addresses": [],
            "rcode": null,
            "error": "refused",
            "detail": detail
        }),
        "{dns:#}"
    );
    assert_eq!(
        line,
        format!("127.0.0.1 (--resolve); DoH blocked.example: failed (refused: {detail})")
    );
    // Without a configuration: plain sending, as before.
    let (dns, line) = diagnose_doh_via(doh, BLOCKED, &["--no-config"]);
    assert_eq!(
        dns["lookup"],
        serde_json::json!({
            "upstream": BLOCKED,
            "transport": "doh",
            "addresses": [],
            "rcode": null,
            "error": "refused",
            "detail": "rst in answer to the TLS hello"
        }),
        "{dns:#}"
    );
    assert_eq!(
        line,
        "127.0.0.1 (--resolve); DoH blocked.example: failed (refused: rst in answer to the TLS hello)"
    );
    assert!(requests.lock().unwrap().is_empty());
}

/// `diagnose --dns-upstream tls://...` with the DoT server at `dot_port`
/// named `name`, as [`diagnose_doh_via`].
fn diagnose_dot_via(dot_port: u16, name: &str, source: &[&str]) -> (Value, String) {
    let port = tls_server(Behaviour::default());
    let upstream = format!("tls://{name}:{dot_port}@127.0.0.1");
    let mut args = common(port);
    args.extend(cacert());
    args.extend(source.iter().map(|s| (*s).to_owned()));
    args.extend(["--no-hops", "--dns-upstream", upstream.as_str()].map(String::from));
    let r = json(&run("diagnose", &args));
    assert_eq!(r["verdict"]["result"], "open", "{r:#}");
    args.retain(|a| a != "--json");
    let text = String::from_utf8(run("diagnose", &args).stdout).unwrap();
    let dns = &r["dns"];
    assert_eq!(dns["source"], "resolve", "{dns:#}");
    (dns.clone(), dns_line(&text).to_owned())
}

#[test]
fn diagnose_looks_the_name_up_over_dot() {
    let (dot, connections) = dot_server(Dot::default());
    let (dns, line) = diagnose_dot_via(dot, ALLOWED, &["--no-config"]);
    assert_eq!(
        dns["lookup"],
        serde_json::json!({
            "upstream": ALLOWED,
            "transport": "dot",
            "addresses": ["192.0.2.1", "2001:db8::1"],
            "rcode": 0,
            "error": null
        }),
        "{dns:#}"
    );
    assert_eq!(
        line,
        "127.0.0.1 (--resolve); DoT allowed.example: 192.0.2.1, 2001:db8::1"
    );
    // Both queries on one connection per run: A, then AAAA, each with its
    // own id, not 0.
    let connections = connections.lock().unwrap();
    assert_eq!(connections.len(), 2, "{connections:?}");
    for queries in connections.iter() {
        assert_eq!(queries.len(), 2);
        let types: Vec<u16> = queries
            .iter()
            .map(|q| u16::from_be_bytes([q[29], q[30]]))
            .collect();
        assert_eq!(types, [1, 28]);
        let ids: Vec<u16> = queries
            .iter()
            .map(|q| u16::from_be_bytes([q[0], q[1]]))
            .collect();
        assert!(ids[0] != 0 && ids[1] != 0 && ids[0] != ids[1], "{ids:?}");
        assert_eq!(queries[0][12..29], *b"\x07blocked\x07example\x00");
    }
}

#[test]
fn diagnose_reports_a_dot_connection_that_ends_after_one_answer() {
    let (dot, _) = dot_server(Dot {
        one_answer: true,
        reversed: true,
        ..Dot::default()
    });
    let (dns, line) = diagnose_dot_via(dot, ALLOWED, &["--no-config"]);
    let detail = "the connection closed before the answer";
    assert_eq!(
        dns["lookup"],
        serde_json::json!({
            "upstream": ALLOWED,
            "transport": "dot",
            "addresses": ["2001:db8::1"],
            "rcode": 0,
            "error": null,
            "partial": {"type": "A", "error": "bad_response", "detail": detail}
        }),
        "{dns:#}"
    );
    assert_eq!(
        line,
        format!(
            "127.0.0.1 (--resolve); DoT allowed.example: 2001:db8::1 (A query failed: bad_response: {detail})"
        )
    );
}

#[test]
fn diagnose_reaches_a_blocked_dot_server_with_a_strategy() {
    let config = doh_profile("dot-strategy", r#""plain", "tlsrec-host""#);
    let (dot, connections) = dot_server(Dot {
        censor: true,
        ..Dot::default()
    });
    let (dns, line) = diagnose_dot_via(dot, BLOCKED, &["--config", config.to_str().unwrap()]);
    assert_eq!(
        dns["lookup"],
        serde_json::json!({
            "upstream": BLOCKED,
            "transport": "dot",
            "strategy": "tlsrec-host",
            "attempts": ["plain:rst", "tlsrec-host:ok"],
            "addresses": ["192.0.2.1", "2001:db8::1"],
            "rcode": 0,
            "error": null
        }),
        "{dns:#}"
    );
    assert_eq!(
        line,
        "127.0.0.1 (--resolve); DoT blocked.example (with tlsrec-host): 192.0.2.1, 2001:db8::1"
    );
    // One walk per run: the reset hello, then one connection for both.
    assert_eq!(connections.lock().unwrap().len(), 2);
}

#[test]
fn diagnose_refuses_a_bad_dns_upstream() {
    for (upstream, why) in [
        ("http://dns.example/dns-query@127.0.0.1", "only https"),
        ("https://dns.example/dns-query", "after @ is required"),
        ("tls://dns.example/dns-query@127.0.0.1", "takes no path"),
        ("tls://dns.example", "after @ is required"),
    ] {
        let out = meltem(&empty_xdg())
            .args([
                "diagnose",
                BLOCKED,
                "--no-config",
                "--dns-upstream",
                upstream,
            ])
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{err}");
        assert!(err.contains(why), "{err}");
    }
    // At most once.
    let u = "https://dns.example/dns-query@127.0.0.1";
    let out = meltem(&empty_xdg())
        .args([
            "diagnose",
            BLOCKED,
            "--dns-upstream",
            u,
            "--dns-upstream",
            u,
        ])
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(err.contains("cannot be used multiple times"), "{err}");
}

// ---------------------------------------------------------------------------
// search

#[test]
fn search_finds_the_lightest_strategy() {
    let port = tls_server(Behaviour {
        censor: Some(Action::Reset),
        ..Behaviour::default()
    });
    let r = probe("search", port, &[]);
    assert_eq!(r["result"], "winner", "{r:#}");
    assert_eq!(r["winner"]["name"], "tlsrec-host", "{r:#}");
    assert_eq!(r["winner"]["level"], 2, "{r:#}");
    let seen: Vec<(&str, bool)> = tries(&r)
        .iter()
        .map(|p| (p["strategy"].as_str().unwrap(), p["ok"].as_bool().unwrap()))
        .collect();
    assert_eq!(
        seen,
        [
            ("plain", false),
            ("split-host", false),
            ("split-midsld", false),
            ("split-sniext", false),
            ("tlsrec-host", true),
            ("tlsrec-host", true),
            ("tlsrec-host", true),
        ],
        "{r:#}"
    );
    let snippet = r["snippet"].as_str().unwrap();
    assert!(snippet.contains(r#"op = "tlsrec""#), "{snippet}");
    assert!(
        snippet.contains(&format!(r#"hostlist = ["{BLOCKED}"]"#)),
        "{snippet}"
    );
}

#[test]
fn search_waits_out_a_residual_block() {
    let port = tls_server(Behaviour {
        censor: Some(Action::Reset),
        residual: Some(Duration::from_secs(2)),
        ..Behaviour::default()
    });
    let r = probe("search", port, &[]);
    assert_eq!(r["result"], "winner", "{r:#}");
    assert_eq!(r["winner"]["name"], "tlsrec-host", "{r:#}");
    assert!(r["residual_secs"].is_u64(), "{r:#}");

    let probes = r["probes"].as_array().unwrap();
    for (i, failed) in probes.iter().enumerate() {
        if failed["kind"] != "try" || failed["ok"] == true {
            continue;
        }
        let Some(j) = probes[i + 1..]
            .iter()
            .position(|p| p["kind"] == "try")
            .map(|k| i + 1 + k)
        else {
            continue;
        };
        assert!(
            probes[i + 1..j]
                .iter()
                .any(|p| p["kind"] == "control" && p["ok"] == true),
            "no control got through between probes {i} and {j}: {r:#}"
        );
        let end = failed["t_ms"].as_u64().unwrap() + failed["ms"].as_u64().unwrap();
        let next = probes[j]["t_ms"].as_u64().unwrap();
        assert!(
            next >= end + 1500,
            "probe {j} started {} ms after the failed try {i}: {r:#}",
            next.saturating_sub(end)
        );
    }
}

#[test]
fn search_waits_out_a_block_left_from_earlier() {
    let port = tls_server(Behaviour {
        censor: Some(Action::Reset),
        residual: Some(Duration::from_secs(2)),
        residual_at_start: true,
        ..Behaviour::default()
    });
    let r = probe("search", port, &[]);
    assert_eq!(r["result"], "winner", "{r:#}");
    assert_eq!(r["winner"]["name"], "tlsrec-host", "{r:#}");
    assert!(r["start_secs"].as_u64().unwrap() <= 3, "{r:#}");
    let probes = r["probes"].as_array().unwrap();
    assert_eq!(probes[0]["kind"], "control", "{r:#}");
    assert_eq!(probes[0]["ok"], false, "{r:#}");
}

#[test]
fn search_on_an_open_site_needs_nothing() {
    let port = tls_server(Behaviour::default());
    let r = probe("search", port, &[]);
    assert_eq!(r["result"], "winner", "{r:#}");
    assert_eq!(r["winner"]["name"], "plain", "{r:#}");
    assert_eq!(r["winner"]["level"], 0, "{r:#}");
    assert!(r.get("snippet").is_none(), "{r:#}");
    let tries = tries(&r);
    assert_eq!(tries.len(), 3, "{r:#}");
    assert!(tries.iter().all(|p| p["ok"] == true), "{r:#}");
}

#[test]
fn search_gives_up_when_everything_is_blocked() {
    let port = tls_server(Behaviour {
        reset_all: true,
        ..Behaviour::default()
    });
    let r = probe("search", port, &["--residual-max", "1s"]);
    assert_eq!(r["result"], "blocked_at_start", "{r:#}");
    assert!(tries(&r).is_empty(), "{r:#}");
}

#[test]
fn search_a_closed_port() {
    let r = probe("search", refused_port(), &["--residual-max", "1s"]);
    assert_eq!(r["result"], "no_tcp", "{r:#}");
    assert!(tries(&r).is_empty(), "{r:#}");
    assert!(r["address"].is_null(), "{r:#}");
}
