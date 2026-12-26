//! End-to-end tests of the `meltem` binary on loopback: start-up refusals,
//! the destination ACL as a SOCKS5 client sees it, a relay through an
//! allowed destination, name redaction in the result line, the
//! configuration file (profiles, default path, `meltem config check`),
//! destination names looked up over DNS over HTTPS (with the loopback
//! DoH server of `tests/common`) and `meltem plan`.
//!
//! Every command runs with `XDG_CONFIG_HOME` and `XDG_STATE_HOME` set to a
//! directory of the test, so a config file in the developer's home is never
//! read and nothing is written to their state directory.

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use common::{
    ALLOWED, BLOCKED, Doh, Dot, censored_doh_server, doh_server, dot_server, fixture,
    kept_doh_server, slow_doh_server,
};

const BIN: &str = env!("CARGO_BIN_EXE_meltem");

/// A fresh, empty directory for one test.
fn test_dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("cli-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The empty config home most tests run with.
fn empty_xdg() -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("cli-empty-xdg");
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// `meltem` with `XDG_CONFIG_HOME=xdg`.
fn meltem(xdg: &Path) -> Command {
    let mut cmd = Command::new(BIN);
    // The state directory too: no test writes to the developer's.
    cmd.env("XDG_CONFIG_HOME", xdg)
        .env("XDG_STATE_HOME", xdg.join("state"))
        // No control socket among the developer's; `ctl` tests set it.
        .env_remove("XDG_RUNTIME_DIR")
        .env_remove("MELTEM_LOG")
        .stdin(Stdio::null());
    cmd
}

fn run_to_end(args: &[&str]) -> Output {
    run_to_end_in(&empty_xdg(), args)
}

fn run_to_end_in(xdg: &Path, args: &[&str]) -> Output {
    meltem(xdg).args(args).output().expect("run meltem")
}

/// Write `text` as `<dir>/<name>` and return the path.
fn write_file(dir: &Path, name: &str, text: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, text).unwrap();
    path
}

/// A one-shot echo server on loopback; returns its port.
fn echo_server() -> u16 {
    let echo = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = echo.local_addr().unwrap().port();
    thread::spawn(move || {
        let (mut c, _) = echo.accept().unwrap();
        let mut buf = Vec::new();
        c.read_to_end(&mut buf).unwrap();
        c.write_all(&buf).unwrap();
    });
    port
}

/// A running `meltem run`, killed on drop.
struct Proxy {
    child: Child,
    addr: SocketAddr,
    /// Every stderr line after the ready line.
    lines: mpsc::Receiver<String>,
}

impl Proxy {
    fn start(extra: &[&str]) -> Proxy {
        Proxy::start_in(&empty_xdg(), extra)
    }

    fn start_in(xdg: &Path, extra: &[&str]) -> Proxy {
        Proxy::start_with(xdg, extra, &[])
    }

    /// With `envs` in the environment.
    fn start_with(xdg: &Path, extra: &[&str], envs: &[(&str, &str)]) -> Proxy {
        let mut cmd = meltem(xdg);
        cmd.envs(envs.iter().copied());
        Proxy::start_cmd(cmd, extra)
    }

    /// `cmd` is [`meltem`], or a program that becomes it ([`refused`]).
    fn start_cmd(mut cmd: Command, extra: &[&str]) -> Proxy {
        let mut child = cmd
            .args(["run", "--listen", "127.0.0.1:0"])
            .args(extra)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn meltem run");
        let stderr = child.stderr.take().unwrap();
        let (tx, rx) = mpsc::channel();
        let (line_tx, lines) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                if let Some(rest) = line.split("ready: listening on ").nth(1) {
                    let addr = rest.split([' ', ',']).next().unwrap().to_owned();
                    let _ = tx.send(addr);
                } else {
                    let _ = line_tx.send(line);
                }
            }
        });
        let addr = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("meltem did not report ready")
            .parse()
            .unwrap();
        Proxy { child, addr, lines }
    }

    /// The stderr lines before the ready line (and any since, unread).
    fn startup(&self) -> Vec<String> {
        self.lines.try_iter().collect()
    }

    /// The next stderr line containing `needle`.
    fn line_with(&self, needle: &str) -> String {
        loop {
            let line = self
                .lines
                .recv_timeout(Duration::from_secs(10))
                .unwrap_or_else(|_| panic!("no line with {needle:?}"));
            if line.contains(needle) {
                return line;
            }
        }
    }

    /// SOCKS5 no-auth greeting and a CONNECT request; returns the stream and
    /// the reply code.
    fn connect(&self, request_tail: &[u8]) -> (TcpStream, u8) {
        let (s, rep, _) = self.ask(1, request_tail);
        (s, rep)
    }

    /// The same with any command; also the bound port of the reply.
    fn ask(&self, command: u8, request_tail: &[u8]) -> (TcpStream, u8, u16) {
        let mut s = TcpStream::connect(self.addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        s.write_all(&[5, 1, 0]).unwrap();
        let mut method = [0u8; 2];
        s.read_exact(&mut method).unwrap();
        assert_eq!(method, [5, 0]);
        let mut req = vec![5, command, 0];
        req.extend_from_slice(request_tail);
        s.write_all(&req).unwrap();
        let mut head = [0u8; 4];
        s.read_exact(&mut head).unwrap();
        assert_eq!(head[0], 5);
        let addr_len = match head[3] {
            1 => 4,
            4 => 16,
            other => panic!("unexpected ATYP {other}"),
        };
        let mut rest = vec![0u8; addr_len + 2];
        s.read_exact(&mut rest).unwrap();
        let port = u16::from_be_bytes([rest[addr_len], rest[addr_len + 1]]);
        (s, head[1], port)
    }
}

impl Proxy {
    /// Send `msg` to `127.0.0.1:port` through the proxy and expect it back.
    fn echo(&self, port: u16, msg: &[u8]) {
        let (mut s, rep) = self.connect(&ipv4_request([127, 0, 0, 1], port));
        assert_eq!(rep, SUCCEEDED);
        s.write_all(msg).unwrap();
        s.shutdown(Shutdown::Write).unwrap();
        let mut back = Vec::new();
        s.read_to_end(&mut back).unwrap();
        assert_eq!(back, msg);
    }
}

impl Proxy {
    /// Stop the proxy as a service manager does (SIGTERM) and wait for it
    /// to exit; it must exit cleanly.
    fn terminate(&mut self) {
        let pid = self.child.id().to_string();
        let kill = Command::new("kill").args(["-TERM", &pid]).status().unwrap();
        assert!(kill.success());
        let until = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert!(status.success(), "meltem exited with {status}");
                return;
            }
            assert!(
                std::time::Instant::now() < until,
                "meltem did not exit on SIGTERM"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn ipv4_request(ip: [u8; 4], port: u16) -> Vec<u8> {
    let mut v = vec![1];
    v.extend_from_slice(&ip);
    v.extend_from_slice(&port.to_be_bytes());
    v
}

fn domain_request(name: &str, port: u16) -> Vec<u8> {
    let mut v = vec![3, u8::try_from(name.len()).unwrap()];
    v.extend_from_slice(name.as_bytes());
    v.extend_from_slice(&port.to_be_bytes());
    v
}

const NOT_ALLOWED: u8 = 0x02;
const SUCCEEDED: u8 = 0x00;
const HOST_UNREACHABLE: u8 = 0x04;
const CONNECTION_REFUSED: u8 = 0x05;

/// A loopback port nothing listens on: connects to it are refused.
fn refused_port() -> u16 {
    // Bound and never listening: connects are refused, and the port is not
    // given to another test's listener while this test runs (a closed
    // port could be: its connect would then reach that listener).
    let s = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
    s.bind(&SocketAddr::from(([127, 0, 0, 1], 0)).into())
        .unwrap();
    let port = s.local_addr().unwrap().as_socket().unwrap().port();
    std::mem::forget(s);
    port
}

#[test]
fn connect_errors_with_two_names_are_an_ip_block_until_a_connect_works() {
    let port = refused_port();
    let proxy = Proxy::start(&[
        "--strategy",
        "none",
        "--allow",
        "127.0.0.1",
        "--log-hostnames",
        "--resolve",
        "a.example=127.0.0.1",
        "--resolve",
        "b.example=127.0.0.1",
    ]);
    let refused = |name: &str| {
        let (_, rep) = proxy.connect(&domain_request(name, port));
        assert_eq!(rep, CONNECTION_REFUSED);
        proxy.line_with("result conn=")
    };
    // One name: a signal, no class yet; the failed address is in the line,
    // no profile (none is chosen before the first data).
    let line = refused("a.example");
    assert!(line.contains(&format!(" ip=127.0.0.1:{port} ")), "{line}");
    assert!(!line.contains(" class="), "{line}");
    assert!(!line.contains(" profile="), "{line}");
    // A second name on the same IP: an IP block, and it holds.
    assert!(refused("b.example").contains(" class=ip_block "));
    assert!(refused("a.example").contains(" class=ip_block "));
    // A connect to the IP that works clears it.
    proxy.echo(echo_server(), b"x");
    proxy.line_with("result conn=");
    let line = refused("a.example");
    assert!(!line.contains(" class="), "{line}");
}

#[test]
fn refuses_non_loopback_listen() {
    let out = run_to_end(&["run", "--listen", "0.0.0.0:0", "--strategy", "none"]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("refusing to listen on 0.0.0.0:0"), "{err}");
}

#[test]
fn refuses_an_absurd_connection_limit() {
    for n in ["0", "1048577", "18446744073709551615"] {
        let out = run_to_end(&["run", "--strategy", "none", "--max-connections", n]);
        assert!(!out.status.success(), "{n}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("--max-connections must be 1 to 1048576"),
            "{n}: {err}"
        );
    }
}

#[test]
fn per_source_limit_refuses_the_extra_connection() {
    let proxy = Proxy::start(&["--strategy", "none", "--max-per-source", "1"]);
    // The first connection holds the only slot of 127.0.0.1.
    let mut first = TcpStream::connect(proxy.addr).unwrap();
    first.write_all(&[5, 1, 0]).unwrap();
    let mut method = [0u8; 2];
    first.read_exact(&mut method).unwrap();
    assert_eq!(method, [5, 0]);

    let mut second = TcpStream::connect(proxy.addr).unwrap();
    second
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let _ = second.write_all(&[5, 1, 0]);
    let mut buf = [0u8; 2];
    // Closed without a method reply: EOF or a reset.
    assert!(matches!(second.read(&mut buf), Ok(0) | Err(_)));
    let line = proxy.line_with("result conn=");
    assert!(
        line.contains("refused: 1 connections from this address already open"),
        "{line}"
    );

    // Once the first one ends, the address may connect again.
    drop(first);
    let _ = proxy.line_with("result conn=");
    let (_s, rep) = proxy.connect(&ipv4_request([127, 0, 0, 1], 9));
    assert_eq!(rep, NOT_ALLOWED);
}

#[test]
fn rejects_a_bad_strategy() {
    let out = run_to_end(&["run", "--strategy", "seqovl@host"]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("unknown operation `seqovl`"), "{err}");
}

#[test]
fn default_acl_denies_loopback_and_private_destinations() {
    let cases = [
        ("127.0.0.1", ipv4_request([127, 0, 0, 1], 9)),
        ("10.0.2.2", ipv4_request([10, 0, 2, 2], 443)),
        ("192.168.1.1", ipv4_request([192, 168, 1, 1], 443)),
        ("100.64.0.1", ipv4_request([100, 64, 0, 1], 443)),
        // A name that resolves to a private address is refused after
        // resolution (DNS rebinding).
        ("rebind.test", domain_request("rebind.test", 443)),
    ];
    let proxy = Proxy::start(&[
        "--strategy",
        "split@host+1",
        "--resolve",
        "rebind.test=192.168.1.10",
    ]);
    for (what, req) in cases {
        let (_s, rep) = proxy.connect(&req);
        assert_eq!(rep, NOT_ALLOWED, "{what} should be denied");
    }
}

#[test]
fn allowed_destination_is_relayed() {
    // An echo server on loopback, allowed explicitly.
    let echo = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = echo.local_addr().unwrap().port();
    thread::spawn(move || {
        let (mut c, _) = echo.accept().unwrap();
        let mut buf = Vec::new();
        c.read_to_end(&mut buf).unwrap();
        c.write_all(&buf).unwrap();
    });
    let proxy = Proxy::start(&["--strategy", "split@host+1", "--allow", "127.0.0.1"]);
    let (mut s, rep) = proxy.connect(&ipv4_request([127, 0, 0, 1], port));
    assert_eq!(rep, SUCCEEDED);
    // Not TLS: the host marker is skipped and the bytes pass unchanged.
    s.write_all(b"hello through meltem").unwrap();
    s.shutdown(Shutdown::Write).unwrap();
    let mut back = Vec::new();
    s.read_to_end(&mut back).unwrap();
    assert_eq!(back, b"hello through meltem");
}

/// Send an HTTP CONNECT request head; returns the stream and the response
/// head (up to the empty line).
fn http_connect(proxy: &Proxy, head: &str) -> (TcpStream, String) {
    let mut s = TcpStream::connect(proxy.addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(head.as_bytes()).unwrap();
    let mut response = Vec::new();
    let mut byte = [0u8; 1];
    while !response.ends_with(b"\r\n\r\n") {
        if s.read(&mut byte).unwrap() == 0 {
            break;
        }
        response.push(byte[0]);
    }
    (s, String::from_utf8_lossy(&response).into_owned())
}

#[test]
fn http_connect_shares_the_port_with_socks5() {
    let port = echo_server();
    let proxy = Proxy::start(&["--strategy", "split@host+1", "--allow", "127.0.0.1"]);
    let (s, response) = http_connect(
        &proxy,
        &format!("CONNECT echo.test:{port} HTTP/1.1\r\nHost: echo.test:{port}\r\n\r\n"),
    );
    // echo.test is not resolvable: 502, and the result line says why.
    assert!(response.starts_with("HTTP/1.1 502 "), "{response}");
    drop(s);
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" front=http-connect "), "{line}");
    assert!(line.contains("cannot resolve"), "{line}");

    let (mut s2, response) = http_connect(
        &proxy,
        &format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    );
    assert_eq!(response, "HTTP/1.1 200 Connection established\r\n\r\n");
    let request = b"GET / HTTP/1.1\r\nHost: blocked.example\r\n\r\n";
    s2.write_all(request).unwrap();
    s2.shutdown(Shutdown::Write).unwrap();
    let mut back = Vec::new();
    s2.read_to_end(&mut back).unwrap();
    assert_eq!(back, request);
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" front=http-connect "), "{line}");
    assert!(line.contains(" parts=[23,18] "), "{line}");

    // SOCKS5 on the same port (the echo server is one-shot).
    proxy.echo(echo_server(), b"hello");
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" front=socks5 "), "{line}");
}

#[test]
fn http_connect_refusals() {
    let proxy = Proxy::start(&["--strategy", "none"]);
    let (_s, response) = http_connect(&proxy, "CONNECT 127.0.0.1:9 HTTP/1.1\r\n\r\n");
    assert!(response.starts_with("HTTP/1.1 403 "), "{response}");
    let (_s, response) = http_connect(
        &proxy,
        "GET http://blocked.example/ HTTP/1.1\r\nHost: blocked.example\r\n\r\n",
    );
    assert!(response.starts_with("HTTP/1.1 501 "), "{response}");
    let line = proxy.line_with("unsupported HTTP method `GET`");
    assert!(line.contains("result conn="), "{line}");
}

#[test]
fn protocols_can_be_restricted() {
    let proxy = Proxy::start(&["--strategy", "none", "--protocols", "socks5"]);
    let (_s, response) = http_connect(&proxy, "CONNECT 127.0.0.1:9 HTTP/1.1\r\n\r\n");
    assert_eq!(response, "", "no HTTP answer when http-connect is off");
    let line = proxy.line_with("result conn=");
    assert!(line.contains("http-connect is not enabled"), "{line}");
    let out = run_to_end(&["run", "--strategy", "none", "--protocols", "socks5,socks5"]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("--protocols lists socks5 twice"), "{err}");
}

/// Relay one message to a one-shot echo server through `echo.test`, return
/// the result line and the echo port.
fn result_line(extra: &[&str]) -> (String, u16) {
    let echo = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = echo.local_addr().unwrap().port();
    thread::spawn(move || {
        let (mut c, _) = echo.accept().unwrap();
        let mut buf = Vec::new();
        c.read_to_end(&mut buf).unwrap();
        c.write_all(&buf).unwrap();
    });
    let mut args = vec![
        "--strategy",
        "none",
        "--allow",
        "127.0.0.1",
        "--resolve",
        "echo.test=127.0.0.1",
    ];
    args.extend_from_slice(extra);
    let proxy = Proxy::start(&args);
    let (mut s, rep) = proxy.connect(&domain_request("echo.test", port));
    assert_eq!(rep, SUCCEEDED);
    s.write_all(b"ping").unwrap();
    s.shutdown(Shutdown::Write).unwrap();
    let mut back = Vec::new();
    s.read_to_end(&mut back).unwrap();
    assert_eq!(back, b"ping");
    (proxy.line_with("result conn="), port)
}

#[test]
fn an_http_request_is_split_at_its_host_marker() {
    let port = echo_server();
    let proxy = Proxy::start(&["--strategy", "split@host+1", "--allow", "127.0.0.1"]);
    let request = b"GET / HTTP/1.1\r\nHost: blocked.example\r\n\r\n";
    proxy.echo(port, request);
    let line = proxy.line_with("result conn=");
    // "GET / HTTP/1.1\r\nHost: " is 22 bytes: host+1 is offset 23.
    assert!(line.contains(" host=<redacted> host_at=22 "), "{line}");
    assert!(line.contains(" parts=[23,18] "), "{line}");
}

#[test]
fn result_line_redacts_names_by_default() {
    let (line, port) = result_line(&[]);
    assert!(!line.contains("echo.test"), "{line}");
    assert!(
        line.contains(&format!(" target=<redacted>:{port} ip=<redacted> ")),
        "{line}"
    );
    assert!(line.contains(r#"outcome="ok""#), "{line}");

    let (line, port) = result_line(&["--log-hostnames"]);
    assert!(
        line.contains(&format!(" target=echo.test:{port} ip=127.0.0.1:{port} ")),
        "{line}"
    );
}

#[test]
fn plan_prints_the_listing() {
    let out = run_to_end(&["plan", "--strategy", "disorder@host+1", SAMPLE_HELLO]);
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    let steps: Vec<&str> = text.lines().filter(|l| !l.starts_with('#')).collect();
    let want = [
        "data            1607",
        "set_ttl         1",
        "send            0..1575",
        "wait_sent",
        "restore",
        "send            1575..1607",
    ];
    assert_eq!(steps, want);
}

const SAMPLE_HELLO: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../meltem-proto/testdata/client-hello/curl-8.24-openssl-4.1.1-default.bin"
);

/// A server on loopback that answers each of `n` connections at once with
/// a short HTTP response, then reads until the client closes; returns its
/// port. It speaks first, so the engine gets an answer to any first data.
fn answering_server(n: usize) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for _ in 0..n {
            let (mut c, _) = listener.accept().unwrap();
            c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
            let mut rest = Vec::new();
            let _ = c.read_to_end(&mut rest);
        }
    });
    port
}

#[test]
fn profiles_match_the_sent_name_the_protocol_and_the_address() {
    let dir = test_dir("profile-match");
    write_file(&dir, "lists/hosts.txt", "# test list\nblocked.example\n");
    let config = write_file(
        &dir,
        "config.toml",
        r#"schema = 1

[acl]
allow = ["127.0.0.1"]

[[strategy]]
name = "plain"
ops = []

[[profile]]
name = "listed"
match = { hostlist = "lists/hosts.txt" }
chain = ["plain"]

[[profile]]
name = "http"
match = { proto = "http" }
chain = ["plain"]

[[profile]]
name = "nets"
match = { ipset = ["127.0.0.1/32"], proto = "tls" }
chain = ["plain"]
"#,
    );
    let port = answering_server(6);
    let proxy = Proxy::start(&[
        "--config",
        config.to_str().unwrap(),
        "--resolve",
        "blocked.example=127.0.0.1",
        "--resolve",
        "other.example=127.0.0.1",
    ]);
    let through = |request: &[u8], data: &[u8]| -> String {
        let (mut s, rep) = proxy.connect(request);
        assert_eq!(rep, SUCCEEDED);
        s.write_all(data).unwrap();
        s.shutdown(Shutdown::Write).unwrap();
        let mut back = Vec::new();
        let _ = s.read_to_end(&mut back);
        proxy.line_with("result conn=")
    };
    let bare = ipv4_request([127, 0, 0, 1], port);
    let other = domain_request("other.example", port);
    // The sample ClientHello's SNI is blocked.example; the same hello with
    // a name of the same length that is not listed.
    let hello = std::fs::read(SAMPLE_HELLO).unwrap();
    let at = hello
        .windows(15)
        .position(|w| w == b"blocked.example")
        .unwrap();
    let mut unlisted = hello.clone();
    unlisted[at..at + 15].copy_from_slice(b"allowed.example");
    let get = |host: &str| format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes();

    // The SNI decides, also when the client asked for a bare address.
    let line = through(&bare, &hello);
    assert!(line.contains(" profile=listed "), "{line}");
    // The Host header decides over the asked name.
    let line = through(&other, &get("blocked.example"));
    assert!(line.contains(" profile=listed "), "{line}");
    let line = through(&other, &get("other.example"));
    assert!(line.contains(" profile=http "), "{line}");
    // Without a name in the data, the asked name.
    let line = through(&domain_request("blocked.example", port), b"hello");
    assert!(line.contains(" profile=listed "), "{line}");
    // The address and the protocol.
    let line = through(&bare, &unlisted);
    assert!(line.contains(" profile=nets "), "{line}");
    let line = through(&other, b"hello");
    assert!(line.contains(" profile=- strategy=none "), "{line}");

    // `config check` gives list sizes, never entries.
    let out = run_to_end(&["config", "check", config.to_str().unwrap()]);
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("ports=any hostlist=1 chain=plain"), "{text}");
    assert!(
        text.contains("ports=any ipset=1 proto=tls chain=plain"),
        "{text}"
    );
    assert!(!text.contains("blocked.example"), "{text}");
}

/// Two strategies and a profile for `port`; the chain has two strategies.
fn profile_config(port: u16) -> String {
    format!(
        r#"schema = 1

[acl]
allow = ["127.0.0.1"]

[[strategy]]
name = "split-host"
ops = [ {{ op = "split", at = "host+1" }} ]

[[strategy]]
name = "tlsrec-disorder"
ops = [ {{ op = "tlsrec", at = "host+1" }}, {{ op = "disorder", at = "1" }} ]

[[profile]]
name = "echo"
match = {{ ports = [{port}] }}
chain = ["split-host", "tlsrec-disorder"]
"#
    )
}

#[test]
fn run_needs_a_strategy_or_a_profile() {
    let out = run_to_end(&["run"]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("no strategy: pass --strategy"), "{err}");
}

#[test]
fn an_explicit_config_file_must_exist() {
    let dir = test_dir("missing-config");
    let missing = dir.join("nope.toml");
    let out = run_to_end(&[
        "run",
        "--strategy",
        "none",
        "--config",
        missing.to_str().unwrap(),
    ]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("cannot read"), "{err}");
}

#[test]
fn profiles_select_the_strategy_by_port() {
    let dir = test_dir("profiles");
    let matched = echo_server();
    let other = echo_server();
    let config = write_file(&dir, "config.toml", &profile_config(matched));
    let proxy = Proxy::start(&["--config", config.to_str().unwrap()]);
    let warning = proxy.line_with("config: ");
    assert!(warning.contains("config: file loaded"), "{warning}");
    let warning = proxy.line_with("fall back along the chain");
    assert!(warning.contains("profile `echo`"), "{warning}");

    proxy.echo(matched, b"to the profile's port");
    let line = proxy.line_with("result conn=");
    assert!(
        line.contains(" profile=echo strategy=split-host "),
        "{line}"
    );

    proxy.echo(other, b"to another port");
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" profile=- strategy=none "), "{line}");
}

#[test]
fn strategy_on_the_command_line_replaces_the_profiles() {
    let dir = test_dir("cli-over-file");
    let port = echo_server();
    let config = write_file(&dir, "config.toml", &profile_config(port));
    let proxy = Proxy::start(&[
        "--config",
        config.to_str().unwrap(),
        "--strategy",
        "disorder@1",
    ]);
    proxy.echo(port, b"cli strategy");
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" profile=- strategy=disorder@1 "), "{line}");
}

/// A `fake` through the proxy, and the deep self-test its start runs.
///
/// On loopback nothing drops the fake segment: a TTL does not stop it
/// there, so the peer may read the fake bytes of the first part before the
/// real ones are written over them. That is the trick working as built, not
/// a fault: it needs a hop between the DPI box and the server where the
/// fake dies. Here only the rest of the stream is compared.
#[test]
fn a_fake_strategy_runs_the_deep_selftest() {
    let port = echo_server();
    let proxy = Proxy::start(&["--strategy", "fake@4;ttl=3", "--allow", "127.0.0.1"]);
    let line = proxy.line_with("self-test: ");
    assert!(
        line.contains("self-test: ok")
            && line.contains("capabilities SegmentBoundary,PerSendTtl,SendConfirm,Oob,SpliceFake"),
        "{line}"
    );
    let msg = b"a fake in front of this";
    let (mut s, rep) = proxy.connect(&ipv4_request([127, 0, 0, 1], port));
    assert_eq!(rep, SUCCEEDED);
    s.write_all(msg).unwrap();
    s.shutdown(Shutdown::Write).unwrap();
    let mut back = Vec::new();
    s.read_to_end(&mut back).unwrap();
    assert_eq!(back.len(), msg.len());
    assert_eq!(back[4..], msg[4..]);
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" strategy=fake@4;ttl=3 "), "{line}");
    assert!(line.contains(" outcome=\"ok\""), "{line}");
}

/// On loopback the signed fake is dropped by the peer's TCP, so here, unlike
/// with a TTL, the whole stream arrives as it was sent.
#[test]
fn a_signed_fake_through_the_proxy() {
    for strategy in ["fake@4;md5sig", "fake@4;ttl=3;md5sig;payload=random"] {
        let port = echo_server();
        let proxy = Proxy::start(&["--strategy", strategy, "--allow", "127.0.0.1"]);
        let line = proxy.line_with("self-test: ");
        assert!(line.contains("self-test: ok"), "{line}");
        assert!(line.contains(",SpliceFake,Md5Sig"), "{line}");
        proxy.echo(port, b"a signed fake in front of this");
        let line = proxy.line_with("result conn=");
        assert!(line.contains(&format!(" strategy={strategy} ")), "{line}");
        assert!(line.contains(" outcome=\"ok\""), "{line}");
    }
}

/// `ttl=auto`: 8 for the first connection to an address, whose use starts
/// the measurement; then one less than the distance. (The peer is one hop
/// away on loopback, where TTL 1 is the least there is; the signature keeps
/// the fake out of the stream.)
#[test]
fn an_automatic_ttl_is_measured_in_the_background() {
    // Echoes every connection; the probes are connections that end at once.
    let echo = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = echo.local_addr().unwrap().port();
    thread::spawn(move || {
        for c in echo.incoming() {
            let mut buf = Vec::new();
            if let Ok(mut c) = c
                && c.read_to_end(&mut buf).is_ok()
            {
                let _ = c.write_all(&buf);
            }
        }
    });
    let xdg = test_dir("auto-ttl");
    let log = xdg.join("outcomes.jsonl");
    let args = [
        "--strategy",
        "fake@4;ttl=auto;md5sig",
        "--allow",
        "127.0.0.1",
        "--outcome-log",
        log.to_str().unwrap(),
    ];
    let proxy = Proxy::start_with(&xdg, &args, &[("MELTEM_LOG", "debug")]);
    proxy.echo(port, b"the first use on this address");
    let line = proxy.line_with("result conn=");
    assert!(
        line.contains(" strategy=fake@4;ttl=auto;md5sig ") && line.contains(" auto_ttl=8 "),
        "{line}"
    );
    // The lines are read in order: the measurement ends before or after the
    // first connection.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let line = loop {
        proxy.echo(port, b"later");
        let line = proxy.line_with("result conn=");
        if !line.contains(" auto_ttl=8 ") || std::time::Instant::now() > deadline {
            break line;
        }
        thread::sleep(Duration::from_millis(50));
    };
    assert!(line.contains(" auto_ttl=1 "), "{line}");
    let ttls: Vec<_> = outcome_records(&log, 2)
        .iter()
        .map(|r| r["auto_ttl"].as_u64())
        .collect();
    assert_eq!(ttls[0], Some(8));
}

/// A system call the kernel refuses, for [`refused`].
#[derive(Clone, Copy, Debug)]
enum Refuse {
    /// `vmsplice` gives EPERM, as in a sandbox that does not list it.
    Vmsplice,
    /// `setsockopt(IPPROTO_TCP, TCP_MD5SIG)` gives ENOPROTOOPT, as a kernel
    /// built without `CONFIG_TCP_MD5SIG` does.
    Md5Sig,
}

/// `meltem` on a kernel that refuses `what`: a seccomp filter loaded by
/// `setpriv` (util-linux 2.40 or later), which then becomes meltem. The
/// self-test of the binary under test fails for real; nothing in it is
/// told to. `None`, with a note, where `setpriv` has no such option.
fn refused(xdg: &Path, what: Refuse) -> Option<Command> {
    let help = Command::new("setpriv").arg("--help").output();
    if !help.is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("--seccomp-filter")) {
        eprintln!("skipping: no setpriv with --seccomp-filter");
        return None;
    }
    // Classic BPF over `struct seccomp_data`: the call number at 0, argument
    // N at 16 + 8 * N (its low half, on a little-endian machine).
    const LOAD: u16 = 0x20;
    const JUMP_IF_EQUAL: u16 = 0x15;
    const RETURN: u16 = 0x06;
    const ALLOW: u32 = 0x7fff_0000;
    const ERRNO: u32 = 0x0005_0000;
    let (wanted, errno) = match what {
        Refuse::Vmsplice => (vec![(0, libc::SYS_vmsplice)], libc::EPERM),
        Refuse::Md5Sig => (
            vec![
                (0, libc::SYS_setsockopt),
                (24, libc::IPPROTO_TCP.into()),
                (32, libc::TCP_MD5SIG.into()),
            ],
            libc::ENOPROTOOPT,
        ),
    };
    let mut program: Vec<(u16, u8, u8, u32)> = Vec::new();
    for (i, (offset, value)) in wanted.iter().enumerate() {
        // On a mismatch, to the ALLOW at the end.
        let away = u8::try_from(2 * (wanted.len() - i) - 1).unwrap();
        program.push((LOAD, 0, 0, *offset));
        program.push((JUMP_IF_EQUAL, 0, away, u32::try_from(*value).unwrap()));
    }
    program.push((RETURN, 0, 0, ERRNO | u32::try_from(errno).unwrap()));
    program.push((RETURN, 0, 0, ALLOW));
    let mut bytes = Vec::new();
    for (code, yes, no, k) in program {
        bytes.extend(code.to_ne_bytes());
        bytes.extend([yes, no]);
        bytes.extend(k.to_ne_bytes());
    }
    let filter = xdg.join("filter.bpf");
    std::fs::write(&filter, bytes).unwrap();

    let mut cmd = meltem(xdg);
    let inner = cmd.get_program().to_owned();
    let envs: Vec<_> = cmd
        .get_envs()
        .map(|(k, v)| (k.to_owned(), v.map(ToOwned::to_owned)))
        .collect();
    cmd = Command::new("setpriv");
    for (key, value) in envs {
        match value {
            Some(value) => cmd.env(key, value),
            None => cmd.env_remove(key),
        };
    }
    cmd.stdin(Stdio::null())
        .args(["--no-new-privs", "--seccomp-filter"])
        .arg(filter)
        .arg(inner);
    Some(cmd)
}

/// In a running `meltem run`: when the
/// self-test fails, a strategy with a `fake` leaves its chain with a
/// warning, and the connections use what is left.
#[test]
fn a_failed_selftest_takes_the_fake_strategies_out_of_the_chain() {
    let config = |port: u16| {
        format!(
            r#"schema = 1

[acl]
allow = ["127.0.0.1"]

[[strategy]]
name = "decoy"
ops = [ {{ op = "fake", at = "4", ttl = 3 }} ]

[[strategy]]
name = "signed"
ops = [ {{ op = "fake", at = "4", md5sig = true }} ]

[[strategy]]
name = "cut"
ops = [ {{ op = "split", at = "4" }} ]

[[profile]]
name = "mixed"
match = {{ ports = [{port}] }}
chain = ["decoy", "signed", "cut"]

[[profile]]
name = "fakes"
chain = ["signed"]
"#
        )
    };
    for (what, why) in [
        (Refuse::Vmsplice, "Operation not permitted"),
        (Refuse::Md5Sig, "Protocol not available"),
    ] {
        let dir = test_dir(&format!("refused-{what:?}"));
        let Some(cmd) = refused(&dir, what) else {
            return;
        };
        let (mixed, fakes) = (echo_server(), echo_server());
        let file = write_file(&dir, "config.toml", &config(mixed));
        let proxy = Proxy::start_cmd(cmd, &["--config", file.to_str().unwrap()]);
        let startup = proxy.startup();
        let has = |parts: &[&str]| {
            assert!(
                startup.iter().any(|l| parts.iter().all(|p| l.contains(p))),
                "{what:?}: no line with {parts:?} in {startup:#?}"
            );
        };
        has(&["WARN", "self-test ST7", "failed: ", why]);
        has(&["self-test: some checks failed", "capabilities "]);
        assert!(
            !startup
                .iter()
                .any(|l| l.contains("capabilities ") && l.contains("SpliceFake")),
            "{startup:#?}"
        );
        for (profile, strategy, op) in [
            ("mixed", "decoy", "`fake@4;ttl=3`"),
            ("mixed", "signed", "`fake@4;md5sig`"),
            ("fakes", "signed", "`fake@4;md5sig`"),
        ] {
            has(&[
                "WARN",
                &format!("profile `{profile}`: strategy `{strategy}` disabled: {op} needs "),
                "but self-test ST",
                why,
            ]);
        }
        has(&["WARN", "profile `fakes`: no usable strategy"]);

        // What is left of the chain is used, and nothing is faked.
        proxy.echo(mixed, b"through what is left");
        let line = proxy.line_with("result conn=");
        assert!(line.contains(" profile=mixed strategy=cut "), "{line}");
        // Nothing is left of the other: plain, as the warning says.
        proxy.echo(fakes, b"without a trick");
        let line = proxy.line_with("result conn=");
        assert!(line.contains(" profile=fakes strategy=none "), "{line}");
    }
}

/// The deep checks passed and are in the state file; then meltem starts in a
/// sandbox that refuses the system call. The basic checks, which run at
/// every start, find it out.
#[test]
fn saved_results_do_not_hide_a_sandbox() {
    for (what, id) in [(Refuse::Vmsplice, "ST5"), (Refuse::Md5Sig, "ST4")] {
        let dir = test_dir(&format!("refused-saved-{what:?}"));
        let out = run_to_end_in(&dir, &["selftest", "--deep"]);
        assert!(out.status.success(), "{out:?}");
        let args = ["run", "--listen", "127.0.0.1:0", "--strategy"];
        let Some(mut cmd) = refused(&dir, what) else {
            return;
        };
        let out = cmd.args(args).arg("fake@4;md5sig").output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{what:?}: {err}");
        assert!(
            err.contains(&format!("but self-test {id} (")) && !err.contains("ready: "),
            "{what:?}: {err}"
        );
    }
}

/// `--strategy` has no chain to fall back on: it refuses to start.
#[test]
fn a_failed_selftest_refuses_a_fake_on_the_command_line() {
    for what in [Refuse::Vmsplice, Refuse::Md5Sig] {
        let dir = test_dir(&format!("refused-cli-{what:?}"));
        let Some(mut cmd) = refused(&dir, what) else {
            return;
        };
        let out = cmd
            .args(["run", "--listen", "127.0.0.1:0", "--strategy"])
            .arg("fake@4;md5sig")
            .output()
            .unwrap();
        assert!(!out.status.success(), "{what:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("`fake@4;md5sig` needs SpliceFake, but self-test ST"),
            "{what:?}: {err}"
        );
        assert!(!err.contains("ready: "), "{what:?}: {err}");

        // The command that shows why, and that it matters.
        let out = refused(&dir, what)
            .unwrap()
            .args(["selftest", "--deep"])
            .output()
            .unwrap();
        assert!(!out.status.success(), "{what:?}");
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("(only `fake` needs it)"), "{what:?}: {text}");
        let caps = text.lines().find(|l| l.starts_with("# capabilities:"));
        assert!(!caps.unwrap().contains("SpliceFake"), "{what:?}: {text}");
        assert!(!caps.unwrap().contains("Md5Sig"), "{what:?}: {text}");
    }
}

#[test]
fn plan_prints_a_fake() {
    let out = run_to_end(&[
        "plan",
        "--strategy",
        "fake@endhost;sni=www.example.org",
        SAMPLE_HELLO,
    ]);
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    for want in [
        "set_ttl         8",
        "send_fake       0..",
        "wait_sent",
        "restore",
    ] {
        assert!(text.lines().any(|l| l.starts_with(want)), "{want}: {text}");
    }
}

#[test]
fn the_default_config_file_is_read_unless_no_config() {
    let xdg = test_dir("default-path");
    let port = echo_server();
    write_file(&xdg, "meltem/config.toml", &profile_config(port));

    let proxy = Proxy::start_in(&xdg, &[]);
    proxy.echo(port, b"default file");
    let line = proxy.line_with("result conn=");
    assert!(
        line.contains(" profile=echo strategy=split-host "),
        "{line}"
    );
    drop(proxy);

    // Without the file there is neither a profile nor a strategy.
    let out = run_to_end_in(&xdg, &["run", "--no-config", "--listen", "127.0.0.1:0"]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("no strategy"), "{err}");
}

#[test]
fn config_errors_stop_the_proxy_with_the_line() {
    let dir = test_dir("bad-config");
    let config = write_file(&dir, "config.toml", "schema = 1\n\n[listen]\nadress = []\n");
    let out = run_to_end(&["run", "--config", config.to_str().unwrap()]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("config.toml:4:"), "{err}");
    assert!(err.contains("adress"), "{err}");
}

#[test]
fn config_check_prints_the_settings_and_plans() {
    let dir = test_dir("check");
    let config = write_file(&dir, "config.toml", &profile_config(8443));
    let out = run_to_end(&[
        "config",
        "check",
        config.to_str().unwrap(),
        "--hello",
        SAMPLE_HELLO,
    ]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{text}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        text.contains("warning: line 15: profile `echo`: only TLS and HTTP GET, HEAD and OPTIONS requests fall back along the chain"),
        "{text}"
    );
    assert!(text.contains(": ok (schema 1)"), "{text}");
    for want in [
        "listen.addrs              127.0.0.1:1080,[::1]:1080",
        "acl.allow                 127.0.0.1/32",
        "limits.handshake_timeout  10s",
        "limits.idle_timeout       5m",
        "engine.first_data_wait    200ms",
        "engine.first_data_max     16389",
        "engine.no_response_timeout 4s",
        "engine.attempt_budget     attempts=3 total=8s",
        "engine.cache              max_entries=10000 ttl_ok=6h ttl_fail=30m ttl_plain_ok=15m ttl_tunnel=6h persist=false",
        "engine.replay_http_methods GET,HEAD,OPTIONS",
        "engine.block_hosts        0",
        "engine.block_marks        0",
        "engine.plain_interval     10s",
        "engine.cache_file         -",
        "dns.upstream              - (the system resolver)",
        "strategy split-host       split@host+1",
        "strategy tlsrec-disorder  tlsrec@host+1,disorder@1",
        "profile echo              ports=8443 chain=split-host,tlsrec-disorder",
        "# plan of strategy split-host (1607 bytes in)",
        "send            0..1575",
    ] {
        assert!(
            text.lines().any(|l| l == want),
            "missing {want:?} in\n{text}"
        );
    }
}

#[test]
fn config_check_fails_on_an_invalid_file() {
    let dir = test_dir("check-bad");
    let config = write_file(
        &dir,
        "config.toml",
        "schema = 1\n[[profile]]\nname = \"p\"\nchain = [\"missing\"]\n",
    );
    let out = run_to_end(&["config", "check", config.to_str().unwrap()]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("missing"), "{err}");
}

/// `meltem ... | head`: the reader closes its end before the text is written.
#[test]
fn a_reader_that_leaves_early_ends_the_command_without_a_word() {
    let config = write_file(&test_dir("reader-gone"), "config.toml", "schema = 1\n");
    for args in [
        &["config", "check", config.to_str().unwrap()][..],
        &["plan", "--strategy", "disorder@host+1", SAMPLE_HELLO],
        &["selftest"],
        &["selftest", "--json"],
    ] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let out = meltem(&empty_xdg())
            .args(args)
            .stdout(writer)
            .output()
            .unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stderr), "", "{args:?}");
        assert_eq!(out.status.code(), Some(141), "{args:?}");
    }
}

#[test]
fn a_failed_write_to_standard_output_is_an_error() {
    let full = std::fs::File::options()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let out = meltem(&empty_xdg())
        .arg("selftest")
        .stdout(full)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.starts_with("Error: cannot write to standard output: "),
        "{err}"
    );
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn selftest_prints_every_check() {
    let out = run_to_end(&["selftest"]);
    let text = String::from_utf8_lossy(&out.stdout);
    for id in ["ST1 ", "ST2 ", "ST3 ", "ST4 ", "ST5 ", "ST9 ", "ST10"] {
        assert!(text.lines().any(|l| l.starts_with(id)), "{id}: {text}");
    }
    // The deep checks only come with --deep.
    assert!(!text.contains("ST7"), "{text}");
    // ST1-ST3 must pass wherever these tests run; ST9 may fail (no
    // operation needs it), which does not change the exit code.
    for id in ["ST1 ", "ST2 ", "ST3 "] {
        let line = text.lines().find(|l| l.starts_with(id)).unwrap();
        assert!(line.contains(" pass "), "{line}");
    }
    assert!(
        text.contains("# capabilities: SegmentBoundary, PerSendTtl, SendConfirm, Oob"),
        "{text}"
    );
    assert!(out.status.success(), "{text}");
}

#[test]
fn selftest_deep_shows_the_fake_capabilities() {
    let out = run_to_end(&["selftest", "--deep"]);
    let text = String::from_utf8_lossy(&out.stdout);
    // ST6 is skipped only where there are no user namespaces or no TUN
    // device.
    let st6 = text.lines().find(|l| l.starts_with("ST6 ")).unwrap_or("");
    let possible = Command::new("unshare")
        .args(["-Urn", "sh", "-c", "exec 3<>/dev/net/tun"])
        .output()
        .is_ok_and(|o| o.status.success());
    if possible {
        assert!(
            st6.contains(" pass ") && st6.contains("TTL 1 on the first part only"),
            "{text}"
        );
    } else {
        eprintln!("ST6 is not possible here: {st6}");
        assert!(
            st6.contains(" skip  the TTL lands on the right segment: not tested: "),
            "{text}"
        );
    }
    for id in ["ST4 ", "ST5 ", "ST8 ", "ST7 "] {
        let line = text.lines().find(|l| l.starts_with(id)).unwrap_or(&text);
        assert!(line.contains(" pass "), "{id}: {text}");
    }
    assert!(
        text.contains(
            "# capabilities: SegmentBoundary, PerSendTtl, SendConfirm, Oob, SpliceFake, Md5Sig"
        ),
        "{text}"
    );
    assert!(out.status.success(), "{text}");
}

/// `selftest --deep` leaves its results for `run`, which then does not wait
/// for the deep checks; a result of another kernel does not count.
#[test]
fn the_deep_results_are_kept_for_the_next_start() {
    let xdg = test_dir("selftest-state");
    let out = run_to_end_in(&xdg, &["selftest", "--deep", "--json"]);
    assert!(out.status.success(), "{out:?}");
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["ok"], true);
    assert_eq!(report["capabilities"][4], "SpliceFake");
    let check = |id: &str| {
        let list = report["checks"].as_array().unwrap();
        list.iter().find(|c| c["id"] == id).unwrap().clone()
    };
    assert_eq!(check("ST7")["status"], "pass");
    assert_eq!(check("ST7")["deep"], true);
    assert_eq!(check("ST3")["capability"], "Oob");
    assert_eq!(check("ST10")["status"], "info");

    let file = std::process::Command::new("find")
        .arg(&xdg)
        .args(["-name", "selftest.v1.json"])
        .output()
        .unwrap();
    let file = String::from_utf8(file.stdout).unwrap().trim().to_owned();
    let text = std::fs::read_to_string(&file).unwrap();
    let start = |args: &[&str]| Proxy::start_with(&xdg, args, &[("MELTEM_LOG", "debug")]);
    let fake = ["--strategy", "fake@4;md5sig"];
    let st7 = |p: &Proxy| {
        let all = p.startup();
        all.into_iter()
            .find(|l| l.contains("self-test ST7"))
            .unwrap()
    };
    assert!(st7(&start(&fake)).ends_with("(saved result)"));
    // Another kernel: the checks run, and the file is of this one again.
    let old = text.replacen("\"kernel\": \"", "\"kernel\": \"0-", 1);
    assert_ne!(old, text);
    std::fs::write(&file, old).unwrap();
    assert!(!st7(&start(&fake)).contains("saved"));
    assert!(st7(&start(&fake)).ends_with("(saved result)"));

    // ST6 failed at the last `selftest --deep`: no TTL trick.
    let mut state: serde_json::Value = serde_json::from_str(&text).unwrap();
    state["checks"] = serde_json::json!([{ "id": "ST6", "pass": false, "detail": "for the test" }]);
    std::fs::write(&file, state.to_string()).unwrap();
    let args = ["run", "--listen", "127.0.0.1:0", "--strategy", "disorder@1"];
    let out = run_to_end_in(&xdg, &args);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("`disorder@1` needs PerSendTtl, but self-test ST6")
            && err.contains("for the test (saved result; `meltem selftest --deep` tests again)"),
        "{err}"
    );
    // For debugging it can be used all the same, with a warning.
    let forced = [
        "--strategy",
        "disorder@1",
        "--force-capability",
        "PerSendTtl",
    ];
    let proxy = start(&forced);
    assert!(
        proxy.startup().iter().any(|l| l.contains("WARN")
            && l.contains("--force-capability PerSendTtl: used whatever the self-test says (self-test ST6 failed")),
        "{:#?}",
        proxy.startup()
    );
    let out = run_to_end_in(&xdg, &["run", "--force-capability", "Magic"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("expected one of SegmentBoundary, "), "{err}");
}

#[test]
fn run_reports_the_selftest() {
    let proxy = Proxy::start(&["--strategy", "oob@host+1"]);
    let line = proxy.line_with("self-test: ");
    assert!(
        line.contains("self-test: ok")
            && line.contains("capabilities SegmentBoundary,PerSendTtl,SendConfirm,Oob"),
        "{line}"
    );
}

/// What the scripted server does with one connection.
#[derive(Debug, Clone, Copy)]
enum Answer {
    /// Read the ClientHello, then reset.
    Reset,
    /// Stop listening, then reset: the next connect is refused.
    ResetAndStop,
    /// Read the ClientHello, close without a byte.
    Close,
    /// Read the ClientHello, answer with a fatal decode_error alert.
    Alert,
    /// Read the ClientHello, answer with `SERVER_BYTES`, read to the end.
    Reply,
    /// Read the ClientHello, answer with `SERVER_BYTES`, then reset.
    ReplyAndReset,
    /// Read the ClientHello, answer with `SERVER_BYTES` and, after a pause,
    /// with `bulk()`; then keep the connection open, in a thread of its
    /// own, until the proxy closes it. The next connection is taken
    /// meanwhile.
    Bulk,
    /// Read the ClientHello, answer with `SERVER_BYTES` and a handshake
    /// record of 5000 bytes (a certificate chain), read to the end.
    Certificate,
    /// Read the ClientHello, answer with `SERVER_BYTES`, then with a TLS
    /// alert once the client sends more, read to the end.
    Refuse,
    /// As `Certificate`; from then on the server's kernel drops what
    /// the proxy sends (it waits for signed segments), as a censor does
    /// that lets the handshake pass. The next connection is taken
    /// meanwhile.
    Freeze,
}

const SERVER_BYTES: &[u8] = b"\x16\x03\x03\x00\x05hello";
const ALERT: &[u8] = &[0x15, 3, 3, 0, 2, 2, 50];

/// What a TLS client sends once its handshake has ended: an application data
/// record, longer than an encrypted alert.
const CLIENT_DATA: &[u8] = b"\x17\x03\x03\x00\x20GET /, encrypted; 32 bytes long.";

/// One TLS application data record of 5000 bytes: more than the 4 KB of
/// the success criterion.
fn bulk() -> Vec<u8> {
    record(23)
}

/// One TLS record of 5000 bytes, of type `kind`.
fn record(kind: u8) -> Vec<u8> {
    let mut record = vec![kind, 3, 3];
    record.extend_from_slice(&5000u16.to_be_bytes());
    record.resize(5 + 5000, b'x');
    record
}

/// Read one ClientHello, also one split over several TLS records.
fn read_client_hello(c: &mut TcpStream) {
    let mut handshake = Vec::new();
    while handshake.len() < 4
        || handshake.len() < 4 + usize::from(handshake[2]) * 256 + usize::from(handshake[3])
    {
        let mut header = [0u8; 5];
        c.read_exact(&mut header).unwrap();
        assert_eq!(header[0], 22, "not a handshake record");
        let mut body = vec![0u8; usize::from(u16::from_be_bytes([header[3], header[4]]))];
        c.read_exact(&mut body).unwrap();
        handshake.extend_from_slice(&body);
    }
}

/// A server on loopback that answers connection `i` as `script[i]` says.
fn scripted_server(script: Vec<Answer>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        let mut listener = Some(listener);
        for answer in script {
            let Some(l) = &listener else { return };
            let (mut c, _) = l.accept().unwrap();
            read_client_hello(&mut c);
            match answer {
                Answer::Reset | Answer::ResetAndStop => {
                    if let Answer::ResetAndStop = answer {
                        listener = None;
                    }
                    socket2::SockRef::from(&c)
                        .set_linger(Some(Duration::ZERO))
                        .unwrap();
                }
                Answer::Close => {}
                Answer::Alert => c.write_all(ALERT).unwrap(),
                Answer::Reply => {
                    c.write_all(SERVER_BYTES).unwrap();
                    let mut rest = Vec::new();
                    let _ = c.read_to_end(&mut rest);
                }
                Answer::ReplyAndReset => {
                    c.write_all(SERVER_BYTES).unwrap();
                    thread::sleep(Duration::from_millis(50));
                    socket2::SockRef::from(&c)
                        .set_linger(Some(Duration::ZERO))
                        .unwrap();
                }
                Answer::Certificate => {
                    c.write_all(SERVER_BYTES).unwrap();
                    c.write_all(&record(22)).unwrap();
                    let mut rest = Vec::new();
                    let _ = c.read_to_end(&mut rest);
                }
                Answer::Refuse => {
                    c.write_all(SERVER_BYTES).unwrap();
                    let _ = c.read(&mut [0; 4096]);
                    let _ = c.write_all(&[21, 3, 3, 0, 2, 2, 51]);
                    let mut rest = Vec::new();
                    let _ = c.read_to_end(&mut rest);
                }
                Answer::Freeze => {
                    c.write_all(SERVER_BYTES).unwrap();
                    c.write_all(&record(22)).unwrap();
                    // The proxy's kernel has acknowledged all of it.
                    thread::sleep(Duration::from_millis(100));
                    meltem_exec_socket::set_md5(c.as_fd(), c.peer_addr().unwrap(), b"key").unwrap();
                    thread::spawn(move || {
                        let mut rest = Vec::new();
                        let _ = c.read_to_end(&mut rest);
                    });
                }
                Answer::Bulk => {
                    c.write_all(SERVER_BYTES).unwrap();
                    thread::sleep(Duration::from_millis(50));
                    c.write_all(&bulk()).unwrap();
                    thread::spawn(move || {
                        let mut rest = Vec::new();
                        let _ = c.read_to_end(&mut rest);
                    });
                }
            }
        }
    });
    port
}

/// A profile `tls` with `chain` over three strategies.
fn engine_config(dir: &Path, chain: &str) -> PathBuf {
    let text = format!(
        r#"schema = 1

[acl]
allow = ["127.0.0.1"]

[[strategy]]
name = "plain"
ops = []

[[strategy]]
name = "split-host"
ops = [ {{ op = "split", at = "host+1" }} ]

[[strategy]]
name = "tlsrec-host"
ops = [ {{ op = "tlsrec", at = "host+1" }} ]

[[profile]]
name = "tls"
chain = [{chain}]
"#
    );
    write_file(dir, "config.toml", &text)
}

/// The sample ClientHello and the end of the stream at once, for a server
/// that answers at the end only: what comes back.
fn hello_to_echo(proxy: &Proxy, port: u16) -> Vec<u8> {
    let (mut s, rep) = proxy.connect(&ipv4_request([127, 0, 0, 1], port));
    assert_eq!(rep, SUCCEEDED);
    s.write_all(&std::fs::read(SAMPLE_HELLO).unwrap()).unwrap();
    s.shutdown(Shutdown::Write).unwrap();
    let mut back = Vec::new();
    let _ = s.read_to_end(&mut back);
    back
}

/// Send the sample ClientHello to `127.0.0.1:port` through the proxy;
/// return what came back.
fn hello_through(proxy: &Proxy, port: u16) -> Vec<u8> {
    let (mut s, rep) = proxy.connect(&ipv4_request([127, 0, 0, 1], port));
    assert_eq!(rep, SUCCEEDED);
    s.write_all(&std::fs::read(SAMPLE_HELLO).unwrap()).unwrap();
    // As a client does: go on after an answer, close after an alert.
    let mut back = vec![0; SERVER_BYTES.len()];
    let n = s.read(&mut back).unwrap_or(0);
    back.truncate(n);
    if back.first() == Some(&22) {
        s.write_all(CLIENT_DATA).unwrap();
    }
    s.shutdown(Shutdown::Write).unwrap();
    let _ = s.read_to_end(&mut back);
    back
}

#[test]
fn the_engine_moves_past_a_reset_and_remembers_what_worked() {
    let dir = test_dir("engine-reset");
    let config = engine_config(&dir, r#""plain", "split-host""#);
    let port = scripted_server(vec![Answer::Reset, Answer::Reply, Answer::Reply]);
    let proxy = Proxy::start(&["--config", config.to_str().unwrap()]);

    // Plain is reset: plain is blocked, the heavier strategy answers.
    assert_eq!(hello_through(&proxy, port), SERVER_BYTES);
    let line = proxy.line_with("result conn=");
    assert!(
        line.contains(" strategy=split-host attempts=[plain:rst,split-host:ok] "),
        "{line}"
    );
    assert!(line.contains(r#"outcome="ok""#), "{line}");
    // The cache: the next connection starts with what worked.
    assert_eq!(hello_through(&proxy, port), SERVER_BYTES);
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" attempts=[split-host:ok] "), "{line}");
}

#[test]
fn the_engine_answers_an_alert_with_plain_sending() {
    let dir = test_dir("engine-alert");
    let config = engine_config(&dir, r#""tlsrec-host""#);
    let port = scripted_server(vec![Answer::Alert, Answer::Reply, Answer::Reply]);
    let log = dir.join("outcomes.jsonl");
    let proxy = Proxy::start(&[
        "--config",
        config.to_str().unwrap(),
        "--outcome-log",
        log.to_str().unwrap(),
    ]);

    assert_eq!(hello_through(&proxy, port), SERVER_BYTES);
    let line = proxy.line_with("result conn=");
    assert!(
        line.contains(" strategy=none attempts=[tlsrec-host:tls_alert(50),none:ok] "),
        "{line}"
    );
    // tlsrec is now incompatible with this target, plain sending works.
    assert_eq!(hello_through(&proxy, port), SERVER_BYTES);
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" attempts=[none:ok] "), "{line}");
    // Plain sending, known to work, is what the cache gave.
    assert_eq!(decisions(&log, 2), ["fallback_ok", "cache_ok"]);
}

#[test]
fn a_fixed_strategy_is_not_replaced_by_the_engine() {
    let dir = test_dir("engine-fixed");
    let log = dir.join("outcomes.jsonl");
    let port = scripted_server(vec![Answer::Reset]);
    let proxy = Proxy::start(&[
        "--strategy",
        "none",
        "--allow",
        "127.0.0.1",
        "--outcome-log",
        log.to_str().unwrap(),
    ]);
    assert!(hello_through(&proxy, port).is_empty());
    let line = proxy.line_with("result conn=");
    assert!(!line.contains(" attempts="), "{line}");
    assert_eq!(decisions(&log, 1), ["fixed"]);
}

#[test]
fn the_engine_forwards_an_alert_that_plain_sending_gets_too() {
    let dir = test_dir("engine-alert-twice");
    let config = engine_config(&dir, r#""tlsrec-host""#);
    let port = scripted_server(vec![Answer::Alert, Answer::Alert, Answer::Reply]);
    let log = dir.join("outcomes.jsonl");
    let proxy = Proxy::start(&[
        "--config",
        config.to_str().unwrap(),
        "--outcome-log",
        log.to_str().unwrap(),
    ]);

    // The server refuses plain sending as well: its alert goes to the client.
    assert_eq!(hello_through(&proxy, port), ALERT);
    let line = proxy.line_with("result conn=");
    assert!(
        line.contains(" attempts=[tlsrec-host:tls_alert(50),none:tls_alert(50)] "),
        "{line}"
    );
    // tlsrec is not to blame: the next connection tries it again.
    assert_eq!(hello_through(&proxy, port), SERVER_BYTES);
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" attempts=[tlsrec-host:ok] "), "{line}");
    assert_eq!(decisions(&log, 2), ["alert_forwarded", "first_ok"]);
}

#[test]
fn the_engine_gives_up_on_an_early_close_and_a_refused_reconnect() {
    let dir = test_dir("engine-give-up");
    let config = engine_config(&dir, r#""plain", "split-host""#);
    let log = dir.join("outcomes.jsonl");
    let proxy = Proxy::start(&[
        "--config",
        config.to_str().unwrap(),
        "--outcome-log",
        log.to_str().unwrap(),
    ]);

    let port = scripted_server(vec![Answer::Close]);
    assert!(hello_through(&proxy, port).is_empty());
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" attempts=[plain:early_fin] "), "{line}");
    assert!(
        line.contains(r#"outcome="engine: the server closed the connection before answering""#),
        "{line}"
    );

    let port = scripted_server(vec![Answer::ResetAndStop]);
    assert!(hello_through(&proxy, port).is_empty());
    let line = proxy.line_with("result conn=");
    assert!(
        line.contains(" attempts=[plain:rst,split-host:connect_error] "),
        "{line}"
    );
    // The reset armed the residual rule for (IP, port): the refused
    // reconnect is a residual block, not an IP block.
    assert!(line.contains(" class=residual "), "{line}");
    assert!(
        line.contains(r#"outcome="engine: the server cannot be reached"#),
        "{line}"
    );
    assert_eq!(decisions(&log, 2), ["early_fin", "unreachable"]);
    let r = outcome_records(&log, 2);
    assert_eq!(r[1]["class"], "residual");
    assert_eq!(r[1]["attempts"][1]["result"], "connect_error");
}

#[test]
fn an_answer_counts_for_the_cache_only_once_the_connection_works() {
    let dir = test_dir("engine-confirm");
    let config = engine_config(&dir, r#""tlsrec-host""#);
    let port = scripted_server(vec![Answer::Reset, Answer::ReplyAndReset, Answer::Reply]);
    let proxy = Proxy::start(&["--config", config.to_str().unwrap()]);

    // The plain probe is answered, but the connection is reset right after.
    assert_eq!(hello_through(&proxy, port), SERVER_BYTES);
    let line = proxy.line_with("result conn=");
    assert!(
        line.contains(" attempts=[tlsrec-host:rst,none:ok] "),
        "{line}"
    );
    assert!(!line.contains(r#"outcome="ok""#), "{line}");
    // The server's reset ended the relay.
    assert!(line.contains(" side=server up="), "{line}");
    // So neither "plain is open" nor "tlsrec is incompatible" was written.
    assert_eq!(hello_through(&proxy, port), SERVER_BYTES);
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" attempts=[tlsrec-host:ok] "), "{line}");
}

/// Send the sample ClientHello to `127.0.0.1:port` through the proxy and
/// read the whole `Answer::Bulk`, after sending a request as a TLS client
/// does once the handshake is done; the connection stays open.
fn bulk_through(proxy: &Proxy, port: u16) -> TcpStream {
    let (mut s, rep) = proxy.connect(&ipv4_request([127, 0, 0, 1], port));
    assert_eq!(rep, SUCCEEDED);
    s.write_all(&std::fs::read(SAMPLE_HELLO).unwrap()).unwrap();
    let mut got = vec![0u8; SERVER_BYTES.len()];
    s.read_exact(&mut got).unwrap();
    assert_eq!(got, SERVER_BYTES);
    s.write_all(CLIENT_DATA).unwrap();
    let mut got = vec![0u8; bulk().len()];
    s.read_exact(&mut got).unwrap();
    assert_eq!(got, bulk());
    s
}

/// How the client of [`first_of_two`] goes on after the server's answer.
enum Client {
    /// It sends these bytes and closes.
    Sends(Vec<u8>),
    /// It sends these bytes, reads the server's alert and closes.
    IsRefused(Vec<u8>),
}

/// Two connections through a chain of `first` and another strategy, one of
/// the two a fake that reaches the server (`decoy`): the first goes as
/// `client` says, the second works. The two result lines, and the
/// `decision` of the second.
fn first_of_two(dir: &str, chain: &str, client: &Client) -> (String, String, String) {
    let dir = test_dir(dir);
    let config = engine_config(&dir, chain);
    let mut text = std::fs::read_to_string(&config).unwrap();
    // The scripted server is a Linux socket: a TTL that arrives.
    text.push_str(
        "\n[[strategy]]\nname = \"decoy\"\nops = [ { op = \"fake\", at = \"endhost\", ttl = 64 } ]\n",
    );
    std::fs::write(&config, text).unwrap();
    // More than 4 KB from the server, as a certificate chain, or its alert.
    let (answer, more) = match client {
        Client::Sends(_) => (Answer::Certificate, record(22).len()),
        Client::IsRefused(_) => (Answer::Refuse, 0),
    };
    let port = scripted_server(vec![answer, Answer::Reply]);
    let log = dir.join("outcomes.jsonl");
    let proxy = Proxy::start(&[
        "--config",
        config.to_str().unwrap(),
        "--outcome-log",
        log.to_str().unwrap(),
    ]);

    let (mut s, rep) = proxy.connect(&ipv4_request([127, 0, 0, 1], port));
    assert_eq!(rep, SUCCEEDED);
    s.write_all(&std::fs::read(SAMPLE_HELLO).unwrap()).unwrap();
    s.read_exact(&mut vec![0u8; SERVER_BYTES.len() + more])
        .unwrap();
    match client {
        Client::Sends(bytes) => s.write_all(bytes).unwrap(),
        Client::IsRefused(bytes) => {
            s.write_all(bytes).unwrap();
            s.read_exact(&mut [0; 7]).unwrap();
        }
    }
    thread::sleep(Duration::from_millis(50));
    drop(s);
    let one = proxy.line_with("result conn=");
    assert_eq!(hello_through(&proxy, port), SERVER_BYTES);
    let two = proxy.line_with("result conn=");
    let records = outcome_records(&log, 2);
    assert_eq!(
        records[0]["handshake"] == "broken",
        one.contains(" handshake=broken "),
        "{one}"
    );
    let decision = records[1]["decision"].as_str().unwrap().to_owned();
    (one, two, decision)
}

/// A server that takes the fake for real answers another ClientHello than
/// the client sent, and the handshake ends with an alert, which most clients
/// encrypt. That is no success of the strategy, whatever the server sent:
/// after a fake the next connection starts with another entry. Any other
/// strategy sends the client's own bytes, so nothing is learned.
#[test]
fn a_handshake_that_breaks_is_no_success() {
    let sealed = [&[20, 3, 3, 0, 1, 1, 23, 3, 3, 0, 19][..], &[7; 19]].concat();
    // TLS 1.2: the client's last flight, which the server refuses.
    let finished = [
        &[22, 3, 3, 0, 1, 16, 20, 3, 3, 0, 1, 1, 22, 3, 3, 0, 40][..],
        &[7; 40],
    ]
    .concat();
    for (i, client) in [
        Client::Sends(sealed),
        Client::Sends(vec![21, 3, 3, 0, 2, 2, 20]),
        Client::IsRefused(finished),
    ]
    .iter()
    .enumerate()
    {
        for (chain, first) in [
            (r#""decoy", "split-host""#, "decoy"),
            (r#""split-host", "decoy""#, "split-host"),
        ] {
            let (one, two, decision) =
                first_of_two(&format!("engine-broken-{first}-{i}"), chain, client);
            assert!(
                one.contains(&format!(" strategy={first} attempts=[{first}:ok] "))
                    && one.contains(" handshake=broken "),
                "{one}"
            );
            assert!(
                two.contains(" strategy=split-host attempts=[split-host:ok] ")
                    && !two.contains("handshake="),
                "{chain}: {two}"
            );
            // Not `cache_ok`: the first connection taught no success.
            assert_eq!(decision, "first_ok", "{chain}");
        }
    }
}

/// A client that leaves before its handshake ends, or that opened a TLS 1.2
/// connection in advance and closes it unused, teaches nothing: no success,
/// and nothing against the fake.
#[test]
fn a_client_that_leaves_early_teaches_nothing() {
    let unused = [
        &[22, 3, 3, 0, 1, 16, 20, 3, 3, 0, 1, 1, 22, 3, 3, 0, 40][..],
        &[7; 40],
        &[21, 3, 3, 0, 26],
        &[7; 26],
    ]
    .concat();
    for (i, bytes) in [Vec::new(), unused].into_iter().enumerate() {
        let (one, two, decision) = first_of_two(
            &format!("engine-early-{i}"),
            r#""decoy", "split-host""#,
            &Client::Sends(bytes),
        );
        assert!(!one.contains("handshake="), "{one}");
        assert!(
            two.contains(" strategy=decoy attempts=[decoy:ok] "),
            "{two}"
        );
        assert_eq!(decision, "first_ok");
    }
}

/// A censor that lets the handshake pass and then drops what the client
/// sends: the server's 5 KB do not make the strategy a working one, and
/// once the freeze shows, the next connection starts with another entry.
#[test]
fn a_connection_that_freezes_after_the_handshake_counts_as_a_failure() {
    for (chain, first, second, name) in [
        (r#""plain", "split-host""#, "plain", "split-host", "plain"),
        (
            r#""split-host", "tlsrec-host""#,
            "split-host",
            "tlsrec-host",
            "trick",
        ),
    ] {
        let dir = test_dir(&format!("engine-freeze-{name}"));
        let config = engine_config_with(&dir, chain, "no_response_timeout = \"1s\"");
        let mut text = std::fs::read_to_string(&config).unwrap();
        text.push_str("\n[log]\nlevel = \"debug\"\n");
        std::fs::write(&config, text).unwrap();
        let port = scripted_server(vec![Answer::Freeze, Answer::Reply, Answer::Reply]);
        let proxy = Proxy::start(&["--config", config.to_str().unwrap()]);

        let (mut s, rep) = proxy.connect(&ipv4_request([127, 0, 0, 1], port));
        assert_eq!(rep, SUCCEEDED);
        s.write_all(&std::fs::read(SAMPLE_HELLO).unwrap()).unwrap();
        let mut got = vec![0u8; SERVER_BYTES.len() + record(22).len()];
        s.read_exact(&mut got).unwrap();
        // Past the server's 100 ms.
        thread::sleep(Duration::from_millis(200));
        s.write_all(CLIENT_DATA).unwrap();
        let line = proxy.line_with("the connection froze after the handshake");
        assert!(line.contains("DEBUG"), "{line}");

        // The frozen connection is left alone; the next one does not start
        // with its strategy, and nor does the one after.
        for _ in 0..2 {
            assert_eq!(hello_through(&proxy, port), SERVER_BYTES);
            let line = proxy.line_with("result conn=");
            assert!(
                line.contains(&format!(" strategy={second} attempts=[{second}:ok] ")),
                "{first}: {line}"
            );
        }
        drop(s);
    }
}

/// The 4 KB of the success criterion count as soon as they have come: a
/// browser keeps its first connection to a site open, and the next one,
/// made meanwhile, starts with plain sending from the cache instead of
/// being rate limited onto a trick. The first connection is not counted
/// again when it closes.
#[test]
fn an_open_connection_that_got_4_kb_is_learned_from() {
    let dir = test_dir("engine-learn-early");
    let config = engine_config(&dir, r#""plain", "split-host""#);
    let mut text = std::fs::read_to_string(&config).unwrap();
    // The cache counts are logged at debug level.
    text.push_str("\n[log]\nlevel = \"debug\"\n");
    std::fs::write(&config, text).unwrap();
    let port = scripted_server(vec![Answer::Bulk, Answer::Reply, Answer::Reply]);
    let log = dir.join("outcomes.jsonl");
    let proxy = Proxy::start(&[
        "--config",
        config.to_str().unwrap(),
        "--outcome-log",
        log.to_str().unwrap(),
    ]);

    let first = bulk_through(&proxy, port);
    // The first connection is still open.
    assert_eq!(hello_through(&proxy, port), SERVER_BYTES);
    let line = proxy.line_with("result conn=");
    assert!(
        line.contains(" strategy=plain attempts=[plain:ok] "),
        "{line}"
    );
    assert_eq!(decisions(&log, 1), ["cache_ok"]);

    drop(first);
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" attempts=[plain:ok] "), "{line}");
    assert!(line.contains(r#"outcome="ok""#), "{line}");
    assert_eq!(decisions(&log, 2), ["cache_ok", "first_ok"]);
    // Two connections, two successes: none counted twice.
    assert_eq!(hello_through(&proxy, port), SERVER_BYTES);
    let line = proxy.line_with("cache counts");
    assert!(line.contains("successes=2 failures=0"), "{line}");
}

/// The blocked-site variant: plain sending is reset, a trick gets 4 KB
/// through and stays open; the next connection starts with that trick
/// from the cache.
#[test]
fn a_strategy_that_got_4_kb_through_is_learned_while_open() {
    let dir = test_dir("engine-learn-early-blocked");
    let config = engine_config(&dir, r#""plain", "split-host""#);
    let port = scripted_server(vec![Answer::Reset, Answer::Bulk, Answer::Reply]);
    let log = dir.join("outcomes.jsonl");
    let proxy = Proxy::start(&[
        "--config",
        config.to_str().unwrap(),
        "--outcome-log",
        log.to_str().unwrap(),
    ]);

    let first = bulk_through(&proxy, port);
    assert_eq!(hello_through(&proxy, port), SERVER_BYTES);
    let line = proxy.line_with("result conn=");
    assert!(
        line.contains(" strategy=split-host attempts=[split-host:ok] "),
        "{line}"
    );
    assert_eq!(decisions(&log, 1), ["cache_ok"]);

    drop(first);
    let line = proxy.line_with("result conn=");
    assert!(
        line.contains(" attempts=[plain:rst,split-host:ok] "),
        "{line}"
    );
    assert_eq!(decisions(&log, 2), ["cache_ok", "fallback_ok"]);
}

/// A relay that ends with an I/O error says which socket failed: the
/// client's (a browser that closed while the server was sending) or the
/// server's. A connection without one has no `side`.
#[test]
fn a_relay_error_names_the_side_that_failed() {
    let dir = test_dir("relay-side");
    let log = dir.join("outcomes.jsonl");
    let proxy = Proxy::start(&[
        "--strategy",
        "none",
        "--allow",
        "127.0.0.1",
        "--outcome-log",
        log.to_str().unwrap(),
    ]);
    let listener = || {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        (l, port)
    };

    // The client resets after 1000 bytes, below the success criterion; the
    // server goes on with a little more, which fails on the proxy's side.
    // What the server sends in all stays below the criterion, whenever the
    // proxy notices the reset.
    let (l, port) = listener();
    let (go, wait) = mpsc::channel::<()>();
    thread::spawn(move || {
        let (mut c, _) = l.accept().unwrap();
        let mut first = [0u8; 5];
        c.read_exact(&mut first).unwrap();
        c.write_all(&[0u8; 1000]).unwrap();
        let _ = wait.recv();
        for _ in 0..4 {
            if c.write_all(&[0u8; 500]).is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
    });
    let (mut s, rep) = proxy.connect(&ipv4_request([127, 0, 0, 1], port));
    assert_eq!(rep, SUCCEEDED);
    s.write_all(b"hello").unwrap();
    let mut some = [0u8; 1000];
    s.read_exact(&mut some).unwrap();
    socket2::SockRef::from(&s)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
    drop(s);
    go.send(()).unwrap();
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" side=client up="), "{line}");
    assert!(line.contains(r#" outcome="relay: "#), "{line}");

    // The server resets once the relay runs.
    let (l, port) = listener();
    let (go, wait) = mpsc::channel::<()>();
    thread::spawn(move || {
        let (mut c, _) = l.accept().unwrap();
        let mut first = [0u8; 5];
        c.read_exact(&mut first).unwrap();
        c.write_all(b"partial").unwrap();
        let _ = wait.recv();
        socket2::SockRef::from(&c)
            .set_linger(Some(Duration::ZERO))
            .unwrap();
    });
    let (mut s, rep) = proxy.connect(&ipv4_request([127, 0, 0, 1], port));
    assert_eq!(rep, SUCCEEDED);
    s.write_all(b"hello").unwrap();
    let mut partial = [0u8; 7];
    s.read_exact(&mut partial).unwrap();
    go.send(()).unwrap();
    let mut rest = Vec::new();
    let _ = s.read_to_end(&mut rest);
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" side=server up="), "{line}");
    assert!(line.contains(r#" outcome="relay: "#), "{line}");

    // A normal close.
    proxy.echo(echo_server(), b"hello");
    let line = proxy.line_with("result conn=");
    assert!(!line.contains(" side="), "{line}");

    let r = outcome_records(&log, 3);
    assert_eq!(r[0]["side"], "client", "{}", r[0]);
    assert!(r[0]["outcome"].as_str().unwrap().starts_with("relay: "));
    assert_eq!(r[1]["side"], "server", "{}", r[1]);
    assert!(r[2].get("side").is_none(), "{}", r[2]);
    assert_eq!(r[2]["outcome"], "ok");
}

/// What the scripted HTTP server answers to one request.
#[derive(Debug, Clone, Copy)]
enum Page {
    /// A 451 block page, then close.
    Blocked,
    /// `HTTP_OK`, then close.
    Ok,
    /// These bytes, then close.
    Raw(&'static [u8]),
    /// The first bytes, a pause of 50 ms, the rest; then close.
    Paused(&'static [u8], &'static [u8]),
}

const HTTP_OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
const BLOCK_PAGE: &[u8] = b"HTTP/1.1 451 Unavailable For Legal Reasons\r\nContent-Length: 10\r\nConnection: close\r\n\r\nblock-page";

/// An HTTP server on loopback that answers request `i` as `script[i]`
/// says. It reads the head and a body of `Content-Length` bytes.
fn http_server(script: Vec<Page>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for page in script {
            let (mut c, _) = listener.accept().unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                c.read_exact(&mut byte).unwrap();
                head.push(byte[0]);
            }
            let text = String::from_utf8_lossy(&head).to_ascii_lowercase();
            if let Some(len) = text
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse::<usize>().ok())
            {
                let mut body = vec![0u8; len];
                c.read_exact(&mut body).unwrap();
            }
            match page {
                Page::Blocked => c.write_all(BLOCK_PAGE).unwrap(),
                Page::Ok => c.write_all(HTTP_OK).unwrap(),
                Page::Raw(bytes) => c.write_all(bytes).unwrap(),
                Page::Paused(head, rest) => {
                    c.write_all(head).unwrap();
                    thread::sleep(Duration::from_millis(50));
                    c.write_all(rest).unwrap();
                }
            }
        }
    });
    port
}

/// Send `request` to `127.0.0.1:port` through the proxy; return the answer.
fn http_through(proxy: &Proxy, port: u16, request: &[u8]) -> Vec<u8> {
    let (mut s, rep) = proxy.connect(&ipv4_request([127, 0, 0, 1], port));
    assert_eq!(rep, SUCCEEDED);
    s.write_all(request).unwrap();
    let mut back = Vec::new();
    let _ = s.read_to_end(&mut back);
    back
}

const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: web.example\r\n\r\n";

#[test]
fn the_engine_replays_a_get_past_a_block_page() {
    let dir = test_dir("engine-http");
    let config = engine_config(&dir, r#""plain", "split-host""#);
    let port = http_server(vec![Page::Blocked, Page::Ok, Page::Ok, Page::Ok]);
    let log = dir.join("outcomes.jsonl");
    let proxy = Proxy::start(&[
        "--config",
        config.to_str().unwrap(),
        "--outcome-log",
        log.to_str().unwrap(),
    ]);

    assert_eq!(http_through(&proxy, port, GET), HTTP_OK);
    let line = proxy.line_with("result conn=");
    assert!(
        line.contains(" strategy=split-host attempts=[plain:http_block(451),split-host:ok] "),
        "{line}"
    );
    assert!(line.contains(r#"outcome="ok""#), "{line}");
    assert_eq!(http_through(&proxy, port, GET), HTTP_OK);
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" attempts=[split-host:ok] "), "{line}");

    // A POST is not sent twice, but it starts with what worked for the host.
    let post = b"POST / HTTP/1.1\r\nHost: web.example\r\nContent-Length: 4\r\n\r\nbody";
    assert_eq!(http_through(&proxy, port, post), HTTP_OK);
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" strategy=split-host "), "{line}");
    assert!(!line.contains(" attempts="), "{line}");
    assert_eq!(decisions(&log, 3), ["fallback_ok", "cache_ok", "single"]);
    assert_eq!(outcome_records(&log, 3)[2]["proto"], "http");
}

#[test]
fn engine_settings_from_the_file_reach_the_proxy() {
    let dir = test_dir("engine-settings");
    let config = engine_config(&dir, r#""plain", "split-host""#);
    let mut text = std::fs::read_to_string(&config).unwrap();
    text.push_str(
        "\n[engine]\nreplay_http_methods = [\"HEAD\"]\nattempt_budget = { attempts = 1 }\n",
    );
    std::fs::write(&config, text).unwrap();
    let http = http_server(vec![Page::Blocked]);
    let tls = scripted_server(vec![Answer::Reset]);
    let log = dir.join("outcomes.jsonl");
    let proxy = Proxy::start(&[
        "--config",
        config.to_str().unwrap(),
        "--outcome-log",
        log.to_str().unwrap(),
    ]);

    // GET is no longer replayed: one attempt, the block page goes through.
    assert_eq!(http_through(&proxy, http, GET), BLOCK_PAGE);
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" strategy=plain "), "{line}");
    assert!(!line.contains(" attempts="), "{line}");

    // One attempt per connection: a reset ends it.
    assert_eq!(hello_through(&proxy, tls), b"");
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" attempts=[plain:rst] "), "{line}");
    assert!(
        line.contains(r#"outcome="engine: the attempt budget is spent""#),
        "{line}"
    );
    assert_eq!(decisions(&log, 2), ["single", "budget_spent"]);
}

/// The outcome log's records once it holds `n` lines (or after 5 s).
fn outcome_records(path: &Path, n: usize) -> Vec<serde_json::Value> {
    let until = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        if text.lines().count() >= n || std::time::Instant::now() > until {
            return text
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
        }
        thread::sleep(Duration::from_millis(10));
    }
}

/// The `decision` of every record (`-` for none), once there are `n`.
fn decisions(path: &Path, n: usize) -> Vec<String> {
    outcome_records(path, n)
        .iter()
        .map(|r| r["decision"].as_str().unwrap_or("-").to_owned())
        .collect()
}

#[test]
fn the_outcome_log_has_a_json_line_per_connection() {
    use std::os::unix::fs::PermissionsExt;
    let dir = test_dir("outcome-log");
    let config = engine_config(&dir, r#""plain", "split-host""#);
    let mut text = std::fs::read_to_string(&config).unwrap();
    text.push_str("\n[log]\nlog_hostnames = \"hash\"\n");
    std::fs::write(&config, text).unwrap();
    let log = dir.join("state/outcomes.jsonl");
    let port = scripted_server(vec![Answer::Reset, Answer::Reply, Answer::Reply]);
    let proxy = Proxy::start(&[
        "--config",
        config.to_str().unwrap(),
        "--outcome-log",
        log.to_str().unwrap(),
        "--resolve",
        "a.example=127.0.0.1",
    ]);

    assert_eq!(hello_through(&proxy, port), SERVER_BYTES);
    let line = proxy.line_with("result conn=");
    assert!(
        line.contains(" ip=h-") && !line.contains(&format!("127.0.0.1:{port}")),
        "{line}"
    );
    assert_eq!(hello_through(&proxy, port), SERVER_BYTES);
    proxy.line_with("result conn=");
    let (_s, rep) = proxy.connect(&ipv4_request([127, 0, 0, 1], refused_port()));
    assert_eq!(rep, CONNECTION_REFUSED);
    proxy.line_with("result conn=");
    let (_s, rep) = proxy.connect(&domain_request("a.example", refused_port()));
    assert_eq!(rep, CONNECTION_REFUSED);
    proxy.line_with("result conn=");

    let r = outcome_records(&log, 4);
    assert_eq!(r.len(), 4, "{r:?}");
    let first = &r[0];
    assert_eq!(first["decision"], "fallback_ok", "{first}");
    assert_eq!(first["proto"], "tls");
    assert_eq!(first["profile"], "tls");
    assert_eq!(first["strategy"], "split-host");
    assert_eq!(first["port"], port);
    assert_eq!(first["attempts"][0]["strategy"], "plain");
    assert_eq!(first["attempts"][0]["result"], "rst");
    assert_eq!(first["attempts"][1]["result"], "ok");
    assert!(first["attempts"][1]["ms"].is_u64(), "{first}");
    assert_eq!(first["outcome"], "ok");
    // The SNI, hashed; the same in the next record.
    let host = first["host"].as_str().unwrap();
    assert!(host.starts_with("h-"), "{first}");
    assert_eq!(r[1]["host"], host);
    assert_eq!(r[1]["decision"], "cache_ok", "{}", r[1]);
    assert!(first["ts"].as_str().unwrap().ends_with('Z'));
    // Ended before the first data: no profile, no decision.
    let early = &r[2];
    assert!(
        early.get("decision").is_none() && early.get("profile").is_none(),
        "{early}"
    );
    assert!(
        early["outcome"].as_str().unwrap().starts_with("connect"),
        "{early}"
    );
    assert!(early["ip"].as_str().unwrap().starts_with("h-"), "{early}");
    assert!(early.get("host").is_none(), "{early}");
    // A named request that ended early: the asked name.
    let named = &r[3];
    assert!(named["host"].as_str().unwrap().starts_with("h-"), "{named}");
    assert_ne!(named["host"], host);

    let text = std::fs::read_to_string(&log).unwrap();
    for plain in ["blocked.example", "a.example", "127.0.0.1"] {
        assert!(!text.contains(plain), "{text}");
    }
    let mode = std::fs::metadata(&log).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

#[test]
fn outcome_log_true_writes_to_the_state_directory() {
    let xdg = test_dir("outcome-default");
    write_file(
        &xdg,
        "meltem/config.toml",
        "schema = 1\n[acl]\nallow = [\"127.0.0.1\"]\n[log]\noutcome_log = true\n[[strategy]]\nname = \"plain\"\nops = []\n[[profile]]\nname = \"other\"\nmatch = { ports = [1] }\nchain = [\"plain\"]\n",
    );
    let proxy = Proxy::start_in(&xdg, &[]);
    proxy.echo(echo_server(), b"hello");
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" profile=- strategy=none "), "{line}");
    let log = xdg.join("state/meltem/outcomes.jsonl");
    assert_eq!(decisions(&log, 1), ["no_profile"]);
    drop(proxy);

    // Without a state directory, `true` stops the start.
    let out = meltem(&xdg)
        .env("XDG_STATE_HOME", "relative")
        .env_remove("HOME")
        .args(["run", "--listen", "127.0.0.1:0"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("log.outcome_log = true needs a state directory"),
        "{err}"
    );
}

#[test]
fn a_block_page_on_every_attempt_goes_to_the_client() {
    let dir = test_dir("engine-http-blocked");
    let config = engine_config(&dir, r#""plain""#);
    let port = http_server(vec![Page::Blocked]);
    let log = dir.join("outcomes.jsonl");
    let proxy = Proxy::start(&[
        "--config",
        config.to_str().unwrap(),
        "--outcome-log",
        log.to_str().unwrap(),
    ]);

    assert_eq!(http_through(&proxy, port, GET), BLOCK_PAGE);
    let line = proxy.line_with("result conn=");
    assert!(
        line.contains(" attempts=[plain:http_block(451)] "),
        "{line}"
    );
    assert!(
        line.contains(r#"outcome="engine: every strategy of the chain failed""#),
        "{line}"
    );
    assert_eq!(decisions(&log, 1), ["chain_exhausted"]);
}

/// A censor's redirect to its warning page.
const TO_WARNING: &[u8] = b"HTTP/1.1 302 Found\r\nLocation: http://www.warning.example:80/?u=web\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
/// A site's own redirect.
const TO_ELSEWHERE: &[u8] =
    b"HTTP/1.1 302 Found\r\nLocation: /elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
/// A 200 block page whose head and body come in two reads.
const MARKED_HEAD: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 22\r\nConnection: close\r\n\r\n";
const MARKED_BODY: &[u8] = b"<p>lab-block-mark</p>\n";

/// `engine_config` with these lines added under `[engine]`.
fn engine_config_with(dir: &Path, chain: &str, engine: &str) -> PathBuf {
    let config = engine_config(dir, chain);
    let mut text = std::fs::read_to_string(&config).unwrap();
    text.push_str(&format!("\n[engine]\n{engine}\n"));
    std::fs::write(&config, text).unwrap();
    config
}

#[test]
fn the_engine_moves_past_a_redirect_to_a_block_host() {
    let dir = test_dir("engine-http-redirect");
    let config = engine_config_with(
        &dir,
        r#""plain", "split-host""#,
        r#"block_hosts = ["warning.example"]"#,
    );
    let blocked = http_server(vec![Page::Raw(TO_WARNING), Page::Ok]);
    let own = http_server(vec![Page::Raw(TO_ELSEWHERE)]);
    let proxy = Proxy::start(&["--config", config.to_str().unwrap()]);

    // The redirect does not reach the client; split gets the page.
    assert_eq!(http_through(&proxy, blocked, GET), HTTP_OK);
    let line = proxy.line_with("result conn=");
    assert!(
        line.contains(" strategy=split-host attempts=[plain:http_block(302),split-host:ok] "),
        "{line}"
    );
    // A redirect to a host not in the list is the site's own answer.
    assert_eq!(http_through(&proxy, own, GET), TO_ELSEWHERE);
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" attempts=[plain:ok] "), "{line}");
}

#[test]
fn a_redirect_to_a_block_host_on_every_attempt_goes_to_the_client() {
    let dir = test_dir("engine-http-redirect-blocked");
    let config = engine_config_with(&dir, r#""plain""#, r#"block_hosts = ["warning.example"]"#);
    let port = http_server(vec![Page::Raw(TO_WARNING)]);
    let proxy = Proxy::start(&["--config", config.to_str().unwrap()]);

    assert_eq!(http_through(&proxy, port, GET), TO_WARNING);
    let line = proxy.line_with("result conn=");
    assert!(
        line.contains(" attempts=[plain:http_block(302)] "),
        "{line}"
    );
    assert!(
        line.contains(r#"outcome="engine: every strategy of the chain failed""#),
        "{line}"
    );
}

#[test]
fn a_block_mark_after_the_head_is_found_before_the_client_gets_anything() {
    let dir = test_dir("engine-http-mark");
    let config = engine_config_with(
        &dir,
        r#""plain", "split-host""#,
        r#"block_marks = ["lab-block-mark"]"#,
    );
    let port = http_server(vec![Page::Paused(MARKED_HEAD, MARKED_BODY), Page::Ok]);
    let proxy = Proxy::start(&["--config", config.to_str().unwrap()]);

    assert_eq!(http_through(&proxy, port, GET), HTTP_OK);
    let line = proxy.line_with("result conn=");
    assert!(
        line.contains(" strategy=split-host attempts=[plain:http_block(200),split-host:ok] "),
        "{line}"
    );
}

#[test]
fn without_block_lists_redirects_and_marked_pages_pass_as_before() {
    let dir = test_dir("engine-http-no-lists");
    let config = engine_config(&dir, r#""plain", "split-host""#);
    let port = http_server(vec![
        Page::Raw(TO_WARNING),
        Page::Paused(MARKED_HEAD, MARKED_BODY),
    ]);
    let proxy = Proxy::start(&["--config", config.to_str().unwrap()]);

    assert_eq!(http_through(&proxy, port, GET), TO_WARNING);
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" attempts=[plain:ok] "), "{line}");
    let page = [MARKED_HEAD, MARKED_BODY].concat();
    assert_eq!(http_through(&proxy, port, GET), page);
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" attempts=[plain:ok] "), "{line}");
}

/// The `(-, IP, port)` hint: what a named connection learned is what a
/// connection without a name to the same (IP, port) starts with.
#[test]
fn a_connection_without_a_name_starts_with_what_a_named_one_learned() {
    let dir = test_dir("engine-unnamed");
    let config = engine_config(&dir, r#""plain", "split-host""#);
    let port = http_server(vec![Page::Blocked, Page::Ok, Page::Ok]);
    let log = dir.join("outcomes.jsonl");
    let proxy = Proxy::start(&[
        "--config",
        config.to_str().unwrap(),
        "--outcome-log",
        log.to_str().unwrap(),
    ]);

    // Named (Host: web.example): plain gets a block page, split-host works.
    assert_eq!(http_through(&proxy, port, GET), HTTP_OK);
    let line = proxy.line_with("result conn=");
    assert!(
        line.contains(" attempts=[plain:http_block(451),split-host:ok] "),
        "{line}"
    );
    // No name at all (an IP request, no Host): the unnamed entry of the same
    // (IP, port) knows that split-host works and plain is blocked.
    let no_host = b"GET / HTTP/1.1\r\n\r\n";
    assert_eq!(http_through(&proxy, port, no_host), HTTP_OK);
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" attempts=[split-host:ok] "), "{line}");
    assert!(!line.contains(" host="), "{line}");
    assert_eq!(decisions(&log, 2), ["fallback_ok", "cache_ok"]);
}

/// The plain rate limit: a second plain attempt to the same (IP, port)
/// within `engine.plain_interval` is skipped for the next heavier strategy.
/// A connection that skipped its plain attempt for the rate limit does not
/// write its strategy as the working one: the parallel connections of a
/// browser to an open site would otherwise put it on a trick for hours.
#[test]
fn a_strategy_found_after_a_skipped_plain_attempt_is_not_cached() {
    let dir = test_dir("engine-plain-limit-cache");
    let config = engine_config(&dir, r#""tlsrec-host", "split-host""#);
    let proxy = Proxy::start(&["--config", config.to_str().unwrap()]);
    let port = scripted_server(vec![
        // Reset; the plain probe is answered, then reset: nothing learned.
        Answer::Reset,
        Answer::ReplyAndReset,
        // Within 10 s: reset, plain skipped, split-host answers.
        Answer::Reset,
        Answer::Reply,
        // split-host was not cached: the chain starts over.
        Answer::Reset,
        Answer::Reply,
    ]);
    assert_eq!(hello_through(&proxy, port), SERVER_BYTES);
    proxy.line_with("result conn=");
    for _ in 0..2 {
        assert_eq!(hello_through(&proxy, port), SERVER_BYTES);
        let line = proxy.line_with("result conn=");
        assert!(
            line.contains(" attempts=[tlsrec-host:rst,none:rate_limited,split-host:ok] "),
            "{line}"
        );
    }
}

#[test]
fn a_quick_second_plain_attempt_to_a_target_is_skipped() {
    let dir = test_dir("engine-plain-limit");
    let config = engine_config(&dir, r#""tlsrec-host", "split-host""#);
    let log = dir.join("outcomes.jsonl");
    let proxy = Proxy::start(&[
        "--config",
        config.to_str().unwrap(),
        "--outcome-log",
        log.to_str().unwrap(),
    ]);
    // Reset, then the plain probe is answered but reset right after: the
    // cache learns nothing of plain, so the next reset asks again.
    let script = || {
        scripted_server(vec![
            Answer::Reset,
            Answer::ReplyAndReset,
            Answer::Reset,
            Answer::Reply,
        ])
    };
    let port = script();
    assert_eq!(hello_through(&proxy, port), SERVER_BYTES);
    let line = proxy.line_with("result conn=");
    assert!(
        line.contains(" attempts=[tlsrec-host:rst,none:ok] "),
        "{line}"
    );
    // Within 10 s: no plain probe; the reset is taken for a censor's.
    assert_eq!(hello_through(&proxy, port), SERVER_BYTES);
    let line = proxy.line_with("result conn=");
    assert!(
        line.contains(
            " strategy=split-host attempts=[tlsrec-host:rst,none:rate_limited,split-host:ok] "
        ),
        "{line}"
    );
    let r = outcome_records(&log, 2);
    assert_eq!(r[1]["attempts"][1]["strategy"], "none");
    assert_eq!(r[1]["attempts"][1]["result"], "rate_limited");
    assert_eq!(r[1]["attempts"][1]["ms"], 0);
    assert_eq!(r[1]["decision"], "fallback_ok");

    // `plain_interval = "0s"`: no limit.
    let mut text = std::fs::read_to_string(&config).unwrap();
    text.push_str("\n[engine]\nplain_interval = \"0s\"\n");
    std::fs::write(&config, text).unwrap();
    let proxy = Proxy::start(&["--config", config.to_str().unwrap()]);
    let port = script();
    for _ in 0..2 {
        assert_eq!(hello_through(&proxy, port), SERVER_BYTES);
        let line = proxy.line_with("result conn=");
        assert!(
            line.contains(" attempts=[tlsrec-host:rst,none:ok] "),
            "{line}"
        );
    }
}

/// The whole chain failed with a censor's sign on two ports of one IP for
/// one name: `class=chain_failed`.
#[test]
fn a_chain_that_fails_on_two_ports_is_classified() {
    let dir = test_dir("engine-chain-failed");
    let config = engine_config(&dir, r#""plain", "split-host""#);
    let log = dir.join("outcomes.jsonl");
    let proxy = Proxy::start(&[
        "--config",
        config.to_str().unwrap(),
        "--outcome-log",
        log.to_str().unwrap(),
    ]);
    let fails = || {
        let port = scripted_server(vec![Answer::Reset, Answer::Reset]);
        assert!(hello_through(&proxy, port).is_empty());
        let line = proxy.line_with("result conn=");
        assert!(
            line.contains(" attempts=[plain:rst,split-host:rst] "),
            "{line}"
        );
        assert!(
            line.contains(r#"outcome="engine: every strategy of the chain failed""#),
            "{line}"
        );
        line
    };
    // One port: a signal, no class yet.
    assert!(!fails().contains(" class="));
    // The same name (the hello's SNI) on another port.
    assert!(fails().contains(" class=chain_failed "));
    let r = outcome_records(&log, 2);
    assert_eq!(r[1]["class"], "chain_failed");
    assert_eq!(decisions(&log, 2), ["chain_exhausted", "chain_exhausted"]);
}

#[test]
fn the_file_paths_stay_out_of_the_default_log() {
    let dir = test_dir("path-privacy");
    let config = engine_config(&dir, r#""plain", "split-host""#);
    let log = dir.join("state/outcomes.jsonl");
    let cache = dir.join("state/meltem/cache.v1.json");
    let proxy = Proxy::start(&[
        "--config",
        config.to_str().unwrap(),
        "--outcome-log",
        log.to_str().unwrap(),
        "--cache-file",
        cache.to_str().unwrap(),
    ]);
    let dir_text = dir.to_str().unwrap();
    for needle in ["config: ", "outcome log:", "cache file:"] {
        let line = proxy.line_with(needle);
        assert!(!line.contains(dir_text), "{line}");
    }
}

#[test]
fn the_cache_file_keeps_what_worked_across_a_restart() {
    use std::os::unix::fs::PermissionsExt;
    let dir = test_dir("cache-file");
    let config = engine_config(&dir, r#""plain", "split-host""#);
    // One server for both runs: the cache is keyed by its port.
    let port = scripted_server(vec![Answer::Reset, Answer::Reply, Answer::Reply]);
    let cache = dir.join("state/meltem/cache.v1.json");
    let start = |log: &str| {
        Proxy::start(&[
            "--config",
            config.to_str().unwrap(),
            "--outcome-log",
            dir.join(log).to_str().unwrap(),
            "--cache-file",
            cache.to_str().unwrap(),
        ])
    };

    let mut proxy = start("first.jsonl");
    assert!(proxy.line_with("cache file:").contains("none yet"));
    assert_eq!(hello_through(&proxy, port), SERVER_BYTES);
    proxy.line_with("result conn=");
    assert_eq!(decisions(&dir.join("first.jsonl"), 1), ["fallback_ok"]);
    proxy.terminate();
    drop(proxy);

    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&cache), 0o600);
    assert_eq!(mode(cache.parent().unwrap()), 0o700);
    let text = std::fs::read_to_string(&cache).unwrap();
    let file: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(file["format"], "meltem-cache", "{text}");
    assert_eq!(file["schema"], 1, "{text}");
    let entries = file["entries"].as_array().unwrap();
    // The SNI's entry and the unnamed copy on the same address and port.
    assert_eq!(entries.len(), 2, "{text}");
    let names: Vec<&str> = entries
        .iter()
        .map(|e| e["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["blocked.example", ""], "{text}");
    for e in entries {
        assert_eq!(e["ip"], "127.0.0.1", "{e}");
        assert_eq!(e["port"], port, "{e}");
        assert_eq!(e["strategy"], "split-host", "{e}");
        assert_eq!(e["ops"], "split@host+1", "{e}");
        assert_eq!((&e["ok"], &e["fail"]), (&1.into(), &1.into()), "{e}");
        assert!(e["expires"].as_str().unwrap().ends_with('Z'), "{e}");
    }

    // Restarted: the first connection starts with what worked.
    let proxy = start("second.jsonl");
    let line = proxy.line_with("cache file:");
    assert!(
        line.contains(
            "2 entries restored, skipped expired=0 future=0 unknown=0 changed=0 malformed=0"
        ),
        "{line}"
    );
    assert_eq!(hello_through(&proxy, port), SERVER_BYTES);
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" attempts=[split-host:ok] "), "{line}");
    let r = outcome_records(&dir.join("second.jsonl"), 1);
    assert_eq!(r[0]["decision"], "cache_ok", "{}", r[0]);
    assert_eq!(r[0]["strategy"], "split-host", "{}", r[0]);
}

#[test]
fn a_cache_file_that_is_a_link_stops_the_proxy() {
    let dir = test_dir("cache-file-link");
    let config = engine_config(&dir, r#""plain""#);
    let target = write_file(&dir, "elsewhere.json", "{}");
    let link = dir.join("cache.v1.json");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let out = run_to_end(&[
        "run",
        "--listen",
        "127.0.0.1:0",
        "--config",
        config.to_str().unwrap(),
        "--cache-file",
        link.to_str().unwrap(),
    ]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{err}");
    assert!(
        err.contains("cache file") && err.contains("symbolic link"),
        "{err}"
    );
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "{}");
}

/// What an empty cache writes.
fn empty_cache() -> serde_json::Value {
    serde_json::json!({ "format": "meltem-cache", "schema": 1, "entries": [] })
}

/// Start with `text` as the cache file, stop with SIGTERM; return the first
/// `cache file:` line and the file afterwards.
fn start_and_stop_with_cache(name: &str, text: &str) -> (String, serde_json::Value) {
    let dir = test_dir(name);
    let config = engine_config(&dir, r#""plain""#);
    let cache = write_file(&dir, "cache.v1.json", text);
    let mut proxy = Proxy::start(&[
        "--config",
        config.to_str().unwrap(),
        "--cache-file",
        cache.to_str().unwrap(),
    ]);
    let line = proxy.line_with("cache file:");
    proxy.terminate();
    let after = std::fs::read_to_string(&cache).unwrap();
    (line, serde_json::from_str(&after).unwrap())
}

#[test]
fn an_unusable_cache_file_of_meltem_is_replaced() {
    let (line, file) = start_and_stop_with_cache(
        "cache-file-schema",
        r#"{"format": "meltem-cache", "schema": 2, "entries": []}"#,
    );
    assert!(line.contains("WARN"), "{line}");
    assert!(
        line.contains(
            "cache file: unknown schema, starting empty; it is replaced on the next save"
        ),
        "{line}"
    );
    // Nothing was learned, but the file is rewritten on shutdown.
    assert_eq!(file, empty_cache());
}

#[test]
fn an_empty_cache_file_is_started_from() {
    let (line, file) = start_and_stop_with_cache("cache-file-empty", "");
    assert!(line.contains("cache file: empty, starting empty"), "{line}");
    assert_eq!(file, empty_cache());
}

#[test]
fn a_file_that_is_not_a_cache_file_stops_the_proxy_untouched() {
    let dir = test_dir("cache-file-foreign");
    let config = engine_config(&dir, r#""plain""#);
    let text = "schema = 1\n\n[engine]\nplain_interval = \"10s\"\n";
    for (name, bytes) in [
        ("other.toml", text.as_bytes()),
        ("data.json", br#"{"schema": 1, "entries": []}"#.as_slice()),
        ("binary", b"\xff\xfe\x00cache".as_slice()),
    ] {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        let out = run_to_end(&[
            "run",
            "--listen",
            "127.0.0.1:0",
            "--config",
            config.to_str().unwrap(),
            "--cache-file",
            path.to_str().unwrap(),
        ]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{err}");
        let want = format!(
            "cache file {}: not a meltem cache file; remove it or choose another path",
            path.display()
        );
        assert!(err.contains(&want), "{err}");
        assert!(!err.contains("ready: listening"), "{err}");
        assert_eq!(std::fs::read(&path).unwrap(), bytes, "{name}");
    }
}

#[test]
fn a_file_option_with_a_tilde_is_refused() {
    let dir = test_dir("option-tilde");
    let config = engine_config(&dir, r#""plain""#);
    for (option, p) in [
        ("--cache-file", "~"),
        ("--cache-file", "~/cache.v1.json"),
        ("--cache-file", "~user/cache.v1.json"),
        ("--outcome-log", "~/outcomes.jsonl"),
    ] {
        let out = run_to_end(&[
            "run",
            "--listen",
            "127.0.0.1:0",
            "--config",
            config.to_str().unwrap(),
            option,
            p,
        ]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "{err}");
        assert!(
            err.contains(&format!(
                "{option}: `~` is not expanded here; write the full path"
            )),
            "{err}"
        );
    }
}

// ---------------------------------------------------------------------------
// DNS over HTTPS

/// The DoH server's zone: names that only it can resolve (`.invalid`
/// never resolves elsewhere, RFC 6761).
const ZONE: &[(&str, [u8; 4])] = &[
    ("site.invalid", [127, 0, 0, 1]),
    ("other.invalid", [127, 0, 0, 1]),
];

/// `meltem run --strategy none` to loopback with the DoH server at `doh`,
/// named [`ALLOWED`], the test CA trusted, and `extra`.
fn start_with_dns(doh: u16, extra: &[&str]) -> Proxy {
    let upstream = format!("https://{ALLOWED}:{doh}/dns-query@127.0.0.1");
    let ca = fixture("ca.pem");
    let mut args = vec![
        "--strategy",
        "none",
        "--allow",
        "127.0.0.1",
        "--dns-upstream",
        &upstream,
        "--dns-cacert",
        ca.to_str().unwrap(),
    ];
    args.extend_from_slice(extra);
    Proxy::start(&args)
}

/// One message to a one-shot echo server through the proxy, asked for by
/// `name` (SOCKS5 with a domain).
fn echo_by_name(proxy: &Proxy, name: &str) {
    let port = echo_server();
    let (mut s, rep) = proxy.connect(&domain_request(name, port));
    assert_eq!(rep, SUCCEEDED, "{name}");
    s.write_all(b"ping").unwrap();
    s.shutdown(Shutdown::Write).unwrap();
    let mut back = Vec::new();
    s.read_to_end(&mut back).unwrap();
    assert_eq!(back, b"ping");
}

/// The names the DoH server was asked, in order.
fn asked(requests: &std::sync::Mutex<Vec<common::Request>>) -> Vec<String> {
    requests
        .lock()
        .unwrap()
        .iter()
        .map(|(_, query)| common::qname(query))
        .collect()
}

#[test]
fn names_are_resolved_over_doh_and_their_answers_kept() {
    let dir = test_dir("doh-run");
    let log = dir.join("outcomes.jsonl");
    let (doh, requests) = doh_server(Doh::Zone(ZONE));
    let proxy = start_with_dns(doh, &["--outcome-log", log.to_str().unwrap()]);
    let setup = proxy.line_with("dns: ");
    assert!(
        setup.contains(&format!(
            "dns: DNS over HTTPS via upstream --dns-upstream ({ALLOWED} port {doh}, bootstrap \
             127.0.0.1), strategy=none"
        )),
        "{setup}"
    );

    // Only the DoH server knows the name: the client reaches the server.
    echo_by_name(&proxy, "site.invalid");
    let line = proxy.line_with("result conn=");
    assert!(
        line.contains(" target=<redacted>:") && line.contains(" dns=doh ip=<redacted> "),
        "{line}"
    );
    assert!(line.contains(r#"outcome="ok""#), "{line}");
    // An A and an AAAA query.
    assert_eq!(asked(&requests), ["site.invalid", "site.invalid"]);

    // The answer cache: no query, whatever the case or a trailing dot.
    echo_by_name(&proxy, "SITE.invalid.");
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" dns=cache ip=<redacted> "), "{line}");
    assert_eq!(requests.lock().unwrap().len(), 2);

    let r = outcome_records(&log, 2);
    assert_eq!(
        (&r[0]["dns"], &r[1]["dns"]),
        (&"doh".into(), &"cache".into())
    );
    let text = std::fs::read_to_string(&log).unwrap();
    assert!(
        !text.to_ascii_lowercase().contains("site.invalid"),
        "{text}"
    );
}

#[test]
fn unanswered_lookups_of_two_names_are_classed_as_a_dns_block() {
    // The only DoH server is down.
    let proxy = start_with_dns(refused_port(), &[]);
    let mut lines = Vec::new();
    // One name, twice, is one name; the second name makes the class.
    // (The second lookup is not made: the first failed a moment ago.)
    for (name, source) in [
        ("one.invalid", "doh"),
        ("ONE.invalid", "cache"),
        ("two.invalid", "doh"),
    ] {
        let (_s, rep) = proxy.connect(&domain_request(name, 443));
        assert_eq!(rep, HOST_UNREACHABLE, "{name}");
        let line = proxy.line_with("result conn=");
        assert!(
            line.contains(&format!(" dns={source}:connect_error ")),
            "{line}"
        );
        lines.push(line);
    }
    assert!(!lines[0].contains(" class="), "{}", lines[0]);
    assert!(!lines[1].contains(" class="), "{}", lines[1]);
    assert!(lines[2].contains(" class=dns_block"), "{}", lines[2]);
}

#[test]
fn a_failed_lookup_fails_the_connection_and_asks_no_other_resolver() {
    // The system resolver knows localhost, and an echo server listens
    // where it points: a fallback to it would connect.
    use std::net::ToSocketAddrs;
    assert!(
        ("localhost", 1)
            .to_socket_addrs()
            .is_ok_and(|mut a| a.next().is_some())
    );
    let port = echo_server();

    // The DoH server is down.
    let down = refused_port();
    let proxy = start_with_dns(down, &[]);
    let (_s, rep) = proxy.connect(&domain_request("localhost", port));
    assert_eq!(rep, HOST_UNREACHABLE);
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" dns=doh:connect_error "), "{line}");
    assert!(
        line.contains(&format!(
            r#"outcome="cannot resolve the destination name over DNS over HTTPS: connect_error: no TCP connection to 127.0.0.1:{down}: refused""#
        )),
        "{line}"
    );
    assert!(!line.contains("localhost"), "{line}");
    drop(proxy);

    // The DoH server does not know the name: kept as such for a while.
    let (doh, requests) = doh_server(Doh::Zone(ZONE));
    let proxy = start_with_dns(doh, &[]);
    for source in ["doh", "cache"] {
        let (_s, rep) = proxy.connect(&domain_request("localhost", port));
        assert_eq!(rep, HOST_UNREACHABLE, "{source}");
        let line = proxy.line_with("result conn=");
        assert!(
            line.contains(&format!(" dns={source}:no_address ")),
            "{line}"
        );
        assert!(
            line.contains(
                r#"outcome="cannot resolve the destination name: the DNS over HTTPS server has no address for it""#
            ),
            "{line}"
        );
    }
    assert_eq!(asked(&requests), ["localhost", "localhost"]);
    // HTTP CONNECT gets the 502 of any name that does not resolve.
    let (_s, response) = http_connect(
        &proxy,
        &format!("CONNECT localhost:{port} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n"),
    );
    assert!(response.starts_with("HTTP/1.1 502 "), "{response}");
}

#[test]
fn an_open_dns_connection_is_used_again_until_the_server_closes_it() {
    let idle = Duration::from_millis(700);
    let (doh, requests, connections) = kept_doh_server(Doh::Zone(ZONE), idle);
    let proxy = start_with_servers("doh-reuse", &[doh_url(doh)]);
    echo_by_name(&proxy, "site.invalid");
    let lookup = proxy.line_with("dns lookup conn=");
    assert!(!lookup.contains("reused"), "{lookup}");
    // The other name's queries go over the same connection.
    echo_by_name(&proxy, "other.invalid");
    let lookup = proxy.line_with("dns lookup conn=");
    assert!(
        lookup.contains(" dns=doh strategy=none attempts=[] reused=true "),
        "{lookup}"
    );
    assert_eq!(connections.load(Ordering::SeqCst), 1);
    // Both queries are padded: their length tells nothing of the name's.
    let lengths: Vec<usize> = requests.lock().unwrap().iter().map(|r| r.1.len()).collect();
    assert_eq!(lengths, [128; 4]);

    // Closed by the server: noticed, and a new connection is made.
    thread::sleep(idle + Duration::from_millis(300));
    let (_s, rep) = proxy.connect(&domain_request("gone.invalid", 443));
    assert_eq!(rep, HOST_UNREACHABLE);
    let lookup = proxy.line_with("dns lookup conn=");
    assert!(
        lookup.contains(" dns=doh:no_address ") && !lookup.contains("reused"),
        "{lookup}"
    );
    assert_eq!(connections.load(Ordering::SeqCst), 2);
}

#[test]
fn an_open_dot_connection_is_used_again() {
    let (dot, connections) = dot_server(zone(Dot::default()));
    let proxy = start_with_servers("dot-reuse", &[dot_url(dot)]);
    echo_by_name(&proxy, "site.invalid");
    let lookup = proxy.line_with("dns lookup conn=");
    assert!(!lookup.contains("reused"), "{lookup}");
    echo_by_name(&proxy, "other.invalid");
    let lookup = proxy.line_with("dns lookup conn=");
    assert!(
        lookup.contains(" dns=dot ") && lookup.contains(" reused=true "),
        "{lookup}"
    );
    assert_eq!(dot_asked(&connections).len(), 2);
}

#[test]
fn a_failed_lookup_is_remembered_for_a_moment() {
    let (doh, requests) = doh_server(Doh::ServerError);
    let proxy = start_with_dns(doh, &[]);
    for source in ["doh", "cache"] {
        let (_s, rep) = proxy.connect(&domain_request("site.invalid", 443));
        assert_eq!(rep, HOST_UNREACHABLE, "{source}");
        let line = proxy.line_with("result conn=");
        assert!(
            line.contains(&format!(" dns={source}:http_status")),
            "{line}"
        );
        assert!(line.contains("over DNS over HTTPS: "), "{line}");
    }
    let asked_once = requests.lock().unwrap().len();
    assert!((1..=2).contains(&asked_once), "{asked_once}");
    thread::sleep(Duration::from_millis(5100));
    let (_s, _) = proxy.connect(&domain_request("site.invalid", 443));
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" dns=doh:http_status"), "{line}");
    assert_eq!(requests.lock().unwrap().len(), 2 * asked_once);
}

/// `[dns]` with the server at `doh` and `keys`; loopback allowed.
fn dns_config(dir: &Path, doh: u16, keys: &str) -> PathBuf {
    write_file(
        dir,
        "config.toml",
        &format!(
            r#"schema = 1

[acl]
allow = ["127.0.0.0/8", "::1/128"]

[dns]
cacert = ["{ca}"]
{keys}

[[dns.upstream]]
name = "lab"
url = "https://{ALLOWED}:{doh}/dns-query"
bootstrap = ["127.0.0.1"]
"#,
            ca = fixture("ca.pem").display()
        ),
    )
}

#[test]
fn the_system_resolver_is_asked_only_as_the_configured_fallback() {
    let dir = test_dir("dns-fallback");
    let start = |doh: u16, keys: &str| {
        let config = dns_config(&dir, doh, keys);
        Proxy::start(&["--config", config.to_str().unwrap(), "--strategy", "none"])
    };
    // No server answers: the system resolver knows localhost. A warning
    // each time, also for what is remembered.
    let proxy = start(refused_port(), "fallback = \"system\"");
    for _ in 0..2 {
        echo_by_name(&proxy, "localhost");
        let warned = proxy.line_with("dns: no encrypted DNS server answered");
        assert!(
            warned.contains(" WARN ") && warned.contains("(dns.fallback)"),
            "{warned}"
        );
        assert!(!warned.contains("localhost"), "{warned}");
        let line = proxy.line_with("result conn=");
        assert!(
            line.contains(" dns=system ") && line.contains(r#"outcome="ok""#),
            "{line}"
        );
    }
    // A name neither knows: the encrypted lookup's failure.
    let (_s, rep) = proxy.connect(&domain_request("one.invalid", 443));
    assert_eq!(rep, HOST_UNREACHABLE);
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" dns=doh:connect_error "), "{line}");
    // Two names without a server's answer: still a DNS block.
    assert!(line.contains(" class=dns_block"), "{line}");
    drop(proxy);

    // What bogus_ips lists is no answer.
    let proxy = start(
        refused_port(),
        "fallback = \"system\"\nbogus_ips = [\"127.0.0.0/8\", \"::1\"]",
    );
    let (_s, rep) = proxy.connect(&domain_request("localhost", 443));
    assert_eq!(rep, HOST_UNREACHABLE);
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" dns=doh:connect_error "), "{line}");
    drop(proxy);

    // A server that answers is believed: no such name.
    let (doh, _requests) = doh_server(Doh::Zone(ZONE));
    let proxy = start(doh, "fallback = \"system\"");
    let (_s, rep) = proxy.connect(&domain_request("localhost", 443));
    assert_eq!(rep, HOST_UNREACHABLE);
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" dns=doh:no_address "), "{line}");
}

#[test]
fn without_ipv6_only_the_a_query_is_made() {
    for (test, keys, option) in [
        ("no-ipv6-file", "ipv6 = false", None),
        ("no-ipv6-option", "", Some("--no-ipv6")),
    ] {
        let dir = test_dir(test);
        let (doh, requests) = doh_server(Doh::Zone(ZONE));
        let config = dns_config(&dir, doh, keys);
        let mut args = vec!["--config", config.to_str().unwrap(), "--strategy", "none"];
        args.extend(option);
        let proxy = Proxy::start(&args);
        echo_by_name(&proxy, "site.invalid");
        let line = proxy.line_with("result conn=");
        assert!(line.contains(" dns=doh "), "{line}");
        let types: Vec<u16> = requests
            .lock()
            .unwrap()
            .iter()
            .map(|(_, q)| common::qtype(q))
            .collect();
        assert_eq!(types, [1], "{test}");
        let (_s, rep) = proxy.connect(&domain_request("gone.invalid", 443));
        assert_eq!(rep, HOST_UNREACHABLE);
        let line = proxy.line_with("result conn=");
        assert!(
            line.contains("it has no IPv4 address, and IPv6 is off"),
            "{line}"
        );
    }
}

#[test]
fn a_client_that_sends_addresses_is_told_of_once() {
    let (doh, _requests) = doh_server(Doh::Zone(ZONE));
    let proxy = start_with_dns(doh, &[]);
    let mut told = 0;
    for _ in 0..2 {
        let port = echo_server();
        let (_, rep) = proxy.connect(&ipv4_request([127, 0, 0, 1], port));
        assert_eq!(rep, SUCCEEDED);
        loop {
            let line = proxy.line_with("conn=");
            told += usize::from(line.contains("asked for an IP address"));
            if line.contains("result conn=") {
                break;
            }
        }
    }
    assert_eq!(told, 1);
}

#[test]
fn the_happy_eyeballs_delay_has_bounds() {
    for (value, needle) in [
        ("5ms", "10ms to 2s"),
        ("3s", "10ms to 2s"),
        ("x", "invalid"),
    ] {
        let out = run_to_end(&["run", "--strategy", "none", "--happy-eyeballs-delay", value]);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && err.contains(needle), "{err}");
    }
    let _proxy = Proxy::start(&["--strategy", "none", "--happy-eyeballs-delay", "50ms"]);
}

#[test]
fn static_hosts_and_addresses_are_not_looked_up() {
    let (doh, requests) = doh_server(Doh::Zone(ZONE));
    let proxy = start_with_dns(doh, &["--resolve", "site.invalid=127.0.0.1"]);
    echo_by_name(&proxy, "site.invalid");
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" dns=static ip="), "{line}");
    proxy.echo(echo_server(), b"by address");
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" dns=- ip="), "{line}");
    // An address asked for as a name is an address too.
    echo_by_name(&proxy, "127.0.0.1");
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" dns=- ip="), "{line}");
    assert!(requests.lock().unwrap().is_empty());
}

#[test]
fn without_dns_over_https_the_line_has_no_dns_field() {
    let (line, _) = result_line(&[]);
    assert!(!line.contains(" dns="), "{line}");
}

#[test]
fn the_doh_connection_walks_the_profiles_chain_and_the_next_lookup_starts_with_what_worked() {
    let dir = test_dir("doh-chain");
    let (doh, requests) = censored_doh_server(Doh::Zone(ZONE));
    let ca = fixture("ca.pem");
    let config = write_file(
        &dir,
        "config.toml",
        &format!(
            r#"schema = 1

[log]
level = "debug"

[acl]
allow = ["127.0.0.1"]

[[strategy]]
name = "plain"
ops = []

[[strategy]]
name = "tlsrec-host"
ops = [ {{ op = "tlsrec", at = "host+1" }} ]

[[profile]]
name = "doh"
match = {{ hostlist = ["{BLOCKED}"], proto = "tls" }}
chain = ["plain", "tlsrec-host"]

[dns]
cacert = ["{ca}"]

[[dns.upstream]]
name = "lab"
url = "https://{BLOCKED}:{doh}/dns-query"
bootstrap = ["127.0.0.1"]
"#,
            ca = ca.display()
        ),
    );
    let proxy = Proxy::start(&["--config", config.to_str().unwrap()]);
    let setup = proxy.line_with("dns: DNS over HTTPS");
    assert!(
        setup.contains(&format!(
            "via upstream lab ({BLOCKED} port {doh}, bootstrap 127.0.0.1), profile=doh"
        )),
        "{setup}"
    );

    // The censor resets the plain hello; tlsrec gets through.
    echo_by_name(&proxy, "site.invalid");
    let lookup = proxy.line_with("dns lookup");
    assert!(
        lookup.contains(" dns=doh strategy=tlsrec-host attempts=[plain:rst,tlsrec-host:ok] "),
        "{lookup}"
    );
    assert!(!lookup.contains("site.invalid"), "{lookup}");
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" dns=doh "), "{line}");
    // The engine's cache: another name starts with what worked.
    echo_by_name(&proxy, "other.invalid");
    let lookup = proxy.line_with("dns lookup");
    assert!(
        lookup.contains(" strategy=tlsrec-host attempts=[tlsrec-host:ok] "),
        "{lookup}"
    );
    proxy.line_with("result conn=");
    // The reset hello made no request; then an A and an AAAA query each.
    assert_eq!(
        asked(&requests),
        [
            "site.invalid",
            "site.invalid",
            "other.invalid",
            "other.invalid"
        ]
    );
}

#[test]
fn the_dns_route_warning_follows_the_server_and_strategy_in_effect() {
    let dir = test_dir("doh-warning");
    let config = write_file(
        &dir,
        "config.toml",
        "schema = 1\n\
         [[strategy]]\nname = \"plain\"\nops = []\n\
         [[profile]]\nname = \"web\"\nmatch = { ports = [443] }\nchain = [\"plain\"]\n\
         [[dns.upstream]]\nname = \"home\"\nurl = \"https://dns.example:8443/dns-query\"\n\
         bootstrap = [\"192.0.2.53\"]\n",
    );
    let startup = |extra: &[&str]| {
        let mut args = vec!["--config", config.to_str().unwrap()];
        args.extend_from_slice(extra);
        Proxy::start(&args).startup()
    };
    let unmatched = |lines: &[String]| -> Vec<String> {
        lines
            .iter()
            .filter(|l| l.contains("no profile matches"))
            .cloned()
            .collect()
    };
    let has = |lines: &[String], want: &str| lines.iter().any(|l| l.contains(want));

    // Port 8443: `web` does not take it; told once, by run.
    let lines = startup(&[]);
    let warned = unmatched(&lines);
    assert_eq!(warned.len(), 1, "{lines:#?}");
    assert!(
        warned[0].contains("dns: no profile matches a TLS connection to upstream home, so its DNS over HTTPS connections are sent plain"),
        "{lines:#?}"
    );
    assert!(
        has(
            &lines,
            "dns: DNS over HTTPS via upstream home (dns.example port 8443, bootstrap 192.0.2.53), profile=- strategy=none"
        ),
        "{lines:#?}"
    );
    // `--strategy` sends it with the fixed strategy.
    let lines = startup(&["--strategy", "split@host+1"]);
    assert!(unmatched(&lines).is_empty(), "{lines:#?}");
    assert!(
        has(&lines, "bootstrap 192.0.2.53), strategy=split@host+1"),
        "{lines:#?}"
    );
    // `--dns-upstream`: for that server, which `web` takes on port 443.
    let lines = startup(&["--dns-upstream", "https://other.example/q@192.0.2.54"]);
    assert!(unmatched(&lines).is_empty(), "{lines:#?}");
    assert!(
        has(
            &lines,
            "via upstream --dns-upstream (other.example port 443, bootstrap 192.0.2.54), profile=web"
        ),
        "{lines:#?}"
    );

    // `config check` keeps the file's warning, with its line.
    let out = run_to_end(&["config", "check", config.to_str().unwrap()]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{text}");
    assert!(
        text.contains("dns.upstream `home`: no profile matches a TLS connection to the server"),
        "{text}"
    );
    for want in [
        "dns.upstream              home https://dns.example:8443/dns-query@192.0.2.53",
        "dns.cacert                -",
        "dns.ipv6                  true",
        "dns.happy_eyeballs_delay  250ms",
    ] {
        assert!(
            text.lines().any(|l| l == want),
            "missing {want:?} in\n{text}"
        );
    }
}

#[test]
fn dns_trust_roots_are_read_at_start() {
    let dir = test_dir("doh-cacert");
    let start = |extra: &[&str]| {
        let mut args = vec!["run", "--listen", "127.0.0.1:0", "--strategy", "none"];
        args.extend_from_slice(extra);
        let out = run_to_end(&args);
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(!out.status.success(), "{err}");
        assert!(!err.contains("ready: listening"), "{err}");
        err
    };
    let upstream = ["--dns-upstream", "https://dns.example/q@192.0.2.53"];
    let missing = dir.join("missing.pem");
    let err = start(&[&upstream[..], &["--dns-cacert", missing.to_str().unwrap()]].concat());
    assert!(
        err.contains("DNS over HTTPS: the trust roots for the server's certificate")
            && err.contains("missing.pem"),
        "{err}"
    );
    let empty = write_file(&dir, "empty.pem", "");
    let err = start(&[&upstream[..], &["--dns-cacert", empty.to_str().unwrap()]].concat());
    assert!(err.contains("no certificate"), "{err}");
    // A root with nothing to trust it for is refused, not ignored.
    let ca = fixture("ca.pem");
    let err = start(&["--dns-cacert", ca.to_str().unwrap()]);
    assert!(
        err.contains("--dns-cacert needs --dns-upstream or a [dns] section"),
        "{err}"
    );
    let err = start(&["--dns-upstream", "https://dns.example/q"]);
    assert!(err.contains("after @ is required"), "{err}");
}

// ---------------------------------------------------------------------------
// DNS over HTTPS: failover between servers, lookups in flight merged

/// The loopback DoH server at `port` in `--dns-upstream` form.
fn doh_url(port: u16) -> String {
    format!("https://{ALLOWED}:{port}/dns-query@127.0.0.1")
}

/// `meltem run --strategy none` to loopback at debug level, the test CA
/// trusted, asking the DoH servers `urls` (one `--dns-upstream` each) in
/// order.
fn start_with_servers(test: &str, urls: &[String]) -> Proxy {
    start_dns(test, urls, &["--strategy", "none"])
}

/// [`start_with_servers`] with `extra` in place of `--strategy none`.
fn start_dns(test: &str, urls: &[String], extra: &[&str]) -> Proxy {
    let dir = test_dir(test);
    let config = write_file(
        &dir,
        "config.toml",
        "schema = 1\n[log]\nlevel = \"debug\"\n",
    );
    let ca = fixture("ca.pem");
    let mut args = vec![
        "--config",
        config.to_str().unwrap(),
        "--allow",
        "127.0.0.1",
        "--dns-cacert",
        ca.to_str().unwrap(),
    ];
    for url in urls {
        args.extend_from_slice(&["--dns-upstream", url]);
    }
    args.extend_from_slice(extra);
    Proxy::start(&args)
}

/// A listener on `ip:port` that counts the connections it accepts and
/// closes them at once.
fn counting_listener(ip: &str, port: u16) -> Arc<AtomicUsize> {
    let listener = TcpListener::bind((ip, port)).unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&count);
    thread::spawn(move || {
        for c in listener.incoming() {
            counted.fetch_add(1, Ordering::SeqCst);
            drop(c);
        }
    });
    count
}

#[test]
fn a_dead_first_address_is_passed_and_set_aside() {
    let dir = test_dir("doh-failover-address");
    let (doh, requests) = doh_server(Doh::Zone(ZONE));
    // The first address: the same port on another loopback address, where
    // a listener closes every connection.
    let dead = counting_listener("127.0.0.2", doh);
    let ca = fixture("ca.pem");
    let config = write_file(
        &dir,
        "config.toml",
        &format!(
            r#"schema = 1

[log]
level = "debug"

[acl]
allow = ["127.0.0.1"]

[dns]
cacert = ["{ca}"]

[[dns.upstream]]
name = "lab"
url = "https://{ALLOWED}:{doh}/dns-query"
bootstrap = ["127.0.0.2", "127.0.0.1"]
"#,
            ca = ca.display()
        ),
    );
    let proxy = Proxy::start(&["--config", config.to_str().unwrap(), "--strategy", "none"]);
    // A line per candidate, in order.
    for ip in ["127.0.0.2", "127.0.0.1"] {
        let setup = proxy.line_with("dns: DNS over HTTPS");
        assert!(
            setup.contains(&format!(
                "via upstream lab ({ALLOWED} port {doh}, bootstrap {ip}), strategy=none"
            )),
            "{setup}"
        );
    }

    echo_by_name(&proxy, "site.invalid");
    let warned = proxy.line_with("set aside");
    assert!(
        warned.contains("dns: upstream lab@127.0.0.2 failed (refused), set aside for 30s"),
        "{warned}"
    );
    let lookup = proxy.line_with("dns lookup conn=");
    assert!(
        lookup.contains(
            " dns=doh upstream=lab@127.0.0.1 failed=[lab@127.0.0.2:refused] strategy=none attempts=[] "
        ),
        "{lookup}"
    );
    let line = proxy.line_with("result conn=");
    assert!(
        line.contains(" dns=doh ") && line.contains(r#"outcome="ok""#),
        "{line}"
    );
    // The A query went to the first address (no AAAA query follows where no
    // connection is made), then both to the second.
    thread::sleep(Duration::from_millis(200));
    assert_eq!(dead.load(Ordering::SeqCst), 1);
    assert_eq!(requests.lock().unwrap().len(), 2);

    // The next name goes straight to the second address.
    echo_by_name(&proxy, "other.invalid");
    let lookup = proxy.line_with("dns lookup conn=");
    assert!(
        lookup.contains(" dns=doh upstream=lab@127.0.0.1 failed=[] "),
        "{lookup}"
    );
    proxy.line_with("result conn=");
    thread::sleep(Duration::from_millis(200));
    assert_eq!(dead.load(Ordering::SeqCst), 1);
    assert_eq!(
        asked(&requests),
        [
            "site.invalid",
            "site.invalid",
            "other.invalid",
            "other.invalid"
        ]
    );

    // `config check` prints every address, in order.
    let out = run_to_end(&["config", "check", config.to_str().unwrap()]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{text}");
    let upstreams: Vec<&str> = text
        .lines()
        .filter(|l| l.starts_with("dns.upstream "))
        .collect();
    assert_eq!(upstreams.len(), 2, "{text}");
    for (line, ip) in upstreams.iter().zip(["127.0.0.2", "127.0.0.1"]) {
        assert!(
            line.ends_with(&format!(" lab https://{ALLOWED}:{doh}/dns-query@{ip}")),
            "{text}"
        );
    }
}

#[test]
fn a_server_error_moves_on_to_the_next_upstream() {
    let (broken, broken_requests) = doh_server(Doh::ServerError);
    let (doh, requests) = doh_server(Doh::Zone(ZONE));
    let proxy = start_with_servers("doh-failover-500", &[doh_url(broken), doh_url(doh)]);
    let setup = proxy.startup();
    for (n, port) in [(1, broken), (2, doh)] {
        let want = format!(
            "dns: DNS over HTTPS via upstream --dns-upstream#{n} ({ALLOWED} port {port}, bootstrap 127.0.0.1), strategy=none"
        );
        assert!(setup.iter().any(|l| l.contains(&want)), "{setup:#?}");
    }

    echo_by_name(&proxy, "site.invalid");
    let warned = proxy.line_with("set aside");
    assert!(
        warned.contains("dns: upstream --dns-upstream#1 failed (http_status), set aside for 30s"),
        "{warned}"
    );
    let lookup = proxy.line_with("dns lookup conn=");
    assert!(
        lookup
            .contains(" dns=doh upstream=--dns-upstream#2 failed=[--dns-upstream#1:http_status] "),
        "{lookup}"
    );
    let line = proxy.line_with("result conn=");
    assert!(
        line.contains(" dns=doh ") && line.contains(r#"outcome="ok""#),
        "{line}"
    );
    assert_eq!(broken_requests.lock().unwrap().len(), 2);
    assert_eq!(requests.lock().unwrap().len(), 2);
}

#[test]
fn no_such_name_is_an_answer_and_does_not_move_on() {
    let (first, first_requests) = doh_server(Doh::NoSuchName);
    let (second, second_requests) = doh_server(Doh::Zone(ZONE));
    let proxy = start_with_servers("doh-failover-nxdomain", &[doh_url(first), doh_url(second)]);
    let port = echo_server();
    for (name, source) in [
        ("site.invalid", "doh"),
        ("site.invalid", "cache"),
        ("other.invalid", "doh"),
    ] {
        let (_s, rep) = proxy.connect(&domain_request(name, port));
        assert_eq!(rep, HOST_UNREACHABLE, "{name}");
        let line = proxy.line_with("result conn=");
        assert!(
            line.contains(&format!(" dns={source}:no_address ")),
            "{line}"
        );
    }
    // The first server was asked each time (not set aside), the second
    // never.
    assert_eq!(first_requests.lock().unwrap().len(), 4);
    assert!(second_requests.lock().unwrap().is_empty());
}

#[test]
fn when_every_server_fails_the_last_failure_is_told_and_all_are_asked_again() {
    let (broken, broken_requests) = doh_server(Doh::ServerError);
    // Nothing listens on this loopback address (a free port on 127.0.0.1
    // could be taken by another test, or connect to itself).
    let down = format!("https://{ALLOWED}:{broken}/dns-query@127.0.0.3");
    let proxy = start_with_servers("doh-failover-all", &[down.clone(), doh_url(broken)]);
    let port = echo_server();
    for (round, name) in [(1, "site.invalid"), (2, "other.invalid")] {
        let (_s, rep) = proxy.connect(&domain_request(name, port));
        assert_eq!(rep, HOST_UNREACHABLE, "{round}");
        let lookup = proxy.line_with("dns lookup conn=");
        assert!(
            lookup.contains(
                " dns=doh:http_status upstream=--dns-upstream#2 failed=[--dns-upstream#1:connect_error] "
            ),
            "{round}: {lookup}"
        );
        let line = proxy.line_with("result conn=");
        assert!(line.contains(" dns=doh:http_status "), "{line}");
        assert!(
            line.contains(
                r#"outcome="cannot resolve the destination name over DNS over HTTPS: http_status: HTTP 500""#
            ),
            "{line}"
        );
        assert_eq!(broken_requests.lock().unwrap().len(), 2 * round);
    }
    drop(proxy);

    // The one that answered, if with an error, says more than the dead one
    // asked after it.
    let proxy = start_with_servers("doh-failover-told", &[doh_url(broken), down]);
    let (_s, rep) = proxy.connect(&domain_request("site.invalid", port));
    assert_eq!(rep, HOST_UNREACHABLE);
    let lookup = proxy.line_with("dns lookup conn=");
    assert!(
        lookup.contains(
            " dns=doh:http_status upstream=--dns-upstream#1 failed=[--dns-upstream#2:connect_error] "
        ),
        "{lookup}"
    );
}

/// Connect through the proxy to `name` at `port` and close before the
/// reply.
fn ask_and_leave(proxy: &Proxy, name: &str, port: u16) {
    let mut s = TcpStream::connect(proxy.addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(&[5, 1, 0]).unwrap();
    let mut method = [0u8; 2];
    s.read_exact(&mut method).unwrap();
    let mut req = vec![5, 1, 0];
    req.extend_from_slice(&domain_request(name, port));
    s.write_all(&req).unwrap();
}

/// [`echo_by_name`] from another thread: SOCKS5 to the proxy at `addr`.
fn ping_by_name(addr: SocketAddr, name: &str) {
    let port = echo_server();
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(&[5, 1, 0]).unwrap();
    let mut method = [0u8; 2];
    s.read_exact(&mut method).unwrap();
    let mut req = vec![5, 1, 0];
    req.extend_from_slice(&domain_request(name, port));
    s.write_all(&req).unwrap();
    // An IPv4 bound address: 10 bytes.
    let mut reply = [0u8; 10];
    s.read_exact(&mut reply).unwrap();
    assert_eq!(reply[1], SUCCEEDED, "{name}");
    s.write_all(b"ping").unwrap();
    s.shutdown(Shutdown::Write).unwrap();
    let mut back = Vec::new();
    s.read_to_end(&mut back).unwrap();
    assert_eq!(back, b"ping");
}

/// Read stderr lines until `n` result lines came: how many lines had
/// `needle`, and the result lines.
fn count_until_results(proxy: &Proxy, n: usize, needle: &str) -> (usize, Vec<String>) {
    let mut count = 0;
    let mut results = Vec::new();
    while results.len() < n {
        let line = proxy.line_with("");
        if line.contains(needle) {
            count += 1;
        }
        if line.contains("result conn=") {
            results.push(line);
        }
    }
    (count, results)
}

#[test]
fn lookups_of_one_name_in_flight_are_one_lookup() {
    let (doh, requests) = slow_doh_server(Doh::Zone(ZONE), Duration::from_millis(1500));
    let proxy = start_with_servers("doh-merge", &[doh_url(doh)]);
    const N: usize = 8;
    let start = Arc::new(Barrier::new(N));
    let clients: Vec<_> = (0..N)
        .map(|i| {
            let start = Arc::clone(&start);
            let addr = proxy.addr;
            // The same name, written in two ways.
            let name = if i % 2 == 0 {
                "site.invalid"
            } else {
                "Site.Invalid."
            };
            thread::spawn(move || {
                start.wait();
                ping_by_name(addr, name);
            })
        })
        .collect();
    for c in clients {
        c.join().unwrap();
    }
    let (joined, results) = count_until_results(&proxy, N, "dns joined lookup");
    assert_eq!(joined, N - 1);
    for line in &results {
        assert!(
            line.contains(" dns=doh ") && line.contains(r#"outcome="ok""#),
            "{line}"
        );
    }
    // One A and one AAAA query.
    assert_eq!(requests.lock().unwrap().len(), 2);
}

#[test]
fn a_client_that_leaves_during_a_lookup_does_not_end_it_for_the_others() {
    let (doh, requests) = slow_doh_server(Doh::Zone(ZONE), Duration::from_millis(1500));
    let proxy = start_with_servers("doh-merge-leave", &[doh_url(doh)]);
    // The client whose connection starts the lookup leaves at once.
    ask_and_leave(&proxy, "site.invalid", refused_port());
    // The lookup is in flight once the server has its first query.
    let until = std::time::Instant::now() + Duration::from_secs(1);
    while requests.lock().unwrap().is_empty() && std::time::Instant::now() < until {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(requests.lock().unwrap().len(), 1);
    // So does one that waits for it.
    ask_and_leave(&proxy, "site.invalid", refused_port());
    let stayed: Vec<_> = (0..3)
        .map(|_| {
            let addr = proxy.addr;
            thread::spawn(move || ping_by_name(addr, "site.invalid"))
        })
        .collect();
    for c in stayed {
        c.join().unwrap();
    }
    let (joined, results) = count_until_results(&proxy, 5, "dns joined lookup");
    assert_eq!(joined, 4);
    assert_eq!(
        results
            .iter()
            .filter(|l| l.contains(" dns=doh ") && l.contains(r#"outcome="ok""#))
            .count(),
        3,
        "{results:#?}"
    );
    // The lookup was made once, and its answer kept.
    assert_eq!(requests.lock().unwrap().len(), 2);
    echo_by_name(&proxy, "site.invalid");
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" dns=cache "), "{line}");
}

// ---------------------------------------------------------------------------
// DNS over TLS

/// The loopback DoT server at `port`, named [`ALLOWED`], in `--dns-upstream`
/// form.
fn dot_url(port: u16) -> String {
    format!("tls://{ALLOWED}:{port}@127.0.0.1")
}

/// The names each connection to the DoT server asked, in order.
fn dot_asked(connections: &std::sync::Mutex<Vec<common::Queries>>) -> Vec<Vec<String>> {
    connections
        .lock()
        .unwrap()
        .iter()
        .map(|queries| queries.iter().map(|q| common::qname(q)).collect())
        .collect()
}

/// The DoT server answering the zone, with `dot`'s other settings.
fn zone(dot: Dot) -> Dot {
    Dot {
        zone: Some(ZONE),
        ..dot
    }
}

#[test]
fn names_are_resolved_over_dot_and_their_answers_kept() {
    let dir = test_dir("dot-run");
    let log = dir.join("outcomes.jsonl");
    let (dot, connections) = dot_server(zone(Dot::default()));
    let proxy = start_dns(
        "dot-run",
        &[dot_url(dot)],
        &["--strategy", "none", "--outcome-log", log.to_str().unwrap()],
    );
    let setup = proxy.line_with("dns: ");
    assert!(
        setup.contains(&format!(
            "dns: DNS over TLS via upstream --dns-upstream ({ALLOWED} port {dot}, bootstrap \
             127.0.0.1), strategy=none"
        )),
        "{setup}"
    );

    echo_by_name(&proxy, "site.invalid");
    let lookup = proxy.line_with("dns lookup conn=");
    assert!(
        lookup.contains(" dns=dot strategy=none attempts=[] "),
        "{lookup}"
    );
    let line = proxy.line_with("result conn=");
    assert!(
        line.contains(" target=<redacted>:") && line.contains(" dns=dot ip=<redacted> "),
        "{line}"
    );
    assert!(line.contains(r#"outcome="ok""#), "{line}");
    // One connection: an A and an AAAA query, ids distinct and not 0.
    assert_eq!(dot_asked(&connections), [["site.invalid", "site.invalid"]]);
    {
        let connections = connections.lock().unwrap();
        let ids: Vec<u16> = connections[0]
            .iter()
            .map(|q| u16::from_be_bytes([q[0], q[1]]))
            .collect();
        assert!(ids[0] != 0 && ids[1] != 0 && ids[0] != ids[1], "{ids:?}");
    }

    // The answer cache.
    echo_by_name(&proxy, "SITE.invalid.");
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" dns=cache ip=<redacted> "), "{line}");
    assert_eq!(connections.lock().unwrap().len(), 1);

    let r = outcome_records(&log, 2);
    assert_eq!(
        (&r[0]["dns"], &r[1]["dns"]),
        (&"dot".into(), &"cache".into())
    );
}

#[test]
fn dot_answers_are_matched_by_id_in_any_order() {
    let (dot, connections) = dot_server(zone(Dot {
        reversed: true,
        ..Dot::default()
    }));
    let proxy = start_with_servers("dot-reversed", &[dot_url(dot)]);
    // The AAAA answer (none) comes first; the A answer is the address.
    echo_by_name(&proxy, "site.invalid");
    let line = proxy.line_with("result conn=");
    assert!(
        line.contains(" dns=dot ") && line.contains(r#"outcome="ok""#),
        "{line}"
    );
    assert_eq!(connections.lock().unwrap().len(), 1);
}

#[test]
fn a_dot_connection_that_ends_after_one_answer_is_a_partial_lookup() {
    // The A answer, then the end: the address is used.
    let (dot, _) = dot_server(zone(Dot {
        one_answer: true,
        ..Dot::default()
    }));
    let proxy = start_with_servers("dot-one-answer", &[dot_url(dot)]);
    echo_by_name(&proxy, "site.invalid");
    let line = proxy.line_with("result conn=");
    assert!(
        line.contains(" dns=dot ") && line.contains(r#"outcome="ok""#),
        "{line}"
    );
    drop(proxy);

    // The AAAA answer (no address), then the end: the A query failed, so
    // the name may have an address.
    let (dot, _) = dot_server(zone(Dot {
        one_answer: true,
        reversed: true,
        ..Dot::default()
    }));
    let proxy = start_with_servers("dot-one-answer-aaaa", &[dot_url(dot)]);
    let (_s, rep) = proxy.connect(&domain_request("site.invalid", echo_server()));
    assert_eq!(rep, HOST_UNREACHABLE);
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" dns=dot:bad_response "), "{line}");
    assert!(
        line.contains(
            r#"outcome="cannot resolve the destination name over DNS over TLS: bad_response: the connection closed before the answer""#
        ),
        "{line}"
    );
}

#[test]
fn a_dot_answer_with_an_unknown_id_is_a_bad_response() {
    let (dot, connections) = dot_server(zone(Dot {
        wrong_id: true,
        ..Dot::default()
    }));
    let proxy = start_with_servers("dot-wrong-id", &[dot_url(dot)]);
    let (_s, rep) = proxy.connect(&domain_request("site.invalid", echo_server()));
    assert_eq!(rep, HOST_UNREACHABLE);
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" dns=dot:bad_response "), "{line}");
    assert!(
        line.contains(
            r#"outcome="cannot resolve the destination name over DNS over TLS: bad_response: an answer with id 0x"#
        ) && line.contains(r#", which no query waits for""#),
        "{line}"
    );
    assert_eq!(connections.lock().unwrap().len(), 1);
}

#[test]
fn a_dot_certificate_that_does_not_verify_is_told() {
    let (dot, connections) = dot_server(zone(Dot::default()));
    // The test CA is not trusted.
    let url = dot_url(dot);
    let proxy = Proxy::start(&[
        "--strategy",
        "none",
        "--allow",
        "127.0.0.1",
        "--dns-upstream",
        &url,
    ]);
    let (_s, rep) = proxy.connect(&domain_request("site.invalid", echo_server()));
    assert_eq!(rep, HOST_UNREACHABLE);
    let warned = proxy.line_with("dns: upstream");
    assert!(
        warned.contains("dns: upstream --dns-upstream failed (certificate: ")
            && warned.ends_with(
                "): a certificate that does not verify may mean the connection is intercepted"
            ),
        "{warned}"
    );
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" dns=dot:certificate "), "{line}");
    assert!(
        line.contains(
            r#"outcome="cannot resolve the destination name over DNS over TLS: certificate: "#
        ),
        "{line}"
    );
    assert!(connections.lock().unwrap().is_empty());
}

#[test]
fn a_dead_dot_server_fails_over_to_doh_and_back() {
    // Nothing listens on 127.0.0.3.
    let (doh, requests) = doh_server(Doh::Zone(ZONE));
    let down = format!("tls://{ALLOWED}:{doh}@127.0.0.3");
    let proxy = start_with_servers("dot-failover-doh", &[down, doh_url(doh)]);
    let setup = proxy.startup();
    for want in [
        format!(
            "dns: DNS over TLS via upstream --dns-upstream#1 ({ALLOWED} port {doh}, bootstrap 127.0.0.3), strategy=none"
        ),
        format!(
            "dns: DNS over HTTPS via upstream --dns-upstream#2 ({ALLOWED} port {doh}, bootstrap 127.0.0.1), strategy=none"
        ),
    ] {
        assert!(setup.iter().any(|l| l.contains(&want)), "{setup:#?}");
    }
    echo_by_name(&proxy, "site.invalid");
    let warned = proxy.line_with("set aside");
    assert!(
        warned.contains("dns: upstream --dns-upstream#1 failed (connect_error), set aside for 30s"),
        "{warned}"
    );
    let lookup = proxy.line_with("dns lookup conn=");
    assert!(
        lookup.contains(
            " dns=doh upstream=--dns-upstream#2 failed=[--dns-upstream#1:connect_error] "
        ),
        "{lookup}"
    );
    let line = proxy.line_with("result conn=");
    assert!(
        line.contains(" dns=doh ") && line.contains(r#"outcome="ok""#),
        "{line}"
    );
    assert_eq!(requests.lock().unwrap().len(), 2);
    drop(proxy);

    // A DoH server that fails, then a DoT server.
    let (broken, _) = doh_server(Doh::ServerError);
    let (dot, connections) = dot_server(zone(Dot::default()));
    let proxy = start_with_servers("dot-failover-dot", &[doh_url(broken), dot_url(dot)]);
    echo_by_name(&proxy, "site.invalid");
    let lookup = proxy.line_with("dns lookup conn=");
    assert!(
        lookup
            .contains(" dns=dot upstream=--dns-upstream#2 failed=[--dns-upstream#1:http_status] "),
        "{lookup}"
    );
    let line = proxy.line_with("result conn=");
    assert!(
        line.contains(" dns=dot ") && line.contains(r#"outcome="ok""#),
        "{line}"
    );
    assert_eq!(connections.lock().unwrap().len(), 1);
}

#[test]
fn the_strategy_takes_the_dot_hello_too() {
    // The censor resets a first record that holds the server's name.
    let (dot, connections) = dot_server(zone(Dot {
        censor: true,
        ..Dot::default()
    }));
    let url = format!("tls://{BLOCKED}:{dot}@127.0.0.1");
    let proxy = start_with_servers("dot-plain", std::slice::from_ref(&url));
    let (_s, rep) = proxy.connect(&domain_request("site.invalid", echo_server()));
    assert_eq!(rep, HOST_UNREACHABLE);
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" dns=dot:refused "), "{line}");
    drop(proxy);
    assert!(connections.lock().unwrap().is_empty());

    let proxy = start_dns(
        "dot-strategy",
        std::slice::from_ref(&url),
        &["--strategy", "tlsrec@host+1"],
    );
    let setup = proxy.line_with("dns: DNS over TLS");
    assert!(
        setup.contains(&format!(
            "via upstream --dns-upstream ({BLOCKED} port {dot}, bootstrap 127.0.0.1), strategy=tlsrec@host+1"
        )),
        "{setup}"
    );
    echo_by_name(&proxy, "site.invalid");
    let lookup = proxy.line_with("dns lookup conn=");
    assert!(lookup.contains(" dns=dot "), "{lookup}");
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" dns=dot "), "{line}");
    assert_eq!(dot_asked(&connections), [["site.invalid", "site.invalid"]]);
}

#[test]
fn the_dot_connection_walks_the_profiles_chain_once_per_lookup() {
    let dir = test_dir("dot-chain");
    let (dot, connections) = dot_server(zone(Dot {
        censor: true,
        closes: true,
        ..Dot::default()
    }));
    let ca = fixture("ca.pem");
    let config = write_file(
        &dir,
        "config.toml",
        &format!(
            r#"schema = 1

[log]
level = "debug"

[acl]
allow = ["127.0.0.1"]

[[strategy]]
name = "plain"
ops = []

[[strategy]]
name = "tlsrec-host"
ops = [ {{ op = "tlsrec", at = "host+1" }} ]

[[profile]]
name = "dot"
match = {{ hostlist = ["{BLOCKED}"], proto = "tls" }}
chain = ["plain", "tlsrec-host"]

[dns]
cacert = ["{ca}"]

[[dns.upstream]]
name = "lab"
proto = "dot"
host = "{BLOCKED}"
port = {dot}
bootstrap = ["127.0.0.1"]
"#,
            ca = ca.display()
        ),
    );
    let proxy = Proxy::start(&["--config", config.to_str().unwrap()]);
    let setup = proxy.line_with("dns: DNS over TLS");
    assert!(
        setup.contains(&format!(
            "via upstream lab ({BLOCKED} port {dot}, bootstrap 127.0.0.1), profile=dot"
        )),
        "{setup}"
    );
    echo_by_name(&proxy, "site.invalid");
    let lookup = proxy.line_with("dns lookup");
    assert!(
        lookup.contains(" dns=dot strategy=tlsrec-host attempts=[plain:rst,tlsrec-host:ok] "),
        "{lookup}"
    );
    proxy.line_with("result conn=");
    // The engine's cache: the next name starts with what worked.
    echo_by_name(&proxy, "other.invalid");
    let lookup = proxy.line_with("dns lookup");
    assert!(
        lookup.contains(" strategy=tlsrec-host attempts=[tlsrec-host:ok] "),
        "{lookup}"
    );
    proxy.line_with("result conn=");
    // The reset hello asked nothing; then one connection per lookup.
    assert_eq!(
        dot_asked(&connections),
        [
            ["site.invalid", "site.invalid"],
            ["other.invalid", "other.invalid"]
        ]
    );
}

#[test]
fn no_such_name_over_dot_is_kept_and_does_not_move_on() {
    let (dot, connections) = dot_server(zone(Dot::default()));
    let (doh, requests) = doh_server(Doh::Zone(ZONE));
    let proxy = start_with_servers("dot-nxdomain", &[dot_url(dot), doh_url(doh)]);
    let port = echo_server();
    for (source, outcome) in [
        (
            "dot",
            "cannot resolve the destination name: the DNS over TLS server has no address for it",
        ),
        (
            "cache",
            "cannot resolve the destination name: the encrypted DNS server has no address for it",
        ),
    ] {
        let (_s, rep) = proxy.connect(&domain_request("localhost", port));
        assert_eq!(rep, HOST_UNREACHABLE, "{source}");
        let line = proxy.line_with("result conn=");
        assert!(
            line.contains(&format!(" dns={source}:no_address ")),
            "{line}"
        );
        assert!(line.contains(&format!(r#"outcome="{outcome}""#)), "{line}");
    }
    assert_eq!(dot_asked(&connections), [["localhost", "localhost"]]);
    assert!(requests.lock().unwrap().is_empty());
}

#[test]
fn dot_lookups_of_one_name_in_flight_are_one_lookup() {
    let (dot, connections) = dot_server(zone(Dot {
        delay: Duration::from_millis(1500),
        ..Dot::default()
    }));
    let proxy = start_with_servers("dot-merge", &[dot_url(dot)]);
    const N: usize = 6;
    let start = Arc::new(Barrier::new(N));
    let clients: Vec<_> = (0..N)
        .map(|_| {
            let start = Arc::clone(&start);
            let addr = proxy.addr;
            thread::spawn(move || {
                start.wait();
                ping_by_name(addr, "site.invalid");
            })
        })
        .collect();
    for c in clients {
        c.join().unwrap();
    }
    let (joined, results) = count_until_results(&proxy, N, "dns joined lookup");
    assert_eq!(joined, N - 1);
    for line in &results {
        assert!(
            line.contains(" dns=dot ") && line.contains(r#"outcome="ok""#),
            "{line}"
        );
    }
    assert_eq!(connections.lock().unwrap().len(), 1);
}

#[test]
fn a_dot_upstream_names_its_port_where_no_profile_takes_it() {
    let dir = test_dir("dot-warning");
    let config = write_file(
        &dir,
        "config.toml",
        "schema = 1\n\
         [[strategy]]\nname = \"plain\"\nops = []\n\
         [[profile]]\nname = \"web\"\nmatch = { ports = [443] }\nchain = [\"plain\"]\n\
         [[dns.upstream]]\nname = \"home\"\nproto = \"dot\"\nhost = \"dns.example\"\n\
         bootstrap = [\"192.0.2.53\"]\n",
    );
    let lines = Proxy::start(&["--config", config.to_str().unwrap()]).startup();
    let warned: Vec<&String> = lines
        .iter()
        .filter(|l| l.contains("no profile matches"))
        .collect();
    assert_eq!(warned.len(), 1, "{lines:#?}");
    assert!(
        warned[0].contains(
            "dns: no profile matches a TLS connection to upstream home on port 853, so its DNS over TLS connections are sent plain, without a strategy"
        ),
        "{lines:#?}"
    );
    assert!(
        lines.iter().any(|l| l.contains(
            "dns: DNS over TLS via upstream home (dns.example port 853, bootstrap 192.0.2.53), profile=- strategy=none"
        )),
        "{lines:#?}"
    );

    let out = run_to_end(&["config", "check", config.to_str().unwrap()]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{text}");
    assert!(
        text.contains(
            "dns.upstream `home`: no profile matches a TLS connection to the server on port 853, so its DNS over TLS connections are sent plain, without a strategy"
        ),
        "{text}"
    );
    let want =
        "dns.upstream              home tls://dns.example@192.0.2.53 (DNS over TLS, port 853)";
    assert!(
        text.lines().any(|l| l == want),
        "missing {want:?} in\n{text}"
    );

    // The command line's form takes no path.
    let out = run_to_end(&[
        "run",
        "--listen",
        "127.0.0.1:0",
        "--dns-upstream",
        "tls://dns.example/dns-query@192.0.2.53",
    ]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{err}");
    assert!(err.contains("DNS over TLS takes no path"), "{err}");
}

/// A client that drops a connection that has met the success criterion (a
/// cancelled download) ended it normally: the outcome is `ok`, `side` still
/// names the client. A server that resets such a connection is still an
/// error.
#[test]
fn a_client_that_drops_a_working_connection_is_a_normal_end() {
    let dir = test_dir("client-drop");
    let log = dir.join("outcomes.jsonl");
    let proxy = Proxy::start(&[
        "--strategy",
        "none",
        "--allow",
        "127.0.0.1",
        "--outcome-log",
        log.to_str().unwrap(),
    ]);
    let listener = || {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        (l, port)
    };

    // The server sends until the connection fails; the client has had more
    // than the success criterion, still sends, and resets.
    let (l, port) = listener();
    thread::spawn(move || {
        let (mut c, _) = l.accept().unwrap();
        let mut first = [0u8; 5];
        c.read_exact(&mut first).unwrap();
        while c.write_all(&[0u8; 16 * 1024]).is_ok() {}
    });
    let (mut s, rep) = proxy.connect(&ipv4_request([127, 0, 0, 1], port));
    assert_eq!(rep, SUCCEEDED);
    s.write_all(b"hello").unwrap();
    let mut some = [0u8; 20000];
    s.read_exact(&mut some).unwrap();
    s.write_all(b"more").unwrap();
    socket2::SockRef::from(&s)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
    drop(s);
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" side=client up="), "{line}");
    assert!(line.contains(r#" outcome="ok""#), "{line}");

    // The server resets after the success criterion.
    let (l, port) = listener();
    let (go, wait) = mpsc::channel::<()>();
    thread::spawn(move || {
        let (mut c, _) = l.accept().unwrap();
        let mut first = [0u8; 5];
        c.read_exact(&mut first).unwrap();
        c.write_all(&[0u8; 8192]).unwrap();
        let _ = wait.recv();
        socket2::SockRef::from(&c)
            .set_linger(Some(Duration::ZERO))
            .unwrap();
    });
    let (mut s, rep) = proxy.connect(&ipv4_request([127, 0, 0, 1], port));
    assert_eq!(rep, SUCCEEDED);
    s.write_all(b"hello").unwrap();
    let mut some = [0u8; 8192];
    s.read_exact(&mut some).unwrap();
    go.send(()).unwrap();
    let mut rest = Vec::new();
    let _ = s.read_to_end(&mut rest);
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" side=server up="), "{line}");
    assert!(line.contains(r#" outcome="relay: "#), "{line}");

    let r = outcome_records(&log, 2);
    assert_eq!(r[0]["outcome"], "ok", "{}", r[0]);
    assert_eq!(r[0]["side"], "client", "{}", r[0]);
    assert_eq!(r[1]["side"], "server", "{}", r[1]);
    assert!(r[1]["outcome"].as_str().unwrap().starts_with("relay: "));
}

// ----------------------------------------------------------------------
// Upstream proxies (`[[upstream]]`, a profile's `upstream`)

/// What the test's upstream SOCKS5 proxy does with a request.
#[derive(Clone, Copy)]
enum Up {
    /// Connect to this loopback port and relay.
    Relay(u16),
    /// Answer the request with this reply code.
    Reply(u8),
    /// Accept none of the offered methods.
    WantsAuth,
    /// Ask for the user name `me` and the password `s3cret`, then
    /// connect to this loopback port and relay.
    Login(u16),
    /// Answer the greeting with HTTP.
    NotSocks,
}

/// A request the upstream saw: the address type, the name or address as
/// text, the port.
type Asked = (u8, String, u16);

/// A SOCKS5 server on loopback; returns its port and what it was asked.
fn socks_upstream(up: Up) -> (u16, Arc<Mutex<Vec<Asked>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let seen = asked.clone();
    thread::spawn(move || {
        for c in listener.incoming().map_while(Result::ok) {
            let seen = seen.clone();
            thread::spawn(move || {
                let _ = socks_serve(c, up, &seen);
            });
        }
    });
    (port, asked)
}

fn socks_serve(mut c: TcpStream, up: Up, seen: &Mutex<Vec<Asked>>) -> std::io::Result<()> {
    let mut greeting = [0u8; 2];
    c.read_exact(&mut greeting)?;
    assert_eq!(greeting[0], 5);
    let mut methods = vec![0u8; usize::from(greeting[1])];
    c.read_exact(&mut methods)?;
    match up {
        Up::WantsAuth => return c.write_all(&[5, 0xff]),
        Up::NotSocks => return c.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n"),
        Up::Login(_) => {
            // No authentication first, then the user name and password.
            if methods != [0, 2] {
                return c.write_all(&[5, 0xff]);
            }
            c.write_all(&[5, 2])?;
            let mut head = [0u8; 2];
            c.read_exact(&mut head)?;
            assert_eq!(head[0], 1);
            let mut user = vec![0u8; usize::from(head[1])];
            c.read_exact(&mut user)?;
            let mut n = [0u8; 1];
            c.read_exact(&mut n)?;
            let mut pass = vec![0u8; usize::from(n[0])];
            c.read_exact(&mut pass)?;
            if user != b"me" || pass != b"s3cret" {
                return c.write_all(&[1, 1]);
            }
            c.write_all(&[1, 0])?;
        }
        _ => {
            assert_eq!(methods, [0], "no authentication only");
            c.write_all(&[5, 0])?;
        }
    }
    let mut head = [0u8; 4];
    c.read_exact(&mut head)?;
    assert_eq!(head[..3], [5, 1, 0], "a CONNECT request");
    let host = match head[3] {
        1 => {
            let mut a = [0u8; 4];
            c.read_exact(&mut a)?;
            std::net::Ipv4Addr::from(a).to_string()
        }
        3 => {
            let mut n = [0u8; 1];
            c.read_exact(&mut n)?;
            let mut name = vec![0u8; usize::from(n[0])];
            c.read_exact(&mut name)?;
            String::from_utf8(name).unwrap()
        }
        other => panic!("address type {other}"),
    };
    let mut port = [0u8; 2];
    c.read_exact(&mut port)?;
    seen.lock()
        .unwrap()
        .push((head[3], host, u16::from_be_bytes(port)));
    let reply = |code: u8| [5, code, 0, 1, 0, 0, 0, 0, 0, 0];
    let target = match up {
        Up::Relay(port) | Up::Login(port) => port,
        Up::Reply(code) => return c.write_all(&reply(code)),
        Up::WantsAuth | Up::NotSocks => unreachable!(),
    };
    let mut server = TcpStream::connect(("127.0.0.1", target))?;
    c.write_all(&reply(0))?;
    // Both ways at once; each side's end is passed on.
    let (mut from, mut to) = (c.try_clone()?, server.try_clone()?);
    let up = thread::spawn(move || {
        let _ = std::io::copy(&mut from, &mut to);
        let _ = to.shutdown(Shutdown::Write);
    });
    std::io::copy(&mut server, &mut c)?;
    let _ = c.shutdown(Shutdown::Write);
    let _ = up.join();
    Ok(())
}

/// A config with the upstream `tunnel` at loopback `port` and `profiles`.
fn upstream_config(dir: &Path, port: u16, profiles: &str) -> PathBuf {
    write_file(
        dir,
        "config.toml",
        &format!(
            "schema = 1\n\n[[strategy]]\nname = \"plain\"\nops = []\n\n\
             [[upstream]]\nname = \"tunnel\"\nproto = \"socks5\"\naddr = \"127.0.0.1:{port}\"\n\n{profiles}"
        ),
    )
}

const AWAY: &str = "[[profile]]\nname = \"away\"\nmatch = { hostlist = [\"far.invalid\"] }\nupstream = \"tunnel\"\n";

#[test]
fn an_upstream_profile_hands_the_name_to_the_upstream_unresolved() {
    let dir = test_dir("upstream-name");
    let (up, asked) = socks_upstream(Up::Relay(echo_server()));
    let config = upstream_config(&dir, up, AWAY);
    let proxy = Proxy::start(&["--config", config.to_str().unwrap()]);

    // The name resolves nowhere, and the default ACL denies loopback: the
    // connection works only because the upstream gets the name itself.
    let (mut s, rep) = proxy.connect(&domain_request("www.Far.invalid", 443));
    assert_eq!(rep, SUCCEEDED);
    s.write_all(b"through the tunnel").unwrap();
    s.shutdown(Shutdown::Write).unwrap();
    let mut back = Vec::new();
    s.read_to_end(&mut back).unwrap();
    assert_eq!(back, b"through the tunnel");
    assert_eq!(
        *asked.lock().unwrap(),
        [(3, "www.Far.invalid".to_owned(), 443)]
    );
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" profile=away upstream=tunnel "), "{line}");
    assert!(line.contains(r#"outcome="ok""#), "{line}");
    assert!(
        !line.contains(" strategy=") && !line.contains(" ip="),
        "{line}"
    );
    assert!(line.contains(" up=18 down=18 "), "{line}");

    // Another name is no business of the upstream: a direct connection,
    // which here fails at the system resolver.
    let (_s, rep) = proxy.connect(&domain_request("near.invalid", 443));
    assert_eq!(rep, HOST_UNREACHABLE);
    let line = proxy.line_with("result conn=");
    assert!(!line.contains(" upstream="), "{line}");
    assert_eq!(asked.lock().unwrap().len(), 1);
}

/// A client may write an address where a name goes (SOCKS5 type 3). The
/// profiles and the ACL see it as the address it is: what belongs to an
/// upstream does not go out directly.
#[test]
fn an_address_written_as_a_name_goes_to_its_upstream() {
    let dir = test_dir("upstream-ip-as-name");
    let (up, asked) = socks_upstream(Up::Relay(echo_server()));
    let ips = "[[profile]]\nname = \"away\"\nmatch = { ipset = [\"192.0.2.0/24\"] }\nupstream = \"tunnel\"\n";
    let config = upstream_config(&dir, up, ips);
    let proxy = Proxy::start(&["--config", config.to_str().unwrap()]);
    let (_s, rep) = proxy.connect(&domain_request("192.0.2.7", 443));
    assert_eq!(rep, SUCCEEDED);
    assert_eq!(*asked.lock().unwrap(), [(1, "192.0.2.7".to_owned(), 443)]);
    // The ACL too, before anything is resolved.
    let (_s, rep) = proxy.connect(&domain_request("127.0.0.1", 443));
    assert_eq!(rep, NOT_ALLOWED);
    // Not an address of the profile, but nothing to resolve either.
    assert_eq!(asked.lock().unwrap().len(), 1);
}

#[test]
fn an_address_through_an_upstream_is_still_held_to_the_acl() {
    let dir = test_dir("upstream-acl");
    let (up, asked) = socks_upstream(Up::Relay(echo_server()));
    let all = "[[profile]]\nname = \"all\"\nupstream = \"tunnel\"\n";
    let config = upstream_config(&dir, up, all);
    let proxy = Proxy::start(&["--config", config.to_str().unwrap()]);
    let (_s, rep) = proxy.connect(&ipv4_request([127, 0, 0, 1], 443));
    assert_eq!(rep, NOT_ALLOWED);
    let line = proxy.line_with("result conn=");
    assert!(
        line.contains(" profile=all upstream=tunnel ")
            && line.contains("destination is in the denied range"),
        "{line}"
    );
    assert!(asked.lock().unwrap().is_empty());

    // A public address goes to the upstream as an address.
    let (_s, rep) = proxy.connect(&ipv4_request([192, 0, 2, 7], 443));
    assert_eq!(rep, SUCCEEDED);
    assert_eq!(*asked.lock().unwrap(), [(1, "192.0.2.7".to_owned(), 443)]);
}

#[test]
fn an_upstream_that_fails_fails_the_connection_with_its_reason() {
    const GENERAL_FAILURE: u8 = 0x01;
    let dir = test_dir("upstream-errors");
    for (n, (port, reply, needle)) in [
        (
            Some(socks_upstream(Up::Reply(5)).0),
            CONNECTION_REFUSED,
            "upstream `tunnel` could not connect: connection refused (reply 5)",
        ),
        (
            Some(socks_upstream(Up::Reply(4)).0),
            HOST_UNREACHABLE,
            "upstream `tunnel` could not connect: host unreachable (reply 4)",
        ),
        (
            Some(socks_upstream(Up::WantsAuth).0),
            GENERAL_FAILURE,
            "upstream `tunnel`: it wants authentication: give the upstream `auth = ",
        ),
        (
            Some(socks_upstream(Up::NotSocks).0),
            GENERAL_FAILURE,
            "upstream `tunnel`: it does not speak SOCKS5",
        ),
        (
            // Nothing listens: the port is taken just before its use.
            None,
            GENERAL_FAILURE,
            "upstream `tunnel` is down: cannot connect to 127.0.0.1:",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let sub = dir.join(n.to_string());
        std::fs::create_dir_all(&sub).unwrap();
        let port = port.unwrap_or_else(refused_port);
        let config = upstream_config(&sub, port, AWAY);
        let log = sub.join("outcomes.jsonl");
        let proxy = Proxy::start(&[
            "--config",
            config.to_str().unwrap(),
            "--outcome-log",
            log.to_str().unwrap(),
        ]);
        let (_s, rep) = proxy.connect(&domain_request("far.invalid", 443));
        assert_eq!(rep, reply, "{needle}");
        // The upstream's own failure is `upstream_down`; its answer about
        // the destination is not.
        let down = !needle.contains("could not connect");
        assert_eq!(
            decisions(&log, 1),
            [if down { "upstream_down" } else { "upstream" }],
            "{needle}"
        );
        let line = proxy.line_with("result conn=");
        assert!(line.contains(needle), "{line}");
        assert!(line.contains(" profile=away upstream=tunnel "), "{line}");
    }
}

#[test]
fn config_check_prints_upstreams_and_strategy_replaces_them() {
    let dir = test_dir("upstream-check");
    let (up, asked) = socks_upstream(Up::Reply(5));
    let config = upstream_config(&dir, up, AWAY);
    let out = run_to_end(&["config", "check", config.to_str().unwrap()]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{text}");
    assert!(
        text.lines()
            .any(|l| l.starts_with("upstream tunnel")
                && l.ends_with(&format!("socks5 127.0.0.1:{up}"))),
        "{text}"
    );
    assert!(
        text.lines()
            .any(|l| l.starts_with("profile away") && l.ends_with("hostlist=1 upstream=tunnel")),
        "{text}"
    );

    // `--strategy` replaces every profile: nothing goes to the upstream.
    let proxy = Proxy::start(&["--config", config.to_str().unwrap(), "--strategy", "none"]);
    let (_s, rep) = proxy.connect(&domain_request("far.invalid", 443));
    assert_eq!(rep, HOST_UNREACHABLE);
    assert!(asked.lock().unwrap().is_empty());
}

/// An echo server on loopback that serves any number of connections.
fn echo_forever() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for mut c in listener.incoming().map_while(Result::ok) {
            thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = c.read_to_end(&mut buf);
                let _ = c.write_all(&buf);
            });
        }
    });
    port
}

/// A config whose one profile `web` (chain plain, split-host) hands an
/// unsolvable target to the upstream `tunnel` at loopback `port`.
fn handoff_config(dir: &Path, port: u16) -> PathBuf {
    write_file(
        dir,
        "config.toml",
        &format!(
            r#"schema = 1

[acl]
allow = ["127.0.0.1"]

[[strategy]]
name = "plain"
ops = []

[[strategy]]
name = "split-host"
ops = [ {{ op = "split", at = "host+1" }} ]

[[upstream]]
name = "tunnel"
addr = "127.0.0.1:{port}"

[[profile]]
name = "web"
chain = ["plain", "split-host"]
on_unsolvable = "tunnel"
"#
        ),
    )
}

#[test]
fn an_ip_block_hands_the_connection_to_the_upstream_and_is_remembered() {
    let dir = test_dir("handoff-ip-block");
    let (up, asked) = socks_upstream(Up::Relay(echo_forever()));
    let config = handoff_config(&dir, up);
    let log = dir.join("outcomes.jsonl");
    let port = refused_port();
    let proxy = Proxy::start(&[
        "--config",
        config.to_str().unwrap(),
        "--log-hostnames",
        "--outcome-log",
        log.to_str().unwrap(),
        "--resolve",
        "a.example=127.0.0.1",
        "--resolve",
        "b.example=127.0.0.1",
    ]);
    let echoed = |name: &str| {
        let (mut s, rep) = proxy.connect(&domain_request(name, port));
        assert_eq!(rep, SUCCEEDED, "{name}");
        s.write_all(b"hello").unwrap();
        s.shutdown(Shutdown::Write).unwrap();
        let mut back = Vec::new();
        s.read_to_end(&mut back).unwrap();
        assert_eq!(back, b"hello");
        proxy.line_with("result conn=")
    };
    // One name: a signal only; the connection fails as before.
    let (_, rep) = proxy.connect(&domain_request("a.example", port));
    assert_eq!(rep, CONNECTION_REFUSED);
    let line = proxy.line_with("result conn=");
    assert!(
        !line.contains(" class=") && !line.contains(" upstream="),
        "{line}"
    );
    assert!(asked.lock().unwrap().is_empty());

    // A second name on the address: an IP block. This connection goes
    // through the upstream, by name.
    let line = echoed("b.example");
    assert!(line.contains(&format!(" ip=127.0.0.1:{port} ")), "{line}");
    assert!(line.contains(" profile=web upstream=tunnel "), "{line}");
    assert!(
        line.contains(" class=ip_block ") && line.contains(r#"outcome="ok""#),
        "{line}"
    );
    assert_eq!(*asked.lock().unwrap(), [(3, "b.example".to_owned(), port)]);

    // The record: the next connection goes there at once, nothing resolved
    // or connected here.
    let line = echoed("B.example");
    assert!(line.contains(" profile=web upstream=tunnel "), "{line}");
    assert!(
        !line.contains(" ip=") && !line.contains(" class="),
        "{line}"
    );

    // The first name has no record yet, but the address has a verdict: it
    // is handed over too, without another try.
    let line = echoed("a.example");
    assert!(
        line.contains(" class=ip_block ") && line.contains(" upstream=tunnel "),
        "{line}"
    );
    // Another port of the name has no record.
    let (_, rep) = proxy.connect(&domain_request("b.example", echo_server()));
    assert_eq!(rep, SUCCEEDED);
    let line = proxy.line_with("result conn=");
    assert!(!line.contains(" upstream="), "{line}");

    assert_eq!(asked.lock().unwrap().len(), 3);
    assert_eq!(
        decisions(&log, 5)[..4],
        ["-", "handoff", "tunnel", "handoff"]
    );
    let r = outcome_records(&log, 5);
    assert_eq!(r[1]["upstream"], "tunnel");
    assert_eq!(r[1]["class"], "ip_block");
    assert_eq!(r[2]["upstream"], "tunnel");
}

#[test]
fn a_chain_that_failed_everywhere_sends_the_request_through_the_upstream() {
    let dir = test_dir("handoff-chain-failed");
    let (up, asked) = socks_upstream(Up::Relay(answering_server(2)));
    let config = handoff_config(&dir, up);
    let log = dir.join("outcomes.jsonl");
    let proxy = Proxy::start(&[
        "--config",
        config.to_str().unwrap(),
        "--outcome-log",
        log.to_str().unwrap(),
    ]);
    // One port: a signal, no class; the connection fails as before.
    let first = scripted_server(vec![Answer::Reset, Answer::Reset]);
    assert!(hello_to_echo(&proxy, first).is_empty());
    let line = proxy.line_with("result conn=");
    assert!(
        !line.contains(" class=") && !line.contains(" upstream="),
        "{line}"
    );

    // The same name on another port: the whole chain failed. The client
    // has its reply and sent its hello; the hello goes through the upstream.
    let second = scripted_server(vec![Answer::Reset, Answer::Reset]);
    let back = hello_to_echo(&proxy, second);
    assert!(back.starts_with(b"HTTP/1.1 200 OK"), "{back:?}");
    let line = proxy.line_with("result conn=");
    assert!(
        line.contains(" attempts=[plain:rst,split-host:rst] ")
            && line.contains(" upstream=tunnel ")
            && line.contains(" class=chain_failed ")
            && line.contains(r#"outcome="ok""#),
        "{line}"
    );
    assert_eq!(
        *asked.lock().unwrap(),
        [(1, "127.0.0.1".to_owned(), second)]
    );

    // Remembered: the next connection is not tried directly (the scripted
    // server has no third answer).
    let back = hello_to_echo(&proxy, second);
    assert!(back.starts_with(b"HTTP/1.1 200 OK"), "{back:?}");
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" profile=web upstream=tunnel "), "{line}");
    assert!(!line.contains(" attempts="), "{line}");
    assert_eq!(decisions(&log, 3), ["chain_exhausted", "handoff", "tunnel"]);
}

#[test]
fn without_on_unsolvable_an_unsolvable_target_fails_as_before() {
    let dir = test_dir("handoff-none");
    let (up, asked) = socks_upstream(Up::Relay(echo_forever()));
    let config = handoff_config(&dir, up);
    let text = std::fs::read_to_string(&config).unwrap();
    std::fs::write(
        &config,
        text.replace("on_unsolvable = \"tunnel\"", "on_unsolvable = \"fail\""),
    )
    .unwrap();
    let port = refused_port();
    let proxy = Proxy::start(&[
        "--config",
        config.to_str().unwrap(),
        "--resolve",
        "a.example=127.0.0.1",
        "--resolve",
        "b.example=127.0.0.1",
    ]);
    for name in ["a.example", "b.example", "b.example"] {
        let (_, rep) = proxy.connect(&domain_request(name, port));
        assert_eq!(rep, CONNECTION_REFUSED);
    }
    assert!(asked.lock().unwrap().is_empty());
    let out = run_to_end(&["config", "check", config.to_str().unwrap()]);
    assert!(out.status.success());
    std::fs::write(&config, text).unwrap();
    let out = run_to_end(&["config", "check", config.to_str().unwrap()]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.lines().any(|l| l.starts_with("profile web")
            && l.ends_with("chain=plain,split-host on_unsolvable=tunnel")),
        "{text}"
    );
}

/// `config` with a second upstream, `spare`, at `port`, and `key` (one of
/// the profile's) naming both.
fn with_spare(config: &Path, port: u16, key: &str) {
    let text = std::fs::read_to_string(config).unwrap();
    let one = format!("{key} = \"tunnel\"");
    assert!(text.contains(&one), "{text}");
    let text = text
        .replace(&one, &format!("{key} = [\"tunnel\", \"spare\"]"))
        .replace(
            "[[upstream]]",
            &format!("[[upstream]]\nname = \"spare\"\naddr = \"127.0.0.1:{port}\"\n\n[[upstream]]"),
        );
    std::fs::write(config, text).unwrap();
}

#[test]
fn the_next_upstream_takes_the_connection_when_one_is_down() {
    let dir = test_dir("upstream-list");
    // The first is down, then one that cannot connect.
    for (n, (first, down)) in [
        (refused_port(), true),
        (socks_upstream(Up::WantsAuth).0, true),
        (socks_upstream(Up::Reply(4)).0, false),
    ]
    .into_iter()
    .enumerate()
    {
        let sub = dir.join(n.to_string());
        std::fs::create_dir_all(&sub).unwrap();
        let (spare, asked) = socks_upstream(Up::Relay(echo_forever()));
        let config = upstream_config(&sub, first, AWAY);
        with_spare(&config, spare, "upstream");
        let proxy = Proxy::start(&["--config", config.to_str().unwrap()]);
        echo_by_name(&proxy, "far.invalid");
        if down {
            let warned = proxy.line_with("upstream `tunnel`");
            assert!(
                warned.contains(" WARN ") && warned.contains("asked last for 30s"),
                "{warned}"
            );
        }
        let line = proxy.line_with("result conn=");
        assert!(
            line.contains(" profile=away upstream=spare ") && line.contains(r#"outcome="ok""#),
            "{line}"
        );
        // Set aside: the next connection does not wait for it.
        echo_by_name(&proxy, "far.invalid");
        let line = proxy.line_with("result conn=");
        assert!(line.contains(" upstream=spare "), "{line}");
        assert_eq!(asked.lock().unwrap().len(), 2);
    }
}

#[test]
fn no_upstream_of_a_list_works_and_nothing_goes_direct() {
    let dir = test_dir("upstream-list-down");
    let config = upstream_config(&dir, refused_port(), AWAY);
    let (refusing, asked) = socks_upstream(Up::Reply(4));
    with_spare(&config, refusing, "upstream");
    let text = std::fs::read_to_string(&config).unwrap();
    std::fs::write(&config, format!("{text}\n[acl]\nallow = [\"127.0.0.1\"]\n")).unwrap();
    let direct = TcpListener::bind("127.0.0.1:0").unwrap();
    direct.set_nonblocking(true).unwrap();
    let port = direct.local_addr().unwrap().port();
    let proxy = Proxy::start(&[
        "--config",
        config.to_str().unwrap(),
        "--resolve",
        "far.invalid=127.0.0.1",
    ]);
    let (_s, rep) = proxy.connect(&domain_request("far.invalid", port));
    assert_eq!(rep, HOST_UNREACHABLE);
    let line = proxy.line_with("result conn=");
    assert!(
        line.contains("upstream `tunnel` is down: cannot connect to ")
            && line.contains("; upstream `spare` could not connect: host unreachable (reply 4)"),
        "{line}"
    );
    assert_eq!(asked.lock().unwrap().len(), 1);
    assert!(direct.accept().is_err(), "a direct connection was made");

    // A destination that refuses is an answer: no other upstream is asked.
    let (first, _) = socks_upstream(Up::Reply(5));
    let config = upstream_config(&dir, first, AWAY);
    with_spare(&config, refusing, "upstream");
    let proxy = Proxy::start(&["--config", config.to_str().unwrap()]);
    let (_s, rep) = proxy.connect(&domain_request("far.invalid", port));
    assert_eq!(rep, CONNECTION_REFUSED);
    assert_eq!(asked.lock().unwrap().len(), 1);
}

#[test]
fn a_tunnel_record_outlives_a_restart() {
    let dir = test_dir("handoff-restart");
    let (up, asked) = socks_upstream(Up::Relay(echo_forever()));
    let config = handoff_config(&dir, up);
    let cache = dir.join("cache.v1.json");
    let port = refused_port();
    let start = || {
        Proxy::start(&[
            "--config",
            config.to_str().unwrap(),
            "--cache-file",
            cache.to_str().unwrap(),
            "--resolve",
            "a.example=127.0.0.1",
            "--resolve",
            "b.example=127.0.0.1",
        ])
    };
    let mut proxy = start();
    let (_, rep) = proxy.connect(&domain_request("a.example", port));
    assert_eq!(rep, CONNECTION_REFUSED);
    let (_, rep) = proxy.connect(&domain_request("b.example", port));
    assert_eq!(rep, SUCCEEDED);
    proxy.terminate();
    drop(proxy);
    let text = std::fs::read_to_string(&cache).unwrap();
    let file: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(file["tunnels"].as_array().unwrap().len(), 1, "{text}");

    // The new process has no verdict on the address, only the record.
    let mut proxy = start();
    proxy.line_with("cache file: 1 tunnel records restored");
    let (_, rep) = proxy.connect(&domain_request("b.example", port));
    assert_eq!(rep, SUCCEEDED);
    let line = proxy.line_with("result conn=");
    assert!(
        line.contains(" upstream=tunnel ") && !line.contains(" ip="),
        "{line}"
    );
    assert_eq!(asked.lock().unwrap().len(), 2);
    proxy.terminate();
    drop(proxy);

    // A profile that has no upstream any more: the record is dropped.
    let text = std::fs::read_to_string(&config).unwrap();
    std::fs::write(&config, text.replace("on_unsolvable = \"tunnel\"\n", "")).unwrap();
    let proxy = start();
    let (_, rep) = proxy.connect(&domain_request("b.example", port));
    assert_eq!(rep, CONNECTION_REFUSED);
    assert_eq!(asked.lock().unwrap().len(), 2);
}

#[test]
fn a_dns_server_is_reached_through_the_upstream_of_its_profile() {
    let dir = test_dir("dns-upstream");
    let (doh, requests) = doh_server(Doh::Zone(ZONE));
    let (up, asked) = socks_upstream(Up::Relay(doh));
    // Two proxies, the first down: the lookup moves on.
    let config = dns_config(&dir, doh, "");
    let text = std::fs::read_to_string(&config).unwrap();
    std::fs::write(
        &config,
        format!(
            "{text}\n[[strategy]]\nname = \"plain\"\nops = []\n\n\
             [[upstream]]\nname = \"gone\"\naddr = \"127.0.0.1:{}\"\n\n\
             [[upstream]]\nname = \"tunnel\"\naddr = \"127.0.0.1:{up}\"\n\n\
             [[profile]]\nname = \"dns\"\nmatch = {{ hostlist = [\"{ALLOWED}\"] }}\nupstream = [\"gone\", \"tunnel\"]\n\n\
             [[profile]]\nname = \"rest\"\nchain = [\"plain\"]\n",
            refused_port()
        ),
    )
    .unwrap();
    let proxy = Proxy::start(&["--config", config.to_str().unwrap()]);
    let start = proxy.startup();
    assert!(
        start
            .iter()
            .any(|l| l.contains("dns: DNS over HTTPS via upstream lab")
                && l.ends_with("through upstream proxy gone,tunnel")),
        "{start:?}"
    );
    echo_by_name(&proxy, "site.invalid");
    let line = proxy.line_with("result conn=");
    assert!(
        line.contains(" dns=doh ") && line.contains(r#"outcome="ok""#),
        "{line}"
    );
    // By address: the name of the server is not looked up anywhere. (This
    // server closes after each answer.)
    let asked = asked.lock().unwrap();
    assert!(!asked.is_empty());
    assert!(
        asked.iter().all(|a| *a == (1, "127.0.0.1".to_owned(), doh)),
        "{asked:?}"
    );
    assert!(!requests.lock().unwrap().is_empty());
}

#[test]
fn an_upstream_gets_its_user_name_and_password_from_the_environment() {
    let dir = test_dir("upstream-login");
    let (up, asked) = socks_upstream(Up::Login(echo_forever()));
    let config = upstream_config(&dir, up, AWAY);
    let text = std::fs::read_to_string(&config).unwrap().replace(
        "proto = \"socks5\"\n",
        "auth = { user = \"me\", pass_env = \"MELTEM_TEST_TUNNEL_PASS\" }\n",
    );
    std::fs::write(&config, text).unwrap();
    let args = ["--config", config.to_str().unwrap()];
    let fetch = |proxy: &Proxy| {
        let (mut s, rep) = proxy.connect(&domain_request("far.invalid", 443));
        if rep == SUCCEEDED {
            s.write_all(b"hi").unwrap();
            s.shutdown(Shutdown::Write).unwrap();
            let mut back = Vec::new();
            s.read_to_end(&mut back).unwrap();
            assert_eq!(back, b"hi");
        }
        (rep, proxy.line_with("result conn="))
    };

    let proxy = Proxy::start_with(
        &empty_xdg(),
        &args,
        &[("MELTEM_TEST_TUNNEL_PASS", "s3cret")],
    );
    let (rep, line) = fetch(&proxy);
    assert_eq!(rep, SUCCEEDED, "{line}");
    assert!(
        line.contains(" profile=away upstream=tunnel ") && line.contains(r#"outcome="ok""#),
        "{line}"
    );
    assert_eq!(asked.lock().unwrap().len(), 1);
    drop(proxy);

    // A wrong password: the upstream's own failure, and the password is
    // in no line.
    let proxy = Proxy::start_with(
        &empty_xdg(),
        &args,
        &[("MELTEM_TEST_TUNNEL_PASS", "wr0ng-pass")],
    );
    let (rep, line) = fetch(&proxy);
    assert_eq!(rep, 0x01, "{line}");
    assert!(
        line.contains("upstream `tunnel`: it refused the user name and password"),
        "{line}"
    );
    assert!(!line.contains("wr0ng-pass"), "{line}");
    assert_eq!(asked.lock().unwrap().len(), 1);
    drop(proxy);

    // Without the variable the proxy does not start, and says which.
    let out = meltem(&empty_xdg())
        .env_remove("MELTEM_TEST_TUNNEL_PASS")
        .args(["run", "--listen", "127.0.0.1:0"])
        .args(args)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(
        err.contains("upstream `tunnel`: the environment variable `MELTEM_TEST_TUNNEL_PASS` (auth.pass_env) is not set"),
        "{err}"
    );

    // `config check` names the user and the variable, never the password.
    let out = meltem(&empty_xdg())
        .env("MELTEM_TEST_TUNNEL_PASS", "s3cret")
        .args(["config", "check", config.to_str().unwrap()])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.lines().any(|l| l.starts_with("upstream tunnel")
            && l.ends_with("auth=me pass_env=MELTEM_TEST_TUNNEL_PASS (set)")),
        "{text}"
    );
    assert!(!text.contains("s3cret"), "{text}");
}

#[test]
fn an_upstream_at_the_proxys_own_listen_address_is_refused() {
    let dir = test_dir("upstream-loop");
    let config = upstream_config(&dir, 18999, AWAY);
    let out = run_to_end(&[
        "run",
        "--listen",
        "127.0.0.1:18999",
        "--config",
        config.to_str().unwrap(),
    ]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(
        err.contains("upstream `tunnel`: addr 127.0.0.1:18999 is this proxy's own listen address"),
        "{err}"
    );
}

#[test]
fn an_upstream_connection_that_gets_no_data_back_is_not_ok() {
    // A destination that takes the request and closes without a byte, as
    // a tunnel client does when its far side could not connect.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let sink = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for mut c in listener.incoming().map_while(Result::ok) {
            let mut buf = Vec::new();
            let _ = c.read_to_end(&mut buf);
        }
    });
    let dir = test_dir("upstream-no-data");
    let (up, _asked) = socks_upstream(Up::Relay(sink));
    let config = upstream_config(&dir, up, AWAY);
    let log = dir.join("outcomes.jsonl");
    let proxy = Proxy::start(&[
        "--config",
        config.to_str().unwrap(),
        "--outcome-log",
        log.to_str().unwrap(),
    ]);
    let (mut s, rep) = proxy.connect(&domain_request("far.invalid", 443));
    assert_eq!(rep, SUCCEEDED);
    s.write_all(b"hello").unwrap();
    s.shutdown(Shutdown::Write).unwrap();
    let mut back = Vec::new();
    s.read_to_end(&mut back).unwrap();
    assert!(back.is_empty());
    let line = proxy.line_with("result conn=");
    assert!(
        line.contains("upstream `tunnel`: no data came back: the far side may have failed")
            && line.contains(" up=5 down=0 "),
        "{line}"
    );
    assert_eq!(decisions(&log, 1), ["upstream"]);

    // A client that sent nothing either says nothing about the far side.
    let (s, rep) = proxy.connect(&domain_request("far.invalid", 443));
    assert_eq!(rep, SUCCEEDED);
    drop(s);
    let line = proxy.line_with("result conn=");
    assert!(line.contains(r#"outcome="ok""#), "{line}");
}

#[test]
fn three_destinations_failing_in_a_row_mark_the_upstream_down() {
    let dir = test_dir("upstream-streak");
    let (up, _asked) = socks_upstream(Up::Reply(5));
    let config = upstream_config(&dir, up, AWAY);
    let log = dir.join("outcomes.jsonl");
    let proxy = Proxy::start(&[
        "--config",
        config.to_str().unwrap(),
        "--outcome-log",
        log.to_str().unwrap(),
    ]);
    let refused = |name: &str| {
        let (_s, rep) = proxy.connect(&domain_request(name, 443));
        assert_eq!(rep, CONNECTION_REFUSED);
        proxy.line_with("result conn=")
    };
    // One destination, however often, is one.
    for name in ["a.far.invalid", "a.far.invalid", "b.far.invalid"] {
        let line = refused(name);
        assert!(line.contains("(reply 5)\""), "{line}");
    }
    let line = refused("c.far.invalid");
    assert!(
        line.contains("connection refused (reply 5); 3 destinations in a row failed through it: the upstream's own path is probably down"),
        "{line}"
    );
    assert_eq!(
        decisions(&log, 4),
        ["upstream", "upstream", "upstream", "upstream_down"]
    );
}

#[test]
fn the_log_can_be_json() {
    let dir = test_dir("log-json");
    let config = write_file(
        &dir,
        "config.toml",
        "schema = 1\n[log]\nformat = \"json\"\n[acl]\nallow = [\"127.0.0.1\"]\n",
    );
    let config = config.to_str().unwrap();
    let proxy = Proxy::start(&["--config", config, "--strategy", "none"]);
    let lines = proxy.startup();
    assert!(!lines.is_empty());
    let (mut s, rep) = proxy.connect(&ipv4_request([127, 0, 0, 1], echo_server()));
    assert_eq!(rep, SUCCEEDED);
    s.write_all(b"x").unwrap();
    s.shutdown(Shutdown::Write).unwrap();
    let _ = s.read_to_end(&mut Vec::new());
    let last = proxy.line_with("result conn=");
    for line in lines.iter().chain([&last]) {
        let v: serde_json::Value =
            serde_json::from_str(line).unwrap_or_else(|e| panic!("{e}: {line}"));
        for key in ["timestamp", "level", "target", "message"] {
            assert!(v[key].is_string(), "{key}: {line}");
        }
    }
    drop(proxy);
    // The option replaces the file's.
    let proxy = Proxy::start(&[
        "--config",
        config,
        "--strategy",
        "none",
        "--log-format",
        "text",
    ]);
    assert!(proxy.startup().iter().all(|l| !l.starts_with('{')));
    let out = run_to_end(&["run", "--log-format", "xml"]);
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(
        text.contains("unknown log format `xml` (known: text, json)"),
        "{text}"
    );
}

#[test]
fn the_plans_are_logged_on_request() {
    let dir = test_dir("trace-plan");
    let config = engine_config(&dir, r#""plain", "split-host""#);
    let config = config.to_str().unwrap();
    let port = scripted_server(vec![Answer::Reset, Answer::Reply]);
    let proxy = Proxy::start(&["--config", config, "--trace-plan"]);
    assert_eq!(hello_through(&proxy, port), SERVER_BYTES);
    let hello = std::fs::metadata(SAMPLE_HELLO).unwrap().len();
    let line = proxy.line_with(" meltem::plan: plan conn=1 ");
    assert!(
        line.contains(&format!(
            " strategy=plain bytes={hello} steps=[send 0..{hello} "
        )),
        "{line}"
    );
    let line = proxy.line_with(" meltem::plan: plan conn=1 ");
    assert!(line.contains(" strategy=split-host "), "{line}");
    let steps = line.split("steps=[").nth(1).unwrap();
    let kinds: Vec<&str> = steps
        .split(", ")
        .map(|s| s.split(' ').next().unwrap())
        .collect();
    assert_eq!(kinds, ["send", "wait_sent", "send"], "{line}");
    assert!(steps.trim_end().ends_with("us]"), "{line}");
    assert!(!line.contains("blocked.example"), "{line}");
    proxy.line_with("result conn=1 ");
    drop(proxy);
    // Off by default.
    let port = scripted_server(vec![Answer::Reply]);
    let proxy = Proxy::start(&["--config", config]);
    assert_eq!(hello_through(&proxy, port), SERVER_BYTES);
    proxy.line_with("result conn=1 ");
    assert!(!proxy.startup().iter().any(|l| l.contains("meltem::plan")));
}

#[test]
fn the_cache_persists_in_the_state_directory() {
    let dir = test_dir("cache-persist");
    let config = engine_config(&dir, r#""plain", "split-host""#);
    let text = std::fs::read_to_string(&config).unwrap();
    std::fs::write(&config, format!("{text}\n[engine.cache]\npersist = true\n")).unwrap();
    let port = scripted_server(vec![Answer::Reset, Answer::Reply]);
    // `meltem` puts XDG_STATE_HOME under it.
    let mut proxy = Proxy::start_in(&dir, &["--config", config.to_str().unwrap()]);
    assert_eq!(hello_through(&proxy, port), SERVER_BYTES);
    proxy.line_with("result conn=1 ");
    proxy.terminate();
    drop(proxy);
    let text = std::fs::read_to_string(dir.join("state/meltem/cache.v1.json")).unwrap();
    let file: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(file["entries"][0]["strategy"], "split-host", "{text}");
}

/// Tell the running proxy to read its configuration again.
fn hang_up(proxy: &Proxy) {
    let pid = proxy.child.id().to_string();
    let kill = Command::new("kill").args(["-HUP", &pid]).status().unwrap();
    assert!(kill.success());
}

#[test]
fn a_hangup_reads_the_configuration_again() {
    let dir = test_dir("reload");
    let config = engine_config(&dir, r#""plain", "split-host""#);
    let text = std::fs::read_to_string(&config).unwrap();
    let port = scripted_server(vec![
        Answer::Reset,
        Answer::Reply,
        Answer::Reply,
        Answer::Reply,
    ]);
    let proxy = Proxy::start(&["--config", config.to_str().unwrap()]);
    // Taken before the reload, used after it.
    let (mut old, rep) = proxy.connect(&ipv4_request([127, 0, 0, 1], echo_server()));
    assert_eq!(rep, SUCCEEDED);
    assert_eq!(hello_through(&proxy, port), SERVER_BYTES);
    let line = proxy.line_with("result conn=2 ");
    assert!(
        line.contains(" attempts=[plain:rst,split-host:ok] "),
        "{line}"
    );

    // An error leaves everything as it is, and names the line.
    std::fs::write(&config, format!("{text}\nnonsense = 1\n")).unwrap();
    hang_up(&proxy);
    let line = proxy.line_with("not reloaded");
    assert!(
        line.contains(": line ") && line.contains("nonsense"),
        "{line}"
    );
    assert!(!line.contains(dir.to_str().unwrap()), "{line}");
    // What worked is still known, also after a reload of the same file.
    std::fs::write(&config, &text).unwrap();
    hang_up(&proxy);
    proxy.line_with("config: reloaded, for new connections");
    assert_eq!(hello_through(&proxy, port), SERVER_BYTES);
    let line = proxy.line_with("result conn=3 ");
    assert!(line.contains(" attempts=[split-host:ok] "), "{line}");

    // Another chain and log level apply; the connection limit does not.
    let other = text
        .replace(r#"chain = ["plain", "split-host"]"#, r#"chain = ["plain"]"#)
        .replace(
            "schema = 1\n",
            "schema = 1\n[limits]\nmax_connections = 9\n[log]\nlevel = \"debug\"\n",
        );
    assert_ne!(other, text);
    std::fs::write(&config, other).unwrap();
    hang_up(&proxy);
    proxy.line_with("config: changed, but only a restart applies it: limits.max_connections");
    assert_eq!(hello_through(&proxy, port), SERVER_BYTES);
    let line = proxy.line_with(" DEBUG ");
    assert!(!line.is_empty());
    let line = proxy.line_with("result conn=4 ");
    assert!(line.contains(" attempts=[plain:ok] "), "{line}");

    old.write_all(b"still here").unwrap();
    old.shutdown(Shutdown::Write).unwrap();
    let mut back = Vec::new();
    old.read_to_end(&mut back).unwrap();
    assert_eq!(back, b"still here");

    // Not the defaults, which know nothing of the file's profiles.
    std::fs::remove_file(&config).unwrap();
    hang_up(&proxy);
    proxy.line_with("not reloaded");
}

#[test]
fn a_hangup_without_a_configuration_changes_nothing() {
    // `start` passes --no-config when no file is named.
    let proxy = Proxy::start(&["--no-config", "--strategy", "none"]);
    hang_up(&proxy);
    proxy.line_with("SIGHUP, but --no-config");
    let (mut s, rep) = proxy.connect(&ipv4_request([127, 0, 0, 1], echo_server()));
    assert_eq!(rep, 2, "the default ACL");
    let _ = s.read_to_end(&mut Vec::new());
}

/// `meltem ctl ARGS` with the control sockets in `run`.
fn ctl(run: &Path, args: &[&str]) -> Output {
    meltem(&empty_xdg())
        .env("XDG_RUNTIME_DIR", run)
        .arg("ctl")
        .args(args)
        .output()
        .unwrap()
}

fn ctl_json(run: &Path, args: &[&str]) -> serde_json::Value {
    let out = ctl(run, &[args, &["--json"]].concat());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{e}: {text}"))
}

#[test]
fn a_running_proxy_answers_on_its_control_socket() {
    use std::os::unix::fs::PermissionsExt;
    let dir = test_dir("ctl");
    let config = engine_config(&dir, r#""plain", "split-host""#);
    let run = dir.join("run");
    std::fs::create_dir(&run).unwrap();
    let out = ctl(&run, &["status"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("no running `meltem run`"));

    let at = run.to_str().unwrap();
    let args = ["--config", config.to_str().unwrap()];
    let mut proxy = Proxy::start_with(&empty_xdg(), &args, &[("XDG_RUNTIME_DIR", at)]);
    let port = scripted_server(vec![
        Answer::Reset,
        Answer::Reply,
        Answer::Reply,
        Answer::Reply,
    ]);
    assert_eq!(hello_through(&proxy, port), SERVER_BYTES);
    proxy.line_with("result conn=1 ");
    let socket = run.join(format!("meltem/{}.sock", proxy.child.id()));
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!((mode(&run.join("meltem")), mode(&socket)), (0o700, 0o600));

    let status = ctl_json(&run, &["status"]);
    assert_eq!(status["pid"], proxy.child.id());
    assert_eq!(status["listen"][0], proxy.addr.to_string());
    assert_eq!(status["profiles"], serde_json::json!(["tls"]));
    assert_eq!(
        status["connections"],
        serde_json::json!({"open": 0, "max": 512})
    );
    // The name's entry and the address's, for a connection without a name.
    assert_eq!(status["learned"]["strategies"], 2);
    let stats = ctl_json(&run, &["stats"]);
    assert_eq!(
        stats["connections"],
        serde_json::json!({"ok": 1, "failed": 0, "open": 0})
    );
    assert_eq!(
        stats["strategies"],
        serde_json::json!({"plain": {"rst": 1}, "split-host": {"ok": 1}})
    );
    assert_eq!(stats["bytes"]["down"], SERVER_BYTES.len());
    let ls = ctl_json(&run, &["cache", "ls"]);
    let entries = ls["strategies"].as_array().unwrap();
    let named = entries.iter().find(|e| e["name"] == "blocked.example");
    let named = named.unwrap_or_else(|| panic!("{ls:#}"));
    assert_eq!(named["strategy"], "split-host");
    assert_eq!(named["port"], port);
    assert!(entries.iter().any(|e| e["name"].is_null()), "{ls:#}");
    let out = ctl(&run, &["cache", "ls"]);
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(text.contains("blocked.example 127.0.0.1 port "), "{text}");
    for args in [&["status"][..], &["stats"], &["cache", "ls"]] {
        assert!(ctl(&run, args).status.success());
    }

    // A cache hit, then forgotten: not a hit any more.
    let hits = |stats: &serde_json::Value| stats["decisions"]["cache_ok"].as_u64();
    let back = hello_through(&proxy, port);
    let line = proxy.line_with("result conn=2 ");
    assert_eq!(back, SERVER_BYTES, "{line}");
    assert_eq!(hits(&ctl_json(&run, &["stats"])), Some(1));
    let flushed = ctl_json(&run, &["cache", "flush"]);
    assert_eq!(flushed["flushed"]["strategies"], 2, "{flushed:#}");
    assert_eq!(
        ctl_json(&run, &["cache", "ls"])["strategies"],
        serde_json::json!([])
    );
    let back = hello_through(&proxy, port);
    let line = proxy.line_with("result conn=3 ");
    assert_eq!(back, SERVER_BYTES, "{line}");
    let stats = ctl_json(&run, &["stats"]);
    assert_eq!(hits(&stats), Some(1), "{stats:#}");
    assert_eq!(stats["connections"]["ok"], 3);

    // Two at once: each has its own socket, and one has to be chosen.
    let mut other = Proxy::start_with(
        &empty_xdg(),
        &["--no-config", "--strategy", "none"],
        &[("XDG_RUNTIME_DIR", at)],
    );
    let out = ctl(&run, &["status"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("choose one with --pid"));
    let id = other.child.id().to_string();
    assert_eq!(
        ctl_json(&run, &["--pid", &id, "status"])["pid"],
        other.child.id()
    );
    other.terminate();
    proxy.terminate();
    assert!(!socket.exists());
}

#[test]
fn the_control_socket_is_for_its_user_and_no_need() {
    use std::os::unix::fs::PermissionsExt;
    let run = test_dir("ctl-open").join("run");
    std::fs::create_dir_all(run.join("meltem")).unwrap();
    let open = std::fs::Permissions::from_mode(0o755);
    std::fs::set_permissions(run.join("meltem"), open).unwrap();
    // A directory others can enter is not used; the proxy runs without.
    let at = run.to_str().unwrap();
    let mut proxy = Proxy::start_with(
        &empty_xdg(),
        &["--no-config", "--strategy", "none"],
        &[("XDG_RUNTIME_DIR", at)],
    );
    assert!(
        proxy
            .startup()
            .iter()
            .any(|l| l.contains("WARN") && l.contains("control socket: none")),
    );
    assert_eq!(std::fs::read_dir(run.join("meltem")).unwrap().count(), 0);
    proxy.terminate();
}

#[test]
fn a_bad_request_and_a_silent_client_do_not_block_the_socket() {
    use std::os::unix::net::UnixStream;
    let run = test_dir("ctl-bad").join("run");
    std::fs::create_dir_all(&run).unwrap();
    let at = run.to_str().unwrap();
    let mut proxy = Proxy::start_with(
        &empty_xdg(),
        &["--no-config", "--strategy", "none"],
        &[("XDG_RUNTIME_DIR", at)],
    );
    let socket = run.join(format!("meltem/{}.sock", proxy.child.id()));
    let mut s = UnixStream::connect(&socket).unwrap();
    s.write_all(b"halt\n").unwrap();
    let mut answer = String::new();
    s.read_to_string(&mut answer).unwrap();
    assert!(answer.contains("unknown request"), "{answer}");
    let mut s = UnixStream::connect(&socket).unwrap();
    s.write_all(&[b'x'; 200]).unwrap();
    let _ = s.read_to_string(&mut String::new());
    // One that says nothing holds the others up for 5 s at most; the proxy
    // itself is not held up.
    let silent = UnixStream::connect(&socket).unwrap();
    let (_, rep) = proxy.connect(&ipv4_request([127, 0, 0, 1], 9));
    assert_eq!(rep, 2, "the default ACL");
    drop(silent);
    assert_eq!(ctl_json(&run, &["status"])["pid"], proxy.child.id());
    proxy.terminate();
}

// ----------------------------------------------------------------------
// The UDP relay (`[udp]`, `--udp`)

const UDP_ASSOCIATE: u8 = 3;
const COMMAND_NOT_SUPPORTED: u8 = 0x07;
const GENERAL_FAILURE: u8 = 0x01;

/// How long a datagram that should not come is waited for.
const QUIET: Duration = Duration::from_millis(150);

/// A UDP server on loopback that answers every datagram with its letter and
/// the payload, and tells who sent what.
fn udp_echo(letter: u8) -> (u16, mpsc::Receiver<(SocketAddr, Vec<u8>)>, UdpSocket) {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = s.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    let again = s.try_clone().unwrap();
    thread::spawn(move || {
        let mut buf = [0u8; 65535];
        while let Ok((n, from)) = s.recv_from(&mut buf) {
            let _ = s.send_to(&[&[letter], &buf[..n]].concat(), from);
            if tx.send((from, buf[..n].to_vec())).is_err() {
                return;
            }
        }
    });
    (port, rx, again)
}

/// A SOCKS5 client's UDP association.
struct Udp {
    /// Holds it open.
    control: TcpStream,
    socket: UdpSocket,
    relay: SocketAddr,
}

impl Udp {
    /// `declared` is the source port the request gives (0: unknown).
    fn open_as(proxy: &Proxy, socket: UdpSocket, declared: u16) -> Udp {
        let (control, rep, port) = proxy.ask(UDP_ASSOCIATE, &ipv4_request([0, 0, 0, 0], declared));
        assert_eq!(rep, SUCCEEDED);
        assert_ne!(port, 0);
        socket
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        Udp {
            control,
            socket,
            relay: SocketAddr::from(([127, 0, 0, 1], port)),
        }
    }

    fn open(proxy: &Proxy) -> Udp {
        Udp::open_as(proxy, UdpSocket::bind("127.0.0.1:0").unwrap(), 0)
    }

    /// `dest` as [`ipv4_request`] and [`domain_request`] write it.
    fn send(&self, dest: &[u8], payload: &[u8]) {
        let datagram = [&[0, 0, 0], dest, payload].concat();
        self.socket.send_to(&datagram, self.relay).unwrap();
    }

    /// The next datagram: the port of 127.0.0.1 it came from, its payload.
    fn recv(&self) -> (u16, Vec<u8>) {
        let mut buf = [0u8; 65535];
        let (n, from) = self.socket.recv_from(&mut buf).unwrap();
        assert_eq!(from, self.relay);
        assert_eq!(&buf[..8], [0, 0, 0, 1, 127, 0, 0, 1]);
        (u16::from_be_bytes([buf[8], buf[9]]), buf[10..n].to_vec())
    }

    fn hears_nothing(&self) {
        self.socket.set_read_timeout(Some(QUIET)).unwrap();
        let heard = self.socket.recv_from(&mut [0u8; 100]);
        assert!(heard.is_err(), "{heard:?}");
        self.socket
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
    }

    /// End it, and return its result line.
    fn close(self, proxy: &Proxy) -> String {
        drop(self.control);
        proxy.line_with("result conn=")
    }
}

/// Loopback allowed, no strategy, the UDP relay on.
const UDP_ON: [&str; 5] = ["--udp", "--strategy", "none", "--allow", "127.0.0.1"];

#[test]
fn the_udp_relay_is_off_by_default() {
    let proxy = Proxy::start(&["--strategy", "none"]);
    let (_s, rep, port) = proxy.ask(UDP_ASSOCIATE, &ipv4_request([0, 0, 0, 0], 0));
    assert_eq!((rep, port), (COMMAND_NOT_SUPPORTED, 0));
    let line = proxy.line_with("result conn=");
    assert!(line.contains("which is off (udp.enable, --udp)"), "{line}");
}

#[test]
fn one_association_reaches_several_servers() {
    let dir = test_dir("udp-servers");
    let log = dir.join("outcomes.jsonl");
    let (a, a_saw, _) = udp_echo(b'a');
    let (b, b_saw, _) = udp_echo(b'b');
    let mut args = UDP_ON.to_vec();
    args.extend(["--resolve", "site.example=127.0.0.1"]);
    args.extend(["--outcome-log", log.to_str().unwrap()]);
    let proxy = Proxy::start(&args);
    let udp = Udp::open(&proxy);
    let to = |port| ipv4_request([127, 0, 0, 1], port);
    udp.send(&to(a), b"one");
    assert_eq!(udp.recv(), (a, b"aone".to_vec()));
    udp.send(&to(b), b"two");
    assert_eq!(udp.recv(), (b, b"btwo".to_vec()));
    // By name; the answer carries the address.
    udp.send(&domain_request("Site.Example", b), b"three");
    assert_eq!(udp.recv(), (b, b"bthree".to_vec()));
    // An empty datagram is one too, and so is a large one.
    udp.send(&to(a), b"");
    assert_eq!(udp.recv(), (a, b"a".to_vec()));
    let large = vec![7u8; 60_000];
    udp.send(&to(a), &large);
    assert_eq!(udp.recv().1.len(), large.len() + 1);

    // One source port for every server.
    let (from, _) = a_saw.recv().unwrap();
    assert_eq!(b_saw.recv().unwrap().0, from);
    let relay = udp.relay;
    let line = udp.close(&proxy);
    assert!(
        line.contains(" front=socks5 udp_dests=3 udp_up=5 udp_down=5 up=60011 down=60016 ")
            && line.contains(r#"outcome="ok""#),
        "{line}"
    );
    // Its socket is gone: the port answers with an ICMP error.
    let late = UdpSocket::bind("127.0.0.1:0").unwrap();
    late.connect(relay).unwrap();
    late.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    late.send(b"x").unwrap();
    let e = late.recv(&mut [0u8; 10]).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::ConnectionRefused);

    let r = &outcome_records(&log, 1)[0];
    assert_eq!(
        (&r["proto"], &r["front"]),
        (&"udp".into(), &"socks5".into())
    );
    assert_eq!(
        r["udp"],
        serde_json::json!({
            "datagrams_up": 5, "datagrams_down": 5, "destinations": 3, "fakes": 0, "dropped": {}
        })
    );
    assert_eq!(r["bytes_up"], 60_011);
}

#[test]
fn the_acl_holds_for_every_datagram() {
    let (port, saw, _) = udp_echo(b'a');
    let proxy = Proxy::start(&[
        "--udp",
        "--strategy",
        "none",
        "--resolve",
        "inside.example=127.0.0.1",
    ]);
    let udp = Udp::open(&proxy);
    udp.send(&ipv4_request([127, 0, 0, 1], port), b"x");
    udp.send(&ipv4_request([192, 168, 1, 1], 53), b"x");
    // A name that leads there, twice.
    udp.send(&domain_request("inside.example", port), b"x");
    udp.send(&domain_request("inside.example", port), b"x");
    udp.hears_nothing();
    let line = udp.close(&proxy);
    assert!(
        line.contains(" udp_dests=0 udp_up=0 udp_down=0 udp_dropped=[acl:4] "),
        "{line}"
    );
    assert!(saw.try_recv().is_err());
}

#[test]
fn only_the_clients_own_good_datagrams_go_out_and_only_answers_come_back() {
    let (port, saw, server) = udp_echo(b'a');
    let proxy = Proxy::start(&UDP_ON);
    let udp = Udp::open(&proxy);
    let to = ipv4_request([127, 0, 0, 1], port);
    // Not good: they do not make their sender the client either.
    let other = UdpSocket::bind("127.0.0.1:0").unwrap();
    for bad in [&b"\0\0"[..], b"GET / HTTP/1.1\r\n", &[0, 0, 0, 9, 1, 2, 3]] {
        other.send_to(bad, udp.relay).unwrap();
    }
    udp.send(&to, b"mine");
    assert_eq!(udp.recv().1, b"amine");
    // Another program of this machine.
    let theirs = [&[0, 0, 0], &to[..], b"theirs"].concat();
    other.send_to(&theirs, udp.relay).unwrap();
    // A piece of a larger datagram, and port 0.
    udp.socket
        .send_to(&[&[0, 0, 1], &to[..], b"piece"].concat(), udp.relay)
        .unwrap();
    udp.send(&ipv4_request([127, 0, 0, 1], 0), b"x");
    // A stranger's datagram to the relay's socket, then the server's.
    let (outer, _) = saw.recv().unwrap();
    let outer = SocketAddr::from(([127, 0, 0, 1], outer.port()));
    other.send_to(b"stranger", outer).unwrap();
    server.send_to(b"unprompted", outer).unwrap();
    assert_eq!(udp.recv(), (port, b"unprompted".to_vec()));
    udp.hears_nothing();
    let line = udp.close(&proxy);
    assert!(
        line.contains(" udp_up=1 udp_down=2 ")
            && line.contains(" udp_dropped=[fragment:1,malformed:4,source:1,unasked:1] "),
        "{line}"
    );
    assert!(saw.try_recv().is_err());
}

#[test]
fn a_declared_source_port_is_the_only_one_taken() {
    let (port, _saw, _) = udp_echo(b'a');
    let proxy = Proxy::start(&UDP_ON);
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let declared = socket.local_addr().unwrap().port();
    let udp = Udp::open_as(&proxy, socket, declared);
    let to = ipv4_request([127, 0, 0, 1], port);
    let first = UdpSocket::bind("127.0.0.1:0").unwrap();
    first
        .send_to(&[&[0, 0, 0], &to[..], b"first"].concat(), udp.relay)
        .unwrap();
    udp.send(&to, b"mine");
    assert_eq!(udp.recv().1, b"amine");
    let line = udp.close(&proxy);
    assert!(line.contains(" udp_dropped=[source:1] "), "{line}");
}

#[test]
fn an_ipv6_server_is_reached_over_ipv4() {
    let Ok(server) = UdpSocket::bind("[::1]:0") else {
        return; // no IPv6 here
    };
    let port = server.local_addr().unwrap().port();
    let mut args = UDP_ON.to_vec();
    args.extend(["--allow", "::1"]);
    let proxy = Proxy::start(&args);
    let udp = Udp::open(&proxy);
    let mut to = vec![4];
    to.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
    to.extend_from_slice(&port.to_be_bytes());
    udp.send(&to, b"six");
    let mut buf = [0u8; 100];
    server
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let (n, from) = server.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"six");
    server.send_to(b"back", from).unwrap();
    let (n, _) = udp.socket.recv_from(&mut buf).unwrap();
    assert_eq!(buf[..n], [&[0, 0, 0], &to[..], b"back"].concat());
}

#[test]
fn what_tcp_sends_through_an_upstream_is_not_sent_directly() {
    let dir = test_dir("udp-upstream");
    let (up, asked) = socks_upstream(Up::Relay(echo_forever()));
    let (port, saw, _) = udp_echo(b'a');
    let config = write_file(
        &dir,
        "config.toml",
        &format!(
            r#"schema = 1
[acl]
allow = ["127.0.0.1"]
[udp]
enable = true
[[upstream]]
name = "tunnel"
addr = "127.0.0.1:{up}"
[[strategy]]
name = "plain"
ops = []
[[profile]]
name = "far"
match = {{ hostlist = ["far.example"] }}
upstream = "tunnel"
[[profile]]
name = "rest"
chain = ["plain"]
"#
        ),
    );
    let proxy = Proxy::start(&[
        "--config",
        config.to_str().unwrap(),
        "--resolve",
        "www.far.example=127.0.0.1",
        "--resolve",
        "near.example=127.0.0.1",
    ]);
    let told = |proxy: &Proxy| {
        let lines = proxy.startup();
        let all = lines.iter().filter(|l| l.contains("config: udp"));
        all.cloned().collect::<Vec<_>>()
    };
    let warnings = told(&proxy);
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    assert!(
        warnings[0].contains("profile `far` are dropped"),
        "{warnings:?}"
    );
    // The same with the option in place of the key.
    let text = std::fs::read_to_string(&config).unwrap();
    let off = write_file(&dir, "off.toml", &text.replace("enable = true", ""));
    let off = ["--config", off.to_str().unwrap()];
    assert!(told(&Proxy::start(&off)).is_empty());
    assert_eq!(
        told(&Proxy::start(&[&off[..], &["--udp"]].concat())).len(),
        2
    );
    let udp = Udp::open(&proxy);
    udp.send(&domain_request("www.far.example", port), b"far");
    udp.send(&domain_request("near.example", port), b"near");
    assert_eq!(udp.recv().1, b"anear");
    let line = udp.close(&proxy);
    assert!(
        line.contains(" udp_dests=1 udp_up=1 udp_down=1 udp_dropped=[upstream:1] "),
        "{line}"
    );
    assert_eq!(saw.try_iter().count(), 1);
    assert!(asked.lock().unwrap().is_empty());
}

#[test]
fn a_target_the_engine_handed_over_is_not_sent_to_directly() {
    let dir = test_dir("udp-handoff");
    let (up, _) = socks_upstream(Up::Relay(echo_forever()));
    let config = handoff_config(&dir, up);
    let port = refused_port();
    let proxy = Proxy::start(&[
        "--udp",
        "--config",
        config.to_str().unwrap(),
        "--resolve",
        "a.example=127.0.0.1",
        "--resolve",
        "site.example=127.0.0.1",
    ]);
    // Free for UDP: the TCP port of the same number refuses.
    let server = UdpSocket::bind(("127.0.0.1", port)).unwrap();
    server.set_read_timeout(Some(QUIET)).unwrap();
    let udp = Udp::open(&proxy);
    udp.send(&domain_request("site.example", port), b"before");
    let mut buf = [0u8; 100];
    server
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    assert_eq!(server.recv(&mut buf).unwrap(), 6);
    // A second association, to the address, whose datagrams tell the name.
    let by_address = Udp::open(&proxy);
    for datagram in QUIC_SITE {
        by_address.send(&ipv4_request([127, 0, 0, 1], port), datagram);
    }
    for datagram in QUIC_SITE {
        let mut buf = [0u8; 2000];
        assert_eq!(server.recv(&mut buf).unwrap(), datagram.len());
    }

    // Two names refused at one address: an IP block, and a tunnel record.
    let (_, rep) = proxy.connect(&domain_request("a.example", port));
    assert_eq!(rep, CONNECTION_REFUSED);
    proxy.line_with("result conn=");
    let (s, rep) = proxy.connect(&domain_request("site.example", port));
    assert_eq!(rep, SUCCEEDED);
    drop(s);
    proxy.line_with("result conn=");

    // The datagrams already under way stop as well.
    server.set_read_timeout(Some(QUIET)).unwrap();
    udp.send(&domain_request("site.example", port), b"after");
    by_address.send(&ipv4_request([127, 0, 0, 1], port), QUIC_SITE[0]);
    assert!(server.recv(&mut buf).is_err());
    for open in [udp, by_address] {
        let line = open.close(&proxy);
        assert!(line.contains(" udp_dropped=[upstream:1] "), "{line}");
    }

    let udp = Udp::open(&proxy);
    udp.send(&domain_request("site.example", port), b"after");
    // To its address too, when the datagrams tell the name.
    for datagram in QUIC_SITE {
        udp.send(&ipv4_request([127, 0, 0, 1], port), datagram);
    }
    server.set_read_timeout(Some(QUIET)).unwrap();
    assert!(server.recv(&mut buf).is_err());
    let line = udp.close(&proxy);
    assert!(line.contains(" udp_dropped=[upstream:3] "), "{line}");
}

#[test]
fn the_open_relays_are_limited_and_counted() {
    let dir = test_dir("udp-limit");
    let run = dir.join("run");
    std::fs::create_dir(&run).unwrap();
    let config = write_file(
        &dir,
        "config.toml",
        "schema = 1\n[udp]\nenable = true\nmax_associations = 1\n",
    );
    let (port, _saw, _) = udp_echo(b'a');
    let mut args = vec!["--config", config.to_str().unwrap()];
    args.extend(UDP_ON);
    let proxy = Proxy::start_with(
        &empty_xdg(),
        &args,
        &[("XDG_RUNTIME_DIR", run.to_str().unwrap())],
    );
    let udp = Udp::open(&proxy);
    let (_s, rep, _) = proxy.ask(UDP_ASSOCIATE, &ipv4_request([0, 0, 0, 0], 0));
    assert_eq!(rep, GENERAL_FAILURE);
    let line = proxy.line_with("result conn=");
    assert!(
        line.contains("refused: 1 UDP relays already open"),
        "{line}"
    );
    // The first is not touched by that.
    udp.send(&ipv4_request([127, 0, 0, 1], port), b"x");
    udp.send(&ipv4_request([10, 0, 0, 1], port), b"x");
    assert_eq!(udp.recv().1, b"ax");
    assert_eq!(
        ctl_json(&run, &["status"])["udp"],
        serde_json::json!({"enabled": true, "open": 1, "max": 1})
    );
    let text = |request| {
        let out = ctl(&run, &[request]);
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let status = text("status");
    assert!(
        status.contains("udp relays     1 open, at most 1\n"),
        "{status}"
    );
    udp.close(&proxy);

    let stats = ctl_json(&run, &["stats"]);
    assert_eq!(
        stats["udp"],
        serde_json::json!({
            "relays": 2, "datagrams": {"up": 1, "down": 1, "fakes": 0}, "dropped": {"acl": 1}
        })
    );
    let stats = text("stats");
    assert!(
        stats.contains("2 relays ended, 1 datagrams up, 1 down, 0 fakes, dropped: acl 1\n"),
        "{stats}"
    );
    Udp::open(&proxy).close(&proxy);
}

#[test]
fn datagrams_wait_for_their_names_lookup() {
    // `site.invalid` is known to the DoH server only.
    let (doh, requests) = slow_doh_server(Doh::Zone(ZONE), Duration::from_millis(200));
    let (port, _saw, _) = udp_echo(b'a');
    let proxy = start_with_dns(doh, &["--udp"]);
    let udp = Udp::open(&proxy);
    for i in 0..5u8 {
        udp.send(&domain_request("site.invalid", port), &[i]);
    }
    // Others are not held up by it.
    udp.send(&ipv4_request([127, 0, 0, 1], port), b"now");
    assert_eq!(udp.recv().1, b"anow");
    for i in 0..5u8 {
        assert_eq!(udp.recv().1, [b'a', i]);
    }
    // One lookup (an A and an AAAA query) for all of them.
    assert_eq!(asked(&requests), ["site.invalid", "site.invalid"]);
    // A name without an address, and more than may wait for one.
    for _ in 0..20 {
        udp.send(&domain_request("gone.invalid", port), b"x");
    }
    thread::sleep(Duration::from_millis(600));
    udp.send(&domain_request("gone.invalid", port), b"x");
    udp.hears_nothing();
    let line = udp.close(&proxy);
    // The last one comes after the lookup, unless the machine is slow.
    assert!(line.contains(" udp_dests=2 udp_up=6 udp_down=6 "), "{line}");
    assert!(
        line.contains(" udp_dropped=[dns:17,queue:4] ")
            || line.contains(" udp_dropped=[dns:16,queue:5] "),
        "{line}"
    );
}

#[test]
fn a_hangup_changes_the_udp_relay_for_new_associations() {
    const GENERAL_FAILURE: u8 = 1;
    let dir = test_dir("udp-reload");
    let file = |udp: &str| {
        let acl = "schema = 1\n[acl]\nallow = [\"127.0.0.1\"]\n";
        write_file(&dir, "config.toml", &format!("{acl}{udp}"))
    };
    let config = file("");
    let args = ["--config", config.to_str().unwrap(), "--strategy", "none"];
    let reload = |proxy: &Proxy, udp: &str| {
        file(udp);
        hang_up(proxy);
        proxy.line_with("config: reloaded, for new connections");
    };
    let answer = |proxy: &Proxy| proxy.ask(UDP_ASSOCIATE, &ipv4_request([0, 0, 0, 0], 0)).1;
    let (port, _saw, _) = udp_echo(b'a');
    let to = ipv4_request([127, 0, 0, 1], port);

    let proxy = Proxy::start(&args);
    assert_eq!(answer(&proxy), COMMAND_NOT_SUPPORTED);
    reload(&proxy, "[udp]\nenable = true\nmax_associations = 1\n");
    let udp = Udp::open(&proxy);
    assert_eq!(answer(&proxy), GENERAL_FAILURE, "one is open");
    reload(&proxy, "[udp]\nenable = true\nmax_associations = 2\n");
    drop(Udp::open(&proxy));
    // An open one goes on after the relay is turned off.
    reload(&proxy, "[udp]\nenable = false\n");
    assert_eq!(answer(&proxy), COMMAND_NOT_SUPPORTED);
    udp.send(&to, b"on");
    assert_eq!(udp.recv(), (port, b"aon".to_vec()));

    // The option stays in force, whatever the file says.
    let proxy = Proxy::start(&[&args[..], &["--udp"]].concat());
    Udp::open(&proxy).close(&proxy);
    reload(&proxy, "[udp]\nmax_associations = 1\n");
    let udp = Udp::open(&proxy);
    udp.send(&to, b"still");
    assert_eq!(udp.recv(), (port, b"astill".to_vec()));
}

/// The first two datagrams of an HTTP/3 connection to `site.example`; its
/// ClientHello needs both.
const QUIC_SITE: [&[u8]; 2] = [
    include_bytes!("../../meltem-proto/testdata/quic/curl-8.24-ngtcp2-0.bin"),
    include_bytes!("../../meltem-proto/testdata/quic/curl-8.24-ngtcp2-1.bin"),
];

/// The first datagram of a connection to `example.com` (RFC 9001, A.2).
fn quic_example_com() -> Vec<u8> {
    let hex = include_str!("../../meltem-proto/testdata/quic/rfc9001-client-initial.hex");
    let digits: Vec<u8> = hex
        .chars()
        .filter_map(|c| c.to_digit(16))
        .map(|d| u8::try_from(d).unwrap())
        .collect();
    digits.chunks(2).map(|d| d[0] << 4 | d[1]).collect()
}

/// UDP on, and a tunnel for what `matcher` (TOML) takes.
fn udp_tunnel_config(dir: &Path, matcher: &str) -> PathBuf {
    write_file(
        dir,
        "config.toml",
        &format!(
            r#"schema = 1
[acl]
allow = ["127.0.0.1"]
[udp]
enable = true
[[upstream]]
name = "tunnel"
addr = "127.0.0.1:9"
[[strategy]]
name = "plain"
ops = []
[[profile]]
name = "far"
match = {{ {matcher} }}
upstream = "tunnel"
[[profile]]
name = "rest"
chain = ["plain"]
"#
        ),
    )
}

#[test]
fn a_quic_connection_of_a_tunnels_name_is_not_sent_directly() {
    let dir = test_dir("udp-quic");
    let (port, saw, _) = udp_echo(b'a');
    let to = ipv4_request([127, 0, 0, 1], port);
    for matcher in [r#"hostlist = ["site.example"]"#, r#"sni_regex = '^site\.'"#] {
        let config = udp_tunnel_config(&dir, matcher);
        let proxy = Proxy::start(&["--config", config.to_str().unwrap()]);
        let udp = Udp::open(&proxy);
        // The client looked the name up itself: only the datagrams have it.
        udp.send(&to, QUIC_SITE[0]);
        udp.send(&to, QUIC_SITE[1]);
        // And it tries again.
        udp.send(&to, QUIC_SITE[0]);
        // Another name at the same address, and what is not QUIC, pass.
        let other = quic_example_com();
        udp.send(&to, &other);
        assert_eq!(udp.recv().1[1..], other);
        udp.send(&to, b"plain");
        assert_eq!(udp.recv().1, b"aplain");
        // The address is in use now; the tunnel's name still is not.
        udp.send(&to, QUIC_SITE[1]);
        udp.hears_nothing();
        let line = udp.close(&proxy);
        assert!(
            line.contains(" udp_dests=1 udp_up=2 udp_down=2 udp_dropped=[upstream:4] "),
            "{line}"
        );
        let saw: Vec<Vec<u8>> = saw.try_iter().map(|(_, d)| d).collect();
        assert_eq!(saw, [other, b"plain".to_vec()]);
    }
}

/// What `udp-fake` sends unless told otherwise.
const FAKE: [u8; 64] = [0; 64];

#[test]
fn fakes_go_before_the_first_datagram_to_a_server() {
    let (a, a_saw, _) = udp_echo(b'a');
    let (b, b_saw, _) = udp_echo(b'b');
    let to = |port| ipv4_request([127, 0, 0, 1], port);
    let strategy = "udp-fake;count=2;ttl=3";
    let proxy = Proxy::start(&["--udp", "--strategy", strategy, "--allow", "127.0.0.1"]);
    let udp = Udp::open(&proxy);
    udp.send(&to(a), b"one");
    // Loopback has no hops: the fakes arrive here, and are answered.
    for want in [&FAKE[..], &FAKE, b"one"] {
        assert_eq!(udp.recv().1[1..], *want);
    }
    udp.send(&to(a), b"two");
    assert_eq!(udp.recv().1, b"atwo");
    udp.send(&to(b), b"three");
    for want in [&FAKE[..], &FAKE, b"three"] {
        assert_eq!(udp.recv().1[1..], *want);
    }
    let line = udp.close(&proxy);
    assert!(
        line.contains(" udp_dests=2 udp_up=3 udp_down=7 udp_fakes=4 up=11 "),
        "{line}"
    );
    assert_eq!((a_saw.try_iter().count(), b_saw.try_iter().count()), (4, 3));
}

#[test]
fn a_profile_chooses_the_datagrams_that_get_fakes() {
    let dir = test_dir("udp-fake-profile");
    std::fs::write(dir.join("fake.bin"), b"not the real one").unwrap();
    let config = write_file(
        &dir,
        "config.toml",
        r#"schema = 1
[acl]
allow = ["127.0.0.1"]
[udp]
enable = true
[[strategy]]
name = "quic"
ops = [{ op = "udp-fake", payload = "file:fake.bin" }]
[[strategy]]
name = "plain"
ops = []
[[profile]]
name = "site"
match = { proto = "quic", hostlist = ["site.example"] }
chain = ["quic"]
[[profile]]
name = "rest"
chain = ["plain"]
"#,
    );
    let proxy = Proxy::start(&["--config", config.to_str().unwrap()]);
    let (port, saw, _) = udp_echo(b'a');
    let (other_port, other_saw, _) = udp_echo(b'b');
    let to = |port| ipv4_request([127, 0, 0, 1], port);
    let udp = Udp::open(&proxy);
    // The client looked the name up itself: only the datagrams have it.
    udp.send(&to(port), QUIC_SITE[0]);
    udp.send(&to(port), QUIC_SITE[1]);
    for want in [b"not the real one", QUIC_SITE[0], QUIC_SITE[1]] {
        assert_eq!(udp.recv().1[1..], *want);
    }
    // Another name.
    let other = quic_example_com();
    udp.send(&to(other_port), &other);
    assert_eq!(udp.recv().1[1..], other);
    let line = udp.close(&proxy);
    assert!(
        line.contains(" udp_dests=2 udp_up=3 udp_down=4 udp_fakes=1 up="),
        "{line}"
    );
    assert_eq!(
        (saw.try_iter().count(), other_saw.try_iter().count()),
        (3, 1)
    );

    // The profile takes no TCP connection.
    proxy.echo(echo_server(), b"hello");
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" profile=rest "), "{line}");
}

#[test]
fn a_hangup_brings_a_profile_for_datagrams_to_new_associations() {
    let dir = test_dir("udp-fake-reload");
    let relay = "schema = 1\n[acl]\nallow = [\"127.0.0.1\"]\n[udp]\nenable = true\n\
                 [[strategy]]\nname = \"plain\"\nops = []\n\
                 [[profile]]\nname = \"rest\"\nchain = [\"plain\"]\n";
    let config = write_file(&dir, "config.toml", relay);
    let proxy = Proxy::start(&["--config", config.to_str().unwrap()]);
    let (port, saw, _) = udp_echo(b'a');
    let to = ipv4_request([127, 0, 0, 1], port);
    let before = Udp::open(&proxy);
    write_file(
        &dir,
        "config.toml",
        &format!(
            "{relay}[[strategy]]\nname = \"fakes\"\nops = [{{ op = \"udp-fake\" }}]\n\
             [[profile]]\nname = \"datagrams\"\nchain = [\"fakes\"]\n"
        ),
    );
    hang_up(&proxy);
    let line = proxy.line_with("config: reloaded, for new connections");
    assert!(line.contains("profiles=rest,datagrams"), "{line}");
    let after = Udp::open(&proxy);
    after.send(&to, b"new");
    assert_eq!(after.recv(), (port, [b"a".as_slice(), &[0; 64]].concat()));
    assert_eq!(after.recv(), (port, b"anew".to_vec()));
    // One opened before goes on as it began.
    before.send(&to, b"old");
    assert_eq!(before.recv(), (port, b"aold".to_vec()));
    assert_eq!(saw.try_iter().count(), 3);
}

#[test]
fn a_profile_for_datagrams_opens_no_way_around_a_tunnel() {
    let dir = test_dir("udp-fake-tunnel");
    let config = write_file(
        &dir,
        "config.toml",
        r#"schema = 1
[acl]
allow = ["127.0.0.1"]
[udp]
enable = true
[[upstream]]
name = "tunnel"
addr = "127.0.0.1:9"
[[strategy]]
name = "fakes"
ops = [{ op = "udp-fake" }]
[[profile]]
name = "datagrams"
chain = ["fakes"]
[[profile]]
name = "far"
upstream = "tunnel"
"#,
    );
    let proxy = Proxy::start(&["--config", config.to_str().unwrap()]);
    let (port, saw, _) = udp_echo(b'a');
    let to = ipv4_request([127, 0, 0, 1], port);
    let udp = Udp::open(&proxy);
    udp.send(&to, b"x");
    udp.hears_nothing();
    let line = udp.close(&proxy);
    assert!(
        line.contains(" udp_dests=0 udp_up=0 udp_down=0 udp_dropped=[upstream:1] "),
        "{line}"
    );
    assert_eq!(saw.try_iter().count(), 0);
    // TCP: the tunnel is down, and nothing goes around it.
    let (_, rep) = proxy.connect(&ipv4_request([127, 0, 0, 1], echo_server()));
    assert_ne!(rep, SUCCEEDED);
    let line = proxy.line_with("result conn=");
    assert!(line.contains(" upstream=tunnel"), "{line}");
}

#[test]
fn a_strategy_for_datagrams_needs_the_relay_and_has_no_plan() {
    let out = run_to_end(&["run", "--strategy", "udp-fake"]);
    assert!(!out.status.success());
    let text = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(text.contains("the UDP relay is off (--udp)"), "{text}");
    let out = run_to_end(&["plan", "--strategy", "udp-fake", SAMPLE_HELLO]);
    let text = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(text.contains("only a TCP connection has a plan"), "{text}");
}

#[test]
fn a_damaged_quic_datagram_does_not_open_the_direct_path() {
    let dir = test_dir("udp-quic-damaged");
    let (port, saw, _) = udp_echo(b'a');
    let to = ipv4_request([127, 0, 0, 1], port);
    let config = udp_tunnel_config(&dir, r#"hostlist = ["site.example"]"#);
    let proxy = Proxy::start(&["--config", config.to_str().unwrap()]);
    let mut damaged = QUIC_SITE[1].to_vec();
    damaged[600] ^= 1;

    // Between the two good ones: only it is lost.
    let udp = Udp::open(&proxy);
    for datagram in [QUIC_SITE[0], &damaged, QUIC_SITE[1], &damaged] {
        udp.send(&to, datagram);
    }
    udp.hears_nothing();
    let line = udp.close(&proxy);
    assert!(
        line.contains(" udp_dests=0 udp_up=0 udp_down=0 udp_dropped=[malformed:1,upstream:3] "),
        "{line}"
    );
    assert_eq!(saw.try_iter().count(), 0);

    // Before them it looks like a later packet of some connection, and
    // passes, but says nothing about the good ones.
    let udp = Udp::open(&proxy);
    for datagram in [&damaged, QUIC_SITE[0], QUIC_SITE[1]] {
        udp.send(&to, datagram);
    }
    assert_eq!(udp.recv().1[1..], damaged);
    udp.hears_nothing();
    let line = udp.close(&proxy);
    assert!(
        line.contains(" udp_up=1 udp_down=1 udp_dropped=[upstream:2] "),
        "{line}"
    );
}

#[test]
fn a_quic_connection_waits_for_its_name() {
    let dir = test_dir("udp-quic-waits");
    let (port, saw, _) = udp_echo(b'a');
    let to = ipv4_request([127, 0, 0, 1], port);
    let config = udp_tunnel_config(&dir, r#"hostlist = ["far.example"]"#);
    let proxy = Proxy::start(&["--config", config.to_str().unwrap()]);
    let udp = Udp::open(&proxy);
    udp.send(&to, QUIC_SITE[0]);
    udp.hears_nothing();
    assert_eq!(saw.try_iter().count(), 0, "sent without its name");
    // The name is complete, and nobody's: both go out, in order.
    udp.send(&to, QUIC_SITE[1]);
    for sent in QUIC_SITE {
        assert_eq!(udp.recv().1[1..], *sent);
    }
    // Decided once: one of them alone does not wait again.
    udp.send(&to, QUIC_SITE[1]);
    assert_eq!(udp.recv().1[1..], *QUIC_SITE[1]);
    let line = udp.close(&proxy);
    assert!(
        line.contains(" udp_dests=1 udp_up=3 udp_down=3 up="),
        "{line}"
    );

    // One that never gets complete goes nowhere, and is told.
    let udp = Udp::open(&proxy);
    udp.send(&to, QUIC_SITE[0]);
    udp.send(&to, b"plain");
    assert_eq!(udp.recv().1, b"aplain");
    let line = udp.close(&proxy);
    assert!(
        line.contains(" udp_up=1 udp_down=1 udp_dropped=[queue:1] "),
        "{line}"
    );
}

#[test]
fn quic_is_not_looked_into_without_a_tunnel_by_name() {
    let (port, _saw, _) = udp_echo(b'a');
    let to = ipv4_request([127, 0, 0, 1], port);
    let proxy = Proxy::start(&UDP_ON);
    let udp = Udp::open(&proxy);
    udp.send(&to, QUIC_SITE[0]);
    assert_eq!(udp.recv().1[1..], *QUIC_SITE[0]);
    udp.close(&proxy);
}
