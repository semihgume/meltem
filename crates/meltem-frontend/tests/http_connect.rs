//! HTTP CONNECT handshake and protocol detection over in-memory streams.

use core::net::SocketAddr;
use std::time::Duration;

use meltem_frontend::http_connect::{self, parse_authority};
use meltem_frontend::{
    Accepted, Address, Command, HandshakeError, Protocol, Reply, Request, Target, accept, reply,
};
use meltem_proto::http;
use proptest::prelude::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

const T: Duration = Duration::from_secs(5);
const ALL: &[Protocol] = &Protocol::ALL;
const CURL: &[u8] = b"CONNECT blocked.example:443 HTTP/1.1\r\nHost: blocked.example:443\r\nUser-Agent: curl/8.24.0\r\nProxy-Connection: Keep-Alive\r\n\r\n";

/// Write `input` (then close the client side if `close`), run the HTTP
/// handshake, and return its result and every byte the server wrote.
async fn run(input: &[u8], close: bool) -> (Result<Accepted, HandshakeError>, Vec<u8>) {
    let (mut client, mut server) = duplex(64 * 1024);
    client.write_all(input).await.unwrap();
    if close {
        client.shutdown().await.unwrap();
    }
    let res = http_connect::accept(&mut server, T).await;
    drop(server);
    let mut out = Vec::new();
    client.read_to_end(&mut out).await.unwrap();
    (res, out)
}

fn domain(name: &str, port: u16) -> Target {
    Target {
        address: Address::Domain(name.into()),
        port,
    }
}

fn status(out: &[u8]) -> String {
    let line = out.split(|&b| b == b'\r').next().unwrap_or_default();
    String::from_utf8_lossy(line).into_owned()
}

#[tokio::test]
async fn curl_request_in_pieces() {
    let (mut client, mut server) = duplex(4096);
    let task = tokio::spawn(async move {
        http_connect::accept(&mut server, T)
            .await
            .map(|a| (a, server))
    });
    for piece in CURL.chunks(7) {
        client.write_all(piece).await.unwrap();
        tokio::task::yield_now().await;
    }
    let (acc, mut server) = task.await.unwrap().unwrap();
    assert_eq!(
        acc,
        Accepted {
            command: Command::Connect,
            target: domain("blocked.example", 443),
            early_data: vec![]
        }
    );
    // The caller replies after connecting; HTTP does not report `bound`.
    let bound: SocketAddr = "1.2.3.4:5000".parse().unwrap();
    reply(&mut server, Protocol::HttpConnect, Reply::Succeeded, bound)
        .await
        .unwrap();
    drop(server);
    let mut out = Vec::new();
    client.read_to_end(&mut out).await.unwrap();
    assert_eq!(out, b"HTTP/1.1 200 Connection established\r\n\r\n");
}

#[tokio::test]
async fn bytes_after_the_head_are_early_data() {
    let mut input = CURL.to_vec();
    input.extend_from_slice(&[0x16, 0x03, 0x01]);
    let (res, out) = run(&input, false).await;
    assert_eq!(res.unwrap().early_data, [0x16, 0x03, 0x01]);
    assert!(out.is_empty(), "no reply before the caller's");
}

#[tokio::test]
async fn address_targets_and_http10() {
    let cases: [(&[u8], Target); 3] = [
        (
            b"CONNECT 192.0.2.7:8443 HTTP/1.0\r\n\r\n",
            Target {
                address: Address::V4("192.0.2.7".parse().unwrap()),
                port: 8443,
            },
        ),
        (
            b"CONNECT [2001:db8::1]:443 HTTP/1.1\r\nHost: [2001:db8::1]:443\r\n\r\n",
            Target {
                address: Address::V6("2001:db8::1".parse().unwrap()),
                port: 443,
            },
        ),
        (
            b"CONNECT www.example.org:1 HTTP/1.1\r\n\r\n",
            domain("www.example.org", 1),
        ),
    ];
    for (input, want) in cases {
        let (res, _) = run(input, false).await;
        assert_eq!(
            res.unwrap().target,
            want,
            "{}",
            String::from_utf8_lossy(input)
        );
    }
}

#[tokio::test]
async fn other_methods_get_501() {
    let (res, out) = run(
        b"GET http://blocked.example/ HTTP/1.1\r\nHost: blocked.example\r\n\r\n",
        false,
    )
    .await;
    assert!(
        matches!(&res, Err(HandshakeError::UnsupportedMethod(m)) if m == "GET"),
        "{res:?}"
    );
    assert_eq!(status(&out), "HTTP/1.1 501 Not Implemented");
}

#[tokio::test]
async fn malformed_requests_get_400() {
    for input in [
        &b"CONNECT blocked.example:443 HTTP/2.0\r\n\r\n"[..],
        b"CONNECT blocked.example:443 HTTP/1.1\nHost: x\n\n",
        b"Hello there\r\n\r\n",
    ] {
        let (res, out) = run(input, false).await;
        assert!(
            matches!(
                res,
                Err(HandshakeError::Http(
                    http::Error::Malformed(_) | http::Error::NotHttp
                ))
            ),
            "{res:?}"
        );
        assert_eq!(status(&out), "HTTP/1.1 400 Bad Request");
    }
}

#[tokio::test]
async fn bad_targets_get_400() {
    for target in [
        "blocked.example",
        "blocked.example:",
        "blocked.example:0",
        "blocked.example:65536",
        "blocked.example:44a",
        "user@blocked.example:443",
        "http://blocked.example:443",
        "2001:db8::1:443",
        "[2001:db8::1:443",
        "[2001:db8::1]443",
        "[not-v6]:443",
        ":443",
    ] {
        let input = format!("CONNECT {target} HTTP/1.1\r\n\r\n");
        let (res, out) = run(input.as_bytes(), false).await;
        assert!(
            matches!(res, Err(HandshakeError::BadTarget(_))),
            "{target}: {res:?}"
        );
        assert_eq!(status(&out), "HTTP/1.1 400 Bad Request", "{target}");
    }
}

#[tokio::test]
async fn a_head_without_end_gets_431() {
    let mut input = b"CONNECT blocked.example:443 HTTP/1.1\r\n".to_vec();
    while input.len() <= http::MAX_HEAD {
        input.extend_from_slice(b"X-Pad: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n");
    }
    let (res, out) = run(&input, false).await;
    assert!(
        matches!(res, Err(HandshakeError::Http(http::Error::TooLarge))),
        "{res:?}"
    );
    assert_eq!(status(&out), "HTTP/1.1 431 Request Header Fields Too Large");
}

#[tokio::test]
async fn closing_mid_head_is_closed() {
    let (res, out) = run(&CURL[..30], true).await;
    assert!(matches!(res, Err(HandshakeError::Closed)), "{res:?}");
    assert!(out.is_empty());
}

#[tokio::test]
async fn failure_replies() {
    let unspecified: SocketAddr = "0.0.0.0:0".parse().unwrap();
    let cases = [
        (Reply::NotAllowed, "HTTP/1.1 403 Forbidden"),
        (Reply::HostUnreachable, "HTTP/1.1 502 Bad Gateway"),
        (Reply::ConnectionRefused, "HTTP/1.1 502 Bad Gateway"),
        (Reply::GeneralFailure, "HTTP/1.1 502 Bad Gateway"),
    ];
    for (rep, want) in cases {
        let (mut client, mut server) = duplex(4096);
        reply(&mut server, Protocol::HttpConnect, rep, unspecified)
            .await
            .unwrap();
        drop(server);
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        assert_eq!(status(&out), want, "{rep:?}");
        assert!(out.ends_with(b"Connection: close\r\n\r\n"), "{rep:?}");
    }
}

// ---- protocol detection ----

async fn detect(input: &[u8], enabled: &[Protocol]) -> Result<Request, HandshakeError> {
    let (mut client, mut server) = duplex(4096);
    client.write_all(input).await.unwrap();
    let res = accept(&mut server, T, enabled, false).await;
    drop(client);
    res
}

#[tokio::test]
async fn the_first_byte_picks_the_protocol() {
    let mut socks = vec![5, 1, 0, 5, 1, 0, 3, 15];
    socks.extend_from_slice(b"blocked.example");
    socks.extend_from_slice(&443u16.to_be_bytes());
    let r = detect(&socks, ALL).await.unwrap();
    assert_eq!(r.protocol, Protocol::Socks5);
    assert_eq!(r.target, domain("blocked.example", 443));

    let r = detect(CURL, ALL).await.unwrap();
    assert_eq!(r.protocol, Protocol::HttpConnect);
    assert_eq!(r.target, domain("blocked.example", 443));

    for first in [0x16u8, b'c', 0x04, 0] {
        assert!(
            matches!(detect(&[first, 1, 2], ALL).await, Err(HandshakeError::UnknownProtocol(b)) if b == first),
            "{first:#x}"
        );
    }
}

#[tokio::test]
async fn a_disabled_protocol_is_refused() {
    let only_socks = [Protocol::Socks5];
    assert!(matches!(
        detect(CURL, &only_socks).await,
        Err(HandshakeError::ProtocolDisabled(Protocol::HttpConnect))
    ));
    let only_http = [Protocol::HttpConnect];
    assert!(matches!(
        detect(&[5, 1, 0], &only_http).await,
        Err(HandshakeError::ProtocolDisabled(Protocol::Socks5))
    ));
}

#[tokio::test(start_paused = true)]
async fn a_silent_client_times_out() {
    let (_client, mut server) = duplex(4096);
    let res = accept(&mut server, Duration::from_secs(10), ALL, false).await;
    assert!(matches!(res, Err(HandshakeError::Timeout(_))), "{res:?}");
}

#[test]
fn a_name_that_only_a_resolver_reads_as_an_address_is_refused() {
    for name in ["127.1", "2130706433", "0x7f000001", "10.0.0.256"] {
        assert!(parse_authority(format!("{name}:443").as_bytes()).is_err());
    }
}

#[test]
fn protocol_names() {
    for p in Protocol::ALL {
        assert_eq!(Protocol::from_name(p.name()), Some(p));
    }
    assert_eq!(Protocol::from_name("http"), None);
}

proptest! {
    #[test]
    fn authority_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
        let _ = parse_authority(&bytes);
    }

    #[test]
    fn domain_targets_round_trip(
        name in "[a-z0-9][a-z0-9.-]{0,40}",
        port in 1u16..,
    ) {
        let t = parse_authority(format!("{name}:{port}").as_bytes());
        // `127.1` is an address to a system resolver only.
        let numbered = name.rsplit('.').next().is_some_and(|last| {
            last.parse::<u128>().is_ok()
                || last.strip_prefix("0x").is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
        });
        if numbered && name.parse::<std::net::Ipv4Addr>().is_err() {
            prop_assert!(t.is_err(), "{:?}", t);
            return Ok(());
        }
        let t = t.unwrap();
        prop_assert_eq!(t.port, port);
        match t.address {
            Address::Domain(d) => prop_assert_eq!(d, name),
            Address::V4(ip) => prop_assert_eq!(ip.to_string(), name),
            Address::V6(_) => prop_assert!(false, "v6 from {}", name),
        }
    }
}
