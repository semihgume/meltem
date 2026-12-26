//! HTTP request-head parser and markers: exact values, error table, prefix
//! and trailing-byte properties, seed files and property tests.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use meltem_proto::http::{Error, MAX_HEAD, MAX_HEADERS, Request, parse_request};
use meltem_proto::marker::from_http_request;
use proptest::collection::vec;
use proptest::prelude::*;

fn text(buf: &[u8], r: &core::ops::Range<usize>) -> String {
    String::from_utf8_lossy(&buf[r.clone()]).into_owned()
}

fn parse(s: &str) -> Request {
    parse_request(s.as_bytes()).unwrap()
}

/// Every strict prefix is incomplete; trailing bytes change nothing.
fn check_prefix_properties(buf: &[u8]) {
    let req = parse_request(buf).unwrap();
    for k in 0..req.head_len {
        assert_eq!(
            parse_request(&buf[..k]),
            Err(Error::Incomplete),
            "prefix {k} of {:?}",
            String::from_utf8_lossy(buf)
        );
    }
    assert_eq!(parse_request(&buf[..req.head_len]), Ok(req.clone()));
    for tail in [&b"\r\n\r\n"[..], b"GET / HTTP/1.1\r\n\r\n", b"\x00\xff:"] {
        let mut longer = buf.to_vec();
        longer.extend_from_slice(tail);
        assert_eq!(parse_request(&longer), Ok(req.clone()));
    }
}

#[test]
fn exact_ranges() {
    let s = "GET / HTTP/1.1\r\nHost: blocked.example\r\n\r\n";
    let req = parse(s);
    assert_eq!(req.method, 0..3);
    assert_eq!(req.target, 4..5);
    assert_eq!(req.version, 6..14);
    let host = req.host.clone().unwrap();
    assert_eq!(host.field, 16..20);
    assert_eq!(host.colon, 20);
    assert_eq!(host.value, 22..37);
    assert_eq!(host.name, 22..37);
    assert_eq!(req.head_len, s.len());
    assert_eq!(req.host_name(s.as_bytes()), Some(&b"blocked.example"[..]));
}

#[test]
fn valid_table() {
    // (request, field, value, name)
    let cases: &[(&str, &str, &str, &str)] = &[
        (
            "GET / HTTP/1.1\r\nhost: a.example\r\n\r\n",
            "host",
            "a.example",
            "a.example",
        ),
        (
            "GET / HTTP/1.1\r\nHOST: a.example\r\n\r\n",
            "HOST",
            "a.example",
            "a.example",
        ),
        (
            "GET / HTTP/1.1\r\nHost:a.example\r\n\r\n",
            "Host",
            "a.example",
            "a.example",
        ),
        (
            "GET / HTTP/1.1\r\nHost: \t  a.example \t \r\n\r\n",
            "Host",
            "a.example",
            "a.example",
        ),
        (
            "GET / HTTP/1.1\r\nHost: www.example.com:8080\r\n\r\n",
            "Host",
            "www.example.com:8080",
            "www.example.com",
        ),
        (
            "GET / HTTP/1.1\r\nHost: [2001:db8::1]:443\r\n\r\n",
            "Host",
            "[2001:db8::1]:443",
            "[2001:db8::1]",
        ),
        (
            "GET / HTTP/1.1\r\nHost: [::1]\r\n\r\n",
            "Host",
            "[::1]",
            "[::1]",
        ),
        (
            "CONNECT blocked.example:443 HTTP/1.1\r\nHost: blocked.example:443\r\n\r\n",
            "Host",
            "blocked.example:443",
            "blocked.example",
        ),
        (
            "GET / HTTP/1.1\r\nAccept: */*\r\nX-A:  b\u{e9} c\r\nHost: a.example\r\n\r\n",
            "Host",
            "a.example",
            "a.example",
        ),
        ("GET / HTTP/1.1\r\nHost:\r\n\r\n", "Host", "", ""),
        ("GET / HTTP/1.1\r\nHost:  \t \r\n\r\n", "Host", "", ""),
        (
            "GET / HTTP/1.1\r\nHost: a.example:1\r\n\r\n",
            "Host",
            "a.example:1",
            "a.example",
        ),
    ];
    for (s, field, value, name) in cases {
        let buf = s.as_bytes();
        let req = parse_request(buf).unwrap_or_else(|e| panic!("{s:?}: {e}"));
        let host = req.host.clone().unwrap();
        assert_eq!(text(buf, &host.field), *field, "{s:?}");
        assert_eq!(buf[host.colon], b':', "{s:?}");
        assert_eq!(host.field.end, host.colon, "{s:?}");
        assert_eq!(text(buf, &host.value), *value, "{s:?}");
        assert_eq!(text(buf, &host.name), *name, "{s:?}");
        assert_eq!(req.head_len, buf.len(), "{s:?}");
        if value.is_empty() {
            assert_eq!(host.value.start, host.value.end);
            assert_eq!(host.name, host.value.start..host.value.start);
            assert_eq!(req.host_name(buf), None);
        }
        check_prefix_properties(buf);
    }
}

#[test]
fn authority_form_target_and_no_host() {
    let s = "CONNECT blocked.example:443 HTTP/1.1\r\nHost: blocked.example:443\r\n\r\n";
    let req = parse(s);
    assert_eq!(text(s.as_bytes(), &req.method), "CONNECT");
    assert_eq!(text(s.as_bytes(), &req.target), "blocked.example:443");
    let s = "GET / HTTP/1.0\r\n\r\n";
    let req = parse(s);
    assert_eq!(req.host, None);
    assert_eq!(req.host_name(s.as_bytes()), None);
    assert_eq!(text(s.as_bytes(), &req.version), "HTTP/1.0");
    assert_eq!(req.head_len, s.len());
    check_prefix_properties(s.as_bytes());
}

#[test]
fn pipelined_bytes_stop_at_first_blank_line() {
    let s = "GET / HTTP/1.1\r\nHost: a.example\r\n\r\nGET /2 HTTP/1.1\r\nHost: b.example\r\n\r\n";
    let req = parse(s);
    assert_eq!(req.head_len, 35);
    assert_eq!(req.host_name(s.as_bytes()), Some(&b"a.example"[..]));
    check_prefix_properties(&s.as_bytes()[..35]);
}

fn request_with_headers(n: usize) -> String {
    let mut s = String::from("GET / HTTP/1.1\r\n");
    for i in 0..n {
        s.push_str(&format!("X-{i}: v\r\n"));
    }
    s.push_str("\r\n");
    s
}

#[test]
fn max_headers_is_accepted_one_more_is_too_large() {
    let s = request_with_headers(MAX_HEADERS);
    assert!(s.len() < MAX_HEAD);
    assert_eq!(parse(&s).head_len, s.len());
    let s = request_with_headers(MAX_HEADERS + 1);
    assert_eq!(parse_request(s.as_bytes()), Err(Error::TooLarge));
}

#[test]
fn head_of_exactly_max_head_is_valid_and_longer_is_too_large() {
    let prefix = "GET / HTTP/1.1\r\nX: ";
    let fill = MAX_HEAD - prefix.len() - 4;
    let exact = format!("{prefix}{}\r\n\r\n", "a".repeat(fill));
    assert_eq!(exact.len(), MAX_HEAD);
    assert_eq!(parse(&exact).head_len, MAX_HEAD);
    let over = format!("{prefix}{}\r\n\r\n", "a".repeat(fill + 1));
    assert_eq!(parse_request(over.as_bytes()), Err(Error::TooLarge));
    // No end of head at all, buffer reaches the limit.
    let endless = format!("{prefix}{}", "a".repeat(MAX_HEAD));
    assert_eq!(parse_request(endless.as_bytes()), Err(Error::TooLarge));
    assert_eq!(
        parse_request(&endless.as_bytes()[..MAX_HEAD - 1]),
        Err(Error::Incomplete)
    );
}

#[test]
fn error_table() {
    use Error::*;
    let cases: &[(&[u8], Error)] = &[
        (b"", Incomplete),
        (b"GET", Incomplete),
        (b"GET ", Incomplete),
        (b"GET /", Incomplete),
        (b"GET / HTTP/1.", Incomplete),
        (b"GET / HTTP/1.1\r", Incomplete),
        (b"GET / HTTP/1.1\r\n", Incomplete),
        (b"GET / HTTP/1.1\r\nHost: a\r\n\r", Incomplete),
        (b"\x16\x03\x01\x00\x05", NotHttp),
        (b"\x16", NotHttp),
        (b"get / HTTP/1.1\r\n\r\n", NotHttp),
        (b"G3T / HTTP/1.1\r\n\r\n", NotHttp),
        (b"GET  / HTTP/1.1\r\n\r\n", Malformed("request target")),
        (b"GET/ HTTP/1.1\r\n\r\n", NotHttp),
        (b" GET / HTTP/1.1\r\n\r\n", NotHttp),
        (b"\r\nGET / HTTP/1.1\r\n\r\n", NotHttp),
        (b"ABCDEFGHIJKLMNOPQRSTU / HTTP/1.1\r\n\r\n", NotHttp),
        (b"GET /a\x7fb HTTP/1.1\r\n\r\n", Malformed("request target")),
        (b"GET /a\tb HTTP/1.1\r\n\r\n", Malformed("request target")),
        (b"GET / HTTP/2.0\r\n\r\n", Malformed("version")),
        (b"GET / HTTP/1.2\r\n\r\n", Malformed("version")),
        (b"GET / http/1.1\r\n\r\n", Malformed("version")),
        (b"GET / HTTP/1.11\r\n\r\n", Malformed("version")),
        (b"GET / HTTP/1.1\n\r\n", Malformed("line ending")),
        (b"GET / HTTP/1.1\r\nHost: a\n\r\n", Malformed("line ending")),
        (
            b"GET / HTTP/1.1\r\nHost: a\rx\r\n",
            Malformed("line ending"),
        ),
        (b"GET / HTTP/1.1\r\n\n", Malformed("line ending")),
        (
            b"GET / HTTP/1.1\r\nHost: a\r\n\rx",
            Malformed("line ending"),
        ),
        (
            b"GET / HTTP/1.1\r\n X: y\r\n\r\n",
            Malformed("obsolete line folding"),
        ),
        (
            b"GET / HTTP/1.1\r\nX: y\r\n\tz\r\n\r\n",
            Malformed("obsolete line folding"),
        ),
        (
            b"GET / HTTP/1.1\r\nHost : x\r\n\r\n",
            Malformed("header name"),
        ),
        (b"GET / HTTP/1.1\r\n: x\r\n\r\n", Malformed("header name")),
        (
            b"GET / HTTP/1.1\r\nNoColon\r\n\r\n",
            Malformed("header name"),
        ),
        (
            b"GET / HTTP/1.1\r\nA B: x\r\n\r\n",
            Malformed("header name"),
        ),
        (
            b"GET / HTTP/1.1\r\nX: a\x00b\r\n\r\n",
            Malformed("header value"),
        ),
        (
            b"GET / HTTP/1.1\r\nX: a\x7f\r\n\r\n",
            Malformed("header value"),
        ),
        (
            b"GET / HTTP/1.1\r\nHost: a\r\nhost: b\r\n\r\n",
            Malformed("duplicate Host"),
        ),
        (b"GET / HTTP/1.1\r\nHost: x:abc\r\n\r\n", Malformed("Host")),
        (b"GET / HTTP/1.1\r\nHost: x:\r\n\r\n", Malformed("Host")),
        (
            b"GET / HTTP/1.1\r\nHost: x:123456\r\n\r\n",
            Malformed("Host"),
        ),
        (b"GET / HTTP/1.1\r\nHost: [::1\r\n\r\n", Malformed("Host")),
        (b"GET / HTTP/1.1\r\nHost: [::1]x\r\n\r\n", Malformed("Host")),
        (b"GET / HTTP/1.1\r\nHost: [::1]:\r\n\r\n", Malformed("Host")),
        (b"GET / HTTP/1.1\r\nHost: :80\r\n\r\n", Malformed("Host")),
        (
            b"GET / HTTP/1.1\r\nHost: a:80:81\r\n\r\n",
            Malformed("Host"),
        ),
    ];
    for (input, expected) in cases {
        assert_eq!(
            parse_request(input),
            Err(*expected),
            "{:?}",
            String::from_utf8_lossy(input)
        );
    }
}

#[test]
fn target_length_limit() {
    let ok = format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(8191));
    assert!(parse_request(ok.as_bytes()).is_ok());
    let long = format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(8192));
    assert_eq!(
        parse_request(long.as_bytes()),
        Err(Error::Malformed("request target"))
    );
}

#[test]
fn errors_are_final_for_longer_buffers() {
    let bad: &[&[u8]] = &[
        b"\x16\x03\x01",
        b"get /",
        b"GET / HTTP/2.0\r\n",
        b"GET / HTTP/1.1\nHost",
        b"GET / HTTP/1.1\r\nHost : x\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nHost:",
        b"GET / HTTP/1.1\r\nHost: x:abc\r\n",
    ];
    for input in bad {
        assert!(
            !matches!(parse_request(input), Ok(_) | Err(Error::Incomplete)),
            "{input:?}"
        );
        for extra in 0..=255u8 {
            let mut longer = input.to_vec();
            longer.push(extra);
            assert!(
                !matches!(parse_request(&longer), Ok(_) | Err(Error::Incomplete)),
                "{longer:?}"
            );
        }
    }
}

#[test]
fn seed_files_parse() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/http-request");
    let mut count = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "txt") {
            continue;
        }
        let buf = std::fs::read(&path).unwrap();
        let req = parse_request(&buf).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert_eq!(req.method.start, 0);
        let markers = from_http_request(&buf, &req);
        assert_eq!(markers.method, Some(0));
        for k in 0..req.head_len {
            assert_eq!(parse_request(&buf[..k]), Err(Error::Incomplete));
        }
        count += 1;
    }
    assert!(count >= 4, "only {count} seed files");
}

fn config() -> ProptestConfig {
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(64);
    ProptestConfig {
        cases,
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn generated_requests_round_trip(
        method in "[A-Z]{1,8}",
        path in "/[a-z0-9/._-]{0,20}",
        headers in vec(
            (
                "[A-Za-z0-9!#$%&'*+.^_`|~-]{1,10}"
                    .prop_filter("not host", |n| !n.eq_ignore_ascii_case("host")),
                "([!-~]([ -~]{0,18}[!-~])?)?",
            ),
            0..6,
        ),
        host in proptest::option::of((
            vec("[a-z0-9]{1,8}", 1..5),
            proptest::option::of(any::<u16>()),
        )),
        at in 0usize..8,
        tail in vec(any::<u8>(), 0..16),
    ) {
        let mut req = format!("{method} {path} HTTP/1.1\r\n").into_bytes();
        let at = at % (headers.len() + 1);
        let mut expected_name = None;
        let mut expected_value = None;
        for i in 0..=headers.len() {
            if i == at && let Some((labels, port)) = &host {
                req.extend_from_slice(b"Host: ");
                let start = req.len();
                let name = labels.join(".");
                req.extend_from_slice(name.as_bytes());
                let name_range = start..req.len();
                if let Some(port) = port {
                    req.extend_from_slice(format!(":{port}").as_bytes());
                }
                expected_value = Some(start..req.len());
                expected_name = Some(name_range);
                req.extend_from_slice(b"\r\n");
            }
            if let Some((name, value)) = headers.get(i) {
                req.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
            }
        }
        req.extend_from_slice(b"\r\n");
        let head_len = req.len();

        let parsed = parse_request(&req).unwrap();
        prop_assert_eq!(parsed.head_len, head_len);
        prop_assert_eq!(parsed.method.clone(), 0..method.len());
        match (&parsed.host, expected_name, expected_value) {
            (Some(h), Some(n), Some(v)) => {
                prop_assert_eq!(h.name.clone(), n);
                prop_assert_eq!(h.value.clone(), v);
                prop_assert_eq!(&req[h.field.clone()], b"Host");
            }
            (None, None, None) => {}
            other => prop_assert!(false, "host mismatch: {:?}", other),
        }

        let step = head_len / 12 + 1;
        for k in (0..head_len).step_by(step).chain([head_len - 1]) {
            prop_assert_eq!(parse_request(&req[..k]), Err(Error::Incomplete));
        }
        req.extend_from_slice(&tail);
        prop_assert_eq!(parse_request(&req).map(|r| r.head_len), Ok(head_len));
    }

    #[test]
    fn arbitrary_bytes_never_panic(data in vec(any::<u8>(), 0..300)) {
        let result = parse_request(&data);
        if let Ok(req) = result {
            prop_assert!(req.head_len <= data.len());
            let _ = from_http_request(&data, &req);
        }
    }

    #[test]
    fn mutated_requests_never_panic_and_errors_are_final(
        pos in 0usize..60,
        byte in any::<u8>(),
        extra in any::<u8>(),
    ) {
        let mut buf = b"GET /x HTTP/1.1\r\nHost: www.example.com:80\r\nA: b\r\n\r\n".to_vec();
        let at = pos % buf.len();
        buf[at] = byte;
        if let Err(e) = parse_request(&buf)
            && e != Error::Incomplete
        {
            buf.push(extra);
            let longer = parse_request(&buf);
            prop_assert!(matches!(longer, Err(e2) if e2 != Error::Incomplete));
        }
    }
}
