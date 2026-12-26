//! HTTP request-head parser and markers: no input may panic, and every result
//! must satisfy the documented invariants.
#![no_main]

use libfuzzer_sys::fuzz_target;
use meltem_proto::http::{self, Error, Request};
use meltem_proto::marker;

fuzz_target!(|data: &[u8]| {
    match http::parse_request(data) {
        Ok(req) => {
            check_request(data, &req);
            check_prefixes(data, &req);
        }
        Err(Error::Incomplete) => {}
        Err(_) => check_error_is_final(data),
    }
});

fn check_request(data: &[u8], req: &Request) {
    assert_eq!(req.method.start, 0);
    assert!(!req.method.is_empty() && !req.target.is_empty() && !req.version.is_empty());
    assert!(req.method.end < req.target.start);
    assert!(req.target.end < req.version.start);
    assert!(req.version.end < req.head_len);
    assert!(req.head_len <= data.len());
    assert!(req.head_len <= http::MAX_HEAD);

    if let Some(host) = &req.host {
        assert!(host.field.start > req.version.end);
        assert!(!host.field.is_empty());
        assert_eq!(host.field.end, host.colon);
        assert!(host.colon < host.value.start);
        assert!(host.value.start <= host.value.end);
        assert!(host.value.end < req.head_len);
        assert!(host.value.start <= host.name.start && host.name.end <= host.value.end);
        assert!(host.name.start <= host.name.end);
        assert_eq!(data[host.colon], b':');
        if host.value.is_empty() {
            assert!(host.name.is_empty());
        }
    }

    let markers = marker::from_http_request(data, req);
    assert_eq!(markers.method, Some(0));
    assert_eq!(markers.sniext, None);
    for m in marker::Marker::ALL {
        if let Some(at) = markers.get(m) {
            assert!(at <= req.head_len, "{m} = {at}, head {}", req.head_len);
        }
    }
}

/// Bytes after the head do not matter, and every shorter prefix is incomplete.
fn check_prefixes(data: &[u8], req: &Request) {
    assert_eq!(http::parse_request(&data[..req.head_len]).as_ref(), Ok(req));
    assert_eq!(
        http::parse_request(&data[..req.head_len - 1]),
        Err(Error::Incomplete)
    );
}

/// An error other than `Incomplete` stays an error whatever follows.
fn check_error_is_final(data: &[u8]) {
    let mut longer = data.to_vec();
    for byte in [0u8, b'\r', b'\n', b'a'] {
        longer.truncate(data.len());
        longer.push(byte);
        match http::parse_request(&longer) {
            Ok(_) | Err(Error::Incomplete) => panic!("error became non-error with byte {byte}"),
            Err(_) => {}
        }
    }
}
