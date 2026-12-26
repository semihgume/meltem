//! What a client reads of an HTTP response: no input may panic; the end of
//! the header is where the first empty line is, whatever follows it; a
//! length covers the header; a body put together from chunks is shorter
//! than they are, and what follows its end changes nothing.
#![no_main]

use libfuzzer_sys::fuzz_target;
use meltem_proto::http_response::{dechunk, expected_len, fields, has, head_len, status};

fuzz_target!(|data: &[u8]| {
    if let Some(code) = status(data) {
        assert!(code <= 999);
    }
    let longer = [data, b"\r\n\r\n"].concat();
    if let Some(body) = dechunk(data) {
        assert!(body.len() < data.len());
        assert_eq!(dechunk(&longer), Some(body));
    }
    let Some(end) = head_len(data) else {
        assert_eq!(expected_len(data), None);
        assert!(!has(data, "content-type", ""));
        return;
    };
    assert!(data[..end].ends_with(b"\r\n\r\n"));
    assert_eq!(head_len(&data[..end - 1]), None);
    assert_eq!(head_len(&longer), Some(end));
    assert_eq!(expected_len(&longer), expected_len(data));
    if let Some(len) = expected_len(data) {
        assert!(len >= end as u64);
    }
    let header = String::from_utf8_lossy(&data[..end]);
    for name in ["content-type", "content-length", "transfer-encoding"] {
        let mut n = 0;
        for value in fields(&header, name) {
            assert_eq!(value, value.trim());
            n += 1;
        }
        assert_eq!(has(data, name, ""), n > 0);
    }
    let _ = dechunk(&data[end..]);
});
