//! TLS ClientHello parser and markers: no input may panic, and every result
//! must satisfy the documented invariants.
#![no_main]

use libfuzzer_sys::fuzz_target;
use meltem_proto::marker::{self, Marker};
use meltem_proto::tls::{self, ClientHello, Error, RECORD_HEADER_LEN};

fuzz_target!(|data: &[u8]| {
    match tls::parse_client_hello(data) {
        Ok(hello) => {
            check_hello(data, &hello);
            check_prefixes(data, &hello);
        }
        Err(Error::Incomplete { needed }) => {
            assert!(needed > data.len(), "needed {needed} <= len {}", data.len());
        }
        Err(Error::NotTls | Error::NotClientHello | Error::Malformed(_)) => {}
    }
});

fn check_hello(data: &[u8], hello: &ClientHello) {
    // Records: contiguous from offset 0, each with a payload, inside data.
    assert!(!hello.records.is_empty());
    let mut start = 0;
    for record in &hello.records {
        assert_eq!(record.start, start);
        assert!(record.end > record.start + RECORD_HEADER_LEN);
        assert!(record.end <= data.len());
        start = record.end;
    }

    let end = hello.end();
    assert!(end <= data.len());
    assert_eq!(hello.stream_offset(hello.message_len), Some(end));
    assert_eq!(hello.stream_offset(hello.message_len + 1), None);

    if let Some(sni) = &hello.sni {
        assert!(sni.host.end <= hello.message_len);
        assert_eq!(sni.name.len(), sni.host.len());
        for (i, &byte) in sni.name.iter().enumerate() {
            let at = hello.stream_offset(sni.host.start + i).unwrap();
            assert_eq!(data[at], byte);
        }
    }

    let markers = marker::from_client_hello(hello);
    for m in Marker::ALL {
        let Some(at) = markers.get(m) else { continue };
        match m {
            // One past a last byte: at most the end of the hello.
            Marker::EndHost | Marker::EndSld => assert!(at <= end, "{m} = {at}, end {end}"),
            _ => assert!(at < end, "{m} = {at}, end {end}"),
        }
    }
    assert_eq!(markers.method, None);
    if hello.sni.is_none() {
        assert_eq!(markers, marker::Markers::default());
    }
}

/// Bytes after the last record do not matter, and the buffer one byte short
/// of it is a prefix of a valid hello: it must ask for at most that much.
fn check_prefixes(data: &[u8], hello: &ClientHello) {
    let total = hello.records.last().map_or(0, |r| r.end);
    assert_eq!(tls::parse_client_hello(&data[..total]).as_ref(), Ok(hello));
    match tls::parse_client_hello(&data[..total - 1]) {
        Err(Error::Incomplete { needed }) => assert!(needed <= total, "needed {needed} > {total}"),
        other => panic!("prefix of a valid hello parsed as {other:?}"),
    }
}
