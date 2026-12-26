//! ClientHello parser and markers over the samples in
//! `testdata/client-hello`, as captured and re-framed into several records.
#![allow(clippy::single_range_in_vec_init)]

mod common;

use common::{
    DEFAULT, SAMPLES, SNI, Sample, X25519, check_every_prefix, expected_markers, message_bytes,
    parse_checked, reframe,
};
use meltem_proto::marker::{self, Markers};
use meltem_proto::tls::{Error, parse_client_hello};

fn payload_len(sample: &Sample) -> usize {
    sample.bytes.len() - 5
}

#[test]
fn samples_have_the_recorded_lengths() {
    assert_eq!(DEFAULT.bytes.len(), 1607, "{}", DEFAULT.name);
    assert_eq!(X25519.bytes.len(), 367, "{}", X25519.name);
}

#[test]
fn corpus_exact_values() {
    for sample in SAMPLES {
        let buf = sample.bytes;
        let hello = parse_checked(buf).unwrap();
        assert_eq!(hello.records, vec![0..buf.len()], "{}", sample.name);
        assert_eq!(hello.end(), buf.len());
        assert_eq!(hello.message_len, buf.len() - 5);
        assert_eq!(hello.record_version, 0x0301);

        let sni = hello.sni.as_ref().unwrap();
        assert_eq!(sni.name, SNI);
        assert_eq!(sni.ext, sample.sniext - 5);
        assert_eq!(sni.host, sample.host - 5..sample.host - 5 + SNI.len());

        let m = marker::from_client_hello(&hello);
        let host = sample.host;
        assert_eq!(
            m,
            Markers {
                method: None,
                host: Some(host),
                endhost: Some(host + 15),
                sld: Some(host),
                midsld: Some(host + 3),
                endsld: Some(host + 7),
                sniext: Some(sample.sniext),
            },
            "{}",
            sample.name
        );
        assert_eq!(&buf[host..host + 15], SNI);
    }
}

#[test]
fn corpus_every_prefix_is_incomplete() {
    for sample in SAMPLES {
        check_every_prefix(sample.bytes, sample.bytes.len());
    }
}

#[test]
fn trailing_bytes_do_not_change_the_result() {
    for sample in SAMPLES {
        let expected = parse_client_hello(sample.bytes).unwrap();
        let tails: [&[u8]; 6] = [
            &[20, 3, 3, 0, 1, 1], // change_cipher_spec record
            b"GET / HTTP/1.1\r\n\r\n",
            &[22],
            &[0, 0, 0, 0, 0, 0, 0, 0],
            &[23, 3, 3, 0xff, 0xff],
            sample.bytes,
        ];
        for tail in tails {
            let mut buf = sample.bytes.to_vec();
            buf.extend_from_slice(tail);
            assert_eq!(
                parse_checked(&buf).as_ref(),
                Ok(&expected),
                "{}",
                sample.name
            );
        }
    }
}

#[test]
fn message_may_end_before_its_record_does() {
    for sample in SAMPLES {
        let mut buf = sample.bytes.to_vec();
        // Grow the record by a second (bogus) handshake message.
        buf.extend_from_slice(&[20, 0, 0, 0]);
        let len = u16::try_from(buf.len() - 5).unwrap().to_be_bytes();
        buf[3..5].copy_from_slice(&len);
        let hello = parse_checked(&buf).unwrap();
        assert_eq!(hello.records, vec![0..buf.len()]);
        assert_eq!(hello.message_len, sample.bytes.len() - 5);
        assert_eq!(hello.end(), sample.bytes.len());
        // The whole record must be there, not just the message.
        check_every_prefix(&buf, buf.len());
    }
}

/// Parse a re-framed sample and check records, name, markers and mapping.
fn check_reframed(sample: &Sample, splits: &[usize]) -> Vec<u8> {
    let buf = reframe(sample.bytes, splits);
    let hello = parse_checked(&buf)
        .unwrap_or_else(|e| panic!("{} split at {splits:?}: {e:?}", sample.name));
    assert_eq!(hello.records.len(), splits.len() + 1);
    assert_eq!(hello.records.last().unwrap().end, buf.len());
    assert_eq!(hello.end(), buf.len());
    assert_eq!(hello.message_len, payload_len(sample));
    assert_eq!(message_bytes(&buf, &hello), &sample.bytes[5..]);
    assert_eq!(hello.sni.as_ref().unwrap().name, SNI);
    assert_eq!(
        marker::from_client_hello(&hello),
        expected_markers(sample, splits),
        "{} split at {splits:?}",
        sample.name
    );
    buf
}

#[test]
fn tlsrec_at_host_plus_one() {
    // The first record ends at stream offset 1575, one byte into the name.
    let buf = check_reframed(&DEFAULT, &[1570]);
    let hello = parse_client_hello(&buf).unwrap();
    assert_eq!(hello.records, vec![0..1575, 1575..1612]);
    let m = marker::from_client_hello(&hello);
    assert_eq!(m.host, Some(1574));
    assert_eq!(m.endhost, Some(1594));
    assert_eq!(m.sniext, Some(1565));
    assert_eq!(m.sld, Some(1574));
    assert_eq!(m.midsld, Some(1582));
    assert_eq!(m.endsld, Some(1586));
    assert_eq!(hello.sni.unwrap().name, SNI);
    check_every_prefix(&buf, buf.len());
}

#[test]
fn split_inside_the_extension_header() {
    // sniext is message offset 1560: split after its type, inside its
    // length, and right after the whole 4-byte header.
    for split in [1561, 1562, 1563, 1564] {
        check_reframed(&DEFAULT, &[split]);
    }
    check_reframed(&X25519, &[321, 322]);
}

#[test]
fn split_inside_the_handshake_header() {
    for splits in [
        &[1][..],
        &[2],
        &[3],
        &[4],
        &[1, 2, 3],
        &[1, 2, 3, 4],
        &[2, 3, 300],
    ] {
        let buf = check_reframed(&DEFAULT, splits);
        check_every_prefix(&buf, buf.len());
        check_reframed(&X25519, splits);
    }
}

#[test]
fn every_single_split_point() {
    for sample in SAMPLES {
        for split in 1..payload_len(sample) {
            check_reframed(sample, &[split]);
        }
    }
}

#[test]
fn reframed_prefixes_are_incomplete() {
    let framings: [&[usize]; 4] = [
        &[800],
        &[1569, 1570, 1571],
        &[5, 100, 1000, 1560, 1600],
        &[1601],
    ];
    for splits in framings {
        let buf = reframe(DEFAULT.bytes, splits);
        check_every_prefix(&buf, buf.len());
    }
    let buf = reframe(X25519.bytes, &[1, 2, 3, 4, 200, 361]);
    check_every_prefix(&buf, buf.len());
}

#[test]
fn many_small_records() {
    // Every message byte in its own record.
    let splits: Vec<usize> = (1..payload_len(&X25519)).collect();
    let buf = check_reframed(&X25519, &splits);
    assert_eq!(buf.len(), 362 * 6);
}

#[test]
fn http_is_not_tls() {
    let request = b"GET / HTTP/1.1\r\nHost: blocked.example\r\n\r\n";
    for len in 1..=request.len() {
        assert_eq!(parse_checked(&request[..len]), Err(Error::NotTls));
    }
}

#[test]
fn other_record_types_are_not_tls() {
    assert_eq!(parse_checked(&[21, 3, 3, 0, 2, 2, 40]), Err(Error::NotTls));
    assert_eq!(parse_checked(&[21]), Err(Error::NotTls));
    for content_type in [0, 20, 21, 23, 24, 0x80, 0xff] {
        let mut buf = DEFAULT.bytes.to_vec();
        buf[0] = content_type;
        assert_eq!(parse_checked(&buf), Err(Error::NotTls));
    }
}

#[test]
fn record_version_must_be_3_x() {
    for major in [0, 2, 4, 0xff] {
        let mut buf = DEFAULT.bytes.to_vec();
        buf[1] = major;
        assert_eq!(parse_checked(&buf), Err(Error::NotTls));
        assert_eq!(parse_checked(&buf[..2]), Err(Error::NotTls));
    }
    // Any minor version is accepted and reported.
    let mut buf = DEFAULT.bytes.to_vec();
    buf[2] = 0x7f;
    assert_eq!(parse_checked(&buf).unwrap().record_version, 0x037f);
}

#[test]
fn server_hello_is_not_a_client_hello() {
    for msg_type in [0, 2, 4, 11, 20, 0xff] {
        let mut buf = DEFAULT.bytes.to_vec();
        buf[5] = msg_type;
        assert_eq!(parse_checked(&buf), Err(Error::NotClientHello));
        // Decided as soon as the handshake type byte is there.
        assert_eq!(parse_checked(&buf[..6]), Err(Error::NotClientHello));
    }
}

#[test]
fn foreign_record_between_fragments_is_malformed() {
    let reason = Err(Error::Malformed(
        "a record of another content type interrupts the ClientHello",
    ));
    // Retype the second record.
    let mut buf = reframe(DEFAULT.bytes, &[100]);
    buf[105] = 23;
    assert_eq!(parse_checked(&buf), reason);
    assert_eq!(parse_checked(&buf[..106]), reason);
    // Insert a whole change_cipher_spec record between the fragments.
    let framed = reframe(DEFAULT.bytes, &[100]);
    let mut buf = framed[..105].to_vec();
    buf.extend_from_slice(&[20, 3, 3, 0, 1, 1]);
    buf.extend_from_slice(&framed[105..]);
    assert_eq!(parse_checked(&buf), reason);
}

#[test]
fn continuation_record_version_must_be_3_x() {
    let mut buf = reframe(DEFAULT.bytes, &[100]);
    buf[106] = 2;
    assert_eq!(
        parse_checked(&buf),
        Err(Error::Malformed("record version is not 3.x"))
    );
    // A different minor version is fine.
    let mut buf = reframe(DEFAULT.bytes, &[100]);
    buf[107] = 3;
    assert!(parse_checked(&buf).is_ok());
}

#[test]
fn zero_length_record_is_malformed() {
    let reason = Err(Error::Malformed("zero-length handshake record"));
    assert_eq!(parse_checked(&[22, 3, 1, 0, 0]), reason);
    assert_eq!(parse_checked(&[22, 3, 1, 0, 0, 1, 0, 0, 0]), reason);
    let framed = reframe(DEFAULT.bytes, &[100]);
    let mut buf = framed[..105].to_vec();
    buf.extend_from_slice(&[22, 3, 1, 0, 0]);
    buf.extend_from_slice(&framed[105..]);
    assert_eq!(parse_checked(&buf), reason);
}

#[test]
fn oversized_record_is_malformed() {
    let mut buf = DEFAULT.bytes.to_vec();
    buf[3..5].copy_from_slice(&0x4001u16.to_be_bytes());
    assert_eq!(
        parse_checked(&buf),
        Err(Error::Malformed("record payload longer than 2^14 bytes"))
    );
}

/// A length field of a sample: stream offset and width in bytes.
struct Field {
    name: String,
    at: usize,
    width: usize,
}

fn u16_at(buf: &[u8], at: usize) -> usize {
    usize::from(u16::from_be_bytes([buf[at], buf[at + 1]]))
}

/// Every length field of a single-record sample, found by walking it with
/// plain indexing (independently of the parser).
fn length_fields(single: &[u8]) -> Vec<Field> {
    let field = |name: &str, at, width| Field {
        name: name.to_owned(),
        at,
        width,
    };
    let mut fields = vec![
        field("record length", 3, 2),
        field("handshake length", 6, 3),
    ];
    let mut p = 5 + 4 + 2 + 32; // stream offset of session_id length
    fields.push(field("session_id length", p, 1));
    p += 1 + usize::from(single[p]);
    fields.push(field("cipher_suites length", p, 2));
    p += 2 + u16_at(single, p);
    fields.push(field("compression_methods length", p, 1));
    p += 1 + usize::from(single[p]);
    fields.push(field("extensions length", p, 2));
    let end = p + 2 + u16_at(single, p);
    assert_eq!(end, single.len());
    p += 2;
    while p < end {
        let ext_type = u16_at(single, p);
        fields.push(field(&format!("extension {ext_type} length"), p + 2, 2));
        if ext_type == 0 {
            fields.push(field("server_name list length", p + 4, 2));
            fields.push(field("host_name length", p + 7, 2));
        }
        p += 4 + u16_at(single, p + 2);
    }
    assert_eq!(p, end);
    fields
}

fn with_field(buf: &[u8], field: &Field, value: u32) -> Vec<u8> {
    let mut out = buf.to_vec();
    let bytes = value.to_be_bytes();
    out[field.at..field.at + field.width].copy_from_slice(&bytes[4 - field.width..]);
    out
}

fn field_value(buf: &[u8], field: &Field) -> u32 {
    let mut bytes = [0; 4];
    bytes[4 - field.width..].copy_from_slice(&buf[field.at..field.at + field.width]);
    u32::from_be_bytes(bytes)
}

#[test]
fn corrupted_length_fields() {
    for sample in SAMPLES {
        let fields = length_fields(sample.bytes);
        assert!(fields.len() > 10, "{}", sample.name);
        for field in &fields {
            let value = field_value(sample.bytes, field);
            let max = (1u64 << (8 * field.width)) as u32 - 1;
            let outer = field.name == "record length" || field.name == "handshake length";
            for corrupted in [value + 1, max] {
                let buf = with_field(sample.bytes, field, corrupted);
                let result = parse_checked(&buf);
                let ok = if outer && corrupted == value + 1 {
                    matches!(result, Err(Error::Incomplete { .. }))
                } else {
                    matches!(result, Err(Error::Malformed(_)))
                };
                assert!(
                    ok,
                    "{}: {} {value} -> {corrupted}: {result:?}",
                    sample.name, field.name
                );
            }
            // Smaller values: anything but a panic or a broken invariant.
            for corrupted in [0, value.saturating_sub(1)] {
                let _ = parse_checked(&with_field(sample.bytes, field, corrupted));
            }
        }
    }
}

#[test]
fn every_byte_mutation_is_handled() {
    let targets = [
        DEFAULT.bytes.to_vec(),
        X25519.bytes.to_vec(),
        reframe(X25519.bytes, &[1, 3, 320, 330]),
    ];
    for buf in &targets {
        for i in 0..buf.len() {
            let original = buf[i];
            for value in [
                0,
                0xff,
                original ^ 1,
                original.wrapping_add(1),
                original.wrapping_sub(1),
            ] {
                let mut mutated = buf.clone();
                mutated[i] = value;
                let _ = parse_checked(&mutated);
            }
        }
    }
}
