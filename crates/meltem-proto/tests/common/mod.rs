//! Helpers shared by the ClientHello integration tests: the samples, a
//! re-framer that splits one record into several, and the invariants every
//! parse result must satisfy (the same ones the fuzz target asserts).
#![allow(dead_code)]

use meltem_proto::marker::{self, Markers};
use meltem_proto::tls::{self, ClientHello, Error, RECORD_HEADER_LEN};

/// A ClientHello captured in a test network, with the values its `.toml` records.
pub struct Sample {
    pub name: &'static str,
    pub bytes: &'static [u8],
    /// Stream offset of the first host name byte (single record).
    pub host: usize,
    /// Stream offset of the `server_name` extension (single record).
    pub sniext: usize,
}

impl std::fmt::Debug for Sample {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name)
    }
}

pub const SNI: &[u8] = b"blocked.example";

pub const DEFAULT: Sample = Sample {
    name: "curl-8.24-openssl-4.1.1-default",
    bytes: include_bytes!("../../testdata/client-hello/curl-8.24-openssl-4.1.1-default.bin"),
    host: 1574,
    sniext: 1565,
};

pub const X25519: Sample = Sample {
    name: "curl-8.24-openssl-4.1.1-x25519",
    bytes: include_bytes!("../../testdata/client-hello/curl-8.24-openssl-4.1.1-x25519.bin"),
    host: 334,
    sniext: 325,
};

pub const SAMPLES: [&Sample; 2] = [&DEFAULT, &X25519];

/// Re-frame a single-record hello into several records. `splits` are
/// strictly increasing offsets into the original payload, each in
/// `1..payload_len`; every new record gets a header with content type 22 and
/// the original record version.
pub fn reframe(single: &[u8], splits: &[usize]) -> Vec<u8> {
    let (header, payload) = single.split_at(RECORD_HEADER_LEN);
    let mut bounds = vec![0];
    bounds.extend_from_slice(splits);
    bounds.push(payload.len());
    let mut out = Vec::new();
    for pair in bounds.windows(2) {
        let fragment = &payload[pair[0]..pair[1]];
        assert!(!fragment.is_empty(), "split points must be increasing");
        out.extend_from_slice(&header[..3]);
        out.extend_from_slice(&u16::try_from(fragment.len()).unwrap().to_be_bytes());
        out.extend_from_slice(fragment);
    }
    out
}

/// Stream offset of message offset `msg` in a sample re-framed at `splits`,
/// computed without the parser (for samples whose message fills the record).
pub fn reframed_offset(msg: usize, splits: &[usize]) -> usize {
    let headers = 1 + splits.iter().filter(|&&s| s <= msg).count();
    msg + RECORD_HEADER_LEN * headers
}

/// The markers a sample re-framed at `splits` must have.
pub fn expected_markers(sample: &Sample, splits: &[usize]) -> Markers {
    let host = sample.host - RECORD_HEADER_LEN;
    let at = |msg: usize| Some(reframed_offset(msg, splits));
    let after = |end: usize| Some(reframed_offset(end - 1, splits) + 1);
    // SNI is "blocked.example": the SLD is "blocked", bytes 0..7.
    Markers {
        method: None,
        host: at(host),
        endhost: after(host + SNI.len()),
        sld: at(host),
        midsld: at(host + 3),
        endsld: after(host + 7),
        sniext: at(sample.sniext - RECORD_HEADER_LEN),
    }
}

/// The handshake message of a parsed hello, read back through
/// `stream_offset` one byte at a time.
pub fn message_bytes(buf: &[u8], hello: &ClientHello) -> Vec<u8> {
    (0..hello.message_len)
        .map(|m| buf[hello.stream_offset(m).unwrap()])
        .collect()
}

/// Parse `buf` and check every invariant of the result. Returns the result.
pub fn parse_checked(buf: &[u8]) -> Result<ClientHello, Error> {
    let result = tls::parse_client_hello(buf);
    check_invariants(buf, &result);
    if let Ok(hello) = &result {
        // Bytes after the last record do not matter, and one byte less is
        // a prefix of a valid hello: it must ask for at most what was there.
        let total = hello.records.last().unwrap().end;
        assert_eq!(tls::parse_client_hello(&buf[..total]).as_ref(), Ok(hello));
        match tls::parse_client_hello(&buf[..total - 1]) {
            Err(Error::Incomplete { needed }) => {
                assert!(needed <= total, "needed {needed} > {total}")
            }
            other => panic!("prefix of a valid hello parsed as {other:?}"),
        }
    }
    result
}

/// Invariants of one parse result over `buf`.
pub fn check_invariants(buf: &[u8], result: &Result<ClientHello, Error>) {
    let hello = match result {
        Ok(hello) => hello,
        Err(Error::Incomplete { needed }) => {
            assert!(*needed > buf.len(), "needed {needed} <= len {}", buf.len());
            return;
        }
        Err(Error::Malformed(reason)) => {
            assert!(!reason.is_empty());
            return;
        }
        Err(Error::NotTls | Error::NotClientHello) => return,
    };

    // Records: contiguous from 0, each with a payload, all inside buf.
    assert!(!hello.records.is_empty());
    let mut start = 0;
    let mut carried = 0;
    for record in &hello.records {
        assert_eq!(record.start, start);
        assert!(record.end > record.start + RECORD_HEADER_LEN);
        assert!(record.end <= buf.len());
        assert_eq!(buf[record.start], tls::CONTENT_HANDSHAKE);
        let len = u16::from_be_bytes([buf[record.start + 3], buf[record.start + 4]]);
        assert_eq!(
            usize::from(len),
            record.end - record.start - RECORD_HEADER_LEN
        );
        carried += record.end - record.start - RECORD_HEADER_LEN;
        start = record.end;
    }
    let last = hello.records.last().unwrap();
    let last_payload = last.end - last.start - RECORD_HEADER_LEN;
    assert!(carried >= hello.message_len, "records too short");
    assert!(
        carried - last_payload < hello.message_len,
        "a record carries no message byte"
    );
    assert!(hello.message_len >= tls::HANDSHAKE_HEADER_LEN);
    assert!(hello.message_len <= tls::MAX_CLIENT_HELLO_LEN);
    assert_eq!(hello.record_version, u16::from_be_bytes([buf[1], buf[2]]));

    // Offset mapping: monotonic, inside the records, and `end` one past it.
    let end = hello.end();
    assert!(end <= buf.len());
    assert!(end > last.start + RECORD_HEADER_LEN && end <= last.end);
    assert_eq!(hello.stream_offset(hello.message_len), Some(end));
    assert_eq!(hello.stream_offset(hello.message_len + 1), None);
    let mut previous = None;
    for m in 0..hello.message_len {
        let at = hello.stream_offset(m).unwrap();
        assert!(at < end);
        assert!(previous.is_none_or(|p| p < at));
        previous = Some(at);
    }
    let message = message_bytes(buf, hello);
    assert_eq!(message[0], tls::HANDSHAKE_CLIENT_HELLO);
    let body_len = u32::from_be_bytes([0, message[1], message[2], message[3]]);
    assert_eq!(body_len as usize + 4, hello.message_len);

    // SNI: offsets inside the message, the name equal to the bytes there.
    let markers = marker::from_client_hello(hello);
    assert_eq!(markers.method, None);
    let Some(sni) = &hello.sni else {
        assert_eq!(markers, Markers::default());
        return;
    };
    assert!(
        sni.ext + 9 <= sni.host.start,
        "host_name before its headers"
    );
    assert!(sni.host.start <= sni.host.end && sni.host.end <= hello.message_len);
    assert_eq!(&message[sni.ext..sni.ext + 2], &[0, 0]);
    assert_eq!(&message[sni.host.clone()], sni.name.as_slice());
    assert_eq!(markers.sniext, hello.stream_offset(sni.ext));
    assert!(markers.sniext.unwrap() < end);

    if sni.name.is_empty() {
        assert_eq!(
            markers,
            Markers {
                sniext: markers.sniext,
                ..Markers::default()
            }
        );
        return;
    }
    let host = markers.host.unwrap();
    let endhost = markers.endhost.unwrap();
    assert_eq!(Some(host), hello.stream_offset(sni.host.start));
    assert_eq!(endhost, hello.stream_offset(sni.host.end - 1).unwrap() + 1);
    assert!(host < endhost && host < end && endhost <= end);
    assert_eq!(buf[endhost - 1], *sni.name.last().unwrap());
    match marker::sld_range(&sni.name) {
        None => assert_eq!(
            (markers.sld, markers.midsld, markers.endsld),
            (None, None, None)
        ),
        Some(sld) => {
            assert!(!sld.is_empty() && sld.end <= sni.name.len());
            let (s, mid, e) = (
                markers.sld.unwrap(),
                markers.midsld.unwrap(),
                markers.endsld.unwrap(),
            );
            assert!(host <= s && s <= mid && mid < e && e <= endhost);
            assert_eq!(buf[s], sni.name[sld.start]);
            assert_eq!(buf[e - 1], sni.name[sld.end - 1]);
            assert_eq!(
                Some(mid),
                hello.stream_offset(sni.host.start + sld.start + sld.len() / 2)
            );
        }
    }
}

/// Every proper prefix of `buf` (a valid hello whose records end at
/// `full_len`) must ask for more, and never for more than `full_len`.
pub fn check_every_prefix(buf: &[u8], full_len: usize) {
    for len in 0..full_len {
        match tls::parse_client_hello(&buf[..len]) {
            Err(Error::Incomplete { needed }) => assert!(
                len < needed && needed <= full_len,
                "prefix {len}: needed {needed}, full length {full_len}"
            ),
            other => panic!("prefix {len} of {full_len}: {other:?}"),
        }
    }
}
