//! TLS ClientHello parsing over the first bytes a client sends.
//!
//! Two coordinate systems are used:
//!
//! - **stream offsets** index the buffer as it was received, record headers
//!   included. Position markers and plan ranges use these.
//! - **message offsets** index the reassembled handshake message (4-byte
//!   handshake header first), as if the record layer did not exist. A
//!   ClientHello may span several records (clients rarely do this, but
//!   `tlsrec` produces it and the planner re-parses its own output), so a
//!   field that is contiguous in the message can be split by a record header
//!   in the stream. [`ClientHello::stream_offset`] maps one to the other.

use core::fmt;
use core::ops::Range;
use std::borrow::Cow;

/// Length of a TLS record header: type (1), version (2), length (2).
pub const RECORD_HEADER_LEN: usize = 5;
/// Largest record payload a peer may send (2^14 bytes, RFC 8446 section 5.1).
pub const MAX_RECORD_PAYLOAD: usize = 16_384;
/// Record content type for handshake messages.
pub const CONTENT_HANDSHAKE: u8 = 22;
/// Handshake message type for ClientHello.
pub const HANDSHAKE_CLIENT_HELLO: u8 = 1;
/// Extension type of `server_name` (RFC 6066).
pub const EXT_SERVER_NAME: u16 = 0;
const EXT_EARLY_DATA: u16 = 42;
/// Length of a handshake message header: type (1), length (3).
pub const HANDSHAKE_HEADER_LEN: usize = 4;
/// Largest ClientHello accepted, its 4-byte handshake header included: a
/// 64 KiB body.
///
/// The 24-bit length field allows 16 MiB; a longer message is reported as
/// [`Error::Malformed`] instead. Real clients send well under 2 KiB even with
/// post-quantum key shares, and the cap bounds how much a client can make the
/// proxy buffer before the first message is complete.
pub const MAX_CLIENT_HELLO_LEN: usize = 65_536 + HANDSHAKE_HEADER_LEN;
/// Longest legacy session ID (RFC 8446 section 4.1.2).
const MAX_SESSION_ID_LEN: usize = 32;
/// `name_type` of a `host_name` entry in a `server_name` list (RFC 6066).
const NAME_TYPE_HOST: u8 = 0;

/// Why a buffer did not yield a ClientHello.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The buffer ends before the ClientHello does. `needed` is a lower bound
    /// on the total buffer length that could complete it (always greater than
    /// the length passed in); the caller reads more and parses the whole
    /// buffer again. See [`parse_client_hello`] for how it is computed.
    Incomplete { needed: usize },
    /// The first byte is not a handshake record, or the record version is not
    /// 0x03xx: this is not TLS (it may be plain HTTP or something else).
    NotTls,
    /// A handshake record, but the first message is not a ClientHello.
    NotClientHello,
    /// A length field points outside its container, a record is larger than
    /// allowed, or a record of another content type interrupts the message.
    Malformed(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Incomplete { needed } => {
                write!(f, "incomplete ClientHello: at least {needed} bytes needed")
            }
            Error::NotTls => f.write_str("not a TLS handshake record"),
            Error::NotClientHello => f.write_str("first handshake message is not a ClientHello"),
            Error::Malformed(reason) => write!(f, "malformed ClientHello: {reason}"),
        }
    }
}

impl core::error::Error for Error {}

/// A parsed ClientHello and where it lies in the stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHello {
    /// Every record that carries part of the ClientHello, in stream order,
    /// each as the stream range of the whole record (header included).
    pub records: Vec<Range<usize>>,
    /// Length of the handshake message, including its 4-byte header.
    pub message_len: usize,
    /// Record-layer version of the first record (usually 0x0301).
    pub record_version: u16,
    /// The `server_name` extension, if it carries a `host_name` entry.
    pub sni: Option<Sni>,
    /// It offers early data (0-RTT, the `early_data` extension): application
    /// data records may follow before the server answers.
    pub early_data: bool,
}

/// The `server_name` extension of a ClientHello.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sni {
    /// Message offset of the extension's first byte (its type field). This
    /// is the `sniext` marker once mapped to a stream offset.
    pub ext: usize,
    /// Message offsets of the first `host_name` entry's bytes.
    pub host: Range<usize>,
    /// The host name exactly as sent. Not validated beyond its length; may be
    /// non-ASCII or empty.
    pub name: Vec<u8>,
}

impl ClientHello {
    /// Map a message offset to a stream offset.
    ///
    /// Defined for `0 <= msg <= message_len`: `message_len` itself maps to
    /// one past the last ClientHello byte ([`ClientHello::end`]). Returns
    /// `None` for larger values.
    ///
    /// For `msg < message_len` the result is the stream offset of message
    /// byte `msg`, so a message offset at a record boundary maps to the first
    /// payload byte of the next record (after its header), never to the
    /// header itself. Also returns `None` if the fields are inconsistent
    /// (records too short for `message_len`), which a parsed value never is.
    pub fn stream_offset(&self, msg: usize) -> Option<usize> {
        match msg.cmp(&self.message_len) {
            core::cmp::Ordering::Less => self.byte_offset(msg),
            core::cmp::Ordering::Equal => self.byte_offset(msg.checked_sub(1)?)?.checked_add(1),
            core::cmp::Ordering::Greater => None,
        }
    }

    /// Stream offset one past the last ClientHello byte. Bytes after it (the
    /// rest of the last record, or later records) are not part of the hello.
    ///
    /// For a hand-built value whose fields are inconsistent this falls back to
    /// the end of the last record (0 without records).
    pub fn end(&self) -> usize {
        self.stream_offset(self.message_len)
            .unwrap_or_else(|| self.records.last().map_or(0, |r| r.end))
    }

    /// Stream offset of message byte `msg`, walking the record payloads.
    fn byte_offset(&self, msg: usize) -> Option<usize> {
        // Message offset of the current record's first payload byte.
        let mut first = 0usize;
        for record in &self.records {
            let payload = record.start.checked_add(RECORD_HEADER_LEN)?;
            let len = record.end.checked_sub(payload)?;
            if let Some(index) = msg.checked_sub(first)
                && index < len
            {
                return payload.checked_add(index);
            }
            first = first.checked_add(len)?;
        }
        None
    }
}

/// Parse the ClientHello at the start of `buf`.
///
/// `buf` is everything received from the client so far, starting at the first
/// byte of the connection. Call again with the longer buffer after
/// [`Error::Incomplete`]. Bytes after the ClientHello are ignored.
///
/// # Records
///
/// The handshake message is the concatenation of the payloads of consecutive
/// records starting at offset 0. Every record that carries part of it must be
/// a handshake record with a 0x03xx version and a payload of 1 to
/// [`MAX_RECORD_PAYLOAD`] bytes; the message may end inside the last one, and
/// nothing after that record is looked at. Every such record must be wholly
/// inside `buf`, even if the message ends before the record does, because the
/// planner rewrites and sends whole records.
///
/// # Decision order
///
/// Bytes with a fixed meaning are checked as soon as they arrive, so the
/// answer does not wait for the whole message: the record type and version
/// major byte ([`Error::NotTls`] for the first record, [`Error::Malformed`]
/// for later ones), the record length, the handshake type
/// ([`Error::NotClientHello`]) and the handshake length
/// ([`MAX_CLIENT_HELLO_LEN`]). The ClientHello body is only parsed once the
/// whole message has arrived; before that a malformed body still yields
/// [`Error::Incomplete`].
///
/// # `Incomplete { needed }`
///
/// `needed` is always greater than `buf.len()` and never greater than the end
/// of the last record of any ClientHello that `buf` is a prefix of. It is
/// computed as the end of the records seen so far (the declared end of a
/// partly received record included), plus one record header and the message
/// bytes still missing if those records cannot finish the message. While the
/// handshake length is unknown the message is assumed to be just its 4-byte
/// header. An empty buffer yields `needed: 1`: one byte is enough to tell
/// whether this is TLS at all, so a caller that waits for `needed` bytes is
/// never stuck on a short non-TLS first message.
pub fn parse_client_hello(buf: &[u8]) -> Result<ClientHello, Error> {
    let framing = walk_records(buf)?;
    let message = framing.message(buf);
    let (sni, early_data) = parse_body(&message)?;
    Ok(ClientHello {
        records: framing.records,
        message_len: framing.message_len,
        record_version: framing.record_version,
        sni,
        early_data,
    })
}

/// Parse a complete ClientHello handshake message without a record layer, as
/// QUIC carries it. Returns its `server_name` host, if any, and whether it
/// offers early data. The first byte is the message type; the caller has
/// checked it and the length ([`crate::quic`]).
pub(crate) fn parse_message(message: &[u8]) -> Result<(Option<Sni>, bool), Error> {
    parse_body(message)
}

/// The record layer of a complete ClientHello.
struct Framing {
    records: Vec<Range<usize>>,
    message_len: usize,
    record_version: u16,
}

impl Framing {
    /// The handshake message: borrowed when one record carries it, copied
    /// from the record payloads otherwise. Never longer than `message_len`.
    fn message<'a>(&self, buf: &'a [u8]) -> Cow<'a, [u8]> {
        let payload = |record: &Range<usize>| {
            buf.get(record.start.saturating_add(RECORD_HEADER_LEN)..record.end)
                .unwrap_or_default()
        };
        if let [record] = self.records.as_slice() {
            let bytes = payload(record);
            return Cow::Borrowed(bytes.get(..self.message_len).unwrap_or(bytes));
        }
        let mut message = Vec::with_capacity(self.message_len);
        for record in &self.records {
            let rest = self.message_len.saturating_sub(message.len());
            let bytes = payload(record);
            message.extend_from_slice(bytes.get(..rest).unwrap_or(bytes));
        }
        Cow::Owned(message)
    }
}

/// Walk the records that carry the handshake message, checking the record
/// layer and the handshake header, until the message is complete.
fn walk_records(buf: &[u8]) -> Result<Framing, Error> {
    if buf.is_empty() {
        return Err(Error::Incomplete { needed: 1 });
    }
    let incomplete = |needed: usize| Error::Incomplete {
        needed: needed.max(buf.len().saturating_add(1)),
    };

    let mut records: Vec<Range<usize>> = Vec::new();
    let mut record_version = 0u16;
    // Stream offset of the next record header.
    let mut pos = 0usize;
    // Message bytes carried by the records walked so far.
    let mut have = 0usize;
    // The 4-byte handshake header, filled as its bytes arrive.
    let mut header = [0u8; HANDSHAKE_HEADER_LEN];
    let mut message_len: Option<usize> = None;

    loop {
        let first = records.is_empty();
        let rest = buf.get(pos..).unwrap_or_default();

        if let Some(&content_type) = rest.first()
            && content_type != CONTENT_HANDSHAKE
        {
            return Err(if first {
                Error::NotTls
            } else {
                Error::Malformed("a record of another content type interrupts the ClientHello")
            });
        }
        if let Some(&major) = rest.get(1)
            && major != 3
        {
            return Err(if first {
                Error::NotTls
            } else {
                Error::Malformed("record version is not 3.x")
            });
        }
        let Some(&[_, major, minor, len_hi, len_lo]) = rest.first_chunk::<RECORD_HEADER_LEN>()
        else {
            // The buffer ends inside this record header.
            let missing = message_len
                .unwrap_or(HANDSHAKE_HEADER_LEN)
                .saturating_sub(have);
            return Err(incomplete(
                pos.saturating_add(RECORD_HEADER_LEN)
                    .saturating_add(missing),
            ));
        };

        let len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
        if len == 0 {
            return Err(Error::Malformed("zero-length handshake record"));
        }
        if len > MAX_RECORD_PAYLOAD {
            return Err(Error::Malformed("record payload longer than 2^14 bytes"));
        }
        if first {
            record_version = u16::from_be_bytes([major, minor]);
        }
        let payload_start = pos.saturating_add(RECORD_HEADER_LEN);
        let record_end = payload_start.saturating_add(len);
        let received = buf
            .get(payload_start..record_end.min(buf.len()))
            .unwrap_or_default();

        // Handshake header bytes in this record (only while it is unknown).
        if message_len.is_none() {
            for (slot, &byte) in header.iter_mut().skip(have).zip(received) {
                *slot = byte;
            }
            let header_have = have.saturating_add(received.len());
            let [msg_type, l0, l1, l2] = header;
            if header_have >= 1 && msg_type != HANDSHAKE_CLIENT_HELLO {
                return Err(Error::NotClientHello);
            }
            if header_have >= HANDSHAKE_HEADER_LEN {
                let body_len = u32::from_be_bytes([0, l0, l1, l2]);
                let total = usize::try_from(body_len)
                    .ok()
                    .and_then(|body| body.checked_add(HANDSHAKE_HEADER_LEN))
                    .filter(|&total| total <= MAX_CLIENT_HELLO_LEN)
                    .ok_or(Error::Malformed("ClientHello longer than 64 KiB"))?;
                message_len = Some(total);
            }
        }

        // Message bytes this record carries once it is complete.
        let carried = match message_len {
            Some(total) => len.min(total.saturating_sub(have)),
            None => len,
        };
        let have_after = have.saturating_add(carried);
        records.push(pos..record_end);

        let still_missing = message_len
            .unwrap_or(HANDSHAKE_HEADER_LEN)
            .saturating_sub(have_after);
        if record_end > buf.len() {
            // The buffer ends inside this record's payload.
            let needed = if still_missing == 0 {
                record_end
            } else {
                record_end
                    .saturating_add(RECORD_HEADER_LEN)
                    .saturating_add(still_missing)
            };
            return Err(incomplete(needed));
        }

        have = have_after;
        if let Some(total) = message_len
            && have >= total
        {
            return Ok(Framing {
                records,
                message_len: total,
                record_version,
            });
        }
        pos = record_end;
    }
}

/// A read position inside the handshake message.
struct Cursor<'a> {
    rest: &'a [u8],
    /// Message offset of `rest[0]`.
    offset: usize,
}

impl<'a> Cursor<'a> {
    /// Split off the next `n` bytes as their own cursor.
    fn take(&mut self, n: usize, why: &'static str) -> Result<Cursor<'a>, Error> {
        let (head, tail) = self.rest.split_at_checked(n).ok_or(Error::Malformed(why))?;
        let head = Cursor {
            rest: head,
            offset: self.offset,
        };
        self.rest = tail;
        self.offset = self.offset.saturating_add(n);
        Ok(head)
    }

    fn array<const N: usize>(&mut self, why: &'static str) -> Result<[u8; N], Error> {
        let (head, tail) = self
            .rest
            .split_first_chunk::<N>()
            .ok_or(Error::Malformed(why))?;
        self.rest = tail;
        self.offset = self.offset.saturating_add(N);
        Ok(*head)
    }

    fn u8(&mut self, why: &'static str) -> Result<u8, Error> {
        let [byte] = self.array::<1>(why)?;
        Ok(byte)
    }

    fn u16(&mut self, why: &'static str) -> Result<usize, Error> {
        Ok(usize::from(u16::from_be_bytes(self.array::<2>(why)?)))
    }

    fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    fn len(&self) -> usize {
        self.rest.len()
    }
}

/// Parse the ClientHello body of a complete handshake message and return its
/// `server_name` host, if any.
fn parse_body(message: &[u8]) -> Result<(Option<Sni>, bool), Error> {
    let mut msg = Cursor {
        rest: message,
        offset: 0,
    };
    msg.take(HANDSHAKE_HEADER_LEN, "handshake header truncated")?;

    msg.take(2, "legacy_version truncated")?;
    msg.take(32, "random truncated")?;
    let session_id_len = usize::from(msg.u8("session_id length truncated")?);
    if session_id_len > MAX_SESSION_ID_LEN {
        return Err(Error::Malformed("session_id longer than 32 bytes"));
    }
    msg.take(session_id_len, "session_id overruns the ClientHello")?;

    let suites_len = msg.u16("cipher_suites length truncated")?;
    if suites_len == 0 {
        return Err(Error::Malformed("cipher_suites is empty"));
    }
    if !suites_len.is_multiple_of(2) {
        return Err(Error::Malformed("cipher_suites length is odd"));
    }
    msg.take(suites_len, "cipher_suites overrun the ClientHello")?;

    let compression_len = usize::from(msg.u8("compression_methods length truncated")?);
    if compression_len == 0 {
        return Err(Error::Malformed("compression_methods is empty"));
    }
    msg.take(
        compression_len,
        "compression_methods overrun the ClientHello",
    )?;

    if msg.is_empty() {
        // A ClientHello without an extensions block (TLS 1.2 and older).
        return Ok((None, false));
    }
    let extensions_len = msg.u16("extensions length truncated")?;
    if extensions_len != msg.len() {
        return Err(Error::Malformed(
            "extensions block does not end at the message end",
        ));
    }

    // Every extension is framed and checked; only the first server_name one
    // is parsed (a later duplicate is ignored, whatever its contents).
    let mut sni = None;
    let mut seen_server_name = false;
    let mut early_data = false;
    while !msg.is_empty() {
        let ext = msg.offset;
        let ext_type = msg.u16("extension header truncated")?;
        let ext_len = msg.u16("extension header truncated")?;
        let data = msg.take(ext_len, "extension overruns the extensions block")?;
        if ext_type == usize::from(EXT_SERVER_NAME) && !seen_server_name {
            seen_server_name = true;
            sni = parse_server_name(ext, data)?;
        }
        early_data |= ext_type == usize::from(EXT_EARLY_DATA);
    }
    Ok((sni, early_data))
}

/// Parse the data of a `server_name` extension that starts at message offset
/// `ext`. `Ok(None)` if the list has no `host_name` entry (an empty list
/// included, although RFC 6066 requires at least one entry).
///
/// Every entry is framed as name_type (1), length (2), name, which is how
/// RFC 6066 defines `host_name` and how implementations skip other types.
fn parse_server_name(ext: usize, mut data: Cursor<'_>) -> Result<Option<Sni>, Error> {
    let list_len = data.u16("server_name list length truncated")?;
    if list_len != data.len() {
        return Err(Error::Malformed(
            "server_name list length does not match the extension",
        ));
    }
    let mut host = None;
    while !data.is_empty() {
        let name_type = data.u8("server_name entry truncated")?;
        let name_len = data.u16("server_name entry truncated")?;
        let name = data.take(name_len, "server_name entry overruns the list")?;
        if name_type == NAME_TYPE_HOST && host.is_none() {
            host = Some(Sni {
                ext,
                host: name.offset..name.offset.saturating_add(name.len()),
                name: name.rest.to_vec(),
            });
        }
    }
    Ok(host)
}

#[cfg(test)]
// A hello's records are a list of ranges, often of one.
#[allow(clippy::single_range_in_vec_init)]
mod tests {
    use super::*;

    /// A record header followed by `payload`.
    fn record(content_type: u8, payload: &[u8]) -> Vec<u8> {
        let len = u16::try_from(payload.len()).unwrap().to_be_bytes();
        let mut out = vec![content_type, 3, 1, len[0], len[1]];
        out.extend_from_slice(payload);
        out
    }

    /// A ClientHello message with the given extensions block (`None`: none).
    fn hello(extensions: Option<&[u8]>) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend_from_slice(&[0xaa; 32]);
        body.push(0); // session_id
        body.extend_from_slice(&[0, 2, 0x13, 0x01]); // one cipher suite
        body.extend_from_slice(&[1, 0]); // null compression
        if let Some(ext) = extensions {
            body.extend_from_slice(&u16::try_from(ext.len()).unwrap().to_be_bytes());
            body.extend_from_slice(ext);
        }
        let len = u32::try_from(body.len()).unwrap().to_be_bytes();
        let mut msg = vec![HANDSHAKE_CLIENT_HELLO, len[1], len[2], len[3]];
        msg.extend_from_slice(&body);
        msg
    }

    fn server_name(entries: &[(u8, &[u8])]) -> Vec<u8> {
        let mut list = Vec::new();
        for (name_type, name) in entries {
            list.push(*name_type);
            list.extend_from_slice(&u16::try_from(name.len()).unwrap().to_be_bytes());
            list.extend_from_slice(name);
        }
        let mut data = u16::try_from(list.len()).unwrap().to_be_bytes().to_vec();
        data.extend_from_slice(&list);
        let mut ext = vec![0, 0];
        ext.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
        ext.extend_from_slice(&data);
        ext
    }

    #[test]
    fn empty_buffer_asks_for_one_byte() {
        assert_eq!(
            parse_client_hello(&[]),
            Err(Error::Incomplete { needed: 1 })
        );
    }

    #[test]
    fn decides_not_tls_from_the_first_bytes() {
        assert_eq!(parse_client_hello(b"G"), Err(Error::NotTls));
        assert_eq!(parse_client_hello(&[22, 2]), Err(Error::NotTls));
        assert_eq!(
            parse_client_hello(&[22]),
            Err(Error::Incomplete { needed: 9 })
        );
    }

    #[test]
    fn an_offer_of_early_data_is_seen() {
        let name = server_name(&[(0, b"a.example")]);
        let early = [0, 42, 0, 0];
        for (ext, offered) in [
            (name.clone(), false),
            ([&name[..], &early].concat(), true),
            ([&early[..], &name].concat(), true),
        ] {
            let parsed =
                parse_client_hello(&record(CONTENT_HANDSHAKE, &hello(Some(&ext)))).unwrap();
            assert_eq!(parsed.early_data, offered);
            assert_eq!(parsed.sni.unwrap().name, b"a.example");
        }
    }

    #[test]
    fn hello_without_extensions_has_no_sni() {
        let buf = record(22, &hello(None));
        let parsed = parse_client_hello(&buf).unwrap();
        assert_eq!(parsed.sni, None);
        assert_eq!(parsed.end(), buf.len());
        assert_eq!(parsed.records, vec![0..buf.len()]);
    }

    #[test]
    fn empty_extensions_block_is_valid() {
        let buf = record(22, &hello(Some(&[])));
        assert_eq!(parse_client_hello(&buf).unwrap().sni, None);
    }

    #[test]
    fn server_name_without_host_name_entry_is_none() {
        let ext = server_name(&[(7, b"other")]);
        let buf = record(22, &hello(Some(&ext)));
        assert_eq!(parse_client_hello(&buf).unwrap().sni, None);
        let ext = server_name(&[]);
        let buf = record(22, &hello(Some(&ext)));
        assert_eq!(parse_client_hello(&buf).unwrap().sni, None);
    }

    #[test]
    fn first_host_name_entry_wins() {
        let ext = server_name(&[(7, b"x"), (0, b"a.example"), (0, b"b.example")]);
        let msg = hello(Some(&ext));
        let buf = record(22, &msg);
        let sni = parse_client_hello(&buf).unwrap().sni.unwrap();
        assert_eq!(sni.name, b"a.example");
        assert_eq!(msg.get(sni.host.clone()).unwrap(), b"a.example");
        assert_eq!(sni.ext, msg.len() - ext.len());
    }

    #[test]
    fn empty_host_name_is_allowed() {
        let ext = server_name(&[(0, b"")]);
        let msg = hello(Some(&ext));
        let sni = parse_client_hello(&record(22, &msg)).unwrap().sni.unwrap();
        assert!(sni.name.is_empty());
        assert_eq!(sni.host, msg.len()..msg.len());
    }

    #[test]
    fn only_the_first_server_name_extension_is_parsed() {
        let mut ext = server_name(&[(0, b"first.example")]);
        // A broken duplicate: it is not used, but its framing still counts.
        ext.extend_from_slice(&[0, 0, 0, 1, 0xff]);
        let buf = record(22, &hello(Some(&ext)));
        let sni = parse_client_hello(&buf).unwrap().sni.unwrap();
        assert_eq!(sni.name, b"first.example");
    }

    #[test]
    fn malformed_server_name_is_an_error() {
        let good = server_name(&[(0, b"a.example")]);
        // List length one more than the extension holds.
        let mut ext = good.clone();
        ext[5] += 1;
        let buf = record(22, &hello(Some(&ext)));
        assert_eq!(
            parse_client_hello(&buf),
            Err(Error::Malformed(
                "server_name list length does not match the extension"
            ))
        );
        // Name length one more than the list holds.
        let mut ext = good.clone();
        ext[8] += 1;
        let buf = record(22, &hello(Some(&ext)));
        assert_eq!(
            parse_client_hello(&buf),
            Err(Error::Malformed("server_name entry overruns the list"))
        );
        // Empty extension data: not even a list length.
        let buf = record(22, &hello(Some(&[0, 0, 0, 0])));
        assert_eq!(
            parse_client_hello(&buf),
            Err(Error::Malformed("server_name list length truncated"))
        );
    }

    #[test]
    fn message_may_end_inside_a_record() {
        let mut payload = hello(None);
        let message_len = payload.len();
        payload.extend_from_slice(&[20, 0, 0, 0]); // another handshake message
        let buf = record(22, &payload);
        let parsed = parse_client_hello(&buf).unwrap();
        assert_eq!(parsed.message_len, message_len);
        assert_eq!(parsed.end(), 5 + message_len);
        assert_eq!(parsed.records, vec![0..buf.len()]);
        // The whole record is still required.
        let short = &buf[..buf.len() - 1];
        assert_eq!(
            parse_client_hello(short),
            Err(Error::Incomplete { needed: buf.len() })
        );
    }

    #[test]
    fn oversized_handshake_length_is_malformed() {
        let buf = [22, 3, 1, 0, 4, 1, 0x01, 0x00, 0x01];
        assert_eq!(
            parse_client_hello(&buf),
            Err(Error::Malformed("ClientHello longer than 64 KiB"))
        );
        // Exactly at the cap: still waiting for bytes.
        let buf = [22, 3, 1, 0, 4, 1, 0x01, 0x00, 0x00];
        assert!(matches!(
            parse_client_hello(&buf),
            Err(Error::Incomplete { .. })
        ));
    }

    #[test]
    fn oversized_record_is_malformed() {
        assert_eq!(
            parse_client_hello(&[22, 3, 1, 0x40, 0x01]),
            Err(Error::Malformed("record payload longer than 2^14 bytes"))
        );
        assert!(matches!(
            parse_client_hello(&[22, 3, 1, 0x40, 0x00]),
            Err(Error::Incomplete { .. })
        ));
    }

    #[test]
    fn stream_offset_handles_inconsistent_values() {
        let hello = ClientHello {
            early_data: false,
            records: vec![
                0..3,
                Range { start: 10, end: 2 },
                usize::MAX - 1..usize::MAX,
            ],
            message_len: 100,
            record_version: 0x0301,
            sni: None,
        };
        for msg in [0, 1, 99, 100, 101, usize::MAX] {
            assert_eq!(hello.stream_offset(msg), None);
        }
        assert_eq!(hello.end(), usize::MAX);
        let empty = ClientHello {
            early_data: false,
            records: Vec::new(),
            message_len: 0,
            record_version: 0,
            sni: None,
        };
        assert_eq!(empty.stream_offset(0), None);
        assert_eq!(empty.end(), 0);
    }

    #[test]
    fn stream_offset_skips_record_headers() {
        let hello = ClientHello {
            early_data: false,
            records: vec![0..7, 7..15],
            message_len: 4,
            record_version: 0x0301,
            sni: None,
        };
        assert_eq!(hello.stream_offset(0), Some(5));
        assert_eq!(hello.stream_offset(1), Some(6));
        assert_eq!(hello.stream_offset(2), Some(12));
        assert_eq!(hello.stream_offset(3), Some(13));
        assert_eq!(hello.stream_offset(4), Some(14));
        assert_eq!(hello.stream_offset(5), None);
        assert_eq!(hello.end(), 14);
    }

    #[test]
    fn error_display() {
        assert_eq!(
            Error::Malformed("x").to_string(),
            "malformed ClientHello: x"
        );
        assert_eq!(
            Error::Incomplete { needed: 9 }.to_string(),
            "incomplete ClientHello: at least 9 bytes needed"
        );
    }
}
