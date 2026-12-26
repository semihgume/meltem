//! DNS messages (RFC 1035): the query meltem sends to its DNS-over-HTTPS or
//! DNS-over-TLS server, and the parsing of the response to it.
//!
//! Only what meltem needs is covered: one question for an A or AAAA record,
//! no EDNS, and from the response the answer section only (the authority and
//! additional sections are not read). The response comes from the network,
//! so every count and length in it is bounded before it is used: at most
//! [`MAX_ANSWERS`] answer records, [`MAX_ALIASES`] aliases and
//! [`MAX_POINTERS`] compression pointers per name. No input panics or loops;
//! a violation is an [`Error`].

use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use core::ops::Range;

/// Length of the message header.
pub const HEADER_LEN: usize = 12;
/// Longest name in wire form: length bytes and the final zero byte included.
pub const MAX_NAME_LEN: usize = 255;
/// Longest label.
pub const MAX_LABEL_LEN: usize = 63;
/// Most answer records read from a response (its ANCOUNT).
pub const MAX_ANSWERS: usize = 64;
/// Most aliases (CNAME records) followed from the question name.
pub const MAX_ALIASES: usize = 8;
/// Most compression pointers followed while reading one name.
pub const MAX_POINTERS: usize = 32;

/// Header flag bits (second 16-bit word).
const FLAG_QR: u16 = 0x8000;
const FLAG_TC: u16 = 0x0200;
const FLAG_RD: u16 = 0x0100;
const MASK_OPCODE: u16 = 0x7800;
const MASK_RCODE: u16 = 0x000f;

const TYPE_CNAME: u16 = 5;
const CLASS_IN: u16 = 1;

/// Top two bits of a label length byte.
const LABEL_KIND: u8 = 0xc0;
const LABEL_POINTER: u8 = 0xc0;
/// Type, class, TTL and RDLENGTH after a record's owner name.
const RECORD_FIXED_LEN: usize = 10;

/// The record types meltem asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecordType {
    /// An IPv4 address (type 1).
    A,
    /// An IPv6 address (type 28).
    Aaaa,
}

impl RecordType {
    /// The type's number on the wire.
    pub fn code(self) -> u16 {
        match self {
            RecordType::A => 1,
            RecordType::Aaaa => 28,
        }
    }

    /// Length of the type's RDATA: the address.
    fn rdata_len(self) -> usize {
        match self {
            RecordType::A => 4,
            RecordType::Aaaa => 16,
        }
    }
}

/// What a response says about the question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// The header's RCODE: 0 NOERROR, 2 SERVFAIL, 3 NXDOMAIN, ... When it is
    /// not 0 the answer section is not read: `addrs` and `cnames` are empty
    /// and `ttl` is `None`.
    pub rcode: u8,
    /// The TC bit: the server cut the message short. The records that are
    /// wholly present are still used.
    pub truncated: bool,
    /// The addresses of the asked type for the end of the alias chain, in
    /// message order, duplicates removed.
    pub addrs: Vec<IpAddr>,
    /// The alias chain followed from the question name, in order: lowercase,
    /// without a trailing dot.
    pub cnames: Vec<String>,
    /// The smallest TTL in seconds among the CNAME and address records used
    /// (a TTL with the top bit set counts as 0); `None` when no record was
    /// used.
    pub ttl: Option<u32>,
}

/// Why a name was refused or a message did not yield an [`Answer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The name passed in is not a host name: empty, an empty or longer than
    /// 63 bytes label, a byte outside `[A-Za-z0-9_-]`, or longer than 255
    /// bytes in wire form.
    InvalidName,
    /// The message is shorter than its 12-byte header.
    ShortHeader,
    /// The QR bit is clear: the message is a query.
    NotResponse,
    /// The response carries another id than the query.
    IdMismatch { expected: u16, found: u16 },
    /// The opcode is not 0 (a standard query).
    Opcode(u8),
    /// QDCOUNT is not 1.
    QuestionCount(u16),
    /// The question is for another name than the one asked.
    QuestionName,
    /// The question's type is not the one asked.
    QuestionType(u16),
    /// The question's class is not IN.
    QuestionClass(u16),
    /// The message ends inside the question or an answer record, or a
    /// record's RDATA runs past its end.
    Truncated,
    /// A compression pointer does not point strictly backwards: before the
    /// offset where the name began, or where the previous pointer landed.
    BadPointer,
    /// A name follows more than [`MAX_POINTERS`] compression pointers.
    TooManyPointers,
    /// A label length byte uses one of the reserved kinds 0b01 or 0b10.
    BadLabel,
    /// A name in the message is longer than 255 bytes in wire form.
    NameTooLong,
    /// ANCOUNT is larger than [`MAX_ANSWERS`].
    TooManyAnswers(u16),
    /// The alias chain is longer than [`MAX_ALIASES`] (a CNAME loop ends
    /// here too).
    TooManyAliases,
    /// The RDATA of a CNAME record in the alias chain is not exactly one
    /// name, or the name is not a host name.
    BadCname,
    /// An IN record of the asked type whose RDATA is not 4 (A) or 16 (AAAA)
    /// bytes.
    RdataLength { rtype: u16, len: u16 },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidName => f.write_str("invalid DNS name"),
            Error::ShortHeader => f.write_str("DNS message shorter than its header"),
            Error::NotResponse => f.write_str("DNS message is not a response"),
            Error::IdMismatch { expected, found } => write!(
                f,
                "DNS response id {found:#06x} does not match the query id {expected:#06x}"
            ),
            Error::Opcode(opcode) => write!(f, "DNS response has opcode {opcode}, not 0"),
            Error::QuestionCount(count) => {
                write!(f, "DNS response has {count} questions, not 1")
            }
            Error::QuestionName => f.write_str("DNS response question is for another name"),
            Error::QuestionType(rtype) => {
                write!(
                    f,
                    "DNS response question has type {rtype}, not the one asked"
                )
            }
            Error::QuestionClass(class) => {
                write!(f, "DNS response question has class {class}, not IN")
            }
            Error::Truncated => f.write_str("malformed DNS response: message ends too early"),
            Error::BadPointer => {
                f.write_str("malformed DNS response: compression pointer does not point backwards")
            }
            Error::TooManyPointers => write!(
                f,
                "malformed DNS response: name follows more than {MAX_POINTERS} compression pointers"
            ),
            Error::BadLabel => f.write_str("malformed DNS response: reserved label type"),
            Error::NameTooLong => f.write_str("malformed DNS response: name longer than 255 bytes"),
            Error::TooManyAnswers(count) => write!(
                f,
                "DNS response has {count} answer records, more than {MAX_ANSWERS}"
            ),
            Error::TooManyAliases => {
                write!(f, "DNS alias chain longer than {MAX_ALIASES} names")
            }
            Error::BadCname => f.write_str("malformed DNS response: CNAME record"),
            Error::RdataLength { rtype, len } => write!(
                f,
                "malformed DNS response: type {rtype} record with {len} bytes of data"
            ),
        }
    }
}

impl core::error::Error for Error {}

/// Encode a query for `name`: a header with the given `id`, RD set and
/// QDCOUNT 1, then one question (`name`, `rtype`, class IN). No EDNS record
/// ([`pad`] adds one).
///
/// `name` is an ASCII host name, a trailing dot allowed; an IDN must already
/// be in punycode. Each label is 1 to 63 bytes of `[A-Za-z0-9_-]` and the
/// whole name at most 255 bytes in wire form; anything else is
/// [`Error::InvalidName`]. The letters' case is kept.
pub fn query(id: u16, name: &str, rtype: RecordType) -> Result<Vec<u8>, Error> {
    let qname = encode_name(name)?;
    let mut out = Vec::with_capacity(HEADER_LEN.saturating_add(qname.len()).saturating_add(4));
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&FLAG_RD.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&[0; 6]); // ANCOUNT, NSCOUNT, ARCOUNT
    out.extend_from_slice(&qname);
    out.extend_from_slice(&rtype.code().to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    Ok(out)
}

/// Add an EDNS record (RFC 6891) to a `query` of [`query`] that pads it to a
/// multiple of 128 bytes (RFC 7830, block length of RFC 8467): over an
/// encrypted connection the length of the record would tell the length of
/// the name. A message that does not end with its question is returned as
/// it is.
pub fn pad(mut query: Vec<u8>) -> Vec<u8> {
    const BLOCK: usize = 128;
    /// Root name, type OPT (41), UDP size 1232, no flags; then the length
    /// of the data, the option's code (12, padding) and its length.
    const OPT: [u8; 9] = [0, 0, 41, 4, 208, 0, 0, 0, 0];
    const FIXED: usize = OPT.len() + 6;
    let Some([.., ar_hi, ar_lo]) = query.first_chunk_mut::<HEADER_LEN>() else {
        return query;
    };
    if [*ar_hi, *ar_lo] != [0, 0] {
        return query;
    }
    *ar_lo = 1;
    let zeros = BLOCK.saturating_sub(query.len().saturating_add(FIXED) % BLOCK) % BLOCK;
    // At most 127.
    let len = u16::try_from(zeros).unwrap_or(0);
    query.extend_from_slice(&OPT);
    query.extend_from_slice(&len.saturating_add(4).to_be_bytes());
    query.extend_from_slice(&12u16.to_be_bytes());
    query.extend_from_slice(&len.to_be_bytes());
    query.resize(query.len().saturating_add(zeros), 0);
    query
}

/// Parse `msg` as the response to `query(id, name, rtype)`.
///
/// # Checks
///
/// In this order, each with its own [`Error`]: `name` is valid (as for
/// [`query`]); the message holds a whole header; QR is set; the id is `id`;
/// the opcode is 0; QDCOUNT is 1; the question echoes `name` (ASCII case
/// ignored), `rtype` and class IN. A non-zero RCODE then ends the parse: the
/// [`Answer`] carries it and nothing else.
///
/// # Answer section
///
/// ANCOUNT records are read, at most [`MAX_ANSWERS`]; the authority and
/// additional sections are not. Names may use compression pointers anywhere
/// (RFC 1035 section 4.1.4), but a pointer must point strictly backwards, and
/// a name follows at most [`MAX_POINTERS`] of them. Every IN record of the
/// asked type must have a 4-byte (A) or 16-byte (AAAA) RDATA, whatever its
/// owner.
///
/// The alias chain is resolved first: starting from the question name, an IN
/// CNAME record whose owner is the current name moves it to the record's
/// target, up to [`MAX_ALIASES`] times. Then every IN record of the asked
/// type owned by the final name contributes its address. Records may come in
/// any order; records for other owners, of other types or classes are
/// ignored. Owner names compare with ASCII case ignored.
///
/// With TC set, a message that ends inside the answer section is not an
/// error: the records wholly present are used and the rest are dropped.
pub fn parse_response(msg: &[u8], id: u16, name: &str, rtype: RecordType) -> Result<Answer, Error> {
    let mut qname = encode_name(name)?;
    qname.make_ascii_lowercase();

    let header = msg.first_chunk::<HEADER_LEN>().ok_or(Error::ShortHeader)?;
    let [
        id_hi,
        id_lo,
        flags_hi,
        flags_lo,
        qd_hi,
        qd_lo,
        an_hi,
        an_lo,
        ..,
    ] = *header;
    let flags = u16::from_be_bytes([flags_hi, flags_lo]);
    if flags & FLAG_QR == 0 {
        return Err(Error::NotResponse);
    }
    let found = u16::from_be_bytes([id_hi, id_lo]);
    if found != id {
        return Err(Error::IdMismatch {
            expected: id,
            found,
        });
    }
    let opcode = flags & MASK_OPCODE;
    if opcode != 0 {
        let [opcode, _] = opcode.to_be_bytes();
        return Err(Error::Opcode(opcode.checked_shr(3).unwrap_or(0)));
    }
    let qdcount = u16::from_be_bytes([qd_hi, qd_lo]);
    if qdcount != 1 {
        return Err(Error::QuestionCount(qdcount));
    }

    // The question.
    let mut owner = Vec::new();
    let pos = read_name(msg, HEADER_LEN, &mut owner)?;
    if owner != qname {
        return Err(Error::QuestionName);
    }
    let [t_hi, t_lo, c_hi, c_lo] = *msg
        .get(pos..)
        .and_then(<[u8]>::first_chunk::<4>)
        .ok_or(Error::Truncated)?;
    let qtype = u16::from_be_bytes([t_hi, t_lo]);
    if qtype != rtype.code() {
        return Err(Error::QuestionType(qtype));
    }
    let qclass = u16::from_be_bytes([c_hi, c_lo]);
    if qclass != CLASS_IN {
        return Err(Error::QuestionClass(qclass));
    }
    let mut pos = pos.saturating_add(4);

    let truncated = flags & FLAG_TC != 0;
    let [_, rcode] = (flags & MASK_RCODE).to_be_bytes();
    let mut answer = Answer {
        rcode,
        truncated,
        addrs: Vec::new(),
        cnames: Vec::new(),
        ttl: None,
    };
    if rcode != 0 {
        return Ok(answer);
    }

    // The answer records, framed and checked.
    let ancount = u16::from_be_bytes([an_hi, an_lo]);
    if usize::from(ancount) > MAX_ANSWERS {
        return Err(Error::TooManyAnswers(ancount));
    }
    let mut records = Vec::with_capacity(usize::from(ancount));
    for _ in 0..ancount {
        match read_record(msg, pos, rtype) {
            Ok((record, next)) => {
                records.push(record);
                pos = next;
            }
            Err(Error::Truncated) if truncated => break,
            Err(e) => return Err(e),
        }
    }

    // The alias chain.
    let mut current = qname;
    while let Some(record) = records
        .iter()
        .find(|r| r.class == CLASS_IN && r.rtype == TYPE_CNAME && r.owner == current)
    {
        if answer.cnames.len() >= MAX_ALIASES {
            return Err(Error::TooManyAliases);
        }
        let target = read_cname(msg, &record.rdata)?;
        answer
            .cnames
            .push(name_text(&target).ok_or(Error::BadCname)?);
        answer.ttl = Some(min_ttl(answer.ttl, record.ttl));
        current = target;
    }

    // The addresses of the final name.
    for record in records
        .iter()
        .filter(|r| r.class == CLASS_IN && r.rtype == rtype.code() && r.owner == current)
    {
        let data = msg.get(record.rdata.clone()).unwrap_or_default();
        let addr = match rtype {
            RecordType::A => <[u8; 4]>::try_from(data).map(|o| IpAddr::V4(Ipv4Addr::from(o))),
            RecordType::Aaaa => <[u8; 16]>::try_from(data).map(|o| IpAddr::V6(Ipv6Addr::from(o))),
        };
        // The length was checked when the record was read.
        let Ok(addr) = addr else {
            continue;
        };
        if !answer.addrs.contains(&addr) {
            answer.addrs.push(addr);
        }
        answer.ttl = Some(min_ttl(answer.ttl, record.ttl));
    }
    Ok(answer)
}

/// The wire form of a host name, validated as [`query`] documents.
fn encode_name(name: &str) -> Result<Vec<u8>, Error> {
    let name = name.strip_suffix('.').unwrap_or(name);
    // Wire form is the text form plus the first length byte and the root.
    if name.is_empty() || name.len() > MAX_NAME_LEN.saturating_sub(2) {
        return Err(Error::InvalidName);
    }
    let mut wire = Vec::with_capacity(name.len().saturating_add(2));
    for label in name.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty()
            || bytes.len() > MAX_LABEL_LEN
            || !bytes.iter().all(|&b| is_host_byte(b))
        {
            return Err(Error::InvalidName);
        }
        wire.push(u8::try_from(bytes.len()).map_err(|_| Error::InvalidName)?);
        wire.extend_from_slice(bytes);
    }
    wire.push(0);
    Ok(wire)
}

fn is_host_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

/// Read the name at `start`, following compression pointers, and append its
/// wire form (lowercase, final zero byte included) to `out`. Returns the
/// offset after the name's bytes at `start`: after its first pointer, or
/// after its final zero byte if it has none.
fn read_name(msg: &[u8], start: usize, out: &mut Vec<u8>) -> Result<usize, Error> {
    let mut pos = start;
    // A pointer must target an offset below this one.
    let mut limit = start;
    let mut end = None;
    let mut jumps = 0usize;
    let mut wire_len = 0usize;
    loop {
        let len = *msg.get(pos).ok_or(Error::Truncated)?;
        match len & LABEL_KIND {
            0 => {
                let label_start = pos.saturating_add(1);
                let label_end = label_start.saturating_add(usize::from(len));
                let label = msg.get(label_start..label_end).ok_or(Error::Truncated)?;
                wire_len = wire_len.saturating_add(1).saturating_add(label.len());
                if wire_len > MAX_NAME_LEN {
                    return Err(Error::NameTooLong);
                }
                out.push(len);
                out.extend(label.iter().map(u8::to_ascii_lowercase));
                if len == 0 {
                    return Ok(end.unwrap_or(label_end));
                }
                pos = label_end;
            }
            LABEL_POINTER => {
                let low = *msg.get(pos.saturating_add(1)).ok_or(Error::Truncated)?;
                let target = usize::from(u16::from_be_bytes([len & !LABEL_KIND, low]));
                if target >= limit {
                    return Err(Error::BadPointer);
                }
                jumps = jumps.saturating_add(1);
                if jumps > MAX_POINTERS {
                    return Err(Error::TooManyPointers);
                }
                if end.is_none() {
                    end = Some(pos.saturating_add(2));
                }
                limit = target;
                pos = target;
            }
            _ => return Err(Error::BadLabel),
        }
    }
}

/// An answer record, its owner name decoded and its RDATA located.
struct Record {
    /// Wire form, lowercase.
    owner: Vec<u8>,
    rtype: u16,
    class: u16,
    ttl: u32,
    /// Offsets of the RDATA in the message.
    rdata: Range<usize>,
}

/// Read the record at `pos`; return it and the offset after it.
fn read_record(msg: &[u8], pos: usize, asked: RecordType) -> Result<(Record, usize), Error> {
    let mut owner = Vec::new();
    let pos = read_name(msg, pos, &mut owner)?;
    let [
        t_hi,
        t_lo,
        c_hi,
        c_lo,
        ttl0,
        ttl1,
        ttl2,
        ttl3,
        len_hi,
        len_lo,
    ] = *msg
        .get(pos..)
        .and_then(<[u8]>::first_chunk::<RECORD_FIXED_LEN>)
        .ok_or(Error::Truncated)?;
    let rtype = u16::from_be_bytes([t_hi, t_lo]);
    let class = u16::from_be_bytes([c_hi, c_lo]);
    let len = u16::from_be_bytes([len_hi, len_lo]);
    let start = pos.saturating_add(RECORD_FIXED_LEN);
    let end = start.saturating_add(usize::from(len));
    if end > msg.len() {
        return Err(Error::Truncated);
    }
    if class == CLASS_IN && rtype == asked.code() && usize::from(len) != asked.rdata_len() {
        return Err(Error::RdataLength { rtype, len });
    }
    let record = Record {
        owner,
        rtype,
        class,
        ttl: u32::from_be_bytes([ttl0, ttl1, ttl2, ttl3]),
        rdata: start..end,
    };
    Ok((record, end))
}

/// The target of a CNAME record: exactly one name filling its RDATA.
fn read_cname(msg: &[u8], rdata: &Range<usize>) -> Result<Vec<u8>, Error> {
    // Pointers only go backwards, so the message up to the RDATA's end holds
    // every byte of a name that does not overrun it.
    let upto = msg.get(..rdata.end).ok_or(Error::BadCname)?;
    let mut target = Vec::new();
    let end = read_name(upto, rdata.start, &mut target).map_err(|e| match e {
        Error::Truncated => Error::BadCname,
        e => e,
    })?;
    if end != rdata.end {
        return Err(Error::BadCname);
    }
    Ok(target)
}

/// The text form of a wire-form name (no trailing dot) if every label is
/// made of host name bytes; `None` for the root name or any other byte.
fn name_text(wire: &[u8]) -> Option<String> {
    let mut text = String::with_capacity(wire.len());
    let mut rest = wire;
    loop {
        let (&len, tail) = rest.split_first()?;
        if len == 0 {
            return (!text.is_empty()).then_some(text);
        }
        let (label, tail) = tail.split_at_checked(usize::from(len))?;
        if !label.iter().all(|&b| is_host_byte(b)) {
            return None;
        }
        if !text.is_empty() {
            text.push('.');
        }
        text.extend(label.iter().map(|&b| char::from(b)));
        rest = tail;
    }
}

/// The smaller of a running minimum and a record's TTL; a TTL with the top
/// bit set counts as 0 (RFC 2181 section 8).
fn min_ttl(current: Option<u32>, raw: u32) -> u32 {
    let ttl = if raw & 0x8000_0000 != 0 { 0 } else { raw };
    current.map_or(ttl, |m| m.min(ttl))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_layout() {
        let q = query(0xbeef, "a.example", RecordType::Aaaa).unwrap();
        assert_eq!(
            q,
            b"\xbe\xef\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x07example\x00\x00\x1c\x00\x01"
        );
    }

    #[test]
    fn a_padded_query_has_one_length_and_the_same_question() {
        for name in ["a.example", "a-rather-long-name.of-several.labels.example"] {
            let q = query(7, name, RecordType::A).unwrap();
            let p = pad(q.clone());
            assert_eq!(p.len(), 128, "{name}");
            // The question as it was; one additional record: OPT with one
            // padding option that ends the message.
            assert_eq!(p[12..q.len()], q[12..]);
            assert_eq!(p[10..12], [0, 1]);
            let opt = &p[q.len()..];
            assert_eq!(opt[..9], [0, 0, 41, 4, 208, 0, 0, 0, 0]);
            let data = usize::from(u16::from_be_bytes([opt[9], opt[10]]));
            assert_eq!(data, opt.len() - 11);
            assert_eq!(opt[11..13], [0, 12]);
            let zeros = usize::from(u16::from_be_bytes([opt[13], opt[14]]));
            assert_eq!(zeros, opt.len() - 15);
            assert!(opt[15..].iter().all(|b| *b == 0));
            // Padded once.
            assert_eq!(pad(p.clone()), p);
        }
        // The longest name there is, and one that fills a block to the byte.
        let long = [&"a".repeat(63); 3].map(String::as_str).join(".") + "." + &"b".repeat(61);
        assert_eq!(pad(query(7, &long, RecordType::A).unwrap()).len() % 128, 0);
        let exact = "c".repeat(63) + "." + &"d".repeat(128 - 12 - 15 - 64 - 6);
        assert_eq!(pad(query(7, &exact, RecordType::A).unwrap()).len(), 128);
        assert_eq!(pad(vec![1, 2, 3]), [1, 2, 3]);
    }

    #[test]
    fn name_text_rejects_dots_inside_labels() {
        assert_eq!(name_text(b"\x03a.b\x00"), None);
        assert_eq!(name_text(b"\x00"), None);
        assert_eq!(name_text(b"\x01a\x01b\x00").as_deref(), Some("a.b"));
    }

    #[test]
    fn ttl_top_bit() {
        assert_eq!(min_ttl(None, 0x7fff_ffff), 0x7fff_ffff);
        assert_eq!(min_ttl(None, 0x8000_0000), 0);
        assert_eq!(min_ttl(Some(5), 7), 5);
    }
}
