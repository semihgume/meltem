//! DNS query builder and response parser: each rule of the module
//! documentation on hand-built messages, every prefix of a response, the seed
//! files and property tests.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use meltem_proto::dns::{
    Answer, Error, MAX_ALIASES, MAX_ANSWERS, MAX_POINTERS, RecordType, parse_response, query,
};
use proptest::collection::vec;
use proptest::prelude::*;

const ID: u16 = 0x2a2a;
const NAME: &str = "www.example.com";

const A: u16 = 1;
const CNAME: u16 = 5;
const TXT: u16 = 16;
const AAAA: u16 = 28;
const IN: u16 = 1;
const CH: u16 = 3;

/// QR, RD and RA set; opcode 0, RCODE 0.
const FLAGS_OK: u16 = 0x8180;
const FLAG_TC: u16 = 0x0200;

/// Offset of the question name, and of `example.com` inside `NAME`.
const QNAME_AT: usize = 12;
const EXAMPLE_AT: usize = 16;
/// Offset of the first answer record after the question for `NAME`.
const ANSWERS_AT: usize = 33;

/// Wire form of a dotted name, uncompressed; `""` is the root.
fn wire(name: &str) -> Vec<u8> {
    let mut out = labels(name);
    out.push(0);
    out
}

/// The labels of a dotted name without the final zero byte, to put a
/// pointer after.
fn labels(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.').filter(|l| !l.is_empty()) {
        out.push(u8::try_from(label.len()).unwrap());
        out.extend_from_slice(label.as_bytes());
    }
    out
}

/// A compression pointer to `offset`.
fn ptr(offset: usize) -> Vec<u8> {
    (0xc000 | u16::try_from(offset).unwrap())
        .to_be_bytes()
        .to_vec()
}

/// `name`'s labels followed by a pointer to `offset`.
fn then_ptr(name: &str, offset: usize) -> Vec<u8> {
    let mut out = labels(name);
    out.extend(ptr(offset));
    out
}

fn v4(d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, d))
}

fn v6(last: u16) -> IpAddr {
    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last))
}

fn octets(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}

/// A message under construction.
#[derive(Clone)]
struct Msg(Vec<u8>);

impl Msg {
    /// A header: id, flags and QDCOUNT, ANCOUNT, NSCOUNT, ARCOUNT.
    fn new(id: u16, flags: u16, counts: [u16; 4]) -> Msg {
        let mut b = Vec::new();
        b.extend(id.to_be_bytes());
        b.extend(flags.to_be_bytes());
        for count in counts {
            b.extend(count.to_be_bytes());
        }
        Msg(b)
    }

    /// The response header and question for (`NAME`, `qtype`), announcing
    /// `an` answer records.
    fn standard(an: u16, qtype: u16) -> Msg {
        let mut m = Msg::new(ID, FLAGS_OK, [1, an, 0, 0]);
        m.question(&wire(NAME), qtype, IN);
        assert_eq!(m.at(), ANSWERS_AT);
        m
    }

    fn at(&self) -> usize {
        self.0.len()
    }

    fn raw(&mut self, bytes: &[u8]) -> usize {
        let at = self.at();
        self.0.extend_from_slice(bytes);
        at
    }

    fn question(&mut self, name: &[u8], qtype: u16, qclass: u16) {
        self.raw(name);
        self.raw(&qtype.to_be_bytes());
        self.raw(&qclass.to_be_bytes());
    }

    /// Append a record; returns the offset of its RDATA.
    fn record(&mut self, owner: &[u8], rtype: u16, class: u16, ttl: u32, rdata: &[u8]) -> usize {
        self.raw(owner);
        self.raw(&rtype.to_be_bytes());
        self.raw(&class.to_be_bytes());
        self.raw(&ttl.to_be_bytes());
        self.raw(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
        self.raw(rdata)
    }

    fn set_u16(&mut self, at: usize, value: u16) {
        self.0[at..at + 2].copy_from_slice(&value.to_be_bytes());
    }

    fn flags(mut self, flags: u16) -> Msg {
        self.set_u16(2, flags);
        self
    }

    fn parse(&self, rtype: RecordType) -> Result<Answer, Error> {
        parse_response(&self.0, ID, NAME, rtype)
    }
}

/// The response a resolver sends for a name behind a CDN: one CNAME and two
/// A records, every name compressed. Returns it and the end offset of each
/// record.
fn cdn_response() -> (Msg, [usize; 3]) {
    let mut m = Msg::standard(3, A);
    let target = m.record(
        &ptr(QNAME_AT),
        CNAME,
        IN,
        300,
        &then_ptr("edge.cdn", EXAMPLE_AT),
    );
    let e1 = m.at();
    m.record(&ptr(target), A, IN, 60, &octets(v4(1)));
    let e2 = m.at();
    m.record(&ptr(target), A, IN, 120, &octets(v4(2)));
    let e3 = m.at();
    (m, [e1, e2, e3])
}

fn answer(rcode: u8, addrs: Vec<IpAddr>, cnames: &[&str], ttl: Option<u32>) -> Answer {
    Answer {
        rcode,
        truncated: false,
        addrs,
        cnames: cnames.iter().map(|s| s.to_string()).collect(),
        ttl,
    }
}

/// What every successful parse satisfies (the fuzz target asserts the same).
fn check_answer(a: &Answer, rtype: RecordType) {
    assert!(a.rcode <= 15);
    if a.rcode != 0 {
        assert!(a.addrs.is_empty() && a.cnames.is_empty() && a.ttl.is_none());
    }
    assert!(a.cnames.len() <= MAX_ALIASES);
    for name in &a.cnames {
        assert!(!name.is_empty() && !name.ends_with('.') && name.len() <= 253);
        assert!(
            name.split('.').all(|l| !l.is_empty()
                && l.len() <= 63
                && l.bytes().all(|b| b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || b == b'-'
                    || b == b'_')),
            "{name:?}"
        );
    }
    assert!(a.addrs.len() <= MAX_ANSWERS);
    for (i, addr) in a.addrs.iter().enumerate() {
        assert_eq!(addr.is_ipv4(), rtype == RecordType::A);
        assert!(!a.addrs[..i].contains(addr), "duplicate {addr}");
    }
    assert_eq!(a.ttl.is_some(), !a.addrs.is_empty() || !a.cnames.is_empty());
    assert!(a.ttl.is_none_or(|t| t <= 0x7fff_ffff));
}

// ----- query -----

/// A decoded query: id, flags, the four counts, the labels, QTYPE, QCLASS.
type Decoded = (u16, u16, [u16; 4], Vec<String>, u16, u16);

/// A deliberately simple decoder for `query` output: no compression, nothing
/// after the question.
fn decode_query(q: &[u8]) -> Decoded {
    let be = |i: usize| u16::from_be_bytes([q[i], q[i + 1]]);
    let mut pos = 12;
    let mut names = Vec::new();
    loop {
        let len = usize::from(q[pos]);
        pos += 1;
        if len == 0 {
            break;
        }
        assert!(len <= 63);
        names.push(String::from_utf8(q[pos..pos + len].to_vec()).unwrap());
        pos += len;
    }
    assert_eq!(q.len(), pos + 4, "bytes after the question");
    (
        be(0),
        be(2),
        [be(4), be(6), be(8), be(10)],
        names,
        be(pos),
        be(pos + 2),
    )
}

fn split_labels(name: &str) -> Vec<String> {
    name.strip_suffix('.')
        .unwrap_or(name)
        .split('.')
        .map(str::to_string)
        .collect()
}

#[test]
fn query_decodes_field_by_field() {
    for (id, name, rtype, code) in [
        (0u16, "example.com", RecordType::A, A),
        (0xffff, "www.Example.COM.", RecordType::Aaaa, AAAA),
        (0x1234, "_dns.resolver.example", RecordType::A, A),
    ] {
        let q = query(id, name, rtype).unwrap();
        let (qid, flags, counts, names, qtype, qclass) = decode_query(&q);
        assert_eq!(qid, id);
        // RD only: QR 0, opcode 0, AA, TC, RA, Z and RCODE 0.
        assert_eq!(flags, 0x0100);
        assert_eq!(counts, [1, 0, 0, 0]);
        assert_eq!(names, split_labels(name), "case is kept");
        assert_eq!(qtype, code);
        assert_eq!(qclass, IN);
        assert_eq!(rtype.code(), code);
    }
}

// ----- rule 1: names -----

fn longest_name() -> String {
    // Three 63-byte labels and a 61-byte one: 255 bytes in wire form.
    let m = "a".repeat(63);
    format!("{m}.{m}.{m}.{}", "b".repeat(61))
}

#[test]
fn rule1_valid_names() {
    let longest = longest_name();
    assert_eq!(wire(&longest).len(), 255);
    let label63 = "c".repeat(63);
    let longest_dot = format!("{longest}.");
    for name in [
        "a",
        "example.com",
        "example.com.",
        "A-b_c.Example.COM",
        "xn--bcher-kva.example",
        "1.2.3.4",
        "-.-",
        label63.as_str(),
        longest.as_str(),
        longest_dot.as_str(),
    ] {
        let q = query(7, name, RecordType::A).unwrap_or_else(|e| panic!("{name:?}: {e}"));
        assert_eq!(decode_query(&q).3, split_labels(name), "{name:?}");
    }
    assert_eq!(
        query(7, "example.com.", RecordType::A),
        query(7, "example.com", RecordType::A)
    );
}

#[test]
fn rule1_invalid_names() {
    let label64 = "a".repeat(64);
    let m = "a".repeat(63);
    // 256 bytes in wire form.
    let too_long = format!("{m}.{m}.{m}.{}", "b".repeat(62));
    assert_eq!(wire(&too_long).len(), 256);
    let too_long_dot = format!("{too_long}.");
    let (response, _) = cdn_response();
    for name in [
        "",
        ".",
        "..",
        "a..b",
        ".a",
        "a.b..",
        "a b",
        "a\tb",
        "b\u{fc}cher.example",
        "caf\u{e9}",
        "a/b",
        "*.example",
        "a*b",
        "a:443",
        "a\0b",
        "[::1]",
        label64.as_str(),
        too_long.as_str(),
        too_long_dot.as_str(),
    ] {
        assert_eq!(
            query(1, name, RecordType::A),
            Err(Error::InvalidName),
            "{name:?}"
        );
        // The name is checked before the message.
        assert_eq!(
            parse_response(&response.0, ID, name, RecordType::A),
            Err(Error::InvalidName),
            "{name:?}"
        );
        assert_eq!(
            parse_response(&[], ID, name, RecordType::A),
            Err(Error::InvalidName)
        );
    }
}

#[test]
fn rule1_names_compare_without_case() {
    let mut m = Msg::new(ID, FLAGS_OK, [1, 2, 0, 0]);
    m.question(&wire("WwW.ExAmPlE.CoM"), A, IN);
    m.record(
        &wire("WWW.example.COM"),
        CNAME,
        IN,
        300,
        &wire("Edge.Example.NET"),
    );
    m.record(&wire("edge.EXAMPLE.net"), A, IN, 60, &octets(v4(5)));
    let got = parse_response(&m.0, ID, "www.EXAMPLE.com", RecordType::A).unwrap();
    assert_eq!(got, answer(0, vec![v4(5)], &["edge.example.net"], Some(60)));
}

// ----- rule 2: header and question checks, in order -----

#[test]
fn rule2_checks_in_order() {
    let (good, _) = cdn_response();
    let parse = |m: &Msg| m.parse(RecordType::A);

    for len in 0..12 {
        assert_eq!(
            parse_response(&good.0[..len], ID, NAME, RecordType::A),
            Err(Error::ShortHeader)
        );
    }

    // QR clear, and a wrong id too: QR is checked first.
    let query_flags = good.clone().flags(0x0100);
    assert_eq!(parse(&query_flags), Err(Error::NotResponse));
    let mut both = query_flags.clone();
    both.set_u16(0, 1);
    assert_eq!(parse(&both), Err(Error::NotResponse));
    // A query sent back as is.
    assert_eq!(
        parse_response(
            &query(ID, NAME, RecordType::A).unwrap(),
            ID,
            NAME,
            RecordType::A
        ),
        Err(Error::NotResponse)
    );

    // Wrong id, and a wrong opcode too.
    let mut id = good.clone();
    id.set_u16(0, 0x2a2b);
    let mismatch = Err(Error::IdMismatch {
        expected: ID,
        found: 0x2a2b,
    });
    assert_eq!(parse(&id), mismatch);
    assert_eq!(parse(&id.clone().flags(FLAGS_OK | 0x1000)), mismatch);

    // Opcodes 1 to 15, with QDCOUNT 2 too.
    for opcode in 1..16u16 {
        let mut m = good.clone().flags(FLAGS_OK | (opcode << 11));
        assert_eq!(parse(&m), Err(Error::Opcode(opcode as u8)));
        m.set_u16(4, 2);
        assert_eq!(parse(&m), Err(Error::Opcode(opcode as u8)));
    }

    // QDCOUNT 0 and 2, the question being wrong too.
    for count in [0u16, 2, 0xffff] {
        let mut m = good.clone();
        m.set_u16(4, count);
        assert_eq!(parse(&m), Err(Error::QuestionCount(count)));
        m.0[13] = b'x';
        assert_eq!(parse(&m), Err(Error::QuestionCount(count)));
    }

    // Another name, with a wrong type too.
    let mut name = good.clone();
    name.0[13] = b'x';
    assert_eq!(parse(&name), Err(Error::QuestionName));
    name.set_u16(29, AAAA);
    assert_eq!(parse(&name), Err(Error::QuestionName));
    // A longer or shorter name.
    for other in ["www.example.com.example", "example.com", "ww.example.com"] {
        assert_eq!(
            parse_response(&good.0, ID, other, RecordType::A),
            Err(Error::QuestionName),
            "{other}"
        );
    }

    // Another type, with a wrong class too.
    let mut qtype = good.clone();
    qtype.set_u16(29, AAAA);
    qtype.set_u16(31, CH);
    assert_eq!(parse(&qtype), Err(Error::QuestionType(AAAA)));
    assert_eq!(good.parse(RecordType::Aaaa), Err(Error::QuestionType(A)));

    // Class CH.
    let mut class = good.clone();
    class.set_u16(31, CH);
    assert_eq!(parse(&class), Err(Error::QuestionClass(CH)));

    // The message ends inside the question.
    for len in 12..ANSWERS_AT {
        assert_eq!(
            parse_response(&good.0[..len], ID, NAME, RecordType::A),
            Err(Error::Truncated),
            "{len}"
        );
    }
}

// ----- rule 3: compression pointers -----

#[test]
fn rule3_cdn_response_with_pointers() {
    let (m, _) = cdn_response();
    assert_eq!(
        m.parse(RecordType::A).unwrap(),
        answer(0, vec![v4(1), v4(2)], &["edge.cdn.example.com"], Some(60))
    );
}

#[test]
fn rule3_question_name_may_point_into_the_header() {
    // NSCOUNT 0x0161 and ARCOUNT 0 read as the name "a" at offset 8; the
    // authority and additional sections are never read.
    let mut m = Msg::new(ID, FLAGS_OK, [1, 1, 0x0161, 0]);
    m.question(&ptr(8), A, IN);
    // Two pointers: to the question, and from there into the header.
    m.record(&ptr(QNAME_AT), A, IN, 60, &octets(v4(9)));
    let got = parse_response(&m.0, ID, "a", RecordType::A).unwrap();
    assert_eq!(got, answer(0, vec![v4(9)], &[], Some(60)));
}

#[test]
fn rule3_pointer_to_itself() {
    let mut m = Msg::standard(1, A);
    m.record(&ptr(ANSWERS_AT), A, IN, 60, &octets(v4(1)));
    assert_eq!(m.parse(RecordType::A), Err(Error::BadPointer));

    let mut q = Msg::new(ID, FLAGS_OK, [1, 0, 0, 0]);
    q.question(&ptr(QNAME_AT), A, IN);
    assert_eq!(q.parse(RecordType::A), Err(Error::BadPointer));
}

#[test]
fn rule3_forward_pointer() {
    // Owner name pointing past itself.
    let mut m = Msg::standard(2, A);
    m.record(&ptr(ANSWERS_AT + 20), A, IN, 60, &octets(v4(1)));
    m.record(&ptr(QNAME_AT), A, IN, 60, &octets(v4(2)));
    assert_eq!(m.parse(RecordType::A), Err(Error::BadPointer));

    // The question name pointing forward.
    let mut q = Msg::new(ID, FLAGS_OK, [1, 0, 0, 0]);
    q.question(&ptr(20), A, IN);
    q.raw(&wire(NAME));
    assert_eq!(q.parse(RecordType::A), Err(Error::BadPointer));

    // A CNAME target pointing to the next record's owner.
    let mut c = Msg::standard(2, A);
    let rdata = c.record(&ptr(QNAME_AT), CNAME, IN, 300, &[0, 0]);
    let next = c.at();
    c.0[rdata..rdata + 2].copy_from_slice(&ptr(next));
    c.record(&wire("edge.example.net"), A, IN, 60, &octets(v4(1)));
    assert_eq!(c.parse(RecordType::A), Err(Error::BadPointer));
}

#[test]
fn rule3_pointer_into_the_same_name() {
    // "a" then a pointer back to the "a" label: a loop.
    let mut m = Msg::standard(1, A);
    let mut owner = labels("a");
    owner.extend(ptr(ANSWERS_AT));
    m.record(&owner, A, IN, 60, &octets(v4(1)));
    assert_eq!(m.parse(RecordType::A), Err(Error::BadPointer));
}

#[test]
fn rule3_pointer_must_go_below_the_last_landing() {
    // A TXT record holds a pointer at `s` to `s + 2`, where the name "b"
    // starts. The second record's owner points to `s`: the second jump goes
    // forward from where the first landed, though still before the owner.
    let mut m = Msg::standard(2, A);
    let s = m.record(&ptr(QNAME_AT), TXT, IN, 60, &[0, 0, 1, b'b', 0]);
    m.0[s..s + 2].copy_from_slice(&ptr(s + 2));
    m.record(&ptr(s), A, IN, 60, &octets(v4(1)));
    assert_eq!(m.parse(RecordType::A), Err(Error::BadPointer));
}

/// The A record's owner reaches the question name through `jumps` pointers,
/// all but the first inside a TXT record's RDATA.
fn pointer_chain(jumps: usize) -> Msg {
    let mut m = Msg::standard(2, A);
    // RDATA starts after the TXT owner pointer and the fixed fields.
    let start = ANSWERS_AT + 2 + 10;
    let mut rdata = ptr(QNAME_AT);
    for k in 1..jumps - 1 {
        rdata.extend(ptr(start + 2 * (k - 1)));
    }
    let at = m.record(&ptr(QNAME_AT), TXT, IN, 60, &rdata);
    assert_eq!(at, start);
    m.record(&ptr(start + 2 * (jumps - 2)), A, IN, 60, &octets(v4(3)));
    m
}

#[test]
fn rule3_pointer_limit() {
    let ok = pointer_chain(MAX_POINTERS).parse(RecordType::A).unwrap();
    assert_eq!(ok.addrs, vec![v4(3)]);
    assert_eq!(
        pointer_chain(MAX_POINTERS + 1).parse(RecordType::A),
        Err(Error::TooManyPointers)
    );
}

#[test]
fn rule3_reserved_label_kinds() {
    for first in [0x40u8, 0x41, 0x7f, 0x80, 0xbf] {
        let mut m = Msg::standard(1, A);
        m.record(&[first, 0, 0], A, IN, 60, &octets(v4(1)));
        assert_eq!(m.parse(RecordType::A), Err(Error::BadLabel), "{first:#x}");
    }
}

#[test]
fn rule3_names_in_the_message_are_at_most_255_bytes() {
    let m63 = "a".repeat(63);
    for (last, want) in [(45, Ok(())), (46, Err(Error::NameTooLong))] {
        // 3 * 64 + 1 + last + 17 (the question name through a pointer).
        let mut owner = labels(&format!("{m63}.{m63}.{m63}.{}", "b".repeat(last)));
        owner.extend(ptr(QNAME_AT));
        let mut m = Msg::standard(1, A);
        m.record(&owner, A, IN, 60, &octets(v4(1)));
        assert_eq!(m.parse(RecordType::A).map(|_| ()), want, "{last}");
    }
    // Uncompressed: four 63-byte labels are 257 bytes.
    let mut m = Msg::standard(1, A);
    m.record(
        &wire(&format!("{m63}.{m63}.{m63}.{m63}")),
        A,
        IN,
        60,
        &octets(v4(1)),
    );
    assert_eq!(m.parse(RecordType::A), Err(Error::NameTooLong));
    // The longest name is accepted as an owner.
    let mut m = Msg::standard(1, A);
    m.record(&wire(&longest_name()), A, IN, 60, &octets(v4(1)));
    assert_eq!(m.parse(RecordType::A).unwrap().addrs, Vec::<IpAddr>::new());
}

// ----- rule 4: the answer section -----

#[test]
fn rule4_at_most_64_answers() {
    let mut m = Msg::standard(64, A);
    for d in 0..64u8 {
        m.record(&ptr(QNAME_AT), A, IN, 60, &octets(v4(d)));
    }
    let got = m.parse(RecordType::A).unwrap();
    assert_eq!(got.addrs, (0..64).map(v4).collect::<Vec<_>>());

    m.set_u16(6, 65);
    m.record(&ptr(QNAME_AT), A, IN, 60, &octets(v4(64)));
    assert_eq!(m.parse(RecordType::A), Err(Error::TooManyAnswers(65)));

    // Rejected from the count alone.
    let huge = Msg::standard(0xffff, A);
    assert_eq!(
        huge.parse(RecordType::A),
        Err(Error::TooManyAnswers(0xffff))
    );
}

#[test]
fn rule4_stops_after_ancount() {
    // ANCOUNT 1, then a second A record and bytes that parse as nothing:
    // none of it is read.
    let mut m = Msg::new(ID, FLAGS_OK, [1, 1, 1, 1]);
    m.question(&wire(NAME), A, IN);
    m.record(&ptr(QNAME_AT), A, IN, 60, &octets(v4(1)));
    m.record(&ptr(QNAME_AT), A, IN, 60, &octets(v4(2)));
    m.raw(&[0xff; 7]);
    assert_eq!(
        m.parse(RecordType::A).unwrap(),
        answer(0, vec![v4(1)], &[], Some(60))
    );
}

#[test]
fn rule4_rdata_inside_the_message() {
    // RDLENGTH one byte longer than what is left, for an ignored type too.
    for rtype in [A, TXT] {
        let mut m = Msg::standard(1, A);
        let rdata = m.record(&ptr(QNAME_AT), rtype, IN, 60, &octets(v4(1)));
        m.set_u16(rdata - 2, 5);
        assert_eq!(m.parse(RecordType::A), Err(Error::Truncated), "{rtype}");
        m.set_u16(rdata - 2, 0xffff);
        assert_eq!(m.parse(RecordType::A), Err(Error::Truncated), "{rtype}");
    }
    // ANCOUNT 2 with one record and TC clear.
    let mut m = Msg::standard(2, A);
    m.record(&ptr(QNAME_AT), A, IN, 60, &octets(v4(1)));
    assert_eq!(m.parse(RecordType::A), Err(Error::Truncated));
}

// ----- rule 5: following CNAMEs -----

#[test]
fn rule5_records_in_reverse_order() {
    // www -> a1 -> a2, the records in the opposite order.
    let mut m = Msg::standard(4, A);
    let a2 = m.record(&wire("a2.example.net"), A, IN, 60, &octets(v4(7)));
    let a2_owner = a2 - 10 - wire("a2.example.net").len();
    m.record(&wire("a1.example.net"), CNAME, IN, 300, &ptr(a2_owner));
    m.record(&wire("a2.example.net"), A, IN, 60, &octets(v4(8)));
    m.record(&ptr(QNAME_AT), CNAME, IN, 300, &wire("a1.example.net"));
    assert_eq!(
        m.parse(RecordType::A).unwrap(),
        answer(
            0,
            vec![v4(7), v4(8)],
            &["a1.example.net", "a2.example.net"],
            Some(60)
        )
    );
}

#[test]
fn rule5_other_owner_is_ignored() {
    let mut m = Msg::standard(1, A);
    m.record(&wire("other.example.com"), A, IN, 60, &octets(v4(1)));
    assert_eq!(
        m.parse(RecordType::A).unwrap(),
        answer(0, vec![], &[], None)
    );
}

#[test]
fn rule5_other_types_and_classes_are_ignored() {
    let mut m = Msg::standard(6, A);
    m.record(&ptr(QNAME_AT), AAAA, IN, 60, &octets(v6(1)));
    // A wrong length matters only for the asked type.
    m.record(&ptr(QNAME_AT), AAAA, IN, 60, &octets(v4(1)));
    m.record(&ptr(QNAME_AT), TXT, IN, 60, b"\x05hello");
    // Class CH: ignored whatever its RDATA.
    m.record(&ptr(QNAME_AT), A, CH, 60, b"\x02ch\x00\x00\x01");
    m.record(&ptr(QNAME_AT), CNAME, CH, 60, &wire("chaos.example"));
    m.record(&ptr(QNAME_AT), A, IN, 60, &octets(v4(4)));
    assert_eq!(
        m.parse(RecordType::A).unwrap(),
        answer(0, vec![v4(4)], &[], Some(60))
    );
}

#[test]
fn rule5_addresses_of_the_final_name_only() {
    // An A record for the question name next to a CNAME for it: only the
    // target's addresses count.
    let mut m = Msg::standard(3, A);
    m.record(&ptr(QNAME_AT), A, IN, 5, &octets(v4(1)));
    let target = m.record(&ptr(QNAME_AT), CNAME, IN, 300, &wire("edge.example.net"));
    m.record(&ptr(target), A, IN, 60, &octets(v4(2)));
    assert_eq!(
        m.parse(RecordType::A).unwrap(),
        answer(0, vec![v4(2)], &["edge.example.net"], Some(60))
    );
}

/// `NAME` -> c1.example.com -> ... -> cN.example.com, then an A record for
/// the last alias.
fn alias_chain(aliases: usize) -> Msg {
    let mut m = Msg::standard(u16::try_from(aliases + 1).unwrap(), A);
    let mut owner = ptr(QNAME_AT);
    for i in 1..=aliases {
        let rdata = m.record(
            &owner,
            CNAME,
            IN,
            300,
            &then_ptr(&format!("c{i}"), EXAMPLE_AT),
        );
        owner = ptr(rdata);
    }
    m.record(&owner, A, IN, 60, &octets(v4(1)));
    m
}

#[test]
fn rule5_alias_limit() {
    let got = alias_chain(MAX_ALIASES).parse(RecordType::A).unwrap();
    let want: Vec<String> = (1..=MAX_ALIASES)
        .map(|i| format!("c{i}.example.com"))
        .collect();
    assert_eq!(got.cnames, want);
    assert_eq!(got.addrs, vec![v4(1)]);
    assert_eq!(
        alias_chain(MAX_ALIASES + 1).parse(RecordType::A),
        Err(Error::TooManyAliases)
    );
}

#[test]
fn rule5_cname_loops_are_errors() {
    let mut own = Msg::standard(1, A);
    own.record(&ptr(QNAME_AT), CNAME, IN, 300, &ptr(QNAME_AT));
    assert_eq!(own.parse(RecordType::A), Err(Error::TooManyAliases));

    let mut two = Msg::standard(2, A);
    let x = two.record(&ptr(QNAME_AT), CNAME, IN, 300, &wire("x.example.com"));
    two.record(&ptr(x), CNAME, IN, 300, &ptr(QNAME_AT));
    assert_eq!(two.parse(RecordType::A), Err(Error::TooManyAliases));
}

#[test]
fn rule5_wrong_rdata_length() {
    for (len, rtype, code) in [
        (0usize, RecordType::A, A),
        (3, RecordType::A, A),
        (5, RecordType::A, A),
        (16, RecordType::A, A),
        (4, RecordType::Aaaa, AAAA),
        (15, RecordType::Aaaa, AAAA),
        (17, RecordType::Aaaa, AAAA),
    ] {
        // For the question name, and for an owner that is not used.
        for owner in [ptr(QNAME_AT), wire("other.example.com")] {
            let mut m = Msg::standard(1, code);
            m.record(&owner, code, IN, 60, &vec![1; len]);
            assert_eq!(
                m.parse(rtype),
                Err(Error::RdataLength {
                    rtype: code,
                    len: len as u16
                }),
                "{code} {len}"
            );
        }
    }
}

#[test]
fn rule5_duplicates_removed_in_order() {
    let mut m = Msg::standard(4, A);
    for d in [3, 1, 3, 2] {
        m.record(&ptr(QNAME_AT), A, IN, 60, &octets(v4(d)));
    }
    assert_eq!(
        m.parse(RecordType::A).unwrap().addrs,
        vec![v4(3), v4(1), v4(2)]
    );
}

#[test]
fn rule5_bad_cname_rdata() {
    let mut name_and_byte = wire("edge.example.net");
    name_and_byte.push(0);
    let cases: Vec<(&str, Vec<u8>, u16)> = vec![
        ("trailing byte", name_and_byte, 0),
        ("root target", vec![0], 0),
        ("wildcard label", wire("*.example.net"), 0),
        ("dot inside a label", b"\x03a.b\x00".to_vec(), 0),
        ("empty RDATA", vec![], 0),
        // RDLENGTH shorter than the name: it runs into the A record.
        ("name overruns RDATA", wire("edge.example.net"), 3),
    ];
    for (what, rdata, rdlength) in cases {
        let mut m = Msg::standard(2, A);
        let at = m.record(&ptr(QNAME_AT), CNAME, IN, 300, &rdata);
        if rdlength != 0 {
            m.set_u16(at - 2, rdlength);
            m.0.truncate(at + usize::from(rdlength));
        }
        m.record(&ptr(QNAME_AT), A, IN, 60, &octets(v4(1)));
        assert_eq!(m.parse(RecordType::A), Err(Error::BadCname), "{what}");
    }
    // A broken CNAME for an owner outside the chain is ignored.
    let mut m = Msg::standard(2, A);
    m.record(&wire("other.example.com"), CNAME, IN, 300, &[0, 0, 0]);
    m.record(&ptr(QNAME_AT), A, IN, 60, &octets(v4(1)));
    assert_eq!(m.parse(RecordType::A).unwrap().addrs, vec![v4(1)]);
}

#[test]
fn aaaa_answer() {
    let mut m = Msg::standard(3, AAAA);
    m.record(&ptr(QNAME_AT), AAAA, IN, 300, &octets(v6(1)));
    m.record(&ptr(QNAME_AT), A, IN, 300, &octets(v4(1)));
    m.record(&ptr(QNAME_AT), AAAA, IN, 200, &octets(v6(2)));
    assert_eq!(
        m.parse(RecordType::Aaaa).unwrap(),
        answer(0, vec![v6(1), v6(2)], &[], Some(200))
    );
}

// ----- rule 6: RCODE and TC -----

#[test]
fn rule6_nonzero_rcode() {
    // NXDOMAIN with a CNAME in the answer section: not read.
    let mut m = Msg::standard(1, A).flags(FLAGS_OK | 3);
    m.record(&ptr(QNAME_AT), CNAME, IN, 300, &wire("gone.example.net"));
    assert_eq!(
        m.parse(RecordType::A).unwrap(),
        answer(3, vec![], &[], None)
    );

    // SERVFAIL with a huge ANCOUNT and garbage after the question.
    let mut m = Msg::standard(0xffff, A).flags(FLAGS_OK | 2);
    m.raw(&[0xc0, 0xff, 0x40]);
    assert_eq!(
        m.parse(RecordType::A).unwrap(),
        answer(2, vec![], &[], None)
    );

    // REFUSED with TC.
    let m = Msg::standard(0, A).flags(FLAGS_OK | FLAG_TC | 5);
    let got = m.parse(RecordType::A).unwrap();
    assert_eq!((got.rcode, got.truncated), (5, true));
}

#[test]
fn rule6_nonzero_rcode_still_checks_header_and_question() {
    let nx = Msg::standard(0, A).flags(FLAGS_OK | 3);
    let mut id = nx.clone();
    id.set_u16(0, 1);
    assert!(matches!(
        id.parse(RecordType::A),
        Err(Error::IdMismatch { .. })
    ));
    assert_eq!(
        nx.clone().flags(0x0103).parse(RecordType::A),
        Err(Error::NotResponse)
    );
    let mut name = nx.clone();
    name.0[13] = b'x';
    assert_eq!(name.parse(RecordType::A), Err(Error::QuestionName));
    assert_eq!(nx.parse(RecordType::Aaaa), Err(Error::QuestionType(A)));
    assert_eq!(
        parse_response(&nx.0[..20], ID, NAME, RecordType::A),
        Err(Error::Truncated)
    );
}

#[test]
fn rule6_truncated_returns_what_parses() {
    let mut m = Msg::standard(3, A).flags(FLAGS_OK | FLAG_TC);
    m.record(&ptr(QNAME_AT), A, IN, 60, &octets(v4(1)));
    m.record(&ptr(QNAME_AT), A, IN, 30, &octets(v4(2)));
    let two = m.at();
    m.record(&ptr(QNAME_AT), A, IN, 1, &octets(v4(3)));
    let full = m.at();

    let mut want = answer(0, vec![v4(1), v4(2), v4(3)], &[], Some(1));
    want.truncated = true;
    assert_eq!(m.parse(RecordType::A).unwrap(), want);

    let mut want = answer(0, vec![v4(1), v4(2)], &[], Some(30));
    want.truncated = true;
    for cut in [two, two + 1, full - 1] {
        let got = parse_response(&m.0[..cut], ID, NAME, RecordType::A);
        assert_eq!(got.as_ref(), Ok(&want), "{cut}");
    }
    // Without TC the same cut is an error.
    let plain = m.clone().flags(FLAGS_OK);
    assert_eq!(
        parse_response(&plain.0[..two], ID, NAME, RecordType::A),
        Err(Error::Truncated)
    );
}

// ----- rule 7: TTL -----

#[test]
fn rule7_smallest_ttl_of_the_records_used() {
    // The CNAME's TTL is the smallest.
    let mut m = Msg::standard(3, A);
    let t = m.record(&ptr(QNAME_AT), CNAME, IN, 10, &wire("edge.example.net"));
    m.record(&ptr(t), A, IN, 60, &octets(v4(1)));
    // A smaller TTL on a record that is not used does not count.
    m.record(&wire("other.example.net"), A, IN, 1, &octets(v4(2)));
    assert_eq!(m.parse(RecordType::A).unwrap().ttl, Some(10));

    // A CNAME and no address: its TTL.
    let mut m = Msg::standard(1, A);
    m.record(&ptr(QNAME_AT), CNAME, IN, 77, &wire("edge.example.net"));
    assert_eq!(
        m.parse(RecordType::A).unwrap(),
        answer(0, vec![], &["edge.example.net"], Some(77))
    );

    // A duplicate address still counts.
    let mut m = Msg::standard(2, A);
    m.record(&ptr(QNAME_AT), A, IN, 60, &octets(v4(1)));
    m.record(&ptr(QNAME_AT), A, IN, 6, &octets(v4(1)));
    assert_eq!(
        m.parse(RecordType::A).unwrap(),
        answer(0, vec![v4(1)], &[], Some(6))
    );
}

#[test]
fn rule7_top_bit_counts_as_zero() {
    for (raw, want) in [
        (0x7fff_ffffu32, 0x7fff_ffffu32),
        (0x8000_0000, 0),
        (0xffff_ffff, 0),
        (0, 0),
    ] {
        let mut m = Msg::standard(1, A);
        m.record(&ptr(QNAME_AT), A, IN, raw, &octets(v4(1)));
        assert_eq!(m.parse(RecordType::A).unwrap().ttl, Some(want), "{raw:#x}");
    }
}

#[test]
fn rule7_no_ttl_without_records_used() {
    // NODATA: NOERROR and no answer.
    let m = Msg::standard(0, A);
    assert_eq!(
        m.parse(RecordType::A).unwrap(),
        answer(0, vec![], &[], None)
    );
    let mut m = Msg::standard(1, A);
    m.record(&ptr(QNAME_AT), TXT, IN, 5, b"\x01x");
    assert_eq!(m.parse(RecordType::A).unwrap().ttl, None);
}

// ----- rule 8: prefixes, bounds -----

#[test]
fn rule8_every_prefix() {
    let (m, [e1, e2, e3]) = cdn_response();
    assert_eq!(e3, m.at());

    // TC clear: every prefix is an error.
    for cut in 0..m.at() {
        let got = parse_response(&m.0[..cut], ID, NAME, RecordType::A);
        assert!(got.is_err(), "prefix {cut}: {got:?}");
    }

    // TC set: every prefix that holds the question parses, with the records
    // wholly inside it and no others.
    let tc = m.clone().flags(FLAGS_OK | FLAG_TC);
    for cut in 0..tc.at() {
        let got = parse_response(&tc.0[..cut], ID, NAME, RecordType::A);
        if cut < ANSWERS_AT {
            assert!(got.is_err(), "prefix {cut}: {got:?}");
            continue;
        }
        let got = got.unwrap_or_else(|e| panic!("prefix {cut}: {e}"));
        check_answer(&got, RecordType::A);
        assert!(got.truncated);
        let cnames: &[&str] = if cut >= e1 {
            &["edge.cdn.example.com"]
        } else {
            &[]
        };
        let addrs: Vec<IpAddr> = [(e2, v4(1)), (e3, v4(2))]
            .into_iter()
            .filter(|&(end, _)| end <= cut)
            .map(|(_, a)| a)
            .collect();
        let ttl = match cut {
            c if c < e1 => None,
            c if c < e2 => Some(300),
            _ => Some(60),
        };
        let mut want = answer(0, addrs, cnames, ttl);
        want.truncated = true;
        assert_eq!(got, want, "prefix {cut}");
    }
}

#[test]
fn display_is_informative() {
    assert_eq!(Error::InvalidName.to_string(), "invalid DNS name");
    assert_eq!(
        Error::IdMismatch {
            expected: 0x2a2a,
            found: 1
        }
        .to_string(),
        "DNS response id 0x0001 does not match the query id 0x2a2a"
    );
    assert_eq!(
        Error::TooManyAnswers(65).to_string(),
        "DNS response has 65 answer records, more than 64"
    );
    assert_eq!(
        Error::RdataLength { rtype: 1, len: 5 }.to_string(),
        "malformed DNS response: type 1 record with 5 bytes of data"
    );
    for e in [
        Error::ShortHeader,
        Error::NotResponse,
        Error::Opcode(2),
        Error::QuestionCount(2),
        Error::QuestionName,
        Error::QuestionType(28),
        Error::QuestionClass(3),
        Error::Truncated,
        Error::BadPointer,
        Error::TooManyPointers,
        Error::BadLabel,
        Error::NameTooLong,
        Error::TooManyAliases,
        Error::BadCname,
    ] {
        let text = e.to_string();
        assert!(text.contains("DNS") || text.contains("CNAME"), "{text}");
    }
}

// ----- seed files -----

/// The answer each seed file gives, and the type it is parsed for.
fn seed_expectations() -> Vec<(&'static str, RecordType, Answer)> {
    let truncated = |mut a: Answer| {
        a.truncated = true;
        a
    };
    vec![
        (
            "cname-a.bin",
            RecordType::A,
            answer(0, vec![v4(1), v4(2)], &["edge.cdn.example.com"], Some(60)),
        ),
        (
            "aaaa.bin",
            RecordType::Aaaa,
            answer(0, vec![v6(1), v6(2)], &[], Some(300)),
        ),
        ("nxdomain.bin", RecordType::A, answer(3, vec![], &[], None)),
        (
            "truncated.bin",
            RecordType::A,
            truncated(answer(0, vec![v4(10), v4(11)], &[], Some(60))),
        ),
        (
            "reverse-order.bin",
            RecordType::A,
            answer(
                0,
                vec!["198.51.100.7".parse().unwrap()],
                &["edge.example.net"],
                Some(30),
            ),
        ),
    ]
}

#[test]
fn seed_files_parse() {
    let expected = seed_expectations();
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/dns-response");
    let mut count = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "bin") {
            continue;
        }
        let file = path.file_name().unwrap().to_str().unwrap();
        let buf = std::fs::read(&path).unwrap();
        let (_, rtype, want) = expected
            .iter()
            .find(|e| e.0 == file)
            .unwrap_or_else(|| panic!("{file}: no expected values"));
        let got = parse_response(&buf, ID, NAME, *rtype).unwrap_or_else(|e| panic!("{file}: {e}"));
        check_answer(&got, *rtype);
        assert_eq!(&got, want, "{file}");
        for cut in 0..buf.len() {
            if let Ok(a) = parse_response(&buf[..cut], ID, NAME, *rtype) {
                check_answer(&a, *rtype);
                assert!(
                    a.addrs.iter().all(|x| want.addrs.contains(x)),
                    "{file} {cut}"
                );
            }
        }
        count += 1;
    }
    assert_eq!(count, expected.len(), "seed files");
}

// ----- property tests -----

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

fn host_name() -> impl Strategy<Value = String> {
    (vec("[A-Za-z0-9_-]{1,63}", 1..6), any::<bool>())
        .prop_filter("at most 255 bytes in wire form", |(labels, _)| {
            labels.iter().map(|l| l.len() + 1).sum::<usize>() < 255
        })
        .prop_map(|(labels, dot)| {
            let name = labels.join(".");
            if dot { format!("{name}.") } else { name }
        })
}

fn parse_both(buf: &[u8]) {
    for rtype in [RecordType::A, RecordType::Aaaa] {
        if let Ok(a) = parse_response(buf, ID, NAME, rtype) {
            check_answer(&a, rtype);
        }
    }
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn query_round_trips(id in any::<u16>(), name in host_name(), aaaa in any::<bool>(),
                         flip in vec(any::<bool>(), 0..300), last in any::<u8>()) {
        let rtype = if aaaa { RecordType::Aaaa } else { RecordType::A };
        let q = query(id, &name, rtype).unwrap();
        let (qid, flags, counts, names, qtype, qclass) = decode_query(&q);
        prop_assert_eq!(qid, id);
        prop_assert_eq!(flags, 0x0100);
        prop_assert_eq!(counts, [1, 0, 0, 0]);
        prop_assert_eq!(names, split_labels(&name));
        prop_assert_eq!(qtype, rtype.code());
        prop_assert_eq!(qclass, IN);

        // Echo it as a response, the question's letters in another case,
        // with one address record for the question name.
        let mut r = q.clone();
        r[2] |= 0x80;
        r[7] = 1;
        let qend = r.len() - 4;
        for (byte, &f) in r[12..qend].iter_mut().zip(&flip) {
            if f && byte.is_ascii_alphabetic() {
                *byte ^= 0x20;
            }
        }
        let addr = if aaaa { v6(u16::from(last)) } else { v4(last) };
        let mut m = Msg(r);
        m.record(&ptr(QNAME_AT), rtype.code(), IN, 60, &octets(addr));
        let got = parse_response(&m.0, id, &name, rtype).unwrap();
        prop_assert_eq!(got, answer(0, vec![addr], &[], Some(60)));
    }

    #[test]
    fn random_bytes_never_panic(buf in vec(any::<u8>(), 0..600)) {
        parse_both(&buf);
    }

    #[test]
    fn random_answer_sections_never_panic(
        flags in any::<u16>(),
        an in 0u16..70,
        aaaa in any::<bool>(),
        tail in vec(any::<u8>(), 0..400),
    ) {
        let flags = (flags | 0x8000) & !0x7800;
        let mut m = Msg::new(ID, flags, [1, an, 0, 0]);
        m.question(&wire(NAME), if aaaa { AAAA } else { A }, IN);
        m.raw(&tail);
        parse_both(&m.0);
    }

    #[test]
    fn mutated_responses_never_panic(
        edits in vec((any::<usize>(), any::<u8>()), 1..8),
        cut in any::<usize>(),
    ) {
        let (m, _) = cdn_response();
        let mut buf = m.0;
        for (at, byte) in edits {
            let at = at % buf.len();
            buf[at] = byte;
        }
        parse_both(&buf);
        parse_both(&buf[..cut % (buf.len() + 1)]);
    }
}
