//! Plan compilation: stage-1 transforms, then segment operations.

use meltem_proto::http;
use meltem_proto::marker::{self, Markers};
use meltem_proto::tls::{self, ClientHello, RECORD_HEADER_LEN};

use crate::{
    Base, DEFAULT_FAKE_TTL, Fake, FakePayload, FakeTtl, HttpMod, Marker, Op, Plan, Position,
    RandomKind, SkipReason, Step, TlsMod,
};

/// Compile `ops` against the first bytes of a connection.
///
/// Stage 1 applies the payload transforms (`tlsminor`, `http-mod`, `tlsrec`)
/// in list order; each one works on the buffer as transformed so far, which
/// is re-parsed after every transform. Stage 2 resolves the segment
/// operations (`split`, `disorder`, `oob`, `disoob`, `fake`) against the
/// final buffer, sorts them by offset and emits the steps: each operation
/// owns the part that ends at its offset; the rest is sent normally. A
/// `fake` also yields the bytes sent in place of its part ([`Plan::fake`]);
/// their random parts are placeholders until [`Plan::fill_random`]. Never fails: an
/// operation that cannot apply is skipped with a reason, and an empty op
/// list yields [`Plan::passthrough`].
pub fn compile(ops: &[Op], first: &[u8]) -> Plan {
    let mut data = first.to_vec();
    let mut applied = Vec::new();
    let mut skipped = Vec::new();

    for (i, op) in ops.iter().enumerate() {
        let result = match *op {
            Op::Fake(_) | Op::UdpFake(_) => continue,
            Op::Tlsrec { at } => split_record(&data, at),
            Op::Tlsminor { value } => set_tls_minor(&data, value),
            Op::HttpMod(m) => modify_http(&data, m),
            _ => continue,
        };
        match result {
            Ok(next) => {
                data = next;
                applied.push(i);
            }
            Err(reason) => skipped.push((i, reason)),
        }
    }

    let view = View::new(&data);
    let mut cuts: Vec<Cut> = Vec::new();
    for (i, op) in ops.iter().enumerate() {
        let (at, ttl, oob, fake) = match *op {
            Op::Split { at } => (at, None, None, None),
            Op::Disorder { at, ttl } => (at, Some(ttl), None, None),
            Op::Oob { at, byte } => (at, None, Some(byte), None),
            Op::Disoob { at, ttl, byte } => (at, Some(ttl), Some(byte), None),
            Op::Fake(ref f) => {
                let ttl = f.ttl.map(|t| match t {
                    FakeTtl::Fixed(ttl) => ttl,
                    FakeTtl::Auto => DEFAULT_FAKE_TTL,
                });
                (f.at, ttl, None, Some(f))
            }
            Op::Tlsrec { .. } | Op::Tlsminor { .. } | Op::HttpMod(_) | Op::UdpFake(_) => continue,
        };
        // A fake of everything (the name can be the last of the hello: some
        // clients shuffle their extensions) leaves the last byte: a part has
        // to follow, which makes the server ask for the lost one at once.
        let resolved = match view.resolve(at) {
            Err(SkipReason::OutOfRange { offset, len })
                if fake.is_some() && len > 1 && usize::try_from(offset) == Ok(len) =>
            {
                Ok(len.saturating_sub(1))
            }
            other => other,
        };
        match resolved {
            Ok(off) if cuts.iter().any(|c| c.offset == off) => {
                skipped.push((i, SkipReason::DuplicateOffset(off)));
            }
            Ok(offset) => cuts.push(Cut {
                offset,
                ttl,
                oob,
                fake,
            }),
            Err(reason) => skipped.push((i, reason)),
        }
    }
    cuts.sort_by_key(|c| c.offset);

    let mut steps = Vec::new();
    let mut fake = Vec::new();
    let mut random: Vec<(usize, RandomKind)> = Vec::new();
    let mut prev = 0;
    for cut in cuts {
        let md5sig = cut.fake.is_some_and(|f| f.md5sig);
        if let Some(t) = cut.ttl {
            steps.push(Step::SetTtl(t));
        }
        if md5sig {
            steps.push(Step::SetMd5Sig);
        }
        let part = prev..cut.offset;
        steps.push(match (cut.oob, cut.fake) {
            (_, Some(f)) => {
                fake.resize(data.len(), 0);
                fake_part(f, &view, part.clone(), &mut fake, &mut random);
                let last = part.end.saturating_sub(1);
                if !matches!(f.payload, FakePayload::File { .. })
                    && view.name_offsets().last().is_some_and(|end| last < *end)
                    && let (Some(slot), Some(real)) = (fake.get_mut(last), data.get(last))
                {
                    *slot = *real;
                    random.retain(|(offset, _)| *offset != last);
                }
                Step::SendFake(part)
            }
            (Some(byte), None) => Step::SendOob(part, byte),
            (None, None) => Step::Send(part),
        });
        steps.push(Step::WaitSent);
        if cut.ttl.is_some() || md5sig {
            steps.push(Step::Restore);
        }
        prev = cut.offset;
    }
    if prev < data.len() {
        steps.push(Step::Send(prev..data.len()));
    }
    skipped.sort_by_key(|s| s.0);
    let fake_random = ranges(random);

    Plan {
        data,
        steps,
        fake,
        fake_random,
        applied,
        skipped,
    }
}

/// A resolved segment operation: the part ending at `offset` is sent with
/// TTL `ttl` (if set) and urgent byte `oob` (if set), or as the fake bytes
/// of `fake`.
struct Cut<'a> {
    offset: usize,
    ttl: Option<u8>,
    oob: Option<u8>,
    fake: Option<&'a Fake>,
}

/// Write the bytes `op` sends in place of `data[part]` to `fake[part]`, and
/// note the offsets that are to be random in `random`.
fn fake_part(
    op: &Fake,
    view: &View<'_>,
    part: core::ops::Range<usize>,
    fake: &mut [u8],
    random: &mut Vec<(usize, RandomKind)>,
) {
    let mut put = |offset: usize, byte: u8, kind: Option<RandomKind>| {
        if !part.contains(&offset) {
            return;
        }
        if let Some(slot) = fake.get_mut(offset) {
            *slot = byte;
        }
        if let Some(kind) = kind {
            random.push((offset, kind));
        }
    };
    let all_random = |put: &mut dyn FnMut(usize, u8, Option<RandomKind>)| {
        for offset in part.clone() {
            put(offset, 0, Some(RandomKind::Bytes));
        }
    };
    match &op.payload {
        FakePayload::Random => all_random(&mut put),
        FakePayload::File {
            bytes,
            offset: from,
            ..
        } => {
            for (i, offset) in part.clone().enumerate() {
                let source = from.map_or(offset, |from| from.saturating_add(i));
                put(offset, bytes.get(source).copied().unwrap_or(0), None);
            }
        }
        FakePayload::Auto { sni } => {
            let name = view.name_offsets();
            if !view.has_markers {
                return all_random(&mut put);
            }
            for offset in part.clone() {
                put(offset, view.data.get(offset).copied().unwrap_or(0), None);
            }
            let real: Vec<u8> = name
                .iter()
                .map(|o| view.data.get(*o).copied().unwrap_or(0))
                .collect();
            for (offset, (byte, letter)) in name.iter().zip(fake_name(&real, sni.as_deref())) {
                put(*offset, byte, letter.then_some(RandomKind::Letters));
            }
            if op.tls_mod == TlsMod::Rand {
                for offset in view.random_fields() {
                    put(offset, 0, Some(RandomKind::Bytes));
                }
            }
        }
    }
}

/// The name a fake carries in place of `real`, of the same length, as
/// (byte, whether it is to be a random letter).
///
/// Without `sni`: the letters and digits of the real name become random
/// letters; dots and hyphens stay. With `sni`: the name itself if it has the
/// length; its end if it is longer (a cut label gets a random first letter
/// if it would begin with a dot or a hyphen); and if it is shorter, a label
/// of random letters before it (`xxxx.www.example.org`), or a single random
/// letter when one byte is missing.
fn fake_name(real: &[u8], sni: Option<&str>) -> Vec<(u8, bool)> {
    const LETTER: (u8, bool) = (b'x', true);
    let Some(sni) = sni else {
        return real
            .iter()
            .map(|b| {
                if b.is_ascii_alphanumeric() {
                    LETTER
                } else {
                    (*b, false)
                }
            })
            .collect();
    };
    let sni = sni.as_bytes();
    let n = real.len();
    if sni.len() >= n {
        let tail = sni.get(sni.len().saturating_sub(n)..).unwrap_or_default();
        return tail
            .iter()
            .enumerate()
            .map(|(i, b)| {
                if i == 0 && !b.is_ascii_alphanumeric() {
                    LETTER
                } else {
                    (*b, false)
                }
            })
            .collect();
    }
    let pad = n.saturating_sub(sni.len());
    let mut out = vec![LETTER; pad];
    if pad > 1
        && let Some(last) = out.last_mut()
    {
        *last = (b'.', false);
    }
    out.extend(sni.iter().map(|b| (*b, false)));
    out
}

/// Sorted single offsets as ranges of one kind.
fn ranges(mut offsets: Vec<(usize, RandomKind)>) -> Vec<(core::ops::Range<usize>, RandomKind)> {
    offsets.sort_by_key(|o| o.0);
    offsets.dedup_by_key(|o| o.0);
    let mut out: Vec<(core::ops::Range<usize>, RandomKind)> = Vec::new();
    for (offset, kind) in offsets {
        match out.last_mut() {
            Some((range, k)) if range.end == offset && *k == kind => {
                range.end = offset.saturating_add(1);
            }
            _ => out.push((offset..offset.saturating_add(1), kind)),
        }
    }
    out
}

/// `tlsminor`: set the minor version byte of every record header of the
/// ClientHello. A record split later by `tlsrec` copies the header, so the
/// order of the two does not matter.
fn set_tls_minor(data: &[u8], value: u8) -> Result<Vec<u8>, SkipReason> {
    let hello = tls::parse_client_hello(data).map_err(|_| SkipReason::NotTls)?;
    let mut out = data.to_vec();
    for record in &hello.records {
        if let Some(minor) = out.get_mut(record.start + 2) {
            *minor = value;
        }
    }
    Ok(out)
}

/// `http-mod`: rewrite the Host header in place, as byedpi `--mod-http`
/// does. The request keeps its length.
fn modify_http(data: &[u8], m: HttpMod) -> Result<Vec<u8>, SkipReason> {
    let req = http::parse_request(data).map_err(|_| SkipReason::NotHttp)?;
    let host = req.host.ok_or(SkipReason::NotHttp)?;
    let mut out = data.to_vec();
    if m.header_case
        && let Some(field) = out.get_mut(host.field.clone())
    {
        // The parser matched `host` case-insensitively: four bytes.
        for (b, &c) in field.iter_mut().zip(b"hOsT") {
            *b = c;
        }
    }
    if m.domain_case
        && let Some(name) = out.get_mut(host.name.clone())
    {
        for b in name.iter_mut().step_by(2) {
            b.make_ascii_uppercase();
        }
    }
    if m.remove_space {
        // `Host:  value` -> `Host:value\t\t`: the value moves left over the
        // whitespace, which reappears as tabs after it.
        let gap = host.colon + 1..host.value.start;
        if let Some(region) = out.get_mut(gap.start..host.value.end) {
            region.rotate_left(gap.len());
            let tabs = region.len() - gap.len();
            if let Some(tail) = region.get_mut(tabs..) {
                tail.fill(b'\t');
            }
        }
    }
    Ok(out)
}

/// A buffer with its parsed ClientHello (if any) and markers.
struct View<'a> {
    data: &'a [u8],
    hello: Option<ClientHello>,
    /// The buffer is a complete ClientHello or HTTP request head, so markers
    /// can be resolved (each may still be missing).
    has_markers: bool,
    markers: Markers,
}

impl<'a> View<'a> {
    /// TLS first, then HTTP; anything else has no markers.
    fn new(data: &'a [u8]) -> View<'a> {
        if let Ok(hello) = tls::parse_client_hello(data) {
            let markers = marker::from_client_hello(&hello);
            return View {
                data,
                hello: Some(hello),
                has_markers: true,
                markers,
            };
        }
        match http::parse_request(data) {
            Ok(req) => View {
                data,
                hello: None,
                has_markers: true,
                markers: marker::from_http_request(data, &req),
            },
            Err(_) => View {
                data,
                hello: None,
                has_markers: false,
                markers: Markers::default(),
            },
        }
    }

    /// The offset of every byte of the host name, in order: the SNI
    /// `host_name` (which a split record interrupts) or the `Host:` value.
    fn name_offsets(&self) -> Vec<usize> {
        match &self.hello {
            Some(hello) => hello
                .sni
                .iter()
                .flat_map(|sni| sni.host.clone())
                .filter_map(|msg| hello.stream_offset(msg))
                .collect(),
            None => match (
                self.markers.get(Marker::Host),
                self.markers.get(Marker::EndHost),
            ) {
                (Some(start), Some(end)) => (start..end).collect(),
                _ => Vec::new(),
            },
        }
    }

    /// The offsets of the client random and the session id of the
    /// ClientHello; none for anything else.
    fn random_fields(&self) -> Vec<usize> {
        // Handshake header (4), client version (2), random (32), then the
        // length of the session id and the id.
        const RANDOM: core::ops::Range<usize> = 6..38;
        let Some(hello) = &self.hello else {
            return Vec::new();
        };
        let id_len = hello
            .stream_offset(RANDOM.end)
            .and_then(|o| self.data.get(o))
            .map_or(0, |len| usize::from(*len));
        let id = RANDOM.end.saturating_add(1)..RANDOM.end.saturating_add(1).saturating_add(id_len);
        RANDOM
            .chain(id)
            .filter(|msg| *msg < hello.message_len)
            .filter_map(|msg| hello.stream_offset(msg))
            .collect()
    }

    /// Resolve a position to an offset strictly inside the buffer.
    fn resolve(&self, at: Position) -> Result<usize, SkipReason> {
        let len = self.data.len();
        let len_i = i64::try_from(len).unwrap_or(i64::MAX);
        let base = match at.base {
            Base::Abs(n) if n < 0 => len_i.saturating_add(n),
            Base::Abs(n) => n,
            Base::Marker(m) => {
                if !self.has_markers {
                    return Err(SkipReason::NoMarkers);
                }
                let off = self.markers.get(m).ok_or(SkipReason::MarkerMissing(m))?;
                i64::try_from(off).unwrap_or(i64::MAX)
            }
        };
        let offset = base.saturating_add(at.delta);
        if offset <= 0 || offset >= len_i {
            return Err(SkipReason::OutOfRange { offset, len });
        }
        usize::try_from(offset).map_err(|_| SkipReason::OutOfRange { offset, len })
    }
}

/// `tlsrec`: split the record that contains offset `at` into two records.
///
/// The byte at the resolved offset becomes the first payload byte of the new
/// second record, so it moves 5 bytes later in the stream.
fn split_record(data: &[u8], at: Position) -> Result<Vec<u8>, SkipReason> {
    let view = View::new(data);
    let Some(hello) = view.hello.as_ref() else {
        return Err(SkipReason::NotTls);
    };
    let off = view.resolve(at)?;
    let record = hello
        .records
        .iter()
        .find(|r| r.start + RECORD_HEADER_LEN < off && off < r.end)
        .ok_or(SkipReason::OutsideRecord(off))?;
    // Payload bytes may end before the record does only in the last record;
    // the split must also leave hello bytes on both sides of the cut.
    if off >= hello.end() {
        return Err(SkipReason::OutsideRecord(off));
    }
    let header = data
        .get(record.start..record.start + 3)
        .ok_or(SkipReason::OutsideRecord(off))?;
    let first = data
        .get(record.start + RECORD_HEADER_LEN..off)
        .ok_or(SkipReason::OutsideRecord(off))?;
    let second = data
        .get(off..record.end)
        .ok_or(SkipReason::OutsideRecord(off))?;
    let (Ok(len1), Ok(len2)) = (u16::try_from(first.len()), u16::try_from(second.len())) else {
        return Err(SkipReason::OutsideRecord(off));
    };

    let mut out = Vec::with_capacity(data.len() + RECORD_HEADER_LEN);
    out.extend_from_slice(&data[..record.start]);
    out.extend_from_slice(header);
    out.extend_from_slice(&len1.to_be_bytes());
    out.extend_from_slice(first);
    out.extend_from_slice(header);
    out.extend_from_slice(&len2.to_be_bytes());
    out.extend_from_slice(second);
    out.extend_from_slice(&data[record.end..]);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn http_mod(header_case: bool, domain_case: bool, remove_space: bool) -> HttpMod {
        HttpMod {
            header_case,
            domain_case,
            remove_space,
        }
    }

    #[test]
    fn http_mod_rewrites_the_host_header_in_place() {
        let req = b"GET / HTTP/1.1\r\nAccept: */*\r\nHost:  blocked.example:8080 \r\n\r\nbody";
        let cases: [(HttpMod, &[u8]); 4] = [
            (
                http_mod(true, false, false),
                b"GET / HTTP/1.1\r\nAccept: */*\r\nhOsT:  blocked.example:8080 \r\n\r\nbody",
            ),
            (
                http_mod(false, true, false),
                b"GET / HTTP/1.1\r\nAccept: */*\r\nHost:  BlOcKeD.ExAmPlE:8080 \r\n\r\nbody",
            ),
            (
                http_mod(false, false, true),
                b"GET / HTTP/1.1\r\nAccept: */*\r\nHost:blocked.example:8080\t\t \r\n\r\nbody",
            ),
            (
                http_mod(true, true, true),
                b"GET / HTTP/1.1\r\nAccept: */*\r\nhOsT:BlOcKeD.ExAmPlE:8080\t\t \r\n\r\nbody",
            ),
        ];
        for (m, want) in cases {
            let got = modify_http(req, m).unwrap();
            assert_eq!(
                String::from_utf8_lossy(&got),
                String::from_utf8_lossy(want),
                "{m:?}"
            );
        }
        assert_eq!(
            modify_http(b"GET / HTTP/1.1\r\n\r\n", http_mod(true, true, true)),
            Err(SkipReason::NotHttp)
        );
        assert_eq!(
            modify_http(
                b"GET / HTTP/1.1\r\nHost: x\r\n",
                http_mod(true, false, false)
            ),
            Err(SkipReason::NotHttp)
        );
    }

    #[test]
    fn tlsminor_sets_every_record_header() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../meltem-proto/testdata/client-hello");
        let hello = std::fs::read(dir.join("curl-8.24-openssl-4.1.1-default.bin")).unwrap();
        let ops = [
            Op::Tlsrec {
                at: Position {
                    base: Base::Abs(100),
                    delta: 0,
                },
            },
            Op::Tlsminor { value: 4 },
        ];
        let plan = compile(&ops, &hello);
        assert_eq!(plan.applied, vec![0, 1]);
        let parsed = tls::parse_client_hello(&plan.data).unwrap();
        assert_eq!(parsed.records.len(), 2);
        for r in &parsed.records {
            assert_eq!(plan.data[r.start + 1..r.start + 3], [3, 4], "{r:?}");
        }
        assert_eq!(
            set_tls_minor(b"GET / HTTP/1.1\r\n\r\n", 1),
            Err(SkipReason::NotTls)
        );
    }
}
