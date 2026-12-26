use proptest::prelude::*;

use super::*;

/// The packets of RFC 9001 and RFC 9369, appendix A.2.
const RFC_V1: &str = include_str!("../../testdata/quic/rfc9001-client-initial.hex");
const RFC_V2: &str = include_str!("../../testdata/quic/rfc9369-client-initial.hex");
/// The first two datagrams of `curl --http3-only https://site.example/`
/// (curl 8.24, ngtcp2 1.27.0): its ClientHello needs both.
const CURL: [&[u8]; 2] = [
    include_bytes!("../../testdata/quic/curl-8.24-ngtcp2-0.bin"),
    include_bytes!("../../testdata/quic/curl-8.24-ngtcp2-1.bin"),
];
/// Appendix A of both RFCs.
const DCID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| u8::try_from(c.to_digit(16).unwrap()).unwrap())
        .collect();
    digits.chunks(2).map(|d| d[0] << 4 | d[1]).collect()
}

fn name(hello: &Hello) -> &str {
    std::str::from_utf8(&hello.sni.as_ref().unwrap().name).unwrap()
}

/// A ClientHello message with the name `host`, padded to `len` bytes.
fn message(host: &str, len: usize) -> Vec<u8> {
    let be = |n: usize| u16::try_from(n).unwrap().to_be_bytes();
    let mut ext = vec![0, 0];
    ext.extend(be(host.len() + 5));
    ext.extend(be(host.len() + 3));
    ext.push(0);
    ext.extend(be(host.len()));
    ext.extend(host.as_bytes());
    let mut body = vec![3, 3];
    body.extend([7; 32]);
    body.extend([0, 0, 2, 0x13, 0x01, 1, 0]);
    // The padding extension (RFC 7685) fills it up.
    let padding = len - 4 - body.len() - 2 - ext.len() - 4;
    ext.extend([0, 21]);
    ext.extend(be(padding));
    ext.resize(ext.len() + padding, 0);
    body.extend(be(ext.len()));
    body.extend(ext);
    let mut message = vec![1, 0];
    message.extend(be(body.len()));
    message.extend(body);
    assert_eq!(message.len(), len);
    message
}

/// A CRYPTO frame with `message[range]`.
fn crypto(message: &[u8], range: Range<usize>) -> Vec<u8> {
    let be = |n: usize| (u16::try_from(n).unwrap() | 0x4000).to_be_bytes();
    let mut frame = vec![6];
    frame.extend(be(range.start));
    frame.extend(be(range.len()));
    frame.extend(&message[range]);
    frame
}

/// An Initial packet of a client whose keys come from `key_id`.
fn initial(version: Version, key_id: &[u8], dcid: &[u8], number: u8, frames: &[u8]) -> Vec<u8> {
    let keys = Keys::new(&Secrets::derive(version, key_id).unwrap()).unwrap();
    let (first, wire) = match version {
        Version::V1 => (0xc0, 1u32),
        Version::V2 => (0xd0, 0x6b33_43cf),
    };
    let mut body = frames.to_vec();
    body.resize(body.len().max(20), 0);
    let mut packet = vec![first];
    packet.extend(wire.to_be_bytes());
    packet.push(u8::try_from(dcid.len()).unwrap());
    packet.extend(dcid);
    // No source connection ID; a token of three bytes.
    packet.extend([0, 3, 9, 9, 9]);
    let len = u16::try_from(1 + body.len() + 16).unwrap();
    packet.extend((len | 0x4000).to_be_bytes());
    let at = packet.len();
    packet.push(number);
    let nonce = keys.nonce(u32::from(number));
    let tag = keys
        .aead
        .seal_in_place_separate_tag(nonce, Aad::from(&packet), &mut body)
        .unwrap();
    packet.extend(body);
    packet.extend(tag.as_ref());
    let mask = keys.header.new_mask(&packet[at + 4..at + 20]).unwrap();
    packet[0] ^= mask[0] & 0x0f;
    packet[at] ^= mask[1];
    packet
}

fn v1(number: u8, frames: &[u8]) -> Vec<u8> {
    initial(Version::V1, &DCID, &DCID, number, frames)
}

#[test]
fn the_keys_of_the_rfcs() {
    let v1 = Secrets::derive(Version::V1, &DCID).unwrap();
    assert_eq!(v1.key[..], hex("1f369613dd76d5467730efcbe3b1a22d"));
    assert_eq!(v1.iv[..], hex("fa044b2f42a3fd3b46fb255c"));
    assert_eq!(v1.hp[..], hex("9f50449e04a0e810283a1e9933adedd2"));
    let v2 = Secrets::derive(Version::V2, &DCID).unwrap();
    assert_eq!(v2.key[..], hex("8b1a0bc121284290a29e0971b5cd045d"));
    assert_eq!(v2.iv[..], hex("91f73e2351d8fa91660e909f"));
    assert_eq!(v2.hp[..], hex("45b95e15235d6f45a6b19cbcb0294ba9"));
}

#[test]
fn the_packets_of_the_rfcs() {
    for text in [RFC_V1, RFC_V2] {
        let packet = hex(text);
        assert_eq!(packet.len(), 1200);
        let hello = Reader::new().read(&packet).unwrap().unwrap();
        assert_eq!(name(&hello), "example.com");
        assert_eq!(hello.message.len(), 241);
        assert!(!hello.early_data);
        let host = hello.sni.unwrap().host;
        assert_eq!(&hello.message[host], b"example.com");
    }
}

#[test]
fn curls_hello_needs_two_datagrams() {
    let mut reader = Reader::new();
    assert_eq!(reader.read(CURL[0]), Ok(None));
    let hello = reader.read(CURL[1]).unwrap().unwrap();
    assert_eq!(name(&hello), "site.example");
    assert!(hello.message.len() > 1200, "{}", hello.message.len());
    // In the other order too.
    let mut reader = Reader::new();
    assert_eq!(reader.read(CURL[1]), Ok(None));
    assert_eq!(reader.read(CURL[0]).unwrap().unwrap(), hello);
}

#[test]
fn a_name_cut_in_two_is_put_together() {
    let m = message("blocked.example", 300);
    let cut = m.windows(7).position(|w| w == b"blocked").unwrap() + 3;
    let both = [crypto(&m, cut..300), crypto(&m, 0..cut)].concat();
    let hello = Reader::new().read(&v1(0, &both)).unwrap().unwrap();
    assert_eq!((name(&hello), &hello.message), ("blocked.example", &m));
    // PING, PADDING and an ACK in between.
    let acks = [2, 0x40, 9, 0, 1, 0, 3, 4, 3, 1, 0, 0, 0, 5, 6, 7];
    let mixed = [
        &[1, 0, 0][..],
        &crypto(&m, 0..cut),
        &acks,
        &crypto(&m, cut..300),
    ];
    let hello = Reader::new().read(&v1(0, &mixed.concat()));
    assert_eq!(hello.unwrap().unwrap().message, m);
}

#[test]
fn packets_that_share_a_datagram() {
    let m = message("blocked.example", 300);
    let first = v1(0, &crypto(&m, 0..100));
    let second = v1(1, &crypto(&m, 100..300));
    // A 0-RTT packet between them, and padding outside of any.
    let mut early = vec![0xd0, 0, 0, 0, 1, 8];
    early.extend(DCID);
    early.extend([0, 0x40, 30]);
    early.extend([0xaa; 30]);
    let datagram = [&first[..], &early, &second, &[0; 40]].concat();
    let hello = Reader::new().read(&datagram).unwrap().unwrap();
    assert_eq!(hello.message, m);
    // The early data alone says nothing, but whose it is.
    assert_eq!(Reader::new().read(&early), Err(Error::NotInitial));
    assert_eq!(connection(&early), Some((&DCID[..], false)));
    assert_eq!(connection(&datagram), Some((&DCID[..], true)));
    assert_eq!(connection(b"\x40 a short header"), None);
    assert_eq!(connection(&early[..20]), None);
}

#[test]
fn later_packets_have_another_connection_id() {
    let m = message("blocked.example", 300);
    let other = [5; 12];
    let mut reader = Reader::new();
    assert_eq!(reader.read(&v1(0, &crypto(&m, 0..100))), Ok(None));
    // The server chose another ID: the keys stay.
    let same = initial(Version::V1, &DCID, &other, 1, &crypto(&m, 100..200));
    assert_eq!(reader.read(&same), Ok(None));
    // After a Retry they are the new ID's.
    let new = initial(Version::V1, &other, &other, 2, &crypto(&m, 200..300));
    assert_eq!(reader.read(&new).unwrap().unwrap().message, m);
    let fresh = Reader::new().read(&same);
    assert_eq!(fresh, Err(Error::Undecryptable));
}

#[test]
fn a_bad_datagram_leaves_the_rest() {
    let m = message("blocked.example", 300);
    let mut reader = Reader::new();
    assert_eq!(reader.read(&v1(0, &crypto(&m, 0..100))), Ok(None));
    let good = v1(1, &crypto(&m, 100..300));
    for i in 0..good.len() {
        let mut bad = good.clone();
        bad[i] ^= 0x10;
        // In the first byte this makes it a 0-RTT packet, which is skipped.
        let want_error = i > 0;
        let got = reader.read(&bad);
        assert_eq!(got.is_err(), want_error, "byte {i}");
        assert!(!matches!(got, Ok(Some(_))), "byte {i}");
    }
    assert_eq!(reader.read(&good).unwrap().unwrap().message, m);
}

#[test]
fn what_is_not_an_initial_packet() {
    let read = |d: &[u8]| Reader::new().read(d).unwrap_err();
    assert_eq!(read(b""), Error::NotInitial);
    assert_eq!(read(b"\x40 a short header"), Error::NotInitial);
    assert_eq!(read(&[0xc0, 0, 0]), Error::NotInitial);
    assert_eq!(read(&[0xc0, 0, 0, 0, 0, 0, 0]), Error::NotInitial);
    // draft-29
    let draft = [0xc0, 0xff, 0, 0, 0x1d, 0, 0];
    assert_eq!(read(&draft), Error::UnknownVersion(0xff00_001d));
    assert_eq!(read(&[0xf0, 0, 0, 0, 1, 0, 0, 1]), Error::NotInitial);
    let long_id = [&[0xc0, 0, 0, 0, 1, 21][..], &[0; 60]].concat();
    assert_eq!(read(&long_id), Error::Malformed("connection ID too long"));
    let packet = v1(0, &crypto(&message("a.example", 200), 0..200));
    for len in 0..packet.len() {
        assert!(Reader::new().read(&packet[..len]).is_err(), "{len} bytes");
    }
}

#[test]
fn what_is_not_a_client_hello() {
    let read = |frames: &[u8]| Reader::new().read(&v1(0, frames));
    assert_eq!(read(&[6, 0, 1, 2]), Err(Error::NotClientHello));
    // STREAM is not for Initial packets; the end of a connection is.
    let stream = Error::Malformed("a frame that is not for Initial packets");
    assert_eq!(read(&[8, 0, 0]), Err(stream));
    assert_eq!(read(&[0x1c, 0, 0, 0]), Ok(None));
    assert_eq!(read(&[]), Ok(None));
    // Longer than its packet, than the limit, and than an offset can be.
    assert_eq!(read(&[6, 0, 0x7f, 0xff]), Err(Error::Malformed("CRYPTO")));
    assert_eq!(read(&[6, 0x7f, 0xff, 2, 1, 1]), Err(Error::TooLong));
    let mut far = vec![6];
    far.extend([0xff; 8]);
    far.extend([1, 1]);
    assert_eq!(read(&far), Err(Error::TooLong));
    assert_eq!(read(&[6, 0, 4, 1, 1, 0, 0]), Err(Error::TooLong));
    let mut bad = message("a.example", 200);
    bad[4 + 34] = 99;
    let bad = read(&crypto(&bad, 0..200));
    assert!(matches!(bad, Err(Error::ClientHello(_))), "{bad:?}");
}

#[test]
fn the_pieces_are_limited() {
    let mut crypto = Crypto::default();
    for i in 0..PIECES_MAX {
        crypto.add(i * 2 + 1, &[9]).unwrap();
    }
    let next = PIECES_MAX * 2 + 1;
    assert_eq!(crypto.add(next, &[9]), Err(Error::TooLong));
    // One that closes a gap still fits, and makes room.
    crypto.add(2, &[9]).unwrap();
    crypto.add(next, &[9]).unwrap();
    assert_eq!(crypto.have.len(), PIECES_MAX);
}

#[test]
fn of_two_versions_of_a_byte_the_first_counts() {
    let mut crypto = Crypto::default();
    crypto.add(2, b"cd").unwrap();
    crypto.add(6, b"gh").unwrap();
    crypto.add(0, b"abXXefXXij").unwrap();
    assert_eq!(crypto.data, b"abcdefghij");
    assert_eq!(crypto.have, vec![0..10]);
}

proptest! {
    /// Any cutting, in any order, over any packets, with repeats.
    #[test]
    fn any_order_gives_the_same_hello(
        cuts in prop::collection::btree_set(1usize..900, 0..40),
        order in any::<prop::sample::Index>(),
        seed in any::<u64>(),
        per_packet in 1usize..6,
        v2 in any::<bool>(),
    ) {
        let m = message("www.blocked.example", 900);
        let mut ends: Vec<usize> = cuts.into_iter().collect();
        ends.push(900);
        let mut start = 0;
        let mut frames = Vec::new();
        for end in ends {
            // Some reach back into the piece before.
            let back = if seed >> (end % 64) & 1 == 1 { start.min(5) } else { 0 };
            frames.push(start - back..end);
            start = end;
        }
        let n = frames.len();
        frames.rotate_left(order.index(n));
        for i in (1..n).rev() {
            let r = seed.rotate_left(u32::try_from(i % 64).unwrap());
            frames.swap(i, usize::try_from(r % 1000).unwrap() % (i + 1));
        }
        let version = if v2 { Version::V2 } else { Version::V1 };
        let mut reader = Reader::new();
        let mut come = [false; 900];
        for (i, some) in frames.chunks(per_packet).enumerate() {
            let number = u8::try_from(i).unwrap();
            let some: Vec<Vec<u8>> = some
                .iter()
                .map(|range| {
                    come[range.clone()].fill(true);
                    crypto(&m, range.clone())
                })
                .collect();
            let packet = initial(version, &DCID, &DCID, number, &some.concat());
            // It is there as soon as every byte has come, and not before.
            let hello = reader.read(&packet).unwrap().map(|h| h.message);
            prop_assert_eq!(hello, come.iter().all(|&c| c).then(|| m.clone()));
        }
        prop_assert!(come.iter().all(|&c| c));
    }

    #[test]
    fn no_input_panics(datagrams in prop::collection::vec(
        prop::collection::vec(any::<u8>(), 0..100), 0..4)
    ) {
        let mut reader = Reader::new();
        for d in &datagrams {
            let _ = reader.read(d);
        }
    }

    /// The same behind the encryption, where random input does not get.
    #[test]
    fn no_frames_panic(payload in prop::collection::vec(any::<u8>(), 0..200)) {
        let mut crypto = Crypto::default();
        let _ = crypto.frames(&payload);
        let _ = crypto.hello();
    }
}
