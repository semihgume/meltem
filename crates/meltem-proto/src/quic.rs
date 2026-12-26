//! The ClientHello in a client's QUIC Initial packets.
//!
//! Initial packets are encrypted, but with keys that anyone who sees the
//! first one can derive: from a published salt and the packet's Destination
//! Connection ID (RFC 9001 section 5.2; RFC 9369 for version 2). So a censor
//! can read the server name in them, and so can [`Reader`].
//!
//! A ClientHello comes in CRYPTO frames, each with its offset, in any order
//! and spread over several packets and datagrams. [`Reader`] takes a
//! client's datagrams one by one and puts it together.

use core::fmt;
use core::ops::Range;

use ring::aead::quic::{AES_128, HeaderProtectionKey};
use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf::{HKDF_SHA256, KeyType, Prk, Salt};

use crate::tls::{self, HANDSHAKE_CLIENT_HELLO, HANDSHAKE_HEADER_LEN, Sni};

/// Longest connection ID in versions 1 and 2 (RFC 9000 section 17.2).
const CONNECTION_ID_MAX: usize = 20;
/// Largest ClientHello put together, and the end of the last CRYPTO byte
/// looked at. Real ones are far shorter, with post-quantum key shares too.
pub const CRYPTO_MAX: usize = 16_384;
/// Most separate pieces of the ClientHello held while there are gaps between
/// them. Some clients cut it up on purpose, but not that much.
const PIECES_MAX: usize = 256;
/// Bytes of a packet the header protection key is applied to, and how far
/// behind the start of the packet number they are.
const SAMPLE_LEN: usize = 16;
const SAMPLE_OFFSET: usize = 4;
const IV_LEN: usize = 12;
const SECRET_LEN: usize = 32;
const KEY_LEN: usize = 16;

/// The QUIC versions whose Initial packets can be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    V1,
    V2,
}

impl Version {
    pub fn from_number(n: u32) -> Option<Version> {
        match n {
            0x0000_0001 => Some(Version::V1),
            0x6b33_43cf => Some(Version::V2),
            _ => None,
        }
    }

    fn salt(self) -> [u8; 20] {
        match self {
            Version::V1 => [
                0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8,
                0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
            ],
            Version::V2 => [
                0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26,
                0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
            ],
        }
    }

    /// The labels of the key, the IV and the header protection key.
    fn labels(self) -> [&'static [u8]; 3] {
        match self {
            Version::V1 => [b"quic key", b"quic iv", b"quic hp"],
            Version::V2 => [b"quicv2 key", b"quicv2 iv", b"quicv2 hp"],
        }
    }

    /// What the two type bits of a long header mean.
    fn packet(self, bits: u8) -> Packet {
        let bits = bits & 3;
        // Version 2 moved every type up by one (RFC 9369 section 3.2).
        let v1 = match self {
            Version::V1 => bits,
            Version::V2 => bits.wrapping_sub(1) & 3,
        };
        match v1 {
            0 => Packet::Initial,
            3 => Packet::Retry,
            _ => Packet::Other,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Packet {
    Initial,
    /// 0-RTT or Handshake: framed the same, with keys that are secret.
    Other,
    /// Has no length; only servers send it.
    Retry,
}

/// Why a datagram gave nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// It does not begin with a client's Initial packet: QUIC past its
    /// start, or not QUIC.
    NotInitial,
    /// A long header of a QUIC version this module does not know.
    UnknownVersion(u32),
    /// A length points outside its container, or a frame that may not be in
    /// an Initial packet.
    Malformed(&'static str),
    /// The keys do not fit: damaged, or not from the client.
    Undecryptable,
    /// The handshake does not begin with a ClientHello.
    NotClientHello,
    /// More, or in more pieces, than this module puts together.
    TooLong,
    /// The ClientHello is complete but malformed.
    ClientHello(tls::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::NotInitial => f.write_str("not a QUIC Initial packet"),
            Error::UnknownVersion(v) => write!(f, "unknown QUIC version {v:#010x}"),
            Error::Malformed(reason) => write!(f, "malformed QUIC Initial packet: {reason}"),
            Error::Undecryptable => f.write_str("the QUIC Initial packet cannot be decrypted"),
            Error::NotClientHello => f.write_str("the QUIC handshake begins with something else"),
            Error::TooLong => f.write_str("the ClientHello is too long or in too many pieces"),
            Error::ClientHello(e) => e.fmt(f),
        }
    }
}

impl core::error::Error for Error {}

/// A ClientHello that came in QUIC packets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    /// The whole handshake message, header included. The ranges of
    /// [`Sni`] are offsets in it.
    pub message: Vec<u8>,
    pub sni: Option<Sni>,
    /// It offers early data (0-RTT).
    pub early_data: bool,
}

/// Which connection a client's datagram belongs to, as long as it says so:
/// the Destination Connection ID of its first packet, and whether that is an
/// Initial packet. The client chooses the ID of its first ones, 0-RTT
/// included, and takes the server's after the first answer.
///
/// `None`: a short header, a version this module does not know, or not QUIC.
pub fn connection(datagram: &[u8]) -> Option<(&[u8], bool)> {
    let header = Header::parse(datagram).ok()?;
    Some((header.dcid, header.packet == Packet::Initial))
}

/// Reads a client's ClientHello out of its first datagrams.
///
/// The keys stay those of the first packet, as the client's later packets
/// carry another connection ID. After a Retry they are new ones, derived from
/// the packet at hand, which is tried when the old ones do not fit.
#[derive(Default)]
pub struct Reader {
    keys: Option<(Version, Keys)>,
    crypto: Crypto,
}

impl Reader {
    pub fn new() -> Reader {
        Reader::default()
    }

    /// Take the client's next datagram. `Ok(None)`: the ClientHello is not
    /// complete yet. An error is about this datagram only; what the earlier
    /// ones gave is kept.
    pub fn read(&mut self, datagram: &[u8]) -> Result<Option<Hello>, Error> {
        let mut rest = datagram;
        let mut first = true;
        // Several packets may share a datagram, each with its length.
        while !rest.is_empty() {
            let len = match self.packet(rest) {
                Ok(len) => len,
                Err(e) if first => return Err(e),
                // After an Initial packet: one with a short header, padding,
                // or damage that is the receiver's to judge.
                Err(_) => break,
            };
            first = false;
            rest = rest.get(len..).unwrap_or_default();
        }
        if first {
            return Err(Error::NotInitial);
        }
        self.crypto.hello()
    }

    /// The same for what an Initial packet has inside its encryption: for the
    /// fuzz target, whose input would never get through that.
    pub fn read_payload(&mut self, payload: &[u8]) -> Result<Option<Hello>, Error> {
        self.crypto.frames(payload)?;
        self.crypto.hello()
    }

    /// Read the packet `buf` begins with, and return its length.
    fn packet(&mut self, buf: &[u8]) -> Result<usize, Error> {
        let header = Header::parse(buf)?;
        let packet = buf.get(..header.end).unwrap_or_default();
        if header.packet != Packet::Initial {
            return if self.keys.is_some() {
                Ok(header.end)
            } else {
                Err(Error::NotInitial)
            };
        }
        let known = self.keys.as_ref().filter(|(v, _)| *v == header.version);
        let payload = match known.and_then(|(_, keys)| keys.open(packet, header.number)) {
            Some(payload) => payload,
            None => {
                let secrets = Secrets::derive(header.version, header.dcid);
                let keys = secrets.and_then(|s| Keys::new(&s));
                let keys = keys.ok_or(Error::Undecryptable)?;
                let payload = keys.open(packet, header.number);
                let payload = payload.ok_or(Error::Undecryptable)?;
                self.keys = Some((header.version, keys));
                payload
            }
        };
        self.crypto.frames(&payload)?;
        Ok(header.end)
    }
}

/// The part of a long header that is not protected.
struct Header<'a> {
    version: Version,
    packet: Packet,
    dcid: &'a [u8],
    /// Where the packet number begins.
    number: usize,
    /// The packet's length.
    end: usize,
}

impl Header<'_> {
    fn parse(buf: &[u8]) -> Result<Header<'_>, Error> {
        let mut r = Bytes { rest: buf };
        let first = r.u8().ok_or(Error::NotInitial)?;
        if first & 0x80 == 0 {
            return Err(Error::NotInitial);
        }
        let number = r.array::<4>().ok_or(Error::NotInitial)?;
        let number = u32::from_be_bytes(number);
        if number == 0 {
            // Version Negotiation, which only servers send.
            return Err(Error::NotInitial);
        }
        let version = Version::from_number(number).ok_or(Error::UnknownVersion(number))?;
        let packet = version.packet(first >> 4);
        let mut id = |what| match r.u8().map(usize::from) {
            Some(len) if len > CONNECTION_ID_MAX => Err(Error::Malformed("connection ID too long")),
            Some(len) => r.take(len).ok_or(Error::Malformed(what)),
            None => Err(Error::Malformed(what)),
        };
        let dcid = id("destination connection ID truncated")?;
        id("source connection ID truncated")?;
        match packet {
            Packet::Initial => {
                let token = r.length().and_then(|len| r.take(len));
                token.ok_or(Error::Malformed("token truncated"))?;
            }
            Packet::Other => {}
            Packet::Retry => return Err(Error::NotInitial),
        }
        let len = r.length().ok_or(Error::Malformed("length truncated"))?;
        let number = buf.len().saturating_sub(r.rest.len());
        r.take(len)
            .ok_or(Error::Malformed("the packet overruns the datagram"))?;
        Ok(Header {
            version,
            packet,
            dcid,
            number,
            end: buf.len().saturating_sub(r.rest.len()),
        })
    }
}

/// What the client's Initial packets are protected with, as bytes.
#[derive(Debug, PartialEq, Eq)]
struct Secrets {
    key: [u8; KEY_LEN],
    iv: [u8; IV_LEN],
    hp: [u8; KEY_LEN],
}

/// A length of key material, for `ring`.
struct Length(usize);

impl KeyType for Length {
    fn len(&self) -> usize {
        self.0
    }
}

/// HKDF-Expand-Label with an empty context (RFC 8446 section 7.1).
fn expand<const N: usize>(secret: &Prk, label: &[u8]) -> Option<[u8; N]> {
    const PREFIX: &[u8] = b"tls13 ";
    let len = u16::try_from(N).ok()?.to_be_bytes();
    let label_len = u8::try_from(PREFIX.len().checked_add(label.len())?).ok()?;
    let mut out = [0u8; N];
    secret
        .expand(&[&len, &[label_len], PREFIX, label, &[0]], Length(N))
        .and_then(|okm| okm.fill(&mut out))
        .ok()?;
    Some(out)
}

impl Secrets {
    /// `None` cannot happen: the lengths are fixed and within HKDF's.
    fn derive(version: Version, dcid: &[u8]) -> Option<Secrets> {
        let initial = Salt::new(HKDF_SHA256, &version.salt()).extract(dcid);
        let client = expand::<SECRET_LEN>(&initial, b"client in")?;
        let client = Prk::new_less_safe(HKDF_SHA256, &client);
        let [key, iv, hp] = version.labels();
        Some(Secrets {
            key: expand(&client, key)?,
            iv: expand(&client, iv)?,
            hp: expand(&client, hp)?,
        })
    }
}

struct Keys {
    aead: LessSafeKey,
    iv: [u8; IV_LEN],
    header: HeaderProtectionKey,
}

impl Keys {
    fn new(secrets: &Secrets) -> Option<Keys> {
        Some(Keys {
            aead: LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &secrets.key).ok()?),
            iv: secrets.iv,
            header: HeaderProtectionKey::new(&AES_128, &secrets.hp).ok()?,
        })
    }

    /// The nonce of packet `number` (RFC 9001 section 5.3).
    fn nonce(&self, number: u32) -> Nonce {
        let mut nonce = self.iv;
        for (n, b) in nonce.iter_mut().rev().zip(number.to_le_bytes()) {
            *n ^= b;
        }
        Nonce::assume_unique_for_key(nonce)
    }

    /// The payload of `packet`, whose packet number begins at `number`.
    ///
    /// The number is taken as sent, without its upper bytes: a client sends a
    /// handful of Initial packets, and the first number is 0 or 1.
    fn open(&self, packet: &[u8], number: usize) -> Option<Vec<u8>> {
        let sample = number.checked_add(SAMPLE_OFFSET)?;
        let sample = packet.get(sample..sample.checked_add(SAMPLE_LEN)?)?;
        let [first_mask, mask @ ..] = self.header.new_mask(sample).ok()?;
        let mut packet = packet.to_vec();
        let first = packet.first_mut()?;
        *first ^= first_mask & 0x0f;
        let len = usize::from(*first & 3).checked_add(1)?;
        let payload = number.checked_add(len)?;
        let mut truncated = 0u32;
        for (b, m) in packet.get_mut(number..payload)?.iter_mut().zip(mask) {
            *b ^= m;
            truncated = truncated << 8 | u32::from(*b);
        }
        let (header, body) = packet.split_at_mut_checked(payload)?;
        let nonce = self.nonce(truncated);
        let opened = self.aead.open_in_place(nonce, Aad::from(&*header), body);
        opened.ok().map(|payload| payload.to_vec())
    }
}

/// The start of the client's handshake stream, as far as it has come.
#[derive(Default)]
struct Crypto {
    data: Vec<u8>,
    /// What of `data` has come: sorted, apart from each other.
    have: Vec<Range<usize>>,
}

impl Crypto {
    /// Take the CRYPTO frames of an Initial packet's payload.
    fn frames(&mut self, payload: &[u8]) -> Result<(), Error> {
        let mut r = Bytes { rest: payload };
        while let Some(kind) = r.varint() {
            match kind {
                // PADDING, PING
                0x00 | 0x01 => {}
                // ACK, with ECN counts
                0x02 | 0x03 => r.ack(kind == 0x03).ok_or(Error::Malformed("ACK"))?,
                0x06 => {
                    let offset = r.length().ok_or(Error::Malformed("CRYPTO"))?;
                    let data = r.length().and_then(|len| r.take(len));
                    self.add(offset, data.ok_or(Error::Malformed("CRYPTO"))?)?;
                }
                // CONNECTION_CLOSE of the transport: the end.
                0x1c => return Ok(()),
                _ => return Err(Error::Malformed("a frame that is not for Initial packets")),
            }
        }
        if r.rest.is_empty() {
            Ok(())
        } else {
            Err(Error::Malformed("frame type truncated"))
        }
    }

    fn add(&mut self, offset: usize, data: &[u8]) -> Result<(), Error> {
        let end = offset.checked_add(data.len()).ok_or(Error::TooLong)?;
        if end > CRYPTO_MAX {
            return Err(Error::TooLong);
        }
        if data.is_empty() {
            return Ok(());
        }
        // The pieces this one touches become one with it.
        let from = self.have.partition_point(|r| r.end < offset);
        let to = self.have.partition_point(|r| r.start <= end);
        let touched = self.have.get(from..to).unwrap_or_default();
        if touched.is_empty() && self.have.len() >= PIECES_MAX {
            return Err(Error::TooLong);
        }
        let merged = Range {
            start: touched.first().map_or(offset, |r| r.start.min(offset)),
            end: touched.last().map_or(end, |r| r.end.max(end)),
        };
        if self.data.len() < end {
            self.data.resize(end, 0);
        }
        // Sent again, a byte is the same; if not, the first one counts.
        let mut at = offset;
        for r in touched {
            self.data.fill_from(at..r.start, offset, data);
            at = at.max(r.end);
        }
        self.data.fill_from(at..end, offset, data);
        self.have.splice(from..to, [merged]);
        Ok(())
    }

    /// The ClientHello, once all of it has come.
    fn hello(&self) -> Result<Option<Hello>, Error> {
        let Some(have) = self.have.first().filter(|r| r.start == 0) else {
            return Ok(None);
        };
        let data = self.data.get(have.clone()).unwrap_or_default();
        if data.first().is_some_and(|&t| t != HANDSHAKE_CLIENT_HELLO) {
            return Err(Error::NotClientHello);
        }
        let Some(&[_, l0, l1, l2]) = data.first_chunk::<HANDSHAKE_HEADER_LEN>() else {
            return Ok(None);
        };
        let len = usize::try_from(u32::from_be_bytes([0, l0, l1, l2]))
            .ok()
            .and_then(|len| len.checked_add(HANDSHAKE_HEADER_LEN))
            .filter(|&len| len <= CRYPTO_MAX)
            .ok_or(Error::TooLong)?;
        let Some(message) = data.get(..len) else {
            return Ok(None);
        };
        let (sni, early_data) = tls::parse_message(message).map_err(Error::ClientHello)?;
        Ok(Some(Hello {
            message: message.to_vec(),
            sni,
            early_data,
        }))
    }
}

/// Copying one piece of a CRYPTO frame into place.
trait FillFrom {
    /// Fill `range` of the stream from `data`, which begins at `offset`. An
    /// empty or inverted range fills nothing.
    fn fill_from(&mut self, range: Range<usize>, offset: usize, data: &[u8]);
}

impl FillFrom for Vec<u8> {
    fn fill_from(&mut self, range: Range<usize>, offset: usize, data: &[u8]) {
        let start = range.start.saturating_sub(offset);
        let source = data.get(start..range.end.saturating_sub(offset));
        if let (Some(to), Some(from)) = (self.get_mut(range), source) {
            to.copy_from_slice(from);
        }
    }
}

/// Reads fields off the front of a slice; `None` when it is too short.
struct Bytes<'a> {
    rest: &'a [u8],
}

impl<'a> Bytes<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.rest.split_at_checked(n)?;
        self.rest = rest;
        Some(taken)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    fn u8(&mut self) -> Option<u8> {
        self.array::<1>().map(|[b]| b)
    }

    /// A variable-length integer (RFC 9000 section 16): the first two bits
    /// are the logarithm of its length.
    fn varint(&mut self) -> Option<u64> {
        let first = *self.rest.first()?;
        let bytes = self.take(1usize << (first >> 6))?;
        let value = bytes.iter().fold(0u64, |v, &b| v << 8 | u64::from(b));
        let bits = bytes.len().checked_mul(8)?.checked_sub(2)?;
        Some(value & (1u64 << bits).checked_sub(1)?)
    }

    /// The same, as a length or an offset.
    fn length(&mut self) -> Option<usize> {
        usize::try_from(self.varint()?).ok()
    }

    /// The rest of an ACK frame, which says nothing of interest here.
    fn ack(&mut self, ecn: bool) -> Option<()> {
        let _largest = self.varint()?;
        let _delay = self.varint()?;
        let ranges = self.varint()?;
        let _first = self.varint()?;
        for _ in 0..ranges {
            let _gap = self.varint()?;
            let _len = self.varint()?;
        }
        for _ in 0..if ecn { 3 } else { 0 } {
            self.varint()?;
        }
        Some(())
    }
}

#[cfg(test)]
mod tests;
