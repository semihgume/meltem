//! DNS messages on a stream (RFC 1035 section 4.2.2; DNS over TLS, RFC
//! 7858): every message goes with a two-byte big-endian length before it.
//!
//! [`encode`] puts the length before a message, [`decode`] takes the first
//! message off the bytes that came, and [`span`] says where the first `n`
//! messages end as soon as their lengths are in, so a reader knows when to
//! stop. A length cannot exceed 65535, so neither can a message; a length of
//! 0, or one shorter than a DNS header, is no DNS message and an [`Error`].
//! Nothing here reads the message itself: [`crate::dns::parse_response`]
//! does.

use core::fmt;

use crate::dns::HEADER_LEN;

/// Length of the prefix.
pub const PREFIX_LEN: usize = 2;
/// The longest message a prefix can give.
pub const MAX_MESSAGE_LEN: usize = u16::MAX as usize;
/// The most bytes one message takes on the stream: its prefix and itself.
pub const MAX_FRAME_LEN: usize = PREFIX_LEN + MAX_MESSAGE_LEN;

/// Why a message cannot go on the stream, or what came is not one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// A message to send is longer than [`MAX_MESSAGE_LEN`]: its length.
    TooLong(usize),
    /// A prefix of 0: no message.
    Empty,
    /// A prefix shorter than a DNS header (12 bytes): no DNS message.
    Short(u16),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::TooLong(len) => write!(
                f,
                "a DNS message of {len} bytes, over the {MAX_MESSAGE_LEN} a length prefix can give"
            ),
            Error::Empty => f.write_str("a DNS message length of 0"),
            Error::Short(len) => write!(
                f,
                "a DNS message length of {len}, shorter than the {HEADER_LEN}-byte header"
            ),
        }
    }
}

impl core::error::Error for Error {}

/// What the start of the bytes that came holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frame<'a> {
    /// A whole message (without its prefix), and the bytes after it.
    Message { message: &'a [u8], rest: &'a [u8] },
    /// Not a whole message yet: its length once the prefix is in (`None`
    /// before), so the message takes `PREFIX_LEN + len` bytes in all.
    Incomplete { len: Option<u16> },
}

/// `message` with its length before it.
pub fn encode(message: &[u8]) -> Result<Vec<u8>, Error> {
    let len = u16::try_from(message.len()).map_err(|_| Error::TooLong(message.len()))?;
    let mut out = Vec::with_capacity(PREFIX_LEN.saturating_add(message.len()));
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(message);
    Ok(out)
}

/// The first message of `buf`, the bytes that came so far. Its length is
/// checked as soon as it is in: [`Error::Empty`] for 0, [`Error::Short`] for
/// less than a DNS header, before the message itself has come.
pub fn decode(buf: &[u8]) -> Result<Frame<'_>, Error> {
    let Some((prefix, body)) = buf.split_first_chunk::<PREFIX_LEN>() else {
        return Ok(Frame::Incomplete { len: None });
    };
    let len = u16::from_be_bytes(*prefix);
    if len == 0 {
        return Err(Error::Empty);
    }
    if usize::from(len) < HEADER_LEN {
        return Err(Error::Short(len));
    }
    match body.split_at_checked(usize::from(len)) {
        Some((message, rest)) => Ok(Frame::Message { message, rest }),
        None => Ok(Frame::Incomplete { len: Some(len) }),
    }
}

/// How many bytes of the stream the first `n` messages take, once `buf`
/// (its first bytes) holds every one of their prefixes; the messages
/// themselves need not be in yet. `None` before. A reader of `n` answers
/// stops there. A prefix [`decode`] refuses (a length below the header)
/// ends the span after it: nothing past it can be read as a message.
pub fn span(buf: &[u8], n: usize) -> Option<usize> {
    let mut at = 0usize;
    for _ in 0..n {
        let end = at.checked_add(PREFIX_LEN)?;
        let prefix = buf.get(at..end)?;
        let len = usize::from(u16::from_be_bytes(prefix.try_into().ok()?));
        if len < HEADER_LEN {
            return Some(end);
        }
        at = end.checked_add(len)?;
    }
    Some(at)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A message of `len` bytes, each its offset.
    fn message(len: usize) -> Vec<u8> {
        (0..len).map(|i| i as u8).collect()
    }

    #[test]
    fn a_message_goes_with_its_length_and_comes_back_whole() {
        for len in [HEADER_LEN, 33, 512, MAX_MESSAGE_LEN] {
            let m = message(len);
            let framed = encode(&m).unwrap();
            assert_eq!(framed.len(), PREFIX_LEN + len);
            assert_eq!(framed[..2], (len as u16).to_be_bytes());
            assert_eq!(
                decode(&framed).unwrap(),
                Frame::Message {
                    message: &m,
                    rest: &[]
                }
            );
            assert_eq!(span(&framed, 1), Some(framed.len()));
        }
        assert_eq!(
            encode(&message(MAX_MESSAGE_LEN + 1)),
            Err(Error::TooLong(MAX_MESSAGE_LEN + 1))
        );
        // Encoding does not judge the message: an empty one has its prefix.
        assert_eq!(encode(&[]).unwrap(), [0, 0]);
    }

    #[test]
    fn a_message_read_in_pieces_is_whole_only_at_its_end() {
        let m = message(40);
        let framed = encode(&m).unwrap();
        assert_eq!(decode(&[]), Ok(Frame::Incomplete { len: None }));
        assert_eq!(decode(&framed[..1]), Ok(Frame::Incomplete { len: None }));
        for cut in 2..framed.len() {
            assert_eq!(
                decode(&framed[..cut]),
                Ok(Frame::Incomplete { len: Some(40) }),
                "{cut}"
            );
            // The end is known once the prefix is in.
            assert_eq!(span(&framed[..cut], 1), Some(42), "{cut}");
        }
        assert_eq!(span(&framed[..1], 1), None);
        assert!(matches!(decode(&framed), Ok(Frame::Message { .. })));
    }

    #[test]
    fn a_length_of_zero_or_below_a_header_is_no_message() {
        assert_eq!(decode(&[0, 0]), Err(Error::Empty));
        assert_eq!(decode(&[0, 0, 1, 2, 3]), Err(Error::Empty));
        // Told from the prefix alone, before the bytes come.
        assert_eq!(decode(&[0, 11]), Err(Error::Short(11)));
        assert_eq!(decode(&[0, 1, 0xff]), Err(Error::Short(1)));
        assert!(matches!(
            decode(&[0, 12]),
            Ok(Frame::Incomplete { len: Some(12) })
        ));
        assert_eq!(
            Error::Short(11).to_string(),
            "a DNS message length of 11, shorter than the 12-byte header"
        );
        // A reader stops after such a prefix.
        assert_eq!(span(&[0, 0, 0, 0], 2), Some(2));
        assert_eq!(span(&[0, 11], 1), Some(2));
        let after = [encode(&message(12)).unwrap(), vec![0, 5]].concat();
        assert_eq!(span(&after, 2), Some(16));
    }

    #[test]
    fn two_messages_in_one_read() {
        let (a, b) = (message(20), message(30));
        let both = [encode(&a).unwrap(), encode(&b).unwrap()].concat();
        let Ok(Frame::Message { message, rest }) = decode(&both) else {
            panic!("no first message");
        };
        assert_eq!(message, a);
        assert_eq!(
            decode(rest).unwrap(),
            Frame::Message {
                message: &b,
                rest: &[]
            }
        );
        assert_eq!(span(&both, 1), Some(22));
        assert_eq!(span(&both, 2), Some(54));
        assert_eq!(span(&both, 0), Some(0));
        // The second prefix is in as soon as the first message is.
        assert_eq!(span(&both[..23], 2), None);
        assert_eq!(span(&both[..24], 2), Some(54));
        // Bytes after both are left for the caller.
        let more = [both.clone(), vec![9]].concat();
        let Ok(Frame::Message { rest, .. }) = decode(&more) else {
            panic!("no first message");
        };
        let Ok(Frame::Message { rest, .. }) = decode(rest) else {
            panic!("no second message");
        };
        assert_eq!(rest, [9]);
    }

    #[test]
    fn a_message_cut_by_the_end_of_the_stream_stays_incomplete() {
        let framed = encode(&message(100)).unwrap();
        // The stream ends here: what came is not a message, and how much
        // was missing is known.
        let cut = &framed[..framed.len() - 1];
        assert_eq!(decode(cut), Ok(Frame::Incomplete { len: Some(100) }));
        let second = [encode(&message(12)).unwrap(), framed[..5].to_vec()].concat();
        let Ok(Frame::Message { rest, .. }) = decode(&second) else {
            panic!("no first message");
        };
        assert_eq!(decode(rest), Ok(Frame::Incomplete { len: Some(100) }));
    }
}
