//! The automatic strategy engine.
//!
//! Pure: no sockets, no clock. The connection flow reports what each attempt
//! ended with ([`Event`]) and the engine answers what to do next
//! ([`Decision`]); the time is passed in, so the rules are tested without a
//! network. [`Attempts`] holds the state of one connection, [`Cache`] what
//! was learned about a target across connections.
//!
//! In it: the events `rst_before_data`, `no_response`, `tls_alert`,
//! `http_block` (with the configured block hosts and marks of
//! [`BlockSigns`]), `connect_error` and `early_fin`; walking the chain within
//! an attempt budget; the RST rule (one plain probe); a rate limit of plain
//! attempts per (IP, port) ([`PlainLimit`]); an in-memory cache keyed by
//! (name, IP, port) with expiry and LRU, which also hints connections
//! without a name, and success and failure counts; the classifier of blocks
//! that no trick opens ([`Classifier`]: IP block, residual block, volume
//! rule, whole chain failed), which only classifies; the verdicts of `meltem diagnose`
//! ([`diagnose`]) and the order and pacing of `meltem search` ([`search`]);
//! the file format of the persisted cache and what of it is restored
//! ([`persist`]).
#![forbid(unsafe_code)]

mod attempts;
mod cache;
mod classify;
pub mod diagnose;
pub mod distance;
mod handoff;
pub mod hops;
mod http_block;
mod limit;
pub mod persist;
pub mod search;
mod streak;

pub use attempts::{Attempts, Budget, Choice, Decision, Event, GiveUp, Learned};
pub use cache::{Cache, Counts, Hint, Key, Ttls};
pub use classify::{Class, Classifier, Thresholds};
pub use handoff::{Handoff, Handoffs};
pub use http_block::{BlockSigns, Look, WINDOW as BLOCK_WINDOW};
pub use limit::PlainLimit;
pub use streak::Streaks;

/// Whether sending without a trick works for a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PlainState {
    #[default]
    Unknown,
    /// Plain sending got through.
    Open,
    /// Plain sending was reset or dropped.
    Blocked,
}

impl PlainState {
    pub fn name(self) -> &'static str {
        match self {
            PlainState::Unknown => "unknown",
            PlainState::Open => "open",
            PlainState::Blocked => "blocked",
        }
    }
}

/// What the first data of a connection is, as far as the detectors care.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    /// A TLS ClientHello: the server answers with TLS records.
    Tls,
    /// An HTTP/1.x request: the server answers with a status line.
    Http,
}

/// What the server's first bytes say: an answer, or a refusal the engine
/// acts on. `None`: too few bytes to tell, read more (an alert record is
/// told by its 7th byte, an HTTP status by its 12th).
pub fn answer(proto: Proto, first: &[u8]) -> Option<Event> {
    match proto {
        Proto::Tls => match first.first() {
            Some(21) if first.len() < 7 => None,
            _ => Some(tls_alert(first).map_or(Event::Answered, Event::TlsAlert)),
        },
        Proto::Http => {
            const STATUS_LINE: usize = b"HTTP/1.1 451".len();
            let prefix = first.len().min(5);
            if first[..prefix] == b"HTTP/"[..prefix] && first.len() < STATUS_LINE {
                return None;
            }
            Some(http_block(first).map_or(Event::Answered, Event::HttpBlock))
        }
    }
}

/// The `http_block` detector on the status line alone: the status of an
/// HTTP response that is a block page by its code (451). The
/// other two signs, a redirect to a block host and a block-page mark, need
/// the configured lists and more of the answer ([`BlockSigns::look`]).
pub fn http_block(first: &[u8]) -> Option<u16> {
    // `HTTP/1.x 451`
    (first.starts_with(b"HTTP/1.") && first.get(8..12) == Some(b" 451")).then_some(451)
}

/// The `tls_alert` detector: the description byte of a TLS alert record at
/// the start of the server's first bytes. `None` for anything else,
/// including an alert record cut short.
pub fn tls_alert(first: &[u8]) -> Option<u8> {
    // Record header (content type 21, version, length), then level and
    // description.
    match first {
        [21, 3, _, _, _, _level, description, ..] => Some(*description),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alerts_are_told_from_handshakes() {
        // fatal decode_error, as a server that takes no split record sends it
        assert_eq!(tls_alert(&[0x15, 3, 3, 0, 2, 2, 50]), Some(50));
        assert_eq!(tls_alert(&[0x15, 3, 1, 0, 2, 2, 40, 0x16]), Some(40));
        // A ServerHello record, a short alert, an HTTP answer, nothing.
        assert_eq!(tls_alert(&[0x16, 3, 3, 0, 80, 2]), None);
        assert_eq!(tls_alert(&[0x15, 3, 3, 0, 2, 2]), None);
        assert_eq!(tls_alert(b"HTTP/1.1 200 OK\r\n"), None);
        assert_eq!(tls_alert(&[]), None);
    }

    #[test]
    fn a_451_is_a_block_page() {
        let page = b"HTTP/1.1 451 Unavailable For Legal Reasons\r\n";
        assert_eq!(http_block(page), Some(451));
        assert_eq!(http_block(b"HTTP/1.0 451 x"), Some(451));
        assert_eq!(http_block(b"HTTP/1.1 200 OK\r\n"), None);
        assert_eq!(http_block(b"HTTP/2 451"), None);
    }

    #[test]
    fn the_first_bytes_are_read_until_they_tell() {
        use Event::{Answered, HttpBlock, TlsAlert};
        // A short alert, then the whole one.
        assert_eq!(answer(Proto::Tls, &[21, 3, 3]), None);
        assert_eq!(
            answer(Proto::Tls, &[21, 3, 3, 0, 2, 2, 50]),
            Some(TlsAlert(50))
        );
        assert_eq!(answer(Proto::Tls, &[22, 3]), Some(Answered));
        // A status line up to its code.
        assert_eq!(answer(Proto::Http, b"HTT"), None);
        assert_eq!(answer(Proto::Http, b"HTTP/1.1 45"), None);
        assert_eq!(answer(Proto::Http, b"HTTP/1.1 451"), Some(HttpBlock(451)));
        assert_eq!(answer(Proto::Http, b"HTTP/1.1 200"), Some(Answered));
        // Not an HTTP response at all: forwarded as it is.
        assert_eq!(answer(Proto::Http, b"SSH-2.0"), Some(Answered));
    }
}
