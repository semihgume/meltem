//! Incremental HTTP/1.x request-head parsing over the first bytes a client
//! sends.
//!
//! The parser is strict where a proxy needs certainty (line endings, header
//! names, the Host value) and silent where a DPI box would not look (the
//! bytes of a host name are not validated). It never reads past the buffer
//! and never panics.
//!
//! Two properties let a proxy wait for the whole head without guessing:
//!
//! - an error other than [`Error::Incomplete`] is final: every longer buffer
//!   with the same prefix is an error too;
//! - for a valid head of `n` bytes, every shorter prefix is
//!   [`Error::Incomplete`].

use core::fmt;
use core::ops::Range;

/// Largest request head accepted: request line, headers and the final CRLF CRLF.
pub const MAX_HEAD: usize = 16 * 1024;
/// Most header lines accepted.
pub const MAX_HEADERS: usize = 100;
/// Longest method token.
const MAX_METHOD: usize = 20;
/// Longest request-target.
const MAX_TARGET: usize = 8192;

const SP: u8 = b' ';
const HTAB: u8 = b'\t';
const CR: u8 = b'\r';
const LF: u8 = b'\n';

/// A parsed request head. All ranges are offsets into the parsed buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// The method token, e.g. 0..3 for `GET`. Always starts at 0.
    pub method: Range<usize>,
    /// The request-target (origin-form `/path`, authority-form `host:port` for CONNECT, absolute-form, or `*`).
    pub target: Range<usize>,
    /// `HTTP/1.0` or `HTTP/1.1`.
    pub version: Range<usize>,
    /// The Host header, if present.
    pub host: Option<Host>,
    /// One past the CRLF CRLF that ends the head. Bytes after it (a body or pipelined data) are not parsed.
    pub head_len: usize,
}

/// The Host header of a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Host {
    /// The header's name as written (`Host`, `host`, `HOST`, ...).
    pub field: Range<usize>,
    /// Offset of the `:` that ends the header name.
    pub colon: usize,
    /// The field value without leading and trailing whitespace (SP / HTAB); may include `:port`. Empty range (start == end) for an empty value.
    pub value: Range<usize>,
    /// The host name inside `value`, without a `:port` suffix. For an IPv6 literal it is the bracketed form including `[` and `]`. Empty when the value is empty.
    pub name: Range<usize>,
}

/// Why a buffer did not yield a request head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The buffer is a prefix of what could still be a valid head: read more and parse the whole buffer again.
    Incomplete,
    /// The bytes rule out an HTTP/1.x request line (e.g. a TLS record, or a first byte that is not an uppercase letter). Returned as early as possible so callers do not wait for more data.
    NotHttp,
    /// It started like an HTTP request (method token and a space) but breaks the grammar.
    Malformed(&'static str),
    /// No end of head within [`MAX_HEAD`] bytes, or more than [`MAX_HEADERS`] header lines.
    TooLarge,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Incomplete => f.write_str("incomplete HTTP request head"),
            Error::NotHttp => f.write_str("not an HTTP/1.x request"),
            Error::Malformed(reason) => write!(f, "malformed HTTP request: {reason}"),
            Error::TooLarge => f.write_str("HTTP request head too large"),
        }
    }
}

impl core::error::Error for Error {}

impl Request {
    /// The Host header's host name bytes, if any and non-empty.
    pub fn host_name<'a>(&self, buf: &'a [u8]) -> Option<&'a [u8]> {
        let name = &self.host.as_ref()?.name;
        if name.is_empty() {
            return None;
        }
        buf.get(name.clone())
    }
}

/// Bytes of the head window plus the error to report when it runs out.
struct Cursor<'a> {
    window: &'a [u8],
    out_of_data: Error,
}

impl Cursor<'_> {
    fn byte(&self, pos: usize) -> Result<u8, Error> {
        self.window.get(pos).copied().ok_or(self.out_of_data)
    }

    /// Expect the LF of a CRLF at `pos`, the byte after a CR.
    fn expect_lf(&self, pos: usize) -> Result<(), Error> {
        if self.byte(pos)? == LF {
            Ok(())
        } else {
            Err(Error::Malformed("line ending"))
        }
    }
}

fn next(pos: usize) -> usize {
    pos.saturating_add(1)
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Parse a request head from the start of `buf`.
///
/// Grammar (RFC 9112, CRLF line endings only): `method SP request-target SP
/// HTTP-version CRLF`, header lines, an empty line. `Ok` carries ranges into
/// `buf`; bytes after the head are ignored. See [`Error`] for how a caller
/// should react to each failure.
pub fn parse_request(buf: &[u8]) -> Result<Request, Error> {
    let window = buf.get(..MAX_HEAD).unwrap_or(buf);
    let out_of_data = if buf.len() >= MAX_HEAD {
        Error::TooLarge
    } else {
        Error::Incomplete
    };
    let cur = Cursor {
        window,
        out_of_data,
    };

    // Method.
    let mut pos = 0usize;
    loop {
        let b = cur.byte(pos)?;
        if b.is_ascii_uppercase() {
            if pos >= MAX_METHOD {
                return Err(Error::NotHttp);
            }
        } else if b == SP && pos > 0 {
            break;
        } else {
            return Err(Error::NotHttp);
        }
        pos = next(pos);
    }
    let method = 0..pos;

    // Request target.
    pos = next(pos);
    let target_start = pos;
    loop {
        let b = cur.byte(pos)?;
        if b == SP {
            if pos == target_start {
                return Err(Error::Malformed("request target"));
            }
            break;
        }
        if !(0x21..=0x7e).contains(&b) || pos.saturating_sub(target_start) >= MAX_TARGET {
            return Err(Error::Malformed("request target"));
        }
        pos = next(pos);
    }
    let target = target_start..pos;

    // Version.
    pos = next(pos);
    let version_start = pos;
    for &expected in b"HTTP/1." {
        if cur.byte(pos)? != expected {
            return Err(Error::Malformed("version"));
        }
        pos = next(pos);
    }
    if !matches!(cur.byte(pos)?, b'0' | b'1') {
        return Err(Error::Malformed("version"));
    }
    pos = next(pos);
    let version = version_start..pos;
    match cur.byte(pos)? {
        CR => cur.expect_lf(next(pos))?,
        LF => return Err(Error::Malformed("line ending")),
        _ => return Err(Error::Malformed("version")),
    }
    pos = pos.saturating_add(2);

    // Header lines.
    let mut host: Option<Host> = None;
    let mut count = 0usize;
    loop {
        match cur.byte(pos)? {
            CR => {
                cur.expect_lf(next(pos))?;
                pos = pos.saturating_add(2);
                break;
            }
            LF => return Err(Error::Malformed("line ending")),
            SP | HTAB => return Err(Error::Malformed("obsolete line folding")),
            _ => {}
        }
        if count >= MAX_HEADERS {
            return Err(Error::TooLarge);
        }
        count = next(count);

        let name_start = pos;
        loop {
            match cur.byte(pos)? {
                b':' => break,
                CR => {
                    cur.expect_lf(next(pos))?;
                    return Err(Error::Malformed("header name"));
                }
                LF => return Err(Error::Malformed("line ending")),
                b if is_tchar(b) => pos = next(pos),
                _ => return Err(Error::Malformed("header name")),
            }
        }
        if pos == name_start {
            return Err(Error::Malformed("header name"));
        }
        let field = name_start..pos;
        let colon = pos;
        let is_host = window
            .get(field.clone())
            .is_some_and(|n| n.eq_ignore_ascii_case(b"host"));
        if is_host && host.is_some() {
            return Err(Error::Malformed("duplicate Host"));
        }

        // Value: OWS, value, OWS, CRLF.
        pos = next(pos);
        while matches!(cur.byte(pos)?, SP | HTAB) {
            pos = next(pos);
        }
        let value_start = pos;
        let mut value_end = pos;
        loop {
            match cur.byte(pos)? {
                CR => {
                    cur.expect_lf(next(pos))?;
                    break;
                }
                LF => return Err(Error::Malformed("line ending")),
                SP | HTAB => {}
                b if b == 0x7f || b < 0x20 => return Err(Error::Malformed("header value")),
                _ => value_end = next(pos),
            }
            pos = next(pos);
        }
        pos = pos.saturating_add(2);

        if is_host {
            let value = value_start..value_end;
            let name = host_name_range(window, &value)?;
            host = Some(Host {
                field,
                colon,
                value,
                name,
            });
        }
    }

    Ok(Request {
        method,
        target,
        version,
        host,
        head_len: pos,
    })
}

/// The host name inside a Host value: up to the port, or the bracketed IPv6
/// literal. Only the port syntax is checked.
fn host_name_range(buf: &[u8], value: &Range<usize>) -> Result<Range<usize>, Error> {
    const BAD: Error = Error::Malformed("Host");
    let bytes = buf.get(value.clone()).ok_or(BAD)?;
    if bytes.is_empty() {
        return Ok(value.start..value.start);
    }
    let (name_len, rest) = if bytes.first() == Some(&b'[') {
        let close = bytes.iter().position(|&b| b == b']').ok_or(BAD)?;
        let end = next(close);
        (end, bytes.get(end..).ok_or(BAD)?)
    } else {
        match bytes.iter().position(|&b| b == b':') {
            Some(0) => return Err(BAD),
            Some(colon) => (colon, bytes.get(colon..).ok_or(BAD)?),
            None => (bytes.len(), &[][..]),
        }
    };
    if !rest.is_empty() {
        let port = rest.strip_prefix(b":").ok_or(BAD)?;
        if port.is_empty() || port.len() > 5 || !port.iter().all(u8::is_ascii_digit) {
            return Err(BAD);
        }
    }
    Ok(value.start..value.start.saturating_add(name_len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_buffer_is_incomplete() {
        assert_eq!(parse_request(b""), Err(Error::Incomplete));
    }

    #[test]
    fn display_is_informative() {
        assert_eq!(Error::NotHttp.to_string(), "not an HTTP/1.x request");
        assert_eq!(
            Error::Malformed("version").to_string(),
            "malformed HTTP request: version"
        );
    }
}
