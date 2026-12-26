//! What a client reads of an HTTP/1.x response: the status, the fields of
//! the header, and where the body ends.
//!
//! Unlike the request parser ([`crate::http`]) this is no judge of the
//! message: a field is there or not, and what cannot be read is `None`. It
//! never reads past the buffer and never panics.

/// The status of a status line at the start of `head`.
pub fn status(head: &[u8]) -> Option<u16> {
    let line = head.strip_prefix(b"HTTP/1.")?;
    let code = line.get(2..5)?;
    if line.get(1) != Some(&b' ') || !code.iter().all(u8::is_ascii_digit) {
        return None;
    }
    core::str::from_utf8(code).ok()?.parse().ok()
}

/// The length of the header with the empty line that ends it, once it is
/// all in `buf`.
pub fn head_len(buf: &[u8]) -> Option<usize> {
    let at = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    at.checked_add(4)
}

/// The values of the header's fields named `name` (any case), in order.
pub fn fields<'a>(header: &'a str, name: &'a str) -> impl Iterator<Item = &'a str> {
    header
        .split("\r\n")
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .filter(move |(n, _)| n.trim().eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim())
}

/// The header in `head` is complete and has a field `name` whose value
/// contains `word` (both in lower case; the case there does not matter).
pub fn has(head: &[u8], name: &str, word: &str) -> bool {
    let Some(header) = head_len(head).and_then(|n| head.get(..n)) else {
        return false;
    };
    let header = String::from_utf8_lossy(header);
    fields(&header, name).any(|value| value.to_ascii_lowercase().contains(word))
}

/// The length of the whole response (header and body) when its header is
/// complete in `head` and tells it: `Content-Length`. `None` for chunked or
/// close-delimited bodies and for the statuses that have no body.
pub fn expected_len(head: &[u8]) -> Option<u64> {
    let end = head_len(head)?;
    let header = core::str::from_utf8(head.get(..end)?).ok()?;
    let code = status(head)?;
    if (100..200).contains(&code) || code == 204 || code == 304 {
        return None;
    }
    if fields(header, "transfer-encoding").next().is_some() {
        return None;
    }
    let mut length = None;
    for value in fields(header, "content-length") {
        length = Some(value.parse::<u64>().ok()?);
    }
    u64::try_from(end).ok()?.checked_add(length?)
}

/// The body that the chunks `rest` carry (RFC 9112, section 7.1; extensions
/// and trailers are skipped); `None` when they do not end or are malformed.
pub fn dechunk(mut rest: &[u8]) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let line = rest.windows(2).position(|w| w == b"\r\n")?;
        let size = rest.get(..line)?.split(|b| *b == b';').next()?;
        let size = core::str::from_utf8(size).ok()?.trim();
        // `from_str_radix` takes a sign.
        if !size.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let size = usize::from_str_radix(size, 16).ok()?;
        rest = rest.get(line.checked_add(2)?..)?;
        if size == 0 {
            return Some(body);
        }
        body.extend_from_slice(rest.get(..size)?);
        rest = rest.get(size..)?.strip_prefix(b"\r\n")?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_lines() {
        assert_eq!(status(b"HTTP/1.1 200 OK\r\n"), Some(200));
        assert_eq!(status(b"HTTP/1.0 451 Unavailable"), Some(451));
        assert_eq!(status(b"HTTP/1.1 20"), None);
        assert_eq!(status(b"HTTP/2 200"), None);
        assert_eq!(status(b"hello"), None);
        assert_eq!(status(b""), None);
    }

    #[test]
    fn content_length_tells_the_end() {
        assert_eq!(
            expected_len(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc"),
            Some(49)
        );
        assert_eq!(
            expected_len(b"HTTP/1.0 404 x\r\ncontent-length:0\r\n\r\n"),
            Some(36)
        );
        // Header not complete yet, chunked, no length, 1xx, no number, over
        // what there can be.
        for head in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n"[..],
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nServer: x\r\n\r\n",
            b"HTTP/1.1 100 Continue\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\n\r\n",
        ] {
            assert_eq!(expected_len(head), None, "{}", head.escape_ascii());
        }
    }

    #[test]
    fn a_field_is_found_in_a_complete_header_only() {
        let head = b"HTTP/1.1 200 OK\r\nConnection: Keep-Alive, Close\r\n\r\n";
        assert!(has(head, "connection", "close"));
        assert!(!has(head, "connection", "upgrade"));
        assert!(!has(head, "server", "close"));
        assert!(!has(&head[..head.len() - 1], "connection", "close"));
        // The status line is no field.
        assert!(!has(b"connection: close\r\n\r\n", "connection", "close"));
    }

    #[test]
    fn chunks() {
        let body = |b: &[u8]| dechunk(b);
        assert_eq!(body(b"0\r\n\r\n").unwrap(), b"");
        assert_eq!(
            body(b"3\r\nabc\r\n0a;x=1\r\n0123456789\r\n0\r\nT: 1\r\n\r\n").unwrap(),
            b"abc0123456789"
        );
        for bad in [
            &b""[..],
            b"3\r\nabc",
            b"3\r\nabcd\r\n0\r\n\r\n",
            b"+3\r\nabc\r\n0\r\n\r\n",
            b"x\r\n",
            b"\r\n",
            b"ffffffffffffffff\r\nabc\r\n",
            b"10000000000000000\r\nabc\r\n",
        ] {
            assert_eq!(body(bad), None, "{}", bad.escape_ascii());
        }
    }
}
