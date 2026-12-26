//! The configured signs of the `http_block` detector for plain HTTP
//! (`engine.block_hosts`, `engine.block_marks`): a redirect to a known block
//! host, and a block-page mark in the first 4 KB of the answer.
//!
//! Pure: the proxy reads the server's first bytes and asks [`BlockSigns::look`]
//! after every read whether it may decide. The input comes from the network
//! (or a censor), so nothing here indexes past a slice or panics.

use std::collections::HashSet;
use std::net::IpAddr;

use crate::{Event, Proto, answer};

/// How much of the answer (status line, headers and body) is looked at:
/// the header block must end within it, and marks are looked for in it.
pub const WINDOW: usize = 4096;

/// The block hosts and marks; empty by default (no built-in list).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockSigns {
    /// Lower case, without a trailing dot; an IP address in its canonical
    /// text form.
    hosts: HashSet<String>,
    marks: Vec<Vec<u8>>,
}

/// What the bytes read so far allow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Look {
    /// Read more, until the wait for the answer ends.
    More,
    /// The header block is complete but the marks need more of the body:
    /// read on while the server keeps sending.
    Body,
    /// The decision.
    Done(Event),
}

impl BlockSigns {
    /// Hosts and marks as the configuration gives them (validated there);
    /// empty entries are skipped.
    pub fn new<H, M>(hosts: impl IntoIterator<Item = H>, marks: impl IntoIterator<Item = M>) -> Self
    where
        H: AsRef<str>,
        M: AsRef<[u8]>,
    {
        BlockSigns {
            hosts: hosts
                .into_iter()
                .filter_map(|h| canonical_host(h.as_ref()))
                .collect(),
            marks: marks
                .into_iter()
                .map(|m| m.as_ref().to_vec())
                .filter(|m| !m.is_empty())
                .collect(),
        }
    }

    /// No hosts and no marks: the detector sees the status line only.
    pub fn is_empty(&self) -> bool {
        self.hosts.is_empty() && self.marks.is_empty()
    }

    /// Whether `host` (from a `Location` header) is a block host or a name
    /// below one.
    pub fn is_block_host(&self, host: &str) -> bool {
        let Some(host) = canonical_host(host) else {
            return false;
        };
        if host.parse::<IpAddr>().is_ok() {
            return self.hosts.contains(&host);
        }
        let mut rest = host.as_str();
        loop {
            if self.hosts.contains(rest) {
                return true;
            }
            match rest.split_once('.') {
                Some((_, parent)) => rest = parent,
                None => return false,
            }
        }
    }

    /// The decision on the server's first bytes of a plain HTTP answer, or
    /// what to read first. `ended`: no more bytes will be read (the server
    /// closed, reset or paused, or the wait ended); the answer is then
    /// always [`Look::Done`].
    ///
    /// A 451 or an answer that is not HTTP/1.x is decided as soon as its
    /// status tells, as without signs. A 3xx waits for its header block when
    /// there are block hosts; any answer waits for the end of its body, up
    /// to [`WINDOW`] bytes, when there are marks.
    pub fn look(&self, first: &[u8], ended: bool) -> Look {
        let undecided = if ended {
            Look::Done(Event::Answered)
        } else {
            Look::More
        };
        match answer(Proto::Http, first) {
            None => return undecided,
            Some(Event::Answered) => {}
            Some(event) => return Look::Done(event),
        }
        let Some(status) = status(first) else {
            return Look::Done(Event::Answered);
        };
        let redirect = (300..400).contains(&status) && !self.hosts.is_empty();
        if !redirect && self.marks.is_empty() {
            return Look::Done(Event::Answered);
        }
        let window = first.get(..WINDOW).unwrap_or(first);
        let full = first.len() >= WINDOW;
        let head = Head::parse(window);
        if redirect && (head.end.is_some() || ended || full) {
            let blocked = head
                .values(b"location")
                .filter_map(location_host)
                .any(|h| self.is_block_host(h));
            if blocked {
                return Look::Done(Event::HttpBlock(status));
            }
        }
        // A mark decides as soon as it is there; only its absence waits.
        if self.marks.iter().any(|m| contains(window, m)) {
            return Look::Done(Event::HttpBlock(status));
        }
        match head.end {
            None if ended || full => Look::Done(Event::Answered),
            None => Look::More,
            Some(_) if self.marks.is_empty() => Look::Done(Event::Answered),
            Some(end) if ended || full || body_complete(&head, status, end, first) => {
                Look::Done(Event::Answered)
            }
            Some(_) => Look::Body,
        }
    }
}

/// `host` in lower case without a trailing dot or IPv6 brackets; an IP
/// address in its canonical form. `None` for an empty or non-ASCII name.
fn canonical_host(host: &str) -> Option<String> {
    let host = host.strip_suffix('.').unwrap_or(host);
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    (!host.is_empty() && host.is_ascii()).then(|| host.to_ascii_lowercase())
}

/// The status code of an `HTTP/1.x DDD` status line.
fn status(first: &[u8]) -> Option<u16> {
    if !first.starts_with(b"HTTP/1.") || first.get(8) != Some(&b' ') {
        return None;
    }
    let digits = first.get(9..12)?;
    if !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(digits).ok()?.parse().ok()
}

/// The complete header lines of a response head and where the head ends.
struct Head<'a> {
    /// The header lines after the status line, without their line end.
    lines: Vec<&'a [u8]>,
    /// One past the empty line that ends the header block, if it is there.
    end: Option<usize>,
}

impl<'a> Head<'a> {
    /// Lines end with LF, optionally after CR (as clients accept them).
    fn parse(buf: &'a [u8]) -> Head<'a> {
        let mut lines = Vec::new();
        let mut rest = buf;
        let mut at = 0;
        let mut status_line = true;
        while let Some(i) = rest.iter().position(|&b| b == b'\n') {
            let (line, tail) = rest.split_at(i);
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            rest = tail.get(1..).unwrap_or_default();
            at += i + 1;
            if status_line {
                status_line = false;
            } else if line.is_empty() {
                return Head {
                    lines,
                    end: Some(at),
                };
            } else {
                lines.push(line);
            }
        }
        Head { lines, end: None }
    }

    /// The values of the headers named `name` (lower case), trimmed.
    fn values<'s>(&'s self, name: &'s [u8]) -> impl Iterator<Item = &'a [u8]> + 's {
        self.lines.iter().filter_map(move |line| {
            let colon = line.iter().position(|&b| b == b':')?;
            let (field, value) = line.split_at(colon);
            field
                .eq_ignore_ascii_case(name)
                .then(|| trim(value.get(1..).unwrap_or_default()))
        })
    }
}

/// Whether the whole body is in `first`: a status without a body, a
/// `Content-Length` that is reached, or the last chunk of a chunked body.
fn body_complete(head: &Head<'_>, status: u16, end: usize, first: &[u8]) -> bool {
    if (100..200).contains(&status) || status == 204 || status == 304 {
        return true;
    }
    let length = head
        .values(b"content-length")
        .find_map(|v| std::str::from_utf8(v).ok()?.parse::<usize>().ok());
    match length {
        Some(len) => first.len().saturating_sub(end) >= len,
        None => first.ends_with(b"0\r\n\r\n"),
    }
}

/// The host of a `Location` value with an authority (`http://host/`,
/// `//host:8080`, `https://user@[::1]/`); `None` for a relative reference,
/// which stays on the same host.
fn location_host(value: &[u8]) -> Option<&str> {
    let rest = match value.strip_prefix(b"//") {
        Some(rest) => rest,
        None => {
            let colon = value.iter().position(|&b| b == b':')?;
            let (scheme, tail) = value.split_at(colon);
            let scheme_ok = scheme.first().is_some_and(u8::is_ascii_alphabetic)
                && scheme
                    .iter()
                    .all(|&b| b.is_ascii_alphanumeric() || b"+-.".contains(&b));
            if !scheme_ok {
                return None;
            }
            tail.get(1..)?.strip_prefix(b"//")?
        }
    };
    let authority_end = rest
        .iter()
        .position(|b| b"/?#".contains(b))
        .unwrap_or(rest.len());
    let authority = rest.get(..authority_end)?;
    let host_port = match authority.iter().rposition(|&b| b == b'@') {
        Some(at) => authority.get(at + 1..)?,
        None => authority,
    };
    let host = if host_port.starts_with(b"[") {
        let close = host_port.iter().position(|&b| b == b']')?;
        host_port.get(..=close)?
    } else {
        let colon = host_port
            .iter()
            .position(|&b| b == b':')
            .unwrap_or(host_port.len());
        host_port.get(..colon)?
    };
    std::str::from_utf8(host).ok().filter(|h| !h.is_empty())
}

fn trim(value: &[u8]) -> &[u8] {
    let ws = |b: &u8| *b == b' ' || *b == b'\t';
    let start = value.iter().position(|b| !ws(b)).unwrap_or(value.len());
    let end = value.iter().rposition(|b| !ws(b)).map_or(start, |i| i + 1);
    value.get(start..end).unwrap_or_default()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Event::{Answered, HttpBlock};

    fn hosts(list: &[&str]) -> BlockSigns {
        BlockSigns::new(list.iter().copied(), Vec::<&[u8]>::new())
    }

    fn marks(list: &[&str]) -> BlockSigns {
        BlockSigns::new(Vec::<&str>::new(), list.iter().copied())
    }

    fn redirect(location: &str) -> Vec<u8> {
        format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n")
            .into_bytes()
    }

    #[test]
    fn empty_signs_decide_on_the_status_line() {
        let s = BlockSigns::default();
        assert!(s.is_empty());
        assert!(BlockSigns::new([""], [""]).is_empty());
        assert_eq!(s.look(b"HTTP/1.1 30", false), Look::More);
        assert_eq!(s.look(b"HTTP/1.1 302", false), Look::Done(Answered));
        assert_eq!(s.look(b"HTTP/1.1 451", false), Look::Done(HttpBlock(451)));
        assert_eq!(s.look(b"HTT", true), Look::Done(Answered));
    }

    #[test]
    fn a_redirect_to_a_block_host_is_a_block() {
        let s = hosts(&["Warning.Example.", "192.0.2.9", "[2001:db8::1]"]);
        for location in [
            "http://warning.example/",
            "http://WARNING.example",
            "https://warning.example:8443/x?y",
            "//warning.example/path",
            "http://user:pw@warning.example/",
            "http://www.warning.example./",
            "http://192.0.2.9:80/",
            "http://[2001:DB8:0::1]:8080/",
        ] {
            assert_eq!(
                s.look(&redirect(location), false),
                Look::Done(HttpBlock(302)),
                "{location}"
            );
        }
        for location in [
            "/warning.example/",
            "warning.example",
            "http://notwarning.example/",
            "http://warning.example.org/",
            "http://site.example/?next=http://warning.example/",
            "mailto:warning.example",
            "http://192.0.2.99/",
        ] {
            assert_eq!(
                s.look(&redirect(location), false),
                Look::Done(Answered),
                "{location}"
            );
        }
        // A 200 with such a Location is no redirect; 301 and 307 are.
        let ok = b"HTTP/1.1 200 OK\r\nLocation: http://warning.example/\r\n\r\n";
        assert_eq!(s.look(ok, false), Look::Done(Answered));
        let moved = b"HTTP/1.0 301 Moved\r\nlocation:http://warning.example\r\n\r\n";
        assert_eq!(s.look(moved, false), Look::Done(HttpBlock(301)));
        let temp = b"HTTP/1.1 307 x\nLOCATION:  //warning.example \n\n";
        assert_eq!(s.look(temp, false), Look::Done(HttpBlock(307)));
    }

    #[test]
    fn a_redirect_waits_for_its_header_block() {
        let s = hosts(&["warning.example"]);
        let page = redirect("http://warning.example/");
        // Split anywhere before the empty line: read on.
        let end = page.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        for cut in 12..end {
            assert_eq!(s.look(&page[..cut], false), Look::More, "cut {cut}");
        }
        assert_eq!(s.look(&page[..end], false), Look::Done(HttpBlock(302)));
        // Cut short after the Location line: decided on what came.
        let cut = b"HTTP/1.1 302 Found\r\nLocation: http://warning.example/\r\nX-";
        assert_eq!(s.look(cut, true), Look::Done(HttpBlock(302)));
        // A Location line not yet ended does not count.
        let half = b"HTTP/1.1 302 Found\r\nLocation: http://warning.exa";
        assert_eq!(s.look(half, true), Look::Done(Answered));
        // A header block that does not end within the window is decided at
        // the window.
        let mut long = b"HTTP/1.1 302 Found\r\nLocation: http://warning.example/\r\n".to_vec();
        long.resize(WINDOW, b'a');
        assert_eq!(s.look(&long, false), Look::Done(HttpBlock(302)));
        let mut late = b"HTTP/1.1 302 Found\r\nX: ".to_vec();
        late.resize(WINDOW, b'a');
        late.extend_from_slice(b"\r\nLocation: http://warning.example/\r\n\r\n");
        assert_eq!(s.look(&late, false), Look::Done(Answered));
    }

    #[test]
    fn marks_are_found_in_the_first_4_kb() {
        let s = marks(&["blocked by order", "Status: 302"]);
        let page = b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nxx blocked by order.";
        assert_eq!(s.look(page, false), Look::Done(HttpBlock(200)));
        // Across the header/body boundary and in a header, at once: no
        // wait for a body without a length.
        let at_once = b"HTTP/1.1 200 OK\r\nX: blocked\r\n\r\n";
        assert_eq!(
            marks(&["blocked\r\n\r\n"]).look(at_once, false),
            Look::Done(HttpBlock(200))
        );
        let in_head = b"HTTP/1.1 200 OK\r\nX: blocked by order\r\nY: ";
        assert_eq!(s.look(in_head, false), Look::Done(HttpBlock(200)));
        let across = b"HTTP/1.1 200 OK\r\nX: blocked\r\nContent-Length: 4\r\n\r\nhere";
        assert_eq!(
            marks(&["4\r\n\r\nhe"]).look(across, false),
            Look::Done(HttpBlock(200))
        );
        let header = b"HTTP/1.1 403 F\r\nStatus: 302\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(s.look(header, false), Look::Done(HttpBlock(403)));
        // Marks are bytes: case counts.
        assert_eq!(
            s.look(
                b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nBLOCKED BY ORDER",
                true
            ),
            Look::Done(Answered)
        );
        // A mark that ends past the window is not seen.
        let mut late = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        late.resize(WINDOW - 5, b'.');
        late.extend_from_slice(b"blocked by order");
        assert_eq!(s.look(&late, false), Look::Done(Answered));
        let mut inside = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        inside.resize(WINDOW - 16, b'.');
        inside.extend_from_slice(b"blocked by order");
        assert_eq!(s.look(&inside, false), Look::Done(HttpBlock(200)));
    }

    #[test]
    fn marks_wait_for_the_body() {
        let s = marks(&["blocked"]);
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n";
        assert_eq!(s.look(&head[..20], false), Look::More);
        assert_eq!(s.look(head, false), Look::Body);
        let mut page = head.to_vec();
        page.extend_from_slice(b"x blo");
        assert_eq!(s.look(&page, false), Look::Body);
        // The server pauses: decided on what came.
        assert_eq!(s.look(&page, true), Look::Done(Answered));
        page.extend_from_slice(b"cked");
        assert_eq!(s.look(&page, false), Look::Done(HttpBlock(200)));
        // No Content-Length: until the last chunk, or a pause.
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n";
        assert_eq!(s.look(chunked, false), Look::Body);
        let mut done = chunked.to_vec();
        done.extend_from_slice(b"0\r\n\r\n");
        assert_eq!(s.look(&done, false), Look::Done(Answered));
        // No body: decided at the end of the head.
        let empty = b"HTTP/1.1 304 Not Modified\r\n\r\n";
        assert_eq!(s.look(empty, false), Look::Done(Answered));
    }

    #[test]
    fn a_451_and_other_answers_are_decided_at_once() {
        let s = BlockSigns::new(["warning.example"], ["blocked"]);
        assert_eq!(s.look(b"HTTP/1.1 451", false), Look::Done(HttpBlock(451)));
        assert_eq!(s.look(b"SSH-2.0-x", false), Look::Done(Answered));
        assert_eq!(s.look(b"HTTP/2 200 x", false), Look::Done(Answered));
        assert_eq!(s.look(b"HTTP/1.1 2xx x", false), Look::Done(Answered));
        assert_eq!(s.look(b"HTTP/1.1 20", false), Look::More);
        // Hosts only: a non-redirect is decided by its status code.
        let h = hosts(&["warning.example"]);
        assert_eq!(h.look(b"HTTP/1.1 200", false), Look::Done(Answered));
        assert_eq!(h.look(b"HTTP/1.1 302", false), Look::More);
    }

    #[test]
    fn location_hosts() {
        fn host(v: &str) -> Option<&str> {
            location_host(v.as_bytes())
        }
        assert_eq!(host("http://a.example"), Some("a.example"));
        assert_eq!(host("http://a.example:81/x"), Some("a.example"));
        assert_eq!(host("http://u@a.example#f"), Some("a.example"));
        assert_eq!(host("http://[::1]:80/"), Some("[::1]"));
        assert_eq!(host("//a.example?q"), Some("a.example"));
        assert_eq!(host("/path"), None);
        assert_eq!(host("http:/a.example"), None);
        assert_eq!(host("1http://a.example"), None);
        assert_eq!(host("http://"), None);
        assert_eq!(host("http://[::1"), None);
        assert_eq!(location_host(b"http://\xff/"), None);
    }

    #[test]
    fn never_panics_on_short_or_odd_input() {
        let s = BlockSigns::new(["a.example"], ["x"]);
        let samples: [&[u8]; 8] = [
            b"",
            b"\n",
            b"HTTP/1.1 302\n\n",
            b"HTTP/1.1 302 x\r\nLocation\r\n\r\n",
            b"HTTP/1.1 302 x\r\nLocation: http://[\r\n\r\n",
            b"HTTP/1.1 302 x\r\n:\r\n\r\n",
            b"HTTP/1.1 200 x\r\nContent-Length: 99999999999999999999999\r\n\r\n",
            b"HTTP/1.1 999 x\r\n\r\n",
        ];
        for sample in samples {
            for cut in 0..=sample.len() {
                let _ = s.look(&sample[..cut], false);
                assert!(matches!(s.look(&sample[..cut], true), Look::Done(_)));
            }
        }
    }
}
