//! Named position markers (`host`, `sld`, `sniext`, ...) as stream offsets.
//!
//! Meanings follow the strategy language design: a marker is a byte offset in
//! the whole first message, independent of how TCP segments it.

use core::fmt;
use core::ops::Range;
use core::str::FromStr;

use crate::tls::ClientHello;

/// A named marker of the position language.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Marker {
    /// First byte of the HTTP request line (HTTP only).
    Method,
    /// First byte of the host name (SNI `host_name`, or the `Host:` value).
    Host,
    /// One past the last byte of the host name.
    EndHost,
    /// First byte of the second-level domain (`www.example.com` -> `example`).
    Sld,
    /// Middle of the SLD: `sld + len(sld) / 2`, computed in message offsets.
    MidSld,
    /// One past the last byte of the SLD.
    EndSld,
    /// First byte (type field) of the `server_name` extension (TLS only).
    SniExt,
}

impl Marker {
    /// The marker's name in the position language.
    pub fn name(self) -> &'static str {
        match self {
            Marker::Method => "method",
            Marker::Host => "host",
            Marker::EndHost => "endhost",
            Marker::Sld => "sld",
            Marker::MidSld => "midsld",
            Marker::EndSld => "endsld",
            Marker::SniExt => "sniext",
        }
    }

    /// Every marker, in a fixed order.
    pub const ALL: [Marker; 7] = [
        Marker::Method,
        Marker::Host,
        Marker::EndHost,
        Marker::Sld,
        Marker::MidSld,
        Marker::EndSld,
        Marker::SniExt,
    ];
}

impl fmt::Display for Marker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Error for an unknown marker name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownMarker;

impl FromStr for Marker {
    type Err = UnknownMarker;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Marker::ALL
            .into_iter()
            .find(|m| m.name() == s)
            .ok_or(UnknownMarker)
    }
}

/// Resolved markers of one first message, as stream offsets. A marker that
/// does not exist in this message (no SNI, no SLD, `method` in TLS) is `None`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Markers {
    pub method: Option<usize>,
    pub host: Option<usize>,
    pub endhost: Option<usize>,
    pub sld: Option<usize>,
    pub midsld: Option<usize>,
    pub endsld: Option<usize>,
    pub sniext: Option<usize>,
}

impl Markers {
    /// Look up one marker.
    pub fn get(&self, marker: Marker) -> Option<usize> {
        match marker {
            Marker::Method => self.method,
            Marker::Host => self.host,
            Marker::EndHost => self.endhost,
            Marker::Sld => self.sld,
            Marker::MidSld => self.midsld,
            Marker::EndSld => self.endsld,
            Marker::SniExt => self.sniext,
        }
    }
}

/// Markers of a parsed ClientHello.
///
/// `endhost` and `endsld` are one past the stream offset of the last byte, so
/// they stay correct when a record header falls inside the name. `midsld` is
/// computed in message offsets and then mapped.
///
/// Without SNI every marker is `None`. With an empty host name only `sniext`
/// is set: there is no host byte for `host` to point at, nor a last byte for
/// `endhost` to follow. `sld`, `midsld` and `endsld` are `None` whenever
/// [`sld_range`] finds no SLD. `method` is always `None` (TLS has none).
pub fn from_client_hello(hello: &ClientHello) -> Markers {
    let Some(sni) = &hello.sni else {
        return Markers::default();
    };
    let at = |msg: usize| hello.stream_offset(msg);
    // One past the stream offset of the byte before message offset `end`.
    let after = |end: usize| {
        end.checked_sub(1)
            .and_then(at)
            .and_then(|s| s.checked_add(1))
    };

    let mut markers = Markers {
        sniext: at(sni.ext),
        ..Markers::default()
    };
    let host = &sni.host;
    if host.is_empty() {
        return markers;
    }
    markers.host = at(host.start);
    markers.endhost = after(host.end);
    if let Some(sld) = sld_range(&sni.name) {
        let start = host.start.checked_add(sld.start);
        let mid = start.and_then(|s| s.checked_add(sld.len() / 2));
        markers.sld = start.and_then(at);
        markers.midsld = mid.and_then(at);
        markers.endsld = host.start.checked_add(sld.end).and_then(after);
    }
    markers
}

/// Markers of a parsed HTTP request. `method` is always `Some(0)`. Without a
/// Host header, or with an empty host name, only `method` is set. `sld`,
/// `midsld`, `endsld` follow [`sld_range`] on the host name (so `None` for IP
/// literals and names without an SLD); `midsld = sld + len(sld)/2`. `sniext`
/// is always `None`. All offsets are offsets in `buf` (an HTTP request is not
/// split into records, so message offset == stream offset).
pub fn from_http_request(buf: &[u8], req: &crate::http::Request) -> Markers {
    let mut markers = Markers {
        method: Some(0),
        ..Markers::default()
    };
    let Some(name) = req.host_name(buf) else {
        return markers;
    };
    let Some(host) = req.host.as_ref().map(|h| &h.name) else {
        return markers;
    };
    markers.host = Some(host.start);
    markers.endhost = Some(host.end);
    if let Some(sld) = sld_range(name) {
        markers.sld = host.start.checked_add(sld.start);
        markers.midsld = markers.sld.and_then(|s| s.checked_add(sld.len() / 2));
        markers.endsld = host.start.checked_add(sld.end);
    }
    markers
}

/// Two-part public suffixes under which the SLD is the third label from the
/// end. A stand-in for the Public Suffix List: short, and wrong for any
/// suffix it does not list.
const TWO_PART_SUFFIXES: &[&[u8]] = &[
    b"co.uk", b"org.uk", b"ac.uk", b"gov.uk", b"me.uk", b"net.uk", b"ltd.uk", b"plc.uk", b"com.tr",
    b"net.tr", b"org.tr", b"gen.tr", b"edu.tr", b"gov.tr", b"k12.tr", b"bel.tr", b"biz.tr",
    b"info.tr", b"web.tr", b"av.tr", b"tv.tr", b"com.au", b"net.au", b"org.au", b"edu.au",
    b"gov.au", b"co.jp", b"ne.jp", b"or.jp", b"ac.jp", b"co.kr", b"or.kr", b"co.nz", b"org.nz",
    b"net.nz", b"co.za", b"com.br", b"com.cn", b"co.in", b"com.mx", b"com.tw", b"com.hk",
    b"com.sg", b"co.il",
];

/// Byte range of the second-level-domain label inside `host`.
///
/// v1 rule: the label before the last one, except that for a small built-in
/// list of two-part public suffixes (`co.uk`, `com.tr`, ...) it is the label
/// before those two. A single trailing dot is ignored. Returns `None` for a
/// name with fewer labels than needed, an empty label, or an IP literal.
///
/// Labels are split on `.` only; suffixes match ASCII case-insensitively. An
/// IPv4 literal is four all-digit labels; anything containing `:` is taken
/// for an IPv6 literal. The returned range is never empty.
pub fn sld_range(host: &[u8]) -> Option<Range<usize>> {
    let name = host.strip_suffix(b".").unwrap_or(host);
    if name.is_empty() || name.contains(&b':') {
        return None;
    }
    // The last three labels as (start, end), oldest first, and the count.
    let mut last: [Option<(usize, usize)>; 3] = [None; 3];
    let mut count = 0usize;
    let mut all_digits = true;
    let mut start = 0usize;
    for label in name.split(|&b| b == b'.') {
        if label.is_empty() {
            return None;
        }
        let end = start.checked_add(label.len())?;
        all_digits &= label.iter().all(u8::is_ascii_digit);
        let [_, second, third] = last;
        last = [second, third, Some((start, end))];
        count = count.saturating_add(1);
        start = end.saturating_add(1);
    }
    if count == 4 && all_digits {
        return None;
    }
    let [third_last, second_last, _] = last;
    let (suffix_start, second_end) = second_last?;
    let suffix = name.get(suffix_start..)?;
    let two_part = TWO_PART_SUFFIXES
        .iter()
        .any(|known| suffix.eq_ignore_ascii_case(known));
    let (start, end) = if two_part {
        third_last?
    } else {
        (suffix_start, second_end)
    };
    Some(start..end)
}

#[cfg(test)]
// A hello's records are a list of ranges, often of one.
#[allow(clippy::single_range_in_vec_init)]
mod tests {
    use super::*;
    use crate::tls::{ClientHello, Sni};

    fn sld(host: &str) -> Option<&str> {
        sld_range(host.as_bytes()).map(|r| &host[r])
    }

    #[test]
    fn sld_of_plain_names() {
        assert_eq!(sld("www.example.com"), Some("example"));
        assert_eq!(sld("example.com"), Some("example"));
        assert_eq!(sld("example.com."), Some("example"));
        assert_eq!(sld("blocked.example"), Some("blocked"));
        assert_eq!(sld("a.b.c.d.e"), Some("d"));
        assert_eq!(sld("x.y"), Some("x"));
    }

    #[test]
    fn sld_under_two_part_suffixes() {
        assert_eq!(sld("a.b.co.uk"), Some("b"));
        assert_eq!(sld("example.co.uk"), Some("example"));
        assert_eq!(sld("www.example.com.tr"), Some("example"));
        assert_eq!(sld("EXAMPLE.CO.UK."), Some("EXAMPLE"));
        assert_eq!(sld("www.Example.Com.Tr"), Some("Example"));
        assert_eq!(sld("co.uk"), None);
        assert_eq!(sld("co.uk."), None);
        assert_eq!(sld("CO.UK"), None);
        // Not a listed suffix: the ordinary rule applies.
        assert_eq!(sld("example.xx.uk"), Some("xx"));
        // A listed suffix must be the whole last two labels.
        assert_eq!(sld("example.taco.uk"), Some("taco"));
    }

    #[test]
    fn no_sld() {
        assert_eq!(sld(""), None);
        assert_eq!(sld("."), None);
        assert_eq!(sld("localhost"), None);
        assert_eq!(sld("localhost."), None);
        assert_eq!(sld("a..b"), None);
        assert_eq!(sld(".example.com"), None);
        assert_eq!(sld("example.com.."), None);
        assert_eq!(sld("1.2.3.4"), None);
        assert_eq!(sld("1.2.3.4."), None);
        assert_eq!(sld("::1"), None);
        assert_eq!(sld("[2001:db8::1]"), None);
        assert_eq!(sld("example.com:443"), None);
    }

    #[test]
    fn digit_labels_that_are_not_ipv4() {
        assert_eq!(sld("1.2.3"), Some("2"));
        assert_eq!(sld("1.2.3.4.5"), Some("4"));
        assert_eq!(sld("1.2.3.example"), Some("3"));
    }

    #[test]
    fn sld_of_non_ascii_bytes() {
        let host = "www.\u{00f6}rnek.com.tr".as_bytes();
        let range = sld_range(host).unwrap();
        assert_eq!(&host[range], "\u{00f6}rnek".as_bytes());
        assert_eq!(sld_range(&[0xff, b'.', 0xfe]), Some(0..1));
    }

    /// A one-record hello whose host name starts at message offset
    /// `host_start`; `sniext` sits 9 bytes before it, as in a real hello.
    fn single_record_hello(name: &[u8], host_start: usize) -> ClientHello {
        let message_len = host_start + name.len() + 3;
        ClientHello {
            early_data: false,
            records: vec![0..5 + message_len],
            message_len,
            record_version: 0x0301,
            sni: Some(Sni {
                ext: host_start - 9,
                host: host_start..host_start + name.len(),
                name: name.to_vec(),
            }),
        }
    }

    #[test]
    fn markers_of_a_single_record() {
        let hello = single_record_hello(b"www.example.com", 100);
        let m = from_client_hello(&hello);
        assert_eq!(m.method, None);
        assert_eq!(m.sniext, Some(96));
        assert_eq!(m.host, Some(105));
        assert_eq!(m.endhost, Some(120));
        assert_eq!(m.sld, Some(109));
        assert_eq!(m.midsld, Some(112));
        assert_eq!(m.endsld, Some(116));
        assert_eq!(m.get(Marker::Host), m.host);
        assert_eq!(m.get(Marker::MidSld), m.midsld);
    }

    #[test]
    fn markers_when_a_record_header_splits_the_name() {
        let mut hello = single_record_hello(b"example.com", 50);
        // The first record carries message bytes 0..52: "ex|ample.com".
        let rest = hello.message_len - 52;
        hello.records = vec![0..57, 57..62 + rest];
        let m = from_client_hello(&hello);
        assert_eq!(m.host, Some(55));
        assert_eq!(m.sld, Some(55));
        assert_eq!(hello.stream_offset(52), Some(62));
        assert_eq!(m.midsld, Some(63)); // message offset 53
        assert_eq!(m.endsld, Some(67)); // last SLD byte 56 is at 66
        assert_eq!(m.endhost, Some(71)); // last host byte 60 is at 70
    }

    #[test]
    fn endhost_at_a_record_boundary_stays_before_the_header() {
        let mut hello = single_record_hello(b"a.bc", 20);
        // The first record ends right after the host name (message offset 24).
        let rest = hello.message_len - 24;
        hello.records = vec![0..29, 29..34 + rest];
        let m = from_client_hello(&hello);
        assert_eq!(m.endhost, Some(29));
        assert_eq!(hello.stream_offset(24), Some(34));
    }

    #[test]
    fn no_sni_no_markers() {
        let mut hello = single_record_hello(b"example.com", 50);
        hello.sni = None;
        assert_eq!(from_client_hello(&hello), Markers::default());
    }

    #[test]
    fn empty_name_sets_only_sniext() {
        let hello = single_record_hello(b"", 50);
        let m = from_client_hello(&hello);
        assert_eq!(
            m,
            Markers {
                sniext: Some(46),
                ..Markers::default()
            }
        );
    }

    #[test]
    fn name_without_sld_keeps_host_markers() {
        let hello = single_record_hello(b"localhost", 50);
        let m = from_client_hello(&hello);
        assert_eq!((m.host, m.endhost), (Some(55), Some(64)));
        assert_eq!((m.sld, m.midsld, m.endsld), (None, None, None));
    }

    #[test]
    fn inconsistent_hello_does_not_panic() {
        let hello = ClientHello {
            early_data: false,
            records: vec![usize::MAX - 2..usize::MAX, Range { start: 9, end: 3 }],
            message_len: usize::MAX,
            record_version: 0,
            sni: Some(Sni {
                ext: usize::MAX,
                host: usize::MAX - 1..usize::MAX,
                name: b"a.b".to_vec(),
            }),
        };
        let _ = from_client_hello(&hello);
        let hello = ClientHello {
            early_data: false,
            records: Vec::new(),
            message_len: 0,
            record_version: 0,
            sni: Some(Sni {
                ext: 0,
                host: Range { start: 5, end: 2 },
                name: b"x.y".to_vec(),
            }),
        };
        let _ = from_client_hello(&hello);
    }

    #[test]
    fn marker_names_round_trip() {
        for marker in Marker::ALL {
            assert_eq!(marker.name().parse(), Ok(marker));
            assert_eq!(marker.to_string(), marker.name());
        }
        assert_eq!("nope".parse::<Marker>(), Err(UnknownMarker));
    }

    #[test]
    fn http_markers_with_port() {
        let buf = b"GET / HTTP/1.1\r\nHost: www.example.com:8080\r\n\r\n";
        let req = crate::http::parse_request(buf).unwrap();
        let m = from_http_request(buf, &req);
        assert_eq!(m.method, Some(0));
        assert_eq!(m.host, Some(22));
        assert_eq!(m.endhost, Some(37));
        assert_eq!(m.sld, Some(26));
        assert_eq!(m.midsld, Some(29));
        assert_eq!(m.endsld, Some(33));
        assert_eq!(m.sniext, None);
    }

    #[test]
    fn http_markers_without_sld_or_host() {
        let only_method = Markers {
            method: Some(0),
            ..Markers::default()
        };
        let buf = b"GET / HTTP/1.0\r\n\r\n";
        let req = crate::http::parse_request(buf).unwrap();
        assert_eq!(from_http_request(buf, &req), only_method);
        let buf = b"GET / HTTP/1.1\r\nHost:\r\n\r\n";
        let req = crate::http::parse_request(buf).unwrap();
        assert_eq!(from_http_request(buf, &req), only_method);

        for (host, start, end) in [("192.0.2.7", 22, 31), ("[2001:db8::1]:443", 22, 35)] {
            let buf = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
            let req = crate::http::parse_request(buf.as_bytes()).unwrap();
            let m = from_http_request(buf.as_bytes(), &req);
            assert_eq!((m.host, m.endhost), (Some(start), Some(end)), "{host}");
            assert_eq!((m.sld, m.midsld, m.endsld), (None, None, None), "{host}");
        }
    }

    #[test]
    fn http_markers_under_two_part_suffix() {
        let buf = b"GET / HTTP/1.1\r\nHost: example.co.uk\r\n\r\n";
        let req = crate::http::parse_request(buf).unwrap();
        let m = from_http_request(buf, &req);
        assert_eq!((m.sld, m.midsld, m.endsld), (Some(22), Some(25), Some(29)));
        assert_eq!(m.endhost, Some(35));
    }
}
