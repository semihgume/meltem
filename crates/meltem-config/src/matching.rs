//! Profile matching.
//!
//! A profile's `match` accepts a connection when every field it gives
//! accepts it; a field accepts it when any of its entries does. A profile
//! without `match` accepts every connection. The proxy asks once the
//! connection's first data is read: only then are the name of the SNI or
//! Host and the protocol known.

use std::collections::HashSet;
use std::fmt;
use std::net::IpAddr;

use meltem_frontend::acl::Cidr;

/// What a profile's `match` looks at.
#[derive(Debug, Clone, Copy, Default)]
pub struct Facts<'a> {
    pub port: u16,
    /// The name of the first data's SNI or Host header, else the one the
    /// client asked for (any case; a trailing dot is ignored).
    pub name: Option<&'a str>,
    /// The server address the connection reached.
    pub ip: Option<IpAddr>,
    /// What the first data, or the datagram, is; `None` for none or anything
    /// else.
    pub proto: Option<MatchProto>,
}

/// The protocols `match.proto` knows in this version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchProto {
    /// The first data is a TLS ClientHello.
    Tls,
    /// The first data is an HTTP/1.x request head.
    Http,
    /// A UDP datagram of a QUIC connection.
    Quic,
    /// A UDP datagram, QUIC's included.
    Udp,
}

impl MatchProto {
    pub fn name(self) -> &'static str {
        match self {
            MatchProto::Tls => "tls",
            MatchProto::Http => "http",
            MatchProto::Quic => "quic",
            MatchProto::Udp => "udp",
        }
    }

    /// Whether it is something in UDP datagrams, not on a TCP connection.
    pub fn is_udp(self) -> bool {
        matches!(self, MatchProto::Quic | MatchProto::Udp)
    }

    /// Whether a profile for this protocol takes `found`.
    fn takes(self, found: MatchProto) -> bool {
        self == found || (self == MatchProto::Udp && found == MatchProto::Quic)
    }
}

/// A profile's `match`. `None` fields accept everything.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Match {
    pub ports: Option<Vec<u16>>,
    pub hosts: Option<HostList>,
    pub ips: Option<Vec<Cidr>>,
    pub protos: Option<Vec<MatchProto>>,
    pub name_regex: Option<NameRegex>,
}

impl Match {
    /// Whether the connection described by `facts` matches.
    pub fn accepts(&self, facts: &Facts<'_>) -> bool {
        self.ports.as_ref().is_none_or(|p| p.contains(&facts.port))
            && self
                .protos
                .as_ref()
                .is_none_or(|p| facts.proto.is_some_and(|x| p.iter().any(|p| p.takes(x))))
            && self.ips.as_ref().is_none_or(|list| {
                facts
                    .ip
                    .is_some_and(|ip| list.iter().any(|c| c.contains(ip)))
            })
            && self
                .hosts
                .as_ref()
                .is_none_or(|h| facts.name.is_some_and(|n| h.contains(n)))
            // Last: it costs the most.
            && self
                .name_regex
                .as_ref()
                .is_none_or(|r| facts.name.is_some_and(|n| r.is_match(n)))
    }

    /// Whether the connection described by `asked` matches before it is
    /// made: `match.proto` is not looked at (there is no first data yet).
    /// `asked` holds what the client asked for: a name or an address.
    pub fn accepts_before_data(&self, asked: &Facts<'_>) -> bool {
        Match {
            protos: None,
            ..self.clone()
        }
        .accepts(asked)
    }

    /// Whether it looks at the port alone (or at nothing): only such a
    /// profile hides later ones.
    pub fn by_port_only(&self) -> bool {
        self.hosts.is_none()
            && self.ips.is_none()
            && self.protos.is_none()
            && self.name_regex.is_none()
    }
}

/// `match.sni_regex`: a pattern for the name `match.hostlist` looks at (any
/// case, a trailing dot ignored). It may match anywhere in the name unless
/// it is anchored.
#[derive(Debug, Clone)]
pub struct NameRegex(regex::bytes::Regex);

/// Memory for one compiled pattern at most.
const REGEX_SIZE_MAX: usize = 1 << 20;

impl NameRegex {
    pub fn new(pattern: &str) -> Result<NameRegex, regex::Error> {
        // Names are ASCII; without Unicode tables `\w` and the like are too.
        regex::bytes::RegexBuilder::new(pattern)
            .unicode(false)
            .case_insensitive(true)
            .size_limit(REGEX_SIZE_MAX)
            .dfa_size_limit(REGEX_SIZE_MAX)
            .build()
            .map(NameRegex)
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    pub fn is_match(&self, name: &str) -> bool {
        self.0
            .is_match(name.strip_suffix('.').unwrap_or(name).as_bytes())
    }
}

impl PartialEq for NameRegex {
    fn eq(&self, other: &NameRegex) -> bool {
        self.as_str() == other.as_str()
    }
}

/// Host names, as in zapret and byedpi lists: `example.com` covers the name
/// and every name below it, `*.example.com` only the names below it.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct HostList {
    /// Entries that cover themselves and their subdomains.
    names: HashSet<String>,
    /// `*.` entries (without the prefix): their subdomains only.
    below: HashSet<String>,
}

/// A host list entry that is not a host name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BadHost;

impl fmt::Display for BadHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(
            "invalid host name: use letters, digits, '-', '_' and '.' (non-ASCII names in their xn-- form), optionally after '*.'",
        )
    }
}

impl std::error::Error for BadHost {}

impl HostList {
    /// The number of entries.
    pub fn len(&self) -> usize {
        self.names.len() + self.below.len()
    }

    pub fn is_empty(&self) -> bool {
        self.names.is_empty() && self.below.is_empty()
    }

    /// Add one entry: a name, or `*.` and a name.
    pub fn insert(&mut self, entry: &str) -> Result<(), BadHost> {
        let (below, name) = match entry.strip_prefix("*.") {
            Some(rest) => (true, rest),
            None => (false, entry),
        };
        let name = normalize(name).ok_or(BadHost)?;
        if below {
            self.below.insert(name);
        } else {
            self.names.insert(name);
        }
        Ok(())
    }

    /// Whether `name` is in the list (any case, a trailing dot ignored).
    pub fn contains(&self, name: &str) -> bool {
        let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
        let mut rest = name.as_str();
        let mut whole = true;
        loop {
            if self.names.contains(rest) || (!whole && self.below.contains(rest)) {
                return true;
            }
            match rest.split_once('.') {
                Some((_, parent)) => {
                    rest = parent;
                    whole = false;
                }
                None => return false,
            }
        }
    }
}

/// A host name in lower case without a trailing dot, if it is one: at
/// most 253 characters, labels of 1 to 63 characters from `[a-z0-9_-]`.
pub(crate) fn normalize(name: &str) -> Option<String> {
    let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    let ok = !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
    ok.then_some(name)
}

/// The entries of a list file: one per line; blank lines and lines starting
/// with `#` are skipped, spaces around an entry ignored. With each entry its
/// line number.
pub fn list_entries(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.lines()
        .enumerate()
        .map(|(i, line)| (i + 1, line.trim()))
        .filter(|(_, line)| !line.is_empty() && !line.starts_with('#'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hosts(entries: &[&str]) -> HostList {
        let mut h = HostList::default();
        for e in entries {
            h.insert(e).unwrap();
        }
        h
    }

    #[test]
    fn a_name_covers_itself_and_its_subdomains() {
        let h = hosts(&["example.com"]);
        assert!(h.contains("example.com"));
        assert!(h.contains("www.example.com"));
        assert!(h.contains("a.b.example.com"));
        assert!(h.contains("WWW.Example.COM."));
        assert!(!h.contains("notexample.com"));
        assert!(!h.contains("example.com.evil"));
        assert!(!h.contains("com"));
    }

    #[test]
    fn a_star_entry_covers_only_subdomains() {
        let h = hosts(&["*.example.com"]);
        assert!(!h.contains("example.com"));
        assert!(h.contains("www.example.com"));
        assert!(h.contains("a.b.example.com"));
        assert_eq!(h.len(), 1);
    }

    #[test]
    fn entries_are_validated_and_normalized() {
        let mut h = HostList::default();
        for bad in [
            "",
            ".",
            "*.",
            "a..b",
            "a b",
            "*.*.a",
            "ex*ample.com",
            "例え.jp",
            "a/b",
        ] {
            assert_eq!(h.insert(bad), Err(BadHost), "{bad:?}");
        }
        assert_eq!(h.insert(&"a".repeat(64)), Err(BadHost));
        assert_eq!(h.insert(&format!("{}.com", "a.".repeat(130))), Err(BadHost));
        h.insert("Example.COM.").unwrap();
        h.insert("xn--r8jz45g.jp").unwrap();
        h.insert("_dmarc.example.org").unwrap();
        assert!(h.contains("example.com"));
        assert!(h.contains("www.xn--r8jz45g.jp"));
        assert_eq!(h.len(), 3);
    }

    #[test]
    fn list_files_skip_blank_and_comment_lines() {
        let text = "# blocked\n\nexample.com\n  *.example.org  \n#x\n";
        let entries: Vec<_> = list_entries(text).collect();
        assert_eq!(entries, vec![(3, "example.com"), (4, "*.example.org")]);
    }

    #[test]
    fn every_given_field_must_accept() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let m = Match {
            ports: Some(vec![443]),
            hosts: Some(hosts(&["example.com"])),
            ips: Some(vec!["10.0.2.0/24".parse().unwrap()]),
            protos: Some(vec![MatchProto::Tls]),
            name_regex: None,
        };
        let ok = Facts {
            port: 443,
            name: Some("www.example.com"),
            ip: Some(ip("10.0.2.2")),
            proto: Some(MatchProto::Tls),
        };
        assert!(m.accepts(&ok));
        assert!(!m.accepts(&Facts { port: 80, ..ok }));
        assert!(!m.accepts(&Facts {
            name: Some("example.org"),
            ..ok
        }));
        assert!(!m.accepts(&Facts { name: None, ..ok }));
        assert!(!m.accepts(&Facts {
            ip: Some(ip("10.0.3.2")),
            ..ok
        }));
        // An IPv4-mapped IPv6 address is its IPv4 address.
        assert!(m.accepts(&Facts {
            ip: Some(ip("::ffff:10.0.2.2")),
            ..ok
        }));
        assert!(!m.accepts(&Facts { ip: None, ..ok }));
        assert!(!m.accepts(&Facts {
            proto: Some(MatchProto::Http),
            ..ok
        }));
        assert!(!m.accepts(&Facts { proto: None, ..ok }));
        assert!(!m.by_port_only());
    }

    #[test]
    fn a_pattern_looks_at_the_name() {
        let m = Match {
            name_regex: Some(NameRegex::new(r"^cdn-\d+\.example\.com$").unwrap()),
            ..Match::default()
        };
        let named = |name| Facts {
            name,
            ..Facts::default()
        };
        assert!(m.accepts(&named(Some("cdn-12.example.com"))));
        assert!(m.accepts(&named(Some("CDN-3.Example.com."))));
        assert!(!m.accepts(&named(Some("cdn-.example.com"))));
        assert!(!m.accepts(&named(Some("x.cdn-1.example.com"))));
        assert!(!m.accepts(&named(None)));
        // Known before the connection is made, as a host list.
        assert!(m.accepts_before_data(&named(Some("cdn-1.example.com"))));
        assert!(!m.by_port_only());
        // Not anchored: anywhere in the name.
        assert!(NameRegex::new("ads").unwrap().is_match("my.ads.example"));
        assert!(NameRegex::new("(").is_err());
        assert!(NameRegex::new("(a{1000}){1000}").is_err());
    }

    #[test]
    fn no_field_accepts_everything() {
        let m = Match::default();
        assert!(m.accepts(&Facts::default()));
        assert!(m.by_port_only());
        let ports = Match {
            ports: Some(vec![80]),
            ..Match::default()
        };
        assert!(ports.by_port_only());
        assert!(ports.accepts(&Facts {
            port: 80,
            ..Facts::default()
        }));
    }
}
