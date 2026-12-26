//! The strategies `meltem search` tries, lightest first.

use crate::{Capability, Op, level, parse_short};

/// What the first data of the connection is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstData {
    Tls,
    Http,
}

/// A strategy `meltem search` tries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// A strategy name valid in the configuration file (ASCII letters,
    /// digits, '-', starting with a letter).
    pub name: &'static str,
    pub ops: Vec<Op>,
}

impl Candidate {
    /// The candidate's intervention level (see [`Op::level`]).
    pub fn level(&self) -> u8 {
        level(&self.ops)
    }
}

/// (name, short form) of the TLS candidates.
const TLS: &[(&str, &str)] = &[
    ("split-host", "split@host+1"),
    ("split-midsld", "split@midsld"),
    ("split-sniext", "split@sniext"),
    ("tlsrec-host", "tlsrec@host+1"),
    ("tlsrec-sniext", "tlsrec@sniext"),
    ("oob-host", "oob@host+1"),
    ("tlsrec-split", "tlsrec@sniext,split@host+1"),
    ("disorder-host", "disorder@host+1"),
    ("disorder-1", "disorder@1"),
    ("disoob-host", "disoob@host+1"),
    ("tlsrec-disorder", "tlsrec@sniext,disorder@host+1"),
    ("fake-endhost", FAKE_WHOLE),
    ("fake-midsld", FAKE_HALF),
    ("fake-ttl", FAKE_TTL),
];

/// A signed fake in place of the whole name: against a censor that keeps
/// the first copy of what it reads and decides once per connection. The
/// signature needs no TTL that fits the distance to the server.
const FAKE_WHOLE: &str = "fake@endhost;md5sig";

/// A signed fake up to the middle of the name: no packet has the whole
/// name, not even the retransmission, so it also passes a censor that
/// matches every packet on its own.
const FAKE_HALF: &str = "fake@midsld;md5sig";

/// The same without a signature, for a server that ignores it and would
/// take the fake: the TTL keeps the fake from the server instead.
const FAKE_TTL: &str = "fake@midsld;ttl=auto";

/// (name, short form) of the HTTP candidates.
const HTTP: &[(&str, &str)] = &[
    ("split-host", "split@host+1"),
    ("http-hostcase", "http-mod;header_case"),
    ("http-domaincase", "http-mod;domain_case"),
    ("http-nospace", "http-mod;remove_space"),
    (
        "http-mod-split",
        "http-mod;header_case;domain_case;remove_space,split@host+1",
    ),
    ("oob-host", "oob@host+1"),
    ("disorder-host", "disorder@host+1"),
    ("disorder-1", "disorder@1"),
    ("disoob-host", "disoob@host+1"),
    ("fake-endhost", FAKE_WHOLE),
    ("fake-midsld", FAKE_HALF),
    ("fake-ttl", FAKE_TTL),
];

/// The candidates for `kind`, lightest first: sorted by level, then by the
/// number of operations, then in the order of the table. Candidates that
/// need a capability missing from `available` are left out.
pub fn candidates(kind: FirstData, available: &[Capability]) -> Vec<Candidate> {
    let table = match kind {
        FirstData::Tls => TLS,
        FirstData::Http => HTTP,
    };
    let mut list: Vec<Candidate> = table
        .iter()
        .map(|&(name, short)| Candidate {
            name,
            ops: parse_short(short).expect("preset"),
        })
        .filter(|c| {
            c.ops
                .iter()
                .all(|op| op.requires().iter().all(|r| available.contains(r)))
        })
        .collect();
    // The sort is stable: equal keys keep the table order.
    list.sort_by_key(|c| (c.level(), c.ops.len()));
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: &[Capability] = &[
        Capability::SegmentBoundary,
        Capability::PerSendTtl,
        Capability::SendConfirm,
        Capability::Oob,
        Capability::SpliceFake,
        Capability::Md5Sig,
    ];

    fn names(list: &[Candidate]) -> Vec<&'static str> {
        list.iter().map(|c| c.name).collect()
    }

    #[test]
    fn every_preset_parses() {
        for table in [TLS, HTTP] {
            for (name, short) in table {
                assert!(parse_short(short).is_ok(), "{name}: {short}");
            }
        }
        assert_eq!(candidates(FirstData::Tls, ALL).len(), TLS.len());
        assert_eq!(candidates(FirstData::Http, ALL).len(), HTTP.len());
    }

    #[test]
    fn tls_order() {
        let list = candidates(FirstData::Tls, ALL);
        let n = names(&list);
        assert_eq!(&n[..3], ["split-host", "split-midsld", "split-sniext"]);
        assert_eq!(
            n,
            [
                "split-host",
                "split-midsld",
                "split-sniext",
                "tlsrec-host",
                "tlsrec-sniext",
                "oob-host",
                "tlsrec-split",
                "disorder-host",
                "disorder-1",
                "disoob-host",
                "tlsrec-disorder",
                "fake-endhost",
                "fake-midsld",
                "fake-ttl",
            ]
        );
        let keys: Vec<_> = list.iter().map(|c| (c.level(), c.ops.len())).collect();
        assert!(keys.windows(2).all(|w| w[0] <= w[1]), "{keys:?}");
    }

    #[test]
    fn http_order() {
        let list = candidates(FirstData::Http, ALL);
        let n = names(&list);
        assert_eq!(n[0], "split-host");
        assert_eq!(
            n[n.len() - 4..],
            ["disoob-host", "fake-endhost", "fake-midsld", "fake-ttl"]
        );
        let pos = |name| n.iter().position(|x| *x == name).unwrap();
        assert!(pos("http-nospace") < pos("http-mod-split"));
        assert!(pos("http-mod-split") < pos("oob-host"));
        let keys: Vec<_> = list.iter().map(|c| (c.level(), c.ops.len())).collect();
        assert!(keys.windows(2).all(|w| w[0] <= w[1]), "{keys:?}");
    }

    #[test]
    fn missing_oob_drops_oob_ops() {
        let no_oob: Vec<Capability> = ALL
            .iter()
            .copied()
            .filter(|c| *c != Capability::Oob)
            .collect();
        for kind in [FirstData::Tls, FirstData::Http] {
            let list = candidates(kind, &no_oob);
            assert!(!list.is_empty());
            assert!(list.iter().all(|c| c.ops.iter().all(|op| !op.is_oob())));
            assert!(list.len() < candidates(kind, ALL).len());
        }
    }

    #[test]
    fn a_failed_deep_self_test_drops_the_fakes() {
        for (lost, left) in [
            (Capability::SpliceFake, &[][..]),
            // The TTL still keeps a fake from the server.
            (Capability::Md5Sig, &["fake-ttl"]),
        ] {
            let rest: Vec<Capability> = ALL.iter().copied().filter(|c| *c != lost).collect();
            for kind in [FirstData::Tls, FirstData::Http] {
                let list = candidates(kind, &rest);
                let fakes: Vec<_> = names(&list)
                    .into_iter()
                    .filter(|n| n.starts_with("fake"))
                    .collect();
                assert_eq!(fakes, left, "{lost:?}");
                let gone = 3 - left.len();
                assert_eq!(list.len() + gone, candidates(kind, ALL).len());
            }
        }
    }

    #[test]
    fn empty_capabilities_keep_payload_only_candidates() {
        assert_eq!(
            names(&candidates(FirstData::Tls, &[])),
            ["tlsrec-host", "tlsrec-sniext"]
        );
        assert_eq!(
            names(&candidates(FirstData::Http, &[])),
            ["http-hostcase", "http-domaincase", "http-nospace"]
        );
    }

    #[test]
    fn names_are_unique_and_valid() {
        for table in [TLS, HTTP] {
            let mut seen = std::collections::HashSet::new();
            for (name, _) in table {
                assert!(seen.insert(*name), "duplicate {name}");
                let mut chars = name.chars();
                assert!(chars.next().is_some_and(|c| c.is_ascii_alphabetic()));
                assert!(chars.all(|c| c.is_ascii_alphanumeric() || c == '-'));
            }
        }
    }
}
