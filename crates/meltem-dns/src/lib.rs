//! The DNS comparison of `meltem diagnose --dns-upstream`: does the system
//! resolver's answer for a name look manipulated, next to a DNS-over-HTTPS
//! lookup of it? Data in, a verdict out; no I/O.
//!
//! The rule is careful. Resolvers legitimately give different addresses for
//! one name (CDNs), people run their own remote resolvers, filtering
//! resolvers (ad blockers) answer `0.0.0.0`, and on a censored path a TLS
//! handshake to the true address can be reset by the censor itself. A wrong
//! "poisoned" is worse than "cannot tell", so only two signs make a
//! suspicion: the system resolver's address presents a certificate that is
//! not valid for the name, or it is a special-purpose address (private,
//! loopback, ...) where every DNS-over-HTTPS address is a global one and
//! it does not prove the name with a valid certificate. A local DNS rewrite
//! (AdGuard Home, Pi-hole, split-horizon DNS) legitimately gives a private
//! address, and one that serves the name is not poisoning.
//!
//! [`compare`] gives the verdict, or the address a verifying TLS connection
//! is to try (with the name as SNI); [`conclude`] reads what it showed.
//!
//! The proxy's own lookups keep their answers in [`cache::Cache`], an
//! in-memory cache that never reads the clock and never stores a failure,
//! and choose which server to ask with [`health::Health`]: ordered
//! failover, a server that failed set aside for a while.
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )
)]

pub mod cache;
pub mod health;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// What the system resolver said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum System {
    /// Its addresses, in its order. An empty list is [`System::NoAddress`].
    Addresses(Vec<IpAddr>),
    /// It says there is no such name, or no address.
    NoAddress,
    /// It gave no answer: its server is down, blocked or does not reply.
    Failed,
}

/// What the DNS-over-HTTPS lookup said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Doh {
    /// Its addresses; those of one query only when the other failed. An
    /// empty list is [`Doh::NoAddress`].
    Addresses(Vec<IpAddr>),
    /// NXDOMAIN.
    NoSuchName,
    /// The name has no address.
    NoAddress,
    /// No usable answer.
    Failed,
}

/// What a verifying TLS connection to the system resolver's address, with
/// the name as SNI, showed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    /// Not possible (a plain HTTP target).
    NotDone,
    /// The handshake completed with a certificate valid for the name.
    ValidCertificate,
    /// The handshake failed on the certificate.
    BadCertificate,
    /// No handshake: a connect error, a reset, a timeout, an alert, a close.
    NoHandshake,
}

impl Check {
    /// The name in a report.
    pub fn as_str(self) -> &'static str {
        match self {
            Check::NotDone => "not_done",
            Check::ValidCertificate => "valid_certificate",
            Check::BadCertificate => "bad_certificate",
            Check::NoHandshake => "no_handshake",
        }
    }
}

/// Does the system resolver's answer look manipulated?
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The answers share an address, or both say the name has none.
    Agree,
    /// Disjoint, but the system resolver's address proved the name (a
    /// valid certificate): a CDN, or a local rewrite to a private address,
    /// not poisoning.
    Cdn,
    /// The system resolver withholds the name: no address, or only
    /// unspecified ones (`0.0.0.0`, `::`), while DNS over HTTPS has
    /// addresses. A filtering resolver or a DNS block.
    Filtered,
    /// Disjoint, and the system resolver's address presented a bad
    /// certificate for the name; or every system address is
    /// special-purpose, every DNS-over-HTTPS address global, and the
    /// system's address did not prove the name (a bad certificate, no
    /// handshake, or no check possible): DNS poisoning suspected.
    Suspected,
    /// Disjoint, with a global system address, and nothing proves either
    /// way (no check possible, no handshake); or DNS over HTTPS says the
    /// name has no address while the system resolver gives some.
    Differs,
    /// The system resolver gave no answer, while DNS over HTTPS has
    /// addresses: nothing to compare.
    NoAnswer,
    /// Nothing to compare: the DNS-over-HTTPS lookup failed, or neither
    /// gave an answer to go on with.
    Unknown,
}

impl Verdict {
    /// The name in a report.
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Agree => "agree",
            Verdict::Cdn => "cdn",
            Verdict::Filtered => "filtered",
            Verdict::Suspected => "suspected",
            Verdict::Differs => "differs",
            Verdict::NoAnswer => "no_answer",
            Verdict::Unknown => "unknown",
        }
    }
}

/// The first step of the comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// The verdict, without a TLS check.
    Done(Verdict),
    /// The answers are disjoint: make a verifying TLS connection to this
    /// system resolver's address, then [`conclude`] with `special`.
    Check {
        ip: IpAddr,
        /// Every system address is special-purpose and every
        /// DNS-over-HTTPS address global (rule 6): without a valid
        /// certificate the answer is suspect.
        special: bool,
    },
}

/// The verdict if no TLS check is needed, or the address to check. The
/// rules, in order:
///
/// 1. The DNS-over-HTTPS lookup failed: [`Verdict::Unknown`].
///    The system resolver did not answer: [`Verdict::NoAnswer`] when DNS
///    over HTTPS has addresses, else [`Verdict::Unknown`].
/// 2. The system resolver has no address: [`Verdict::Filtered`] when DNS
///    over HTTPS has addresses, else [`Verdict::Agree`].
/// 3. Its addresses are all unspecified: the same.
/// 4. DNS over HTTPS has no address (no such name, or none): [`Verdict::Differs`].
/// 5. The answers share an address (an IPv4-mapped IPv6 address counts as
///    its IPv4 address): [`Verdict::Agree`].
/// 6. Every system address is special-purpose and every DNS-over-HTTPS
///    address global: check the first system address that is not
///    unspecified, `special`. A valid certificate is [`Verdict::Cdn`] (a
///    local rewrite), anything else [`Verdict::Suspected`].
/// 7. Else check it, not `special`: a valid certificate is
///    [`Verdict::Cdn`], a bad one [`Verdict::Suspected`], no handshake or
///    no check [`Verdict::Differs`].
pub fn compare(system: &System, doh: &Doh) -> Step {
    if *doh == Doh::Failed {
        return Step::Done(Verdict::Unknown);
    }
    let doh = match doh {
        Doh::Addresses(ips) if !ips.is_empty() => Some(ips),
        _ => None,
    };
    if *system == System::Failed {
        return Step::Done(match doh {
            Some(_) => Verdict::NoAnswer,
            None => Verdict::Unknown,
        });
    }
    let withheld = Step::Done(match doh {
        Some(_) => Verdict::Filtered,
        None => Verdict::Agree,
    });
    let System::Addresses(system) = system else {
        return withheld;
    };
    let Some(&first) = system.iter().find(|ip| !ip.to_canonical().is_unspecified()) else {
        // No address, or only unspecified ones.
        return withheld;
    };
    let Some(doh) = doh else {
        return Step::Done(Verdict::Differs);
    };
    if system
        .iter()
        .any(|s| doh.iter().any(|d| s.to_canonical() == d.to_canonical()))
    {
        return Step::Done(Verdict::Agree);
    }
    Step::Check {
        ip: first,
        special: system.iter().all(|ip| special(*ip)) && !doh.iter().any(|ip| special(*ip)),
    }
}

/// The verdict after the check [`compare`] asked for; `special` as
/// [`Step::Check`] gave it.
pub fn conclude(check: Check, special: bool) -> Verdict {
    match check {
        Check::ValidCertificate => Verdict::Cdn,
        Check::BadCertificate => Verdict::Suspected,
        // A special-purpose address that does not answer TLS: a blackhole.
        Check::NoHandshake | Check::NotDone if special => Verdict::Suspected,
        Check::NoHandshake | Check::NotDone => Verdict::Differs,
    }
}

/// A special-purpose address: one no public name resolves to. Unspecified,
/// loopback, private (10/8, 172.16/12, 192.168/16), link-local
/// (169.254/16, fe80::/10), shared (CGNAT, 100.64/10), unique local
/// (fc00::/7) and documentation (192.0.2/24, 198.51.100/24, 203.0.113/24,
/// 2001:db8::/32, 3fff::/20). An IPv4-mapped IPv6 address is read as its
/// IPv4 address. Every other address counts as global.
fn special(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => special_v4(ip),
        IpAddr::V6(ip) => special_v6(ip),
    }
}

fn special_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || (a == 100 && b & 0xc0 == 64)
        || ip.is_documentation()
}

fn special_v6(ip: Ipv6Addr) -> bool {
    let [s0, s1, ..] = ip.segments();
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_unicast_link_local()
        || ip.is_unique_local()
        || (s0 == 0x2001 && s1 == 0x0db8)
        || (s0 == 0x3fff && s1 & 0xf000 == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ips(list: &[&str]) -> Vec<IpAddr> {
        list.iter().map(|a| a.parse().unwrap()).collect()
    }

    fn system(list: &[&str]) -> System {
        System::Addresses(ips(list))
    }

    fn doh(list: &[&str]) -> Doh {
        Doh::Addresses(ips(list))
    }

    fn done(v: Verdict) -> Step {
        Step::Done(v)
    }

    /// A check of `ip` under rule 7.
    fn check(ip: &str) -> Step {
        Step::Check {
            ip: ip.parse().unwrap(),
            special: false,
        }
    }

    /// A check of `ip` under rule 6.
    fn check_special(ip: &str) -> Step {
        Step::Check {
            ip: ip.parse().unwrap(),
            special: true,
        }
    }

    // Global addresses, as far as the rule is concerned.
    const G1: &str = "1.1.1.1";
    const G2: &str = "8.8.8.8";
    const G6: &str = "2606:4700::1111";

    #[test]
    fn rule_1_a_failed_lookup_compares_nothing() {
        for s in [
            System::NoAddress,
            system(&["0.0.0.0"]),
            system(&["10.0.0.1"]),
            system(&[G1]),
        ] {
            assert_eq!(compare(&s, &Doh::Failed), done(Verdict::Unknown), "{s:?}");
        }
    }

    #[test]
    fn a_resolver_without_an_answer_is_no_filter() {
        assert_eq!(
            compare(&System::Failed, &doh(&[G1])),
            done(Verdict::NoAnswer)
        );
        for d in [Doh::NoSuchName, Doh::NoAddress, Doh::Failed, doh(&[])] {
            assert_eq!(compare(&System::Failed, &d), done(Verdict::Unknown));
        }
    }

    #[test]
    fn rule_2_no_system_address() {
        assert_eq!(
            compare(&System::NoAddress, &doh(&[G1])),
            done(Verdict::Filtered)
        );
        assert_eq!(
            compare(&System::NoAddress, &Doh::NoSuchName),
            done(Verdict::Agree)
        );
        assert_eq!(
            compare(&System::NoAddress, &Doh::NoAddress),
            done(Verdict::Agree)
        );
        // An empty list is no address, on either side.
        assert_eq!(compare(&system(&[]), &doh(&[G1])), done(Verdict::Filtered));
        assert_eq!(compare(&system(&[]), &doh(&[])), done(Verdict::Agree));
    }

    #[test]
    fn rule_3_only_unspecified_system_addresses() {
        for s in [
            system(&["0.0.0.0"]),
            system(&["::"]),
            system(&["0.0.0.0", "::"]),
            system(&["::ffff:0.0.0.0"]),
        ] {
            assert_eq!(compare(&s, &doh(&[G1])), done(Verdict::Filtered), "{s:?}");
            assert_eq!(compare(&s, &Doh::NoSuchName), done(Verdict::Agree), "{s:?}");
            assert_eq!(compare(&s, &Doh::NoAddress), done(Verdict::Agree), "{s:?}");
        }
    }

    #[test]
    fn rule_4_doh_has_no_address() {
        for d in [Doh::NoSuchName, Doh::NoAddress, doh(&[])] {
            assert_eq!(compare(&system(&[G1]), &d), done(Verdict::Differs), "{d:?}");
            assert_eq!(
                compare(&system(&["10.0.0.1"]), &d),
                done(Verdict::Differs),
                "{d:?}"
            );
            // An unspecified address beside a real one is not a withheld name.
            assert_eq!(
                compare(&system(&["0.0.0.0", G1]), &d),
                done(Verdict::Differs),
                "{d:?}"
            );
        }
    }

    #[test]
    fn rule_5_a_shared_address_agrees() {
        assert_eq!(compare(&system(&[G1]), &doh(&[G1])), done(Verdict::Agree));
        assert_eq!(
            compare(&system(&[G1, G2]), &doh(&[G6, G2])),
            done(Verdict::Agree)
        );
        // A private address shared by both (a resolver inside the network
        // and a DoH server that knows it).
        assert_eq!(
            compare(&system(&["10.0.2.2"]), &doh(&["10.0.2.2"])),
            done(Verdict::Agree)
        );
        // IPv4-mapped IPv6 is its IPv4 address, either way round.
        assert_eq!(
            compare(&system(&["::ffff:1.1.1.1"]), &doh(&[G1])),
            done(Verdict::Agree)
        );
        assert_eq!(
            compare(&system(&[G1]), &doh(&["::ffff:1.1.1.1"])),
            done(Verdict::Agree)
        );
    }

    #[test]
    fn rule_6_special_against_global_is_checked_as_special() {
        for a in [
            "127.0.0.1",
            "10.10.34.35",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "192.0.2.1",
            "::1",
            "fe80::1",
            "fd00::1",
            "2001:db8::1",
            "::ffff:10.0.0.1",
        ] {
            assert_eq!(
                compare(&system(&[a]), &doh(&[G1, G6])),
                check_special(a),
                "{a}"
            );
        }
        // Unspecified beside a special-purpose address: still all special;
        // the check goes to the special one.
        assert_eq!(
            compare(&system(&["0.0.0.0", "10.0.0.1"]), &doh(&[G1])),
            check_special("10.0.0.1")
        );
        // A local rewrite proves itself; anything else is suspect.
        assert_eq!(conclude(Check::ValidCertificate, true), Verdict::Cdn);
        assert_eq!(conclude(Check::BadCertificate, true), Verdict::Suspected);
        assert_eq!(conclude(Check::NoHandshake, true), Verdict::Suspected);
        assert_eq!(conclude(Check::NotDone, true), Verdict::Suspected);
    }

    #[test]
    fn rule_7_otherwise_the_address_is_checked() {
        // Global against global (a CDN, or a forged public address).
        assert_eq!(compare(&system(&[G1]), &doh(&[G2])), check(G1));
        // Special against special: a test network, a LAN.
        assert_eq!(
            compare(&system(&["10.0.2.9"]), &doh(&["10.0.2.2"])),
            check("10.0.2.9")
        );
        // One global system address is enough for rule 7.
        assert_eq!(
            compare(&system(&["10.0.0.1", G1]), &doh(&[G2])),
            check("10.0.0.1")
        );
        // A special DoH address beside a global one is not rule 6 either.
        assert_eq!(
            compare(&system(&["10.0.0.1"]), &doh(&[G2, "10.0.0.2"])),
            check("10.0.0.1")
        );
        // A global system address against a special DoH one.
        assert_eq!(compare(&system(&[G1]), &doh(&["10.0.0.1"])), check(G1));
        // The first address that is not unspecified.
        assert_eq!(compare(&system(&["::", G1, G2]), &doh(&[G6])), check(G1));
        // A partial DoH answer (IPv6 only) against IPv4: disjoint, checked.
        assert_eq!(compare(&system(&[G1]), &doh(&[G6])), check(G1));
        assert_eq!(conclude(Check::ValidCertificate, false), Verdict::Cdn);
        assert_eq!(conclude(Check::BadCertificate, false), Verdict::Suspected);
        assert_eq!(conclude(Check::NoHandshake, false), Verdict::Differs);
        assert_eq!(conclude(Check::NotDone, false), Verdict::Differs);
    }

    /// What [`compare`] gives, in the table of [`every_combination`].
    #[derive(Debug, PartialEq)]
    enum Want {
        Is(Verdict),
        /// A check under rule 7.
        Check,
        /// A check under rule 6.
        Special,
    }

    /// Every system answer against every DoH answer.
    #[test]
    fn every_combination() {
        let systems = [
            ("none", System::NoAddress),
            ("unspecified", system(&["0.0.0.0", "::"])),
            ("special", system(&["10.0.0.1"])),
            ("global", system(&[G1])),
            ("mixed", system(&["10.0.0.1", G2])),
        ];
        let dohs = [
            ("failed", Doh::Failed),
            ("nxdomain", Doh::NoSuchName),
            ("empty", Doh::NoAddress),
            ("special", doh(&["10.0.0.2"])),
            ("global", doh(&[G2])),
            ("same", doh(&["10.0.0.1", G1])),
        ];
        use Verdict::*;
        use Want::{Check as C, Is, Special as S};
        // Rows: systems; columns: dohs.
        let expected = [
            [
                Is(Unknown),
                Is(Agree),
                Is(Agree),
                Is(Filtered),
                Is(Filtered),
                Is(Filtered),
            ],
            [
                Is(Unknown),
                Is(Agree),
                Is(Agree),
                Is(Filtered),
                Is(Filtered),
                Is(Filtered),
            ],
            [Is(Unknown), Is(Differs), Is(Differs), C, S, Is(Agree)],
            [Is(Unknown), Is(Differs), Is(Differs), C, C, Is(Agree)],
            [
                Is(Unknown),
                Is(Differs),
                Is(Differs),
                C,
                Is(Agree),
                Is(Agree),
            ],
        ];
        for ((sname, s), row) in systems.iter().zip(expected) {
            for ((dname, d), want) in dohs.iter().zip(row) {
                let got = match compare(s, d) {
                    Step::Done(v) => Is(v),
                    Step::Check { ip, special } => {
                        // Always a system address that is not unspecified.
                        let System::Addresses(list) = s else {
                            panic!("a check without a system address")
                        };
                        assert!(list.contains(&ip) && !ip.is_unspecified());
                        if special { S } else { C }
                    }
                };
                assert_eq!(got, want, "system {sname}, doh {dname}");
            }
        }
    }

    #[test]
    fn special_purpose_addresses() {
        for a in [
            "0.0.0.0",
            "127.0.0.1",
            "127.255.255.254",
            "10.0.0.0",
            "10.255.255.255",
            "172.16.0.0",
            "172.31.255.255",
            "192.168.0.1",
            "169.254.0.1",
            "100.64.0.0",
            "100.127.255.255",
            "192.0.2.255",
            "198.51.100.1",
            "203.0.113.1",
            "::",
            "::1",
            "fe80::1",
            "febf::1",
            "fc00::1",
            "fdff::1",
            "2001:db8::",
            "2001:db8:ffff::1",
            "3fff::1",
            "3fff:fff::1",
            "::ffff:192.168.1.1",
            "::ffff:127.0.0.1",
        ] {
            assert!(special(a.parse().unwrap()), "{a}");
        }
        for a in [
            "1.1.1.1",
            "9.255.255.255",
            "11.0.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.167.255.255",
            "192.169.0.0",
            "169.253.255.255",
            "100.63.255.255",
            "100.128.0.0",
            "192.0.3.1",
            "203.0.114.1",
            "2606:4700::1111",
            "fec0::1",
            "fe7f::1",
            "2001:db9::1",
            "2001:470::1",
            "3ffe::1",
            "3fff:1000::1",
            "4000::1",
            "::ffff:1.1.1.1",
        ] {
            assert!(!special(a.parse().unwrap()), "{a}");
        }
    }

    #[test]
    fn names_in_a_report() {
        let verdicts = [
            Verdict::Agree,
            Verdict::Cdn,
            Verdict::Filtered,
            Verdict::Suspected,
            Verdict::Differs,
            Verdict::Unknown,
        ];
        let names: Vec<&str> = verdicts.iter().map(|v| v.as_str()).collect();
        assert_eq!(
            names,
            [
                "agree",
                "cdn",
                "filtered",
                "suspected",
                "differs",
                "unknown"
            ]
        );
        let checks = [
            Check::NotDone,
            Check::ValidCertificate,
            Check::BadCertificate,
            Check::NoHandshake,
        ];
        let names: Vec<&str> = checks.iter().map(|c| c.as_str()).collect();
        assert_eq!(
            names,
            [
                "not_done",
                "valid_certificate",
                "bad_certificate",
                "no_handshake"
            ]
        );
    }
}
