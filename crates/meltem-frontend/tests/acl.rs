use core::net::IpAddr;

use meltem_frontend::acl::{BadCidr, Cidr, DEFAULT_DENY, DestAcl};

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn cidr(s: &str) -> Cidr {
    s.parse().unwrap()
}

#[test]
fn default_deny_entries_all_parse() {
    for entry in DEFAULT_DENY {
        assert!(entry.parse::<Cidr>().is_ok(), "{entry}");
    }
    let acl = DestAcl::new(true, vec![]);
    // Every entry must actually be installed.
    for entry in DEFAULT_DENY {
        let net: Cidr = entry.parse().unwrap();
        let text = net.to_string();
        let addr = text.split('/').next().unwrap();
        assert!(acl.check(ip(addr)).is_err(), "{entry}");
    }
}

#[test]
fn defaults_deny_private_ranges() {
    let acl = DestAcl::new(true, vec![]);
    for s in [
        "127.0.0.1",
        "::1",
        "10.0.2.2",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.1",
        "169.254.1.1",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "fe80::1",
        "fc00::1",
        "fd12::1",
        "::",
        "ff02::1",
        "::ffff:10.0.2.2",
        "::ffff:127.0.0.1",
    ] {
        assert!(acl.check(ip(s)).is_err(), "{s} should be denied");
    }
}

#[test]
fn defaults_allow_public() {
    let acl = DestAcl::new(true, vec![]);
    for s in [
        "1.1.1.1",
        "172.32.0.1",
        "2606:4700:4700::1111",
        "::ffff:1.1.1.1",
    ] {
        assert!(acl.check(ip(s)).is_ok(), "{s} should be allowed");
    }
}

#[test]
fn allow_overrides_deny() {
    let acl = DestAcl::new(true, vec![cidr("10.0.2.0/24")]);
    assert!(acl.check(ip("10.0.2.2")).is_ok());
    assert!(acl.check(ip("::ffff:10.0.2.2")).is_ok());
    let err = acl.check(ip("10.0.3.1")).unwrap_err();
    assert_eq!(err.ip, ip("10.0.3.1"));
    assert_eq!(err.range, cidr("10.0.0.0/8"));
}

#[test]
fn denied_reports_canonical_v4_for_mapped() {
    let acl = DestAcl::new(true, vec![]);
    let err = acl.check(ip("::ffff:192.168.1.1")).unwrap_err();
    assert_eq!(err.ip, ip("192.168.1.1"));
    assert_eq!(err.range, cidr("192.168.0.0/16"));
}

#[test]
fn deny_private_false_allows_everything() {
    let acl = DestAcl::new(false, vec![]);
    for s in ["127.0.0.1", "::1", "10.0.2.2", "fe80::1", "::ffff:10.0.2.2"] {
        assert!(acl.check(ip(s)).is_ok(), "{s}");
    }
}

#[test]
fn denied_message_mentions_allow() {
    let acl = DestAcl::new(true, vec![]);
    let msg = acl.check(ip("10.0.2.2")).unwrap_err().to_string();
    assert!(msg.contains("--allow"), "{msg}");
    assert!(
        msg.contains("10.0.2.2") && msg.contains("10.0.0.0/8"),
        "{msg}"
    );
}

#[test]
fn cidr_parsing() {
    assert_eq!(cidr("10.0.2.0/24").to_string(), "10.0.2.0/24");
    assert_eq!(cidr("10.0.2.7/24").to_string(), "10.0.2.0/24");
    assert_eq!(cidr("1.2.3.4").to_string(), "1.2.3.4/32");
    assert_eq!(cidr("::1").to_string(), "::1/128");
    assert_eq!(cidr("fc00::/7").to_string(), "fc00::/7");
    assert_eq!(cidr("0.0.0.0/0").to_string(), "0.0.0.0/0");
    assert!(cidr("0.0.0.0/0").contains(ip("8.8.8.8")));
    assert!(cidr("::/0").contains(ip("2001:db8::1")));
    for bad in [
        "10.0.2.0/33",
        "::/129",
        "abc",
        "10.0.2.0/",
        "/24",
        "",
        "1.2.3.4/-1",
        "1.2.3.4/24/8",
    ] {
        assert_eq!(bad.parse::<Cidr>(), Err(BadCidr(bad.to_owned())), "{bad}");
    }
}

#[test]
fn cidr_new_limits_and_family_separation() {
    assert!(Cidr::new(ip("1.2.3.4"), 32).is_some());
    assert!(Cidr::new(ip("1.2.3.4"), 33).is_none());
    assert!(Cidr::new(ip("::1"), 128).is_some());
    assert!(Cidr::new(ip("::1"), 129).is_none());
    let v4 = cidr("10.0.0.0/8");
    assert!(v4.contains(ip("10.1.2.3")));
    assert!(v4.contains(ip("::ffff:10.1.2.3")));
    assert!(!v4.contains(ip("a00::1")));
    assert!(!cidr("::/0").contains(ip("1.2.3.4")));
}
