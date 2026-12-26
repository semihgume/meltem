//! Destination ACL: private, loopback and other special ranges are refused
//! unless explicitly allowed (guvenlik.md, "Hedef ACL'i").

use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use core::str::FromStr;

/// An IPv4 or IPv6 network in CIDR notation (`10.0.2.0/24`, `fc00::/7`).
/// A bare address is a host route (`/32`, `/128`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

/// Error for an unparsable CIDR.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid network `{0}`: expected an address with an optional /prefix, e.g. 10.0.2.0/24")]
pub struct BadCidr(pub String);

fn mask32(prefix: u8) -> u32 {
    u32::MAX
        .checked_shl(32u32.saturating_sub(u32::from(prefix)))
        .unwrap_or(0)
}

fn mask128(prefix: u8) -> u128 {
    u128::MAX
        .checked_shl(128u32.saturating_sub(u32::from(prefix)))
        .unwrap_or(0)
}

/// IPv4-mapped IPv6 addresses become plain IPv4.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(a) => a.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

impl Cidr {
    /// The network, with host bits cleared. Fails if `prefix` is too long for
    /// the address family.
    pub fn new(addr: IpAddr, prefix: u8) -> Option<Cidr> {
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return None;
        }
        let addr = match addr {
            IpAddr::V4(a) => IpAddr::V4(Ipv4Addr::from(u32::from(a) & mask32(prefix))),
            IpAddr::V6(a) => IpAddr::V6(Ipv6Addr::from(u128::from(a) & mask128(prefix))),
        };
        Some(Cidr { addr, prefix })
    }

    /// Whether `ip` is inside this network. An IPv4-mapped IPv6 address is
    /// matched as IPv4.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, canonical(ip)) {
            (IpAddr::V4(n), IpAddr::V4(a)) => u32::from(a) & mask32(self.prefix) == u32::from(n),
            (IpAddr::V6(n), IpAddr::V6(a)) => u128::from(a) & mask128(self.prefix) == u128::from(n),
            _ => false,
        }
    }
}

impl FromStr for Cidr {
    type Err = BadCidr;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bad = || BadCidr(s.to_owned());
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = addr.parse().map_err(|_| bad())?;
        let prefix = match prefix {
            Some(p) => p.parse::<u8>().map_err(|_| bad())?,
            None if addr.is_ipv4() => 32,
            None => 128,
        };
        Cidr::new(addr, prefix).ok_or_else(bad)
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// The default deny list: loopback, RFC 1918, link-local, CGNAT, unique
/// local, unspecified ("this network") and multicast, for IPv4 and IPv6.
pub const DEFAULT_DENY: &[&str] = &[
    "127.0.0.0/8",
    "::1/128",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "fe80::/10",
    "fc00::/7",
    "100.64.0.0/10",
    "0.0.0.0/8",
    "::/128",
    "224.0.0.0/4",
    "ff00::/8",
];

/// Why a destination was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "destination {ip} is in the denied range {range}; allow it with --allow {range} if this is intended"
)]
pub struct Denied {
    pub ip: IpAddr,
    pub range: Cidr,
}

/// Destination ACL. `allow` entries win over the deny list.
#[derive(Debug, Clone)]
pub struct DestAcl {
    deny: Vec<Cidr>,
    allow: Vec<Cidr>,
}

impl DestAcl {
    /// `deny_private = true` uses [`DEFAULT_DENY`]; `false` denies nothing.
    pub fn new(deny_private: bool, allow: Vec<Cidr>) -> DestAcl {
        let deny = if deny_private {
            DEFAULT_DENY.iter().filter_map(|s| s.parse().ok()).collect()
        } else {
            Vec::new()
        };
        DestAcl { deny, allow }
    }

    /// Check one resolved destination address. An IPv4-mapped IPv6 address is
    /// checked (and reported in [`Denied::ip`]) as its IPv4 form.
    pub fn check(&self, ip: IpAddr) -> Result<(), Denied> {
        let ip = canonical(ip);
        if self.allow.iter().any(|c| c.contains(ip)) {
            return Ok(());
        }
        match self.deny.iter().find(|c| c.contains(ip)) {
            Some(&range) => Err(Denied { ip, range }),
            None => Ok(()),
        }
    }
}
