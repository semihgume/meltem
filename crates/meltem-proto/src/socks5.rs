//! SOCKS5 (RFC 1928) messages: the method greeting and the request as a
//! server reads them, and (for an upstream proxy) as a client writes them,
//! with the server's answers; and the header of the datagrams a client
//! exchanges with the UDP relay.
//!
//! Pure parsing over a buffer; the frontend crate does the I/O and calls these
//! with what it has read so far.

use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Protocol version byte.
pub const VERSION: u8 = 5;
/// Authentication method "no authentication required".
pub const METHOD_NO_AUTH: u8 = 0x00;
/// Authentication method "username/password" (RFC 1929).
pub const METHOD_USER_PASS: u8 = 0x02;
/// Reply to the greeting when no offered method is acceptable.
pub const METHOD_NONE_ACCEPTABLE: u8 = 0xff;

/// Why a buffer did not yield a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// More bytes are needed; `needed` is a lower bound on the total length.
    Incomplete { needed: usize },
    /// The version byte is not 5.
    BadVersion(u8),
    /// A structural error (zero methods, reserved byte not zero, empty or
    /// non-UTF-8 domain name, ...).
    Malformed(&'static str),
    /// The address type is not IPv4 (1), domain (3) or IPv6 (4).
    UnsupportedAddressType(u8),
}

/// The client's first message: the authentication methods it offers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Greeting {
    pub methods: Vec<u8>,
    /// Length of the message in the buffer.
    pub len: usize,
}

/// SOCKS5 commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Connect,
    Bind,
    UdpAssociate,
    /// Any other command byte; answered with "command not supported".
    Other(u8),
}

/// Destination of a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Address {
    V4(Ipv4Addr),
    V6(Ipv6Addr),
    /// A domain name (1 to 255 bytes, valid UTF-8; not otherwise validated).
    Domain(String),
}

impl Address {
    /// What `name` stands for where a client may write a host name: the
    /// address, when it is the text of one, so that whoever decides by the
    /// address sees it.
    ///
    /// `None` when its last label is a number and it is not an IPv4 address
    /// of four decimal parts: system resolvers read `127.1` and `0x7f000001`
    /// as addresses too, and no host name ends like that.
    pub fn named(name: &str) -> Option<Address> {
        match name.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => return Some(Address::V4(ip)),
            Ok(IpAddr::V6(ip)) => return Some(Address::V6(ip)),
            Err(_) => {}
        }
        let last = name.rsplit('.').next().unwrap_or_default();
        let hex = last.strip_prefix("0x").or_else(|| last.strip_prefix("0X"));
        let number = match hex {
            Some(digits) => digits.bytes().all(|b| b.is_ascii_hexdigit()),
            None => !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()),
        };
        (!number).then(|| Address::Domain(name.to_owned()))
    }
}

/// The client's request after authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub command: Command,
    pub address: Address,
    pub port: u16,
    /// Length of the message in the buffer.
    pub len: usize,
}

/// Reply codes (RFC 1928 section 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Reply {
    Succeeded = 0x00,
    GeneralFailure = 0x01,
    NotAllowed = 0x02,
    NetworkUnreachable = 0x03,
    HostUnreachable = 0x04,
    ConnectionRefused = 0x05,
    TtlExpired = 0x06,
    CommandNotSupported = 0x07,
    AddressTypeNotSupported = 0x08,
}

fn incomplete(needed: usize) -> Error {
    Error::Incomplete { needed }
}

/// Parse the greeting at the start of `buf`.
pub fn parse_greeting(buf: &[u8]) -> Result<Greeting, Error> {
    let Some((&ver, rest)) = buf.split_first() else {
        return Err(incomplete(2));
    };
    if ver != VERSION {
        return Err(Error::BadVersion(ver));
    }
    let Some(&n) = rest.first() else {
        return Err(incomplete(2));
    };
    if n == 0 {
        return Err(Error::Malformed("greeting offers no methods"));
    }
    let len = 2usize
        .checked_add(usize::from(n))
        .ok_or(Error::Malformed("length overflow"))?;
    match buf.get(2..len) {
        Some(methods) => Ok(Greeting {
            methods: methods.to_vec(),
            len,
        }),
        None => Err(incomplete(len)),
    }
}

/// Parse the request at the start of `buf`.
pub fn parse_request(buf: &[u8]) -> Result<Request, Error> {
    // Validate fixed header bytes as soon as they are available.
    if let Some(&ver) = buf.first()
        && ver != VERSION
    {
        return Err(Error::BadVersion(ver));
    }
    if let Some(&rsv) = buf.get(2)
        && rsv != 0
    {
        return Err(Error::Malformed("reserved byte is not zero"));
    }
    let (Some(&cmd), Some(&atyp)) = (buf.get(1), buf.get(3)) else {
        return Err(incomplete(4));
    };
    let command = match cmd {
        1 => Command::Connect,
        2 => Command::Bind,
        3 => Command::UdpAssociate,
        other => Command::Other(other),
    };

    let (address, port, len) = parse_address(buf, atyp)?;
    Ok(Request {
        command,
        address,
        port,
        len,
    })
}

/// The address and port of a request or a UDP header, whose type `atyp` is
/// the fourth byte of `buf` in both; with them the offset behind the port.
fn parse_address(buf: &[u8], atyp: u8) -> Result<(Address, u16, usize), Error> {
    // (address, offset of the port)
    let (address, port_at) = match atyp {
        1 => {
            let Some(b) = buf.get(4..8) else {
                return Err(incomplete(10));
            };
            let o: [u8; 4] = b.try_into().map_err(|_| Error::Malformed("bad IPv4"))?;
            (Address::V4(Ipv4Addr::from(o)), 8usize)
        }
        4 => {
            let Some(b) = buf.get(4..20) else {
                return Err(incomplete(22));
            };
            let o: [u8; 16] = b.try_into().map_err(|_| Error::Malformed("bad IPv6"))?;
            (Address::V6(Ipv6Addr::from(o)), 20usize)
        }
        3 => {
            let Some(&n) = buf.get(4) else {
                return Err(incomplete(5));
            };
            if n == 0 {
                return Err(Error::Malformed("empty domain name"));
            }
            let end = 5usize
                .checked_add(usize::from(n))
                .ok_or(Error::Malformed("length overflow"))?;
            let Some(name) = buf.get(5..end) else {
                return Err(incomplete(end.saturating_add(2)));
            };
            let name = core::str::from_utf8(name)
                .map_err(|_| Error::Malformed("domain name is not UTF-8"))?;
            let address = Address::named(name).ok_or(Error::Malformed(
                "a name that ends in a number is no host name",
            ))?;
            (address, end)
        }
        other => return Err(Error::UnsupportedAddressType(other)),
    };
    let len = port_at
        .checked_add(2)
        .ok_or(Error::Malformed("length overflow"))?;
    let (Some(&hi), Some(&lo)) = (
        buf.get(port_at),
        port_at.checked_add(1).and_then(|i| buf.get(i)),
    ) else {
        return Err(incomplete(len));
    };
    Ok((address, u16::from_be_bytes([hi, lo]), len))
}

/// Encode a reply with the given bound address and port.
pub fn encode_reply(reply: Reply, bound: core::net::SocketAddr) -> Vec<u8> {
    let mut out = vec![VERSION, reply as u8, 0];
    push_address(&mut out, bound);
    out
}

/// The address type, the address and the port.
fn push_address(out: &mut Vec<u8>, a: core::net::SocketAddr) {
    match a {
        core::net::SocketAddr::V4(a) => {
            out.push(1);
            out.extend_from_slice(&a.ip().octets());
        }
        core::net::SocketAddr::V6(a) => {
            out.push(4);
            out.extend_from_slice(&a.ip().octets());
        }
    }
    out.extend_from_slice(&a.port().to_be_bytes());
}

// ----------------------------------------------------------------------
// Datagrams between a client and the UDP relay (RFC 1928 section 7).

/// The longest header [`encode_udp_header`] writes (an IPv6 address).
pub const UDP_HEADER_MAX: usize = 22;

/// The header in front of every datagram's payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpHeader {
    /// Fragment number; 0 for a datagram that stands alone. A relay without
    /// reassembly must drop all others.
    pub frag: u8,
    /// Where the payload goes to.
    pub address: Address,
    pub port: u16,
    /// Length of the header: the payload starts here.
    pub len: usize,
}

/// Parse the header at the start of a datagram. A datagram is whole when
/// it arrives: [`Error::Incomplete`] is a malformed one here.
pub fn parse_udp_header(buf: &[u8]) -> Result<UdpHeader, Error> {
    let [rsv0, rsv1, frag, atyp, ..] = buf else {
        return Err(incomplete(10));
    };
    if (*rsv0, *rsv1) != (0, 0) {
        return Err(Error::Malformed("reserved bytes are not zero"));
    }
    let (address, port, len) = parse_address(buf, *atyp)?;
    Ok(UdpHeader {
        frag: *frag,
        address,
        port,
        len,
    })
}

/// The header of a datagram to the client: its payload came from `from`.
pub fn encode_udp_header(from: core::net::SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(UDP_HEADER_MAX);
    out.extend_from_slice(&[0, 0, 0]);
    push_address(&mut out, from);
    out
}

// ----------------------------------------------------------------------
// The other side: meltem as the client of an upstream SOCKS5 proxy.

/// A greeting that offers `methods` (1 to 255 of them).
pub fn encode_greeting(methods: &[u8]) -> Vec<u8> {
    let n = u8::try_from(methods.len()).unwrap_or(u8::MAX);
    let mut out = vec![VERSION, n];
    out.extend(methods.iter().take(usize::from(n)));
    out
}

/// The server's answer to the greeting, two bytes: the method it chose
/// ([`METHOD_NONE_ACCEPTABLE`] when none).
pub fn parse_method(buf: &[u8]) -> Result<u8, Error> {
    match buf {
        [] | [VERSION] => Err(incomplete(2)),
        [VERSION, method, ..] => Ok(*method),
        [ver, ..] => Err(Error::BadVersion(*ver)),
    }
}

/// The user name and password message (RFC 1929), sent when the server
/// chose [`METHOD_USER_PASS`]; `None` when either is empty or longer than
/// 255 bytes.
pub fn encode_auth(user: &str, pass: &str) -> Option<Vec<u8>> {
    let ulen = u8::try_from(user.len()).ok().filter(|n| *n > 0)?;
    let plen = u8::try_from(pass.len()).ok().filter(|n| *n > 0)?;
    let mut out = vec![AUTH_VERSION, ulen];
    out.extend_from_slice(user.as_bytes());
    out.push(plen);
    out.extend_from_slice(pass.as_bytes());
    Some(out)
}

/// The server's answer to the user name and password, two bytes: `true`
/// when it accepted them (status 0).
pub fn parse_auth_status(buf: &[u8]) -> Result<bool, Error> {
    match buf {
        [] | [AUTH_VERSION] => Err(incomplete(2)),
        [AUTH_VERSION, status, ..] => Ok(*status == 0),
        [ver, ..] => Err(Error::BadVersion(*ver)),
    }
}

/// The version byte of the user name and password exchange.
const AUTH_VERSION: u8 = 0x01;

/// A CONNECT request for `address` and `port`. A domain name goes as a
/// name (address type 3), for the proxy to resolve; `None` when it is
/// empty or longer than 255 bytes.
pub fn encode_connect(address: &Address, port: u16) -> Option<Vec<u8>> {
    let mut out = vec![VERSION, 1, 0];
    match address {
        Address::V4(ip) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        Address::V6(ip) => {
            out.push(4);
            out.extend_from_slice(&ip.octets());
        }
        Address::Domain(name) => {
            let len = u8::try_from(name.len()).ok().filter(|n| *n > 0)?;
            out.push(3);
            out.push(len);
            out.extend_from_slice(name.as_bytes());
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
    Some(out)
}

/// The server's reply to a request: its code (0: succeeded) and the
/// length of the message in the buffer. The bound address is skipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplyHead {
    pub code: u8,
    pub len: usize,
}

/// Parse the reply at the start of `buf`.
pub fn parse_reply(buf: &[u8]) -> Result<ReplyHead, Error> {
    let [ver, code, rsv, atyp, rest @ ..] = buf else {
        return match buf.first() {
            Some(&ver) if ver != VERSION => Err(Error::BadVersion(ver)),
            _ => Err(incomplete(10)),
        };
    };
    if *ver != VERSION {
        return Err(Error::BadVersion(*ver));
    }
    if *rsv != 0 {
        return Err(Error::Malformed("reserved byte is not zero"));
    }
    // The head (4), the address, the port (2).
    let len = match atyp {
        1 => 10,
        4 => 22,
        3 => match rest.first() {
            Some(&n) => usize::from(n).saturating_add(7),
            None => return Err(incomplete(5)),
        },
        other => return Err(Error::UnsupportedAddressType(*other)),
    };
    if buf.len() < len {
        return Err(incomplete(len));
    }
    Ok(ReplyHead { code: *code, len })
}

/// What a reply code means (RFC 1928 section 6), for messages.
pub fn reply_text(code: u8) -> &'static str {
    match code {
        0 => "succeeded",
        1 => "general failure",
        2 => "connection not allowed",
        3 => "network unreachable",
        4 => "host unreachable",
        5 => "connection refused",
        6 => "TTL expired",
        7 => "command not supported",
        8 => "address type not supported",
        _ => "unknown reply code",
    }
}

#[cfg(test)]
mod client_tests {
    use super::*;

    #[test]
    fn greeting_and_method() {
        assert_eq!(encode_greeting(&[METHOD_NO_AUTH]), [5, 1, 0]);
        // What this crate's own server side reads.
        let g = parse_greeting(&encode_greeting(&[0, 2])).unwrap();
        assert_eq!((g.methods, g.len), (vec![0, 2], 4));
        assert_eq!(parse_method(&[]), Err(Error::Incomplete { needed: 2 }));
        assert_eq!(parse_method(&[5]), Err(Error::Incomplete { needed: 2 }));
        assert_eq!(parse_method(&[5, 0]), Ok(0));
        assert_eq!(parse_method(&[5, 0xff, 9]), Ok(0xff));
        assert_eq!(parse_method(&[4, 0]), Err(Error::BadVersion(4)));
        assert_eq!(parse_method(b"H"), Err(Error::BadVersion(b'H')));
    }

    #[test]
    fn a_connect_request_is_what_the_server_side_parses() {
        for address in [
            Address::V4(Ipv4Addr::new(192, 0, 2, 1)),
            Address::V6("2001:db8::1".parse().unwrap()),
            Address::Domain("site.example".to_owned()),
            Address::Domain("x".repeat(255)),
        ] {
            let bytes = encode_connect(&address, 443).unwrap();
            let r = parse_request(&bytes).unwrap();
            assert_eq!(
                (r.command, &r.address, r.port, r.len),
                (Command::Connect, &address, 443, bytes.len())
            );
        }
        // A name goes as a name.
        assert_eq!(
            encode_connect(&Address::Domain("a.b".to_owned()), 80).unwrap(),
            [5, 1, 0, 3, 3, b'a', b'.', b'b', 0, 80]
        );
        assert_eq!(encode_connect(&Address::Domain(String::new()), 80), None);
        assert_eq!(encode_connect(&Address::Domain("x".repeat(256)), 80), None);
    }

    #[test]
    fn replies() {
        let bound = "192.0.2.7:1080".parse().unwrap();
        let ok = encode_reply(Reply::Succeeded, bound);
        assert_eq!(parse_reply(&ok), Ok(ReplyHead { code: 0, len: 10 }));
        // Bytes after the reply are not its own.
        let mut more = encode_reply(Reply::ConnectionRefused, bound);
        more.extend_from_slice(b"data");
        assert_eq!(parse_reply(&more), Ok(ReplyHead { code: 5, len: 10 }));
        let v6 = encode_reply(Reply::Succeeded, "[2001:db8::1]:1".parse().unwrap());
        assert_eq!(parse_reply(&v6), Ok(ReplyHead { code: 0, len: 22 }));
        // A bound domain name (some servers send one).
        let name = [5, 0, 0, 3, 2, b'a', b'b', 0, 80];
        assert_eq!(parse_reply(&name), Ok(ReplyHead { code: 0, len: 9 }));
        // Every prefix asks for more.
        for whole in [&ok[..], &v6[..], &name[..]] {
            for n in 0..whole.len() {
                assert!(
                    matches!(parse_reply(&whole[..n]), Err(Error::Incomplete { needed }) if needed > n),
                    "{n} of {whole:?}"
                );
            }
        }
        assert_eq!(parse_reply(&[4, 0, 0, 1]), Err(Error::BadVersion(4)));
        assert_eq!(parse_reply(b"HTTP/1.1 400"), Err(Error::BadVersion(b'H')));
        assert_eq!(
            parse_reply(&[5, 0, 1, 1, 0, 0, 0, 0, 0, 0]),
            Err(Error::Malformed("reserved byte is not zero"))
        );
        assert_eq!(
            parse_reply(&[5, 0, 0, 9, 0, 0, 0, 0, 0, 0]),
            Err(Error::UnsupportedAddressType(9))
        );
        assert_eq!(reply_text(5), "connection refused");
        assert_eq!(reply_text(200), "unknown reply code");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::net::SocketAddr;
    use proptest::prelude::*;

    fn req_v4() -> Vec<u8> {
        vec![5, 1, 0, 1, 93, 184, 216, 34, 0x01, 0xbb]
    }
    fn req_v6() -> Vec<u8> {
        let mut v = vec![5, 1, 0, 4];
        v.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        v.extend_from_slice(&[0x20, 0xfb]);
        v
    }
    fn req_domain(name: &str) -> Vec<u8> {
        let mut v = vec![5, 1, 0, 3, name.len() as u8];
        v.extend_from_slice(name.as_bytes());
        v.extend_from_slice(&[0, 80]);
        v
    }

    #[test]
    fn greeting_one_method() {
        let g = parse_greeting(&[5, 1, 0]).unwrap();
        assert_eq!(g.methods, vec![0]);
        assert_eq!(g.len, 3);
    }

    #[test]
    fn greeting_three_methods_and_trailing() {
        let g = parse_greeting(&[5, 3, 0, 1, 2, 9, 9]).unwrap();
        assert_eq!(g.methods, vec![0, 1, 2]);
        assert_eq!(g.len, 5);
    }

    #[test]
    fn greeting_errors() {
        assert!(matches!(parse_greeting(&[5, 0]), Err(Error::Malformed(_))));
        assert_eq!(parse_greeting(&[4, 1, 0]), Err(Error::BadVersion(4)));
        assert_eq!(parse_greeting(&[4]), Err(Error::BadVersion(4)));
        assert_eq!(parse_greeting(&[]), Err(Error::Incomplete { needed: 2 }));
        assert_eq!(parse_greeting(&[5]), Err(Error::Incomplete { needed: 2 }));
        assert_eq!(
            parse_greeting(&[5, 3, 0]),
            Err(Error::Incomplete { needed: 5 })
        );
    }

    #[test]
    fn request_v4() {
        let r = parse_request(&req_v4()).unwrap();
        assert_eq!(r.command, Command::Connect);
        assert_eq!(r.address, Address::V4(Ipv4Addr::new(93, 184, 216, 34)));
        assert_eq!(r.port, 443);
        assert_eq!(r.len, 10);
    }

    #[test]
    fn request_v6() {
        let r = parse_request(&req_v6()).unwrap();
        assert_eq!(r.address, Address::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(r.port, 0x20fb);
        assert_eq!(r.len, 22);
    }

    #[test]
    fn request_domain_and_max_length() {
        let r = parse_request(&req_domain("example.com")).unwrap();
        assert_eq!(r.address, Address::Domain("example.com".into()));
        assert_eq!(r.port, 80);
        let long = "a".repeat(255);
        let r = parse_request(&req_domain(&long)).unwrap();
        assert_eq!(r.address, Address::Domain(long));
        assert_eq!(r.len, 5 + 255 + 2);
    }

    #[test]
    fn an_address_written_as_a_name_is_an_address() {
        let address = |name: &str| parse_request(&req_domain(name)).map(|r| r.address);
        assert_eq!(
            address("10.0.2.4"),
            Ok(Address::V4(Ipv4Addr::new(10, 0, 2, 4)))
        );
        assert_eq!(
            address("2001:db8::1"),
            Ok(Address::V6("2001:db8::1".parse().unwrap()))
        );
        // What only a system resolver reads as an address is refused.
        for name in [
            "127.1",
            "2130706433",
            "0x7f000001",
            "0X7F.1",
            "0177.0.0.1",
            "1.2.3.4.5",
            "10.0.0.256",
            "a.example.1",
        ] {
            assert!(
                matches!(address(name), Err(Error::Malformed(_))),
                "{name}: {:?}",
                address(name)
            );
        }
        for name in ["1.example", "10.0.2.4.example", "x1", "0xg", "a.example."] {
            assert_eq!(address(name), Ok(Address::Domain(name.into())));
        }
        // The same in a datagram's header.
        let mut datagram = vec![0, 0, 0, 3, 8];
        datagram.extend_from_slice(b"10.0.2.4\x01\xbbdata");
        let header = parse_udp_header(&datagram).unwrap();
        assert_eq!(header.address, Address::V4(Ipv4Addr::new(10, 0, 2, 4)));
        assert_eq!((header.port, header.len), (443, 15));
    }

    #[test]
    fn port_is_big_endian() {
        let mut b = req_v4();
        let n = b.len();
        b[n - 2] = 0x12;
        b[n - 1] = 0x34;
        assert_eq!(parse_request(&b).unwrap().port, 0x1234);
    }

    #[test]
    fn commands() {
        for (b, c) in [
            (1, Command::Connect),
            (2, Command::Bind),
            (3, Command::UdpAssociate),
            (0x42, Command::Other(0x42)),
        ] {
            let mut r = req_v4();
            r[1] = b;
            assert_eq!(parse_request(&r).unwrap().command, c);
        }
    }

    #[test]
    fn every_prefix_is_incomplete() {
        for full in [
            req_v4(),
            req_v6(),
            req_domain("example.com"),
            req_domain(&"b".repeat(255)),
        ] {
            for cut in 0..full.len() {
                match parse_request(&full[..cut]) {
                    Err(Error::Incomplete { needed }) => {
                        assert!(
                            cut < needed && needed <= full.len(),
                            "cut {cut} needed {needed}"
                        )
                    }
                    other => panic!("prefix {cut}: {other:?}"),
                }
            }
        }
        let full = [5u8, 4, 0, 1, 2, 3];
        for cut in 0..full.len() {
            match parse_greeting(&full[..cut]) {
                Err(Error::Incomplete { needed }) => {
                    assert!(cut < needed && needed <= full.len());
                }
                other => panic!("greeting prefix {cut}: {other:?}"),
            }
        }
    }

    #[test]
    fn request_errors() {
        let mut r = req_v4();
        r[2] = 1;
        assert!(matches!(parse_request(&r), Err(Error::Malformed(_))));
        let mut r = req_v4();
        r[0] = 4;
        assert_eq!(parse_request(&r), Err(Error::BadVersion(4)));
        assert!(matches!(
            parse_request(&[5, 1, 0, 3, 0, 0, 80]),
            Err(Error::Malformed(_))
        ));
        assert!(matches!(
            parse_request(&[5, 1, 0, 3, 2, 0xff, 0xfe, 0, 80]),
            Err(Error::Malformed(_))
        ));
        assert_eq!(
            parse_request(&[5, 1, 0, 2, 1, 2, 3, 4]),
            Err(Error::UnsupportedAddressType(2))
        );
    }

    #[test]
    fn trailing_bytes_ignored() {
        let mut r = req_v4();
        r.extend_from_slice(b"GET / HTTP/1.1");
        let p = parse_request(&r).unwrap();
        assert_eq!(p.len, 10);
        assert_eq!(p.port, 443);
    }

    #[test]
    fn reply_encoding() {
        let v4: SocketAddr = "1.2.3.4:5000".parse().unwrap();
        assert_eq!(
            encode_reply(Reply::Succeeded, v4),
            vec![5, 0, 0, 1, 1, 2, 3, 4, 0x13, 0x88]
        );
        let v6: SocketAddr = "[::1]:80".parse().unwrap();
        let mut want = vec![5, 7, 0, 4];
        want.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        want.extend_from_slice(&[0, 80]);
        assert_eq!(encode_reply(Reply::CommandNotSupported, v6), want);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]
        #[test]
        fn parsers_never_panic(buf in proptest::collection::vec(any::<u8>(), 0..300)) {
            let _ = parse_greeting(&buf);
            let _ = parse_request(&buf);
        }
    }

    #[test]
    fn user_name_and_password() {
        assert_eq!(
            encode_auth("u", "pw"),
            Some(vec![1, 1, b'u', 2, b'p', b'w'])
        );
        assert_eq!(encode_auth("", "pw"), None);
        assert_eq!(encode_auth("u", ""), None);
        assert_eq!(encode_auth(&"u".repeat(256), "p"), None);
        assert!(encode_auth(&"u".repeat(255), &"p".repeat(255)).is_some());
        assert_eq!(parse_auth_status(&[1, 0]), Ok(true));
        assert_eq!(parse_auth_status(&[1, 1]), Ok(false));
        assert_eq!(parse_auth_status(&[1]), Err(incomplete(2)));
        assert_eq!(parse_auth_status(&[5, 0]), Err(Error::BadVersion(5)));
    }

    /// The UDP header with the address part of `request` (its first three
    /// bytes, version, command and reserved, replaced).
    fn udp(frag: u8, request: &[u8]) -> Vec<u8> {
        [&[0, 0, frag], &request[3..]].concat()
    }

    #[test]
    fn udp_header_of_every_address_type() {
        for (request, address, port) in [
            (req_v4(), Address::V4(Ipv4Addr::new(93, 184, 216, 34)), 443),
            (req_v6(), Address::V6(Ipv6Addr::LOCALHOST), 8443),
            (req_domain("a.test"), Address::Domain("a.test".into()), 80),
        ] {
            let mut datagram = udp(0, &request);
            let len = datagram.len();
            datagram.extend_from_slice(b"payload");
            let h = parse_udp_header(&datagram).unwrap();
            assert_eq!(
                h,
                UdpHeader {
                    frag: 0,
                    address,
                    port,
                    len
                }
            );
            assert_eq!(&datagram[h.len..], b"payload");
        }
    }

    #[test]
    fn udp_header_tells_the_fragment_number() {
        assert_eq!(parse_udp_header(&udp(1, &req_v4())).unwrap().frag, 1);
        assert_eq!(parse_udp_header(&udp(0x80, &req_v4())).unwrap().frag, 0x80);
    }

    #[test]
    fn a_datagram_without_payload_is_whole() {
        let datagram = udp(0, &req_v4());
        assert_eq!(parse_udp_header(&datagram).unwrap().len, datagram.len());
    }

    #[test]
    fn bad_udp_headers() {
        for rsv in [[1, 0], [0, 1]] {
            let mut datagram = udp(0, &req_v4());
            datagram[..2].copy_from_slice(&rsv);
            assert!(matches!(
                parse_udp_header(&datagram),
                Err(Error::Malformed(_))
            ));
        }
        assert_eq!(
            parse_udp_header(&[0, 0, 0, 2, 1, 2, 3, 4, 0, 80]),
            Err(Error::UnsupportedAddressType(2))
        );
        // Cut anywhere, it is never taken for a shorter one.
        for request in [req_v4(), req_v6(), req_domain("a.test")] {
            let datagram = udp(0, &request);
            for n in 0..datagram.len() {
                assert!(
                    matches!(
                        parse_udp_header(&datagram[..n]),
                        Err(Error::Incomplete { .. })
                    ),
                    "{n} bytes"
                );
            }
        }
    }

    #[test]
    fn udp_header_to_the_client() {
        let v4: SocketAddr = "192.0.2.7:53".parse().unwrap();
        assert_eq!(encode_udp_header(v4), [0, 0, 0, 1, 192, 0, 2, 7, 0, 53]);
        let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        assert_eq!(encode_udp_header(v6).len(), UDP_HEADER_MAX);
    }

    proptest! {
        #[test]
        fn udp_header_never_panics_and_stays_inside(
            data in proptest::collection::vec(any::<u8>(), 0..600)
        ) {
            if let Ok(h) = parse_udp_header(&data) {
                prop_assert!(h.len <= data.len());
            }
        }

        #[test]
        fn udp_header_round_trip(ip: core::net::IpAddr, port: u16, payload: [u8; 5]) {
            let from = SocketAddr::new(ip, port);
            let mut datagram = encode_udp_header(from);
            datagram.extend_from_slice(&payload);
            let h = parse_udp_header(&datagram).unwrap();
            let address = match ip {
                core::net::IpAddr::V4(a) => Address::V4(a),
                core::net::IpAddr::V6(a) => Address::V6(a),
            };
            prop_assert_eq!(h.address, address);
            prop_assert_eq!(h.port, port);
            prop_assert_eq!(&datagram[h.len..], &payload[..]);
        }
    }
}
