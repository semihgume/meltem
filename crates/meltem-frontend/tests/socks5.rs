use core::net::SocketAddr;
use std::time::Duration;

use meltem_frontend::socks5::{Accepted, HandshakeError, Target, accept, reply};
use meltem_proto::socks5::{Address, Command, Error as ProtoError, Reply};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

const T: Duration = Duration::from_secs(5);
const GREETING: [u8; 3] = [5, 1, 0];

/// Run `accept` against `input` written by the client (then the client end
/// is kept open or closed per `close`). Returns the result and every byte
/// the server wrote.
async fn run(input: &[u8], close: bool) -> (Result<Accepted, HandshakeError>, Vec<u8>) {
    let (mut client, mut server) = duplex(4096);
    client.write_all(input).await.unwrap();
    if close {
        client.shutdown().await.unwrap();
    }
    let res = accept(&mut server, T, false).await;
    drop(server);
    let mut out = Vec::new();
    client.read_to_end(&mut out).await.unwrap();
    (res, out)
}

fn domain_request(name: &str, port: u16) -> Vec<u8> {
    let mut v = vec![5, 1, 0, 3, name.len() as u8];
    v.extend_from_slice(name.as_bytes());
    v.extend_from_slice(&port.to_be_bytes());
    v
}

#[tokio::test]
async fn domain_handshake_step_by_step() {
    let (mut client, mut server) = duplex(4096);
    let task =
        tokio::spawn(async move { accept(&mut server, T, false).await.map(|a| (a, server)) });
    client.write_all(&GREETING).await.unwrap();
    let mut sel = [0u8; 2];
    client.read_exact(&mut sel).await.unwrap();
    assert_eq!(sel, [5, 0]);
    client
        .write_all(&domain_request("example.com", 443))
        .await
        .unwrap();
    let (acc, mut server) = task.await.unwrap().unwrap();
    assert_eq!(
        acc,
        Accepted {
            command: Command::Connect,
            target: Target {
                address: Address::Domain("example.com".into()),
                port: 443
            },
            early_data: vec![]
        }
    );
    // The caller replies after connecting.
    let bound: SocketAddr = "1.2.3.4:5000".parse().unwrap();
    reply(&mut server, Reply::Succeeded, bound).await.unwrap();
    let mut rep = [0u8; 10];
    client.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep, [5, 0, 0, 1, 1, 2, 3, 4, 0x13, 0x88]);
}

#[tokio::test]
async fn ipv4_and_ipv6_targets() {
    let mut input = GREETING.to_vec();
    input.extend_from_slice(&[5, 1, 0, 1, 93, 184, 216, 34, 0, 80]);
    let (res, out) = run(&input, false).await;
    let acc = res.unwrap();
    assert_eq!(acc.target.address, Address::V4([93, 184, 216, 34].into()));
    assert_eq!(acc.target.port, 80);
    assert_eq!(out, [5, 0]);

    let mut input = GREETING.to_vec();
    input.extend_from_slice(&[5, 1, 0, 4]);
    input.extend_from_slice(
        &"2001:db8::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    input.extend_from_slice(&[0x01, 0xbb]);
    let (res, out) = run(&input, false).await;
    let acc = res.unwrap();
    assert_eq!(
        acc.target.address,
        Address::V6("2001:db8::1".parse().unwrap())
    );
    assert_eq!(acc.target.port, 443);
    assert_eq!(out, [5, 0]);
}

#[tokio::test]
async fn greeting_and_request_in_one_write_with_early_data() {
    let mut input = GREETING.to_vec();
    input.extend_from_slice(&domain_request("a.example", 8080));
    input.extend_from_slice(b"\x16\x03\x01early");
    let (res, out) = run(&input, false).await;
    let acc = res.unwrap();
    assert_eq!(acc.target.address, Address::Domain("a.example".into()));
    assert_eq!(acc.target.port, 8080);
    assert_eq!(acc.early_data, b"\x16\x03\x01early");
    assert_eq!(out, [5, 0]);
}

#[tokio::test]
async fn early_data_in_later_write() {
    let (mut client, mut server) = duplex(4096);
    client.write_all(&GREETING).await.unwrap();
    let mut req = domain_request("x.test", 1);
    req.extend_from_slice(b"hello");
    let writer = tokio::spawn(async move {
        tokio::task::yield_now().await;
        client.write_all(&req).await.unwrap();
        client
    });
    let acc = accept(&mut server, T, false).await.unwrap();
    assert_eq!(acc.early_data, b"hello");
    writer.await.unwrap();
}

#[tokio::test]
async fn byte_by_byte_client() {
    let mut input = GREETING.to_vec();
    input.extend_from_slice(&domain_request("slow.test", 9));
    let (mut client, mut server) = duplex(4096);
    let writer = tokio::spawn(async move {
        for b in input {
            client.write_all(&[b]).await.unwrap();
            tokio::task::yield_now().await;
        }
        client
    });
    let acc = accept(&mut server, T, false).await.unwrap();
    assert_eq!(acc.target.port, 9);
    assert_eq!(acc.target.address, Address::Domain("slow.test".into()));
    writer.await.unwrap();
}

#[tokio::test]
async fn only_user_pass_is_refused() {
    let (res, out) = run(&[5, 1, 2], false).await;
    assert!(matches!(res, Err(HandshakeError::NoAcceptableMethod)));
    assert_eq!(out, [5, 0xff]);
}

#[tokio::test]
async fn no_auth_among_several_methods() {
    let mut input = vec![5, 3, 2, 1, 0];
    input.extend_from_slice(&domain_request("m.test", 1));
    let (res, out) = run(&input, false).await;
    assert!(res.is_ok());
    assert_eq!(out, [5, 0]);
}

#[tokio::test]
async fn other_commands_get_command_not_supported() {
    for (cmd, expected) in [(2u8, Command::Bind), (9, Command::Other(9))] {
        let mut input = GREETING.to_vec();
        input.extend_from_slice(&[5, cmd, 0, 1, 1, 2, 3, 4, 0, 80]);
        let (res, out) = run(&input, false).await;
        match res {
            Err(HandshakeError::UnsupportedCommand(c)) => assert_eq!(c, expected),
            other => panic!("{other:?}"),
        }
        assert_eq!(out, [5, 0, 5, 0x07, 0, 1, 0, 0, 0, 0, 0, 0]);
    }
}

/// The request of a client that does not know its own address yet.
const UDP_ASSOCIATE: [u8; 10] = [5, 3, 0, 1, 0, 0, 0, 0, 0, 0];

#[tokio::test]
async fn a_udp_relay_is_refused_unless_it_is_on() {
    let input = [&GREETING[..], &UDP_ASSOCIATE].concat();
    let (res, out) = run(&input, false).await;
    assert!(matches!(res, Err(HandshakeError::UdpDisabled)), "{res:?}");
    assert_eq!(out, [5, 0, 5, 0x07, 0, 1, 0, 0, 0, 0, 0, 0]);

    let (mut client, mut server) = duplex(4096);
    client.write_all(&input).await.unwrap();
    let acc = accept(&mut server, T, true).await.unwrap();
    assert_eq!(acc.command, Command::UdpAssociate);
    assert_eq!(acc.target.port, 0);
    // BIND stays refused.
    let (mut client, mut server) = duplex(4096);
    client.write_all(&GREETING).await.unwrap();
    client
        .write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    assert!(matches!(
        accept(&mut server, T, true).await,
        Err(HandshakeError::UnsupportedCommand(Command::Bind))
    ));
}

#[tokio::test]
async fn unsupported_address_type() {
    let mut input = GREETING.to_vec();
    input.extend_from_slice(&[5, 1, 0, 2, 1, 2, 3, 4, 0, 80]);
    let (res, out) = run(&input, false).await;
    assert!(matches!(
        res,
        Err(HandshakeError::Protocol(
            ProtoError::UnsupportedAddressType(2)
        ))
    ));
    assert_eq!(out.get(..2), Some(&[5u8, 0][..]));
    assert_eq!(out.get(2..4), Some(&[5u8, 0x08][..]));
}

#[tokio::test]
async fn malformed_request_gets_general_failure() {
    let mut input = GREETING.to_vec();
    input.extend_from_slice(&[5, 1, 1, 1, 1, 2, 3, 4, 0, 80]); // RSV != 0
    let (res, out) = run(&input, false).await;
    assert!(matches!(
        res,
        Err(HandshakeError::Protocol(ProtoError::Malformed(_)))
    ));
    assert_eq!(out.get(2..4), Some(&[5u8, 0x01][..]));
}

#[tokio::test]
async fn bad_version_in_greeting() {
    let (res, out) = run(&[4, 1, 0], false).await;
    assert!(matches!(
        res,
        Err(HandshakeError::Protocol(ProtoError::BadVersion(4)))
    ));
    assert!(out.is_empty());
}

#[tokio::test]
async fn garbage_is_protocol_error() {
    let (res, _) = run(&[0xde; 600], false).await;
    assert!(matches!(res, Err(HandshakeError::Protocol(_))));
    let (res, _) = run(b"GET / HTTP/1.1\r\n\r\n", false).await;
    assert!(matches!(res, Err(HandshakeError::Protocol(_))));
}

#[tokio::test]
async fn pipelined_greeting_plus_large_request_does_not_exceed_limit() {
    // 3-byte greeting + 262-byte request + 247 bytes of early data = 512.
    let mut input = GREETING.to_vec();
    input.extend_from_slice(&domain_request(&"d".repeat(255), 1));
    input.extend_from_slice(&[7u8; 100]);
    let (res, _) = run(&input, false).await;
    let acc = res.unwrap();
    assert_eq!(acc.early_data, vec![7u8; 100]);
}

#[tokio::test]
async fn close_mid_greeting_and_mid_request() {
    let (res, out) = run(&[5, 3, 0], true).await;
    assert!(matches!(res, Err(HandshakeError::Closed)));
    assert!(out.is_empty());

    let (res, out) = run(&[5, 1, 0, 5, 1, 0, 3, 10, b'a'], true).await;
    assert!(matches!(res, Err(HandshakeError::Closed)));
    assert_eq!(out, [5, 0]);

    let (res, _) = run(&[], true).await;
    assert!(matches!(res, Err(HandshakeError::Closed)));
}

#[tokio::test(start_paused = true)]
async fn silent_client_times_out() {
    let (_client, mut server): (DuplexStream, DuplexStream) = duplex(64);
    let res = accept(&mut server, Duration::from_secs(10), false).await;
    assert!(matches!(res, Err(HandshakeError::Timeout(d)) if d == Duration::from_secs(10)));
}

#[tokio::test(start_paused = true)]
async fn stall_after_greeting_times_out() {
    let (mut client, mut server) = duplex(64);
    client.write_all(&GREETING).await.unwrap();
    let res = accept(&mut server, Duration::from_secs(3), false).await;
    assert!(matches!(res, Err(HandshakeError::Timeout(_))));
}

#[tokio::test]
async fn reply_writes_exact_bytes() {
    let (mut client, mut server) = duplex(64);
    let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
    reply(&mut server, Reply::HostUnreachable, v6)
        .await
        .unwrap();
    let mut got = [0u8; 22];
    client.read_exact(&mut got).await.unwrap();
    let mut want = vec![5, 4, 0, 4];
    want.extend_from_slice(
        &"2001:db8::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    want.extend_from_slice(&[0x01, 0xbb]);
    assert_eq!(got.to_vec(), want);

    let unspecified: SocketAddr = "0.0.0.0:0".parse().unwrap();
    reply(&mut server, Reply::GeneralFailure, unspecified)
        .await
        .unwrap();
    let mut got = [0u8; 10];
    client.read_exact(&mut got).await.unwrap();
    assert_eq!(got, [5, 1, 0, 1, 0, 0, 0, 0, 0, 0]);
}
