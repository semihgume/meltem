//! The real socket layer on loopback connections.
//!
//! IPv6 tests skip themselves (with a note on stderr) when the host cannot
//! bind `::1` or create an `AF_INET6` socket.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use meltem_exec_socket::{
    ExecConfig, ExecReport, Origin, Plan, Socket, Step, SynProbe, TokioSocket, UdpProbe, execute,
    recv_err, set_recv_err, syn_probe, tcp_info, udp_probe,
};
use socket2::SockRef;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

/// Limit for anything that waits on the peer, so a dropped segment fails the
/// test instead of hanging it.
const PEER_TIMEOUT: Duration = Duration::from_secs(5);

const TCP_ESTABLISHED: u8 = 1;

#[derive(Debug, Clone, Copy)]
enum Family {
    V4,
    V6,
    /// An `AF_INET6` client connected to `::ffff:127.0.0.1`.
    V4Mapped,
}

/// A connected (client, server) pair, or `None` if the family is not
/// available here. The client has `TCP_NODELAY`, as the proxy sets it.
async fn pair(family: Family) -> Option<(TcpStream, TcpStream)> {
    let (listen, connect): (IpAddr, IpAddr) = match family {
        Family::V4 => (Ipv4Addr::LOCALHOST.into(), Ipv4Addr::LOCALHOST.into()),
        Family::V6 => (Ipv6Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()),
        Family::V4Mapped => (
            Ipv4Addr::LOCALHOST.into(),
            Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(),
        ),
    };
    let listener = match TcpListener::bind((listen, 0)).await {
        Ok(l) => l,
        Err(e) if listen.is_ipv6() => {
            eprintln!("skipping {family:?}: cannot bind {listen}: {e}");
            return None;
        }
        Err(e) => panic!("bind {listen}: {e}"),
    };
    let port = listener.local_addr().unwrap().port();
    // The handshake completes into the listen backlog, so the connect does
    // not need a concurrent accept; awaiting it alone lets a failure skip.
    let client = match TcpStream::connect(SocketAddr::new(connect, port)).await {
        Ok(c) => c,
        Err(e) if connect.is_ipv6() => {
            eprintln!("skipping {family:?}: cannot connect to {connect}: {e}");
            return None;
        }
        Err(e) => panic!("connect {connect}: {e}"),
    };
    let (server, _) = timeout(PEER_TIMEOUT, listener.accept())
        .await
        .expect("accept timed out")
        .unwrap();
    client.set_nodelay(true).unwrap();
    Some((client, server))
}

/// A `net.*` sysctl, or `fallback` (the Linux default) if it cannot be read.
fn sysctl_u32(name: &str, fallback: u32) -> u32 {
    std::fs::read_to_string(format!("/proc/sys/net/{name}"))
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(fallback)
}

/// The TTL / hop limit the kernel gives a loopback connection by default.
fn default_ttl(family: Family) -> u8 {
    let value = match family {
        Family::V4 | Family::V4Mapped => sysctl_u32("ipv4/ip_default_ttl", 64),
        // A connected socket takes the hop limit of its route's device.
        Family::V6 => sysctl_u32("ipv6/conf/lo/hop_limit", 64),
    };
    u8::try_from(value).unwrap()
}

/// The raw (IP_TTL, IPV6_UNICAST_HOPS) values; the second only on IPv6.
fn raw_ttls(stream: &TcpStream) -> (u32, Option<u32>) {
    let sock = SockRef::from(stream);
    let v6 = stream
        .local_addr()
        .unwrap()
        .is_ipv6()
        .then(|| sock.unicast_hops_v6().unwrap());
    (sock.ttl_v4().unwrap(), v6)
}

fn plan(data: Vec<u8>, steps: Vec<Step>) -> Plan {
    Plan {
        data,
        steps,
        fake: Vec::new(),
        fake_random: Vec::new(),
        applied: Vec::new(),
        skipped: Vec::new(),
    }
}

/// 300 bytes that differ at every position modulo 251, so a reordering or a
/// duplicate would show up.
fn payload() -> Vec<u8> {
    (0..300u32).map(|i| (i % 251) as u8).collect()
}

/// Run `plan` on the client from a spawned task (which also checks that the
/// executor's future is `Send`), then close the client's write side and
/// return the report, every byte the server read, and the client's TTL after
/// the plan.
async fn run_plan(
    client: TcpStream,
    mut server: TcpStream,
    plan: Plan,
) -> (ExecReport, Vec<u8>, u8) {
    let reader = tokio::spawn(async move {
        let mut received = Vec::new();
        server.read_to_end(&mut received).await.map(|_| received)
    });
    let (mut client, result) = tokio::spawn(async move {
        let result = execute(&TokioSocket::new(&client), &plan, &ExecConfig::default()).await;
        (client, result)
    })
    .await
    .unwrap();
    let report = result.unwrap();
    let ttl_after = TokioSocket::new(&client).ttl().unwrap();
    client.shutdown().await.unwrap();
    let received = timeout(PEER_TIMEOUT, reader)
        .await
        .expect("the peer did not receive everything in time")
        .unwrap()
        .unwrap();
    (report, received, ttl_after)
}

// ---- TTL ----

async fn check_ttl(family: Family) {
    let Some((client, _server)) = pair(family).await else {
        return;
    };
    let sock = TokioSocket::new(&client);
    assert_eq!(sock.ttl().unwrap(), default_ttl(family), "{family:?}");
    sock.set_ttl(5).unwrap();
    assert_eq!(sock.ttl().unwrap(), 5, "{family:?}");
    // An IPv6 socket gets both options.
    let expected_v6 = matches!(family, Family::V6 | Family::V4Mapped).then_some(5);
    assert_eq!(raw_ttls(&client), (5, expected_v6), "{family:?}");
}

#[tokio::test]
async fn ttl_ipv4() {
    check_ttl(Family::V4).await;
}

#[tokio::test]
async fn ttl_ipv6() {
    check_ttl(Family::V6).await;
}

#[tokio::test]
async fn ttl_v4_mapped() {
    check_ttl(Family::V4Mapped).await;
}

/// `ttl()` reads the option of the family the packets actually use.
#[tokio::test]
async fn ttl_reads_the_traffic_family() {
    for (family, expected) in [(Family::V6, 9), (Family::V4Mapped, 7)] {
        let Some((client, _server)) = pair(family).await else {
            continue;
        };
        let raw = SockRef::from(&client);
        raw.set_ttl_v4(7).unwrap();
        raw.set_unicast_hops_v6(9).unwrap();
        assert_eq!(
            TokioSocket::new(&client).ttl().unwrap(),
            expected,
            "{family:?}"
        );
    }
}

#[tokio::test]
async fn set_ttl_rejects_zero() {
    let (client, _server) = pair(Family::V4).await.unwrap();
    let sock = TokioSocket::new(&client);
    let err = sock.set_ttl(0).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(sock.ttl().unwrap(), default_ttl(Family::V4));
}

// ---- TCP_INFO and sends ----

#[tokio::test]
async fn tcp_info_on_established_connection() {
    let (client, mut server) = pair(Family::V4).await.unwrap();
    let sends = TokioSocket::new(&client).send_part(b"hello").await.unwrap();
    assert_eq!(sends, 1);
    let mut buf = [0u8; 5];
    timeout(PEER_TIMEOUT, server.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"hello");
    let info = tcp_info(&client).unwrap();
    assert_eq!(info.state, TCP_ESTABLISHED);
    assert_eq!(info.notsent_bytes, 0);
    assert!(info.segs_out >= 2, "{info:?}"); // the handshake ACK and the data
    assert_eq!(TokioSocket::new(&client).notsent_bytes().unwrap(), 0);
}

/// A fake that ends with a real byte takes two calls but one segment.
#[tokio::test]
async fn a_marked_fake_is_one_segment() {
    let (client, mut server) = pair(Family::V4).await.unwrap();
    let sock = TokioSocket::new(&client);
    let page = sock.fake_page(&[b'F'; 64]).unwrap();
    let before = tcp_info(&client).unwrap().segs_out;
    assert_eq!(sock.splice_page(&page, 64, Some(b'R')).await.unwrap(), 1);
    let mut buf = [0u8; 64];
    timeout(PEER_TIMEOUT, server.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(buf[..63], [b'F'; 63]);
    assert_eq!(buf[63], b'R');
    assert_eq!(tcp_info(&client).unwrap().segs_out, before + 1);
}

/// With a send buffer far smaller than the part, one part takes several
/// `send()` calls and every byte still arrives in order.
#[tokio::test]
async fn send_part_counts_partial_writes() {
    let (mut client, mut server) = pair(Family::V4).await.unwrap();
    SockRef::from(&client).set_send_buffer_size(4096).unwrap();
    let data: Vec<u8> = (0..1u32 << 20).map(|i| (i % 251) as u8).collect();
    let reader = tokio::spawn(async move {
        let mut received = Vec::new();
        server.read_to_end(&mut received).await.map(|_| received)
    });
    let sends = timeout(PEER_TIMEOUT, TokioSocket::new(&client).send_part(&data))
        .await
        .unwrap()
        .unwrap();
    assert!(
        sends > 1,
        "1 MiB through a 4 KiB send buffer took {sends} send()"
    );
    client.shutdown().await.unwrap();
    let received = timeout(PEER_TIMEOUT, reader)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(received == data, "received {} bytes", received.len());
}

// ---- oob through a small send buffer ----

/// What the plan's urgent byte is in these tests: no byte of [`counting`]
/// has this value.
const URGENT: u8 = 0xFF;

fn counting(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// Run one `SendOob` of all of `data` in a task, with the peer not reading.
/// The peer starts to read `patience` later, whether or not the plan is done
/// by then. Returns the report, whether the plan was done before the first
/// read, and everything the peer read after the first `skip` bytes.
async fn oob_read_late(
    client: TcpStream,
    mut server: TcpStream,
    data: &[u8],
    skip: usize,
) -> (ExecReport, bool, Vec<u8>) {
    let patience = Duration::from_millis(200);
    let p = plan(data.to_vec(), vec![Step::SendOob(0..data.len(), URGENT)]);
    let sender = tokio::spawn(async move {
        let result = execute(&TokioSocket::new(&client), &p, &ExecConfig::default()).await;
        (client, result)
    });
    tokio::time::sleep(patience).await;
    let done_unread = sender.is_finished();
    let reader = tokio::spawn(async move {
        let mut received = Vec::new();
        server.read_to_end(&mut received).await.map(|_| received)
    });
    let (mut client, result) = timeout(PEER_TIMEOUT, sender)
        .await
        .expect("the send did not finish")
        .unwrap();
    client.shutdown().await.unwrap();
    let mut received = timeout(PEER_TIMEOUT, reader)
        .await
        .expect("the peer did not receive everything in time")
        .unwrap()
        .unwrap();
    received.drain(..skip);
    (result.unwrap(), done_unread, received)
}

/// Where `got` first differs from `want`, for a failure message that does
/// not print the whole stream.
fn assert_stream(got: &[u8], want: &[u8]) {
    let first = want.iter().zip(got).position(|(a, b)| a != b);
    assert!(
        got == want,
        "got {} bytes, want {}; first difference at {first:?}; urgent byte in the stream at {:?}",
        got.len(),
        want.len(),
        got.iter().position(|&b| b == URGENT),
    );
}

/// A part the kernel does not take in one `send` keeps every byte: a
/// `send(MSG_OOB)` of which it took a prefix would mark a data byte as
/// urgent. The part fits in the peer's receive buffer: all of it is sent
/// before the peer reads.
#[tokio::test]
async fn a_long_oob_part_keeps_every_byte_if_the_peer_reads_later() {
    let (client, server) = pair(Family::V4).await.unwrap();
    SockRef::from(&client).set_send_buffer_size(4096).unwrap();
    let data = counting(64 * 1024);
    let (report, done_unread, received) = oob_read_late(client, server, &data, 0).await;
    assert!(report.sends[0] > 1, "one send() took it all: {report:?}");
    assert!(!report.boundaries_guaranteed);
    assert!(done_unread, "the part did not fit in the peer's buffer");
    assert_stream(&received, &data);
}

/// The send buffer is full, so the first `send(MSG_OOB)` takes nothing: the
/// executor waits for the peer to read and then sends the part whole.
#[tokio::test]
async fn an_oob_send_on_a_full_buffer_waits_and_goes_out_whole() {
    let (client, server) = pair(Family::V4).await.unwrap();
    SockRef::from(&client).set_send_buffer_size(4096).unwrap();
    // Filled past tokio, which then still believes the socket is writable:
    // the executor's send really goes to the kernel and gets nothing in.
    // Repeated until the socket stays full, as the peer's kernel takes a
    // while to stop acknowledging.
    let sock = SockRef::from(&client);
    let mut filled = 0;
    loop {
        let before = filled;
        loop {
            match sock.send(&[0x55; 4096]) {
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("fill: {e}"),
            }
        }
        if filled == before {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let data = counting(100);
    let (report, done_unread, received) = oob_read_late(client, server, &data, filled).await;
    assert!(!done_unread, "the full buffer took the part");
    assert_eq!(report.sends, [1]);
    assert_stream(&received, &data);
}

/// As the first test, but the part is larger than the peer's buffers, so the
/// peer reads while it is sent: up to a mark, had there been one.
#[tokio::test]
async fn a_long_oob_part_keeps_every_byte_if_the_peer_reads_meanwhile() {
    let (client, server) = pair(Family::V4).await.unwrap();
    SockRef::from(&client).set_send_buffer_size(4096).unwrap();
    let data = counting(256 * 1024);
    let (report, done_unread, received) = oob_read_late(client, server, &data, 0).await;
    assert!(!report.boundaries_guaranteed);
    assert!(!done_unread, "the part fitted in the peer's buffer");
    assert_stream(&received, &data);
}

// ---- plans ----

/// Split, disorder (TTL 1), oob and disoob deliver exactly `plan.data`, in
/// order (the peer's TCP removes the urgent byte), and
/// leave the TTL as it was. Loopback delivery is local, so nothing decrements
/// the TTL and the TTL-1 part arrives on the first transmission.
async fn check_plans(family: Family) {
    let data = payload();
    let plans = [
        (
            "split",
            vec![Step::Send(0..100), Step::WaitSent, Step::Send(100..300)],
        ),
        (
            "disorder",
            vec![
                Step::SetTtl(1),
                Step::Send(0..100),
                Step::WaitSent,
                Step::Restore,
                Step::Send(100..300),
            ],
        ),
        (
            "oob",
            vec![
                Step::SendOob(0..100, b'a'),
                Step::WaitSent,
                Step::Send(100..300),
            ],
        ),
        (
            "disoob+split",
            vec![
                Step::SetTtl(1),
                Step::SendOob(0..1, 0),
                Step::WaitSent,
                Step::Restore,
                Step::Send(1..150),
                Step::WaitSent,
                Step::Send(150..300),
            ],
        ),
        (
            "disorder+split",
            vec![
                Step::SetTtl(1),
                Step::Send(0..1),
                Step::WaitSent,
                Step::Restore,
                Step::Send(1..150),
                Step::WaitSent,
                Step::Send(150..300),
            ],
        ),
    ];
    for (name, steps) in plans {
        let Some((client, server)) = pair(family).await else {
            return;
        };
        let original = TokioSocket::new(&client).ttl().unwrap();
        let p = plan(data.clone(), steps);
        let parts = p.part_lengths();
        let (report, received, ttl_after) = run_plan(client, server, p).await;
        assert!(received == data, "{family:?} {name}: {received:?}");
        assert_eq!(ttl_after, original, "{family:?} {name}");
        assert_eq!(report.parts, parts, "{family:?} {name}");
        assert!(
            report.sends.iter().all(|&s| s == 1),
            "{family:?} {name}: {report:?}"
        );
        assert!(report.boundaries_guaranteed, "{family:?} {name}");
        assert_eq!(report.polls.len(), parts.len() - 1, "{family:?} {name}");
    }
}

#[tokio::test]
async fn plans_ipv4() {
    check_plans(Family::V4).await;
}

#[tokio::test]
async fn plans_ipv6() {
    check_plans(Family::V6).await;
}

#[tokio::test]
async fn plans_v4_mapped() {
    check_plans(Family::V4Mapped).await;
}

/// The urgent byte is on the wire right after its part: a peer with
/// `SO_OOBINLINE` reads it in the stream.
#[tokio::test]
async fn oob_byte_follows_its_part() {
    let (client, server) = pair(Family::V4).await.unwrap();
    SockRef::from(&server).set_out_of_band_inline(true).unwrap();
    let data = payload();
    let steps = vec![
        Step::SendOob(0..100, b'a'),
        Step::WaitSent,
        Step::Send(100..300),
    ];
    let (report, received, _) = run_plan(client, server, plan(data.clone(), steps)).await;
    let mut want = data[..100].to_vec();
    want.push(b'a');
    want.extend_from_slice(&data[100..]);
    assert!(received == want, "{received:?}");
    assert_eq!(report.parts, [100, 200]);
}

/// The low TTL really reaches the wire, and is gone again for the
/// retransmission. The server drops every segment with TTL < 2
/// (`IP_MINTTL`): `total_retrans >= 1` shows that the first part carried
/// TTL 1 and was lost, and the data only arrives if the kernel retransmitted
/// it with the restored TTL.
#[tokio::test]
async fn disorder_ttl_applies_to_the_first_part_only() {
    let (client, server) = pair(Family::V4).await.unwrap();
    SockRef::from(&server).set_min_ttl_v4(2).unwrap();
    let data = payload();
    let steps = vec![
        Step::SetTtl(1),
        Step::Send(0..100),
        Step::WaitSent,
        Step::Restore,
        Step::Send(100..300),
    ];
    let reader = tokio::spawn(async move {
        let mut server = server;
        let mut received = vec![0u8; 300];
        server.read_exact(&mut received).await.map(|_| received)
    });
    let report = execute(
        &TokioSocket::new(&client),
        &plan(data.clone(), steps),
        &ExecConfig::default(),
    )
    .await
    .unwrap();
    assert_eq!(report.parts, [100, 200]);
    let received = timeout(PEER_TIMEOUT, reader)
        .await
        .expect("data did not arrive: the TTL was not restored for the retransmission")
        .unwrap()
        .unwrap();
    assert!(received == data);
    let info = tcp_info(&client).unwrap();
    assert!(
        info.total_retrans >= 1,
        "the TTL-1 part was not dropped, so it did not carry TTL 1: {info:?}"
    );
}

/// A free UDP / TCP port on 127.0.0.1 that nothing listens on (bound, then
/// closed).
fn closed_port() -> u16 {
    let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    s.local_addr().unwrap().port()
}

#[tokio::test]
async fn syn_probe_reaches_a_listener_and_is_refused_by_a_closed_port() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let found = syn_probe(addr, 1, PEER_TIMEOUT).await.unwrap();
    assert!(matches!(found, SynProbe::Reached), "{found:?}");
    // The probe's connection was reset, not left open.
    let (mut accepted, _) = timeout(PEER_TIMEOUT, listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut buf = [0u8; 1];
    let read = timeout(PEER_TIMEOUT, accepted.read(&mut buf))
        .await
        .unwrap();
    assert!(
        read.as_ref()
            .is_err_and(|e| e.kind() == io::ErrorKind::ConnectionReset),
        "{read:?}"
    );

    let closed = SocketAddr::from(([127, 0, 0, 1], closed_port()));
    let found = syn_probe(closed, 1, PEER_TIMEOUT).await.unwrap();
    assert!(matches!(found, SynProbe::Refused), "{found:?}");
}

/// The error queue on a real kernel: loopback answers a datagram to a
/// closed port with an ICMP port unreachable from 127.0.0.1.
#[tokio::test]
async fn udp_probe_reads_a_port_unreachable_from_the_error_queue() {
    let closed = SocketAddr::from(([127, 0, 0, 1], closed_port()));
    let found = udp_probe(closed, 1, PEER_TIMEOUT).await.unwrap();
    let UdpProbe::PortUnreachable(e) = found else {
        panic!("{found:?}");
    };
    assert_eq!(e.origin, Origin::Icmp);
    assert_eq!((e.icmp_type, e.icmp_code), (3, 3));
    assert_eq!(e.errno, libc_econnrefused());
    assert_eq!(e.offender, Some(IpAddr::from([127, 0, 0, 1])));
}

/// ECONNREFUSED, without a libc dependency in the tests.
fn libc_econnrefused() -> u32 {
    io::Error::from(io::ErrorKind::ConnectionRefused)
        .raw_os_error()
        .map_or(111, |e| e as u32)
}

#[tokio::test]
async fn recv_err_on_an_empty_queue_is_none() {
    let (client, _server) = pair(Family::V4).await.unwrap();
    set_recv_err(&client, true).unwrap();
    assert_eq!(recv_err(SockRef::from(&client)).unwrap(), None);
    set_recv_err(&client, false).unwrap();
}

/// The IPv6 error queue (`IPV6_RECVERR`) on loopback: an ICMPv6 port
/// unreachable (1/4) from ::1. Skipped without IPv6.
#[tokio::test]
async fn udp_probe_over_ipv6() {
    let Ok(s) = std::net::UdpSocket::bind("[::1]:0") else {
        eprintln!("skipping: cannot bind ::1");
        return;
    };
    let closed = s.local_addr().unwrap();
    drop(s);
    let found = udp_probe(closed, 1, PEER_TIMEOUT).await.unwrap();
    let UdpProbe::PortUnreachable(e) = found else {
        panic!("{found:?}");
    };
    assert_eq!(e.origin, Origin::Icmp6);
    assert_eq!((e.icmp_type, e.icmp_code), (1, 4));
    assert_eq!(e.offender, Some(IpAddr::from(Ipv6Addr::LOCALHOST)));
}

/// The fake step on real sockets: the steps run, the TTL is back, and a
/// peer that reads after the plan is done gets the real bytes, whole and in
/// order. On loopback the fake segment is delivered too (a TTL does not
/// stop it there) and the peer reads from the very page the sender
/// rewrote: a peer that reads sooner gets the fake bytes. So this shows the
/// rewrite and the order of the steps, not what a box in between or a
/// server behind a router sees.
#[tokio::test]
async fn fake_step_delivers_the_real_bytes() {
    for family in [Family::V4, Family::V6, Family::V4Mapped] {
        let Some((client, mut server)) = pair(family).await else {
            continue;
        };
        fake_step(&client, &mut server).await;
    }
}

async fn fake_step(client: &TcpStream, server: &mut TcpStream) {
    let data = payload();
    let mut p = plan(
        data.clone(),
        vec![
            Step::SetTtl(8),
            Step::SendFake(0..100),
            Step::WaitSent,
            Step::Restore,
            Step::Send(100..300),
        ],
    );
    p.fake = vec![0xEE; 300];
    let before = raw_ttls(client);
    let report = execute(&TokioSocket::new(client), &p, &ExecConfig::default())
        .await
        .unwrap();
    assert_eq!(report.parts, [100, 200]);
    assert!(report.boundaries_guaranteed);
    assert_eq!(raw_ttls(client), before);
    let mut got = vec![0u8; 300];
    server.read_exact(&mut got).await.unwrap();
    assert_eq!(got, data);
}

/// The signed fake on real sockets: the peer's TCP drops the segment, so
/// here, unlike with a TTL, a peer that reads all the time gets only the
/// real bytes. Afterwards the socket is as before: its TTL is the same and
/// it takes what the (unsigned) peer sends.
#[tokio::test]
async fn a_signed_fake_never_reaches_the_reader() {
    for family in [Family::V4, Family::V6, Family::V4Mapped] {
        let Some((client, mut server)) = pair(family).await else {
            continue;
        };
        let data = payload();
        let mut p = plan(
            data.clone(),
            vec![
                Step::SetMd5Sig,
                Step::SendFake(0..100),
                Step::WaitSent,
                Step::Restore,
                Step::Send(100..300),
            ],
        );
        p.fake = vec![0xEE; 300];
        let before = raw_ttls(&client);
        // Reading before the first byte is sent.
        let reader = tokio::spawn(async move {
            let mut got = vec![0u8; 300];
            server.read_exact(&mut got).await.unwrap();
            server.write_all(b"back").await.unwrap();
            got
        });
        tokio::task::yield_now().await;
        let report = execute(&TokioSocket::new(&client), &p, &ExecConfig::default())
            .await
            .unwrap();
        assert_eq!(report.parts, [100, 200]);
        assert_eq!(raw_ttls(&client), before);
        let got = timeout(PEER_TIMEOUT, reader).await.unwrap().unwrap();
        assert_eq!(got, data, "{family:?}");
        // The first segment was lost on the peer, so it was sent again.
        assert!(tcp_info(&client).unwrap().total_retrans >= 1, "{family:?}");
        let mut client = client;
        let mut back = [0u8; 4];
        timeout(PEER_TIMEOUT, client.read_exact(&mut back))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&back, b"back", "{family:?}");
    }
}

/// The send memory of an idle socket is a small constant, far below a
/// buffer size: the value read is the memory in use, not a limit (the
/// kernel returns both in one array).
#[tokio::test]
async fn send_memory_of_an_idle_socket_is_small() {
    let (client, _server) = pair(Family::V4).await.unwrap();
    let idle = TokioSocket::new(&client).send_memory().unwrap();
    assert!(idle < 1024, "{idle}");
}
