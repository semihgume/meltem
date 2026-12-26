//! The UDP relay of a SOCKS5 client (UDP ASSOCIATE).
//!
//! One task serves one association from its request to its end: the client's
//! TCP connection, which holds it open, a socket on that connection's local
//! address for the client's datagrams, and one socket per address family
//! for the servers. Nothing leaves through a socket that a closed
//! association had.
//!
//! What may pass is narrow in both directions. From the client: only
//! datagrams of the address and port the first good one came from (every
//! program of this machine has the same address), each to a destination the
//! ACL allows, and never to one that TCP reaches through an upstream proxy:
//! it is dropped, not sent directly. To the client: only what comes from an
//! address it has sent to.
//!
//! A client that looked a name up itself sends to an address, and a profile
//! that matches names does not know it. For QUIC the relay therefore reads
//! the server name in the connection's first datagrams, where such a profile
//! could make a difference, and holds them until it has the name.
//!
//! A profile with `udp-fake` puts other datagrams in front of the first one
//! to a server ([`Association::send`]). Where those cannot go, the real one
//! does not either: it would show what they are there to hide.

use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use meltem_config::{Facts, Match, MatchProto};
use meltem_exec_socket::send_with_ttl;
use meltem_frontend::{Protocol, Target};
use meltem_proto::quic;
use meltem_proto::socks5::{Address, Reply, UDP_HEADER_MAX, encode_udp_header, parse_udp_header};
use serde::Serialize;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpStream, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until};
use tracing::debug;

use super::{
    Config, DatagramRule, Looked, Record, Shared, canonical, client_dropped, fail, look_up, value,
};
use crate::relay::Side;

/// The largest datagram, header of the relay included.
const DATAGRAM_MAX: usize = 65_535;
/// Datagrams taken from one socket before the others get their turn.
const BATCH: usize = 64;
/// Destinations, and addresses that may answer, remembered at once; the one
/// that would be forgotten first makes room.
const FLOWS_MAX: usize = 1024;
/// Names looked up at once.
const LOOKUPS_MAX: usize = 16;
/// Datagrams kept while their name is looked up, or is not complete yet: per
/// destination or QUIC connection, and their bytes together.
const WAITING_MAX: usize = 16;
const WAITING_BYTES_MAX: usize = 256 << 10;
/// How long the first part of a QUIC ClientHello waits for the rest. Clients
/// send both at once, and again after a second.
const NAME_WAIT: Duration = Duration::from_secs(5);
/// How long a refused destination, and a name without an address, are not
/// asked about again.
const REFUSED_FOR: Duration = Duration::from_secs(30);
const UNRESOLVED_FOR: Duration = Duration::from_secs(5);
/// A server not sent to for this long is a new flow to a DPI box that has
/// forgotten the old one, or behind a NAT that has, so `udp-fake` acts again.
/// The shortest such time that was measured is 30 s after the client's last
/// datagram, whatever the server sent; this is half of it. A fake too many
/// costs nothing.
const QUIET: Duration = Duration::from_secs(15);
/// Fake datagrams of one association: at most this many at once, and what
/// comes back per second. A client that writes to address after address must
/// not make a flood of them.
const FAKES_MAX: u32 = 128;
const FAKES_PER_SECOND: u32 = 16;

/// Why a datagram went no further.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Why {
    /// Not from the client this association belongs to.
    Source,
    /// Not a SOCKS5 UDP datagram, or one to port 0; or a QUIC Initial packet
    /// that cannot be read where the name in it matters.
    Malformed,
    /// A piece of a larger one (RFC 1928: a relay may drop those).
    Fragment,
    /// The ACL denies the destination.
    Acl,
    /// TCP to this destination goes through an upstream proxy.
    Upstream,
    /// The name has no address.
    Dns,
    /// It waited for its name (a lookup, the rest of a QUIC ClientHello) when
    /// there was no room for more or the association ended.
    Queue,
    /// The system did not send it (no route, too large, ...).
    Send,
    /// From an address the client has not sent to.
    Unasked,
    /// Fakes go before it, and there were too many of them in a short time.
    Fakes,
}

impl Why {
    fn name(self) -> &'static str {
        match self {
            Why::Source => "source",
            Why::Malformed => "malformed",
            Why::Fragment => "fragment",
            Why::Acl => "acl",
            Why::Upstream => "upstream",
            Why::Dns => "dns",
            Why::Queue => "queue",
            Why::Send => "send",
            Why::Unasked => "unasked",
            Why::Fakes => "fakes",
        }
    }
}

/// What an association relayed, in datagrams.
#[derive(Debug, Clone, Default, Serialize)]
pub(super) struct Counts {
    pub datagrams_up: u64,
    pub datagrams_down: u64,
    /// Destinations datagrams were sent to; one forgotten and used again
    /// counts again.
    pub destinations: u64,
    /// Sent by `udp-fake`; not in `datagrams_up`, nor their bytes anywhere.
    pub fakes: u64,
    /// By [`Why::name`].
    pub dropped: BTreeMap<&'static str, u64>,
}

impl Counts {
    fn drop(&mut self, why: Why) {
        self.drop_all(why, 1);
    }

    fn drop_all(&mut self, why: Why, n: usize) {
        *self.dropped.entry(why.name()).or_default() += n as u64;
    }
}

/// One of the process's open associations; no more on drop.
struct Slot<'a>(&'a AtomicUsize);

impl Slot<'_> {
    fn take(open: &AtomicUsize, max: usize) -> Option<Slot<'_>> {
        open.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
            (n < max).then_some(n + 1)
        })
        .ok()
        .map(|_| Slot(open))
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Where a client sends to, as it wrote it (names in lower case).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Dest {
    host: Host,
    port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Host {
    Ip(IpAddr),
    Name(String),
}

impl Dest {
    fn new(address: Address, port: u16) -> Dest {
        let host = match address {
            Address::V4(ip) => Host::Ip(ip.into()),
            Address::V6(ip) => Host::Ip(canonical(ip.into())),
            Address::Domain(name) => Host::Name(name.to_ascii_lowercase()),
        };
        Dest { host, port }
    }

    /// For the log at `debug`.
    fn shown(&self) -> String {
        match &self.host {
            Host::Ip(ip) => SocketAddr::new(*ip, self.port).to_string(),
            Host::Name(name) => value(&format!("{name}:{}", self.port)),
        }
    }
}

/// What was decided about a destination.
#[derive(Debug)]
enum Flow {
    /// Its name is being looked up; these payloads wait for that.
    Looking(Vec<Vec<u8>>),
    Open(SocketAddr),
    Refused(Why),
}

/// A QUIC connection to an address, by whether its server name belongs to a
/// tunnel.
enum Quic {
    /// The name is not complete yet; these datagrams wait for it.
    Reading(Box<quic::Reader>, Vec<Vec<u8>>),
    /// With the name, if it has one.
    Direct(Option<Arc<str>>),
    Tunnelled,
}

/// What becomes of a datagram to an address that may be sent to.
enum Judged {
    /// It goes out, after these that waited; the name of its connection, if
    /// known.
    Send(Vec<Vec<u8>>, Option<Arc<str>>),
    /// It waits for the rest of the name.
    Held,
    Dropped(Why),
}

/// Something remembered until an instant.
#[derive(Debug)]
struct Kept<T> {
    what: T,
    until: Instant,
}

/// Remember `what`; when the map is full, first forget what has ended, or
/// else what would end first. Returns what was forgotten.
fn keep<K: Hash + Eq + Clone, T>(
    map: &mut HashMap<K, Kept<T>>,
    key: K,
    what: T,
    until: Instant,
    now: Instant,
) -> Vec<T> {
    let mut gone = Vec::new();
    if map.len() >= FLOWS_MAX && !map.contains_key(&key) {
        let ended = map.extract_if(|_, k| k.until <= now);
        gone.extend(ended.map(|(_, k)| k.what));
        if map.len() >= FLOWS_MAX {
            let first = map
                .iter()
                .min_by_key(|(_, k)| k.until)
                .map(|(key, _)| key.clone());
            gone.extend(first.and_then(|k| map.remove(&k)).map(|k| k.what));
        }
    }
    map.insert(key, Kept { what, until });
    gone
}

/// The fake datagrams an association may still send.
struct Budget {
    left: u32,
    /// When `left` was last added to.
    at: Instant,
}

impl Budget {
    fn new(now: Instant) -> Budget {
        Budget {
            left: FAKES_MAX,
            at: now,
        }
    }

    /// Take `n`, all or none.
    fn take(&mut self, n: u32, now: Instant) -> bool {
        let seconds = now.duration_since(self.at).as_secs();
        self.at += Duration::from_secs(seconds);
        let back = u32::try_from(seconds)
            .unwrap_or(u32::MAX)
            .saturating_mul(FAKES_PER_SECOND);
        self.left = self.left.saturating_add(back).min(FAKES_MAX);
        let left = self.left.checked_sub(n);
        self.left = left.unwrap_or(self.left);
        left.is_some()
    }
}

struct Association<'a> {
    config: &'a Arc<Config>,
    shared: &'a Arc<Shared>,
    conn: u64,
    /// The client's side.
    inner: UdpSocket,
    client_ip: IpAddr,
    /// The port the client's datagrams come from: as it declared, else the
    /// first good datagram's.
    client_port: Option<u16>,
    /// The servers' side, each opened with the first datagram for it.
    v4: Option<UdpSocket>,
    v6: Option<UdpSocket>,
    flows: HashMap<Dest, Kept<Flow>>,
    /// The addresses that may answer, with the time of the last datagram to
    /// each from the socket now open.
    peers: HashMap<SocketAddr, Kept<Option<Instant>>>,
    fakes: Budget,
    lookups: JoinSet<(Dest, Looked)>,
    /// Whether the server name of a QUIC connection to an address can matter
    /// ([`names_matter`]).
    names_matter: bool,
    /// By address and the connection ID the client chose.
    quic: HashMap<(SocketAddr, Vec<u8>), Kept<Quic>>,
    /// Bytes in the [`Flow::Looking`] and [`Quic::Reading`] datagrams.
    waiting: usize,
    counts: Counts,
    up: u64,
    down: u64,
}

/// What the association waits for.
enum Event {
    /// Bytes on the client's TCP connection (none: it closed).
    Control(io::Result<usize>),
    Client(io::Result<()>),
    V4(io::Result<()>),
    V6(io::Result<()>),
    Looked(Result<(Dest, Looked), tokio::task::JoinError>),
    Timer,
}

/// Serve a client's UDP ASSOCIATE request, until its TCP connection closes
/// or nothing was relayed for `udp.idle_timeout`. `declared` is where the
/// client says its datagrams will come from.
pub(super) async fn associate(
    client: &mut TcpStream,
    declared: &Target,
    config: &Arc<Config>,
    shared: &Arc<Shared>,
    rec: &mut Record,
) -> Result<()> {
    rec.udp = Some(Counts::default());
    let max = config.udp.max_associations;
    let Some(_slot) = Slot::take(&shared.process.udp_open, max) else {
        fail(client, Protocol::Socks5, Reply::GeneralFailure).await;
        bail!("refused: {max} UDP relays already open (udp.max_associations)");
    };
    let (inner, client_ip) = match open_inner(client).await {
        Ok(x) => x,
        Err(e) => {
            fail(client, Protocol::Socks5, Reply::GeneralFailure).await;
            return Err(anyhow::Error::new(e).context("udp: no socket for the client"));
        }
    };
    let bound = inner.local_addr().context("udp")?;
    meltem_frontend::reply(client, Protocol::Socks5, Reply::Succeeded, bound)
        .await
        .context("reply")?;
    let mut a = Association::new(config, shared, inner, client_ip);
    a.conn = rec.conn;
    a.client_port = declared_port(declared, client_ip);
    let end = a.run(client, rec).await;
    a.count_the_waiting();
    rec.up = a.up;
    rec.down = a.down;
    rec.udp = Some(a.counts);
    end
}

/// The socket the client sends to, on the address it reached the proxy at
/// (loopback), and the client's address.
async fn open_inner(client: &TcpStream) -> io::Result<(UdpSocket, IpAddr)> {
    let inner = UdpSocket::bind((client.local_addr()?.ip(), 0)).await?;
    Ok((inner, canonical(client.peer_addr()?.ip())))
}

/// The source port the client declared. All zeros mean that it does not
/// know; another machine's address is not a source at all (some clients
/// write their destination there), so its port says nothing.
fn declared_port(declared: &Target, client_ip: IpAddr) -> Option<u16> {
    let ip = match declared.address {
        Address::V4(ip) => IpAddr::V4(ip),
        Address::V6(ip) => canonical(IpAddr::V6(ip)),
        Address::Domain(_) => return None,
    };
    (declared.port != 0 && (ip.is_unspecified() || ip == client_ip)).then_some(declared.port)
}

/// Whether a tunnel or a `udp-fake` may take a connection by its name alone:
/// one that the client addressed by IP address is then looked at more
/// closely.
fn names_matter(config: &Config) -> bool {
    let by_name = |m: &Match| m.hosts.is_some() || m.name_regex.is_some();
    let tunnel = config.routes.iter().any(|r| {
        // The tunnel records of `on_unsolvable` are by name too.
        (by_name(&r.matcher) && !r.upstream.is_empty()) || !r.on_unsolvable.is_empty()
    });
    tunnel || config.datagrams.iter().any(|r| by_name(&r.matcher))
}

/// Wait until `socket` has a datagram; forever if there is no socket.
async fn readable(socket: Option<&UdpSocket>) -> io::Result<()> {
    match socket {
        Some(s) => s.readable().await,
        None => std::future::pending().await,
    }
}

impl<'a> Association<'a> {
    fn new(
        config: &'a Arc<Config>,
        shared: &'a Arc<Shared>,
        inner: UdpSocket,
        client_ip: IpAddr,
    ) -> Association<'a> {
        Association {
            config,
            shared,
            conn: 0,
            inner,
            client_ip,
            client_port: None,
            v4: None,
            v6: None,
            flows: HashMap::new(),
            peers: HashMap::new(),
            fakes: Budget::new(Instant::now()),
            lookups: JoinSet::new(),
            names_matter: names_matter(config),
            quic: HashMap::new(),
            waiting: 0,
            counts: Counts::default(),
            up: 0,
            down: 0,
        }
    }

    async fn run(&mut self, client: &mut TcpStream, rec: &mut Record) -> Result<()> {
        let idle = self.config.udp.idle_timeout;
        // Room for the header in front of what a server sends.
        let mut buf = vec![0u8; UDP_HEADER_MAX + DATAGRAM_MAX];
        let mut control = [0u8; 256];
        let mut last = Instant::now();
        let timer = sleep_until(last + idle);
        tokio::pin!(timer);
        loop {
            let event = tokio::select! {
                r = client.read(&mut control) => Event::Control(r),
                r = self.inner.readable() => Event::Client(r),
                r = readable(self.v4.as_ref()) => Event::V4(r),
                r = readable(self.v6.as_ref()) => Event::V6(r),
                Some(r) = self.lookups.join_next(), if !self.lookups.is_empty() => Event::Looked(r),
                () = &mut timer => Event::Timer,
            };
            let relayed = match event {
                Event::Control(Ok(0)) => return Ok(()),
                // The protocol has nothing more to say there.
                Event::Control(Ok(_)) => false,
                Event::Control(Err(e)) => {
                    rec.side = Some(Side::Client);
                    if client_dropped(e.kind()) {
                        return Ok(());
                    }
                    return Err(anyhow::Error::new(e).context("relay"));
                }
                Event::Client(r) => {
                    r.context("udp: the client's socket")?;
                    self.take_from_client(&mut buf).await?
                }
                Event::V4(r) => self.take_from_servers(r, false, &mut buf).await,
                Event::V6(r) => self.take_from_servers(r, true, &mut buf).await,
                Event::Looked(Ok((dest, looked))) => {
                    self.looked(dest, looked).await;
                    true
                }
                // Nobody cancels a lookup, and one that panicked is a bug: its
                // name stays without an address in this association.
                Event::Looked(Err(_)) => false,
                Event::Timer => {
                    if last.elapsed() >= idle {
                        bail!("relay: idle for {} s", idle.as_secs());
                    }
                    timer.as_mut().reset(last + idle);
                    false
                }
            };
            if relayed {
                last = Instant::now();
            }
        }
    }

    /// Take what the client sent; `true` if any of it was for a server.
    async fn take_from_client(&mut self, buf: &mut [u8]) -> Result<bool> {
        let mut relayed = false;
        for _ in 0..BATCH {
            let (n, from) = match self.inner.try_recv_from(buf) {
                Ok(x) => x,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(anyhow::Error::new(e).context("udp: the client's socket")),
            };
            match self.datagram(from, &buf[..n]).await {
                Ok(()) => relayed = true,
                Err(why) => self.counts.drop(why),
            }
        }
        Ok(relayed)
    }

    /// One datagram that reached the client's socket.
    async fn datagram(&mut self, from: SocketAddr, datagram: &[u8]) -> Result<(), Why> {
        if canonical(from.ip()) != self.client_ip
            || self.client_port.is_some_and(|port| port != from.port())
        {
            return Err(Why::Source);
        }
        let header = parse_udp_header(datagram).map_err(|_| Why::Malformed)?;
        if header.frag != 0 {
            return Err(Why::Fragment);
        }
        if header.port == 0 {
            return Err(Why::Malformed);
        }
        self.client_port = Some(from.port());
        let payload = datagram.get(header.len..).unwrap_or_default();
        self.to(Dest::new(header.address, header.port), payload)
            .await
    }

    /// Send a payload to `dest`, or keep it until its name is looked up.
    async fn to(&mut self, dest: Dest, payload: &[u8]) -> Result<(), Why> {
        let now = Instant::now();
        let idle = self.config.udp.idle_timeout;
        self.forget_late_names(now);
        let room = self.waiting + payload.len() <= WAITING_BYTES_MAX;
        match self.flows.get_mut(&dest) {
            Some(Kept {
                what: Flow::Looking(waiting),
                ..
            }) => {
                if !room || waiting.len() >= WAITING_MAX {
                    return Err(Why::Queue);
                }
                self.waiting += payload.len();
                waiting.push(payload.to_vec());
                return Ok(());
            }
            Some(Kept { what, until }) if *until > now => match what {
                Flow::Open(addr) => {
                    *until = now + idle;
                    let addr = *addr;
                    // TCP may have been handed over since it was opened.
                    let (name, ip) = match &dest.host {
                        Host::Ip(ip) => (None, Some(*ip)),
                        Host::Name(name) => (Some(name.as_str()), None),
                    };
                    if self.handed_over(name, ip, dest.port) {
                        self.refuse(dest, Why::Upstream, now + REFUSED_FOR);
                        return Err(Why::Upstream);
                    }
                    return match &dest.host {
                        Host::Ip(_) => self.judged(dest, addr, payload, now).await,
                        Host::Name(name) => self.send(addr, payload, Some(name)).await,
                    };
                }
                Flow::Refused(why) => return Err(*why),
                Flow::Looking(_) => {}
            },
            _ => {}
        }
        // New, or not used for so long that it is decided again.
        match &dest.host {
            Host::Ip(ip) => {
                let addr = SocketAddr::new(*ip, dest.port);
                match self.refusal(None, *ip, dest.port) {
                    None => self.judged(dest, addr, payload, now).await,
                    Some(why) => {
                        self.refuse(dest, why, now + REFUSED_FOR);
                        Err(why)
                    }
                }
            }
            Host::Name(name) => {
                // Before the name is asked for anywhere.
                if self.tunnelled(Some(name), None, dest.port) {
                    self.refuse(dest, Why::Upstream, now + REFUSED_FOR);
                    return Err(Why::Upstream);
                }
                if !room || self.lookups.len() >= LOOKUPS_MAX {
                    return Err(Why::Queue);
                }
                let (config, shared) = (Arc::clone(self.config), Arc::clone(self.shared));
                let (conn, asked, name) = (self.conn, dest.clone(), name.clone());
                self.lookups.spawn(async move {
                    let looked = look_up(&name, asked.port, &config, &shared, conn).await;
                    (asked, looked)
                });
                self.waiting += payload.len();
                self.remember(dest, Flow::Looking(vec![payload.to_vec()]), now + idle);
                Ok(())
            }
        }
    }

    /// Send a payload to `addr`, which the client named by address, unless it
    /// belongs to a QUIC connection whose name is a tunnel's.
    async fn judged(
        &mut self,
        dest: Dest,
        addr: SocketAddr,
        payload: &[u8],
        now: Instant,
    ) -> Result<(), Why> {
        let (earlier, name) = match self.judge(addr, payload, now) {
            Judged::Send(earlier, name) => (earlier, name),
            Judged::Held => return Ok(()),
            Judged::Dropped(why) => return Err(why),
        };
        let open = self.flows.get(&dest).is_some_and(|f| f.until > now);
        if !open {
            self.open(dest, addr, now);
        }
        for datagram in earlier {
            if let Err(why) = self.send(addr, &datagram, name.as_deref()).await {
                self.counts.drop(why);
            }
        }
        self.send(addr, payload, name.as_deref()).await
    }

    /// The decision about a QUIC connection is made once, from its
    /// ClientHello. Where there is no name to read (none in the ClientHello,
    /// another version, not QUIC), nothing tells that it is a tunnel's, and
    /// it goes out, as every datagram does without such profiles. What cannot
    /// be read decides nothing: a server could not read it either.
    fn judge(&mut self, addr: SocketAddr, payload: &[u8], now: Instant) -> Judged {
        let unnamed = Judged::Send(Vec::new(), None);
        if !self.names_matter {
            return unnamed;
        }
        let Some((id, initial)) = quic::connection(payload) else {
            return unnamed;
        };
        let until = now + self.config.udp.idle_timeout;
        let key = (addr, id.to_vec());
        let known = self.quic.remove(&key);
        let (mut reader, mut held, fresh) = match known.map(|k| k.what) {
            // As in `to`: handed over since, perhaps.
            Some(Quic::Direct(Some(name))) if self.handed_over(Some(&name), None, addr.port()) => {
                self.remember_quic(key, Quic::Tunnelled, until);
                return Judged::Dropped(Why::Upstream);
            }
            Some(Quic::Direct(name)) => {
                self.remember_quic(key, Quic::Direct(name.clone()), until);
                return Judged::Send(Vec::new(), name);
            }
            Some(Quic::Tunnelled) => {
                self.remember_quic(key, Quic::Tunnelled, until);
                return Judged::Dropped(Why::Upstream);
            }
            Some(Quic::Reading(reader, held)) => (reader, held, false),
            // The rest of a connection under the server's ID.
            None if !initial => return unnamed,
            None => (Box::default(), Vec::new(), true),
        };
        let name: Option<Arc<str>> = match reader.read(payload) {
            Ok(None) => {
                let size = payload.len();
                let room = held.len() < WAITING_MAX && self.waiting + size <= WAITING_BYTES_MAX;
                if room {
                    self.waiting += size;
                    held.push(payload.to_vec());
                }
                self.remember_quic(key, Quic::Reading(reader, held), now + NAME_WAIT);
                return if room {
                    Judged::Held
                } else {
                    Judged::Dropped(Why::Queue)
                };
            }
            Ok(Some(hello)) => hello
                .sni
                .map(|sni| Arc::from(String::from_utf8_lossy(&sni.name).to_ascii_lowercase())),
            // Not the client's own ID: one of its later Initial packets.
            Err(quic::Error::Undecryptable) if fresh => return unnamed,
            Err(_) => {
                if !fresh {
                    self.remember_quic(key, Quic::Reading(reader, held), now + NAME_WAIT);
                }
                return Judged::Dropped(Why::Malformed);
            }
        };
        self.waiting -= held.iter().map(Vec::len).sum::<usize>();
        let tunnelled = name
            .as_deref()
            .is_some_and(|n| self.tunnelled(Some(n), Some(canonical(addr.ip())), addr.port()));
        if tunnelled {
            debug!(
                conn = self.conn, %addr, name = %value(name.as_deref().unwrap_or_default()),
                "udp: a QUIC connection of an upstream's name"
            );
            self.counts.drop_all(Why::Upstream, held.len());
            self.remember_quic(key, Quic::Tunnelled, until);
            return Judged::Dropped(Why::Upstream);
        }
        self.remember_quic(key, Quic::Direct(name.clone()), until);
        Judged::Send(held, name)
    }

    fn remember_quic(&mut self, key: (SocketAddr, Vec<u8>), what: Quic, until: Instant) {
        for gone in keep(&mut self.quic, key, what, until, Instant::now()) {
            if let Quic::Reading(_, held) = gone {
                self.lost(&held);
            }
        }
    }

    /// Give up on ClientHellos whose rest did not come.
    fn forget_late_names(&mut self, now: Instant) {
        if self.waiting == 0 {
            return;
        }
        let late = self
            .quic
            .extract_if(|_, k| k.until <= now && matches!(k.what, Quic::Reading(..)));
        let late: Vec<Quic> = late.map(|(_, k)| k.what).collect();
        for quic in late {
            if let Quic::Reading(_, held) = quic {
                self.lost(&held);
            }
        }
    }

    /// These waited for nothing.
    fn lost(&mut self, held: &[Vec<u8>]) {
        self.waiting -= held.iter().map(Vec::len).sum::<usize>();
        self.counts.drop_all(Why::Queue, held.len());
    }

    /// The association ends: what still waits goes nowhere.
    fn count_the_waiting(&mut self) {
        let flows = std::mem::take(&mut self.flows);
        for (_, flow) in flows {
            if let Flow::Looking(held) = flow.what {
                self.lost(&held);
            }
        }
        for (_, quic) in std::mem::take(&mut self.quic) {
            if let Quic::Reading(_, held) = quic.what {
                self.lost(&held);
            }
        }
    }

    /// A lookup ended: the datagrams that waited for it go out, or not.
    async fn looked(&mut self, dest: Dest, looked: Looked) {
        if let Some(dns) = &looked.dns {
            self.shared.process.stats().name(dns);
        }
        let now = Instant::now();
        let waiting = match self.flows.remove(&dest) {
            Some(Kept {
                what: Flow::Looking(waiting),
                ..
            }) => waiting,
            // Forgotten since (and asked for again, perhaps).
            Some(other) => {
                self.flows.insert(dest, other);
                return;
            }
            None => return,
        };
        self.waiting -= waiting.iter().map(Vec::len).sum::<usize>();
        let Host::Name(name) = &dest.host else { return };
        // There is no handshake to tell whether an address answers, so the
        // families cannot race as they do for TCP: IPv4 first, the one
        // that is there almost everywhere.
        let (why, again) = match looked.ips {
            Err(_) => (Some(Why::Dns), UNRESOLVED_FOR),
            Ok(ips) => {
                let mut ips: Vec<IpAddr> = ips.into_iter().map(canonical).collect();
                ips.sort_by_key(IpAddr::is_ipv6);
                let allowed = ips.iter().find(|ip| self.config.acl.check(**ip).is_ok());
                match allowed {
                    None => (Some(Why::Acl), REFUSED_FOR),
                    Some(ip) => match self.refusal(Some(name), *ip, dest.port) {
                        Some(why) => (Some(why), REFUSED_FOR),
                        None => {
                            let addr = SocketAddr::new(*ip, dest.port);
                            let name = name.clone();
                            self.open(dest, addr, now);
                            for payload in waiting {
                                if let Err(why) = self.send(addr, &payload, Some(&name)).await {
                                    self.counts.drop(why);
                                }
                            }
                            return;
                        }
                    },
                }
            }
        };
        if let Some(why) = why {
            self.counts.drop_all(why, waiting.len());
            self.refuse(dest, why, now + again);
        }
    }

    /// Why nothing may go to `ip` (the address of `name`), if so.
    fn refusal(&self, name: Option<&str>, ip: IpAddr, port: u16) -> Option<Why> {
        if self.tunnelled(name, Some(ip), port) {
            return Some(Why::Upstream);
        }
        self.config.acl.check(ip).is_err().then_some(Why::Acl)
    }

    /// Whether a TCP connection to this destination would go through an
    /// upstream proxy: its profile says so, or a tunnel record of the
    /// engine. The relay has no way through one, and must not go around it.
    fn tunnelled(&self, name: Option<&str>, ip: Option<IpAddr>, port: u16) -> bool {
        let facts = Facts {
            port,
            name,
            ip,
            proto: None,
        };
        let by_profile = self
            .config
            .route_for(&facts)
            .is_some_and(|r| !r.upstream.is_empty());
        by_profile || self.handed_over(name, ip, port)
    }

    /// Whether a tunnel record of the engine sends this destination's TCP
    /// connections through an upstream. Asked for every datagram: a record
    /// can be written while datagrams go out directly, and the profiles
    /// cannot change under an association.
    fn handed_over(&self, name: Option<&str>, ip: Option<IpAddr>, port: u16) -> bool {
        let host = name.map_or_else(
            || ip.map(|ip| ip.to_string()).unwrap_or_default(),
            str::to_owned,
        );
        self.shared
            .handoffs()
            .get(&host, port, Instant::now().into_std())
            .is_some_and(|r| self.config.on_unsolvable(&r.profile).is_some())
    }

    fn open(&mut self, dest: Dest, addr: SocketAddr, now: Instant) {
        debug!(conn = self.conn, dest = %dest.shown(), %addr, "udp: new destination");
        self.counts.destinations += 1;
        self.remember(dest, Flow::Open(addr), now + self.config.udp.idle_timeout);
    }

    fn refuse(&mut self, dest: Dest, why: Why, until: Instant) {
        debug!(conn = self.conn, dest = %dest.shown(), why = why.name(), "udp: destination refused");
        self.remember(dest, Flow::Refused(why), until);
    }

    fn remember(&mut self, dest: Dest, flow: Flow, until: Instant) {
        for gone in keep(&mut self.flows, dest, flow, until, Instant::now()) {
            if let Flow::Looking(held) = gone {
                self.lost(&held);
            }
        }
    }

    /// The profile that puts fakes before a datagram to `addr`, if any.
    /// `name` is the server's, as far as it is known.
    fn fake_for(
        &self,
        addr: SocketAddr,
        payload: &[u8],
        name: Option<&str>,
    ) -> Option<&'a DatagramRule> {
        let config: &'a Config = self.config;
        if config.datagrams.is_empty() {
            return None;
        }
        let quic = quic::connection(payload).is_some();
        let facts = Facts {
            port: addr.port(),
            name,
            ip: Some(canonical(addr.ip())),
            proto: Some(if quic {
                MatchProto::Quic
            } else {
                MatchProto::Udp
            }),
        };
        config.datagrams.iter().find(|r| r.matcher.accepts(&facts))
    }

    /// Send to a server; its address may answer from now on. The first
    /// datagram there, also after a pause, goes behind the fakes of its
    /// profile, or not at all.
    async fn send(
        &mut self,
        addr: SocketAddr,
        payload: &[u8],
        name: Option<&str>,
    ) -> Result<(), Why> {
        let now = Instant::now();
        let until = now + self.config.udp.idle_timeout;
        let last = self.peers.get(&addr).and_then(|p| p.what);
        let rule = match last {
            Some(at) if now.duration_since(at) < QUIET => None,
            _ => self.fake_for(addr, payload, name),
        };
        if let Some(rule) = rule {
            if !self.fakes.take(rule.fake.count.into(), now) {
                debug!(conn = self.conn, %addr, "udp: not sent: too many fakes");
                return Err(Why::Fakes);
            }
            debug!(
                conn = self.conn, %addr, profile = rule.profile.as_deref().unwrap_or("-"),
                count = rule.fake.count, ttl = rule.fake.ttl, "udp: fakes first"
            );
        }
        keep(&mut self.peers, addr, last, until, now);
        let (socket, any): (_, IpAddr) = match addr {
            SocketAddr::V4(_) => (&mut self.v4, Ipv4Addr::UNSPECIFIED.into()),
            SocketAddr::V6(_) => (&mut self.v6, Ipv6Addr::UNSPECIFIED.into()),
        };
        let fakes = &mut self.counts.fakes;
        let sent = async {
            let socket = match socket {
                Some(s) => s,
                None => socket.insert(UdpSocket::bind((any, 0)).await?),
            };
            if let Some(DatagramRule { fake, .. }) = rule {
                for _ in 0..fake.count {
                    send_with_ttl(socket, fake.payload.bytes(), addr, fake.ttl).await?;
                    *fakes += 1;
                }
            }
            socket.send_to(payload, addr).await
        };
        match sent.await {
            Ok(_) => {
                if let Some(peer) = self.peers.get_mut(&addr) {
                    peer.what = Some(now);
                }
                self.counts.datagrams_up += 1;
                self.up += payload.len() as u64;
                Ok(())
            }
            Err(e) => {
                debug!(conn = self.conn, %addr, error = %e, "udp: not sent");
                Err(Why::Send)
            }
        }
    }

    /// Take what servers sent to the socket of one family; `true` if any of
    /// it went to the client.
    async fn take_from_servers(&mut self, ready: io::Result<()>, v6: bool, buf: &mut [u8]) -> bool {
        let mut relayed = false;
        for _ in 0..BATCH {
            let socket = if v6 { &self.v6 } else { &self.v4 };
            let Some(socket) = socket else { break };
            let received = match &ready {
                Ok(()) => socket.try_recv_from(&mut buf[UDP_HEADER_MAX..]),
                Err(e) => Err(e.kind().into()),
            };
            let (n, from) = match received {
                Ok(x) => x,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => {
                    // The next datagram opens another.
                    debug!(conn = self.conn, error = %e, "udp: a servers' socket failed");
                    *(if v6 { &mut self.v6 } else { &mut self.v4 }) = None;
                    // From another port, every flow is a new one.
                    for (addr, peer) in &mut self.peers {
                        if addr.is_ipv6() == v6 {
                            peer.what = None;
                        }
                    }
                    break;
                }
            };
            match self.answer(from, n, buf).await {
                Ok(()) => relayed = true,
                Err(why) => self.counts.drop(why),
            }
        }
        relayed
    }

    /// Hand a server's datagram, `n` bytes behind the header's room in
    /// `buf`, to the client.
    async fn answer(&mut self, from: SocketAddr, n: usize, buf: &mut [u8]) -> Result<(), Why> {
        let from = SocketAddr::new(canonical(from.ip()), from.port());
        let now = Instant::now();
        let peer = self.peers.get_mut(&from).filter(|p| p.until > now);
        let (Some(peer), Some(port)) = (peer, self.client_port) else {
            return Err(Why::Unasked);
        };
        peer.until = now + self.config.udp.idle_timeout;
        let header = encode_udp_header(from);
        let start = UDP_HEADER_MAX - header.len();
        buf[start..UDP_HEADER_MAX].copy_from_slice(&header);
        let datagram = &buf[start..UDP_HEADER_MAX + n];
        match self.inner.send_to(datagram, (self.client_ip, port)).await {
            Ok(_) => {
                self.counts.datagrams_down += 1;
                self.down += n as u64;
                Ok(())
            }
            Err(_) => Err(Why::Send),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::live::{Current, Process};
    use super::*;
    use meltem_engine::{Cache, Handoffs};

    fn target(address: &str, port: u16) -> Target {
        let address = match address.parse() {
            Ok(IpAddr::V4(ip)) => Address::V4(ip),
            Ok(IpAddr::V6(ip)) => Address::V6(ip),
            Err(_) => Address::Domain(address.to_owned()),
        };
        Target { address, port }
    }

    #[test]
    fn only_a_source_of_the_client_declares_a_port() {
        let client = IpAddr::from(Ipv4Addr::LOCALHOST);
        for (address, port, want) in [
            ("0.0.0.0", 0, None),
            ("0.0.0.0", 5000, Some(5000)),
            ("::", 5000, Some(5000)),
            ("127.0.0.1", 5000, Some(5000)),
            ("::ffff:127.0.0.1", 5000, Some(5000)),
            ("127.0.0.1", 0, None),
            // The destination, not the source.
            ("192.0.2.1", 443, None),
            ("site.example", 443, None),
        ] {
            assert_eq!(
                declared_port(&target(address, port), client),
                want,
                "{address}:{port}"
            );
        }
    }

    #[test]
    fn associations_are_counted_and_released() {
        let open = AtomicUsize::new(0);
        let one = Slot::take(&open, 2).unwrap();
        let two = Slot::take(&open, 2).unwrap();
        assert!(Slot::take(&open, 2).is_none());
        drop(one);
        let three = Slot::take(&open, 2);
        assert!(three.is_some());
        drop((two, three));
        assert_eq!(open.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_full_map_forgets_what_ended_or_would_end_first() {
        let now = Instant::now();
        let at = |s: u64| now + Duration::from_secs(s);
        let mut map = HashMap::new();
        for i in 0..FLOWS_MAX as u64 {
            assert!(keep(&mut map, i, i, at(100 + i), now).is_empty());
        }
        // One that is there needs no room.
        assert!(keep(&mut map, 0, 0, at(5000), now).is_empty());
        assert_eq!(map.len(), FLOWS_MAX);
        // 1 would end first.
        assert_eq!(keep(&mut map, 9999, 9999, at(5000), now), [1]);
        assert_eq!(map.len(), FLOWS_MAX);
        // At 110 s, 2 to 10 have ended: they make room by themselves.
        let mut gone = keep(&mut map, 10_000, 0, at(5000), at(110));
        gone.sort_unstable();
        assert_eq!(gone, (2..=10).collect::<Vec<_>>());
        assert_eq!(map.len(), FLOWS_MAX - 9 + 1);
        assert!(!map.contains_key(&10) && map.contains_key(&11));
    }

    /// A client's TCP connection, both ends, and the state of a proxy.
    async fn asked() -> (TcpStream, TcpStream, Arc<Config>, Arc<Shared>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (served, _) = listener.accept().await.unwrap();
        let config = super::super::tests::config(Vec::new());
        let process = Arc::new(Process::new(&config, None));
        let cache = Cache::new(10, config.engine.ttls);
        let handoffs = Handoffs::new(config.engine.ttl_tunnel, 10);
        let current = Current::new(config, process, cache, handoffs).unwrap();
        (client, served, current.config, current.shared)
    }

    #[tokio::test(start_paused = true)]
    async fn an_association_without_datagrams_ends_after_the_idle_timeout() {
        let (_client, mut served, config, shared) = asked().await;
        let began = Instant::now();
        let mut rec = Record::default();
        let end = associate(
            &mut served,
            &target("0.0.0.0", 0),
            &config,
            &shared,
            &mut rec,
        )
        .await;
        assert_eq!(end.unwrap_err().to_string(), "relay: idle for 300 s");
        assert_eq!(began.elapsed().as_secs(), 300);
        assert_eq!(shared.process.udp_open.load(Ordering::Relaxed), 0);
    }

    /// The first of the two datagrams of a ClientHello.
    const HALF: &[u8] =
        include_bytes!("../../../meltem-proto/testdata/quic/curl-8.24-ngtcp2-0.bin");
    /// The other one.
    const REST: &[u8] =
        include_bytes!("../../../meltem-proto/testdata/quic/curl-8.24-ngtcp2-1.bin");

    #[tokio::test(start_paused = true)]
    async fn half_a_name_waits_for_a_few_seconds() {
        let (_client, _served, config, shared) = asked().await;
        let inner = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut a = Association::new(&config, &shared, inner, Ipv4Addr::LOCALHOST.into());
        a.names_matter = true;
        let addr = SocketAddr::from(([192, 0, 2, 1], 443));
        let judged = a.judge(addr, HALF, Instant::now());
        assert!(matches!(judged, Judged::Held));
        assert_eq!(a.waiting, HALF.len());

        tokio::time::advance(NAME_WAIT - Duration::from_millis(1)).await;
        a.forget_late_names(Instant::now());
        assert_eq!(a.waiting, HALF.len());
        tokio::time::advance(Duration::from_millis(1)).await;
        // Any datagram does it, wherever it goes.
        let _ = a
            .to(Dest::new(Address::V4([10, 0, 0, 1].into()), 9), b"x")
            .await;
        assert_eq!((a.waiting, a.quic.len()), (0, 0));
        assert_eq!(a.counts.dropped.get("queue"), Some(&1));
    }

    #[tokio::test(start_paused = true)]
    async fn a_destination_used_again_is_remembered_again() {
        let (_client, _served, mut config, shared) = asked().await;
        let acl = meltem_frontend::acl::DestAcl::new(true, vec!["127.0.0.1".parse().unwrap()]);
        Arc::get_mut(&mut config).unwrap().acl = acl;
        let inner = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let mut a = Association::new(&config, &shared, inner, Ipv4Addr::LOCALHOST.into());
        let dest = Dest::new(Address::V4(Ipv4Addr::LOCALHOST), port);
        a.to(dest.clone(), b"x").await.unwrap();
        a.to(dest.clone(), b"x").await.unwrap();
        assert_eq!(a.counts.destinations, 1);
        tokio::time::advance(config.udp.idle_timeout).await;
        a.to(dest.clone(), b"x").await.unwrap();
        a.to(dest.clone(), b"x").await.unwrap();
        assert_eq!(a.counts.destinations, 2);
        assert!(a.flows[&dest].until > Instant::now());
    }

    /// An association with a `udp-fake` for what `matcher` takes, and a
    /// server on loopback.
    async fn with_fakes(
        matcher: Match,
        fake: &str,
    ) -> (Arc<Config>, Arc<Shared>, std::net::UdpSocket, SocketAddr) {
        let (_client, _served, mut config, shared) = asked().await;
        let ops = meltem_strategy::parse_short(fake).unwrap();
        let [meltem_strategy::Op::UdpFake(fake)] = &ops[..] else {
            panic!("{ops:?}");
        };
        Arc::get_mut(&mut config)
            .unwrap()
            .datagrams
            .push(DatagramRule {
                matcher,
                profile: None,
                fake: fake.clone(),
            });
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_nonblocking(true).unwrap();
        let addr = server.local_addr().unwrap();
        (config, shared, server, addr)
    }

    async fn association<'a>(config: &'a Arc<Config>, shared: &'a Arc<Shared>) -> Association<'a> {
        let inner = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        Association::new(config, shared, inner, Ipv4Addr::LOCALHOST.into())
    }

    /// What has reached `server`; loopback delivers before a send returns.
    fn arrived(server: &std::net::UdpSocket) -> Vec<Vec<u8>> {
        let mut buf = [0; 2000];
        std::iter::from_fn(|| server.recv(&mut buf).ok().map(|n| buf[..n].to_vec())).collect()
    }

    const FAKE: [u8; 64] = [0; 64];

    #[tokio::test(start_paused = true)]
    async fn fakes_go_first_and_again_after_a_pause() {
        let (config, shared, server, addr) = with_fakes(Match::default(), "udp-fake;count=2").await;
        let mut a = association(&config, &shared).await;
        a.send(addr, b"one", None).await.unwrap();
        a.send(addr, b"two", None).await.unwrap();
        assert_eq!(arrived(&server), [&FAKE[..], &FAKE, b"one", b"two"]);

        // The pause counts from the last datagram there.
        let nearly = QUIET - Duration::from_millis(1);
        tokio::time::advance(nearly).await;
        a.send(addr, b"three", None).await.unwrap();
        tokio::time::advance(nearly).await;
        a.send(addr, b"four", None).await.unwrap();
        assert_eq!(arrived(&server), [&b"three"[..], b"four"]);
        tokio::time::advance(QUIET).await;
        a.send(addr, b"five", None).await.unwrap();
        assert_eq!(arrived(&server), [&FAKE[..], &FAKE, b"five"]);

        // Another socket is another source port: a new flow.
        let failed = Err(io::ErrorKind::ConnectionReset.into());
        a.take_from_servers(failed, false, &mut []).await;
        a.send(addr, b"six", None).await.unwrap();
        assert_eq!(arrived(&server), [&FAKE[..], &FAKE, b"six"]);
        assert_eq!((a.counts.fakes, a.counts.datagrams_up), (6, 6));
        assert_eq!(a.up, 3 + 3 + 5 + 4 + 4 + 3);
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_goes_out_without_its_fakes() {
        let (mut config, shared, server, addr) =
            with_fakes(Match::default(), "udp-fake;count=3").await;
        let mut a = association(&config, &shared).await;
        a.fakes.left = 2;
        assert_eq!(a.send(addr, b"one", None).await, Err(Why::Fakes));
        assert_eq!(arrived(&server), Vec::<Vec<u8>>::new());
        // The client tries again a second later.
        tokio::time::advance(Duration::from_secs(1)).await;
        a.send(addr, b"one", None).await.unwrap();
        assert_eq!(arrived(&server), [&FAKE[..], &FAKE, &FAKE, b"one"]);
        drop(a);

        // A TTL the system refuses: the fake does not go, nor what follows.
        Arc::get_mut(&mut config).unwrap().datagrams[0].fake.ttl = 0;
        let mut a = association(&config, &shared).await;
        for _ in 0..2 {
            assert_eq!(a.send(addr, b"two", None).await, Err(Why::Send));
        }
        assert_eq!(arrived(&server), Vec::<Vec<u8>>::new());
        assert_eq!((a.counts.fakes, a.counts.datagrams_up), (0, 0));
    }

    #[test]
    fn fakes_come_back_with_time() {
        let now = Instant::now();
        let at = |ms: u64| now + Duration::from_millis(ms);
        let mut b = Budget::new(now);
        assert!(b.take(FAKES_MAX, now));
        assert!(!b.take(1, at(999)));
        assert!(b.take(FAKES_PER_SECOND, at(1000)));
        assert!(!b.take(1, at(1999)), "half a second counted twice");
        // All or none.
        assert!(!b.take(FAKES_PER_SECOND + 1, at(2000)));
        assert!(b.take(FAKES_PER_SECOND, at(2000)));
        // Never more than at the start.
        assert!(!b.take(FAKES_MAX + 1, at(3_600_000)));
        assert!(b.take(FAKES_MAX, at(3_600_000)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_name_in_the_datagrams_chooses_the_fake() {
        let mut hosts = meltem_config::HostList::default();
        hosts.insert("site.example").unwrap();
        let site = Match {
            hosts: Some(hosts),
            protos: Some(vec![MatchProto::Quic]),
            ..Match::default()
        };
        let (mut config, shared, server, addr) = with_fakes(site, "udp-fake").await;
        let acl = meltem_frontend::acl::DestAcl::new(true, vec!["127.0.0.1".parse().unwrap()]);
        Arc::get_mut(&mut config).unwrap().acl = acl;
        let mut a = association(&config, &shared).await;
        let dest = Dest::new(Address::V4(Ipv4Addr::LOCALHOST), addr.port());
        a.to(dest.clone(), HALF).await.unwrap();
        assert_eq!(arrived(&server), Vec::<Vec<u8>>::new());
        // No room for a fake: neither half shows the name.
        a.fakes.left = 0;
        assert_eq!(a.to(dest.clone(), REST).await, Err(Why::Fakes));
        assert_eq!(arrived(&server), Vec::<Vec<u8>>::new());
        // The name is still known when the client sends them again.
        tokio::time::advance(Duration::from_secs(1)).await;
        a.to(dest.clone(), HALF).await.unwrap();
        a.to(dest, REST).await.unwrap();
        assert_eq!(arrived(&server), [&FAKE[..], HALF, REST]);

        // By the name the client asked for, also without reading any.
        let mut a = association(&config, &shared).await;
        a.send(addr, HALF, Some("site.example")).await.unwrap();
        assert_eq!(arrived(&server), [&FAKE[..], HALF]);
        // Not another name, nor what is not QUIC.
        for (payload, name) in [
            (HALF, Some("other.example")),
            (HALF, None),
            (b"plain", Some("site.example")),
        ] {
            let mut a = association(&config, &shared).await;
            a.send(addr, payload, name).await.unwrap();
            assert_eq!(arrived(&server), [payload]);
        }
    }

    #[test]
    fn one_destination_whatever_its_spelling() {
        let dest = |a: &str| Dest::new(target(a, 443).address, 443);
        assert_eq!(dest("Site.Example"), dest("site.example"));
        assert_eq!(dest("::ffff:192.0.2.1"), dest("192.0.2.1"));
        // A name from the client cannot write a line of its own.
        assert_eq!(dest("a\nb").shown(), r#""a\nb:443""#);
    }
}
