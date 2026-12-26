//! `ttl = "auto"` of a fake: the TTL from the hop distance to the server,
//! which is measured in the background the first time such a strategy is
//! used on an address (developer decision, 2026-12-22). Until it is known
//! the fake goes out with [`DEFAULT_FAKE_TTL`]. The rules are in
//! [`meltem_engine::distance`].

use std::borrow::Cow;
use std::net::{IpAddr, SocketAddr};
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};

use meltem_engine::distance::{Asked, Bisect, Distance, Distances};
use meltem_engine::hops::HOP_WAIT;
use meltem_exec_socket::{SynProbe, syn_probe};
use meltem_strategy::{DEFAULT_FAKE_TTL, Op, has_auto_ttl, with_auto_ttl};
use tokio::net::TcpStream;
use tokio::time::Instant;
use tracing::debug;

/// One table for the process: a distance belongs to this machine's network
/// and an address, whatever asks for it (the proxy, a DNS lookup's route,
/// `meltem search`).
static DISTANCES: LazyLock<Mutex<Distances>> = LazyLock::new(Mutex::default);

fn distances() -> MutexGuard<'static, Distances> {
    DISTANCES.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Operations ready to compile for one server.
pub struct Settled<'a> {
    pub ops: Cow<'a, [Op]>,
    /// The TTL put in for `ttl=auto`; `None` when no operation has it.
    pub auto_ttl: Option<u8>,
    /// That TTL is the default: the distance is not known (yet).
    pub guessed: bool,
}

/// `ops` for the connection `server`, with a TTL in place of `ttl=auto`.
/// The first use on an address starts the measurement, as a task of its
/// own. A connection that is already reset has no address any more: the
/// default TTL then, and the send tells what happened. Must run inside a
/// tokio runtime.
pub fn settle<'a>(ops: &'a [Op], server: &TcpStream) -> Settled<'a> {
    if !has_auto_ttl(ops) {
        return Settled {
            ops: Cow::Borrowed(ops),
            auto_ttl: None,
            guessed: false,
        };
    }
    let distance = server.peer_addr().ok().and_then(|server| {
        let Asked { distance, measure } = distances().ask(server.ip(), Instant::now().into_std());
        if measure {
            tokio::spawn(measure_and_store(server));
        }
        distance
    });
    let ttl = distance.map_or(DEFAULT_FAKE_TTL, |d| d.fake_ttl);
    Settled {
        ops: Cow::Owned(with_auto_ttl(ops, ttl)),
        auto_ttl: Some(ttl),
        guessed: distance.is_none(),
    }
}

/// Measure the distance to `server` now, for the next [`settle`]. `None`
/// when it cannot be found.
pub async fn measure_and_store(server: SocketAddr) -> Option<Distance> {
    let distance = measure(server).await;
    distances().store(server.ip(), distance, Instant::now().into_std());
    distance
}

/// A TLS handshake with `ip` broke after a fake with this `ttl=auto` TTL:
/// the server may have taken the fake. Whether the next one gets a lower
/// TTL.
pub fn reached(ip: IpAddr, ttl: u8) -> bool {
    let lower = distances().reached(ip, ttl);
    if let Some(lower) = lower {
        debug!(ttl, lower, "the fake may have reached the server");
    }
    lower.is_some()
}

/// TTL-limited SYNs to the server's own port, one after the other: it is
/// open, a connection to it has just been made.
async fn measure(server: SocketAddr) -> Option<Distance> {
    let started = Instant::now();
    let mut search = Bisect::new();
    let mut probes = 0;
    while let Some(ttl) = search.next_ttl() {
        probes += 1;
        let found = syn_probe(server, ttl, HOP_WAIT).await;
        match found {
            Ok(SynProbe::Reached | SynProbe::Refused) => search.record(true),
            Ok(SynProbe::Expired(_) | SynProbe::Silent) => search.record(false),
            // Another ICMP error or a local one: nothing to go on.
            other => {
                debug!(ttl, ?other, "hop distance: probe failed");
                return None;
            }
        }
    }
    let distance = search.distance();
    debug!(
        distance = distance.map(|d| d.hops),
        fake_ttl = distance.map(|d| d.fake_ttl),
        probes,
        ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        "hop distance measured"
    );
    distance
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// A censor may reset a connection as soon as it is made: the address
    /// is gone, which is the send's business to report.
    #[tokio::test]
    async fn a_reset_connection_gets_the_default_ttl() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (far, _) = listener.accept().await.unwrap();
        far.set_zero_linger().unwrap();
        drop(far);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(server.peer_addr().is_err());

        let ops = meltem_strategy::parse_short("fake@1;ttl=auto").unwrap();
        let ready = settle(&ops, &server);
        assert_eq!(ready.auto_ttl, Some(DEFAULT_FAKE_TTL));
        assert!(ready.guessed && !has_auto_ttl(&ready.ops));
        assert!(!reached(IpAddr::from([127, 0, 0, 1]), DEFAULT_FAKE_TTL));
        let plain = meltem_strategy::parse_short("split@1").unwrap();
        let ready = settle(&plain, &server);
        assert_eq!((ready.auto_ttl, ready.guessed), (None, false));
        assert_eq!(*ready.ops, *plain);
    }
}
