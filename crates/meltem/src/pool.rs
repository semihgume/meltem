//! Idle connections to the encrypted DNS servers, kept for the next lookup: a
//! TCP and a TLS handshake less, and no ClientHello that a censor could judge.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

use crate::fetch::Session;
use crate::lookup::Upstream;

/// How long an unused connection is kept. Servers close theirs after 10 to
/// 30 s; one that did so is noticed when it is taken.
const IDLE_MAX: Duration = Duration::from_secs(20);

/// The most idle connections per server: lookups of different names run
/// side by side when a page opens.
const PER_SERVER: usize = 2;

#[derive(Debug)]
struct Idle {
    name: String,
    addr: SocketAddr,
    since: Instant,
    session: Session,
}

impl Idle {
    fn to(&self, upstream: &Upstream) -> bool {
        self.name == upstream.name && self.addr == SocketAddr::new(upstream.ip, upstream.port)
    }
}

/// The idle connections, oldest first.
#[derive(Debug, Default)]
pub struct Pool {
    idle: Mutex<Vec<Idle>>,
}

impl Pool {
    /// An open connection to `upstream`, the one used last.
    pub fn take(&self, upstream: &Upstream) -> Option<Session> {
        loop {
            let mut idle = self.idle();
            let i = idle.iter().rposition(|i| i.to(upstream))?;
            let mut one = idle.remove(i);
            drop(idle);
            if one.since.elapsed() < IDLE_MAX && one.session.alive() {
                return Some(one.session);
            }
        }
    }

    /// Keep `session` for the next lookup through `upstream`.
    pub fn put(self: &Arc<Self>, upstream: &Upstream, session: Session) {
        let mut idle = self.idle();
        let others = idle.iter().filter(|i| i.to(upstream)).count();
        if others >= PER_SERVER
            && let Some(oldest) = idle.iter().position(|i| i.to(upstream))
        {
            idle.remove(oldest);
        }
        idle.push(Idle {
            name: upstream.name.clone(),
            addr: SocketAddr::new(upstream.ip, upstream.port),
            since: Instant::now(),
            session,
        });
        drop(idle);
        let pool = Arc::downgrade(self);
        tokio::spawn(async move {
            tokio::time::sleep(IDLE_MAX).await;
            if let Some(pool) = pool.upgrade() {
                pool.idle().retain(|i| i.since.elapsed() < IDLE_MAX);
            }
        });
    }

    fn idle(&self) -> MutexGuard<'_, Vec<Idle>> {
        self.idle.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
