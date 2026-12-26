//! Step interpreter.

use std::time::Duration;

use tokio::time::Instant;

use crate::{ExecConfig, ExecError, ExecReport, Plan, Socket, Step};

/// Run `plan` on `sock`.
///
/// Validates the plan first. On any error (including a wait-sent timeout)
/// the saved TTL has already been restored and the signature removed when
/// this returns, a fake page holds its real bytes, and the caller must close the connection: the
/// stream may hold a partial plan.
pub async fn execute<S: Socket>(
    sock: &S,
    plan: &Plan,
    cfg: &ExecConfig,
) -> Result<ExecReport, ExecError> {
    plan.validate()?;
    let mut report = ExecReport {
        boundaries_guaranteed: true,
        ..ExecReport::default()
    };
    // Dropped on every exit path, cancellation included: undoes a SetTtl or
    // SetMd5Sig that is outstanding, after the real bytes of a fake page.
    let mut guard = Guard {
        sock,
        plan,
        saved: None,
        armed: false,
        signed: false,
        fake: None,
    };
    // What the socket holds below TCP when nothing of the plan is on its
    // way: a fake page is rewritten only when it is back to this.
    let idle_memory = if plan.has_fake() {
        sock.send_memory()?
    } else {
        0
    };
    for step in &plan.steps {
        let started = Instant::now();
        match step {
            Step::SetTtl(ttl) => {
                let saved = match guard.saved {
                    Some(saved) => saved,
                    None => *guard.saved.insert(sock.ttl()?),
                };
                // Armed before the change: a failed set may have applied one
                // of the two options on an IPv6 socket.
                guard.armed = true;
                tracing::trace!(ttl, saved, "set TTL");
                sock.set_ttl(*ttl)?;
            }
            Step::SetMd5Sig => {
                // As above: before the change.
                guard.signed = true;
                tracing::trace!("sign");
                sock.set_md5sig(true)?;
            }
            Step::Send(range) => {
                let part = &plan.data[range.clone()];
                let sends = sock.send_part(part).await?;
                note_sends(&mut report, part.len(), sends);
            }
            Step::SendOob(range, byte) => {
                let part = &plan.data[range.clone()];
                let mut sends = 0;
                let mut last = part;
                if part.len() > OOB_WHOLE {
                    // The kernel may take only the start of such a part,
                    // and the peer drops the byte marked then if it reads
                    // up to it at once: only the end goes out urgent, into
                    // a send queue that is empty.
                    let (start, end) = part.split_at(part.len() - OOB_LAST);
                    sends = sock.send_part(start).await?;
                    wait_sent(sock, cfg).await?;
                    last = end;
                }
                sends += sock.send_oob(last, *byte).await?;
                note_sends(&mut report, part.len(), sends);
            }
            Step::SendFake(range) => {
                let fake = plan.fake.get(range.clone()).unwrap_or_default();
                // In the guard before any byte is queued: from here on the
                // real bytes are written back on every path.
                let (page, _) = guard.fake.insert((sock.fake_page(fake)?, range.clone()));
                // Where the last fake byte is the real one, it can be sent
                // as such: see `Plan::fake`.
                let last = fake.last().copied();
                let last = last.filter(|_| last == plan.data[range.clone()].last().copied());
                let sends = sock.splice_page(page, fake.len(), last).await?;
                note_sends(&mut report, fake.len(), sends);
            }
            Step::WaitSent => {
                let mut polls = wait_sent(sock, cfg).await?;
                if guard.fake.is_some() {
                    // TCP has handed the fake bytes down, but a queue or
                    // the driver may still hold the segment, and it reads
                    // the page when it sends: rewriting now would put the
                    // real bytes into the fake segment.
                    polls += wait_out(sock, cfg, idle_memory, started).await?;
                    // Its retransmission must find the real ones.
                    guard.rewrite()?;
                }
                report.polls.push(polls);
            }
            // `validate` guarantees an earlier SetTtl or SetMd5Sig.
            Step::Restore => {
                if guard.signed {
                    // Left on, nothing the peer sends would be taken.
                    sock.set_md5sig(false)?;
                    guard.signed = false;
                }
                if let Some(saved) = guard.saved.filter(|_| guard.armed) {
                    sock.set_ttl(saved)?;
                    guard.armed = false;
                }
            }
        }
        report.took.push(started.elapsed());
    }
    Ok(report)
}

/// The longest part that goes out with its urgent byte in one `send`. The
/// kernel takes 8 KiB at once even with the smallest send buffer (measured),
/// and a ClientHello is shorter.
const OOB_WHOLE: usize = 4096;

/// The end of a longer part that goes out with the urgent byte: less than a
/// segment.
const OOB_LAST: usize = 512;

/// Record a part of `len` bytes that took `sends` calls.
fn note_sends(report: &mut ExecReport, len: usize, sends: u32) {
    if sends > 1 {
        report.boundaries_guaranteed = false;
        tracing::warn!(
            part = report.parts.len(),
            len,
            sends,
            "boundary not guaranteed"
        );
    }
    report.parts.push(len);
    report.sends.push(sends);
}

/// Poll `notsent_bytes` until it is 0; returns the number of polls.
///
/// The first poll is immediate. The sleeps between polls start at
/// `poll_first` and double up to `poll_max`; the last one is cut short so the
/// final poll happens at `wait_timeout`.
async fn wait_sent<S: Socket>(sock: &S, cfg: &ExecConfig) -> Result<u32, ExecError> {
    let start = Instant::now();
    // A zero interval would spin (and never advance a paused clock).
    let floor = Duration::from_micros(100);
    let poll_max = cfg.poll_max.max(floor);
    let mut interval = cfg.poll_first.max(floor);
    let mut polls = 0u32;
    loop {
        let notsent = sock.notsent_bytes()?;
        polls += 1;
        if notsent == 0 {
            return Ok(polls);
        }
        let waited = start.elapsed();
        if waited >= cfg.wait_timeout {
            tracing::debug!(notsent, ?waited, polls, "wait-sent timeout");
            return Err(ExecError::WaitSentTimeout { notsent, waited });
        }
        tokio::time::sleep(interval.min(cfg.wait_timeout - waited)).await;
        interval = next_interval(interval, poll_max);
    }
}

/// Poll `send_memory` until it is back to `idle`; returns the number of
/// polls. Same pace as [`wait_sent`], and the same limit, counted from
/// `started` (when the wait for the kernel began).
async fn wait_out<S: Socket>(
    sock: &S,
    cfg: &ExecConfig,
    idle: u32,
    started: Instant,
) -> Result<u32, ExecError> {
    let floor = Duration::from_micros(100);
    let poll_max = cfg.poll_max.max(floor);
    // Finer than the wait for the kernel: a segment usually leaves within
    // a millisecond.
    let mut interval = floor;
    let mut polls = 0u32;
    loop {
        let held = sock.send_memory()?;
        polls += 1;
        tracing::trace!(held, idle, polls, "send memory");
        if held <= idle {
            return Ok(polls);
        }
        let waited = started.elapsed();
        if waited >= cfg.wait_timeout {
            tracing::debug!(held, idle, ?waited, polls, "fake not out");
            return Err(ExecError::FakeNotOut { waited });
        }
        tokio::time::sleep(interval.min(cfg.wait_timeout - waited)).await;
        interval = next_interval(interval, poll_max);
    }
}

fn next_interval(interval: Duration, max: Duration) -> Duration {
    interval.saturating_mul(2).min(max)
}

/// Puts the socket back when dropped: the real bytes over a fake page that
/// still holds fake ones, then the signature and the saved TTL, whichever
/// waits for its `Restore`. In that order: fake bytes must never go out
/// unsigned with the socket's own TTL. Errors here can only be logged.
struct Guard<'a, S: Socket> {
    sock: &'a S,
    plan: &'a Plan,
    /// The TTL read before the first `SetTtl` of the plan.
    saved: Option<u8>,
    /// A `SetTtl` is outstanding.
    armed: bool,
    /// A `SetMd5Sig` is outstanding.
    signed: bool,
    /// A page that holds the fake bytes of this range of the plan.
    fake: Option<(S::Page, core::ops::Range<usize>)>,
}

impl<S: Socket> Guard<'_, S> {
    /// Write the real bytes over the fake page, if there is one.
    fn rewrite(&mut self) -> std::io::Result<()> {
        let Some((mut page, range)) = self.fake.take() else {
            return Ok(());
        };
        let real = self.plan.data.get(range).unwrap_or_default();
        self.sock.rewrite_page(&mut page, real)
    }
}

impl<S: Socket> Drop for Guard<'_, S> {
    fn drop(&mut self) {
        if self.fake.is_some() {
            match self.rewrite() {
                Ok(()) => tracing::debug!("fake page rewritten by guard"),
                Err(error) => tracing::warn!(%error, "fake page rewrite failed"),
            }
        }
        if self.signed {
            match self.sock.set_md5sig(false) {
                Ok(()) => tracing::debug!("signature removed by guard"),
                Err(error) => tracing::warn!(%error, "signature removal failed"),
            }
        }
        if !self.armed {
            return;
        }
        if let Some(ttl) = self.saved {
            match self.sock.set_ttl(ttl) {
                Ok(()) => tracing::debug!(ttl, "TTL restored by guard"),
                Err(error) => tracing::warn!(ttl, %error, "TTL restore failed"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interval_doubles_up_to_max() {
        let max = Duration::from_millis(10);
        let mut interval = Duration::from_millis(1);
        let mut seen = Vec::new();
        for _ in 0..6 {
            seen.push(interval.as_millis());
            interval = next_interval(interval, max);
        }
        assert_eq!(seen, [1, 2, 4, 8, 10, 10]);
        assert_eq!(next_interval(Duration::MAX, max), max);
    }
}
