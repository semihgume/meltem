//! Step sequences against a recording fake socket.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::io;
use std::time::Duration;

use meltem_exec_socket::{ExecConfig, ExecError, ExecReport, Plan, Socket, Step, execute};
use tokio::time::Instant;

/// One call on the fake, in the order it was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum C {
    Ttl,
    SetTtl(u8),
    Sign(bool),
    Notsent,
    Send(usize),
    SendOob(usize, u8),
    /// A page made for this many fake bytes.
    Page(usize),
    Splice(usize),
    /// The last byte of the splice was sent as a real one, to end the part.
    Mark,
    Rewrite(usize),
    Memory,
}

/// A scripted [`Socket`] that records every call.
struct Fake {
    calls: RefCell<Vec<C>>,
    ttl: Cell<u8>,
    signed: Cell<bool>,
    /// `notsent_bytes` results in order; `notsent_after` once used up.
    notsent: RefCell<VecDeque<u32>>,
    notsent_after: u32,
    /// `send()` calls reported per part in order; 1 once used up.
    sends: RefCell<VecDeque<u32>>,
    /// Index (from 0) of the call that fails.
    fail_at: Option<usize>,
    written: RefCell<Vec<u8>>,
    /// The bytes of the pages as they were when they were spliced: what a
    /// box on the path sees first.
    spliced: RefCell<Vec<u8>>,
    /// `send_memory` results in order; 1 once used up.
    memory: RefCell<VecDeque<u32>>,
}

impl Fake {
    /// Original TTL 64, everything sent at the first poll, one send per part.
    fn new() -> Self {
        Fake {
            calls: RefCell::default(),
            ttl: Cell::new(64),
            signed: Cell::new(false),
            notsent: RefCell::default(),
            notsent_after: 0,
            sends: RefCell::default(),
            fail_at: None,
            written: RefCell::default(),
            spliced: RefCell::default(),
            memory: RefCell::default(),
        }
    }

    fn notsent(mut self, script: &[u32], then: u32) -> Self {
        self.notsent = RefCell::new(script.iter().copied().collect());
        self.notsent_after = then;
        self
    }

    fn sends(mut self, script: &[u32]) -> Self {
        self.sends = RefCell::new(script.iter().copied().collect());
        self
    }

    fn memory(mut self, script: &[u32]) -> Self {
        self.memory = RefCell::new(script.iter().copied().collect());
        self
    }

    fn fail_at(mut self, index: usize) -> Self {
        self.fail_at = Some(index);
        self
    }

    fn calls(&self) -> Vec<C> {
        self.calls.borrow().clone()
    }

    fn count(&self, call: C) -> usize {
        self.calls.borrow().iter().filter(|&&c| c == call).count()
    }

    /// Record `call`, then fail it if it is the scripted failure.
    fn log(&self, call: C) -> io::Result<()> {
        let mut calls = self.calls.borrow_mut();
        let index = calls.len();
        calls.push(call);
        if self.fail_at == Some(index) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                format!("injected failure at call {index} ({call:?})"),
            ));
        }
        Ok(())
    }
}

impl Socket for Fake {
    fn ttl(&self) -> io::Result<u8> {
        self.log(C::Ttl)?;
        Ok(self.ttl.get())
    }

    fn set_ttl(&self, ttl: u8) -> io::Result<()> {
        self.log(C::SetTtl(ttl))?;
        self.ttl.set(ttl);
        Ok(())
    }

    fn set_md5sig(&self, on: bool) -> io::Result<()> {
        self.log(C::Sign(on))?;
        self.signed.set(on);
        Ok(())
    }

    fn notsent_bytes(&self) -> io::Result<u32> {
        self.log(C::Notsent)?;
        Ok(self
            .notsent
            .borrow_mut()
            .pop_front()
            .unwrap_or(self.notsent_after))
    }

    async fn send_part(&self, data: &[u8]) -> io::Result<u32> {
        self.log(C::Send(data.len()))?;
        self.written.borrow_mut().extend_from_slice(data);
        Ok(self.sends.borrow_mut().pop_front().unwrap_or(1))
    }

    async fn send_oob(&self, data: &[u8], byte: u8) -> io::Result<u32> {
        self.log(C::SendOob(data.len(), byte))?;
        // The urgent byte is not part of the stream the peer reads.
        self.written.borrow_mut().extend_from_slice(data);
        Ok(self.sends.borrow_mut().pop_front().unwrap_or(1))
    }

    fn send_memory(&self) -> io::Result<u32> {
        self.log(C::Memory)?;
        Ok(self.memory.borrow_mut().pop_front().unwrap_or(1))
    }

    type Page = Vec<u8>;

    fn fake_page(&self, fake: &[u8]) -> io::Result<Vec<u8>> {
        self.log(C::Page(fake.len()))?;
        Ok(fake.to_vec())
    }

    async fn splice_page(&self, page: &Vec<u8>, len: usize, last: Option<u8>) -> io::Result<u32> {
        self.log(C::Splice(len))?;
        let mut spliced = self.spliced.borrow_mut();
        spliced.extend_from_slice(&page[..len]);
        if let Some(last) = last {
            assert_eq!(page[len - 1], last);
            self.log(C::Mark)?;
        }
        Ok(self.sends.borrow_mut().pop_front().unwrap_or(1))
    }

    fn rewrite_page(&self, page: &mut Vec<u8>, real: &[u8]) -> io::Result<()> {
        self.log(C::Rewrite(real.len()))?;
        page[..real.len()].copy_from_slice(real);
        // The retransmission: the peer reads these bytes.
        self.written.borrow_mut().extend_from_slice(real);
        Ok(())
    }
}

const FAKE: &[u8] = b"abcdefghij";

const DATA: &[u8] = b"0123456789";

/// The only place a `Plan` is built, so a new field breaks one line.
fn plan(steps: Vec<Step>) -> Plan {
    Plan {
        data: DATA.to_vec(),
        steps,
        fake: Vec::new(),
        fake_random: Vec::new(),
        applied: Vec::new(),
        skipped: Vec::new(),
    }
}

fn split4() -> Plan {
    plan(vec![Step::Send(0..4), Step::WaitSent, Step::Send(4..10)])
}

fn disorder4() -> Plan {
    plan(vec![
        Step::SetTtl(1),
        Step::Send(0..4),
        Step::WaitSent,
        Step::Restore,
        Step::Send(4..10),
    ])
}

fn fake4() -> Plan {
    let mut p = plan(vec![
        Step::SetTtl(8),
        Step::SendFake(0..4),
        Step::WaitSent,
        Step::Restore,
        Step::Send(4..10),
    ]);
    p.fake = FAKE.to_vec();
    p
}

/// [`fake4`] signed instead of with a TTL.
fn signed_fake4() -> Plan {
    let mut p = fake4();
    p.steps[0] = Step::SetMd5Sig;
    p
}

fn report(parts: &[usize], sends: &[u32], polls: &[u32], guaranteed: bool) -> ExecReport {
    ExecReport {
        parts: parts.to_vec(),
        sends: sends.to_vec(),
        polls: polls.to_vec(),
        boundaries_guaranteed: guaranteed,
        took: Vec::new(),
    }
}

async fn run(fake: &Fake, plan: &Plan) -> Result<ExecReport, ExecError> {
    let mut report = execute(fake, plan, &ExecConfig::default()).await?;
    // One time per step; how long is not compared.
    assert_eq!(report.took.len(), plan.steps.len());
    report.took.clear();
    Ok(report)
}

fn io_kind(result: Result<ExecReport, ExecError>) -> io::ErrorKind {
    match result {
        Err(ExecError::Io(e)) => e.kind(),
        other => panic!("expected an I/O error, got {other:?}"),
    }
}

// ---- golden call sequences ----

#[tokio::test]
async fn passthrough_is_one_send() {
    let fake = Fake::new();
    let r = run(&fake, &plan(vec![Step::Send(0..10)])).await.unwrap();
    assert_eq!(fake.calls(), [C::Send(10)]);
    assert_eq!(r, report(&[10], &[1], &[], true));
    assert_eq!(*fake.written.borrow(), DATA);
}

#[tokio::test]
async fn empty_plan_makes_no_calls() {
    let fake = Fake::new();
    let empty = Plan {
        data: Vec::new(),
        ..plan(Vec::new())
    };
    let r = run(&fake, &empty).await.unwrap();
    assert!(fake.calls().is_empty());
    assert_eq!(r, report(&[], &[], &[], true));
}

#[tokio::test]
async fn split() {
    let fake = Fake::new();
    let r = run(&fake, &split4()).await.unwrap();
    assert_eq!(fake.calls(), [C::Send(4), C::Notsent, C::Send(6)]);
    assert_eq!(r, report(&[4, 6], &[1, 1], &[1], true));
    assert_eq!(*fake.written.borrow(), DATA);
}

#[tokio::test]
async fn disorder() {
    let fake = Fake::new();
    let r = run(&fake, &disorder4()).await.unwrap();
    // Nothing after the last send: the guard was disarmed by Restore.
    assert_eq!(
        fake.calls(),
        [
            C::Ttl,
            C::SetTtl(1),
            C::Send(4),
            C::Notsent,
            C::SetTtl(64),
            C::Send(6)
        ]
    );
    assert_eq!(r, report(&[4, 6], &[1, 1], &[1], true));
    assert_eq!(fake.ttl.get(), 64);
}

#[tokio::test]
async fn oob_and_disoob() {
    let fake = Fake::new();
    let p = plan(vec![
        Step::SendOob(0..4, b'a'),
        Step::WaitSent,
        Step::Send(4..10),
    ]);
    let r = run(&fake, &p).await.unwrap();
    assert_eq!(fake.calls(), [C::SendOob(4, b'a'), C::Notsent, C::Send(6)]);
    assert_eq!(r, report(&[4, 6], &[1, 1], &[1], true));
    assert_eq!(*fake.written.borrow(), DATA);

    let fake = Fake::new().sends(&[2]);
    let p = plan(vec![
        Step::SetTtl(1),
        Step::SendOob(0..4, 0),
        Step::WaitSent,
        Step::Restore,
        Step::Send(4..10),
    ]);
    let r = run(&fake, &p).await.unwrap();
    assert_eq!(
        fake.calls(),
        [
            C::Ttl,
            C::SetTtl(1),
            C::SendOob(4, 0),
            C::Notsent,
            C::SetTtl(64),
            C::Send(6)
        ]
    );
    // Two sends for the urgent part: the boundary is not guaranteed.
    assert_eq!(r, report(&[4, 6], &[2, 1], &[1], false));
}

/// Of a part the kernel may not take in one call only the end is urgent.
#[tokio::test]
async fn the_end_of_a_long_part_carries_the_urgent_byte() {
    for (len, calls) in [
        (4096, vec![C::SendOob(4096, 0)]),
        (4097, vec![C::Send(3585), C::Notsent, C::SendOob(512, 0)]),
    ] {
        let fake = Fake::new();
        let mut p = plan(vec![Step::SendOob(0..len, 0)]);
        p.data = vec![7; len];
        let r = run(&fake, &p).await.unwrap();
        assert_eq!(fake.calls(), calls);
        assert_eq!(fake.written.borrow().len(), len);
        assert_eq!(r.boundaries_guaranteed, len == 4096);
    }
}

#[tokio::test]
async fn split_and_disorder() {
    // disorder@2 then split@6
    let fake = Fake::new();
    let p = plan(vec![
        Step::SetTtl(1),
        Step::Send(0..2),
        Step::WaitSent,
        Step::Restore,
        Step::Send(2..6),
        Step::WaitSent,
        Step::Send(6..10),
    ]);
    let r = run(&fake, &p).await.unwrap();
    assert_eq!(
        fake.calls(),
        [
            C::Ttl,
            C::SetTtl(1),
            C::Send(2),
            C::Notsent,
            C::SetTtl(64),
            C::Send(4),
            C::Notsent,
            C::Send(4)
        ]
    );
    assert_eq!(r, report(&[2, 4, 4], &[1, 1, 1], &[1, 1], true));

    // split@2 then disorder@6
    let fake = Fake::new();
    let p = plan(vec![
        Step::Send(0..2),
        Step::WaitSent,
        Step::SetTtl(1),
        Step::Send(2..6),
        Step::WaitSent,
        Step::Restore,
        Step::Send(6..10),
    ]);
    let r = run(&fake, &p).await.unwrap();
    assert_eq!(
        fake.calls(),
        [
            C::Send(2),
            C::Notsent,
            C::Ttl,
            C::SetTtl(1),
            C::Send(4),
            C::Notsent,
            C::SetTtl(64),
            C::Send(4)
        ]
    );
    assert_eq!(r, report(&[2, 4, 4], &[1, 1, 1], &[1, 1], true));
    assert_eq!(*fake.written.borrow(), DATA);
}

#[tokio::test]
async fn ttl_is_read_once_per_plan() {
    let fake = Fake::new();
    let p = plan(vec![
        Step::SetTtl(1),
        Step::Send(0..2),
        Step::WaitSent,
        Step::Restore,
        Step::Send(2..6),
        Step::WaitSent,
        Step::SetTtl(3),
        Step::Send(6..8),
        Step::WaitSent,
        Step::Restore,
        Step::Send(8..10),
    ]);
    run(&fake, &p).await.unwrap();
    assert_eq!(
        fake.calls(),
        [
            C::Ttl,
            C::SetTtl(1),
            C::Send(2),
            C::Notsent,
            C::SetTtl(64),
            C::Send(4),
            C::Notsent,
            C::SetTtl(3),
            C::Send(2),
            C::Notsent,
            C::SetTtl(64),
            C::Send(2)
        ]
    );
}

#[tokio::test]
async fn invalid_plan_is_rejected_before_any_call() {
    let invalid = [
        plan(vec![Step::Send(0..4), Step::Send(4..10)]),
        plan(vec![Step::Send(0..20)]),
        plan(vec![Step::SetTtl(1), Step::Send(0..10), Step::WaitSent]),
    ];
    for p in &invalid {
        let fake = Fake::new();
        let result = run(&fake, p).await;
        assert!(
            matches!(result, Err(ExecError::InvalidPlan(_))),
            "{:?}: {result:?}",
            p.steps
        );
        assert!(fake.calls().is_empty(), "{:?}", p.steps);
    }
}

// ---- error paths ----

#[tokio::test]
async fn send_error_after_set_ttl_restores() {
    let fake = Fake::new().fail_at(2);
    let result = run(&fake, &disorder4()).await;
    assert_eq!(io_kind(result), io::ErrorKind::BrokenPipe);
    assert_eq!(
        fake.calls(),
        [C::Ttl, C::SetTtl(1), C::Send(4), C::SetTtl(64)]
    );
    assert_eq!(fake.ttl.get(), 64);
}

#[tokio::test]
async fn notsent_error_restores() {
    let fake = Fake::new().fail_at(3);
    let result = run(&fake, &disorder4()).await;
    assert_eq!(io_kind(result), io::ErrorKind::BrokenPipe);
    assert_eq!(
        fake.calls(),
        [C::Ttl, C::SetTtl(1), C::Send(4), C::Notsent, C::SetTtl(64)]
    );
    assert_eq!(fake.ttl.get(), 64);
}

#[tokio::test]
async fn ttl_read_error_changes_nothing() {
    let fake = Fake::new().fail_at(0);
    let result = run(&fake, &disorder4()).await;
    assert_eq!(io_kind(result), io::ErrorKind::BrokenPipe);
    assert_eq!(fake.calls(), [C::Ttl]);
}

#[tokio::test]
async fn failed_set_ttl_is_still_restored() {
    // A failed set may have changed one of the two options on IPv6.
    let fake = Fake::new().fail_at(1);
    let result = run(&fake, &disorder4()).await;
    assert_eq!(io_kind(result), io::ErrorKind::BrokenPipe);
    assert_eq!(fake.calls(), [C::Ttl, C::SetTtl(1), C::SetTtl(64)]);
}

#[tokio::test]
async fn failed_restore_is_retried_by_guard() {
    let fake = Fake::new().fail_at(4);
    let result = run(&fake, &disorder4()).await;
    assert_eq!(io_kind(result), io::ErrorKind::BrokenPipe);
    assert_eq!(
        fake.calls(),
        [
            C::Ttl,
            C::SetTtl(1),
            C::Send(4),
            C::Notsent,
            C::SetTtl(64),
            C::SetTtl(64)
        ]
    );
    assert_eq!(fake.ttl.get(), 64);
}

#[tokio::test]
async fn error_without_ttl_change_restores_nothing() {
    let fake = Fake::new().fail_at(1);
    let result = run(&fake, &split4()).await;
    assert_eq!(io_kind(result), io::ErrorKind::BrokenPipe);
    assert_eq!(fake.calls(), [C::Send(4), C::Notsent]);
}

// ---- wait-sent timing (paused clock) ----

#[tokio::test(start_paused = true)]
async fn wait_sent_polls_until_drained() {
    let fake = Fake::new().notsent(&[3, 2, 0], 0);
    let start = Instant::now();
    let r = run(&fake, &split4()).await.unwrap();
    assert_eq!(r.polls, [3]);
    // Immediate first poll, then 1 ms and 2 ms sleeps.
    assert_eq!(start.elapsed(), Duration::from_millis(3));
    assert_eq!(
        fake.calls(),
        [C::Send(4), C::Notsent, C::Notsent, C::Notsent, C::Send(6)]
    );
}

#[tokio::test(start_paused = true)]
async fn wait_sent_first_poll_is_immediate() {
    let fake = Fake::new();
    let start = Instant::now();
    let r = run(&fake, &split4()).await.unwrap();
    assert_eq!(r.polls, [1]);
    assert_eq!(start.elapsed(), Duration::ZERO);
}

#[tokio::test(start_paused = true)]
async fn wait_sent_timeout() {
    let fake = Fake::new().notsent(&[], 7);
    let start = Instant::now();
    let result = run(&fake, &disorder4()).await;
    let Err(ExecError::WaitSentTimeout { notsent, waited }) = result else {
        panic!("expected a wait-sent timeout, got {result:?}");
    };
    assert_eq!(notsent, 7);
    assert!(waited >= Duration::from_millis(500), "{waited:?}");
    assert_eq!(start.elapsed(), Duration::from_millis(500));
    // Polls at 0, 1, 3, 7 and 15 ms (sleeps of 1, 2, 4, 8 ms), every 10 ms
    // from 25 to 495 ms (48 polls), and a last one at 500 ms after a sleep cut
    // to 5 ms by the deadline: 5 + 48 + 1.
    assert_eq!(fake.count(C::Notsent), 54);
    // The second part is never sent and the TTL is restored.
    let calls = fake.calls();
    assert_eq!(calls[..3], [C::Ttl, C::SetTtl(1), C::Send(4)]);
    assert_eq!(calls.last(), Some(&C::SetTtl(64)));
    assert_eq!(calls.len(), 3 + 54 + 1);
    assert_eq!(fake.ttl.get(), 64);
}

#[tokio::test(start_paused = true)]
async fn zero_timeout_polls_once() {
    let fake = Fake::new().notsent(&[], 7);
    let cfg = ExecConfig {
        wait_timeout: Duration::ZERO,
        ..ExecConfig::default()
    };
    let result = execute(&fake, &split4(), &cfg).await;
    assert!(
        matches!(
            result,
            Err(ExecError::WaitSentTimeout {
                notsent: 7,
                waited: Duration::ZERO
            })
        ),
        "{result:?}"
    );
    assert_eq!(fake.calls(), [C::Send(4), C::Notsent]);
}

// ---- fake ----

#[tokio::test]
async fn fake() {
    let fake = Fake::new();
    let r = run(&fake, &fake4()).await.unwrap();
    assert_eq!(r, report(&[4, 6], &[1, 1], &[2], true));
    // The real bytes are written over the page once the kernel has sent the
    // fake ones and the interface has let go of them, and before the TTL
    // is back.
    assert_eq!(
        fake.calls(),
        [
            C::Memory,
            C::Ttl,
            C::SetTtl(8),
            C::Page(4),
            C::Splice(4),
            C::Notsent,
            C::Memory,
            C::Rewrite(4),
            C::SetTtl(64),
            C::Send(6)
        ]
    );
    assert_eq!(*fake.spliced.borrow(), b"abcd");
    assert_eq!(*fake.written.borrow(), DATA);
}

/// Where the plan's last fake byte is the real one, the part ends with it.
#[tokio::test]
async fn a_fake_that_ends_with_a_real_byte_is_marked() {
    let mut plan = fake4();
    plan.fake[3] = DATA[3];
    let fake = Fake::new();
    let r = run(&fake, &plan).await.unwrap();
    assert_eq!(r, report(&[4, 6], &[1, 1], &[2], true));
    assert_eq!(fake.calls()[4..6], [C::Splice(4), C::Mark]);
    assert_eq!(*fake.spliced.borrow(), b"abc3");
    assert_eq!(*fake.written.borrow(), DATA);
}

#[tokio::test]
async fn a_fake_without_a_ttl_is_rejected_before_any_call() {
    let mut p = plan(vec![
        Step::SendFake(0..4),
        Step::WaitSent,
        Step::Send(4..10),
    ]);
    p.fake = FAKE.to_vec();
    assert!(matches!(
        run(&Fake::new(), &p).await,
        Err(ExecError::InvalidPlan(_))
    ));
    // Fake bytes shorter than the data.
    let mut p = fake4();
    p.fake.truncate(9);
    let fake = Fake::new();
    assert!(matches!(
        run(&fake, &p).await,
        Err(ExecError::InvalidPlan(_))
    ));
    assert!(fake.calls().is_empty());
}

/// Whatever fails after the page exists, the real bytes go back on it
/// before the TTL is restored: fake bytes must not leave with the socket's
/// own TTL.
#[tokio::test]
async fn an_error_after_the_fake_rewrites_then_restores() {
    // Call 4 is the splice, call 5 the poll of the kernel, call 6 the poll
    // of the interface.
    for fail_at in [4, 5, 6] {
        let fake = Fake::new().fail_at(fail_at);
        let result = run(&fake, &fake4()).await;
        assert_eq!(io_kind(result), io::ErrorKind::BrokenPipe);
        let calls = fake.calls();
        assert_eq!(
            calls[calls.len() - 2..],
            [C::Rewrite(4), C::SetTtl(64)],
            "{calls:?}"
        );
        assert_eq!(fake.ttl.get(), 64);
    }
    // No page: nothing to rewrite.
    let fake = Fake::new().fail_at(3);
    let result = run(&fake, &fake4()).await;
    assert_eq!(io_kind(result), io::ErrorKind::BrokenPipe);
    assert_eq!(
        fake.calls(),
        [C::Memory, C::Ttl, C::SetTtl(8), C::Page(4), C::SetTtl(64)]
    );
    // The send memory cannot be read: nothing is done at all.
    let fake = Fake::new().fail_at(0);
    let result = run(&fake, &fake4()).await;
    assert_eq!(io_kind(result), io::ErrorKind::BrokenPipe);
    assert_eq!(fake.calls(), [C::Memory]);
}

#[tokio::test(start_paused = true)]
async fn a_timeout_or_a_cancellation_after_the_fake_rewrites_then_restores() {
    let fake = Fake::new().notsent(&[], 7);
    let result = run(&fake, &fake4()).await;
    assert!(
        matches!(result, Err(ExecError::WaitSentTimeout { .. })),
        "{result:?}"
    );
    let calls = fake.calls();
    assert_eq!(calls[calls.len() - 2..], [C::Rewrite(4), C::SetTtl(64)]);

    let fake = Fake::new().notsent(&[], 7);
    let plan = fake4();
    let cfg = ExecConfig::default();
    let result = tokio::time::timeout(Duration::from_millis(5), execute(&fake, &plan, &cfg)).await;
    assert!(result.is_err(), "{result:?}");
    let calls = fake.calls();
    assert_eq!(calls[calls.len() - 2..], [C::Rewrite(4), C::SetTtl(64)]);
    assert_eq!(fake.ttl.get(), 64);
}

#[tokio::test]
async fn a_signed_fake() {
    let fake = Fake::new();
    let r = run(&fake, &signed_fake4()).await.unwrap();
    assert_eq!(r, report(&[4, 6], &[1, 1], &[2], true));
    // The TTL is not touched; the signature goes after the real bytes are
    // on the page and before the rest is sent.
    let signed = [
        C::Memory,
        C::Sign(true),
        C::Page(4),
        C::Splice(4),
        C::Notsent,
        C::Memory,
        C::Rewrite(4),
        C::Sign(false),
        C::Send(6),
    ];
    assert_eq!(fake.calls(), signed);
    assert_eq!(*fake.spliced.borrow(), b"abcd");
    assert_eq!(*fake.written.borrow(), DATA);

    // Both: one Restore undoes the two.
    let mut p = fake4();
    p.steps.insert(1, Step::SetMd5Sig);
    let fake = Fake::new();
    run(&fake, &p).await.unwrap();
    assert_eq!(
        fake.calls(),
        [
            C::Memory,
            C::Ttl,
            C::SetTtl(8),
            C::Sign(true),
            C::Page(4),
            C::Splice(4),
            C::Notsent,
            C::Memory,
            C::Rewrite(4),
            C::Sign(false),
            C::SetTtl(64),
            C::Send(6)
        ]
    );

    // A signed fake, then a disorder: each Restore undoes only its own.
    let mut p = plan(vec![
        Step::SetMd5Sig,
        Step::SendFake(0..4),
        Step::WaitSent,
        Step::Restore,
        Step::SetTtl(1),
        Step::Send(4..6),
        Step::WaitSent,
        Step::Restore,
        Step::Send(6..10),
    ]);
    p.fake = FAKE.to_vec();
    let fake = Fake::new();
    run(&fake, &p).await.unwrap();
    assert_eq!(fake.calls()[..8], signed[..8]);
    assert_eq!(
        fake.calls()[8..],
        [
            C::Ttl,
            C::SetTtl(1),
            C::Send(2),
            C::Notsent,
            C::SetTtl(64),
            C::Send(4)
        ]
    );
}

/// Whatever fails under the signature, the real bytes go back on the page
/// and then the signature goes: fake bytes must not leave unsigned, and a
/// socket that keeps the key takes nothing from the peer.
#[tokio::test(start_paused = true)]
async fn an_error_after_a_signed_fake_rewrites_then_stops_signing() {
    // Call 3 is the splice, call 4 the poll of the kernel, call 5 the poll
    // of the interface.
    for fail_at in [3, 4, 5] {
        let fake = Fake::new().fail_at(fail_at);
        let result = run(&fake, &signed_fake4()).await;
        assert_eq!(io_kind(result), io::ErrorKind::BrokenPipe);
        let calls = fake.calls();
        assert_eq!(
            calls[calls.len() - 2..],
            [C::Rewrite(4), C::Sign(false)],
            "{calls:?}"
        );
        assert!(!fake.signed.get());
        assert_eq!(fake.count(C::Ttl), 0);
    }
    // A failed call may still have set the key.
    let fake = Fake::new().fail_at(1);
    let result = run(&fake, &signed_fake4()).await;
    assert_eq!(io_kind(result), io::ErrorKind::BrokenPipe);
    assert_eq!(fake.calls(), [C::Memory, C::Sign(true), C::Sign(false)]);
    // The removal fails: so does the plan, before the rest is sent, and the
    // guard tries once more.
    let fake = Fake::new().fail_at(7);
    let result = run(&fake, &signed_fake4()).await;
    assert_eq!(io_kind(result), io::ErrorKind::BrokenPipe);
    let calls = fake.calls();
    assert_eq!(
        calls[calls.len() - 3..],
        [C::Rewrite(4), C::Sign(false), C::Sign(false)]
    );
    assert!(!fake.signed.get());

    // A timeout, and a cancellation.
    let fake = Fake::new().notsent(&[], 7);
    let result = run(&fake, &signed_fake4()).await;
    assert!(
        matches!(result, Err(ExecError::WaitSentTimeout { .. })),
        "{result:?}"
    );
    let calls = fake.calls();
    assert_eq!(calls[calls.len() - 2..], [C::Rewrite(4), C::Sign(false)]);
    let fake = Fake::new().notsent(&[], 7);
    let (plan, cfg) = (signed_fake4(), ExecConfig::default());
    let result = tokio::time::timeout(Duration::from_millis(5), execute(&fake, &plan, &cfg)).await;
    assert!(result.is_err(), "{result:?}");
    let calls = fake.calls();
    assert_eq!(calls[calls.len() - 2..], [C::Rewrite(4), C::Sign(false)]);

    // With both, the TTL comes back last.
    let mut p = fake4();
    p.steps.insert(1, Step::SetMd5Sig);
    let fake = Fake::new().notsent(&[], 7);
    assert!(run(&fake, &p).await.is_err());
    let calls = fake.calls();
    assert_eq!(
        calls[calls.len() - 3..],
        [C::Rewrite(4), C::Sign(false), C::SetTtl(64)]
    );
}

/// The page is rewritten only when the interface has let go of the fake
/// segment: the socket's send memory is back to what it was before the
/// plan. Until then a queue or the driver would send the real bytes in the
/// fake segment.
#[tokio::test(start_paused = true)]
async fn the_fake_is_rewritten_only_when_it_has_left_the_interface() {
    // 3 before the plan; the segment is held for three polls.
    let fake = Fake::new().memory(&[3, 900, 900, 900, 3]);
    let r = run(&fake, &fake4()).await.unwrap();
    assert_eq!(r.polls, [5]);
    assert_eq!(
        fake.calls(),
        [
            C::Memory,
            C::Ttl,
            C::SetTtl(8),
            C::Page(4),
            C::Splice(4),
            C::Notsent,
            C::Memory,
            C::Memory,
            C::Memory,
            C::Memory,
            C::Rewrite(4),
            C::SetTtl(64),
            C::Send(6)
        ]
    );

    // It never leaves: the plan fails, and the real bytes still go back on
    // the page before the TTL does.
    let fake = Fake::new().memory(&[3]);
    let stuck = Fake {
        memory: RefCell::new(
            std::iter::once(3)
                .chain(std::iter::repeat_n(900, 1000))
                .collect(),
        ),
        ..fake
    };
    let start = Instant::now();
    let result = run(&stuck, &fake4()).await;
    assert!(
        matches!(result, Err(ExecError::FakeNotOut { .. })),
        "{result:?}"
    );
    assert_eq!(start.elapsed(), Duration::from_millis(500));
    let calls = stuck.calls();
    assert_eq!(calls[calls.len() - 2..], [C::Rewrite(4), C::SetTtl(64)]);
}

/// A plan without a fake does not look at the send memory.
#[tokio::test]
async fn plans_without_a_fake_do_not_read_the_send_memory() {
    let fake = Fake::new();
    run(&fake, &disorder4()).await.unwrap();
    assert_eq!(fake.count(C::Memory), 0);
}

// ---- cancellation ----

#[tokio::test(start_paused = true)]
async fn cancellation_restores_ttl() {
    let fake = Fake::new().notsent(&[], 7);
    let cfg = ExecConfig::default();
    let plan = disorder4();
    let result = tokio::time::timeout(Duration::from_millis(5), execute(&fake, &plan, &cfg)).await;
    assert!(
        result.is_err(),
        "expected the outer timeout, got {result:?}"
    );
    // Polls at 0, 1 and 3 ms; the 4 ms sleep is cut by the timeout at 5 ms.
    assert_eq!(
        fake.calls(),
        [
            C::Ttl,
            C::SetTtl(1),
            C::Send(4),
            C::Notsent,
            C::Notsent,
            C::Notsent,
            C::SetTtl(64)
        ]
    );
    assert_eq!(fake.ttl.get(), 64);
}

// ---- partial writes ----

#[tokio::test]
async fn partial_write_clears_boundary_guarantee() {
    let fake = Fake::new().sends(&[2, 1]);
    let r = run(&fake, &split4()).await.unwrap();
    assert_eq!(r, report(&[4, 6], &[2, 1], &[1], false));
    assert_eq!(fake.calls(), [C::Send(4), C::Notsent, C::Send(6)]);
    assert_eq!(*fake.written.borrow(), DATA);
}
