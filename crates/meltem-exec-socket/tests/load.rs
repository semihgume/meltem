//! The executor on real sockets while the machine is busy: many plans at once with tasks that keep the runtime's
//! threads from polling in time, on one thread and on several; and the wait
//! for the kernel when nothing can leave the socket.

use std::time::{Duration, Instant};

use meltem_exec_socket::{ExecConfig, ExecError, Plan, Socket, Step, TokioSocket, execute};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::runtime::Builder;

/// Connections at a time.
const CONNECTIONS: usize = 200;

/// A connection with small buffers, so that little fills it.
async fn pair() -> (TcpStream, TcpStream) {
    let listening = TcpSocket::new_v4().unwrap();
    listening.set_recv_buffer_size(4096).unwrap();
    listening.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = listening.listen(1).unwrap();
    let addr = listener.local_addr().unwrap();
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_send_buffer_size(16 * 1024).unwrap();
    let (client, accepted) = tokio::join!(socket.connect(addr), listener.accept());
    let client = client.unwrap();
    client.set_nodelay(true).unwrap();
    (client, accepted.unwrap().0)
}

/// Write until neither side takes more; returns how much that was.
async fn fill(client: &TcpStream) -> usize {
    let chunk = [0u8; 4096];
    let (mut written, mut quiet) = (0, 0);
    while quiet < 5 {
        match client.try_write(&chunk) {
            Ok(n) => (written, quiet) = (written + n, 0),
            Err(_) => {
                quiet += 1;
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }
    }
    written
}

fn plan(data: Vec<u8>, steps: Vec<Step>) -> Plan {
    let mut plan = Plan::passthrough(data);
    plan.steps = steps;
    plan
}

/// Keeps the thread it runs on busy for `slice`, gives it up, and again.
async fn hog(until: Instant, slice: Duration) {
    while Instant::now() < until {
        let end = Instant::now() + slice;
        while Instant::now() < end {
            std::hint::spin_loop();
        }
        tokio::task::yield_now().await;
    }
}

/// One plan with a TTL of its own and two waits, on a connection whose peer
/// starts to read only after a while: until then nothing leaves the socket
/// and the plan has to wait. Every byte has to arrive and the TTL has to be
/// back. Returns the longest wait and its polls.
async fn one(n: usize) -> (Duration, u32) {
    let (client, mut server) = pair().await;
    let before = TokioSocket::new(&client).ttl().unwrap();
    let filler = fill(&client).await;
    let data: Vec<u8> = (0..1600).map(|i| (i * 7 + n) as u8).collect();
    let steps = vec![
        Step::WaitSent,
        Step::SetTtl(1),
        Step::Send(0..700),
        Step::WaitSent,
        Step::Restore,
        Step::Send(700..1600),
    ];
    let plan = plan(data.clone(), steps);
    let reader = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(20 + 10 * (n as u64 % 10))).await;
        let mut got = Vec::new();
        server.read_to_end(&mut got).await.map(|_| got)
    });
    let report = execute(&TokioSocket::new(&client), &plan, &ExecConfig::default())
        .await
        .unwrap_or_else(|e| panic!("connection {n}: {e}"));
    assert_eq!(report.parts, [700, 900], "connection {n}");
    assert_eq!(TokioSocket::new(&client).ttl().unwrap(), before);
    let mut client = client;
    client.shutdown().await.unwrap();
    let got = reader.await.unwrap().unwrap();
    assert_eq!(got.len(), filler + data.len(), "connection {n}");
    assert_eq!(got[filler..], data, "connection {n}");
    (report.took[0], report.polls[0])
}

async fn many(threads: usize) {
    // More hogs than threads: every thread is held up again and again.
    let until = Instant::now() + Duration::from_millis(800);
    let hogs: Vec<_> = (0..threads * 2)
        .map(|_| tokio::spawn(hog(until, Duration::from_millis(15))))
        .collect();
    let all: Vec<_> = (0..CONNECTIONS).map(|n| tokio::spawn(one(n))).collect();
    let mut waits = Vec::new();
    for task in all {
        waits.push(task.await.unwrap());
    }
    for h in hogs {
        h.await.unwrap();
    }
    let waited = waits.iter().filter(|(_, polls)| *polls > 1).count();
    let longest = waits.iter().map(|(took, _)| *took).max().unwrap();
    println!("{threads} threads: {waited} of {CONNECTIONS} plans waited, at most {longest:?}");
    // Else this showed nothing.
    assert!(waited > CONNECTIONS / 2, "{waited}");
}

#[test]
fn plans_go_out_whole_on_one_busy_thread() {
    let rt = Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(many(1));
}

#[test]
fn plans_go_out_whole_on_several_busy_threads() {
    let rt = Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(many(4));
}

/// The peer does not read and its window is full: nothing leaves, and the
/// wait ends at its limit, not much later, also on a busy thread.
#[test]
fn a_wait_for_a_full_window_ends_at_its_limit() {
    let rt = Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let hog = tokio::spawn(hog(
            Instant::now() + Duration::from_millis(900),
            Duration::from_millis(15),
        ));
        let mut tasks = Vec::new();
        for _ in 0..20 {
            tasks.push(tokio::spawn(async {
                let (client, _server) = pair().await;
                fill(&client).await;
                let started = Instant::now();
                let plan = plan(Vec::new(), vec![Step::WaitSent]);
                let result =
                    execute(&TokioSocket::new(&client), &plan, &ExecConfig::default()).await;
                (result, started.elapsed())
            }));
        }
        for t in tasks {
            let (result, took) = t.await.unwrap();
            assert!(
                matches!(result, Err(ExecError::WaitSentTimeout { notsent, .. }) if notsent > 0),
                "{result:?}"
            );
            assert!(took >= Duration::from_millis(500), "{took:?}");
            assert!(took < Duration::from_millis(1000), "{took:?}");
        }
        hog.await.unwrap();
    });
}
