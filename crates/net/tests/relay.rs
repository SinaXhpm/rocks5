//! The relay against real sockets: what goes in must come out, and every byte must be counted once.
#![allow(missing_docs, clippy::unwrap_used, clippy::panic)]

use std::future::pending;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering::SeqCst};
use std::time::{Duration, Instant};

use rocks5_net::{Any, Ended, Gate, Open, Permit, RelayOptions, Stream, Way, Why, close_gently, relay};
use socket2::SockRef;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

async fn pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (a, b) = tokio::join!(TcpStream::connect(listener.local_addr().unwrap()), listener.accept());
    (a.unwrap(), b.unwrap().0)
}

/// A relay between two outer ends: returns the client's end, the target's end and the running relay.
async fn start<G: Gate + Send + Sync + 'static>(
    gate: Arc<G>,
    options: RelayOptions,
    generic: bool,
) -> (TcpStream, TcpStream, JoinHandle<Ended>) {
    let ((client, mut inner_client), (target, mut inner_target)) = (pair().await, pair().await);
    let running = tokio::spawn(async move {
        if generic {
            let mut boxed: Box<dyn Stream> = Box::new(Any(inner_target));
            relay(&mut Any(inner_client), &mut boxed, &*gate, options, pin!(pending())).await
        } else {
            relay(&mut inner_client, &mut inner_target, &*gate, options, pin!(pending())).await
        }
    });
    (client, target, running)
}

/// Bytes that show at once if one is missing, doubled or in the wrong place.
fn pattern(seed: u64, at: u64) -> u8 {
    (at ^ (at >> 8) ^ (at >> 16) ^ seed).wrapping_mul(0x9e37_79b9) as u8
}

struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % sides
    }
}

async fn send(mut to: impl AsyncWrite + Unpin, seed: u64, total: u64, from: u64) {
    let mut dice = Dice(seed * 7919 + 1);
    let mut at = from;
    while at < total {
        let sides = 1 << dice.roll(18);
        let n = (1 + dice.roll(sides)).min(total - at);
        let chunk: Vec<u8> = (at..at + n).map(|i| pattern(seed, i)).collect();
        to.write_all(&chunk).await.unwrap();
        at += n;
        if dice.roll(50) == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
    to.shutdown().await.unwrap();
}

async fn receive(mut from: impl AsyncRead + Unpin, seed: u64) -> u64 {
    let mut dice = Dice(seed * 104_729 + 3);
    let mut buf = vec![0; 200_000];
    let mut at = 0;
    loop {
        let most = 1 + dice.roll(buf.len() as u64) as usize;
        let n = from.read(&mut buf[..most]).await.unwrap();
        if n == 0 {
            return at;
        }
        for (i, byte) in buf[..n].iter().enumerate() {
            assert_eq!(*byte, pattern(seed, at + i as u64), "wrong byte at {}", at + i as u64);
        }
        at += n as u64;
        if dice.roll(40) == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_directions_arrive_intact() {
    let mut all = tokio::task::JoinSet::new();
    for (round, (generic, splice)) in
        [(false, true), (false, false), (true, true)].into_iter().cycle().take(24).enumerate()
    {
        all.spawn(async move {
            let (seed, up, down) = (round as u64 + 1, 3_000_000 + round as u64, 5_000_000 - round as u64);
            let early: Vec<u8> = (0..700).map(|i| pattern(seed, i)).collect();
            let options = RelayOptions { early, splice, ..Default::default() };
            let (client, target, running) = start(Arc::new(Open), options, generic).await;
            let ((cr, cw), (tr, tw)) = (client.into_split(), target.into_split());
            let (_, _, got_up, got_down) = tokio::join!(
                send(cw, seed, up, 700),
                send(tw, seed + 100, down, 0),
                receive(tr, seed),
                receive(cr, seed + 100)
            );
            assert_eq!((got_up, got_down), (up, down));
            assert_eq!(
                running.await.unwrap(),
                Ended { up, down, up_done: true, down_done: true, why: Why::Finished }
            );
        });
    }
    while let Some(done) = all.join_next().await {
        done.unwrap();
    }
}

/// "Urgent" data is a relic, but anyone can send it, and splice stops in front of it.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_urgent_byte_does_not_stop_a_stream() {
    let (mut client, target, running) = start(Arc::new(Open), RelayOptions::default(), false).await;
    let mut target = target;
    let sending = tokio::spawn(async move {
        for _ in 0..10 {
            target.write_all(&[1; 500_000]).await.unwrap();
            target.writable().await.unwrap();
            let _ = SockRef::from(&target).send_out_of_band(b"!");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        target.write_all(b"end").await.unwrap();
        target.shutdown().await.unwrap();
        target
    });
    let mut got = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), client.read_to_end(&mut got))
        .await
        .expect("stuck")
        .unwrap();
    assert_eq!(got.iter().filter(|byte| **byte == 1).count(), 5_000_000);
    assert!(got.ends_with(b"end"));
    drop((client, sending.await.unwrap()));
    running.await.unwrap();
}

#[tokio::test]
async fn data_behind_an_urgent_byte_does_not_wait_for_more() {
    let (mut client, mut target, _relay) = start(Arc::new(Open), RelayOptions::default(), false).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    let mut got = [0; 6];
    for _ in 0..2 {
        // Old programs send this to abort a transfer. Nothing follows, so nothing else can push it on.
        target.write_all(b"one").await.unwrap();
        SockRef::from(&target).send_out_of_band(b"!").unwrap();
        target.write_all(b"two").await.unwrap();
        let read = tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut got)).await;
        read.expect("the rest is stuck").unwrap();
        assert_eq!(&got, b"onetwo");
    }
}

#[tokio::test]
async fn who_is_cut_off_gets_an_error() {
    let (mut near, far) = pair().await;
    near.write_all(b"half a file").await.unwrap();
    let mut far = far;
    far.read_exact(&mut [0; 11]).await.unwrap();
    rocks5_net::cut_off(&near);
    drop(near);
    assert!(far.read(&mut [0; 1]).await.is_err());
}

#[tokio::test]
async fn one_side_can_finish_first() {
    let (mut client, mut target, running) = start(Arc::new(Open), RelayOptions::default(), false).await;
    client.write_all(b"question").await.unwrap();
    client.shutdown().await.unwrap();
    let mut question = Vec::new();
    target.read_to_end(&mut question).await.unwrap();
    assert_eq!(question, b"question");
    tokio::time::sleep(Duration::from_millis(50)).await;
    target.write_all(b"answer").await.unwrap();
    drop(target);
    let mut answer = Vec::new();
    client.read_to_end(&mut answer).await.unwrap();
    assert_eq!(answer, b"answer");
    assert_eq!(
        running.await.unwrap(),
        Ended { up: 8, down: 6, up_done: true, down_done: true, why: Why::Finished }
    );
}

/// Lets `left` bytes through and keeps the books.
#[derive(Default)]
struct Budget {
    left: AtomicI64,
    granted: AtomicU64,
    returned: AtomicU64,
    moved: AtomicU64,
    per_permit: usize,
}

impl Budget {
    fn new(left: i64, per_permit: usize) -> Arc<Self> {
        Arc::new(Self { left: left.into(), per_permit, ..Default::default() })
    }

    fn check(&self) {
        assert_eq!(self.granted.load(SeqCst), self.returned.load(SeqCst) + self.moved.load(SeqCst));
    }
}

impl Gate for Budget {
    fn ask(&self, _: Way, want: usize) -> Permit {
        let want = want.min(self.per_permit) as i64;
        let before = self.left.try_update(SeqCst, SeqCst, |left| Some(left - want.min(left))).unwrap();
        let n = want.min(before) as u64;
        self.granted.fetch_add(n, SeqCst);
        if n == 0 { Permit::Stop } else { Permit::Go(n as usize) }
    }

    fn give_back(&self, _: Way, bytes: usize) {
        self.returned.fetch_add(bytes as u64, SeqCst);
        self.left.fetch_add(bytes as i64, SeqCst);
    }

    fn moved(&self, _: Way, bytes: usize) {
        self.moved.fetch_add(bytes as u64, SeqCst);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_budget_is_used_to_the_last_byte_and_not_beyond() {
    for (generic, splice) in [(false, true), (false, false), (true, false)] {
        for budget in [1, 65_535, 10_000_001] {
            let gate = Budget::new(budget, usize::MAX);
            let options = RelayOptions { splice, ..Default::default() };
            let (client, mut target, running) = start(gate.clone(), options, generic).await;
            let feeding = tokio::spawn(async move { while target.write_all(&[7; 50_000]).await.is_ok() {} });
            let mut client = client;
            let mut got = 0;
            let mut buf = vec![0; 1 << 16];
            while let Ok(n @ 1..) = client.read(&mut buf).await {
                got += n as i64;
            }
            let ended = running.await.unwrap();
            assert_eq!((got, ended.down, ended.why), (budget, budget as u64, Why::Stopped));
            gate.check();
            feeding.await.unwrap();
        }
    }
}

#[tokio::test]
async fn bytes_that_never_arrived_are_given_back() {
    // The client reads nothing, so data piles up in the relay, and then the relay is dropped.
    for splice in [true, false] {
        let gate = Budget::new(i64::MAX, usize::MAX);
        let options = RelayOptions { splice, ..Default::default() };
        let (_client, mut target, running) = start(gate.clone(), options, false).await;
        let _ = tokio::time::timeout(Duration::from_millis(400), async {
            while target.write_all(&[1; 100_000]).await.is_ok() {}
        })
        .await;
        assert!(
            gate.granted.load(SeqCst) > gate.returned.load(SeqCst) + gate.moved.load(SeqCst),
            "nothing piled up"
        );
        running.abort();
        assert!(running.await.is_err());
        gate.check();
    }
}

#[tokio::test]
async fn a_gate_can_slow_a_stream_down() {
    struct Slow(Arc<AtomicU64>);
    impl Gate for Slow {
        fn ask(&self, _: Way, _: usize) -> Permit {
            // Every second question is told to wait.
            if self.0.fetch_add(1, SeqCst).is_multiple_of(2) {
                Permit::Wait(Duration::from_millis(20))
            } else {
                Permit::Go(1000)
            }
        }
    }
    let (client, mut target, running) =
        start(Arc::new(Slow(Arc::default())), RelayOptions::default(), false).await;
    let begin = Instant::now();
    target.write_all(&[0; 10_000]).await.unwrap();
    target.shutdown().await.unwrap();
    let mut client = client;
    let mut got = Vec::new();
    client.read_to_end(&mut got).await.unwrap();
    drop(client);
    assert_eq!(got.len(), 10_000);
    let time = begin.elapsed();
    // Ten permits, and a wait of 20 ms before each.
    assert!(time > Duration::from_millis(190), "{time:?}");
    running.await.unwrap();
}

/// An HTTP server that refuses an upload answers, then hangs up while the client still sends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_before_a_reset_still_arrives() {
    for _ in 0..20 {
        let ((mut client, mut inner_client), (mut target, mut inner_target)) = (pair().await, pair().await);
        let running = tokio::spawn(async move {
            let ended =
                relay(&mut inner_client, &mut inner_target, &Open, RelayOptions::default(), pin!(pending()))
                    .await;
            drop(inner_target);
            close_gently(&mut inner_client, Duration::from_secs(2)).await;
            ended
        });
        target.write_all(b"413 too large").await.unwrap();
        target.set_zero_linger().ok();
        let (mut reader, mut writer) = client.split();
        let mut answer = [0; 13];
        let (_, got) = tokio::join!(
            async {
                for _ in 0..40 {
                    if writer.write_all(&[0; 10_000]).await.is_err() {
                        break;
                    }
                }
                drop(target);
                tokio::time::sleep(Duration::from_millis(5)).await;
                let _ = writer.write_all(&[0; 10_000]).await;
                let _ = writer.shutdown().await;
            },
            async {
                tokio::time::sleep(Duration::from_millis(20)).await;
                reader.read_exact(&mut answer).await
            }
        );
        got.unwrap();
        assert_eq!(&answer, b"413 too large");
        assert!(matches!(running.await.unwrap().why, Why::Target(_)));
    }
}

#[tokio::test]
async fn silence_ends_a_session() {
    let idle = Some(Duration::from_millis(100));
    let half_closed = Duration::from_millis(60);
    let options = RelayOptions { idle, half_closed, ..Default::default() };
    let (mut client, mut target, running) = start(Arc::new(Open), options.clone(), false).await;
    // Traffic keeps it alive well past the limit.
    for _ in 0..10 {
        client.write_all(b"x").await.unwrap();
        target.read_exact(&mut [0]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    let begin = Instant::now();
    assert_eq!(running.await.unwrap().why, Why::Idle);
    assert!(begin.elapsed() < Duration::from_secs(5));

    let (mut client, _target, running) = start(Arc::new(Open), options, false).await;
    client.shutdown().await.unwrap();
    assert_eq!(running.await.unwrap().why, Why::HalfClosed);
}

/// Knows how much was read and has not been handed over yet.
#[derive(Default)]
struct Waiting(std::sync::atomic::AtomicUsize);

impl Gate for Waiting {
    fn ask(&self, _: Way, want: usize) -> Permit {
        self.0.fetch_add(want, SeqCst);
        Permit::Go(want)
    }

    fn give_back(&self, _: Way, bytes: usize) {
        self.0.fetch_sub(bytes, SeqCst);
    }

    fn moved(&self, _: Way, bytes: usize) {
        self.0.fetch_sub(bytes, SeqCst);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn little_waits_in_memory_for_a_slow_receiver() {
    let gate = Arc::new(Waiting::default());
    let (mut client, mut target, _relay) = start(gate.clone(), RelayOptions::default(), false).await;
    tokio::spawn(async move { while target.write_all(&[7; 30_000]).await.is_ok() {} });
    let (mut buf, mut samples) = (vec![0; 64 * 1024], Vec::new());
    for round in 0..150 {
        // About 3 MB/s, as over a good mobile network.
        tokio::time::sleep(Duration::from_millis(20)).await;
        if round >= 50 {
            samples.push(gate.0.load(SeqCst));
        }
        client.read_exact(&mut buf).await.unwrap();
    }
    samples.sort_unstable();
    // At the moment of looking, the relay can be busy with the next piece.
    assert!(samples[90] <= 8 * 1024 && samples.iter().any(|n| *n > 0), "{samples:?}");
}

#[tokio::test]
async fn a_stop_signal_ends_an_idle_session() {
    let ((_client, mut inner_client), (_target, mut inner_target)) = (pair().await, pair().await);
    let stop = tokio::time::sleep(Duration::from_millis(50));
    let ended = relay(&mut inner_client, &mut inner_target, &Open, RelayOptions::default(), pin!(stop)).await;
    assert_eq!(ended, Ended { up: 0, down: 0, up_done: false, down_done: false, why: Why::Stopped });
}

#[tokio::test]
async fn a_broken_connection_is_blamed_on_the_right_side() {
    for client_breaks in [true, false] {
        let (client, target, running) = start(Arc::new(Open), RelayOptions::default(), false).await;
        let (breaks, stays) = if client_breaks { (client, target) } else { (target, client) };
        breaks.set_zero_linger().unwrap();
        drop(breaks);
        let why = running.await.unwrap().why;
        assert_eq!(matches!(why, Why::Client(_)), client_breaks, "{why:?}");
        assert_eq!(matches!(why, Why::Target(_)), !client_breaks, "{why:?}");
        drop(stays);
    }
}
