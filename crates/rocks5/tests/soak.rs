//! Everything at once for a while: thousands of idle sessions, short ones, streams, packets and broken
//! clients. Afterwards nothing may be left over, and every byte must be accounted for.
//!
//!     SECONDS=60 IDLE=5000 cargo test -p rocks5 --profile checked --test soak -- --ignored --nocapture
#![cfg(target_os = "linux")]
#![allow(missing_docs, clippy::unwrap_used, clippy::panic, clippy::print_stderr)]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

use common::{Place, echo, round_trip};
use rocks5_client::Proxy;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::task::JoinSet;

#[derive(Default)]
struct Count {
    up: AtomicU64,
    down: AtomicU64,
    sessions: AtomicU64,
    packets: AtomicU64,
    broken: AtomicU64,
    going: AtomicBool,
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

/// Sessions of every size, one after the other.
async fn short(proxy: Proxy, target: SocketAddr, count: Arc<Count>, seed: u64) {
    let mut dice = Dice(seed);
    while count.going.load(Relaxed) {
        let sides = 1 << dice.roll(19);
        let size = dice.roll(sides) as usize + 1;
        round_trip(&proxy, target, size).await.unwrap_or_else(|e| panic!("{size} bytes: {e}"));
        count.up.fetch_add(size as u64, Relaxed);
        count.down.fetch_add(size as u64, Relaxed);
        count.sessions.fetch_add(1, Relaxed);
    }
}

async fn stream(proxy: Proxy, target: SocketAddr, count: Arc<Count>) {
    let (mut reader, mut writer) = proxy.connect(target).await.unwrap().into_split();
    let sending = count.clone();
    let sender = tokio::spawn(async move {
        let data = vec![3; 256 * 1024];
        while sending.going.load(Relaxed) {
            writer.write_all(&data).await.unwrap();
            sending.up.fetch_add(data.len() as u64, Relaxed);
        }
        writer.shutdown().await.unwrap();
    });
    let mut buf = vec![0; 256 * 1024];
    while let Ok(n @ 1..) = reader.read(&mut buf).await {
        assert!(buf[..n].iter().all(|byte| *byte == 3));
        count.down.fetch_add(n as u64, Relaxed);
    }
    sender.await.unwrap();
}

async fn packets(proxy: Proxy, target: SocketAddr, count: Arc<Count>) {
    let udp = proxy.udp().await.unwrap();
    let mut buf = [0; 2000];
    while count.going.load(Relaxed) {
        udp.send_to(&[9; 1200], target).await.unwrap();
        let back = tokio::time::timeout(Duration::from_secs(2), udp.recv_from(&mut buf)).await;
        assert_eq!(back.expect("a packet was lost").unwrap().0, 1200);
        count.up.fetch_add(1200, Relaxed);
        count.down.fetch_add(1200, Relaxed);
        count.packets.fetch_add(1, Relaxed);
    }
}

/// Clients that send nonsense or hang up at any point. They cause no traffic.
async fn broken(addr: SocketAddr, count: Arc<Count>, seed: u64) {
    let mut dice = Dice(seed);
    let good = b"\x05\x01\x02\x01\x04soak\x05wrong\x05\x01\x00\x01\x7f\x00\x00\x01\x00\x50";
    while count.going.load(Relaxed) {
        let Ok(mut stream) = TcpStream::connect(addr).await else { continue };
        let mut bytes = good.to_vec();
        for _ in 0..dice.roll(4) {
            let at = dice.roll(bytes.len() as u64) as usize;
            bytes[at] = dice.roll(256) as u8;
        }
        bytes.truncate(dice.roll(bytes.len() as u64 + 1) as usize);
        let _ = stream.write_all(&bytes).await;
        if dice.roll(2) == 0 {
            let _ = stream.set_zero_linger();
        } else {
            let _ = tokio::time::timeout(Duration::from_millis(5), stream.read(&mut [0; 64])).await;
        }
        count.broken.fetch_add(1, Relaxed);
    }
}

fn number(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|text| text.parse().ok()).unwrap_or(default)
}

/// Open files and memory in kB of a process.
fn usage(pid: u32) -> (usize, u64) {
    let files = std::fs::read_dir(format!("/proc/{pid}/fd")).unwrap().count();
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let line = status.lines().find(|line| line.starts_with("VmRSS:")).unwrap();
    (files, line.split_whitespace().nth(1).unwrap().parse().unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "takes a while"]
async fn everything_at_once() {
    let _ = rocks5_net::raise_open_files();
    let (seconds, idle) = (number("SECONDS", 15), number("IDLE", 2000));
    let target = echo().await;
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let packet_target = udp.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0; 2000];
        while let Ok((len, from)) = udp.recv_from(&mut buf).await {
            let _ = udp.send_to(&buf[..len], from).await;
        }
    });

    let mut place = Place::new("soak");
    place.write("[log]\nsessions = true\n[limits]\nhandshake = \"2s\"");
    let login = place.add("soak", "--quota 100TB");
    place.serve();
    let pid = place.running[0].id();
    let proxy = place.proxy(&login);
    round_trip(&proxy, target, 1).await.unwrap();
    let before = usage(pid);

    let count = Arc::new(Count::default());
    count.up.store(1, Relaxed);
    count.down.store(1, Relaxed);
    count.going.store(true, Relaxed);
    let mut sleeping = Vec::new();
    for _ in 0..idle {
        sleeping.push(proxy.connect(target).await.unwrap());
    }
    let full = usage(pid);
    let mut work = JoinSet::new();
    for i in 1..=24 {
        work.spawn(short(proxy.clone(), target, count.clone(), i * 7919));
        if i <= 3 {
            work.spawn(stream(proxy.clone(), target, count.clone()));
        }
        if i <= 4 {
            work.spawn(packets(proxy.clone(), packet_target, count.clone()));
        }
        if i <= 8 {
            work.spawn(broken(place.addr, count.clone(), i * 104_729));
        }
    }
    let (begin, going) = (Instant::now(), count.clone());
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(seconds)).await;
        going.going.store(false, Relaxed);
    });
    while let Some(done) = work.join_next().await {
        done.unwrap();
    }
    // The sleepers are still there.
    for mut stream in sleeping {
        stream.write_all(b"awake").await.unwrap();
        let mut back = [0; 5];
        stream.read_exact(&mut back).await.unwrap();
        count.up.fetch_add(5, Relaxed);
        count.down.fetch_add(5, Relaxed);
    }
    let time = begin.elapsed().as_secs_f64();

    // Broken clients that were left hanging take up to the handshake's time, and wrong logins that of the guard.
    let (end, mut status) = (Instant::now(), String::new());
    while end.elapsed() < Duration::from_secs(25) && !status.contains("\n0 connections open") {
        tokio::time::sleep(Duration::from_millis(500)).await;
        status = place.run("status");
    }
    let after = usage(pid);
    place.run("stop");
    assert!(place.running[0].wait().unwrap().success());
    let (up, down) = (count.up.load(Relaxed), count.down.load(Relaxed));
    eprintln!(
        "{time:.0} s: {} sessions, {:.1} GB, {} packets, {} broken clients\n\
         files {} -> {} -> {}, memory {} -> {} -> {} kB",
        count.sessions.load(Relaxed),
        (up + down) as f64 / 1e9,
        count.packets.load(Relaxed),
        count.broken.load(Relaxed),
        before.0,
        full.0,
        after.0,
        before.1,
        full.1,
        after.1
    );
    assert!(status.contains("\n0 connections open"), "{status}");
    // Unused kernel pipes stay open for the next stream: at most 64 of them.
    assert!(after.0 <= before.0 + 128, "files were left open: {} to {}", before.0, after.0);
    assert_eq!(place.total("soak"), (up, down));
    let log = place.log();
    assert!(
        !log.contains("panicked"),
        "{}",
        log.lines().filter(|line| line.contains("panick")).collect::<String>()
    );
    assert!(!log.contains("wrong\""), "a password is in the log");
}
