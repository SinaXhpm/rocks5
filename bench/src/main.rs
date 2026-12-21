//! Loads a SOCKS5 server and tells what it cost the server.
//!
//!     rocks5-bench PROXY PID [--login USER:PASSWORD] [--target ADDRESS] MODE [N] [SECONDS]
//!     rocks5-bench target ADDRESS
//!
//! | Mode | Load |
//! |---|---|
//! | `down`, `up` | N streams at full speed |
//! | `open` | sessions opened and closed on N lanes |
//! | `idle` | N sessions that do nothing |
//! | `ping` | small messages back and forth on N sessions |
//! | `mixed` | N streams at full speed, and how long small messages take next to them |
//! | `slow` | N downloads that the clients read at 250 KB/s each, as phones do |
//! | `udp` | packets back and forth on N sessions |
//!
//! CPU time and memory are those of process PID and its children. Instead of a proxy, `direct` measures the
//! way without one. The target runs inside this program, or elsewhere with `target` and `--target`.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::thread::{scope, sleep, spawn};
use std::time::{Duration, Instant};

use rustix::net::{RecvFlags, recv};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CHUNK: usize = 256 * 1024;

/// The first byte of a session says what the target shall do.
const POUR: u8 = b'd';
const SWALLOW: u8 = b'u';
const ECHO: u8 = b'e';

struct Load {
    /// None: straight to the target.
    proxy: Option<SocketAddr>,
    login: Option<(String, String)>,
    target: SocketAddr,
    pid: u32,
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if let [word, addr] = &args[..]
        && word == "target"
    {
        serve_target(addr.parse().expect("an address"));
        loop {
            sleep(Duration::from_secs(3600));
        }
    }
    let mut option = |name: &str| {
        let at = args.iter().position(|arg| arg == name)?;
        args.drain(at..at + 2).nth(1)
    };
    let login = option("--login").map(|pair| {
        let (user, password) = pair.split_once(':').expect("USER:PASSWORD");
        (user.to_owned(), password.to_owned())
    });
    let target = option("--target").map(|addr| addr.parse().expect("an address"));
    let [proxy, pid, mode, rest @ ..] = &args[..] else { panic!("PROXY PID MODE [N] [SECONDS]") };
    let number = |i: usize, default: u64| rest.get(i).map_or(default, |n| n.parse().expect("a number"));
    let load = Load {
        proxy: (proxy != "direct").then(|| proxy.parse().expect("an address")),
        login,
        target: target.unwrap_or_else(|| serve_target("127.0.0.1:0".parse().expect("an address"))),
        pid: pid.parse().expect("a process"),
    };
    let time = Duration::from_secs(number(1, 4));
    match mode.as_str() {
        "down" => load.streams(number(0, 10) as usize, time, true, 0),
        "up" => load.streams(number(0, 10) as usize, time, false, 0),
        "mixed" => load.streams(number(0, 10) as usize, time, true, 16),
        "open" => load.open(number(0, 64) as usize, time),
        "idle" => load.idle(number(0, 5000) as usize),
        "ping" => load.ping(number(0, 64) as usize, time),
        "slow" => load.slow(number(0, 500) as usize, time),
        "udp" => load.udp(number(0, 8) as usize, time),
        other => panic!("unknown mode {other}"),
    }
    std::process::exit(0);
}

/// TCP sessions that do what their first byte says, and UDP packets that come back.
fn serve_target(addr: SocketAddr) -> SocketAddr {
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).expect("socket");
    socket.set_reuse_address(true).expect("reuse");
    socket.bind(&addr.into()).expect("bind");
    socket.listen(4096).expect("listen");
    let listener = TcpListener::from(socket);
    let addr = listener.local_addr().expect("address");
    spawn(move || {
        for stream in listener.incoming().flatten() {
            let _ = std::thread::Builder::new().stack_size(128 * 1024).spawn(move || serve(stream));
        }
    });
    let udp = UdpSocket::bind(addr).expect("udp");
    for _ in 0..2 {
        let udp = udp.try_clone().expect("clone");
        spawn(move || {
            let mut buf = [0; 2048];
            while let Ok((len, from)) = udp.recv_from(&mut buf) {
                let _ = udp.send_to(&buf[..len], from);
            }
        });
    }
    addr
}

fn serve(mut stream: TcpStream) {
    static ZEROS: [u8; CHUNK] = [0; CHUNK];
    let mut first = [0];
    if stream.read_exact(&mut first).is_err() {
        return;
    }
    match first[0] {
        POUR => while stream.write(&ZEROS).is_ok_and(|n| n > 0) {},
        SWALLOW => swallow(&stream, None),
        _ => {
            let _ = stream.set_nodelay(true);
            let mut buf = [0; 4096];
            while let Ok(n @ 1..) = stream.read(&mut buf) {
                if stream.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        }
    }
}

/// How [`swallow`] reads. On Linux the data is not even copied to this program, so that the generator costs as
/// little as possible.
#[cfg(any(target_os = "linux", target_os = "android"))]
const DISCARD: RecvFlags = RecvFlags::TRUNC;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const DISCARD: RecvFlags = RecvFlags::empty();

/// Reads everything that comes, and counts it.
fn swallow(stream: &TcpStream, count: Option<(&AtomicU64, &AtomicBool)>) {
    let mut buf = vec![0; 1 << 20];
    while let Ok((_, n @ 1..)) = recv(stream, &mut buf[..], DISCARD) {
        if let Some((total, going)) = count {
            total.fetch_add(n as u64, Relaxed);
            if !going.load(Relaxed) {
                return;
            }
        }
    }
}

/// Memory the machine could still give out, in bytes.
fn available() -> f64 {
    let text = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let line = text.lines().find(|line| line.starts_with("MemAvailable:")).unwrap_or_default().to_owned();
    line.split_whitespace().nth(1).and_then(|kb| kb.parse::<f64>().ok()).unwrap_or(0.0) * 1024.0
}

/// Memory of all TCP connections on this machine, both ends.
fn tcp_memory() -> f64 {
    let text = std::fs::read_to_string("/proc/net/sockstat").unwrap_or_default();
    let line = text.lines().find(|line| line.starts_with("TCP:")).unwrap_or_default().to_owned();
    line.rsplit(' ').next().and_then(|pages| pages.parse::<f64>().ok()).unwrap_or(0.0) * 4096.0
}

/// The value below which this part of all values lies.
fn at(sorted: &[Duration], part: f64) -> f64 {
    sorted.get((sorted.len() as f64 * part) as usize).map_or(f64::NAN, |time| time.as_secs_f64() * 1000.0)
}

impl Load {
    /// Everything a client says before its data, in one message, and how long the answer is.
    fn hello(&self, command: u8, target: SocketAddr) -> (Vec<u8>, usize) {
        if self.proxy.is_none() {
            return (Vec::new(), 0);
        }
        let SocketAddr::V4(target) = target else { panic!("IPv4 only") };
        let mut out = vec![5, 1, if self.login.is_some() { 2 } else { 0 }];
        if let Some((user, password)) = &self.login {
            out.extend([1, user.len() as u8]);
            out.extend(user.bytes().chain([password.len() as u8]).chain(password.bytes()));
        }
        out.extend([5, command, 0, 1]);
        out.extend(target.ip().octets());
        out.extend(target.port().to_be_bytes());
        (out, if self.login.is_some() { 14 } else { 12 })
    }

    fn peer(&self) -> SocketAddr {
        self.proxy.unwrap_or(self.target)
    }

    /// Opens a session that does `what`.
    fn session(&self, what: u8) -> TcpStream {
        let (mut hello, len) = self.hello(1, self.target);
        hello.push(what);
        self.talk(&hello, len).0
    }

    fn talk(&self, hello: &[u8], len: usize) -> (TcpStream, SocketAddr) {
        let mut stream = TcpStream::connect(self.peer()).expect("connect");
        stream.set_nodelay(true).expect("nodelay");
        stream.write_all(hello).expect("send");
        let mut answer = [0; 14];
        stream.read_exact(&mut answer[..len]).expect("answer");
        if len == 0 {
            return (stream, self.target);
        }
        let reply = &answer[len - 10..len];
        assert_eq!(reply[..2], [5, 0], "refused");
        let ip = Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]);
        (stream, SocketAddr::new(ip.into(), u16::from_be_bytes([reply[8], reply[9]])))
    }

    fn streams(&self, n: usize, time: Duration, down: bool, pings: usize) {
        let (total, going) = (AtomicU64::new(0), AtomicBool::new(true));
        let trips = std::sync::Mutex::new(Vec::new());
        scope(|s| {
            for _ in 0..n {
                let (total, going) = (&total, &going);
                s.spawn(move || {
                    if down {
                        swallow(&self.session(POUR), Some((total, going)));
                    } else {
                        let (mut stream, data) = (self.session(SWALLOW), vec![0; CHUNK]);
                        while going.load(Relaxed) {
                            total.fetch_add(stream.write(&data).expect("write") as u64, Relaxed);
                        }
                    }
                });
            }
            sleep(Duration::from_millis(700));
            for _ in 0..pings {
                let (going, trips) = (&going, &trips);
                s.spawn(move || {
                    let (mut stream, mut buf, mut mine) = (self.session(ECHO), [7; 100], Vec::new());
                    while going.load(Relaxed) {
                        let begin = Instant::now();
                        stream.write_all(&buf).expect("send");
                        stream.read_exact(&mut buf).expect("receive");
                        mine.push(begin.elapsed());
                        // Like a chat or a game: not all the time.
                        sleep(Duration::from_millis(5));
                    }
                    trips.lock().expect("lock").append(&mut mine);
                });
            }
            let (before, cpu, begin) = (total.load(Relaxed), self.cpu(), Instant::now());
            sleep(time);
            let bytes = (total.load(Relaxed) - before) as f64;
            let (cpu, time) = (self.cpu() - cpu, begin.elapsed().as_secs_f64());
            going.store(false, Relaxed);
            if pings > 0 {
                sleep(Duration::from_millis(100));
                let mut trips = std::mem::take(&mut *trips.lock().expect("lock"));
                trips.sort();
                println!(
                    "{:>6.2} ms median   {:>6.2} ms for 99%   {:.2} ms worst, next to {:.1} Gbit/s",
                    at(&trips, 0.5),
                    at(&trips, 0.99),
                    at(&trips, 1.0 - f64::EPSILON),
                    bytes * 8.0 / time / 1e9
                );
            } else {
                println!(
                    "{:>7.3} Gbit/s   {:>5.3} CPU-s per GB   {:>4.1} cores",
                    bytes * 8.0 / time / 1e9,
                    cpu / (bytes / 1e9),
                    cpu / time
                );
            }
            std::process::exit(0);
        });
    }

    fn open(&self, n: usize, time: Duration) {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .expect("runtime");
        let (mut hello, len) = self.hello(1, self.target);
        hello.extend([ECHO, b'x']);
        let (hello, peer) = (Arc::new(hello), self.peer());
        runtime.block_on(async {
            let mut lanes = tokio::task::JoinSet::new();
            let cpu = self.cpu();
            let begin = Instant::now();
            for _ in 0..n {
                let hello = hello.clone();
                lanes.spawn(async move {
                    let mut times = Vec::new();
                    while begin.elapsed() < time {
                        let start = Instant::now();
                        let mut stream = tokio::net::TcpStream::connect(peer).await.expect("connect");
                        // The end comes from our side with a reset, or we run out of ports.
                        stream.set_zero_linger().expect("linger");
                        stream.write_all(&hello).await.expect("send");
                        let mut answer = [0; 15];
                        stream.read_exact(&mut answer[..=len]).await.expect("answer");
                        assert_eq!(answer[len], b'x');
                        times.push(start.elapsed());
                    }
                    times
                });
            }
            let mut times = lanes.join_all().await.concat();
            let (cpu, time) = (self.cpu() - cpu, begin.elapsed().as_secs_f64());
            times.sort();
            println!(
                "{:>6.0} sessions/s   {:>5.3} ms CPU each   median {:.2} ms, 99% {:.2} ms",
                times.len() as f64 / time,
                cpu * 1000.0 / times.len() as f64,
                at(&times, 0.5),
                at(&times, 0.99)
            );
        });
    }

    fn idle(&self, n: usize) {
        let before = self.memory();
        let sessions: Vec<_> = (0..n).map(|_| self.session(ECHO)).collect();
        // Every session has done something, as real ones have.
        for stream in &sessions {
            (&*stream).write_all(b"hello").expect("send");
        }
        sleep(Duration::from_secs(1));
        let (cpu, after) = (self.cpu(), self.memory());
        sleep(Duration::from_secs(3));
        println!(
            "{:>6.2} KB per session   {:.2}% CPU while idle   ({:.1} MB empty, {:.1} MB with {n})",
            (after - before) / n as f64 / 1024.0,
            (self.cpu() - cpu) / 3.0 * 100.0,
            before / 1e6,
            after / 1e6
        );
    }

    fn ping(&self, n: usize, time: Duration) {
        let (count, going) = (AtomicU64::new(0), AtomicBool::new(true));
        scope(|s| {
            for _ in 0..n {
                let (count, going) = (&count, &going);
                s.spawn(move || {
                    let (mut stream, mut buf) = (self.session(ECHO), [7; 100]);
                    while going.load(Relaxed) {
                        stream.write_all(&buf).expect("send");
                        stream.read_exact(&mut buf).expect("receive");
                        count.fetch_add(1, Relaxed);
                    }
                });
            }
            sleep(Duration::from_millis(500));
            let (before, cpu, begin) = (count.load(Relaxed), self.cpu(), Instant::now());
            sleep(time);
            let trips = (count.load(Relaxed) - before) as f64;
            let (cpu, time) = (self.cpu() - cpu, begin.elapsed().as_secs_f64());
            going.store(false, Relaxed);
            println!("{:>6.0} round trips/s   {:>5.2} us CPU each", trips / time, cpu * 1e6 / trips);
        });
    }

    /// Downloads whose receivers are slower than the senders, so data piles up on the way.
    fn slow(&self, n: usize, time: Duration) {
        const SPEED: usize = 250_000;
        let (before, kernel, free) = (self.memory(), tcp_memory(), available());
        let sessions: Vec<_> = (0..n).map(|_| self.session(POUR)).collect();
        let (total, going) = (AtomicU64::new(0), AtomicBool::new(true));
        scope(|s| {
            for part in sessions.chunks(n.div_ceil(16)) {
                let (total, going) = (&total, &going);
                s.spawn(move || {
                    // A tenth of a second's worth from each, ten times a second.
                    let (mut buf, mut round) = (vec![0; SPEED / 10], Instant::now());
                    while going.load(Relaxed) {
                        for mut stream in part {
                            total.fetch_add(stream.read(&mut buf).expect("read") as u64, Relaxed);
                        }
                        round += Duration::from_millis(100);
                        sleep(round.saturating_duration_since(Instant::now()));
                    }
                });
            }
            sleep(Duration::from_secs(1));
            let (moved, cpu, begin) = (total.load(Relaxed), self.cpu(), Instant::now());
            sleep(time);
            let bytes = (total.load(Relaxed) - moved) as f64;
            let (cpu, time, memory) = (self.cpu() - cpu, begin.elapsed().as_secs_f64(), self.memory());
            let (kernel, used) = (tcp_memory() - kernel, free - available());
            going.store(false, Relaxed);
            // "In all" is what the whole machine gave up: the server, the kernel's buffers and pipes, and this
            // program's own connections. Minus the same without a proxy (`direct`), it is what the proxy costs.
            println!(
                "{:>6.1} KB per session   {:>7.1} KB in all   {:>7.1} KB in TCP buffers   {:.3} CPU-s per GB, \
                 {:.2} Gbit/s in all",
                (memory - before) / n as f64 / 1024.0,
                used / n as f64 / 1024.0,
                kernel / n as f64 / 1024.0,
                cpu / (bytes / 1e9),
                bytes * 8.0 / time / 1e9
            );
            std::process::exit(0);
        });
    }

    fn udp(&self, n: usize, time: Duration) {
        let (count, going) = (AtomicU64::new(0), AtomicBool::new(true));
        scope(|s| {
            for _ in 0..n {
                let (count, going) = (&count, &going);
                s.spawn(move || {
                    let (hello, len) = self.hello(3, "0.0.0.0:0".parse().expect("address"));
                    let (_control, relay) = self.talk(&hello, len);
                    let socket = UdpSocket::bind("0.0.0.0:0").expect("udp");
                    socket.connect(relay).expect("connect");
                    socket.set_read_timeout(Some(Duration::from_millis(100))).expect("timeout");
                    let SocketAddr::V4(to) = self.target else { return };
                    let mut packet = vec![0, 0, 0, 1];
                    packet.extend(to.ip().octets());
                    packet.extend(to.port().to_be_bytes());
                    packet.resize(1200, 7);
                    let mut buf = [0; 2048];
                    // 16 packets on their way at any time.
                    for _ in 0..16 {
                        let _ = socket.send(&packet);
                    }
                    while going.load(Relaxed) {
                        if socket.recv(&mut buf).is_ok() {
                            count.fetch_add(1, Relaxed);
                        }
                        let _ = socket.send(&packet);
                    }
                });
            }
            sleep(Duration::from_millis(500));
            let (before, cpu, begin) = (count.load(Relaxed), self.cpu(), Instant::now());
            sleep(time);
            let trips = (count.load(Relaxed) - before) as f64;
            let (cpu, time) = (self.cpu() - cpu, begin.elapsed().as_secs_f64());
            going.store(false, Relaxed);
            println!("{:>6.0} packet round trips/s   {:>5.2} us CPU each", trips / time, cpu * 1e6 / trips);
        });
    }

    /// The server and its children. Nothing if there is no server to watch.
    fn processes(&self) -> Vec<Vec<String>> {
        let stat = |pid: u32| {
            let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
            let (_, rest) = text.rsplit_once(')')?;
            Some(std::iter::once(pid.to_string()).chain(rest.split_whitespace().map(String::from)).collect())
        };
        let mut all: Vec<Vec<String>> = stat(self.pid).into_iter().collect();
        for entry in std::fs::read_dir("/proc").expect("/proc").flatten() {
            let pid = entry.file_name().to_str().and_then(|name| name.parse().ok());
            if let Some(fields) = pid.and_then(stat)
                && fields[2] == self.pid.to_string()
            {
                all.push(fields);
            }
        }
        all
    }

    fn cpu(&self) -> f64 {
        let number = |text: &String| text.parse::<u64>().unwrap_or(0);
        self.processes().iter().map(|fields| number(&fields[12]) + number(&fields[13])).sum::<u64>() as f64
            / 100.0
    }

    /// Memory that belongs to the server alone.
    fn memory(&self) -> f64 {
        let of = |pid: &str| {
            let text = std::fs::read_to_string(format!("/proc/{pid}/smaps_rollup")).unwrap_or_default();
            let line = text.lines().find(|line| line.starts_with("Pss:")).unwrap_or("Pss: 0 kB").to_owned();
            line.split_whitespace().nth(1).and_then(|kb| kb.parse::<f64>().ok()).unwrap_or(0.0) * 1024.0
        };
        self.processes().iter().map(|fields| of(&fields[0])).sum()
    }
}
