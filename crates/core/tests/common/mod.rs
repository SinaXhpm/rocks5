//! A proxy on loopback and the raw bytes to talk to it. Nothing here uses our own client or encoders, so a
//! mistake in them cannot hide one in the server.
#![allow(
    dead_code,
    missing_docs,
    clippy::type_complexity,
    unreachable_pub,
    clippy::unwrap_used,
    clippy::panic
)]

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rocks5_core::rules::{Action, Place, Protection, Rule, Rules};
use rocks5_core::{
    Accounts, Balance, Balances, BoxFuture, Builder, Change, Credentials, Denied, Engine, Found, Grant,
    Ledger, LookupError, Observer, Policy, Profile, Report, Resolve, Session, Settings,
};
use rocks5_net::{ListenOptions, Listener};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

pub const SOON: Duration = Duration::from_secs(5);

/// Settings that allow loopback, which a real server blocks.
pub fn open_settings() -> Settings {
    let mut rules =
        Rules { protection: Protection { private: false, ports: vec![25] }, ..Default::default() };
    let blocked = Rule { to: vec![Place::from_text("127.0.0.66").unwrap()], ..Rule::new(Action::Deny) };
    rules.list.push(blocked);
    Settings { rules, targets: true, ..Default::default() }
}

/// Accounts, a ledger and an observer, all in memory.
#[derive(Clone, Default)]
pub struct Store(Arc<StoreInner>);

#[derive(Default)]
pub struct StoreInner {
    pub users: Mutex<HashMap<Vec<u8>, (Vec<u8>, Arc<Policy>)>>,
    pub changes: Mutex<Vec<(Arc<str>, Change)>>,
    /// Up, down and cost by account, as the ledger has them.
    pub booked: Mutex<HashMap<Arc<str>, [u64; 3]>>,
    pub last: Mutex<(u64, u64)>,
    /// How many more reports fail after they were booked: the worst moment.
    pub lose_answers: AtomicU32,
    pub repeats: AtomicU32,
    pub sessions: Mutex<Vec<Session>>,
    /// Logins take this long and then fail, in milliseconds.
    pub hang: AtomicU64,
    /// Refreshing takes this long.
    pub slow_refresh: AtomicU64,
    /// Refreshes that have begun.
    pub refreshes: AtomicU32,
}

impl std::ops::Deref for Store {
    type Target = StoreInner;

    fn deref(&self) -> &StoreInner {
        &self.0
    }
}

impl Store {
    pub fn with(users: &[(&str, &str, Policy)]) -> Self {
        let store = Self::default();
        for (name, password, policy) in users {
            store.add(name, password, policy.clone());
        }
        store
    }

    pub fn add(&self, name: &str, password: &str, policy: Policy) {
        let entry = (password.as_bytes().to_vec(), Arc::new(policy));
        self.users.lock().unwrap().insert(name.as_bytes().to_vec(), entry);
    }

    pub fn booked(&self, name: &str) -> [u64; 3] {
        self.booked.lock().unwrap().get(name).copied().unwrap_or_default()
    }

    /// Waits for the session that ends next and returns it.
    pub async fn ended(&self) -> Session {
        for _ in 0..500 {
            if let Some(session) = self.sessions.lock().unwrap().pop() {
                return session;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("no session ended");
    }
}

impl Accounts for Store {
    fn login<'a>(&'a self, login: &'a Credentials<'a>) -> BoxFuture<'a, Result<Grant, Denied>> {
        Box::pin(async move {
            let hang = self.hang.load(SeqCst);
            if hang > 0 {
                tokio::time::sleep(Duration::from_millis(hang)).await;
                return Err(Denied::Unavailable);
            }
            let users = self.users.lock().unwrap();
            let (password, policy) = users.get(login.user).ok_or(Denied::BadLogin)?;
            if password != login.password {
                return Err(Denied::BadLogin);
            }
            let name = String::from_utf8_lossy(login.user);
            let mut policy = policy.clone();
            if let Balance::Left(all) = policy.balance {
                let used = self.booked(&name)[2] / 1000;
                Arc::make_mut(&mut policy).balance = Balance::Left(all.saturating_sub(used));
            }
            Ok(Grant { name: name.into(), policy })
        })
    }

    fn refresh<'a>(&'a self, names: &'a [Arc<str>]) -> BoxFuture<'a, Vec<(Arc<str>, Change)>> {
        let changes = std::mem::take(&mut *self.changes.lock().unwrap());
        assert!(changes.iter().all(|(name, _)| names.contains(name)));
        Box::pin(async move {
            self.refreshes.fetch_add(1, SeqCst);
            tokio::time::sleep(Duration::from_millis(self.slow_refresh.load(SeqCst))).await;
            changes
        })
    }
}

impl Ledger for Store {
    fn book<'a>(&'a self, report: &'a Report) -> BoxFuture<'a, io::Result<Balances>> {
        Box::pin(async move {
            let mut last = self.last.lock().unwrap();
            let mut booked = self.booked.lock().unwrap();
            if *last == (report.run, report.number) {
                self.repeats.fetch_add(1, SeqCst);
            } else {
                assert_eq!(report.number, last.1 + 1, "a report is missing");
                *last = (report.run, report.number);
                for usage in &report.usage {
                    let entry = booked.entry(usage.account.clone()).or_default();
                    *entry = [entry[0] + usage.up, entry[1] + usage.down, entry[2] + usage.cost];
                }
            }
            let lose = self.lose_answers.load(SeqCst);
            if lose > 0 {
                self.lose_answers.store(lose - 1, SeqCst);
                return Err(io::ErrorKind::ConnectionReset.into());
            }
            let users = self.users.lock().unwrap();
            let balance = |name: &Arc<str>| {
                let Balance::Left(all) = users.get(name.as_bytes())?.1.balance else { return None };
                Some((name.clone(), Balance::Left(all.saturating_sub(booked.get(name)?[2] / 1000))))
            };
            Ok(report.usage.iter().filter_map(|usage| balance(&usage.account)).collect())
        })
    }
}

impl Observer for Store {
    fn ended(&self, session: &Session) {
        self.sessions.lock().unwrap().insert(0, session.clone());
    }
}

/// Knows a few names under `.test`.
pub struct Names;

impl Resolve for Names {
    fn lookup<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Found, LookupError>> {
        let list: &[&str] = match name {
            "ok.test" => &["127.0.0.1"],
            "second.test" => &["::1", "127.0.0.9", "127.0.0.1"],
            "mixed.test" => &["127.0.0.66", "127.0.0.1"],
            "blocked.test" => &["127.0.0.66"],
            "slow.test" => &["127.0.0.1"],
            _ => &[],
        };
        let addresses: Vec<IpAddr> = list.iter().map(|ip| ip.parse().unwrap()).collect();
        Box::pin(async move {
            if name == "slow.test" {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            let keep = Duration::from_secs(60);
            if addresses.is_empty() { Err(LookupError::NoSuchName) } else { Ok(Found { addresses, keep }) }
        })
    }
}

pub struct Proxy {
    pub engine: Engine,
    pub addr: SocketAddr,
    pub store: Store,
}

impl Proxy {
    pub async fn start(settings: Settings, login: bool, store: Store) -> Self {
        Self::build(settings, login, store, |builder| builder).await
    }

    pub async fn build(
        settings: Settings,
        login: bool,
        store: Store,
        more: impl FnOnce(Builder) -> Builder,
    ) -> Self {
        let builder = Engine::builder()
            .settings(settings)
            .accounts(store.clone())
            .ledger(store.clone())
            .observer(store.clone())
            .resolver(Names);
        let engine = more(builder).build();
        let listener = Listener::bind("127.0.0.1:0".parse().unwrap(), &ListenOptions::default()).unwrap();
        let addr = listener.local_addr().unwrap();
        let serving = engine.clone();
        tokio::spawn(async move { serving.serve(listener, Profile { login, ..Default::default() }).await });
        Self { engine, addr, store }
    }

    /// Without a login.
    pub async fn open() -> Self {
        Self::start(open_settings(), false, Store::default()).await
    }

    pub async fn client(&self) -> Raw {
        Raw(TcpStream::connect(self.addr).await.unwrap())
    }

    /// Says what a SOCKS5 client says, and returns the reply's code.
    pub async fn connect(&self, login: Option<(&str, &str)>, request: &[u8]) -> (Raw, u8) {
        let mut client = self.client().await;
        client.hello(login).await;
        let code = client.request(request).await;
        (client, code)
    }
}

/// A client that sends and expects bytes.
pub struct Raw(pub TcpStream);

impl Raw {
    pub async fn send(&mut self, bytes: &[u8]) {
        self.0.write_all(bytes).await.unwrap();
    }

    pub async fn receive(&mut self, len: usize) -> Vec<u8> {
        let mut buf = vec![0; len];
        timeout(SOON, self.0.read_exact(&mut buf)).await.expect("nothing came").expect("hung up");
        buf
    }

    /// Reads until the connection ends with an error, as one that was broken off has to. Returns how much came.
    pub async fn until_cut_off(&mut self) -> usize {
        let mut buf = Vec::new();
        let end = timeout(SOON, self.0.read_to_end(&mut buf)).await.expect("not closed");
        assert!(end.is_err(), "looks complete after {} bytes", buf.len());
        buf.len()
    }

    /// Hangs up with an error.
    pub fn cut_off(self) {
        rocks5_net::cut_off(&self.0);
    }

    /// Everything until the server closes. A reset counts as a failure.
    pub async fn rest(&mut self) -> Vec<u8> {
        let mut buf = Vec::new();
        timeout(SOON, self.0.read_to_end(&mut buf)).await.expect("not closed").expect("reset");
        buf
    }

    pub async fn expect(&mut self, bytes: &[u8]) {
        assert_eq!(self.receive(bytes.len()).await, bytes);
    }

    pub async fn hello(&mut self, login: Option<(&str, &str)>) {
        match login {
            None => {
                self.send(&[5, 1, 0]).await;
                self.expect(&[5, 0]).await;
            }
            Some((user, password)) => {
                self.send(&[5, 1, 2]).await;
                self.expect(&[5, 2]).await;
                self.send(&login_message(user.as_bytes(), password.as_bytes())).await;
                self.expect(&[1, 0]).await;
            }
        }
    }

    /// Sends a request and returns the reply's code.
    pub async fn request(&mut self, request: &[u8]) -> u8 {
        self.send(request).await;
        self.reply().await.0
    }

    /// Reads a reply: the code and the address.
    pub async fn reply(&mut self) -> (u8, SocketAddr) {
        let head = self.receive(4).await;
        assert_eq!((head[0], head[2]), (5, 0));
        let ip: IpAddr = match head[3] {
            1 => <[u8; 4]>::try_from(self.receive(4).await).unwrap().into(),
            4 => <[u8; 16]>::try_from(self.receive(16).await).unwrap().into(),
            other => panic!("address type {other}"),
        };
        let port = self.receive(2).await;
        (head[1], SocketAddr::new(ip, u16::from_be_bytes([port[0], port[1]])))
    }
}

pub fn login_message(user: &[u8], password: &[u8]) -> Vec<u8> {
    [&[1, user.len() as u8][..], user, &[password.len() as u8], password].concat()
}

/// Type, address and port as SOCKS5 writes them.
pub fn address(host: &str, port: u16) -> Vec<u8> {
    let mut out = match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => [&[1][..], &ip.octets()].concat(),
        Ok(IpAddr::V6(ip)) => [&[4][..], &ip.octets()].concat(),
        Err(_) => [&[3, host.len() as u8][..], host.as_bytes()].concat(),
    };
    out.extend_from_slice(&port.to_be_bytes());
    out
}

pub fn request(command: u8, host: &str, port: u16) -> Vec<u8> {
    [&[5, command, 0][..], &address(host, port)].concat()
}

pub fn connect_to(addr: SocketAddr) -> Vec<u8> {
    request(1, &addr.ip().to_string(), addr.port())
}

/// Sends everything back.
pub async fn echo() -> SocketAddr {
    server(|mut stream| async move {
        let (mut reader, mut writer) = stream.split();
        let _ = tokio::io::copy(&mut reader, &mut writer).await;
        let _ = writer.shutdown().await;
    })
    .await
}

/// Sends zeros without end.
pub async fn source() -> SocketAddr {
    server(|mut stream| async move { while stream.write_all(&[0; 30_000]).await.is_ok() {} }).await
}

pub async fn server<F, R>(serve: F) -> SocketAddr
where
    F: Fn(TcpStream) -> R + Send + 'static,
    R: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(serve(stream));
        }
    });
    addr
}

/// A UDP socket that can send packets of any size: macOS sends 9 KB at most unless the buffer is larger.
pub async fn udp_socket(addr: impl tokio::net::ToSocketAddrs) -> UdpSocket {
    let socket = UdpSocket::bind(addr).await.unwrap();
    let _ = socket2::SockRef::from(&socket).set_send_buffer_size(1 << 18);
    socket
}

/// Sends every packet back to where it came from.
pub async fn udp_echo() -> SocketAddr {
    let socket = udp_socket("127.0.0.1:0").await;
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0; 65_535];
        while let Ok((len, from)) = socket.recv_from(&mut buf).await {
            let _ = socket.send_to(&buf[..len], from).await;
        }
    });
    addr
}
