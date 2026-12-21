//! Accounts under load: every byte counted once, every limit kept, nothing secret in the log.
#![allow(missing_docs, clippy::unwrap_used, clippy::panic)]

mod common;

use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use common::{Proxy, Store, connect_to, echo, login_message, open_settings, request, source};
use rocks5_core::{
    Balance, Balances, BoxFuture, Change, Denied, Destination, End, Engine, Failure, Found, Ledger,
    LookupError, Policy, Profile, Reached, Report, Resolve, Route, Settings,
};
use rocks5_net::Why;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const ALICE: Option<(&str, &str)> = Some(("alice", "S3cretPw"));

fn store(policy: Policy) -> Store {
    Store::with(&[("alice", "S3cretPw", policy)])
}

async fn drain(client: &mut common::Raw) -> u64 {
    let mut buf = vec![0; 1 << 16];
    let mut got = 0;
    while let Ok(n @ 1..) = client.0.read(&mut buf).await {
        got += n as u64;
    }
    got
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_balance_is_used_to_the_last_byte_by_many_sessions() {
    const BALANCE: u64 = 20_000_003;
    let target = source().await;
    let proxy = Proxy::start(
        open_settings(),
        true,
        store(Policy { balance: Balance::Left(BALANCE), ..Policy::unlimited() }),
    )
    .await;
    // The ledger loses answers on the way, so reports come twice.
    proxy.store.lose_answers.store(3, SeqCst);
    let mut clients = Vec::new();
    for _ in 0..8 {
        let (client, code) = proxy.connect(ALICE, &connect_to(target)).await;
        assert_eq!(code, 0);
        clients.push(client);
    }
    let mut all = tokio::task::JoinSet::new();
    for mut client in clients {
        all.spawn(async move { drain(&mut client).await });
    }
    let got: u64 = all.join_all().await.into_iter().sum();
    assert_eq!(got, BALANCE);
    for _ in 0..8 {
        assert_eq!(proxy.store.ended().await.end, End::Relayed(Why::Stopped));
    }
    while proxy.engine.report().await.is_err() {}
    assert_eq!(proxy.store.booked("alice"), [0, BALANCE, BALANCE * 1000]);
    assert!(proxy.store.repeats.load(SeqCst) > 0);

    // Nothing left, so no login. More balance, and it works again.
    let mut client = proxy.client().await;
    client.send(&[&[5, 1, 2][..], &login_message(b"alice", b"S3cretPw")].concat()).await;
    client.expect(&[5, 2, 1, 1]).await;
    assert_eq!(proxy.store.ended().await.end, End::Denied(Denied::NoBalance));
    proxy.store.add(
        "alice",
        "S3cretPw",
        Policy { balance: Balance::Left(BALANCE + 1000), ..Policy::unlimited() },
    );
    let (mut client, code) = proxy.connect(ALICE, &connect_to(target)).await;
    assert_eq!((code, drain(&mut client).await), (0, 1000));
}

#[tokio::test]
async fn a_slow_client_still_gets_what_was_paid_for() {
    const BALANCE: u64 = 600_000;
    let target = source().await;
    let policy = Policy { balance: Balance::Left(BALANCE), ..Policy::unlimited() };
    let proxy = Proxy::start(open_settings(), true, store(policy)).await;
    // With so little room, most of it waits in the server's socket.
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(8 * 1024).unwrap();
    let mut client = common::Raw(socket.connect(proxy.addr).await.unwrap());
    client.hello(ALICE).await;
    assert_eq!(client.request(&connect_to(target)).await, 0);
    let (mut got, mut buf) = (0, vec![0; 8 * 1024]);
    let end = loop {
        match client.0.read(&mut buf).await {
            Ok(0) => break "looks complete",
            Ok(n) => got += n as u64,
            Err(_) => break "cut off",
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    };
    assert_eq!((got, end), (BALANCE, "cut off"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_clients_see_is_what_is_booked() {
    let target = echo().await;
    let policy = Policy { weight_up: 700, balance: Balance::Left(1 << 40), ..Policy::unlimited() };
    let proxy = Arc::new(Proxy::start(open_settings(), true, store(policy)).await);
    let mut all = tokio::task::JoinSet::new();
    for i in 0..40_usize {
        let proxy = proxy.clone();
        all.spawn(async move {
            let (client, code) = proxy.connect(ALICE, &connect_to(target)).await;
            assert_eq!(code, 0);
            let size = i * 9973 + 1;
            let (mut reader, mut writer) = client.0.into_split();
            let sending = async {
                writer.write_all(&vec![7; size]).await.unwrap();
                writer.shutdown().await.unwrap();
            };
            let mut got = Vec::new();
            let (_, read) = tokio::join!(sending, reader.read_to_end(&mut got));
            assert_eq!((read.unwrap(), got.len()), (size, size));
            size as u64
        });
    }
    let total: u64 = all.join_all().await.into_iter().sum();
    proxy.engine.close(Duration::from_secs(5)).await;
    assert_eq!(proxy.store.booked("alice"), [total, total, total * 1700]);
    let stats = proxy.engine.stats();
    assert_eq!((stats.bytes_up.get(), stats.bytes_down.get(), stats.relayed.get()), (total, total, 40));
}

#[tokio::test]
async fn sessions_are_limited_per_account() {
    let target = echo().await;
    let proxy =
        Proxy::start(open_settings(), true, store(Policy { sessions: Some(2), ..Policy::unlimited() })).await;
    let first = proxy.connect(ALICE, &connect_to(target)).await.0;
    let _second = proxy.connect(ALICE, &connect_to(target)).await;
    let mut third = proxy.client().await;
    third.send(&[&[5, 1, 2][..], &login_message(b"alice", b"S3cretPw")].concat()).await;
    third.expect(&[5, 2, 1, 1]).await;
    assert!(third.rest().await.is_empty());
    assert_eq!(proxy.store.ended().await.end, End::Denied(Denied::TooManySessions));
    drop(first);
    proxy.store.ended().await;
    assert_eq!(proxy.connect(ALICE, &connect_to(target)).await.1, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn speed_is_shared_by_all_sessions() {
    let target = source().await;
    let policy = Policy { speed_down: Some(4_000_000), ..Policy::unlimited() };
    let proxy = Proxy::start(open_settings(), true, store(policy)).await;
    let mut all = tokio::task::JoinSet::new();
    let begin = Instant::now();
    for _ in 0..5 {
        let mut client = proxy.connect(ALICE, &connect_to(target)).await.0;
        all.spawn(async move {
            let mut buf = vec![0; 1 << 16];
            let mut got = 0;
            while begin.elapsed() < Duration::from_secs(2) {
                got += client.0.read(&mut buf).await.unwrap();
            }
            got
        });
    }
    let got: usize = all.join_all().await.into_iter().sum();
    let speed = got as f64 / begin.elapsed().as_secs_f64();
    assert!((1e6..4.8e6).contains(&speed), "{speed}");
}

#[tokio::test]
async fn an_end_date_and_a_ban_cut_running_sessions() {
    let target = echo().await;
    let over = Policy { expires: Some(SystemTime::now()), ..Policy::unlimited() };
    let changes = [
        (Change::Policy(Arc::new(over.clone())), Denied::Expired),
        (Change::Ended(Denied::Disabled), Denied::BadLogin),
    ];
    for (change, refused) in changes {
        let proxy = Proxy::start(open_settings(), true, store(Policy::unlimited())).await;
        let (mut client, code) = proxy.connect(ALICE, &connect_to(target)).await;
        assert_eq!(code, 0);
        proxy.store.users.lock().unwrap().clear();
        if refused == Denied::Expired {
            proxy.store.add("alice", "S3cretPw", over.clone());
        }
        proxy.store.changes.lock().unwrap().push(("alice".into(), change));
        // The session is idle, and is still cut.
        let end = tokio::time::timeout(Duration::from_secs(20), client.0.read(&mut [0; 1])).await;
        assert!(matches!(end, Ok(Ok(0) | Err(_))), "{end:?}");
        drop(client);
        assert_eq!(proxy.store.ended().await.end, End::Relayed(Why::Stopped));
        let mut client = proxy.client().await;
        client.send(&[&[5, 1, 2][..], &login_message(b"alice", b"S3cretPw")].concat()).await;
        client.expect(&[5, 2, 1, 1]).await;
        drop(client);
        assert_eq!(proxy.store.ended().await.end, End::Denied(refused));
    }
}

#[tokio::test]
async fn a_balance_is_not_taken_twice_after_a_failed_report() {
    let target = echo().await;
    let policy = |left| Policy { balance: Balance::Left(left), ..Policy::unlimited() };
    let proxy = Proxy::start(open_settings(), true, store(policy(10_000))).await;
    let (mut client, _) = proxy.connect(ALICE, &connect_to(target)).await;
    // It is booked, but the engine does not hear of it. What the accounts say now has these bytes in it.
    proxy.store.lose_answers.store(u32::MAX, SeqCst);
    client.send(&[7; 2000]).await;
    client.receive(2000).await;
    while proxy.engine.report().await.is_ok() {}
    proxy.store.changes.lock().unwrap().push(("alice".into(), Change::Policy(Arc::new(policy(6000)))));
    proxy.engine.refresh().await;
    assert_eq!(proxy.engine.accounts_in_use()[0].balance(), Balance::Left(6000));
    proxy.store.lose_answers.store(0, SeqCst);
    proxy.engine.report().await.unwrap();
    assert_eq!(proxy.engine.accounts_in_use()[0].balance(), Balance::Left(6000));
}

/// Never answers.
struct Hanging;

impl Ledger for Hanging {
    fn book<'a>(&'a self, _: &'a Report) -> BoxFuture<'a, std::io::Result<Balances>> {
        Box::pin(std::future::pending())
    }
}

/// Leads to something that sends back what it gets, without a network.
struct Near;

impl Route for Near {
    fn connect<'a>(&'a self, _: Destination<'a>) -> BoxFuture<'a, Result<Reached, Failure>> {
        let (near, far) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let (mut reader, mut writer) = tokio::io::split(far);
            tokio::io::copy(&mut reader, &mut writer).await
        });
        Box::pin(std::future::ready(Ok(Reached { stream: Box::new(near), local: None })))
    }
}

#[tokio::test(start_paused = true)]
async fn a_ban_does_not_wait_for_a_ledger_that_hangs() {
    let store = store(Policy::unlimited());
    let builder = Engine::builder().settings(open_settings()).accounts(store.clone());
    let engine = builder.ledger(Hanging).route(Near).build();
    let (mut client, server) = tokio::io::duplex(4096);
    let hello =
        [&[5, 1, 2][..], &login_message(b"alice", b"S3cretPw"), &request(1, "192.0.2.9", 80)].concat();
    client.write_all(&hello).await.unwrap();
    tokio::spawn(
        async move { engine.handle(server, "192.0.2.1:5".parse().unwrap(), &Profile::default()).await },
    );
    client.read_exact(&mut [0; 2 + 2 + 10]).await.unwrap();
    let mut banned = None;
    let begin = tokio::time::Instant::now();
    // There is always something to report, and each try takes ten seconds.
    while client.write_all(b"x").await.is_ok() && client.read_exact(&mut [0; 1]).await.is_ok() {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if banned.is_none() && begin.elapsed() > Duration::from_secs(12) {
            banned = Some(tokio::time::Instant::now());
            store.changes.lock().unwrap().push(("alice".into(), Change::Ended(Denied::Disabled)));
        }
        let late = banned.map_or(Duration::ZERO, |at| at.elapsed());
        assert!(late < Duration::from_secs(20), "still in after {late:?}");
    }
    assert!(banned.is_some());
}

#[tokio::test]
async fn a_new_login_ends_the_sessions_of_the_old_one() {
    let target = echo().await;
    let proxy = Proxy::start(open_settings(), true, store(Policy::unlimited())).await;
    let (mut old, _) = proxy.connect(ALICE, &connect_to(target)).await;
    let mut waiting = proxy.client().await;
    waiting.hello(ALICE).await;
    // Another password, or another account with the same name.
    let new = Policy { login: 1, ..Policy::unlimited() };
    proxy.store.add("alice", "N3w", new.clone());
    let begin = Instant::now();
    let (mut client, code) = proxy.connect(Some(("alice", "N3w")), &connect_to(target)).await;
    assert_eq!(code, 0);
    old.until_cut_off().await;
    assert!(begin.elapsed() < Duration::from_secs(3), "{:?}", begin.elapsed());
    // Who had logged in and not yet said what it wants is out as well.
    waiting.send(&connect_to(target)).await;
    assert_eq!(waiting.reply().await.0, 2);
    // Told once more, it stays the same login.
    proxy.store.changes.lock().unwrap().push(("alice".into(), Change::Policy(Arc::new(new))));
    proxy.engine.refresh().await;
    client.send(b"still here").await;
    client.expect(b"still here").await;
    assert_eq!(proxy.engine.accounts_in_use()[0].sessions(), 1);
}

#[tokio::test]
async fn a_top_up_reaches_an_open_session() {
    let target = echo().await;
    let proxy = Proxy::start(
        open_settings(),
        true,
        store(Policy { balance: Balance::Left(5000), ..Policy::unlimited() }),
    )
    .await;
    let (mut client, code) = proxy.connect(ALICE, &connect_to(target)).await;
    assert_eq!(code, 0);
    client.send(&[7; 1000]).await;
    client.receive(1000).await;
    // 3000 are left. The store gives 100,000 in all, of which 2000 are used.
    let more = Policy { balance: Balance::Left(100_000), ..Policy::unlimited() };
    proxy.store.add("alice", "S3cretPw", more.clone());
    proxy.engine.report().await.unwrap();
    let now = Arc::new(Policy { balance: Balance::Left(98_000), ..more });
    proxy.store.changes.lock().unwrap().push(("alice".into(), Change::Policy(now)));
    let begin = Instant::now();
    while proxy.engine.accounts_in_use()[0].balance() != Balance::Left(98_000) {
        assert!(
            begin.elapsed() < Duration::from_secs(20),
            "{:?}",
            proxy.engine.accounts_in_use()[0].balance()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // More than the old balance had, and no byte beyond the new one.
    client.send(&[7; 40_000]).await;
    client.receive(40_000).await;
    client.send(&[7; 17_000]).await;
    client.send(&[7; 5000]).await;
    let last = drain(&mut client).await;
    proxy.engine.close(Duration::ZERO).await;
    let [up, down, _] = proxy.store.booked("alice");
    assert_eq!((up + down, down), (100_000, 41_000 + last));
}

#[tokio::test]
async fn the_last_traffic_is_booked_even_after_a_failed_report() {
    let target = echo().await;
    let proxy = Proxy::start(open_settings(), true, store(Policy::unlimited())).await;
    let (mut client, _) = proxy.connect(ALICE, &connect_to(target)).await;
    client.send(&[7; 1000]).await;
    client.receive(1000).await;
    proxy.store.lose_answers.store(1, SeqCst);
    assert!(proxy.engine.report().await.is_err());
    // This is not in the report that failed.
    client.send(&[7; 500]).await;
    client.receive(500).await;
    drop(client);
    proxy.engine.close(Duration::from_secs(5)).await;
    assert_eq!(proxy.store.booked("alice")[..2], [1500, 1500]);
}

/// Knows one name. All others take for ever.
#[derive(Clone, Default)]
struct Dead(Arc<AtomicUsize>);

impl Resolve for Dead {
    fn lookup<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Found, LookupError>> {
        Box::pin(async move {
            if name != "ok.test" {
                self.0.fetch_add(1, SeqCst);
                std::future::pending::<()>().await;
            }
            Ok(Found { addresses: vec!["127.0.0.1".parse().unwrap()], keep: Duration::from_secs(60) })
        })
    }
}

#[tokio::test]
async fn one_account_cannot_take_all_name_lookups() {
    let target = echo().await;
    let store = store(Policy::unlimited());
    store.add("bob", "pw", Policy::unlimited());
    let dead = Dead::default();
    let proxy = Proxy::build(open_settings(), true, store, |builder| builder.resolver(dead.clone())).await;
    let mut waiting = Vec::new();
    for i in 0..300 {
        let mut client = proxy.client().await;
        client.hello(ALICE).await;
        client.send(&request(1, &format!("n{i}.dead.test"), 80)).await;
        waiting.push(client);
    }
    let (_client, code) = proxy.connect(Some(("bob", "pw")), &request(1, "ok.test", target.port())).await;
    assert_eq!((code, dead.0.load(SeqCst)), (0, 32));
}

#[tokio::test]
async fn a_refresh_and_a_report_do_not_mix() {
    let target = echo().await;
    let proxy = Proxy::start(open_settings(), true, store(Policy::unlimited())).await;
    let (mut client, _) = proxy.connect(ALICE, &connect_to(target)).await;
    proxy.store.slow_refresh.store(700, SeqCst);
    let begun = proxy.store.refreshes.load(SeqCst);
    while proxy.store.refreshes.load(SeqCst) == begun {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // The balances are being looked up right now. Traffic booked meanwhile would not be in them.
    client.send(b"traffic").await;
    client.receive(7).await;
    let begin = Instant::now();
    proxy.engine.report().await.unwrap();
    assert!(begin.elapsed() > Duration::from_millis(400), "{:?}", begin.elapsed());
    assert_eq!(proxy.store.booked("alice")[..2], [7, 7]);
}

#[test]
fn the_engine_survives_its_runtime() {
    let store = store(Policy::unlimited());
    let engine = Engine::builder()
        .settings(open_settings())
        .accounts(store.clone())
        .ledger(store.clone())
        .resolver(common::Names)
        .build();
    for round in 1..=2 {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(async {
            let target = echo().await;
            let (client, server) = tokio::io::duplex(4096);
            let (engine, peer) = (engine.clone(), "192.0.2.1:5".parse().unwrap());
            tokio::spawn(async move { engine.handle(server, peer, &Profile::default()).await });
            let mut client = client;
            let hello =
                [&[5, 1, 2][..], &login_message(b"alice", b"S3cretPw"), &connect_to(target), b"12345"];
            client.write_all(&hello.concat()).await.unwrap();
            client.read_exact(&mut [0; 2 + 2 + 10 + 5]).await.unwrap();
            // The regular work has to go on in the new runtime.
            let begin = Instant::now();
            while store.booked("alice")[0] != 5 * round {
                assert!(begin.elapsed() < Duration::from_secs(10), "round {round}: nothing is booked");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
    }
}

#[tokio::test]
async fn guessing_passwords_is_slow_but_hurts_nobody_else() {
    let target = echo().await;
    let mut settings = open_settings();
    settings.guard.delay = Duration::from_millis(10);
    settings.guard.free = 5;
    let proxy = Proxy::start(settings, true, store(Policy::unlimited())).await;
    assert_eq!(proxy.connect(ALICE, &connect_to(target)).await.1, 0);
    let mut guesses = tokio::task::JoinSet::new();
    for i in 0..60 {
        let addr = proxy.addr;
        guesses.spawn(async move {
            let mut client = common::Raw(tokio::net::TcpStream::connect(addr).await.unwrap());
            client
                .send(&[&[5, 1, 2][..], &login_message(b"alice", format!("guess{i}").as_bytes())].concat())
                .await;
            let mut answer = [0; 4];
            let _ = client.0.read_exact(&mut answer).await;
            assert_ne!(answer[3], 0, "let in");
        });
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    // From the same address, the real one gets in at once.
    let begin = Instant::now();
    assert_eq!(proxy.connect(ALICE, &connect_to(target)).await.1, 0);
    // Behind the guesses it would wait for ten seconds, or be refused.
    assert!(begin.elapsed() < Duration::from_secs(3), "{:?}", begin.elapsed());
    while guesses.join_next().await.is_some() {}
}

#[tokio::test]
async fn who_hangs_up_does_not_wait_in_the_queue_any_more() {
    let settings = open_settings();
    let proxy = Proxy::start(settings, true, store(Policy::unlimited())).await;
    // So many wrong logins that the next ones have to wait for several seconds.
    let guess = |i: i32| [&[5, 1, 2][..], &login_message(b"alice", format!("guess{i}").as_bytes())].concat();
    for i in 0..14 {
        let mut client = proxy.client().await;
        client.send(&guess(i)).await;
        client.rest().await;
    }
    let mut waiting = Vec::new();
    for i in 0..10 {
        let mut client = proxy.client().await;
        client.send(&guess(100 + i)).await;
        waiting.push(client);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(proxy.engine.open() >= 8, "{} open", proxy.engine.open());
    for (i, client) in waiting.into_iter().enumerate() {
        // Windows ends a connection gently even when the answer has not been read yet. That is a half-close,
        // which may still want its answer, so there each one hangs up hard.
        if i % 2 == 0 || cfg!(windows) { client.cut_off() } else { drop(client) }
    }
    let begin = Instant::now();
    while proxy.engine.open() > 0 {
        assert!(begin.elapsed() < Duration::from_secs(3), "{} still wait", proxy.engine.open());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Everything the engine logs, at the finest level.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn the_log_has_no_passwords_and_no_targets() {
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let target = echo().await;
    let settings = Settings { sessions: true, targets: false, ..open_settings() };
    let proxy = Proxy::start(settings, true, store(Policy::unlimited())).await;
    drop(proxy.connect(ALICE, &request(1, "ok.test", target.port())).await);
    let mut client = proxy.client().await;
    client.send(&[&[5, 1, 2][..], &login_message(b"alice", b"Wr0ngPw")].concat()).await;
    client.rest().await;
    let mut client = proxy.client().await;
    client
        .send(b"CONNECT none.test:80 HTTP/1.1\r\nProxy-Authorization: Basic YWxpY2U6UzNjcmV0UHc=\r\n\r\n")
        .await;
    client.rest().await;
    for _ in 0..3 {
        proxy.store.ended().await;
    }
    let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    assert_eq!(text.lines().filter(|line| line.contains("session")).count(), 3, "{text}");
    assert!(text.contains("alice"));
    // "83, 51" is how "S3" looks as a list of bytes.
    for secret in ["S3cret", "Wr0ng", "YWxp", "83, 51", "87, 114", "ok.test", "none.test"] {
        assert!(!text.contains(secret), "{secret} in the log:\n{text}");
    }
}
