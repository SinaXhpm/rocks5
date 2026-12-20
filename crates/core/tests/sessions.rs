//! Handshakes of all three protocols, replies, logins and hostile clients.
#![allow(missing_docs, clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;
use std::time::{Duration, Instant};

use common::{
    Names, Proxy, Raw, SOON, Store, connect_to, echo, login_message, open_settings, request, server, source,
};
use rocks5_core::rules::{Action, Place, Rule};
use rocks5_core::{
    BoxFuture, CacheOptions, Denied, Destination, End, Engine, Failure, Policy, Profile, Protocol, Protocols,
    Reached, Route, Settings,
};
use rocks5_net::{Any, ListenOptions, Listener, Why};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const ALICE: Option<(&str, &str)> = Some(("alice", "S3cretPw"));

fn alice() -> Store {
    Store::with(&[("alice", "S3cretPw", Policy::unlimited()), ("token", "", Policy::unlimited())])
}

async fn echoes(client: &mut Raw) {
    client.send(b"ping").await;
    client.expect(b"ping").await;
}

#[tokio::test]
async fn socks5_with_and_without_a_login() {
    let target = echo().await;
    let proxy = Proxy::open().await;
    let (mut client, code) = proxy.connect(None, &connect_to(target)).await;
    assert_eq!(code, 0);
    echoes(&mut client).await;
    drop(client);
    let session = proxy.store.ended().await;
    assert_eq!((session.protocol, session.up, session.down), (Some(Protocol::Socks5), 4, 4));
    assert_eq!((session.target, session.end), (Some(target.to_string()), End::Relayed(Why::Finished)));

    let proxy = Proxy::start(open_settings(), true, alice()).await;
    let (mut client, code) = proxy.connect(ALICE, &request(1, "ok.test", target.port())).await;
    assert_eq!(code, 0);
    echoes(&mut client).await;
    drop(client);
    assert_eq!(proxy.store.ended().await.account.as_deref(), Some("alice"));
}

#[tokio::test]
async fn everything_in_one_packet_or_byte_by_byte() {
    let target = echo().await;
    let proxy = Proxy::start(open_settings(), true, alice()).await;
    let all = [&[5, 2, 0, 2][..], &login_message(b"alice", b"S3cretPw"), &connect_to(target), b"early data"]
        .concat();
    let answer = [&[5, 2, 1, 0][..], &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0], b"early data"].concat();

    let mut client = proxy.client().await;
    client.send(&all).await;
    // All answers come in one packet, not three.
    let mut first = vec![0; 100];
    let len = timeout(SOON, client.0.read(&mut first)).await.unwrap().unwrap();
    assert!(len >= answer.len() - b"early data".len(), "{len}");
    first.truncate(len);
    first.extend(client.receive(answer.len() - len).await);
    assert_eq!(first, answer);
    echoes(&mut client).await;

    let mut client = proxy.client().await;
    client.0.set_nodelay(true).unwrap();
    for byte in &all {
        client.send(&[*byte]).await;
        tokio::time::sleep(Duration::from_micros(200)).await;
    }
    client.expect(&answer).await;
    echoes(&mut client).await;
}

#[tokio::test]
async fn wrong_logins_are_refused_clearly() {
    let proxy = Proxy::start(open_settings(), true, alice()).await;
    for (user, password) in
        [(&b"alice"[..], &b"wrong"[..]), (b"", b""), (b"\xff\xfe", b"\x00"), (b"bob", b"S3cretPw")]
    {
        let begin = Instant::now();
        let mut client = proxy.client().await;
        client.send(&[5, 1, 2]).await;
        client.expect(&[5, 2]).await;
        client.send(&login_message(user, password)).await;
        client.expect(&[1, 1]).await;
        assert!(client.rest().await.is_empty());
        assert!(begin.elapsed() >= Duration::from_millis(400), "answered too fast");
        drop(client);
        assert_eq!(proxy.store.ended().await.end, End::Denied(Denied::BadLogin));
    }
    // A client that will not log in.
    let mut client = proxy.client().await;
    client.send(&[5, 1, 0]).await;
    client.expect(&[5, 0xff]).await;
    assert!(client.rest().await.is_empty());
    // Where no login is needed, any will do.
    let proxy = Proxy::open().await;
    assert_eq!(proxy.connect(Some(("who", "ever")), &connect_to(echo().await)).await.1, 0);
}

#[tokio::test]
async fn the_outgoing_address_is_told_only_on_request() {
    let target = echo().await;
    for reveal_address in [false, true] {
        let settings = Settings { reveal_address, ..open_settings() };
        let proxy = Proxy::start(settings, false, Store::default()).await;
        let mut client = proxy.client().await;
        client.hello(None).await;
        client.send(&connect_to(target)).await;
        let (_, bound) = client.reply().await;
        assert_eq!((bound.ip().is_loopback(), bound.port() != 0), (reveal_address, reveal_address));
    }
}

#[tokio::test]
async fn unreachable_accounts_are_not_called_a_wrong_password() {
    let proxy = Proxy::start(open_settings(), true, alice()).await;
    proxy.store.hang.store(20, SeqCst);
    let mut client = proxy.client().await;
    client.send(&[5, 1, 2]).await;
    client.expect(&[5, 2]).await;
    client.send(&login_message(b"alice", b"S3cretPw")).await;
    assert!(client.rest().await.is_empty());
    assert_eq!(proxy.store.ended().await.end, End::Denied(Denied::Unavailable));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_slow_clients_at_once_all_get_in() {
    // After a restart, everyone comes back at the same time, over slow lines.
    let settings = Settings { connections: 1000, ..open_settings() };
    let proxy = Arc::new(Proxy::start(settings, true, alice()).await);
    let target = echo().await;
    let mut all = tokio::task::JoinSet::new();
    for _ in 0..400 {
        let proxy = proxy.clone();
        all.spawn(async move {
            let mut client = proxy.client().await;
            for (say, hear) in [
                (vec![5, 1, 2], vec![5, 2]),
                (login_message(b"alice", b"S3cretPw"), vec![1, 0]),
                (connect_to(target), vec![5, 0, 0, 1, 0, 0, 0, 0, 0, 0]),
            ] {
                tokio::time::sleep(Duration::from_millis(250)).await;
                client.send(&say).await;
                client.expect(&hear).await;
            }
            echoes(&mut client).await;
        });
    }
    let mut lost = 0;
    while let Some(done) = all.join_next().await {
        lost += usize::from(done.is_err());
    }
    assert_eq!(lost, 0, "of 400 clients were sent away");
}

#[tokio::test]
async fn a_closed_engine_lets_nobody_in() {
    let engine = Engine::builder().settings(open_settings()).accounts(alice()).resolver(Names).build();
    engine.close(Duration::ZERO).await;
    for login in [false, true] {
        let (mut client, server) = tokio::io::duplex(1024);
        let all =
            [&[5, 1, 2][..], &login_message(b"alice", b"S3cretPw"), &request(1, "ok.test", 80)].concat();
        client.write_all(&all).await.unwrap();
        let profile = Profile { login, ..Default::default() };
        let session = engine.handle(server, "192.0.2.1:5".parse().unwrap(), &profile);
        let (session, _) = tokio::join!(session, async { drop(client.read(&mut [0; 64]).await) });
        assert_eq!(session.end, End::Denied(Denied::Closing));
    }
}

#[tokio::test]
async fn socks4_and_4a() {
    let target = echo().await;
    let port = target.port().to_be_bytes();
    let proxy = Proxy::start(open_settings(), true, alice()).await;
    let by_address = [&[4, 1][..], &port, &[127, 0, 0, 1], b"token\0"].concat();
    let by_name = [&[4, 1][..], &port, &[0, 0, 0, 9], b"token\0ok.test\0"].concat();
    for message in [by_address, by_name] {
        let mut client = proxy.client().await;
        client.send(&message).await;
        client.expect(&[0, 90, 0, 0, 0, 0, 0, 0]).await;
        echoes(&mut client).await;
    }
    let wrong = [&[4, 1][..], &port, &[127, 0, 0, 1], b"alice\0"].concat();
    let closed = [&[4, 1, 0, 1, 127, 0, 0, 9][..], b"token\0"].concat();
    // There is no UDP in this version.
    let udp = [&[4, 3][..], &port, &[127, 0, 0, 1], b"token\0"].concat();
    for message in [wrong, closed, udp] {
        let mut client = proxy.client().await;
        client.send(&message).await;
        assert_eq!(client.rest().await, [0, 91, 0, 0, 0, 0, 0, 0]);
    }
}

#[tokio::test]
async fn http_tunnels() {
    let target = echo().await;
    let proxy = Proxy::start(open_settings(), true, alice()).await;
    // alice:S3cretPw
    let head = |login: &str| format!("CONNECT ok.test:{} HTTP/1.1\r\nHost: x\r\n{login}\r\n", target.port());
    let good = head("Proxy-Authorization: Basic YWxpY2U6UzNjcmV0UHc=\r\n");
    let mut client = proxy.client().await;
    client.send(good.as_bytes()).await;
    client.send(b"early").await;
    client.expect(b"HTTP/1.1 200 Connection established\r\n\r\nearly").await;
    echoes(&mut client).await;
    for bad in [head(""), head("Proxy-Authorization: Basic YWxpY2U6d3Jvbmc=\r\n")] {
        let mut client = proxy.client().await;
        client.send(bad.as_bytes()).await;
        let answer = String::from_utf8(client.rest().await).unwrap();
        assert!(
            answer.starts_with("HTTP/1.1 407 ") && answer.contains("Proxy-Authenticate: Basic"),
            "{answer}"
        );
    }
    let proxy = Proxy::open().await;
    for (head, status) in [
        ("GET / HTTP/1.1\r\n\r\n", "400"),
        ("CONNECT blocked.test:80 HTTP/1.1\r\n\r\n", "403"),
        ("CONNECT none.test:80 HTTP/1.1\r\n\r\n", "502"),
        ("CONNECT ok.test:1 HTTP/1.1\r\n\r\n", "502"),
    ] {
        let mut client = proxy.client().await;
        client.send(head.as_bytes()).await;
        let answer = String::from_utf8(client.rest().await).unwrap();
        assert!(answer.starts_with(&format!("HTTP/1.1 {status} ")), "{head:?}: {answer}");
    }
}

/// Fails in the way the port says.
struct Failing;

impl Route for Failing {
    fn connect<'a>(&'a self, to: Destination<'a>) -> BoxFuture<'a, Result<Reached, Failure>> {
        Box::pin(async move {
            match to.port {
                1 => Err(std::io::Error::from(std::io::ErrorKind::NetworkUnreachable).into()),
                2 => Err(std::io::Error::from(std::io::ErrorKind::HostUnreachable).into()),
                3 => std::future::pending().await,
                _ => Err(Failure::Other(std::io::ErrorKind::Other)),
            }
        })
    }
}

#[tokio::test]
async fn a_client_that_hangs_up_is_not_connected_any_more() {
    let proxy =
        Proxy::build(open_settings(), false, Store::default(), |builder| builder.route(Failing)).await;
    for cut in [false, true] {
        let mut client = proxy.client().await;
        client.hello(None).await;
        // This one takes for ever.
        client.send(&request(1, "192.0.2.1", 3)).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        if cut {
            client.cut_off()
        } else {
            drop(client)
        }
        assert_eq!(proxy.store.ended().await.end, End::Gone);
    }
    assert_eq!(proxy.engine.open(), 0);
}

#[tokio::test]
async fn data_sent_before_the_answer_arrives_whole() {
    let target = echo().await;
    let proxy = Proxy::open().await;
    for size in [10, 50_000] {
        let mut client = proxy.client().await;
        client.hello(None).await;
        client.send(&request(1, "slow.test", target.port())).await;
        // While the name is looked up, the client says all it has to say.
        let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        tokio::time::sleep(Duration::from_millis(20)).await;
        client.send(&data).await;
        client.0.shutdown().await.unwrap();
        assert_eq!(client.reply().await.0, 0);
        assert_eq!(client.rest().await, data);
    }
}

/// Answers with what it has got, and whether that ended with an error.
async fn witness() -> (std::net::SocketAddr, tokio::sync::mpsc::UnboundedReceiver<(usize, bool)>) {
    let (tell, told) = tokio::sync::mpsc::unbounded_channel();
    let addr = server(move |mut stream| {
        let tell = tell.clone();
        async move {
            let mut got = Vec::new();
            let end = stream.read_to_end(&mut got).await;
            let _ = tell.send((got.len(), end.is_err()));
        }
    })
    .await;
    (addr, told)
}

#[tokio::test]
async fn half_a_transfer_does_not_look_complete() {
    let (target, mut told) = witness().await;
    let settings = Settings { idle: Some(Duration::from_millis(300)), ..open_settings() };
    let proxy = Proxy::start(settings, true, alice()).await;

    // An upload that ends as it should.
    let (mut client, _) = proxy.connect(ALICE, &connect_to(target)).await;
    client.send(&[7; 1000]).await;
    drop(client);
    assert_eq!(told.recv().await.unwrap(), (1000, false));

    // One that breaks off.
    let (mut client, _) = proxy.connect(ALICE, &connect_to(target)).await;
    client.send(&[7; 1000]).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    client.cut_off();
    assert!(told.recv().await.unwrap().1);

    // One that stops in the middle.
    let (mut client, _) = proxy.connect(ALICE, &connect_to(target)).await;
    client.send(&[7; 1000]).await;
    client.until_cut_off().await;
    assert!(told.recv().await.unwrap().1);

    // One that the server ends.
    let (mut client, _) = proxy.connect(ALICE, &connect_to(target)).await;
    client.send(&[7; 1000]).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    proxy.engine.end_sessions("alice", Denied::Disabled);
    client.until_cut_off().await;
    assert!(told.recv().await.unwrap().1);
}

#[tokio::test]
async fn a_slow_client_gets_the_end_of_a_complete_answer() {
    const SIZE: usize = 400_000;
    // The target says everything at once and hangs up. The client reads slowly, and never finishes by itself.
    let target = server(|mut stream| async move {
        let _ = stream.write_all(&[7; SIZE]).await;
    })
    .await;
    let settings = Settings { half_closed: Duration::from_millis(200), ..open_settings() };
    let proxy = Proxy::start(settings, false, Store::default()).await;
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(8 * 1024).unwrap();
    let mut client = Raw(socket.connect(proxy.addr).await.unwrap());
    client.hello(None).await;
    assert_eq!(client.request(&connect_to(target)).await, 0);
    let (mut got, mut buf) = (0, vec![0; 8 * 1024]);
    loop {
        match client.0.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) => panic!("{e} after {got} bytes"),
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(got, SIZE);
    assert_eq!(proxy.store.ended().await.end, End::Relayed(Why::HalfClosed));
}

#[tokio::test]
async fn an_urgent_byte_stays_where_it_is() {
    let target = echo().await;
    let proxy = Proxy::open().await;
    let (mut client, code) = proxy.connect(None, &connect_to(target)).await;
    assert_eq!(code, 0);
    // Old FTP programs do this to abort a transfer.
    client.send(b"one").await;
    socket2::SockRef::from(&client.0).send_out_of_band(b"!").unwrap();
    client.send(b"two").await;
    client.expect(b"one!two").await;
}

/// Looks names up itself.
struct Elsewhere;

impl Route for Elsewhere {
    fn connect<'a>(&'a self, to: Destination<'a>) -> BoxFuture<'a, Result<Reached, Failure>> {
        assert!(to.addresses.is_empty());
        Box::pin(std::future::ready(Err(Failure::Refused)))
    }

    fn takes_names(&self) -> bool {
        true
    }
}

#[tokio::test]
async fn rules_about_names_hold_where_names_are_looked_up_elsewhere() {
    let mut settings = open_settings();
    let to = |action, place: &str| Rule { to: vec![Place::from_text(place).unwrap()], ..Rule::new(action) };
    settings.rules.list = vec![to(Action::Allow, "192.0.2.0/24"), to(Action::Deny, "evil.test")];
    let proxy = Proxy::build(settings, false, Store::default(), |builder| builder.route(Elsewhere)).await;
    for (host, code) in [("good.test", 5), ("evil.test", 2)] {
        assert_eq!(proxy.connect(None, &request(1, host, 80)).await.1, code, "{host}");
    }
}

#[tokio::test]
async fn times_without_an_end_are_fine() {
    let forever = Duration::MAX;
    let mut settings = Settings {
        handshake: forever,
        connect: forever,
        idle: Some(forever),
        half_closed: forever,
        ..open_settings()
    };
    settings.udp.idle = forever;
    settings.bind.enabled = true;
    settings.bind.wait = forever;
    settings.guard.delay = Duration::ZERO;
    let cache = CacheOptions {
        timeout: forever,
        shortest: forever,
        longest: forever,
        failure: forever,
        ..Default::default()
    };
    let proxy = Proxy::build(settings, true, alice(), |builder| builder.cache(cache)).await;
    let target = echo().await;
    for (message, code) in [
        (request(1, "ok.test", target.port()), 0),
        (request(1, "none.test", target.port()), 4),
        (request(2, "127.0.0.1", 0), 0),
        (request(3, "127.0.0.1", 0), 0),
    ] {
        assert_eq!(proxy.connect(ALICE, &message).await.1, code);
    }
}

#[tokio::test]
async fn an_ipv4_client_of_a_port_for_both_families_gets_ipv4() {
    let mut settings = open_settings();
    settings.bind.enabled = true;
    let engine = Engine::builder().settings(settings).resolver(Names).build();
    let Ok(listener) = Listener::bind("[::]:0".parse().unwrap(), &ListenOptions::default()) else {
        return;
    };
    let port = listener.local_addr().unwrap().port();
    let serving = engine.clone();
    tokio::spawn(
        async move { serving.serve(listener, Profile { login: false, ..Default::default() }).await },
    );
    for (host, command) in [("127.0.0.1", 2), ("127.0.0.1", 3), ("::1", 2), ("::1", 3)] {
        let Ok(stream) = TcpStream::connect((host, port)).await else { continue };
        let mut client = Raw(stream);
        client.hello(None).await;
        client.send(&request(command, "0.0.0.0", 0)).await;
        let (code, bound) = client.reply().await;
        assert_eq!((code, bound.ip().to_string().as_str()), (0, host), "{command}");
        if command == 2 {
            // Reached by the same family.
            drop(TcpStream::connect(bound).await.unwrap());
            assert_eq!(client.reply().await.0, 0);
        }
    }
}

#[tokio::test]
async fn every_failure_has_its_own_code() {
    let settings = Settings { connect: Duration::from_millis(100), ..open_settings() };
    let failing = Proxy::build(settings, false, Store::default(), |builder| builder.route(Failing)).await;
    for (port, code) in [(1, 3), (2, 4), (3, 6), (4, 1)] {
        assert_eq!(failing.connect(None, &request(1, "192.0.2.1", port)).await.1, code, "port {port}");
    }
    let proxy = Proxy::open().await;
    let port = echo().await.port();
    let cases = [
        (request(1, "127.0.0.9", port), 5),
        (request(1, "none.test", port), 4),
        (request(1, "blocked.test", port), 2),
        (request(1, "127.0.0.66", port), 2),
        (request(1, "ok.test", 25), 2),
        (request(1, "127.0.0.1", 25), 2),
        (request(1, "second.test", port), 0),
        (request(1, "mixed.test", port), 0),
        (request(1, "::ffff:127.0.0.1", port), 0),
        (request(1, "[::ffff:127.0.0.1]", port), 0),
        (request(2, "127.0.0.1", port), 7),
        (request(9, "127.0.0.1", port), 7),
        (vec![5, 1, 0, 7, 0, 0, 0, 0], 8),
        (vec![5, 1, 0, 3, 0, 0, 80], 1),
        (vec![5, 1, 0, 3, 3, b'a', b' ', b'b', 0, 80], 1),
    ];
    for (request, code) in cases {
        let (mut client, got) = proxy.connect(None, &request).await;
        assert_eq!(got, code, "{request:?}");
        if code != 0 {
            // The reply must not be lost to a reset.
            assert!(client.rest().await.is_empty());
        }
    }
}

#[tokio::test]
async fn the_server_itself_is_out_of_reach() {
    let port = echo().await.port();
    let settings = Settings::default();
    let proxy = Proxy::start(settings, false, Store::default()).await;
    let mut hosts =
        vec!["127.0.0.1".to_owned(), "::1".into(), "ok.test".into(), "0.0.0.0".into(), "::".into()];
    hosts.extend(
        ["::ffff:127.0.0.1", "64:ff9b::7f00:1", "10.0.0.1", "169.254.169.254", "localhost."]
            .map(String::from),
    );
    // Whatever address this machine has, public or not.
    hosts.extend(rocks5_net::own_addresses().unwrap().into_iter().map(|ip| ip.to_string()));
    for host in hosts {
        let code = proxy.connect(None, &request(1, &host, port)).await.1;
        assert!(code == 2 || (host == "localhost." && code == 4), "{host}: {code}");
    }
}

#[tokio::test]
async fn silent_and_slow_clients_are_dropped() {
    let settings = Settings { handshake: Duration::from_millis(150), ..open_settings() };
    let proxy = Proxy::start(settings, true, alice()).await;
    let mut silent = proxy.client().await;
    let mut stuck = proxy.client().await;
    stuck.send(&[5, 1, 2]).await;
    stuck.expect(&[5, 2]).await;
    let mut drip = proxy.client().await;
    let dripping = async {
        // One byte now and then must not extend the time.
        for byte in [5].into_iter().chain([200]).chain([0; 200]) {
            if drip.0.write_all(&[byte]).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let ends = async {
        let mut buf = [0; 1];
        assert!(!matches!(silent.0.read(&mut buf).await, Ok(1..)));
        assert!(!matches!(stuck.0.read(&mut buf).await, Ok(1..)));
    };
    timeout(Duration::from_secs(20), async { tokio::join!(ends, dripping) }).await.unwrap();

    for _ in 0..3 {
        assert_eq!(proxy.store.ended().await.end, End::Slow);
    }
    assert_eq!(proxy.engine.open(), 0);
}

#[tokio::test]
async fn silent_clients_cannot_keep_others_out() {
    let settings = Settings { connections: 50, ..open_settings() };
    let proxy = Proxy::start(settings, true, alice()).await;
    let target = echo().await;
    let (mut session, _) = proxy.connect(ALICE, &connect_to(target)).await;
    let mut silent = Vec::new();
    for _ in 0..49 {
        silent.push(proxy.client().await);
    }
    // Full. Nobody has been silent for long yet, so the next one has to go.
    let mut refused = proxy.client().await;
    assert!(matches!(timeout(SOON, refused.0.read(&mut [0; 1])).await.unwrap(), Ok(0) | Err(_)));
    tokio::time::sleep(Duration::from_millis(2100)).await;
    let mut others = Vec::new();
    for _ in 0..10 {
        let (client, code) = proxy.connect(ALICE, &connect_to(target)).await;
        assert_eq!(code, 0);
        others.push(client);
    }
    // The oldest are gone, the newest still may speak, and who is logged in does not notice.
    assert!(matches!(timeout(SOON, silent[0].0.read(&mut [0; 1])).await.unwrap(), Ok(0) | Err(_)));
    silent[48].hello(ALICE).await;
    echoes(&mut session).await;
    let stats = proxy.engine.stats();
    assert_eq!((stats.crowded.get(), stats.full.get()), (10, 1));
}

#[tokio::test]
async fn who_waits_for_us_is_not_sent_away() {
    let settings = Settings { connections: 5, ..open_settings() };
    let proxy = Proxy::start(settings, true, alice()).await;
    // The accounts are slow. That is not the clients' fault.
    proxy.store.hang.store(3000, SeqCst);
    let mut waiting = Vec::new();
    for _ in 0..5 {
        let mut client = proxy.client().await;
        client.send(&[&[5, 1, 2][..], &login_message(b"alice", b"S3cretPw")].concat()).await;
        waiting.push(client);
    }
    tokio::time::sleep(Duration::from_millis(2300)).await;
    for _ in 0..3 {
        let mut refused = proxy.client().await;
        assert!(matches!(timeout(SOON, refused.0.read(&mut [0; 1])).await.unwrap(), Ok(0) | Err(_)));
    }
    for _ in 0..5 {
        assert_eq!(proxy.store.ended().await.end, End::Denied(Denied::Unavailable));
    }
    let stats = proxy.engine.stats();
    assert_eq!((stats.crowded.get(), stats.full.get()), (0, 3));
}

#[tokio::test]
async fn garbage_is_cut_off() {
    let proxy = Proxy::open().await;
    for garbage in [&b"\x16\x03\x01\x02\x00"[..], b"\x00", b"\xff\xff\xff\xff", b"hello"] {
        let mut client = proxy.client().await;
        client.send(garbage).await;
        let mut buf = [0; 16];
        let got = timeout(SOON, client.0.read(&mut buf)).await.unwrap();
        assert!(matches!(got, Ok(0) | Err(_)), "{garbage:?}: {got:?}");
        assert_eq!(proxy.store.ended().await.end, End::Garbage);
    }
    // A head that never ends.
    let mut client = proxy.client().await;
    timeout(SOON, async { while client.0.write_all(&[b'A'; 8192]).await.is_ok() {} }).await.unwrap();
    assert_eq!(proxy.store.ended().await.end, End::Garbage);
}

#[tokio::test]
async fn a_full_server_closes_new_connections_at_once() {
    let settings = Settings { connections: 3, ..open_settings() };
    let proxy = Proxy::start(settings, false, Store::default()).await;
    let target = echo().await;
    let mut held = Vec::new();
    for _ in 0..3 {
        held.push(proxy.connect(None, &connect_to(target)).await.0);
    }
    let mut fourth = proxy.client().await;
    let mut buf = [0; 1];
    assert!(matches!(timeout(SOON, fourth.0.read(&mut buf)).await.unwrap(), Ok(0) | Err(_)));
    echoes(&mut held[0]).await;
    held.pop();
    proxy.store.ended().await;
    assert_eq!(proxy.connect(None, &connect_to(target)).await.1, 0);
    assert_eq!(proxy.engine.stats().full.get(), 1);
}

#[tokio::test]
async fn bind_waits_for_the_right_partner() {
    let mut settings = open_settings();
    settings.bind.enabled = true;
    let proxy = Proxy::start(settings, false, Store::default()).await;
    let mut client = proxy.client().await;
    client.hello(None).await;
    client.send(&request(2, "127.0.0.1", 20)).await;
    let (code, addr) = client.reply().await;
    assert_eq!(code, 0);
    // Someone else comes first and is sent away.
    let stranger = tokio::net::TcpSocket::new_v4().unwrap();
    stranger.bind("127.0.0.5:0".parse().unwrap()).unwrap();
    let mut stranger = stranger.connect(addr).await.unwrap();
    assert!(matches!(timeout(SOON, stranger.read(&mut [0; 1])).await.unwrap(), Ok(0) | Err(_)));
    let mut partner = TcpStream::connect(addr).await.unwrap();
    assert_eq!(client.reply().await, (0, partner.local_addr().unwrap()));
    partner.write_all(b"file").await.unwrap();
    client.expect(b"file").await;
    client.send(b"thanks").await;
    let mut buf = [0; 6];
    partner.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"thanks");
}

#[tokio::test]
async fn a_partner_known_by_name_may_come_from_any_of_its_addresses() {
    let mut settings = open_settings();
    settings.bind.enabled = true;
    let proxy = Proxy::start(settings, false, Store::default()).await;
    let mut client = proxy.client().await;
    client.hello(None).await;
    // It is ::1, 127.0.0.9 and 127.0.0.1.
    client.send(&request(2, "second.test", 20)).await;
    let (code, addr) = client.reply().await;
    assert_eq!(code, 0);
    let partner = TcpStream::connect(addr).await.unwrap();
    assert_eq!(client.reply().await, (0, partner.local_addr().unwrap()));
}

#[tokio::test]
async fn a_listener_can_be_restricted() {
    let engine = Engine::builder().settings(open_settings()).resolver(Names).build();
    let only5 = Protocols { socks5: true, socks4: false, http: false };
    for (first, served) in [(5, true), (4, false), (b'C', false)] {
        let (mut client, server) = tokio::io::duplex(1024);
        let engine = engine.clone();
        // Any stream will do, not only TCP.
        let session = tokio::spawn(async move {
            let profile = Profile { protocols: only5, login: false };
            engine.handle(server, "192.0.2.1:5".parse().unwrap(), &profile).await
        });
        client.write_all(&[first, 1, 0]).await.unwrap();
        let mut buf = [0; 2];
        assert_eq!(client.read(&mut buf).await.unwrap(), if served { 2 } else { 0 });
        drop(client);
        assert_eq!(session.await.unwrap().end, if served { End::Gone } else { End::Garbage });
    }
}

#[tokio::test]
async fn a_stream_that_collects_before_it_sends_works() {
    let target = echo().await;
    let engine = Engine::builder().settings(open_settings()).accounts(alice()).resolver(Names).build();
    let (mut client, server) = tokio::io::duplex(1 << 16);
    tokio::spawn(async move {
        // Sends nothing until it is told to.
        let server = Any(tokio::io::BufStream::new(server));
        engine.handle(server, "192.0.2.1:5".parse().unwrap(), &Profile::default()).await
    });
    for (say, hear) in [
        (vec![5, 1, 2], vec![5, 2]),
        (login_message(b"alice", b"S3cretPw"), vec![1, 0]),
        (connect_to(target), vec![5, 0, 0, 1, 0, 0, 0, 0, 0, 0]),
        (b"ping".to_vec(), b"ping".to_vec()),
    ] {
        client.write_all(&say).await.unwrap();
        let mut got = vec![0; hear.len()];
        timeout(SOON, client.read_exact(&mut got)).await.expect("nothing came").unwrap();
        assert_eq!(got, hear);
    }
}

#[tokio::test]
async fn closing_lets_sessions_finish_and_then_ends_them() {
    let target = source().await;
    let proxy = Proxy::start(open_settings(), true, alice()).await;
    let (mut client, code) = proxy.connect(ALICE, &connect_to(target)).await;
    assert_eq!(code, 0);
    let engine = proxy.engine.clone();
    let begin = Instant::now();
    let closing = tokio::spawn(async move { engine.close(Duration::from_millis(300)).await });
    let mut got = 0;
    let mut buf = vec![0; 1 << 16];
    while let Ok(n @ 1..) = client.0.read(&mut buf).await {
        got += n as u64;
    }
    assert!(begin.elapsed() >= Duration::from_millis(300));
    drop(client);
    closing.await.unwrap();
    let session = proxy.store.ended().await;
    assert_eq!((session.end, session.down), (End::Relayed(Why::Stopped), got));
    // The last traffic is in the ledger.
    assert_eq!(proxy.store.booked("alice")[1], got);
    assert!(TcpStream::connect(proxy.addr).await.is_err());
}
