//! UDP: full packets, only for the client that logged in, and gone when it hangs up.
#![allow(missing_docs, clippy::unwrap_used, clippy::panic)]

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use common::{Proxy, Raw, Store, address, open_settings, request, udp_echo};
use rocks5_core::rules::{Action, Place, Rule};
use rocks5_core::{Balance, BoxFuture, CacheOptions, End, Found, LookupError, Policy, Resolve};
use rocks5_net::Why;
use tokio::io::AsyncWriteExt;
use tokio::net::UdpSocket;
use tokio::time::timeout;

async fn associate(proxy: &Proxy, login: Option<(&str, &str)>) -> (Raw, SocketAddr) {
    let mut client = proxy.client().await;
    client.hello(login).await;
    client.send(&request(3, "0.0.0.0", 0)).await;
    let (code, relay) = client.reply().await;
    assert_eq!(code, 0);
    assert_eq!(relay.ip(), proxy.addr.ip());
    (client, relay)
}

fn wrap(host: &str, port: u16, data: &[u8]) -> Vec<u8> {
    [&[0, 0, 0][..], &address(host, port), data].concat()
}

async fn receive(socket: &UdpSocket) -> Option<Vec<u8>> {
    let mut buf = vec![0; 70_000];
    let len = timeout(Duration::from_millis(400), socket.recv(&mut buf)).await.ok()?.unwrap();
    buf.truncate(len);
    Some(buf)
}

async fn socket(ip: &str, to: SocketAddr) -> UdpSocket {
    let socket = UdpSocket::bind((ip, 0)).await.unwrap();
    socket.connect(to).await.unwrap();
    socket
}

#[tokio::test]
async fn packets_of_every_size_go_both_ways() {
    let target = udp_echo().await;
    let proxy = Proxy::open().await;
    let (control, relay) = associate(&proxy, None).await;
    let client = socket("127.0.0.1", relay).await;
    let mut total = 0;
    for size in [0, 1, 1200, 9000, 65_507 - 10] {
        let data: Vec<u8> = (0..size).map(|i| i as u8).collect();
        let packet = wrap("127.0.0.1", target.port(), &data);
        client.send(&packet).await.unwrap();
        // It comes back with the target's address in front, which is the same header.
        assert_eq!(receive(&client).await.as_ref(), Some(&packet), "{size}");
        total += size as u64;
    }
    drop(control);
    let session = proxy.store.ended().await;
    assert_eq!((session.up, session.down, session.end), (total, total, End::Relayed(Why::Finished)));
    // Gone with the TCP connection.
    let _ = client.send(&wrap("127.0.0.1", target.port(), b"x")).await;
    assert!(!matches!(timeout(Duration::from_millis(200), client.recv(&mut [0; 99])).await, Ok(Ok(_))));
}

#[tokio::test]
async fn names_rules_and_broken_packets() {
    let target = udp_echo().await;
    let proxy = Proxy::open().await;
    let (_control, relay) = associate(&proxy, None).await;
    let client = socket("127.0.0.1", relay).await;
    let answer = |data: &[u8]| wrap("127.0.0.1", target.port(), data);
    for (host, works) in [
        ("ok.test", true),
        ("slow.test", true),
        ("none.test", false),
        ("blocked.test", false),
        ("127.0.0.66", false),
    ] {
        client.send(&wrap(host, target.port(), host.as_bytes())).await.unwrap();
        assert_eq!(receive(&client).await, works.then(|| answer(host.as_bytes())), "{host}");
    }
    let mut piece = answer(b"piece");
    piece[2] = 1;
    for broken in [&b""[..], b"\0\0\0", b"\0\0\0\x07\0\0\0\0\0\0", b"\0\0\0\x03\0\0\0", &piece] {
        client.send(broken).await.unwrap();
        assert_eq!(receive(&client).await, None);
    }
    client.send(&answer(b"still works")).await.unwrap();
    assert_eq!(receive(&client).await, Some(answer(b"still works")));
    let stats = proxy.engine.stats();
    assert_eq!((stats.udp_malformed.get(), stats.udp_denied.get()), (5, 2));
}

#[tokio::test]
async fn strangers_can_neither_use_nor_take_a_session() {
    let target = udp_echo().await;
    let store = Store::with(&[("alice", "pw", Policy::unlimited())]);
    let proxy = Proxy::start(open_settings(), true, store).await;
    let (_control, relay) = associate(&proxy, Some(("alice", "pw"))).await;
    let packet = |text: &[u8]| wrap("127.0.0.1", target.port(), text);

    // From another address, before the owner has said anything.
    let stranger = socket("127.0.0.77", relay).await;
    for _ in 0..3 {
        stranger.send(&packet(b"stranger")).await.unwrap();
    }
    assert_eq!(receive(&stranger).await, None);
    let owner = socket("127.0.0.1", relay).await;
    owner.send(&packet(b"owner")).await.unwrap();
    assert_eq!(receive(&owner).await, Some(packet(b"owner")));

    // From the same address, behind the same NAT, while the owner is active.
    let neighbour = socket("127.0.0.1", relay).await;
    neighbour.send(&packet(b"neighbour")).await.unwrap();
    assert_eq!(receive(&neighbour).await, None);
    owner.send(&packet(b"again")).await.unwrap();
    assert_eq!(receive(&owner).await, Some(packet(b"again")));
    assert_eq!(proxy.engine.stats().udp_stranger.get(), 4);
}

#[tokio::test]
async fn a_client_whose_port_changes_gets_through_and_the_first_one_stays_in_charge() {
    let target = udp_echo().await;
    let proxy = Proxy::open().await;
    let (_control, relay) = associate(&proxy, None).await;
    let packet = wrap("127.0.0.1", target.port(), b"x");
    let first = socket("127.0.0.1", relay).await;
    first.send(&packet).await.unwrap();
    assert!(receive(&first).await.is_some());
    tokio::time::sleep(Duration::from_millis(5100)).await;
    let second = socket("127.0.0.1", relay).await;
    second.send(&packet).await.unwrap();
    assert!(receive(&second).await.is_some());
    first.send(&packet).await.unwrap();
    assert!(receive(&first).await.is_some());
    second.send(&packet).await.unwrap();
    assert!(receive(&second).await.is_none());
}

#[tokio::test]
async fn a_balance_holds_for_packets_too() {
    let target = udp_echo().await;
    let store =
        Store::with(&[("alice", "pw", Policy { balance: Balance::Left(2500), ..Policy::unlimited() })]);
    let proxy = Proxy::start(open_settings(), true, store).await;
    let (mut control, relay) = associate(&proxy, Some(("alice", "pw"))).await;
    let client = socket("127.0.0.1", relay).await;
    let packet = wrap("127.0.0.1", target.port(), &[7; 1000]);
    client.send(&packet).await.unwrap();
    assert!(receive(&client).await.is_some());
    // 500 left: a packet of 1000 does not fit, one of 500 does, and then it is over.
    client.send(&packet).await.unwrap();
    assert_eq!(receive(&client).await, None);
    client.send(&wrap("127.0.0.1", target.port(), &[7; 500])).await.unwrap();
    assert_eq!(receive(&client).await, None);
    assert!(control.rest().await.is_empty());
    proxy.engine.report().await.unwrap();
    assert_eq!(proxy.store.booked("alice")[..2], [1500, 1000]);
}

#[tokio::test]
async fn idle_associations_end() {
    let mut settings = open_settings();
    settings.udp.idle = Duration::from_millis(200);
    let proxy = Proxy::start(settings, false, Store::default()).await;
    let (mut control, _) = associate(&proxy, None).await;
    assert!(control.rest().await.is_empty());
    assert_eq!(proxy.store.ended().await.end, End::Relayed(Why::Idle));
}

#[tokio::test]
async fn empty_packets_are_a_sign_of_life() {
    let mut settings = open_settings();
    settings.udp.idle = Duration::from_millis(400);
    let target = udp_echo().await;
    let proxy = Proxy::start(settings, false, Store::default()).await;
    let (_control, relay) = associate(&proxy, None).await;
    let client = socket("127.0.0.1", relay).await;
    let empty = wrap("127.0.0.1", target.port(), b"");
    for _ in 0..15 {
        client.send(&empty).await.unwrap();
        assert_eq!(receive(&client).await.as_ref(), Some(&empty));
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn a_name_opens_only_itself() {
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = target.local_addr().unwrap().port();
    let mut settings = open_settings();
    let to = |action, place: &str| Rule { to: vec![Place::from_text(place).unwrap()], ..Rule::new(action) };
    settings.rules.list = vec![to(Action::Allow, "ok.test"), to(Action::Deny, "127.0.0.0/8")];
    let proxy = Proxy::start(settings, false, Store::default()).await;
    let (_control, relay) = associate(&proxy, None).await;
    let client = socket("127.0.0.1", relay).await;
    for _ in 0..2 {
        client.send(&wrap("ok.test", port, b"by name")).await.unwrap();
        client.send(&wrap("127.0.0.1", port, b"by address")).await.unwrap();
    }
    for _ in 0..2 {
        assert_eq!(receive(&target).await.unwrap(), b"by name");
    }
    assert_eq!(receive(&target).await, None);
    // Who was asked may answer, although nobody could have written to this address directly.
    client.send(&wrap("ok.test", port, b"once more")).await.unwrap();
    let (_, from) = target.recv_from(&mut [0; 99]).await.unwrap();
    target.send_to(b"answer", from).await.unwrap();
    assert_eq!(receive(&client).await, Some(wrap("127.0.0.1", port, b"answer")));
    // Its neighbour may not.
    let neighbour = UdpSocket::bind("127.0.0.2:0").await.unwrap();
    neighbour.send_to(b"answer", from).await.unwrap();
    assert_eq!(receive(&client).await, None);
}

/// Gives another address every time.
struct Turning(std::sync::atomic::AtomicU8);

impl Resolve for Turning {
    fn lookup<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Found, LookupError>> {
        let n = self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let addresses = vec![std::net::Ipv4Addr::new(127, 0, 0, 1 + n % 3).into()];
        Box::pin(std::future::ready(Ok(Found { addresses, keep: Duration::ZERO })))
    }
}

#[tokio::test]
async fn a_conversation_stays_with_one_server() {
    let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = first.local_addr().unwrap().port();
    let mut servers = vec![first];
    for ip in ["127.0.0.2", "127.0.0.3"] {
        servers.push(UdpSocket::bind((ip, port)).await.unwrap());
    }
    let cache = CacheOptions { shortest: Duration::ZERO, ..Default::default() };
    let proxy = Proxy::build(open_settings(), false, Store::default(), |builder| {
        builder.resolver(Turning(0.into())).cache(cache)
    })
    .await;
    let (_control, relay) = associate(&proxy, None).await;
    let client = socket("127.0.0.1", relay).await;
    for _ in 0..9 {
        client.send(&wrap("many.test", port, b"x")).await.unwrap();
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let mut counts = Vec::new();
    for server in &servers {
        let mut count = 0;
        while timeout(Duration::from_millis(100), server.recv(&mut [0; 9])).await.is_ok() {
            count += 1;
        }
        counts.push(count);
    }
    counts.sort_unstable();
    assert_eq!(counts, [0, 0, 9]);
}

#[tokio::test]
async fn nobody_talks_for_free_on_the_tcp_connection() {
    let proxy = Proxy::open().await;
    let (mut control, _) = associate(&proxy, None).await;
    let talking = async { while control.0.write_all(&[7; 8192]).await.is_ok() {} };
    timeout(Duration::from_secs(5), talking).await.expect("endless");
    let end = End::Relayed(Why::Client(std::io::ErrorKind::InvalidData));
    assert_eq!(proxy.store.ended().await.end, end);
}

#[tokio::test]
async fn the_next_port_cannot_be_guessed() {
    let mut settings = open_settings();
    settings.udp.ports = Some(40_000..=49_999);
    let proxy = Proxy::start(settings, false, Store::default()).await;
    let mut open = Vec::new();
    for _ in 0..8 {
        open.push(associate(&proxy, None).await);
    }
    let steps: Vec<i32> =
        open.windows(2).map(|two| i32::from(two[1].1.port()) - i32::from(two[0].1.port())).collect();
    assert!(steps.iter().filter(|step| step.abs() <= 8).count() <= 1, "{steps:?}");
}

#[tokio::test]
async fn ports_can_be_fixed() {
    let mut settings = open_settings();
    // Find two ports that are free right now.
    let (a, b) = loop {
        let a = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
        if a < 65_000 && UdpSocket::bind(("127.0.0.1", a + 1)).await.is_ok() {
            break (a, a + 1);
        }
    };
    settings.udp.ports = Some(a..=b);
    let proxy = Proxy::start(settings, false, Store::default()).await;
    let (first, one) = associate(&proxy, None).await;
    let (_second, two) = associate(&proxy, None).await;
    assert!((a..=b).contains(&one.port()) && (a..=b).contains(&two.port()) && one != two);
    // Both are taken. When one is free again, the next client gets it.
    let mut third = proxy.client().await;
    third.hello(None).await;
    assert_eq!(third.request(&request(3, "0.0.0.0", 0)).await, 1);
    drop((first, third));
    proxy.store.ended().await;
    proxy.store.ended().await;
    assert_eq!(associate(&proxy, None).await.1, one);
}
