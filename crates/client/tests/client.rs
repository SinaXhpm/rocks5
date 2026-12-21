//! The client against our own server, and against servers that misbehave.
#![allow(missing_docs, clippy::unwrap_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rocks5_client::{Error, Login, Proxy, Status, connect_over};
use rocks5_core::rules::{Protection, Rules};
use rocks5_core::{Accounts, BoxFuture, Credentials, Denied, Engine, Grant, Policy, Profile, Settings};
use rocks5_net::{ListenOptions, Listener};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

struct Alice;

impl Accounts for Alice {
    fn login<'a>(&'a self, login: &'a Credentials<'a>) -> BoxFuture<'a, Result<Grant, Denied>> {
        let good = login.user == b"alice" && login.password == b"secret";
        let grant = Grant { name: "alice".into(), policy: Arc::new(Policy::unlimited()) };
        Box::pin(std::future::ready(if good { Ok(grant) } else { Err(Denied::BadLogin) }))
    }
}

async fn server(login: bool) -> SocketAddr {
    let rules = Rules { protection: Protection { private: false, ports: Vec::new() }, ..Default::default() };
    let engine = Engine::builder().settings(Settings { rules, ..Default::default() }).accounts(Alice).build();
    let listener = Listener::bind("127.0.0.1:0".parse().unwrap(), &ListenOptions::default()).unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { engine.serve(listener, Profile { login, ..Default::default() }).await });
    addr
}

async fn greeter() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            // Speaks first, so its words follow right behind the proxy's reply.
            let _ = stream.write_all(b"hello").await;
        }
    });
    addr
}

#[tokio::test]
async fn connects_and_loses_no_byte() {
    let target = greeter().await;
    let login = Login::new("alice", "secret").unwrap();
    let proxies = [Proxy::new(server(false).await), Proxy::new(server(true).await).with_login(login)];
    for proxy in proxies {
        for _ in 0..20 {
            let mut stream = proxy.connect(target).await.unwrap();
            let mut text = String::new();
            stream.read_to_string(&mut text).await.unwrap();
            assert_eq!(text, "hello");
        }
        assert!(proxy.connect(target.to_string()).await.is_ok());
        assert!(proxy.connect(("127.0.0.1", target.port())).await.is_ok());
    }
}

#[tokio::test]
async fn every_failure_says_where_it_is() {
    let (open, closed) = (Proxy::new(server(false).await), Proxy::new(server(true).await));
    let wrong = closed.clone().with_login(Login::new("alice", "wrong").unwrap());
    let nobody = Proxy::new("127.0.0.9:1".parse().unwrap());
    let target = "127.0.0.9:1";
    assert!(matches!(open.connect(target).await, Err(Error::Refused(Status::ConnectionRefused))));
    assert!(matches!(closed.connect(target).await, Err(Error::Login)));
    assert!(matches!(wrong.connect(target).await, Err(Error::Login)));
    assert!(matches!(nobody.connect(target).await, Err(Error::Io(_))));
    assert!(matches!(open.connect("no port").await, Err(Error::Target)));
    assert!(Login::new([b'x'; 256], "").is_err());
    assert!(!format!("{wrong:?}").contains("wrong"));
}

#[tokio::test]
async fn udp_through_the_proxy() {
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    // Some systems send packets of 9 KB at most unless the buffer is larger.
    let _ = socket2::SockRef::from(&echo).set_send_buffer_size(1 << 18);
    let addr = echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0; 65_535];
        while let Ok((len, from)) = echo.recv_from(&mut buf).await {
            let _ = echo.send_to(&buf[..len], from).await;
        }
    });
    let udp = Proxy::new(server(false).await).udp().await.unwrap();
    let data = vec![7; 20_000];
    udp.send_to(&data, addr).await.unwrap();
    let mut buf = vec![0; 30_000];
    let (len, from) = udp.recv_from(&mut buf).await.unwrap();
    assert_eq!((&buf[..len], from), (&data[..], Some(addr)));
    // A packet larger than the buffer is cut, nothing more.
    udp.send_to(&data, addr).await.unwrap();
    let mut small = [0; 50];
    assert_eq!(udp.recv_from(&mut small).await.unwrap(), (50, Some(addr)));
}

/// Answers the handshake with these bytes, whatever the client says, then hangs up.
async fn over(script: &[u8]) -> Result<SocketAddr, Error> {
    let (mut client, mut server) = tokio::io::duplex(4096);
    server.write_all(script).await.unwrap();
    server.shutdown().await.unwrap();
    let connecting = connect_over(&mut client, None, "a.example:1");
    tokio::time::timeout(Duration::from_secs(2), connecting).await.expect("it hangs")
}

#[tokio::test]
async fn odd_servers_cause_errors_and_never_a_crash() {
    let good = over(&[5, 0, 5, 0, 0, 1, 1, 2, 3, 4, 0, 80]).await;
    assert_eq!(good.unwrap(), "1.2.3.4:80".parse().unwrap());
    // A name instead of an address, even an empty-looking one.
    assert!(over(b"\x05\x00\x05\x00\x00\x03\x01x\x00\x50").await.is_ok());
    for code in 1..=255 {
        let result = over(&[5, 0, 5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        assert!(matches!(result, Err(Error::Refused(status)) if status.code() == code), "{code}");
    }
    for script in [
        &b""[..],
        b"\x05",
        b"HTTP/1.1 400 Bad Request\r\n\r\n",
        b"\x04\x00",
        b"\x05\x00\x05\x00\x00\x09\x00\x00",
        b"\x05\x00\x05\x00\x00\x03\x00\x00\x50",
        b"\x05\x00\x05\x00\x00\x03\xffshort",
        b"\x05\x00\x05",
    ] {
        assert!(matches!(over(script).await, Err(Error::Io(_) | Error::Protocol(_))), "{script:?}");
    }
    assert!(matches!(over(&[5, 2]).await, Err(Error::Login)));
    assert!(matches!(over(&[5, 0xff]).await, Err(Error::Login)));
}

#[tokio::test]
async fn random_answers_never_crash_it() {
    let mut random = 7u64;
    for _ in 0..3000 {
        let mut script = vec![5, 0, 5, 0, 0, 1, 1, 2, 3, 4, 0, 80];
        for _ in 0..4 {
            random = random.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            let at = (random >> 40) as usize % script.len();
            script[at] = (random >> 32) as u8;
        }
        script.truncate((random >> 50) as usize % 14);
        let _ = over(&script).await;
    }
}
