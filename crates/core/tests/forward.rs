//! Plain HTTP requests: the target gets one request, the one that was checked, and nothing else.
#![allow(missing_docs, clippy::unwrap_used, clippy::panic)]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{Proxy, Raw, SOON, Store, connect_to, echo, open_settings, server};
use rocks5_core::{Balance, End, Policy};
use rocks5_net::Why;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
use tokio::time::{sleep, timeout};

const LOGIN: &str = "Proxy-Authorization: Basic YWxpY2U6UzNjcmV0UHc=\r\n";
/// What a browser sends next on the same connection: another site, with the login and that site's cookies.
const NEXT: &str = "GET http://bank.test/ HTTP/1.1\r\nHost: bank.test\r\nProxy-Authorization: Basic \
                    YWxpY2U6UzNjcmV0UHc=\r\nCookie: session=secret\r\n\r\n";

/// Sends a request, and something behind it.
async fn get(proxy: &Proxy, target: SocketAddr, behind: &str) -> Raw {
    let mut client = proxy.client().await;
    let request = format!("GET http://ok.test:{}/ HTTP/1.1\r\n{LOGIN}\r\n{behind}", target.port());
    client.send(request.as_bytes()).await;
    client
}

/// Answers without saying how long the answer is, with a pause in it. Like some real servers, it stops when the
/// other side has finished sending.
async fn sensitive(pause: Duration, size: usize) -> SocketAddr {
    server(move |stream| async move {
        let (mut reader, mut writer) = stream.into_split();
        let _ = reader.read(&mut [0; 4096]).await;
        let mut more = [0; 4096];
        let answering = async {
            let _ = writer.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
            sleep(pause).await;
            let _ = writer.write_all(&vec![7; size]).await;
        };
        tokio::select! {
            () = answering => {}
            () = async { while matches!(reader.read(&mut more).await, Ok(1..)) {} } => {}
        }
    })
    .await
}

async fn proxy() -> Proxy {
    Proxy::start(open_settings(), true, Store::with(&[("alice", "S3cretPw", Policy::unlimited())])).await
}

/// A web server that answers as soon as it has `wait_for`, and never closes by itself. It tells everything it
/// got, once the connection has ended.
async fn web(
    wait_for: &'static [u8],
    answer: &'static [&'static [u8]],
) -> (SocketAddr, UnboundedReceiver<String>) {
    let (tell, told) = unbounded_channel();
    let addr = server(move |mut stream| {
        let tell = tell.clone();
        async move {
            let mut got = Vec::new();
            while !got.windows(wait_for.len()).any(|part| part == wait_for) {
                if !matches!(stream.read_buf(&mut got).await, Ok(1..)) {
                    let _ = tell.send(String::from_utf8(got).unwrap());
                    return;
                }
            }
            for part in answer {
                stream.write_all(part).await.unwrap();
                sleep(Duration::from_millis(30)).await;
            }
            while matches!(stream.read_buf(&mut got).await, Ok(1..)) {}
            let _ = tell.send(String::from_utf8(got).unwrap());
        }
    })
    .await;
    (addr, told)
}

async fn told(told: &mut UnboundedReceiver<String>) -> String {
    timeout(SOON, told.recv()).await.expect("still open").unwrap()
}

#[tokio::test]
async fn a_request_arrives_as_the_target_expects_it() {
    let (target, mut got) = web(b"\r\n\r\nbody", &[b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"]).await;
    let proxy = proxy().await;
    let mut client = proxy.client().await;
    let port = target.port();
    let message = format!(
        "POST http://ok.test:{port}/a?b HTTP/1.1\r\nHost: evil\r\n{LOGIN}Content-Length: 4\r\n\
         Connection: X-Mine, keep-alive\r\nX-Mine: 1\r\nX-Yours: 2\r\n\r\nbody"
    );
    client.send(message.as_bytes()).await;
    client.expect(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
    drop(client);
    let wanted = format!(
        "POST /a?b HTTP/1.1\r\nHost: ok.test:{port}\r\nContent-Length: 4\r\nX-Yours: 2\r\n\
         Connection: close\r\n\r\nbody"
    );
    assert_eq!(told(&mut got).await, wanted);
    let session = proxy.store.ended().await;
    assert_eq!((session.up, session.end), (wanted.len() as u64, End::Relayed(Why::Finished)));
}

#[tokio::test]
async fn the_next_request_never_reaches_the_first_target() {
    // The target says it keeps the connection, and it does.
    const ANSWER: &[&[u8]] =
        &[b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Le", b"ngth: 5\r\n\r\nhe", b"llo"];
    // Together with the first request, right after it, while the answer comes, and after it.
    for pause in [None, Some(0), Some(40), Some(300)] {
        let (target, mut got) = web(b"\r\n\r\n", ANSWER).await;
        let proxy = proxy().await;
        let mut client = proxy.client().await;
        let first = format!("GET http://ok.test:{}/ HTTP/1.1\r\n{LOGIN}\r\n", target.port());
        let begin = Instant::now();
        match pause {
            None => client.send(format!("{first}{NEXT}").as_bytes()).await,
            Some(ms) => {
                client.send(first.as_bytes()).await;
                sleep(Duration::from_millis(ms)).await;
                client.send(NEXT.as_bytes()).await;
            }
        }
        // The whole answer, and a clear end: the client asks again on a connection of its own.
        let answer = client.rest().await;
        let wanted = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";
        assert_eq!(String::from_utf8(answer).unwrap(), wanted, "{pause:?}");
        assert!(begin.elapsed() < Duration::from_secs(4), "{:?}", begin.elapsed());
        drop(client);
        let got = told(&mut got).await;
        assert!(got.starts_with("GET / HTTP/1.1\r\n") && got.ends_with("\r\n\r\n"), "{got}");
        for secret in ["bank.test", "secret", "YWxp"] {
            assert!(!got.contains(secret), "{pause:?}: {secret} in {got}");
        }
        assert_eq!(proxy.store.ended().await.end, End::Relayed(Why::Finished));
    }
}

#[tokio::test]
async fn a_body_in_pieces_ends_where_it_ends() {
    const ANSWER: &[&[u8]] = &[b"HTTP/1.1 204 No Content\r\n\r\n"];
    let body = "4\r\nWiki\r\n6;x=y\r\npedia \r\n0\r\nTrailer: 1\r\n\r\n";
    for one_by_one in [false, true] {
        let (target, mut got) = web(b"0\r\nTrailer: 1\r\n\r\n", ANSWER).await;
        let proxy = proxy().await;
        let mut client = proxy.client().await;
        let head = format!(
            "POST http://slow.test:{}/ HTTP/1.1\r\n{LOGIN}Transfer-Encoding: chunked\r\n\r\n",
            target.port()
        );
        client.send(head.as_bytes()).await;
        // The name is still being looked up when the rest comes.
        let rest = format!("{body}{NEXT}");
        client.0.set_nodelay(true).unwrap();
        for part in rest.as_bytes().chunks(if one_by_one { 1 } else { rest.len() }) {
            client.send(part).await;
            if one_by_one {
                sleep(Duration::from_millis(2)).await;
            }
        }
        let answer = String::from_utf8(client.rest().await).unwrap();
        assert_eq!(answer, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
        drop(client);
        let got = told(&mut got).await;
        assert!(got.ends_with(body) && got.matches("HTTP/1.1").count() == 1, "{got}");
    }
}

#[tokio::test]
async fn broken_bodies_are_refused() {
    for (headers, body) in [
        ("Transfer-Encoding: chunked\r\n", "xyz\r\n"),
        ("Transfer-Encoding: chunked\r\nContent-Length: 3\r\n", "0\r\n\r\n"),
        ("Transfer-Encoding: gzip\r\n", ""),
        ("Content-Length: 3\r\nContent-Length: 4\r\n", "abcd"),
        ("Content-Length: +3\r\n", "abc"),
    ] {
        // Nothing may have reached the target by then.
        let (target, mut got) = web(b"\r\n\r\n", &[]).await;
        let proxy = proxy().await;
        let mut client = proxy.client().await;
        let message =
            format!("POST http://ok.test:{}/ HTTP/1.1\r\n{LOGIN}{headers}\r\n{body}", target.port());
        client.send(message.as_bytes()).await;
        let answer = String::from_utf8(client.rest().await).unwrap();
        assert!(answer.starts_with("HTTP/1.1 400 "), "{headers}: {answer}");
        assert_eq!(proxy.store.ended().await.end, End::Garbage);
        assert!(got.try_recv().is_err());
    }
}

#[tokio::test]
async fn go_on_is_not_yet_the_answer() {
    const ANSWER: &[&[u8]] = &[
        b"HTTP/1.1 100 Continue\r\n\r\n",
        b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\nKeep-Alive: timeout=5\r\n",
        b"Content-Length: 2\r\n\r\nok",
    ];
    let (target, mut got) = web(b"\r\n\r\n", ANSWER).await;
    let proxy = proxy().await;
    let mut client = proxy.client().await;
    let head = format!(
        "PUT http://ok.test:{}/ HTTP/1.1\r\n{LOGIN}Expect: 100-continue\r\nContent-Length: 4\r\n\r\n",
        target.port()
    );
    client.send(head.as_bytes()).await;
    client.expect(b"HTTP/1.1 100 Continue\r\n\r\n").await;
    client.send(b"body").await;
    client.expect(b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n").await;
    client.expect(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
    drop(client);
    assert!(told(&mut got).await.ends_with("\r\n\r\nbody"));
}

#[tokio::test]
async fn other_answers_pass_unchanged() {
    const LONG: &[u8] = &[b'x'; 100_000];
    const ANSWERS: [&[&[u8]]; 3] =
        [&[b"I am no web server\n"], &[b"HTTP/1.1 200 OK\r\nX: ", LONG], &[b"HTTP/1.1 2"]];
    for answer in ANSWERS {
        let target = server(move |mut stream| async move {
            let _ = stream.read(&mut [0; 4096]).await;
            for part in answer {
                let _ = stream.write_all(part).await;
            }
        })
        .await;
        let proxy = proxy().await;
        let mut client = proxy.client().await;
        client
            .send(format!("GET http://ok.test:{}/ HTTP/1.0\r\n{LOGIN}\r\n", target.port()).as_bytes())
            .await;
        assert_eq!(client.rest().await, answer.concat());
    }
}

#[tokio::test]
async fn what_is_no_http_is_not_held_back() {
    // These targets never hang up and say nothing more.
    for answer in [&b"ICY 200 OK\r\nicy-name: radio\r\n"[..], b"HTTP/1.0 200 OK\nContent-Length: 5\n\nhello"]
    {
        let target = server(move |mut stream| async move {
            let _ = stream.read(&mut [0; 4096]).await;
            let (first, rest) = answer.split_at(4);
            let _ = stream.write_all(first).await;
            sleep(Duration::from_millis(30)).await;
            let _ = stream.write_all(rest).await;
            let _ = stream.read(&mut [0; 1]).await;
        })
        .await;
        let proxy = proxy().await;
        let mut client = proxy.client().await;
        client
            .send(format!("GET http://ok.test:{}/ HTTP/1.0\r\n{LOGIN}\r\n", target.port()).as_bytes())
            .await;
        client.expect(answer).await;
    }
}

#[tokio::test]
async fn a_large_answer_arrives_whole_at_a_slow_client() {
    const PART: &[u8] = &[b'x'; 1 << 20];
    let target = server(|mut stream| async move {
        let _ = stream.read(&mut [0; 4096]).await;
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
        for _ in 0..8 {
            let _ = stream.write_all(PART).await;
        }
    })
    .await;
    let proxy = proxy().await;
    let mut client = proxy.client().await;
    client
        .send(format!("GET http://ok.test:{}/ HTTP/1.1\r\n{LOGIN}\r\n{NEXT}", target.port()).as_bytes())
        .await;
    // Longer than the silence after which an answer counts as complete.
    sleep(Duration::from_millis(1500)).await;
    let answer = client.rest().await;
    assert_eq!(answer.len(), b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".len() + 8 * PART.len());
}

#[tokio::test]
async fn a_download_that_was_cut_does_not_look_complete() {
    let target = sensitive(Duration::ZERO, 10_000_000).await;
    let policy = Policy { balance: Balance::Left(300_000), ..Policy::unlimited() };
    let proxy = Proxy::start(open_settings(), true, Store::with(&[("alice", "S3cretPw", policy)])).await;
    get(&proxy, target, "").await.until_cut_off().await;
}

#[tokio::test]
async fn a_client_that_hangs_up_is_noticed_behind_a_next_request_too() {
    let (target, mut got) = web(b"never", &[]).await;
    let proxy = proxy().await;
    for cut in [false, true] {
        let mut client = get(&proxy, target, "").await;
        for _ in 0..3 {
            sleep(Duration::from_millis(40)).await;
            client.send(NEXT.as_bytes()).await;
        }
        sleep(Duration::from_millis(40)).await;
        if cut {
            client.cut_off()
        } else {
            drop(client)
        }
        // The target hears of it as well.
        told(&mut got).await;
    }
}

#[tokio::test]
async fn a_slow_client_with_a_long_next_request_gets_the_whole_answer() {
    let target = sensitive(Duration::ZERO, 400_000).await;
    let proxy = proxy().await;
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(16 * 1024).unwrap();
    let mut client = Raw(socket.connect(proxy.addr).await.unwrap());
    let request = format!("GET http://ok.test:{}/ HTTP/1.1\r\n{LOGIN}\r\n", target.port());
    client.send(request.as_bytes()).await;
    sleep(Duration::from_millis(40)).await;
    client.send(NEXT.replace("secret", &"c".repeat(20_000)).as_bytes()).await;
    let (mut got, mut buf) = (0, vec![0; 8192]);
    loop {
        match client.0.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) => panic!("{e} after {got} bytes"),
        }
        sleep(Duration::from_millis(5)).await;
    }
    assert!(got > 400_000);
}

#[tokio::test]
async fn an_answer_may_pause_and_a_client_may_be_slow() {
    let proxy = proxy().await;
    for behind in ["", "\r\n", NEXT] {
        let mut client = get(&proxy, sensitive(Duration::from_millis(1500), 10).await, behind).await;
        assert!(client.rest().await.ends_with(&[7; 10]), "cut, and looks complete: {behind}");
    }
    let mut client = get(&proxy, sensitive(Duration::ZERO, 20_000_000).await, NEXT).await;
    sleep(Duration::from_millis(1500)).await;
    assert!(client.rest().await.len() > 20_000_000);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_website_cannot_stop_the_others() {
    // Thousands of tiny header lines, and answers that only say "go on".
    let many = ["HTTP/1.1 200 OK\r\n", &"a:\r\n".repeat(16_000), "\r\n"].concat();
    let endless = "HTTP/1.1 100\r\n\r\n".repeat(250_000);
    let proxy = proxy().await;
    let (mut other, code) = proxy.connect(Some(("alice", "S3cretPw")), &connect_to(echo().await)).await;
    assert_eq!(code, 0);
    for answer in [many, endless] {
        let answer = Arc::new(answer);
        let hostile = server(move |mut stream| {
            let answer = answer.clone();
            async move {
                let _ = stream.read(&mut [0; 4096]).await;
                let _ = stream.write_all(answer.as_bytes()).await;
            }
        })
        .await;
        let mut pages = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let mut client = get(&proxy, hostile, "").await;
            pages.spawn(async move { client.0.read_to_end(&mut Vec::new()).await });
        }
        let begin = Instant::now();
        while pages.try_join_next().is_none() {
            let one = Instant::now();
            other.send(b"k").await;
            other.receive(1).await;
            assert!(one.elapsed() < Duration::from_secs(2), "one key press took {:?}", one.elapsed());
        }
        while pages.join_next().await.is_some() {}
        assert!(begin.elapsed() < Duration::from_secs(15), "{:?}", begin.elapsed());
    }
}

#[tokio::test]
async fn an_answer_before_the_end_of_the_request_is_an_answer() {
    const ANSWER: &[&[u8]] = &[b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 2\r\n\r\nno"];
    let (target, mut got) = web(b"\r\n\r\n", ANSWER).await;
    let proxy = proxy().await;
    let mut client = proxy.client().await;
    let port = target.port();
    let head = format!("POST http://ok.test:{port}/ HTTP/1.1\r\n{LOGIN}Content-Length: 1000\r\n\r\nfirst");
    client.send(head.as_bytes()).await;
    // Neither of them hangs up, and still it is clear that this is all.
    assert!(client.rest().await.ends_with(b"\r\n\r\nno"));
    // A client that goes on anyway gets its request through.
    client.send(&[b'x'; 995]).await;
    let sent = told(&mut got).await;
    assert!(sent.ends_with(&"x".repeat(995)), "{} bytes", sent.len());
    assert_eq!(proxy.store.ended().await.end, End::Relayed(Why::Finished));
}

#[tokio::test]
async fn an_answer_to_head_has_no_body() {
    let (target, _got) = web(b"\r\n\r\n", &[b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n"]).await;
    let proxy = proxy().await;
    let mut client = proxy.client().await;
    client.send(format!("HEAD http://ok.test:{}/ HTTP/1.1\r\n{LOGIN}\r\n", target.port()).as_bytes()).await;
    // The target does not hang up, and the length is not that of this answer.
    let answer = client.rest().await;
    assert_eq!(answer, b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\nConnection: close\r\n\r\n");
}

#[tokio::test]
async fn a_session_ends_with_its_answer_even_if_the_client_stays() {
    let target = server(|mut stream| async move {
        let _ = stream.read(&mut [0; 4096]).await;
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
    })
    .await;
    let proxy = proxy().await;
    let mut client = proxy.client().await;
    client.send(format!("GET http://ok.test:{}/ HTTP/1.1\r\n{LOGIN}\r\n", target.port()).as_bytes()).await;
    assert!(client.rest().await.ends_with(b"\r\n\r\nok"));
    // The client has seen the end, and does not close its side.
    let begin = Instant::now();
    assert_eq!(proxy.store.ended().await.end, End::Relayed(Why::Finished));
    assert!(begin.elapsed() < Duration::from_secs(4), "{:?}", begin.elapsed());
    drop(client);
}

#[tokio::test]
async fn a_client_that_hangs_up_is_noticed() {
    let (target, mut got) = web(b"\r\n\r\n", &[]).await;
    let proxy = proxy().await;
    let mut client = proxy.client().await;
    client.send(format!("GET http://ok.test:{}/ HTTP/1.1\r\n{LOGIN}\r\n", target.port()).as_bytes()).await;
    sleep(Duration::from_millis(100)).await;
    drop(client);
    assert!(told(&mut got).await.starts_with("GET / HTTP/1.1\r\n"));
}
