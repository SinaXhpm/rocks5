//! Random plain HTTP exchanges over tiny streams, in virtual time: whatever is cut where, the target gets exactly
//! its request, and the client exactly the answer to it.
#![allow(missing_docs, clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{Names, open_settings};
use rocks5_core::{BoxFuture, Destination, End, Engine, Failure, Profile, Reached, Route};
use rocks5_net::Why;
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::time::{sleep, timeout};

/// How many, unless the environment variable COUNT says something else. SEED is where to begin.
const COUNT: u64 = 150;

struct Dice(u64);

impl Dice {
    const fn roll(&mut self, sides: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % sides
    }

    /// Small numbers are as likely as large ones.
    fn size(&mut self, most_bits: u64) -> usize {
        let sides = 1 << self.roll(most_bits);
        1 + self.roll(sides) as usize
    }

    fn text(&mut self, sizes: &[u64]) -> String {
        let most = sizes[self.roll(sizes.len() as u64) as usize];
        (0..self.roll(most)).map(|_| char::from(b'a' + self.roll(26) as u8)).collect()
    }
}

/// Leads to one prepared stream, after a while.
struct Ready(Arc<Mutex<Option<DuplexStream>>>, Duration);

impl Route for Ready {
    fn connect<'a>(&'a self, _: Destination<'a>) -> BoxFuture<'a, Result<Reached, Failure>> {
        Box::pin(async move {
            sleep(self.1).await;
            let stream = self.0.lock().unwrap().take().unwrap();
            Ok(Reached { stream: Box::new(stream), local: None })
        })
    }
}

/// In pieces of any size, with pauses. False if the other side has had enough.
async fn send(to: &mut (impl AsyncWrite + Unpin), bytes: &[u8], mut dice: Dice) -> bool {
    let mut rest = bytes;
    while !rest.is_empty() {
        let (piece, after) = rest.split_at(dice.size(13).min(rest.len()));
        if to.write_all(piece).await.is_err() {
            return false;
        }
        rest = after;
        if dice.roll(8) == 0 {
            sleep(Duration::from_millis(dice.roll(3000))).await;
        }
    }
    true
}

/// A body, with the header that says where it ends.
fn body(dice: &mut Dice, sizes: &[u64]) -> (String, String) {
    let text = dice.text(sizes);
    if dice.roll(2) == 0 {
        return (format!("Content-Length: {}\r\n", text.len()), text);
    }
    let (mut out, mut rest) = (String::new(), text.as_str());
    while !rest.is_empty() {
        let (chunk, after) = rest.split_at(dice.size(13).min(rest.len()));
        out += &format!("{:x}\r\n{chunk}\r\n", chunk.len());
        rest = after;
    }
    ("Transfer-Encoding: chunked\r\n".into(), out + "0\r\n\r\n")
}

async fn exchange(seed: u64) {
    let mut dice = Dice(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let (length, data) = body(&mut dice, &[1, 50, 3000, 40_000]);
    let next = match dice.roll(3) {
        0 => String::new(),
        1 => "\r\n".into(),
        _ => format!("GET http://b.test/ HTTP/1.1\r\nCookie: secret{}\r\n\r\n", dice.text(&[400])),
    };
    let sent = format!("POST http://ok.test/ HTTP/1.1\r\nX: y\r\n{length}\r\n{data}{next}");
    let request =
        format!("POST / HTTP/1.1\r\nHost: ok.test\r\nX: y\r\n{length}Connection: close\r\n\r\n{data}");

    let interim = "HTTP/1.1 100 Continue\r\nA: b\r\n\r\n".repeat(dice.roll(3) as usize);
    let (length, data) = body(&mut dice, &[1, 100, 10_000, 300_000]);
    let pad = dice.text(&[2000]);
    let answered = format!(
        "{interim}HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nP: {pad}\r\n{length}\r\n{data}{}",
        // Some servers send more than they said.
        ["", "\r\n", "HTTP/1.1 200 OK\r\n\r\nnobody asked"][dice.roll(3) as usize]
    );
    let answer = format!("{interim}HTTP/1.1 200 OK\r\nP: {pad}\r\n{length}Connection: close\r\n\r\n{data}");
    let target_hangs_up = dice.roll(2) == 0;

    // So that not all of it takes virtual hours.
    let least = sent.len().max(answered.len()) / 400;
    let (client, near) = tokio::io::duplex(least + dice.size(17));
    let (far, mut target) = tokio::io::duplex(least + dice.size(17));
    let route = Ready(Arc::new(Mutex::new(Some(far))), Duration::from_millis(dice.roll(200)));
    let engine = Engine::builder().settings(open_settings()).resolver(Names).route(route).build();
    let profile = Profile { login: false, ..Default::default() };
    let session = engine.handle(near, "192.0.2.1:5".parse().unwrap(), &profile);

    let (to_client, to_target) = (Dice(seed * 37 + 11), Dice(seed * 43 + 17));
    let mut slow = Dice(seed * 41 + 13);
    let serving = async {
        let mut got = Vec::new();
        while got.len() < request.len() && matches!(target.read_buf(&mut got).await, Ok(1..)) {}
        assert!(got == request.as_bytes(), "another request: {}", String::from_utf8_lossy(&got));
        let (mut reader, mut writer) = tokio::io::split(target);
        let mut more = Vec::new();
        let answering = async {
            send(&mut writer, answered.as_bytes(), to_client).await;
            if target_hangs_up {
                let _ = writer.shutdown().await;
            }
        };
        let _ = tokio::join!(reader.read_to_end(&mut more), answering);
        assert!(more.is_empty(), "the target got more: {}", String::from_utf8_lossy(&more));
    };
    let asking = async {
        let (mut reader, mut writer) = tokio::io::split(client);
        let reading = async {
            let mut got = Vec::new();
            // To the end, which has to come by itself.
            while !matches!(reader.read_buf(&mut got).await.unwrap(), 0) {
                if slow.roll(20) == 0 {
                    sleep(Duration::from_millis(slow.roll(3000))).await;
                }
            }
            assert!(got == answer.as_bytes(), "another answer, {} of {} bytes", got.len(), answer.len());
        };
        let writing = async {
            send(&mut writer, sent.as_bytes(), to_target).await;
            // The client itself never hangs up first.
            std::future::pending::<()>().await;
        };
        tokio::select! {
            () = reading => {}
            () = writing => {}
        }
    };
    let all = async { tokio::join!(session, serving, asking).0 };
    let session = timeout(Duration::from_secs(40_000), all).await.expect("stuck");
    assert!(matches!(session.end, End::Relayed(Why::Finished)), "{:?}", session.end);
}

#[tokio::test(start_paused = true)]
async fn everybody_gets_what_is_theirs() {
    let number = |name| std::env::var(name).ok().and_then(|text| text.parse().ok());
    let from = number("SEED").unwrap_or(1);
    for seed in from..from + number("COUNT").unwrap_or(COUNT) {
        let done = tokio::spawn(exchange(seed)).await;
        assert!(done.is_ok(), "run it again with SEED={seed} COUNT=1");
    }
}
