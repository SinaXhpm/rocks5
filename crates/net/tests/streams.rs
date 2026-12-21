//! The relay with streams that are not plain TCP sockets, and under unusual conditions.
#![allow(missing_docs, clippy::unwrap_used, clippy::panic)]

use std::future::pending;
use std::io;
use std::pin::{Pin, pin};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use rocks5_net::{Any, Open, RelayOptions, Stream, close_gently, relay};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const SOON: Duration = Duration::from_secs(5);

async fn pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (a, b) = tokio::join!(TcpStream::connect(listener.local_addr().unwrap()), listener.accept());
    (a.unwrap(), b.unwrap().0)
}

#[tokio::test]
async fn large_pieces_go_through_any_stream() {
    const TOTAL: usize = 5 << 20;
    let (mut client, near) = tokio::io::duplex(1 << 20);
    let (far, mut target) = tokio::io::duplex(1 << 20);
    tokio::spawn(async move {
        let (mut near, mut far) = (Any(near), Any(far));
        relay(&mut near, &mut far, &Open, RelayOptions::default(), pin!(pending())).await
    });
    let data: Vec<u8> = (0..TOTAL).map(|i| (i % 251) as u8).collect();
    let mut got = vec![0; TOTAL];
    let both = async { tokio::join!(client.write_all(&data), target.read_exact(&mut got)) };
    let (sent, received) = timeout(SOON, both).await.expect("stuck");
    assert!(sent.is_ok() && received.is_ok() && got == data);
}

/// Keeps what is written to itself until it is told to flush, as TLS streams do.
struct Buffered {
    inner: DuplexStream,
    waiting: Vec<u8>,
}

impl AsyncRead for Buffered {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Buffered {
    fn poll_write(mut self: Pin<&mut Self>, _: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        self.waiting.extend_from_slice(bytes);
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while !this.waiting.is_empty() {
            let n = std::task::ready!(Pin::new(&mut this.inner).poll_write(cx, &this.waiting))?;
            this.waiting.drain(..n);
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn data_does_not_get_stuck_in_a_stream_that_buffers() {
    for tcp_source in [true, false] {
        let (mut client, inner_client) = pair().await;
        let (mut target, inner_target) = tokio::io::duplex(1 << 16);
        let running = tokio::spawn(async move {
            let mut to = Any(Buffered { inner: inner_target, waiting: Vec::new() });
            if tcp_source {
                relay(&mut { inner_client }, &mut to, &Open, RelayOptions::default(), pin!(pending())).await
            } else {
                relay(&mut Any(inner_client), &mut to, &Open, RelayOptions::default(), pin!(pending())).await
            }
        });
        for word in [&b"first"[..], b"second"] {
            client.write_all(word).await.unwrap();
            let mut got = vec![0; word.len()];
            timeout(SOON, target.read_exact(&mut got)).await.expect("stuck").unwrap();
            assert_eq!(got, word);
        }
        drop((client, target));
        running.await.unwrap();
    }
}

/// A stream that runs a relay of its own whenever it is read, such as a tunnel inside a tunnel.
struct Nested {
    inner: DuplexStream,
}

impl AsyncRead for Nested {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let (mut a, _b) = tokio::io::duplex(10);
        let (mut c, _d) = tokio::io::duplex(10);
        let mut inside =
            Box::pin(
                async move { relay(&mut a, &mut c, &Open, RelayOptions::default(), pin!(pending())).await },
            );
        let _ = inside.as_mut().poll(cx);
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Nested {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl Stream for Nested {}

#[tokio::test]
async fn a_relay_inside_a_relay_does_not_crash() {
    let (mut client, inner_client) = tokio::io::duplex(1000);
    let (mut target, mut inner_target) = tokio::io::duplex(1000);
    let running = tokio::spawn(async move {
        let mut nested = Nested { inner: inner_client };
        relay(&mut nested, &mut inner_target, &Open, RelayOptions::default(), pin!(pending())).await
    });
    client.write_all(b"hello").await.unwrap();
    let mut got = [0; 5];
    timeout(SOON, target.read_exact(&mut got)).await.expect("no data").unwrap();
    assert_eq!(&got, b"hello");
    let mut nested = Nested { inner: client };
    close_gently(&mut nested, Duration::from_millis(50)).await;
    running.abort();
}

/// Never manages to say goodbye.
struct Endless;

impl AsyncRead for Endless {
    fn poll_read(self: Pin<&mut Self>, _: &mut Context<'_>, _: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for Endless {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

#[tokio::test]
async fn saying_goodbye_has_a_time_limit() {
    let begin = Instant::now();
    let mut endless = Any(Endless);
    let closing = close_gently(&mut endless, Duration::from_millis(100));
    timeout(SOON, closing).await.expect("it hangs");
    assert!(begin.elapsed() >= Duration::from_millis(100));
}
