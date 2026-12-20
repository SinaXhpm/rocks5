//! The kinds of stream a session can run over.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

/// A two-way byte stream: a TCP socket, or anything that behaves like one.
///
/// Wrap your own type in [`Any`] if it does not implement this trait.
pub trait Stream: AsyncRead + AsyncWrite + Send + Unpin {
    /// The TCP socket, if this stream is nothing more than that. The relay can then let the kernel move
    /// the data. A stream that changes the bytes on the way (TLS), or still holds some itself, must answer
    /// `None`.
    fn as_tcp(&self) -> Option<&TcpStream> {
        None
    }
}

impl Stream for TcpStream {
    fn as_tcp(&self) -> Option<&TcpStream> {
        Some(self)
    }
}

impl<S: Stream + ?Sized> Stream for Box<S> {
    fn as_tcp(&self) -> Option<&TcpStream> {
        (**self).as_tcp()
    }
}

impl<S: Stream + ?Sized> Stream for &mut S {
    fn as_tcp(&self) -> Option<&TcpStream> {
        (**self).as_tcp()
    }
}

impl Stream for tokio::io::DuplexStream {}
#[cfg(unix)]
impl Stream for tokio::net::UnixStream {}

/// Makes a [`Stream`] out of any asynchronous reader and writer.
#[derive(Debug)]
pub struct Any<S>(pub S);

impl<S: AsyncRead + AsyncWrite + Send + Unpin> Stream for Any<S> {}

impl<S: AsyncRead + Unpin> AsyncRead for Any<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Any<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}
