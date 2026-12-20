//! Listening sockets that survive a shortage of file handles.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::sleep;

use crate::TcpOptions;

/// The first pause after trouble, and the longest.
const PAUSE: (Duration, Duration) = (Duration::from_millis(10), Duration::from_secs(1));

/// How to listen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenOptions {
    /// Options for accepted connections.
    pub tcp: TcpOptions,
    /// How many new connections may wait to be accepted. The system may allow fewer.
    pub backlog: u32,
    /// Share the port with other listeners that also set this, so that new connections are spread over
    /// them. Linux and BSD only.
    pub share_port: bool,
    /// Allow an address this machine does not have yet. Linux only.
    pub free_bind: bool,
}

impl Default for ListenOptions {
    fn default() -> Self {
        Self { tcp: TcpOptions::default(), backlog: 4096, share_port: false, free_bind: false }
    }
}

/// A listening TCP socket.
#[derive(Debug)]
pub struct Listener {
    inner: TcpListener,
    tcp: TcpOptions,
    pause: Duration,
}

impl Listener {
    /// Starts to listen. An IPv6 address takes IPv6 connections only, so `0.0.0.0` and `[::]` can be
    /// used side by side with the same port.
    ///
    /// # Errors
    /// If the address cannot be used.
    pub fn bind(addr: SocketAddr, options: &ListenOptions) -> io::Result<Self> {
        let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
        if addr.is_ipv6() {
            socket.set_only_v6(true)?;
        }
        // On Windows this option would let two programs listen on the same port.
        #[cfg(unix)]
        socket.set_reuse_address(true)?;
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "freebsd", target_os = "macos"))]
        if options.share_port {
            socket.set_reuse_port(true)?;
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if options.free_bind {
            if addr.is_ipv4() { socket.set_freebind_v4(true)? } else { socket.set_freebind_v6(true)? }
        }
        socket.bind(&addr.into())?;
        socket.listen(i32::try_from(options.backlog).unwrap_or(i32::MAX))?;
        Self::from_std(socket.into(), options)
    }

    /// Takes over a socket that already listens, for example one opened by another process.
    ///
    /// # Errors
    /// If the options cannot be set.
    pub fn from_std(socket: std::net::TcpListener, options: &ListenOptions) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        // On Linux an accepted connection inherits these, which saves six system calls for each.
        options.tcp.apply(&socket)?;
        Ok(Self { inner: TcpListener::from_std(socket)?, tcp: options.tcp.clone(), pause: Duration::ZERO })
    }

    /// Gives the socket back, still listening.
    ///
    /// # Errors
    /// If the runtime does not let go of it.
    pub fn into_std(self) -> io::Result<std::net::TcpListener> {
        self.inner.into_std()
    }

    /// The address this socket listens on.
    ///
    /// # Errors
    /// If the operating system does not tell.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    /// The socket itself.
    #[must_use]
    pub const fn get_ref(&self) -> &TcpListener {
        &self.inner
    }

    /// Waits for the next connection.
    ///
    /// Can be dropped at any time without losing a connection.
    ///
    /// # Errors
    /// When the system is short of file handles or memory. The listener stays usable: the next call waits
    /// a moment first, longer each time, so calling in a loop neither spins nor floods a log.
    pub async fn accept(&mut self) -> io::Result<(TcpStream, SocketAddr)> {
        if !self.pause.is_zero() {
            sleep(self.pause).await;
        }
        let mut lost = 0;
        loop {
            match self.inner.accept().await {
                Ok((stream, peer)) => {
                    self.pause = Duration::ZERO;
                    if !cfg!(any(target_os = "linux", target_os = "android")) {
                        // The connection may be gone already. Its first read will tell.
                        let _ = self.tcp.apply(&stream);
                    }
                    return Ok((stream, peer));
                }
                // A connection that ended before we took it is no trouble of the listener. If there is
                // nothing but such errors, it is.
                Err(e) if is_about_the_connection(&e) && lost < 100 => lost += 1,
                Err(e) => {
                    self.pause = (self.pause * 2).clamp(PAUSE.0, PAUSE.1);
                    return Err(e);
                }
            }
        }
    }
}

/// `accept(2)`: Linux reports errors of the new connection here, and says to carry on.
fn is_about_the_connection(e: &io::Error) -> bool {
    use io::ErrorKind as Kind;
    matches!(
        e.kind(),
        Kind::ConnectionAborted
            | Kind::ConnectionReset
            | Kind::Interrupted
            | Kind::NetworkDown
            | Kind::NetworkUnreachable
            | Kind::HostUnreachable
            | Kind::PermissionDenied
            | Kind::TimedOut
            | Kind::Unsupported
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use socket2::SockRef;
    use tokio::time::Instant;

    fn loopback() -> SocketAddr {
        "127.0.0.1:0".parse().unwrap()
    }

    #[tokio::test]
    async fn accepted_connections_have_the_options() {
        let mut listener = Listener::bind(loopback(), &ListenOptions::default()).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (accepted, peer) = listener.accept().await.unwrap();
        assert_eq!(peer, client.local_addr().unwrap());
        let socket = SockRef::from(&accepted);
        assert!(socket.tcp_nodelay().unwrap());
        assert!(socket.keepalive().unwrap());
        #[cfg(target_os = "linux")]
        {
            let tcp = TcpOptions::default();
            let keepalive = tcp.keepalive.unwrap();
            assert_eq!(socket.tcp_keepalive_time().unwrap(), keepalive.idle);
            assert_eq!(socket.tcp_keepalive_interval().unwrap(), keepalive.interval);
            assert_eq!(socket.tcp_keepalive_retries().unwrap(), keepalive.probes);
            assert_eq!(socket.tcp_user_timeout().unwrap(), tcp.stalled);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn trouble_leads_to_growing_pauses() {
        let mut listener = Listener::bind(loopback(), &ListenOptions::default()).unwrap();
        let addr = listener.local_addr().unwrap();
        listener.pause = PAUSE.1;
        let before = Instant::now();
        let client = std::net::TcpStream::connect(addr).unwrap();
        listener.accept().await.unwrap();
        assert!(before.elapsed() >= PAUSE.1);
        assert_eq!(listener.pause, Duration::ZERO);
        drop(client);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn two_listeners_can_share_a_port() {
        let options = ListenOptions { share_port: true, ..Default::default() };
        let first = Listener::bind(loopback(), &options).unwrap();
        let addr = first.local_addr().unwrap();
        Listener::bind(addr, &options).unwrap();
        assert_eq!(
            Listener::bind(addr, &ListenOptions::default()).unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
    }
}
