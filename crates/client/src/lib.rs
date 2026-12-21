//! A SOCKS5 client for any asynchronous stream.
//!
//! ```no_run
//! use rocks5_client::{Login, Proxy};
//! use tokio::io::AsyncWriteExt;
//!
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! let proxy = Proxy::new("192.0.2.1:1080".parse()?).with_login(Login::new("alice", "secret")?);
//! let mut stream = proxy.connect("example.org:80").await?;
//! stream.write_all(b"GET / HTTP/1.0\r\n\r\n").await?;
//! # Ok(())
//! # }
//! ```
//!
//! [`Error`] keeps apart what went wrong where: the way to the proxy ([`Error::Io`]), the login
//! ([`Error::Login`]), or the way from the proxy to the target ([`Error::Refused`]).

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};

use rocks5_proto::socks5::{self, Choice, Command, Greeting, LoginResult, Method, Reply, Request, UdpHeader};
use rocks5_proto::{Malformed, Parsed};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

pub use rocks5_proto::socks5::Status;
pub use rocks5_proto::{Host, Name, Target};

/// What can go wrong.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The connection to the proxy failed or broke.
    Io(io::Error),
    /// The proxy did not accept the login, or wants one and there is none.
    Login,
    /// The proxy works, but did not do what was asked. The status says why.
    Refused(Status),
    /// What came back is not SOCKS5.
    Protocol(Malformed),
    /// The target is not a host and a port.
    Target,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "the proxy cannot be reached: {e}"),
            Self::Login => f.write_str("the proxy refused the login"),
            Self::Refused(status) => write!(f, "the proxy refused the request: {status}"),
            Self::Protocol(e) => write!(f, "this is not a SOCKS5 proxy: {e}"),
            Self::Target => f.write_str("the target must be a host and a port, like example.org:443"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Protocol(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<Malformed> for Error {
    fn from(e: Malformed) -> Self {
        Self::Protocol(e)
    }
}

/// A user name and a password. The debug output shows neither.
#[derive(Clone, PartialEq, Eq)]
pub struct Login {
    user: Vec<u8>,
    password: Vec<u8>,
}

impl Login {
    /// Checks that both fit: SOCKS5 allows 255 bytes each.
    ///
    /// # Errors
    /// [`Malformed::TooLong`] if one does not.
    pub fn new(user: impl Into<Vec<u8>>, password: impl Into<Vec<u8>>) -> Result<Self, Malformed> {
        let login = Self { user: user.into(), password: password.into() };
        login.message().encode()?;
        Ok(login)
    }

    fn message(&self) -> socks5::Login<'_> {
        socks5::Login { user: &self.user, password: &self.password }
    }
}

impl fmt::Debug for Login {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Login(hidden)")
    }
}

/// Something that names a target: `"example.org:443"`, a [`SocketAddr`], a `(host, port)` pair or a
/// [`Target`].
pub trait ToTarget {
    /// The target, or `None` if it is not one.
    fn to_target(&self) -> Option<Target<'_>>;
}

impl ToTarget for Target<'_> {
    fn to_target(&self) -> Option<Target<'_>> {
        Some(*self)
    }
}

impl ToTarget for SocketAddr {
    fn to_target(&self) -> Option<Target<'_>> {
        Some((*self).into())
    }
}

impl ToTarget for str {
    fn to_target(&self) -> Option<Target<'_>> {
        Target::from_text(self).ok()
    }
}

impl ToTarget for String {
    fn to_target(&self) -> Option<Target<'_>> {
        self.as_str().to_target()
    }
}

impl ToTarget for (&str, u16) {
    fn to_target(&self) -> Option<Target<'_>> {
        Some(Target::new(Host::from_text(self.0).ok()?, self.1))
    }
}

impl ToTarget for (IpAddr, u16) {
    fn to_target(&self) -> Option<Target<'_>> {
        Some(SocketAddr::from(*self).into())
    }
}

impl<T: ToTarget + ?Sized> ToTarget for &T {
    fn to_target(&self) -> Option<Target<'_>> {
        (**self).to_target()
    }
}

/// Reads one message and not a byte more: what follows belongs to the caller. `least` is the length of the
/// shortest possible message.
async fn receive<S, T>(
    stream: &mut S,
    least: usize,
    parse: impl Fn(&[u8]) -> Result<Parsed<T>, Malformed>,
) -> Result<T, Error>
where
    S: AsyncRead + Unpin + ?Sized,
{
    let mut buf = [0; Reply::MAX];
    let (mut have, mut need) = (0, least);
    loop {
        let room = buf.get_mut(have..need).ok_or(Malformed::TooLong)?;
        stream.read_exact(room).await?;
        have = need;
        match parse(&buf[..have])? {
            Parsed::Done(message, _) => return Ok(message),
            Parsed::Need(total) => need = total,
        }
    }
}

/// Runs the handshake over a stream that already leads to the proxy: a TCP connection, TLS, or another
/// proxy. Returns the address the proxy names in its reply. Afterwards the stream leads to the target.
///
/// # Errors
/// See [`Error`]. The stream is of no use after one.
pub async fn connect_over<S>(
    stream: &mut S,
    login: Option<&Login>,
    target: impl ToTarget,
) -> Result<SocketAddr, Error>
where
    S: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let target = target.to_target().ok_or(Error::Target)?;
    ask(stream, login, Request { command: Command::Connect, target }).await
}

async fn ask<S>(stream: &mut S, login: Option<&Login>, request: Request<'_>) -> Result<SocketAddr, Error>
where
    S: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    // With a login, offer nothing else. A proxy that then picks "no login" would be a different one.
    let method = if login.is_some() { Method::PASSWORD } else { Method::NONE };
    stream.write_all(&Greeting::new(&[method.0]).encode()).await?;
    stream.flush().await?;
    let Choice(chosen) = receive(stream, 2, Choice::parse).await?;
    if chosen != method {
        return Err(Error::Login);
    }
    if let Some(login) = login {
        stream.write_all(&login.message().encode()?).await?;
        stream.flush().await?;
        if !receive(stream, 2, LoginResult::parse).await?.is_welcome() {
            return Err(Error::Login);
        }
    }
    stream.write_all(&request.encode()).await?;
    stream.flush().await?;
    // The shortest reply has a name of one letter in it; telling its type takes 5 bytes.
    let parse = |bytes: &[u8]| {
        Ok(match Reply::parse(bytes)? {
            Parsed::Done(reply, len) => {
                Parsed::Done((reply.status, reply.bound.normalised().socket_addr()), len)
            }
            Parsed::Need(total) => Parsed::Need(total),
        })
    };
    match receive(stream, 5, parse).await? {
        (Status::Succeeded, bound) => Ok(bound.unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)))),
        (status, _) => Err(Error::Refused(status)),
    }
}

/// A SOCKS5 proxy.
#[derive(Debug, Clone)]
pub struct Proxy {
    addr: SocketAddr,
    login: Option<Login>,
}

impl Proxy {
    /// A proxy at this address, without a login.
    #[must_use]
    pub const fn new(addr: SocketAddr) -> Self {
        Self { addr, login: None }
    }

    /// Logs in with this.
    #[must_use]
    pub fn with_login(mut self, login: Login) -> Self {
        self.login = Some(login);
        self
    }

    async fn dial(&self) -> Result<TcpStream, Error> {
        let stream = TcpStream::connect(self.addr).await?;
        stream.set_nodelay(true)?;
        Ok(stream)
    }

    /// Connects to a target through the proxy. Names are looked up by the proxy.
    ///
    /// There is no time limit; wrap it in [`tokio::time::timeout`] if you need one.
    ///
    /// # Errors
    /// See [`Error`].
    pub async fn connect(&self, target: impl ToTarget) -> Result<TcpStream, Error> {
        let mut stream = self.dial().await?;
        connect_over(&mut stream, self.login.as_ref(), target).await?;
        Ok(stream)
    }

    /// Opens a way for UDP packets through the proxy.
    ///
    /// # Errors
    /// See [`Error`].
    pub async fn udp(&self) -> Result<Udp, Error> {
        let mut control = self.dial().await?;
        let request = Request { command: Command::UdpAssociate, target: Target::NOWHERE };
        let mut relay = ask(&mut control, self.login.as_ref(), request).await?;
        if relay.ip().is_unspecified() {
            // "The address you already use."
            relay.set_ip(self.addr.ip());
        }
        let socket = UdpSocket::bind(SocketAddr::new(control.local_addr()?.ip(), 0)).await?;
        // macOS and the BSDs send packets of 9 KB at most unless the buffer is larger, and a packet can be 64 KB.
        let socket_ref = socket2::SockRef::from(&socket);
        if socket_ref.send_buffer_size().is_ok_and(|size| size < 2 * LARGEST) {
            let _ = socket_ref.set_send_buffer_size(2 * LARGEST);
        }
        socket.connect(relay).await?;
        Ok(Udp { control, socket })
    }
}

/// The longest header in front of a packet.
const HEADER: usize = UdpHeader::MAX;
/// Room for the largest packet there is, header included.
const LARGEST: usize = 64 * 1024;

/// Sends and receives UDP packets through a proxy. It ends when this is dropped.
#[derive(Debug)]
pub struct Udp {
    control: TcpStream,
    socket: UdpSocket,
}

impl Udp {
    /// Sends a packet to a target.
    ///
    /// # Errors
    /// If the target is not one, or the packet cannot be sent.
    pub async fn send_to(&self, data: &[u8], target: impl ToTarget) -> Result<(), Error> {
        let target = target.to_target().ok_or(Error::Target)?;
        let mut packet = Vec::with_capacity(HEADER + data.len());
        packet.extend_from_slice(&UdpHeader::new(target).encode());
        packet.extend_from_slice(data);
        self.socket.send(&packet).await?;
        Ok(())
    }

    /// Receives a packet into `buf`. Returns its length and where it came from; `None` if the proxy gave a
    /// name instead of an address.
    ///
    /// Packets without a proper header are skipped. Of a packet longer than `buf`, the rest is lost, as
    /// with any UDP socket.
    ///
    /// # Errors
    /// If the socket breaks.
    pub async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, Option<SocketAddr>), Error> {
        // Always room for the whole packet: Windows does not cut one that is too long, it gives an error and
        // loses it.
        let mut packet = Vec::with_capacity(LARGEST);
        loop {
            packet.clear();
            self.socket.recv_buf(&mut packet).await?;
            if let Ok((UdpHeader { fragment: 0, target }, data)) = UdpHeader::split(&packet) {
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                return Ok((n, target.normalised().socket_addr()));
            }
        }
    }

    /// Completes when the proxy ends the association. Packets sent afterwards go nowhere.
    ///
    /// # Errors
    /// If the connection to the proxy broke.
    pub async fn ended(&self) -> io::Result<()> {
        loop {
            self.control.readable().await?;
            match self.control.try_read(&mut [0; 64]) {
                Ok(0) => return Ok(()),
                Err(e) if e.kind() != io::ErrorKind::WouldBlock => return Err(e),
                _ => {}
            }
        }
    }
}
