//! Socket options and outgoing connections.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use socket2::{Domain, Protocol, SockRef, Socket, TcpKeepalive, Type};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

/// When a silent connection counts as dead: no answer to `probes` probes, the first one after `idle`,
/// the others every `interval`.
///
/// On Linux, [`TcpOptions::stalled`] takes the place of the number of probes if it is set: the connection is
/// then given up when the probes have been unanswered for that long.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Keepalive {
    /// Silence before the first probe.
    pub idle: Duration,
    /// Time between probes.
    pub interval: Duration,
    /// Unanswered probes until the connection is given up.
    pub probes: u32,
}

/// What every TCP socket is set to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpOptions {
    /// Send small packets at once (`TCP_NODELAY`).
    pub nodelay: bool,
    /// Notice peers that are gone without a word.
    pub keepalive: Option<Keepalive>,
    /// Give a connection up when sent data stays unacknowledged, or the other side does not read, for this
    /// long. Linux only.
    pub stalled: Option<Duration>,
    /// How much the system may hold back for a receiver that is slower than the sender, beside what is on
    /// its way already. Without a limit it collects megabytes for every slow phone. Linux and macOS only.
    pub unsent: Option<u32>,
}

impl Default for TcpOptions {
    /// A peer that is gone or does not read is noticed after three minutes. Shorter times would cut off
    /// phones that paused a download, or that lose several probes in a row on a bad line.
    fn default() -> Self {
        Self {
            nodelay: true,
            keepalive: Some(Keepalive {
                idle: Duration::from_secs(60),
                interval: Duration::from_secs(15),
                probes: 5,
            }),
            stalled: Some(Duration::from_secs(180)),
            unsent: Some(256 * 1024),
        }
    }
}

impl TcpOptions {
    /// Sets the options on a socket.
    ///
    /// # Errors
    /// If the operating system refuses one of them.
    pub fn apply<'s>(&self, socket: impl Into<SockRef<'s>>) -> io::Result<()> {
        let socket = socket.into();
        socket.set_tcp_nodelay(self.nodelay)?;
        // Otherwise the system takes "urgent" bytes out of the stream (RFC 6093).
        socket.set_out_of_band_inline(true)?;
        if let Some(keepalive) = self.keepalive {
            let params = TcpKeepalive::new().with_time(keepalive.idle).with_interval(keepalive.interval);
            #[cfg(not(windows))]
            let params = params.with_retries(keepalive.probes);
            socket.set_tcp_keepalive(&params)?;
        }
        // Also without a limit: a listening socket from an earlier process may still have one.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            socket.set_tcp_user_timeout(self.stalled)?;
            socket.set_tcp_notsent_lowat(self.unsent.unwrap_or(u32::MAX))?;
        }
        Ok(())
    }
}

/// How outgoing connections leave the machine.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OutOptions {
    /// Options of the socket itself.
    pub tcp: TcpOptions,
    /// Source address for IPv4 targets.
    pub source_v4: Option<Ipv4Addr>,
    /// Source address for IPv6 targets.
    pub source_v6: Option<Ipv6Addr>,
    /// Network interface to leave through, whatever the routing table says. Linux only.
    pub interface: Option<String>,
    /// Firewall mark (`SO_MARK`) for policy routing. Linux only.
    pub mark: Option<u32>,
    /// Upper limit for the TCP segment size, for tunnels with a small MTU.
    pub mss: Option<u32>,
}

impl OutOptions {
    fn source(&self, target: SocketAddr) -> Option<IpAddr> {
        match target {
            SocketAddr::V4(_) => self.source_v4.map(IpAddr::V4),
            SocketAddr::V6(_) => self.source_v6.map(IpAddr::V6),
        }
    }

    /// Sets what applies to TCP and UDP alike.
    fn route(&self, socket: &SockRef<'_>) -> io::Result<()> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            if let Some(interface) = &self.interface {
                socket.bind_device(Some(interface.as_bytes()))?;
            }
            if let Some(mark) = self.mark {
                socket.set_mark(mark)?;
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = socket;
            if self.interface.is_some() || self.mark.is_some() {
                let why = "choosing an interface or a firewall mark works on Linux only";
                return Err(io::Error::new(io::ErrorKind::Unsupported, why));
            }
        }
        Ok(())
    }
}

/// Opens a TCP connection. It has no time limit of its own.
///
/// # Errors
/// If the target cannot be reached, or an option cannot be set.
pub async fn connect(target: SocketAddr, options: &OutOptions) -> io::Result<TcpStream> {
    let socket = if target.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
    {
        let raw = SockRef::from(&socket);
        options.tcp.apply(&socket)?;
        options.route(&raw)?;
        #[cfg(unix)]
        if let Some(mss) = options.mss {
            raw.set_tcp_mss(mss)?;
        }
        if let Some(source) = options.source(target) {
            // Choose the port when connecting. Otherwise all connections from this address share one set
            // of ports, whatever their targets.
            #[cfg(any(target_os = "linux", target_os = "android"))]
            nix::sys::socket::setsockopt(&socket, nix::sys::socket::sockopt::IpBindAddressNoPort, &true)?;
            raw.bind(&SocketAddr::new(source, 0).into())?;
        }
    }
    socket.connect(target).await
}

/// Opens a UDP socket with room for bursts.
///
/// # Errors
/// If the address cannot be used, or an option cannot be set.
pub fn udp_socket(local: SocketAddr, options: Option<&OutOptions>) -> io::Result<UdpSocket> {
    let domain = Domain::for_address(local);
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if domain == Domain::IPV6 {
        socket.set_only_v6(true)?;
    }
    // The system's default holds about 150 packets, a few milliseconds of a video call with screen
    // sharing. It cuts the request down to what it allows.
    let _ = socket.set_recv_buffer_size(1 << 20);
    let _ = socket.set_send_buffer_size(1 << 20);
    let mut local = local;
    if let Some(options) = options {
        options.route(&SockRef::from(&socket))?;
        if let Some(source) = options.source(local) {
            local.set_ip(source);
        }
    }
    socket.bind(&local.into())?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket.into())
}

/// Sends a packet now or not at all. A full buffer is an error, as it should be for UDP: waiting would only
/// deliver old packets late.
///
/// # Errors
/// If the packet was not sent.
pub fn send_now(socket: &UdpSocket, packet: &[u8], to: SocketAddr) -> io::Result<usize> {
    SockRef::from(socket).send_to(packet, &to.into())
}
