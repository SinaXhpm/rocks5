//! Getting to the target.

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

use rocks5_net::{OutOptions, Stream, connect, udp_socket};
use rocks5_proto::Host;
use rocks5_proto::socks5::Status;
use tokio::net::UdpSocket;
use tokio::time::timeout;

use crate::BoxFuture;
use crate::race::race;

/// Why a target was not reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Failure {
    /// The rules forbid it.
    NotAllowed,
    /// The name does not exist, or could not be looked up.
    NoSuchName,
    /// No route to the target's network.
    NoNetwork,
    /// The target's network says the target is not there.
    NoHost,
    /// The target did not answer in time.
    TimedOut,
    /// Nothing listens on that port.
    Refused,
    /// This server does not do that.
    NotSupported,
    /// Anything else.
    Other(io::ErrorKind),
}

impl Failure {
    /// The SOCKS5 code that says this.
    #[must_use]
    pub const fn status(self) -> Status {
        match self {
            Self::NotAllowed => Status::NotAllowed,
            Self::NoSuchName | Self::NoHost => Status::HostUnreachable,
            Self::NoNetwork => Status::NetworkUnreachable,
            Self::TimedOut => Status::TimedOut,
            Self::Refused => Status::ConnectionRefused,
            Self::NotSupported => Status::CommandNotSupported,
            Self::Other(_) => Status::GeneralFailure,
        }
    }

    /// When several addresses failed in different ways, the highest one is told. An answer from the target
    /// says more than silence, and silence more than a missing route.
    const fn weight(self) -> u8 {
        match self {
            Self::Refused => 5,
            Self::TimedOut => 4,
            Self::NoHost => 3,
            Self::NotAllowed => 2,
            Self::NoNetwork => 1,
            _ => 0,
        }
    }
}

impl From<io::Error> for Failure {
    fn from(e: io::Error) -> Self {
        use io::ErrorKind as Kind;
        match e.kind() {
            Kind::ConnectionRefused | Kind::ConnectionReset => Self::Refused,
            // A machine without IPv6 says "no such address of mine" instead of "no route".
            Kind::NetworkUnreachable | Kind::NetworkDown | Kind::AddrNotAvailable => Self::NoNetwork,
            Kind::HostUnreachable => Self::NoHost,
            Kind::TimedOut => Self::TimedOut,
            Kind::PermissionDenied => Self::NotAllowed,
            other => Self::Other(other),
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAllowed => f.write_str("not allowed"),
            Self::NoSuchName => f.write_str("no such name"),
            Self::NoNetwork => f.write_str("no route to the network"),
            Self::NoHost => f.write_str("host unreachable"),
            Self::TimedOut => f.write_str("timed out"),
            Self::Refused => f.write_str("connection refused"),
            Self::NotSupported => f.write_str("not supported"),
            Self::Other(kind) => kind.fmt(f),
        }
    }
}

impl std::error::Error for Failure {}

/// Where a session wants to go.
#[derive(Debug, Clone, Copy)]
pub struct Destination<'a> {
    /// The host as the client gave it.
    pub host: Host<'a>,
    /// The port.
    pub port: u16,
    /// Its addresses that the rules allow. Empty if the route looks names up itself.
    pub addresses: &'a [IpAddr],
    /// The account.
    pub account: &'a str,
}

/// An open connection to a target.
pub struct Reached {
    /// The connection.
    pub stream: Box<dyn Stream>,
    /// Our side's address, if it is another than that of the stream's TCP socket.
    pub local: Option<SocketAddr>,
}

impl fmt::Debug for Reached {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Reached").field("local", &self.local).finish_non_exhaustive()
    }
}

/// The way out of this server. Implement it to go through another proxy, a tunnel, or anything else.
pub trait Route: Send + Sync {
    /// Connects to a destination.
    fn connect<'a>(&'a self, to: Destination<'a>) -> BoxFuture<'a, Result<Reached, Failure>>;

    /// Whether names should come to [`Route::connect`] as they are. Rules about addresses cannot be
    /// checked for them then.
    fn takes_names(&self) -> bool {
        false
    }

    /// A UDP socket that sends packets out, for IPv6 or IPv4 targets.
    ///
    /// # Errors
    /// [`io::ErrorKind::Unsupported`] if this route carries no UDP.
    fn udp(&self, v6: bool) -> io::Result<UdpSocket> {
        let _ = v6;
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Which kind of address to try first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Prefer {
    /// IPv6, unless it has been failing lately.
    #[default]
    V6,
    /// IPv4.
    V4,
}

/// Straight to the target.
#[derive(Debug, Default)]
pub struct Direct {
    options: OutOptions,
    prefer: Prefer,
    v6: Health,
}

/// How long an address gets before the next one is tried as well (RFC 8305).
const NEXT: Duration = Duration::from_millis(250);
/// The most addresses of one name that are tried.
const MOST: usize = 8;

impl Direct {
    /// A route with these options.
    #[must_use]
    pub fn new(options: OutOptions, prefer: Prefer) -> Self {
        Self { options, prefer, v6: Health::default() }
    }

    async fn reach(&self, to: Destination<'_>) -> Result<Reached, Failure> {
        let order = in_turns(to.addresses, self.prefer == Prefer::V6 && !self.v6.is_ill());
        let tries = order.iter().copied().take(MOST).map(|ip| async move {
            let addr = SocketAddr::new(ip, to.port);
            connect(addr, &self.options).await.map_err(Failure::from)
        });
        let stream = match race(NEXT, tries).await {
            Ok(stream) => stream,
            Err(failures) => {
                let told = failures.into_iter().max_by_key(|failure| failure.weight());
                return Err(told.unwrap_or(Failure::NoSuchName));
            }
        };
        if order.iter().any(IpAddr::is_ipv4) && order.iter().any(IpAddr::is_ipv6) {
            self.v6.note(stream.peer_addr().is_ok_and(|peer| peer.is_ipv6()));
        }
        Ok(Reached { local: None, stream: Box::new(stream) })
    }
}

impl Route for Direct {
    fn connect<'a>(&'a self, to: Destination<'a>) -> BoxFuture<'a, Result<Reached, Failure>> {
        Box::pin(self.reach(to))
    }

    fn udp(&self, v6: bool) -> io::Result<UdpSocket> {
        let any: IpAddr = if v6 { Ipv6Addr::UNSPECIFIED.into() } else { Ipv4Addr::UNSPECIFIED.into() };
        udp_socket(SocketAddr::new(any, 0), Some(&self.options))
    }
}

/// Puts a time limit on a route.
pub(crate) async fn connect_within(
    route: &dyn Route,
    to: Destination<'_>,
    limit: Duration,
) -> Result<Reached, Failure> {
    timeout(limit, route.connect(to)).await.unwrap_or(Err(Failure::TimedOut))
}

/// Both families taking turns, each in its given order.
fn in_turns(addresses: &[IpAddr], v6_first: bool) -> Vec<IpAddr> {
    let mut first = addresses.iter().filter(|ip| ip.is_ipv6() == v6_first);
    let mut second = addresses.iter().filter(|ip| ip.is_ipv6() != v6_first);
    let mut out = Vec::with_capacity(addresses.len());
    while out.len() < addresses.len() {
        out.extend(first.next());
        out.extend(second.next());
    }
    out
}

/// Remembers whether IPv6 works here. Where it is broken, every connection would first lose a quarter of a
/// second waiting for it.
#[derive(Debug, Default)]
struct Health {
    lost: AtomicU32,
    /// Seconds since the start of the program.
    ill_until: AtomicU64,
}

impl Health {
    const LOST: u32 = 3;
    const REST: u64 = 600;

    fn now() -> u64 {
        static START: OnceLock<Instant> = OnceLock::new();
        START.get_or_init(Instant::now).elapsed().as_secs()
    }

    fn is_ill(&self) -> bool {
        self.ill_until.load(Relaxed) > Self::now()
    }

    /// Notes which family won.
    fn note(&self, v6: bool) {
        if v6 {
            self.lost.store(0, Relaxed);
        } else if !self.is_ill() && self.lost.fetch_add(1, Relaxed) + 1 >= Self::LOST {
            // After the rest it gets one more chance, not three.
            self.lost.store(Self::LOST - 1, Relaxed);
            self.ill_until.store(Self::now() + Self::REST, Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    fn ips(list: &[&str]) -> Vec<IpAddr> {
        list.iter().map(|ip| ip.parse().unwrap()).collect()
    }

    #[test]
    fn families_take_turns() {
        let mixed = ips(&["192.0.2.1", "192.0.2.2", "192.0.2.3", "2001:db8::1"]);
        assert_eq!(in_turns(&mixed, true), ips(&["2001:db8::1", "192.0.2.1", "192.0.2.2", "192.0.2.3"]));
        assert_eq!(in_turns(&mixed, false), ips(&["192.0.2.1", "2001:db8::1", "192.0.2.2", "192.0.2.3"]));
        assert!(in_turns(&[], true).is_empty());
    }

    #[test]
    fn broken_ipv6_is_put_last() {
        let health = Health::default();
        health.note(false);
        health.note(false);
        health.note(true);
        health.note(false);
        health.note(false);
        assert!(!health.is_ill());
        health.note(false);
        assert!(health.is_ill());
    }

    async fn reach(addresses: &[&str], port: u16) -> Result<SocketAddr, Failure> {
        let host = Host::from_text("a.example").unwrap();
        let to = Destination { host, port, addresses: &ips(addresses), account: "" };
        let reached = connect_within(&Direct::default(), to, Duration::from_secs(3)).await?;
        Ok(reached.stream.as_tcp().unwrap().peer_addr().unwrap())
    }

    #[tokio::test]
    async fn every_address_is_tried_and_the_failure_is_exact() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        assert_eq!(reach(&["127.0.0.9", "::1", "127.0.0.8", "127.0.0.1"], addr.port()).await, Ok(addr));
        assert_eq!(reach(&["127.0.0.9"], addr.port()).await, Err(Failure::Refused));
        assert_eq!(reach(&[], 1).await, Err(Failure::NoSuchName));
        let codes = [
            (Failure::NotAllowed, 2),
            (Failure::NoNetwork, 3),
            (Failure::NoSuchName, 4),
            (Failure::NoHost, 4),
            (Failure::Refused, 5),
            (Failure::TimedOut, 6),
            (Failure::NotSupported, 7),
        ];
        assert!(codes.iter().all(|(failure, code)| failure.status().code() == *code));
    }
}
