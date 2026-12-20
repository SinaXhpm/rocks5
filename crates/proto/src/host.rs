//! Hosts and targets as they appear inside messages.

use core::fmt;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::message::{Encoded, Malformed, Reader, Stop};

/// A host name: 1 to 255 visible ASCII characters.
///
/// The limits are those of the wire format. Whether the name exists is for DNS to say.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Name<'a>(&'a str);

impl<'a> Name<'a> {
    /// Checks a name.
    ///
    /// # Errors
    /// [`Malformed::Name`] if it is empty, too long, or has characters no host name can have.
    pub fn new(name: &'a str) -> Result<Self, Malformed> {
        Self::from_bytes(name.as_bytes())
    }

    /// Like [`Name::new`], for bytes taken from a message.
    ///
    /// # Errors
    /// See [`Name::new`].
    pub fn from_bytes(name: &'a [u8]) -> Result<Self, Malformed> {
        if name.is_empty() || name.len() > 255 || !name.iter().all(u8::is_ascii_graphic) {
            return Err(Malformed::Name);
        }
        core::str::from_utf8(name).map(Self).map_err(|_| Malformed::Name)
    }

    /// The name as text.
    #[must_use]
    pub const fn as_str(self) -> &'a str {
        self.0
    }
}

impl fmt::Debug for Name<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.0, f)
    }
}

impl fmt::Display for Name<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

/// Where a message points to: an address or a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Host<'a> {
    /// An IPv4 address.
    V4(Ipv4Addr),
    /// An IPv6 address.
    V6(Ipv6Addr),
    /// A name that still has to be looked up.
    Name(Name<'a>),
}

impl<'a> Host<'a> {
    /// Reads a host from text: an address if it looks like one, a name otherwise.
    ///
    /// # Errors
    /// [`Malformed::Name`] if it is neither.
    pub fn from_text(text: &'a str) -> Result<Self, Malformed> {
        Ok(Self::Name(Name::new(text)?).normalised())
    }

    /// The same host in its simplest form: an address written as a name (`"192.0.2.1"`,
    /// `"[2001:db8::1]"`) becomes an address, and an IPv4 address inside an IPv6 one
    /// (`::ffff:192.0.2.1`) becomes IPv4.
    ///
    /// Check rules against this form only. Otherwise `::ffff:127.0.0.1` would pass a rule that
    /// blocks `127.0.0.0/8`.
    #[must_use]
    pub fn normalised(self) -> Self {
        match self {
            Self::V4(_) => self,
            Self::V6(ip) => ip.to_ipv4_mapped().map_or(self, Self::V4),
            Self::Name(Name(text)) => {
                let bare = text.strip_prefix('[').and_then(|t| t.strip_suffix(']')).unwrap_or(text);
                match bare.parse::<IpAddr>() {
                    Ok(IpAddr::V4(ip)) if bare.len() == text.len() => Self::V4(ip),
                    Ok(IpAddr::V6(ip)) => Self::V6(ip).normalised(),
                    _ => self,
                }
            }
        }
    }

    /// The address, unless this is a name.
    #[must_use]
    pub const fn ip(self) -> Option<IpAddr> {
        match self {
            Self::V4(ip) => Some(IpAddr::V4(ip)),
            Self::V6(ip) => Some(IpAddr::V6(ip)),
            Self::Name(_) => None,
        }
    }
}

impl From<IpAddr> for Host<'_> {
    fn from(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(ip) => Self::V4(ip),
            IpAddr::V6(ip) => Self::V6(ip),
        }
    }
}

impl fmt::Display for Host<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4(ip) => ip.fmt(f),
            Self::V6(ip) => ip.fmt(f),
            Self::Name(name) => name.fmt(f),
        }
    }
}

/// A host and a port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Target<'a> {
    /// The host.
    pub host: Host<'a>,
    /// The port.
    pub port: u16,
}

const V4: u8 = 1;
const NAME: u8 = 3;
const V6: u8 = 4;

impl<'a> Target<'a> {
    /// The most bytes a target takes in a SOCKS5 message.
    pub(crate) const MAX: usize = 1 + 1 + 255 + 2;

    /// `0.0.0.0:0`, the usual stand-in for "no address to tell".
    pub const NOWHERE: Target<'static> = Target { host: Host::V4(Ipv4Addr::UNSPECIFIED), port: 0 };

    /// Puts a host and a port together.
    #[must_use]
    pub const fn new(host: Host<'a>, port: u16) -> Self {
        Self { host, port }
    }

    /// Reads `host:port`. IPv6 addresses need brackets: `[2001:db8::1]:443`.
    ///
    /// # Errors
    /// [`Malformed::Name`] if the text is something else.
    pub fn from_text(text: &'a str) -> Result<Self, Malformed> {
        let (host, port) = text.rsplit_once(':').ok_or(Malformed::Name)?;
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Malformed::Name);
        }
        let port = port.parse().map_err(|_| Malformed::Name)?;
        let bracketed = host.starts_with('[') && host.ends_with(']');
        let host = match Host::from_text(host)? {
            Host::Name(name) if name.0.contains([':', '[', ']']) => return Err(Malformed::Name),
            Host::V6(_) if !bracketed => return Err(Malformed::Name),
            host => host,
        };
        Ok(Self { host, port })
    }

    /// See [`Host::normalised`].
    #[must_use]
    pub fn normalised(self) -> Self {
        Self { host: self.host.normalised(), port: self.port }
    }

    /// The socket address, unless the host is a name.
    #[must_use]
    pub fn socket_addr(self) -> Option<SocketAddr> {
        self.host.ip().map(|ip| SocketAddr::new(ip, self.port))
    }

    /// The SOCKS5 form: type, address, port.
    pub(crate) fn read(r: &mut Reader<'a>) -> Result<Self, Stop> {
        let host = match r.byte()? {
            V4 => Host::V4(r.array::<4>()?.into()),
            V6 => Host::V6(r.array::<16>()?.into()),
            NAME => {
                let name = r.counted()?;
                // Say "more" while the port is missing, so a bad name is not refused half-read.
                let port = r.port()?;
                return Ok(Self { host: Host::Name(Name::from_bytes(name)?), port });
            }
            other => return Err(Malformed::AddressType(other).into()),
        };
        Ok(Self { host, port: r.port()? })
    }

    pub(crate) fn write<const N: usize>(&self, out: Encoded<N>) -> Encoded<N> {
        let out = match &self.host {
            Host::V4(ip) => out.put(&[V4]).put(&ip.octets()),
            Host::V6(ip) => out.put(&[V6]).put(&ip.octets()),
            // `Name` holds at most 255 bytes.
            Host::Name(name) => out.put(&[NAME, name.0.len() as u8]).put(name.0.as_bytes()),
        };
        out.put(&self.port.to_be_bytes())
    }
}

impl From<SocketAddr> for Target<'_> {
    fn from(addr: SocketAddr) -> Self {
        Self { host: addr.ip().into(), port: addr.port() }
    }
}

impl fmt::Display for Target<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.host {
            Host::V6(ip) => write!(f, "[{ip}]:{}", self.port),
            host => write!(f, "{host}:{}", self.port),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn names_are_checked() {
        for good in ["a", "example.org", "xn--mgba3a4f16a.example", "_srv._tcp.example.", &"x".repeat(255)] {
            assert_eq!(Name::new(good).unwrap().as_str(), good);
        }
        for bad in ["", " ", "a b", "a\0b", "tab\t", "straße.example", "line\n", &"x".repeat(256)] {
            assert_eq!(Name::new(bad), Err(Malformed::Name), "{bad:?}");
        }
    }

    #[test]
    fn addresses_hidden_in_names_or_in_ipv6_are_found() {
        let v4 = Host::V4(Ipv4Addr::LOCALHOST);
        for text in ["127.0.0.1", "::ffff:127.0.0.1", "[::ffff:127.0.0.1]", "::ffff:7f00:1"] {
            assert_eq!(Host::from_text(text), Ok(v4), "{text}");
        }
        assert_eq!(Host::from_text("[::1]"), Ok(Host::V6(Ipv6Addr::LOCALHOST)));
        // Forms only some resolvers understand stay names; the looked-up address is checked later.
        for text in ["127.1", "0x7f.0.0.1", "2130706433", "[127.0.0.1]", "127.0.0.1."] {
            assert!(matches!(Host::from_text(text), Ok(Host::Name(_))), "{text}");
        }
    }

    #[test]
    fn targets_from_text() {
        for (text, shown) in [
            ("example.org:443", "example.org:443"),
            ("192.0.2.1:1", "192.0.2.1:1"),
            ("[2001:db8::1]:65535", "[2001:db8::1]:65535"),
            ("[::ffff:192.0.2.1]:80", "192.0.2.1:80"),
        ] {
            assert_eq!(Target::from_text(text).unwrap().to_string(), shown);
        }
        for bad in [
            "example.org",
            ":80",
            "a:",
            "a:65536",
            "a:+1",
            "a:-1",
            "::1:80",
            "2001:db8::1:80",
            "a b:1",
            "[a]:1",
            "a::1",
        ] {
            assert_eq!(Target::from_text(bad), Err(Malformed::Name), "{bad}");
        }
    }
}
