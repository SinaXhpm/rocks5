//! SOCKS version 4, and its extension 4a that sends names.

use core::net::{Ipv4Addr, SocketAddrV4};

use crate::host::{Host, Name, Target};
use crate::message::{Encoded, Malformed, Parsed, parse};
use crate::socks5::Command;

/// The first byte of a request.
pub const VERSION: u8 = 4;
/// The longest user id and the longest name this crate accepts. The format itself sets no limit.
pub const MAX_FIELD: usize = 255;

/// A request: there is no greeting and no login in this version, only a user id.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Request<'a> {
    /// [`Command::Connect`] or [`Command::Bind`].
    pub command: Command,
    /// The target: IPv4, or a name in version 4a.
    pub target: Target<'a>,
    /// The user id. Can be empty. It takes the place of a login, so the debug output hides it.
    pub user: &'a [u8],
}

impl core::fmt::Debug for Request<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Request")
            .field("command", &self.command)
            .field("target", &self.target)
            .finish_non_exhaustive()
    }
}

impl<'a> Request<'a> {
    /// The longest request.
    pub const MAX: usize = 8 + MAX_FIELD + 1 + MAX_FIELD + 1;

    /// Reads a request.
    ///
    /// # Errors
    /// [`Malformed`] for another version, a field over [`MAX_FIELD`] bytes or an impossible name.
    pub fn parse(bytes: &'a [u8]) -> Result<Parsed<Self>, Malformed> {
        parse(bytes, |r| {
            r.version(VERSION)?;
            let command = Command::from(r.byte()?);
            let port = r.port()?;
            let ip = r.array::<4>()?;
            let user = r.zero_ended(MAX_FIELD)?;
            // 0.0.0.x with x above zero says: this is 4a, the name follows.
            let host = match ip {
                [0, 0, 0, last] if last != 0 => Host::Name(Name::from_bytes(r.zero_ended(MAX_FIELD)?)?),
                ip => Host::V4(ip.into()),
            };
            Ok(Self { command, target: Target { host, port }, user })
        })
    }

    /// The bytes to send.
    ///
    /// # Errors
    /// [`Malformed::AddressType`] for an IPv6 target, which this version cannot express;
    /// [`Malformed::TooLong`] if the user id does not fit or has a zero byte in it.
    pub fn encode(&self) -> Result<Encoded<{ Request::MAX }>, Malformed> {
        if self.user.len() > MAX_FIELD || self.user.contains(&0) {
            return Err(Malformed::TooLong);
        }
        let (ip, name) = match &self.target.host {
            Host::V4(ip) => (ip.octets(), None),
            Host::Name(name) => ([0, 0, 0, 1], Some(name.as_str())),
            Host::V6(_) => return Err(Malformed::AddressType(4)),
        };
        let out = Encoded::new()
            .put(&[VERSION, self.command.code()])
            .put(&self.target.port.to_be_bytes())
            .put(&ip)
            .put(self.user)
            .put(&[0]);
        Ok(match name {
            Some(name) => out.put(name.as_bytes()).put(&[0]),
            None => out,
        })
    }
}

/// The answer to a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reply {
    /// 90 for success, 91 to 93 for failures.
    pub code: u8,
    /// The address on the server's side, or zeros.
    pub bound: SocketAddrV4,
}

impl Reply {
    /// The request was granted.
    pub const GRANTED: u8 = 90;
    /// The request was refused or failed.
    pub const REJECTED: u8 = 91;

    /// A reply without an address.
    #[must_use]
    pub const fn new(code: u8) -> Self {
        Self { code, bound: SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0) }
    }

    /// Reads a reply.
    ///
    /// # Errors
    /// [`Malformed::Version`] unless the first byte is 0, or 4 as some servers send.
    pub fn parse(bytes: &[u8]) -> Result<Parsed<Self>, Malformed> {
        parse(bytes, |r| {
            match r.byte()? {
                0 | VERSION => {}
                v => return Err(Malformed::Version(v).into()),
            }
            let code = r.byte()?;
            let port = r.port()?;
            Ok(Self { code, bound: SocketAddrV4::new(r.array::<4>()?.into(), port) })
        })
    }

    /// The bytes to send.
    #[must_use]
    pub fn encode(&self) -> [u8; 8] {
        let [a, b, c, d] = self.bound.ip().octets();
        let [high, low] = self.bound.port().to_be_bytes();
        [0, self.code, high, low, a, b, c, d]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests() {
        let cases = [
            ("192.0.2.1:80", &b""[..], &b"\x04\x01\x00\x50\xc0\x00\x02\x01\x00"[..]),
            ("192.0.2.1:80", b"me", b"\x04\x01\x00\x50\xc0\x00\x02\x01me\x00"),
            ("a.example:443", b"", b"\x04\x01\x01\xbb\x00\x00\x00\x01\x00a.example\x00"),
            ("a.example:443", b"me", b"\x04\x01\x01\xbb\x00\x00\x00\x01me\x00a.example\x00"),
        ];
        for (target, user, bytes) in cases {
            let request =
                Request { command: Command::Connect, target: Target::from_text(target).unwrap(), user };
            assert_eq!(&*request.encode().unwrap(), bytes);
            for cut in 0..bytes.len() {
                let Ok(Parsed::Need(n)) = Request::parse(&bytes[..cut]) else { panic!("cut {cut}") };
                assert!(n > cut && n <= bytes.len(), "cut {cut}: {n}");
            }
            assert_eq!(Request::parse(bytes), Ok(Parsed::Done(request, bytes.len())));
        }
    }

    #[test]
    fn limits_and_bad_requests() {
        let mut long = b"\x04\x01\x00\x50\xc0\x00\x02\x01".to_vec();
        long.extend_from_slice(&[b'u'; MAX_FIELD]);
        assert_eq!(Request::parse(&long), Ok(Parsed::Need(long.len() + 1)));
        long.push(b'u');
        assert_eq!(Request::parse(&long), Err(Malformed::TooLong));
        // 0.0.0.0 is an address, not the 4a mark.
        let zero = b"\x04\x01\x00\x50\x00\x00\x00\x00\x00";
        assert!(matches!(
            Request::parse(zero),
            Ok(Parsed::Done(Request { target: Target { host: Host::V4(_), .. }, .. }, 9))
        ));
        assert_eq!(Request::parse(b"\x04\x01\x00\x50\x00\x00\x00\x05\x00\x00"), Err(Malformed::Name));
        assert_eq!(Request::parse(b"\x05"), Err(Malformed::Version(5)));
        let v6 =
            Request { command: Command::Connect, target: Target::from_text("[::1]:1").unwrap(), user: b"" };
        assert_eq!(v6.encode().unwrap_err(), Malformed::AddressType(4));
    }

    #[test]
    fn replies() {
        let reply = Reply { code: 90, bound: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 9), 258) };
        assert_eq!(reply.encode(), [0, 90, 1, 2, 192, 0, 2, 9]);
        assert_eq!(Reply::parse(&reply.encode()), Ok(Parsed::Done(reply, 8)));
        assert_eq!(Reply::parse(&[0, 90, 1]), Ok(Parsed::Need(4)));
        assert_eq!(Reply::parse(&[5, 90]), Err(Malformed::Version(5)));
    }
}
