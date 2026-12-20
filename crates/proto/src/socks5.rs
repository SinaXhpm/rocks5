//! SOCKS version 5: RFC 1928, and the password login of RFC 1929.
//!
//! The order on the wire:
//!
//! | Client sends | Server answers |
//! |---|---|
//! | [`Greeting`] | [`Choice`] |
//! | [`Login`], only if [`Method::PASSWORD`] was chosen | [`LoginResult`] |
//! | [`Request`] | [`Reply`], twice for [`Command::Bind`] |

use core::fmt;

use crate::host::Target;
use crate::message::{Encoded, Malformed, Parsed, Reader, Stop, parse};

/// The first byte of every SOCKS5 message except the login.
pub const VERSION: u8 = 5;
const LOGIN_VERSION: u8 = 1;

/// How a client may log in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Method(pub u8);

impl Method {
    /// No login.
    pub const NONE: Self = Self(0x00);
    /// GSSAPI (Kerberos).
    pub const GSSAPI: Self = Self(0x01);
    /// User name and password, RFC 1929.
    pub const PASSWORD: Self = Self(0x02);
    /// The server's "none of those" answer.
    pub const NO_MATCH: Self = Self(0xff);
}

/// A client's first message: the login methods it knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Greeting<'a> {
    methods: &'a [u8],
}

impl<'a> Greeting<'a> {
    /// The longest greeting.
    pub const MAX: usize = 2 + 255;

    /// Offers the given methods. More than 255 do not fit; the rest is left out.
    #[must_use]
    pub fn new(methods: &'a [u8]) -> Self {
        Self { methods: &methods[..methods.len().min(255)] }
    }

    /// Reads a greeting from the front of `bytes`.
    ///
    /// # Errors
    /// [`Malformed::Version`] if this is not SOCKS5.
    pub fn parse(bytes: &'a [u8]) -> Result<Parsed<Self>, Malformed> {
        parse(bytes, |r| {
            r.version(VERSION)?;
            Ok(Self { methods: r.counted()? })
        })
    }

    /// Whether the client offered this method.
    #[must_use]
    pub fn offers(&self, method: Method) -> bool {
        self.methods.contains(&method.0)
    }

    /// The methods in the client's order.
    pub fn methods(&self) -> impl Iterator<Item = Method> + 'a {
        self.methods.iter().copied().map(Method)
    }

    /// The bytes to send.
    #[must_use]
    pub fn encode(&self) -> Encoded<{ Greeting::MAX }> {
        Encoded::new().put(&[VERSION, self.methods.len() as u8]).put(self.methods)
    }
}

/// The server's answer to a [`Greeting`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Choice(pub Method);

impl Choice {
    /// Reads a choice.
    ///
    /// # Errors
    /// [`Malformed::Version`] if this is not SOCKS5.
    pub fn parse(bytes: &[u8]) -> Result<Parsed<Self>, Malformed> {
        parse(bytes, |r| {
            r.version(VERSION)?;
            Ok(Self(Method(r.byte()?)))
        })
    }

    /// The bytes to send.
    #[must_use]
    pub const fn encode(&self) -> [u8; 2] {
        [VERSION, self.0.0]
    }
}

/// A user name and a password, as raw bytes: RFC 1929 does not say how text is encoded.
///
/// The debug output shows neither.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Login<'a> {
    /// The user name. Can be empty.
    pub user: &'a [u8],
    /// The password. Can be empty.
    pub password: &'a [u8],
}

impl fmt::Debug for Login<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Login(hidden)")
    }
}

impl<'a> Login<'a> {
    /// The longest login message.
    pub const MAX: usize = 1 + 1 + 255 + 1 + 255;

    /// Reads a login message.
    ///
    /// # Errors
    /// [`Malformed::Version`] if it is something else.
    pub fn parse(bytes: &'a [u8]) -> Result<Parsed<Self>, Malformed> {
        parse(bytes, |r| {
            r.version(LOGIN_VERSION)?;
            Ok(Self { user: r.counted()?, password: r.counted()? })
        })
    }

    /// The bytes to send.
    ///
    /// # Errors
    /// [`Malformed::TooLong`] if the name or the password is longer than 255 bytes.
    pub fn encode(&self) -> Result<Encoded<{ Login::MAX }>, Malformed> {
        let length = |field: &[u8]| u8::try_from(field.len()).map_err(|_| Malformed::TooLong);
        let (user, password) = (length(self.user)?, length(self.password)?);
        Ok(Encoded::new().put(&[LOGIN_VERSION, user]).put(self.user).put(&[password]).put(self.password))
    }
}

/// The server's answer to a [`Login`]. Zero means welcome, everything else refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoginResult(pub u8);

impl LoginResult {
    /// The login is good.
    pub const WELCOME: Self = Self(0);
    /// The login is refused. The server must close the connection after it.
    pub const REFUSED: Self = Self(1);

    /// Whether the login was accepted.
    #[must_use]
    pub const fn is_welcome(self) -> bool {
        self.0 == 0
    }

    /// Reads the answer.
    ///
    /// # Errors
    /// [`Malformed::Version`] if this is not an answer to a login. Some servers send 5 instead of 1
    /// here; that is accepted.
    pub fn parse(bytes: &[u8]) -> Result<Parsed<Self>, Malformed> {
        parse(bytes, |r| match r.byte()? {
            LOGIN_VERSION | VERSION => Ok(Self(r.byte()?)),
            v => Err(Malformed::Version(v).into()),
        })
    }

    /// The bytes to send.
    #[must_use]
    pub const fn encode(&self) -> [u8; 2] {
        [LOGIN_VERSION, self.0]
    }
}

/// What a client asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Command {
    /// Connect to the target.
    Connect,
    /// Wait for one connection from the target.
    Bind,
    /// Relay UDP packets.
    UdpAssociate,
    /// Anything else. RFC 1928 defines no other command.
    Other(u8),
}

impl Command {
    /// The byte on the wire.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Connect => 1,
            Self::Bind => 2,
            Self::UdpAssociate => 3,
            Self::Other(code) => code,
        }
    }
}

impl From<u8> for Command {
    fn from(code: u8) -> Self {
        match code {
            1 => Self::Connect,
            2 => Self::Bind,
            3 => Self::UdpAssociate,
            other => Self::Other(other),
        }
    }
}

/// What a client wants, and where.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request<'a> {
    /// The command.
    pub command: Command,
    /// The target. For [`Command::UdpAssociate`] it is the address the client will send from, or
    /// zeros if it does not know.
    pub target: Target<'a>,
}

impl<'a> Request<'a> {
    /// The longest request.
    pub const MAX: usize = 3 + Target::MAX;

    /// Reads a request.
    ///
    /// # Errors
    /// [`Malformed`] for another version, an unknown address type or an impossible name.
    pub fn parse(bytes: &'a [u8]) -> Result<Parsed<Self>, Malformed> {
        parse(bytes, |r| {
            let (command, target) = head(r)?;
            Ok(Self { command: command.into(), target })
        })
    }

    /// The bytes to send.
    #[must_use]
    pub fn encode(&self) -> Encoded<{ Request::MAX }> {
        self.target.write(Encoded::new().put(&[VERSION, self.command.code(), 0]))
    }
}

/// How a request went.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Status {
    /// It worked.
    Succeeded,
    /// Something went wrong on the server.
    GeneralFailure,
    /// The server's rules forbid it.
    NotAllowed,
    /// There is no route to the target's network.
    NetworkUnreachable,
    /// The target cannot be reached, or its name does not exist.
    HostUnreachable,
    /// The target answered, but nothing listens on that port.
    ConnectionRefused,
    /// The target did not answer in time.
    TimedOut,
    /// The server does not offer this command.
    CommandNotSupported,
    /// The server does not handle this kind of address.
    AddressTypeNotSupported,
    /// A code RFC 1928 does not define.
    Other(u8),
}

impl Status {
    /// The byte on the wire.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Succeeded => 0,
            Self::GeneralFailure => 1,
            Self::NotAllowed => 2,
            Self::NetworkUnreachable => 3,
            Self::HostUnreachable => 4,
            Self::ConnectionRefused => 5,
            Self::TimedOut => 6,
            Self::CommandNotSupported => 7,
            Self::AddressTypeNotSupported => 8,
            Self::Other(code) => code,
        }
    }
}

impl From<u8> for Status {
    fn from(code: u8) -> Self {
        match code {
            0 => Self::Succeeded,
            1 => Self::GeneralFailure,
            2 => Self::NotAllowed,
            3 => Self::NetworkUnreachable,
            4 => Self::HostUnreachable,
            5 => Self::ConnectionRefused,
            6 => Self::TimedOut,
            7 => Self::CommandNotSupported,
            8 => Self::AddressTypeNotSupported,
            other => Self::Other(other),
        }
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Succeeded => "succeeded",
            Self::GeneralFailure => "general failure",
            Self::NotAllowed => "not allowed by the server's rules",
            Self::NetworkUnreachable => "network unreachable",
            Self::HostUnreachable => "host unreachable",
            Self::ConnectionRefused => "connection refused",
            Self::TimedOut => "timed out",
            Self::CommandNotSupported => "command not supported",
            Self::AddressTypeNotSupported => "address type not supported",
            Self::Other(code) => return write!(f, "unknown status {code:#04x}"),
        })
    }
}

/// The server's answer to a [`Request`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reply<'a> {
    /// How it went.
    pub status: Status,
    /// The address on the server's side; [`Target::NOWHERE`] if there is none to tell.
    pub bound: Target<'a>,
}

impl<'a> Reply<'a> {
    /// The longest reply.
    pub const MAX: usize = 3 + Target::MAX;

    /// A reply without an address.
    #[must_use]
    pub const fn new(status: Status) -> Self {
        Self { status, bound: Target::NOWHERE }
    }

    /// Reads a reply.
    ///
    /// # Errors
    /// [`Malformed`] for another version, an unknown address type or an impossible name.
    pub fn parse(bytes: &'a [u8]) -> Result<Parsed<Self>, Malformed> {
        parse(bytes, |r| {
            let (status, bound) = head(r)?;
            Ok(Self { status: status.into(), bound })
        })
    }

    /// The bytes to send.
    #[must_use]
    pub fn encode(&self) -> Encoded<{ Reply::MAX }> {
        self.bound.write(Encoded::new().put(&[VERSION, self.status.code(), 0]))
    }
}

/// Requests and replies have the same layout: version, code, a reserved byte, an address.
fn head<'a>(r: &mut Reader<'a>) -> Result<(u8, Target<'a>), Stop> {
    r.version(VERSION)?;
    let code = r.byte()?;
    // Reserved: zero by the RFC, but nothing depends on it.
    r.byte()?;
    Ok((code, Target::read(r)?))
}

/// What stands in front of the payload in every relayed UDP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpHeader<'a> {
    /// Zero for a whole packet. Other values mean pieces of one, which a server may drop.
    pub fragment: u8,
    /// Where the packet goes to, or where it came from.
    pub target: Target<'a>,
}

impl<'a> UdpHeader<'a> {
    /// The longest header.
    pub const MAX: usize = 3 + Target::MAX;

    /// The header of a whole packet.
    #[must_use]
    pub const fn new(target: Target<'a>) -> Self {
        Self { fragment: 0, target }
    }

    /// Splits a packet into its header and the payload.
    ///
    /// # Errors
    /// [`Malformed`] if the header is cut off or invalid.
    pub fn split(packet: &'a [u8]) -> Result<(Self, &'a [u8]), Malformed> {
        let parsed = parse(packet, |r| {
            r.take(2)?;
            Ok(Self { fragment: r.byte()?, target: Target::read(r)? })
        })?;
        match parsed {
            Parsed::Done(header, len) => Ok((header, &packet[len..])),
            Parsed::Need(_) => Err(Malformed::Truncated),
        }
    }

    /// The bytes to put in front of the payload.
    #[must_use]
    pub fn encode(&self) -> Encoded<{ UdpHeader::MAX }> {
        self.target.write(Encoded::new().put(&[0, 0, self.fragment]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::Host;
    use std::format;
    use std::vec::Vec;

    fn targets() -> Vec<Target<'static>> {
        ["192.0.2.7:80", "[2001:db8::7]:443", "example.org:65535", "a:0"]
            .into_iter()
            .map(|text| Target::from_text(text).unwrap())
            .collect()
    }

    /// Cuts a message at every place: each cut must ask for more, never for less than it has.
    fn check<'a, T: PartialEq + fmt::Debug>(
        bytes: &'a [u8],
        value: &T,
        parse: impl Fn(&'a [u8]) -> Result<Parsed<T>, Malformed>,
        whole: &'a [u8],
    ) {
        for cut in 0..bytes.len() {
            match parse(&bytes[..cut]) {
                Ok(Parsed::Need(n)) => assert!(n > cut && n <= bytes.len(), "cut {cut}: {n}"),
                other => panic!("cut {cut}: {other:?}"),
            }
        }
        // Bytes behind the message belong to the next one.
        for input in [bytes, whole] {
            let Ok(Parsed::Done(got, len)) = parse(input) else { panic!("not complete") };
            assert_eq!((&got, len), (value, bytes.len()));
        }
    }

    fn with_tail(bytes: &[u8]) -> Vec<u8> {
        let mut out = bytes.to_vec();
        out.extend_from_slice(b"\x05\x01\x00early data");
        out
    }

    #[test]
    fn greeting_and_choice() {
        let greeting = Greeting::new(&[0, 1, 2]);
        let bytes = greeting.encode();
        assert_eq!(&*bytes, [5, 3, 0, 1, 2]);
        check(&bytes, &greeting, Greeting::parse, &with_tail(&bytes));
        assert!(greeting.offers(Method::PASSWORD) && !greeting.offers(Method(3)));
        assert_eq!(Greeting::parse(&[5, 0]), Ok(Parsed::Done(Greeting::new(&[]), 2)));
        assert_eq!(Greeting::parse(&[4, 1]), Err(Malformed::Version(4)));
        assert_eq!(Greeting::new(&[0; 300]).encode().len(), Greeting::MAX);
        assert_eq!(Choice::parse(&[5, 0xff]), Ok(Parsed::Done(Choice(Method::NO_MATCH), 2)));
        assert_eq!(Choice(Method::PASSWORD).encode(), [5, 2]);
    }

    #[test]
    fn login() {
        for (user, password) in
            [(&b"user"[..], &b"secret"[..]), (b"", b""), (b"\xff\0", &[7; 255]), (&[9; 255], b"x")]
        {
            let login = Login { user, password };
            let bytes = login.encode().unwrap();
            check(&bytes, &login, Login::parse, &with_tail(&bytes));
        }
        // A field that is too long is an error, never a wrong length byte.
        for (user, password) in [(&[1; 256][..], &b"x"[..]), (b"x", &[1; 300])] {
            assert_eq!(Login { user, password }.encode().unwrap_err(), Malformed::TooLong);
        }
        assert_eq!(Login::parse(&[5, 0, 0]), Err(Malformed::Version(5)));
        for version in [1, 5] {
            assert_eq!(LoginResult::parse(&[version, 0]), Ok(Parsed::Done(LoginResult::WELCOME, 2)));
        }
        assert_eq!(LoginResult::parse(&[0, 0]), Err(Malformed::Version(0)));
    }

    #[test]
    fn logins_never_show_up_in_debug_output() {
        let login = Login { user: b"alice", password: b"S3cretPw" };
        for text in [
            format!("{login:?}"),
            format!("{:?}", login.encode().unwrap()),
            format!("{:?}", Login::parse(&login.encode().unwrap())),
        ] {
            assert!(!text.contains("alice") && !text.contains("S3cret") && !text.contains("83"), "{text}");
        }
    }

    #[test]
    fn requests_and_replies() {
        for target in targets() {
            for code in 0..=255 {
                let request = Request { command: code.into(), target };
                assert_eq!(request.command.code(), code);
                let bytes = request.encode();
                check(&bytes, &request, Request::parse, &with_tail(&bytes));
                let reply = Reply { status: code.into(), bound: target };
                assert_eq!(reply.status.code(), code);
                let bytes = reply.encode();
                check(&bytes, &reply, Reply::parse, &with_tail(&bytes));
            }
        }
        assert_eq!(&*Reply::new(Status::NotAllowed).encode(), [5, 2, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(Request::parse(&[5, 1, 0, 9]), Err(Malformed::AddressType(9)));
        assert_eq!(Request::parse(&[5, 1, 0, 3, 0, 0, 80]), Err(Malformed::Name));
        assert_eq!(Request::parse(&[5, 1, 0, 3, 1, b' ', 0, 80]), Err(Malformed::Name));
    }

    #[test]
    fn udp_packets() {
        for target in targets() {
            for fragment in [0, 1, 0x80] {
                let header = UdpHeader { fragment, target };
                let mut packet = header.encode().to_vec();
                let len = packet.len();
                for cut in 0..len {
                    assert_eq!(UdpHeader::split(&packet[..cut]), Err(Malformed::Truncated));
                }
                assert_eq!(UdpHeader::split(&packet), Ok((header, &b""[..])));
                packet.extend_from_slice(b"payload");
                assert_eq!(UdpHeader::split(&packet), Ok((header, &b"payload"[..])));
            }
        }
        assert_eq!(UdpHeader::split(&[0, 0, 0, 2, 1, 1]), Err(Malformed::AddressType(2)));
        let longest = std::string::String::from_utf8(std::vec![b'a'; 255]).unwrap();
        let header = UdpHeader::new(Target::new(Host::from_text(&longest).unwrap(), 1));
        assert_eq!(header.encode().len(), UdpHeader::MAX);
    }
}
