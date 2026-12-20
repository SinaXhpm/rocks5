//! What all message formats share: the parse result, the error and the output buffer.

use core::fmt;
use core::ops::Deref;

/// What a parser made of the bytes received so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Parsed<T> {
    /// A whole message, and the number of bytes it takes up. Anything behind them belongs to the
    /// next message.
    Done(T, usize),
    /// The message is not complete: in total it has at least this many bytes.
    Need(usize),
}

/// The bytes can never become a valid message, however many follow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Malformed {
    /// The version byte is not the one this message starts with.
    Version(u8),
    /// An address type other than IPv4, IPv6 and name.
    AddressType(u8),
    /// A host name that is empty, longer than 255 bytes, or holds spaces, control characters or
    /// bytes outside ASCII.
    Name,
    /// A field is longer than the format allows.
    TooLong,
    /// A datagram that ends in the middle of its header.
    Truncated,
    /// A request line or header that HTTP does not allow.
    Http,
}

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Version(v) => write!(f, "unexpected version byte {v:#04x}"),
            Self::AddressType(t) => write!(f, "unknown address type {t:#04x}"),
            Self::Name => f.write_str("not a valid host name"),
            Self::TooLong => f.write_str("a field is longer than the format allows"),
            Self::Truncated => f.write_str("the datagram ends inside its header"),
            Self::Http => f.write_str("not a valid HTTP proxy request"),
        }
    }
}

impl core::error::Error for Malformed {}

/// An encoded message in a fixed buffer of its own. Use it as a byte slice.
#[derive(Clone)]
pub struct Encoded<const N: usize> {
    bytes: [u8; N],
    len: usize,
}

impl<const N: usize> Encoded<N> {
    pub(crate) const fn new() -> Self {
        Self { bytes: [0; N], len: 0 }
    }

    /// Adds bytes. Every caller passes fields whose length its own type limits, so the buffer size
    /// in each signature is the longest possible message. What would not fit is left out.
    pub(crate) fn put(mut self, bytes: &[u8]) -> Self {
        debug_assert!(self.len + bytes.len() <= N);
        if let Some(room) = self.bytes.get_mut(self.len..self.len + bytes.len()) {
            room.copy_from_slice(bytes);
            self.len += bytes.len();
        }
        self
    }
}

impl<const N: usize> Deref for Encoded<N> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl<const N: usize> AsRef<[u8]> for Encoded<N> {
    fn as_ref(&self) -> &[u8] {
        self
    }
}

// Messages can hold logins, so the debug output names the length only.
impl<const N: usize> fmt::Debug for Encoded<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Encoded({} bytes)", self.len)
    }
}

/// Why reading stopped inside a message.
pub(crate) enum Stop {
    Need(usize),
    Bad(Malformed),
}

impl From<Malformed> for Stop {
    fn from(error: Malformed) -> Self {
        Self::Bad(error)
    }
}

/// Reads fields from the front of a buffer.
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    pub(crate) const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    pub(crate) const fn position(&self) -> usize {
        self.at
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], Stop> {
        let field = self.bytes.get(self.at..self.at + n).ok_or(Stop::Need(self.at + n))?;
        self.at += n;
        Ok(field)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], Stop> {
        let mut out = [0; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    pub(crate) fn byte(&mut self) -> Result<u8, Stop> {
        Ok(self.array::<1>()?[0])
    }

    pub(crate) fn port(&mut self) -> Result<u16, Stop> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    /// A field with its length in the byte before it.
    pub(crate) fn counted(&mut self) -> Result<&'a [u8], Stop> {
        let len = self.byte()?;
        self.take(usize::from(len))
    }

    pub(crate) fn version(&mut self, wanted: u8) -> Result<(), Stop> {
        match self.byte()? {
            v if v == wanted => Ok(()),
            v => Err(Malformed::Version(v).into()),
        }
    }

    /// A field that ends with a zero byte, at most `max` bytes before it.
    pub(crate) fn zero_ended(&mut self, max: usize) -> Result<&'a [u8], Stop> {
        let rest = self.bytes.get(self.at..).unwrap_or_default();
        match rest.iter().take(max + 1).position(|&b| b == 0) {
            Some(len) => {
                self.at += len + 1;
                Ok(&rest[..len])
            }
            None if rest.len() > max => Err(Malformed::TooLong.into()),
            None => Err(Stop::Need(self.bytes.len() + 1)),
        }
    }
}

/// Runs `read` over `bytes` and turns its result into the public form.
pub(crate) fn parse<'a, T>(
    bytes: &'a [u8],
    read: impl FnOnce(&mut Reader<'a>) -> Result<T, Stop>,
) -> Result<Parsed<T>, Malformed> {
    let mut reader = Reader::new(bytes);
    match read(&mut reader) {
        Ok(value) => Ok(Parsed::Done(value, reader.position())),
        Err(Stop::Need(total)) => Ok(Parsed::Need(total)),
        Err(Stop::Bad(error)) => Err(error),
    }
}
