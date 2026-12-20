//! The part of HTTP/1 a proxy has to read: the heads of requests and answers, and where a request ends.
//!
//! Two kinds of request reach a proxy. `CONNECT host:port` asks for a tunnel. A request with a whole
//! URL in its first line (`GET http://host/path`) asks the proxy to pass it on. [`Request::forward`] writes
//! what the target shall get, [`Request::body`] and [`Rest`] tell how many bytes after the head belong to
//! it. For the target's answer, [`Answer::body`] tells where it ends, and [`Answer::forward`] makes it say that
//! the connection ends there. What a client sends behind its request must never reach the target: it can be a
//! request to someone else, with the login for this proxy in it.

use core::fmt;

use crate::host::{Host, Target};
use crate::message::{Malformed, Parsed};
use crate::socks5::Login;

/// The longest decoded `user:password` pair that is read from a header.
pub const MAX_LOGIN: usize = 512;

/// Finds the empty line that ends a head and returns the head's length.
///
/// `checked` is how many bytes an earlier call has already looked at without finding it. With it, a
/// client that sends byte by byte costs no more than one that sends everything at once.
#[must_use]
pub fn head_end(bytes: &[u8], checked: usize) -> Option<usize> {
    let from = checked.saturating_sub(3);
    let at = bytes.get(from..)?.windows(4).position(|four| four == b"\r\n\r\n")?;
    Some(from + at + 4)
}

/// What the client wants from the proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind<'a> {
    /// A tunnel to the target.
    Connect,
    /// This one request passed on. The text is the path and query to ask the target for.
    Forward(&'a str),
}

/// What follows the head of a request or an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Body {
    /// This many bytes. Zero if there is no body.
    Length(u64),
    /// Pieces that each tell their own length.
    Chunked,
}

/// The header lines of a head, each with its line end. Every line has been checked.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Headers<'a>(&'a [u8]);

/// Headers that are meant for the next station only (RFC 9110, 7.6.1).
const FOR_ONE_STATION: [&str; 7] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authorization",
    "te",
    "upgrade",
    "http2-settings",
];
/// Headers that say where a message ends and who it is for. Nobody can declare them meant for one station.
const ESSENTIAL: [&str; 3] = ["content-length", "transfer-encoding", "host"];
/// The most header lines. Every one costs time, and a head of tiny ones could have thousands.
const MOST_LINES: usize = 256;
/// The most `Connection` headers, and bytes in them. Every other line is compared with each name there.
const MOST_CONNECTION: (usize, usize) = (8, 1024);

impl<'a> Headers<'a> {
    fn new(lines: &'a [u8]) -> Option<Self> {
        let headers = Self(lines);
        // One line more is enough to know that it is too many.
        let mut first = headers.lines().take(MOST_LINES + 1);
        if first.any(|line| line.is_none()) || headers.lines().nth(MOST_LINES).is_some() {
            return None;
        }
        let connection = headers.all("connection").fold((0, 0), |(n, len), one| (n + 1, len + one.len()));
        (connection.0 <= MOST_CONNECTION.0 && connection.1 <= MOST_CONNECTION.1).then_some(headers)
    }

    /// Every line as name and value, `None` for a line that is not a header.
    fn lines(self) -> impl Iterator<Item = Option<(&'a str, &'a [u8])>> {
        let mut rest = self.0;
        core::iter::from_fn(move || {
            if rest.is_empty() {
                return None;
            }
            let end = rest.windows(2).position(|two| two == b"\r\n").unwrap_or(rest.len());
            let line = &rest[..end];
            rest = rest.get(end + 2..).unwrap_or_default();
            Some(line.iter().position(|b| *b == b':').and_then(|colon| {
                let (name, value) = (&line[..colon], &line[colon + 1..]);
                let name = core::str::from_utf8(name).ok().filter(|name| is_token(name))?;
                is_clean(value).then(|| (name, trim(value)))
            }))
        })
    }

    /// The values of all headers with this name.
    fn all(self, name: &str) -> impl Iterator<Item = &'a [u8]> {
        self.lines().flatten().filter(move |(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, value)| value)
    }

    fn write(self, mut out: impl FnMut(&[u8]), skip: impl Fn(&str) -> bool) {
        // Found once, and not again for every line.
        let mut connection = [&b""[..]; MOST_CONNECTION.0];
        for (place, value) in connection.iter_mut().zip(self.all("connection")) {
            *place = value;
        }
        for (name, value) in self.lines().flatten() {
            if !skip(name) && !stays_here(name, &connection) {
                out(name.as_bytes());
                out(b": ");
                out(value);
                out(b"\r\n");
            }
        }
    }
}

/// Whether a header is meant for this station and has to stay here. `connection`: what the `Connection` headers say.
fn stays_here(name: &str, connection: &[&[u8]]) -> bool {
    let is = |other: &&str| other.eq_ignore_ascii_case(name);
    if ESSENTIAL.iter().any(is) {
        return false;
    }
    let mut listed = connection.iter().flat_map(|value| value.split(|b| *b == b','));
    FOR_ONE_STATION.iter().any(is) || listed.any(|one| trim(one).eq_ignore_ascii_case(name.as_bytes()))
}

/// No control characters, above all no line end that only some programs would see. Bytes above 127 are allowed:
/// some senders put names in their own language there.
fn is_clean(value: &[u8]) -> bool {
    value.iter().all(|&b| b == b'\t' || (b >= b' ' && b != 0x7f))
}

fn trim(mut value: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] | [rest @ .., b' ' | b'\t'] = value {
        value = rest;
    }
    value
}

/// The head of a request to a proxy.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Request<'a> {
    method: &'a str,
    target: Target<'a>,
    kind: Kind<'a>,
    /// `HTTP/1.1` or `HTTP/1.0`.
    version: &'a str,
    body: Body,
    headers: Headers<'a>,
}

// Headers can hold logins and cookies.
impl fmt::Debug for Request<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("method", &self.method)
            .field("target", &self.target)
            .finish_non_exhaustive()
    }
}

impl<'a> Request<'a> {
    /// Reads the head of a request.
    ///
    /// # Errors
    /// [`Malformed::Http`] if it is not a request a proxy can serve, or if it is not clear where it ends.
    pub fn parse(bytes: &'a [u8]) -> Result<Parsed<Self>, Malformed> {
        let Some(len) = head_end(bytes, 0) else { return Ok(Parsed::Need(bytes.len() + 1)) };
        Self::read(&bytes[..len]).map(|request| Parsed::Done(request, len)).ok_or(Malformed::Http)
    }

    fn read(head: &'a [u8]) -> Option<Self> {
        let (first, headers) = split_head(head)?;
        let mut words = core::str::from_utf8(first).ok()?.split(' ');
        let (method, address, version) = (words.next()?, words.next()?, words.next()?);
        if words.next().is_some() || !is_token(method) || !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
            return None;
        }
        if !address.bytes().all(|b| b.is_ascii_graphic()) {
            return None;
        }
        let headers = Headers::new(headers)?;
        let (target, kind, body) = if method == "CONNECT" {
            (Target::from_text(address).ok()?, Kind::Connect, Body::Length(0))
        } else {
            let (scheme, rest) = address.split_at_checked(7)?;
            if !scheme.eq_ignore_ascii_case("http://") {
                return None;
            }
            // What is behind a # is for the client only, and should not be here at all.
            let rest = rest.split_once('#').map_or(rest, |(rest, _)| rest);
            let (authority, path) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
            (authority_target(authority)?, Kind::Forward(path), Self::find_body(headers, version)?)
        };
        Some(Self { method, target, kind, version, body, headers })
    }

    /// RFC 9112, 6.3. Anything that two programs could understand in two ways is refused: one of them would
    /// see a second request where the other sees a body.
    fn find_body(headers: Headers<'a>, version: &str) -> Option<Body> {
        let length = length_of(headers)?;
        let mut codings = headers.all("transfer-encoding");
        match (codings.next(), codings.next(), length) {
            (None, _, length) => Some(Body::Length(length.unwrap_or(0))),
            (Some(coding), None, None)
                if coding.eq_ignore_ascii_case(b"chunked") && version == "HTTP/1.1" =>
            {
                Some(Body::Chunked)
            }
            _ => None,
        }
    }

    /// The method, `CONNECT` for tunnels.
    #[must_use]
    pub const fn method(&self) -> &'a str {
        self.method
    }

    /// Where the request goes.
    #[must_use]
    pub const fn target(&self) -> Target<'a> {
        self.target
    }

    /// Tunnel or single request.
    #[must_use]
    pub const fn kind(&self) -> Kind<'a> {
        self.kind
    }

    /// What follows the head of a [`Kind::Forward`] request.
    #[must_use]
    pub const fn body(&self) -> Body {
        self.body
    }

    /// The value of the first header with this name.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&'a [u8]> {
        self.headers.all(name).next()
    }

    /// The login in the `Proxy-Authorization` header, decoded into `buf`. `None` if there is none,
    /// or none this crate can read.
    #[must_use]
    pub fn login<'b>(&self, buf: &'b mut [u8; MAX_LOGIN]) -> Option<Login<'b>> {
        let value = self.header("proxy-authorization")?;
        let (scheme, code) = value.split_at_checked(6)?;
        if !scheme.eq_ignore_ascii_case(b"basic ") {
            return None;
        }
        let pair = base64(trim(code), buf)?;
        let colon = pair.iter().position(|&b| b == b':')?;
        Some(Login { user: &pair[..colon], password: &pair[colon + 1..] })
    }

    /// Writes the head to send to the target for a [`Kind::Forward`] request: the path instead of the
    /// URL, the `Host` header the URL asks for, without the headers meant for this proxy, and with a
    /// request to close afterwards, because every request gets its own connection.
    pub fn forward(&self, mut out: impl FnMut(&[u8])) {
        let Kind::Forward(path) = self.kind else { return };
        out(self.method.as_bytes());
        out(b" ");
        if path.is_empty() && self.method == "OPTIONS" {
            out(b"*");
        } else if !path.starts_with('/') {
            out(b"/");
        }
        out(path.as_bytes());
        out(b" ");
        // An old client could not read an answer in the newer version's form.
        out(self.version.as_bytes());
        out(b"\r\nHost: ");
        let mut host = Writer(&mut out);
        // The writer passes everything on, so neither call can fail.
        let _ = match (self.target.host, self.target.port) {
            (Host::V6(ip), 80) => fmt::write(&mut host, format_args!("[{ip}]")),
            (name, 80) => fmt::write(&mut host, format_args!("{name}")),
            _ => fmt::write(&mut host, format_args!("{}", self.target)),
        };
        out(b"\r\n");
        self.headers.write(&mut out, |name| name.eq_ignore_ascii_case("host"));
        out(b"Connection: close\r\n\r\n");
    }
}

/// What the `Content-Length` headers say, `Some(None)` if there are none. `None` if they make no sense.
fn length_of(headers: Headers<'_>) -> Option<Option<u64>> {
    let mut length = None;
    for value in headers.all("content-length") {
        let digits = core::str::from_utf8(value).ok()?;
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let one = digits.parse::<u64>().ok()?;
        if length.is_some_and(|other| other != one) {
            return None;
        }
        length = Some(one);
    }
    Some(length)
}

/// The first line and the header lines of a whole head.
fn split_head(head: &[u8]) -> Option<(&[u8], &[u8])> {
    let head = head.strip_suffix(b"\r\n")?;
    let end = head.windows(2).position(|two| two == b"\r\n")?;
    Some((&head[..end], &head[end + 2..]))
}

struct Writer<'f, F: FnMut(&[u8])>(&'f mut F);

impl<F: FnMut(&[u8])> fmt::Write for Writer<'_, F> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        (self.0)(text.as_bytes());
        Ok(())
    }
}

/// Follows a body, to find out where it ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rest(Step);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// This many bytes are missing.
    Bytes(u64),
    /// In the length of a chunk, after this many digits.
    Size(u64, u8),
    /// Behind the length, where extensions may stand.
    Extension(u64),
    /// Between the two characters that end the line with the length.
    SizeEnd(u64),
    /// In a chunk, with this many bytes missing.
    Data(u64),
    /// Before and between the two characters that end a chunk.
    DataEnd,
    DataLineEnd,
    /// Behind the last chunk: at the start of a line, inside one, and between its last two characters.
    Trailer,
    TrailerLine,
    TrailerLineEnd,
    /// Between the last two characters of all.
    LastLineEnd,
}

impl Rest {
    /// The whole body is still to come.
    #[must_use]
    pub const fn new(body: Body) -> Self {
        match body {
            Body::Length(length) => Self(Step::Bytes(length)),
            Body::Chunked => Self(Step::Size(0, 0)),
        }
    }

    /// Whether it is complete.
    #[must_use]
    pub const fn is_over(&self) -> bool {
        matches!(self.0, Step::Bytes(0))
    }

    /// The most that can be read without reading beyond the end. `None` if that cannot be said.
    #[must_use]
    pub const fn at_most(&self) -> Option<u64> {
        match self.0 {
            Step::Bytes(left) => Some(left),
            _ => None,
        }
    }

    /// Looks at the next bytes and returns how many of them belong to the body.
    ///
    /// # Errors
    /// [`Malformed::Http`] if these are not chunks. Nothing more must be passed on then.
    pub fn take(&mut self, bytes: &[u8]) -> Result<usize, Malformed> {
        let mut at = 0;
        while at < bytes.len() && !self.is_over() {
            let here = bytes[at];
            let skip = |left: u64| usize::try_from(left).unwrap_or(usize::MAX).min(bytes.len() - at);
            let line_end = |next| if here == b'\n' { Ok(next) } else { Err(Malformed::Http) };
            let mut used = 1;
            self.0 = match self.0 {
                Step::Bytes(left) => {
                    used = skip(left);
                    Step::Bytes(left - used as u64)
                }
                Step::Size(size, digits) => match (char::from(here).to_digit(16), here) {
                    // 16 digits fill a number; nobody sends a chunk of even half that.
                    (Some(digit), _) if digits < 15 => Step::Size(size << 4 | u64::from(digit), digits + 1),
                    (None, b'\r') if digits > 0 => Step::SizeEnd(size),
                    (None, b';' | b' ' | b'\t') if digits > 0 => Step::Extension(size),
                    _ => return Err(Malformed::Http),
                },
                Step::Extension(size) if here == b'\r' => Step::SizeEnd(size),
                Step::Extension(size) if here != b'\n' => Step::Extension(size),
                Step::SizeEnd(0) => line_end(Step::Trailer)?,
                Step::SizeEnd(size) => line_end(Step::Data(size))?,
                Step::Data(left) => {
                    used = skip(left);
                    if left == used as u64 { Step::DataEnd } else { Step::Data(left - used as u64) }
                }
                Step::DataEnd if here == b'\r' => Step::DataLineEnd,
                Step::DataLineEnd => line_end(Step::Size(0, 0))?,
                Step::Trailer if here == b'\r' => Step::LastLineEnd,
                Step::Trailer | Step::TrailerLine if here == b'\r' => Step::TrailerLineEnd,
                Step::Trailer | Step::TrailerLine if here != b'\n' => Step::TrailerLine,
                Step::TrailerLineEnd => line_end(Step::Trailer)?,
                Step::LastLineEnd => line_end(Step::Bytes(0))?,
                Step::DataEnd | Step::Trailer | Step::TrailerLine | Step::Extension(_) => {
                    return Err(Malformed::Http);
                }
            };
            at += used;
        }
        Ok(at)
    }
}

/// The head of a target's answer.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Answer<'a> {
    status: u16,
    /// `HTTP/1.1`, not `HTTP/1.0`.
    is_new: bool,
    first: &'a [u8],
    headers: Headers<'a>,
}

// Headers can hold cookies.
impl fmt::Debug for Answer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Answer").field("status", &self.status).finish_non_exhaustive()
    }
}

impl<'a> Answer<'a> {
    /// Reads the head of an answer.
    ///
    /// # Errors
    /// [`Malformed::Http`] if this is not an HTTP/1 answer.
    pub fn parse(bytes: &'a [u8]) -> Result<Parsed<Self>, Malformed> {
        let Some(len) = head_end(bytes, 0) else { return Ok(Parsed::Need(bytes.len() + 1)) };
        let read = || {
            let (first, headers) = split_head(&bytes[..len])?;
            let status = match first {
                [b'H', b'T', b'T', b'P', b'/', b'1', b'.', b'0' | b'1', b' ', a, b, c] => [*a, *b, *c],
                [b'H', b'T', b'T', b'P', b'/', b'1', b'.', b'0' | b'1', b' ', a, b, c, b' ', ..] => {
                    [*a, *b, *c]
                }
                _ => return None,
            };
            if !status.iter().all(u8::is_ascii_digit) || !is_clean(first) {
                return None;
            }
            let status = status.iter().fold(0, |sum, digit| sum * 10 + u16::from(digit - b'0'));
            Some(Self { status, is_new: first[7] == b'1', first, headers: Headers::new(headers)? })
        };
        read().map(|answer| Parsed::Done(answer, len)).ok_or(Malformed::Http)
    }

    /// The status code.
    #[must_use]
    pub const fn status(&self) -> u16 {
        self.status
    }

    /// What follows the head. `to_head` says that the request was a `HEAD`. `None` if only the end of the
    /// connection ends it, or if it is not clear.
    #[must_use]
    pub fn body(&self, to_head: bool) -> Option<Body> {
        // RFC 9112, 6.3.
        if to_head || matches!(self.status, 100 | 102..=199 | 204 | 304) {
            return Some(Body::Length(0));
        }
        if self.status == 101 {
            return None;
        }
        let mut codings = self.headers.all("transfer-encoding");
        if let Some(coding) = codings.next() {
            let chunked = coding.eq_ignore_ascii_case(b"chunked") && codings.next().is_none() && self.is_new;
            return chunked.then_some(Body::Chunked);
        }
        length_of(self.headers)?.map(Body::Length)
    }

    /// Whether another answer follows this one, as after `100 Continue`.
    #[must_use]
    pub const fn is_interim(&self) -> bool {
        matches!(self.status, 100 | 102..=199)
    }

    /// Writes the head for the client. It says that the connection ends after this answer, whatever the
    /// target says about its own connection to us. Otherwise clients would send their next request here.
    pub fn forward(&self, mut out: impl FnMut(&[u8])) {
        out(self.first);
        out(b"\r\n");
        self.headers.write(&mut out, |_| false);
        if !self.is_interim() {
            out(b"Connection: close\r\n");
        }
        out(b"\r\n");
    }
}

/// The answers a proxy gives itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Own {
    /// 200: the tunnel stands.
    Established,
    /// 400: not a proxy request.
    BadRequest,
    /// 407: a login is needed, or the one sent is wrong.
    LoginNeeded,
    /// 403: the rules forbid it.
    Forbidden,
    /// 502: the target could not be reached.
    BadGateway,
    /// 504: the target did not answer in time.
    TimedOut,
}

impl Own {
    /// The bytes to send.
    #[must_use]
    pub const fn encode(self) -> &'static [u8] {
        match self {
            Self::Established => b"HTTP/1.1 200 Connection established\r\n\r\n",
            Self::BadRequest => b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            Self::LoginNeeded => {
                b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"proxy\"\r\n\
                  Content-Length: 0\r\nConnection: close\r\n\r\n"
            }
            Self::Forbidden => b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            Self::BadGateway => b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            Self::TimedOut => {
                b"HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            }
        }
    }
}

/// Encodes a login for a `Proxy-Authorization: Basic` header, piece by piece.
pub fn encode_login(login: &Login<'_>, mut out: impl FnMut(&[u8])) {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bytes = login.user.iter().chain(b":").chain(login.password).copied();
    while let Some(first) = bytes.next() {
        let (second, third) = (bytes.next(), bytes.next());
        let group =
            u32::from(first) << 16 | u32::from(second.unwrap_or(0)) << 8 | u32::from(third.unwrap_or(0));
        let digit = |shift: u32| DIGITS[(group >> shift & 63) as usize];
        out(&[
            digit(18),
            digit(12),
            if second.is_some() { digit(6) } else { b'=' },
            if third.is_some() { digit(0) } else { b'=' },
        ]);
    }
}

/// `host`, `host:port`, `[ipv6]` or `[ipv6]:port`, port 80 if none is given. A user name in front of
/// the host is refused: RFC 9110 calls it a phishing sign.
fn authority_target(authority: &str) -> Option<Target<'_>> {
    if authority.contains('@') {
        return None;
    }
    // RFC 3986 allows a colon without a port behind it.
    let authority = authority.strip_suffix(':').unwrap_or(authority);
    let after_bracket = authority.rfind(']').map_or(0, |at| at + 1);
    if authority[after_bracket..].contains(':') {
        return Target::from_text(authority).ok();
    }
    match Host::from_text(authority).ok()? {
        Host::Name(name) if name.as_str().contains(['[', ']']) => None,
        host => Some(Target::new(host, 80)),
    }
}

fn is_token(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// Standard base64 with or without padding. `None` if it is not base64 or does not fit.
fn base64<'b>(code: &[u8], out: &'b mut [u8; MAX_LOGIN]) -> Option<&'b [u8]> {
    let code = code.strip_suffix(b"==").or_else(|| code.strip_suffix(b"=")).unwrap_or(code);
    if code.len() % 4 == 1 {
        return None;
    }
    let (mut len, mut group, mut bits) = (0, 0u32, 0);
    for &c in code {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        group = group << 6 | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            *out.get_mut(len)? = (group >> bits) as u8;
            len += 1;
        }
    }
    Some(&out[..len])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::{String, ToString};
    use std::vec::Vec;

    fn parsed(head: &str) -> Option<Request<'_>> {
        match Request::parse(head.as_bytes()) {
            Ok(Parsed::Done(request, len)) => {
                assert_eq!(len, head.len());
                Some(request)
            }
            Ok(Parsed::Need(_)) => panic!("incomplete: {head:?}"),
            Err(_) => None,
        }
    }

    #[test]
    fn connect() {
        let head = "CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\nUser-Agent: x\r\n\r\n";
        let request = parsed(head).unwrap();
        assert_eq!(
            (request.target().to_string().as_str(), request.kind()),
            ("example.org:443", Kind::Connect)
        );
        assert_eq!(request.header("USER-AGENT"), Some(&b"x"[..]));
        for cut in 0..head.len() {
            assert_eq!(Request::parse(&head.as_bytes()[..cut]), Ok(Parsed::Need(cut + 1)));
        }
        let request = parsed("CONNECT [2001:db8::1]:1 HTTP/1.0\r\n\r\n").unwrap();
        assert_eq!(request.target().to_string(), "[2001:db8::1]:1");
    }

    #[test]
    fn refused_requests() {
        for head in [
            "CONNECT example.org HTTP/1.1\r\n\r\n",
            "CONNECT example.org:443 HTTP/2\r\n\r\n",
            "CONNECT  example.org:443 HTTP/1.1\r\n\r\n",
            "CONNECT example.org:443 HTTP/1.1 x\r\n\r\n",
            "CONNECT example.org:443\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: example.org\r\n\r\n",
            "GET https://example.org/ HTTP/1.1\r\n\r\n",
            "GET http://me:pw@example.org/ HTTP/1.1\r\n\r\n",
            "GET http://me@example.org:80/ HTTP/1.1\r\n\r\n",
            "GET http:// HTTP/1.1\r\n\r\n",
            "GET http://:80/ HTTP/1.1\r\n\r\n",
            "G@T http://example.org/ HTTP/1.1\r\n\r\n",
            "CONNECT example.org:443 HTTP/1.1\r\nno header\r\n\r\n",
            "CONNECT example.org:443 HTTP/1.1\r\nName : x\r\n\r\n",
            "CONNECT example.org:443 HTTP/1.1\r\nA: b\r\n folded\r\n\r\n",
            "CONNECT example.org:443 HTTP/1.1\r\nA: b\nC: d\r\n\r\n",
            "CONNECT example.org:443 HTTP/1.1\r\nA: b\0c\r\n\r\n",
            "\r\n\r\n",
        ] {
            assert_eq!(parsed(head), None, "{head:?}");
        }
    }

    #[test]
    fn bodies_that_could_be_read_in_two_ways_are_refused() {
        let body = |headers: &str, version: &str| {
            let head = ["POST http://a.example/ ", version, "\r\n", headers, "\r\n"].concat();
            parsed(&head).map(|request| request.body())
        };
        for (headers, wanted) in [
            ("", Some(Body::Length(0))),
            ("Content-Length: 5\r\n", Some(Body::Length(5))),
            ("content-length:\t5 \r\nContent-Length: 5\r\n", Some(Body::Length(5))),
            ("Transfer-Encoding: Chunked\r\n", Some(Body::Chunked)),
            ("Content-Length: 5\r\nContent-Length: 6\r\n", None),
            ("Content-Length: 5, 5\r\n", None),
            ("Content-Length: +5\r\n", None),
            ("Content-Length: -5\r\n", None),
            ("Content-Length: 0x5\r\n", None),
            ("Content-Length: \r\n", None),
            ("Content-Length: 99999999999999999999\r\n", None),
            ("Content-Length: 5\r\nTransfer-Encoding: chunked\r\n", None),
            ("Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n", None),
            ("Transfer-Encoding: gzip, chunked\r\n", None),
            ("Transfer-Encoding: identity\r\n", None),
            ("Transfer-Encoding:\r\n", None),
        ] {
            assert_eq!(body(headers, "HTTP/1.1"), wanted, "{headers:?}");
        }
        assert_eq!(body("Transfer-Encoding: chunked\r\n", "HTTP/1.0"), None);
        assert_eq!(body("Content-Length: 7\r\n", "HTTP/1.0"), Some(Body::Length(7)));
    }

    #[test]
    fn logins() {
        let mut buf = [0; MAX_LOGIN];
        for (user, password) in [("user", "pass"), ("", ""), ("a", "b:c"), ("ü", "\u{1f980}"), ("abc", "de")]
        {
            let login = Login { user: user.as_bytes(), password: password.as_bytes() };
            let mut head = String::from("CONNECT a:1 HTTP/1.1\r\nproxy-authorization: basic ");
            encode_login(&login, |part| head.push_str(core::str::from_utf8(part).unwrap()));
            head.push_str("\r\n\r\n");
            assert_eq!(parsed(&head).unwrap().login(&mut buf), Some(login), "{head}");
        }
        for bad in [
            "Basic",
            "Basic !!!!",
            "Basic YQ==",
            "Basic YTpi=Yg",
            "Basic a",
            "Bearer YTpi",
            &["Basic ", &"YTpi".repeat(200)].concat(),
        ] {
            let head = ["CONNECT a:1 HTTP/1.1\r\nProxy-Authorization: ", bad, "\r\n\r\n"].concat();
            assert_eq!(parsed(&head).unwrap().login(&mut buf), None, "{bad}");
        }
    }

    fn written(forward: impl FnOnce(&mut dyn FnMut(&[u8]))) -> Vec<u8> {
        let mut sent = Vec::new();
        forward(&mut |part: &[u8]| sent.extend_from_slice(part));
        sent
    }

    #[test]
    fn forwarding() {
        let cases = [
            (
                "GET http://Example.org/a?b=c#d HTTP/1.1\r\nHost: other.example\r\nProxy-Authorization: Basic YTpi\r\n\
                 Proxy-Connection: keep-alive\r\nConnection: x-one, close\r\nX-One: 1\r\nAccept: */*\r\n\r\n",
                "GET /a?b=c HTTP/1.1\r\nHost: Example.org\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            ),
            // An old client gets its own version, or it could not read the answer.
            (
                "GET http://a.example:8080 HTTP/1.0\r\n\r\n",
                "GET / HTTP/1.0\r\nHost: a.example:8080\r\nConnection: close\r\n\r\n",
            ),
            (
                "GET http://[2001:db8::1]?x HTTP/1.1\r\n\r\n",
                "GET /?x HTTP/1.1\r\nHost: [2001:db8::1]\r\nConnection: close\r\n\r\n",
            ),
            (
                "GET http://a.example:/ HTTP/1.1\r\n\r\n",
                "GET / HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n",
            ),
            (
                "OPTIONS http://a.example HTTP/1.1\r\n\r\n",
                "OPTIONS * HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n",
            ),
            (
                "POST HTTP://192.0.2.1:81/up HTTP/1.1\r\nContent-Length: 3\r\n\r\n",
                "POST /up HTTP/1.1\r\nHost: 192.0.2.1:81\r\nContent-Length: 3\r\nConnection: close\r\n\r\n",
            ),
            // All of the Connection headers count, however many names they list. But nobody can hide the
            // length of the body behind one.
            (
                "POST http://a.example/ HTTP/1.1\r\nConnection: a,b,c,d,e,f,g,h,i,j\r\nJ: 1\r\nConnection: K\r\nk: 2\r\n\
                 Connection: Content-Length\r\nContent-Length: 3\r\n\r\n",
                "POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 3\r\nConnection: close\r\n\r\n",
            ),
        ];
        for (head, wanted) in cases {
            let sent = written(|out| parsed(head).unwrap().forward(out));
            assert_eq!(String::from_utf8(sent).unwrap(), wanted);
        }
        let head = b"GET http://a.example/ HTTP/1.1\r\nX-Name: J\xf6rg\r\n\r\n";
        let Ok(Parsed::Done(request, _)) = Request::parse(head) else { panic!("refused") };
        let sent = written(|out| request.forward(out));
        assert!(sent.windows(6).any(|part| part == b"J\xf6rg\r\n"));
    }

    /// Feeds a body in two pieces, cut at every place, and returns how much of it was taken.
    fn rest(body: Body, bytes: &[u8]) -> Result<(usize, bool), Malformed> {
        let whole = {
            let mut rest = Rest::new(body);
            rest.take(bytes).map(|n| (n, rest.is_over()))
        };
        for cut in 0..=bytes.len() {
            let mut rest = Rest::new(body);
            let parts = rest.take(&bytes[..cut]).and_then(|one| {
                let two = if one == cut { rest.take(&bytes[cut..])? } else { 0 };
                Ok((one + two, rest.is_over()))
            });
            assert_eq!(parts, whole, "cut at {cut} of {bytes:?}");
        }
        whole
    }

    #[test]
    fn the_end_of_a_body() {
        assert_eq!(rest(Body::Length(0), b"GET"), Ok((0, true)));
        assert_eq!(rest(Body::Length(3), b"abcGET"), Ok((3, true)));
        assert_eq!(rest(Body::Length(9), b"abc"), Ok((3, false)));
        for (bytes, wanted) in [
            (&b"0\r\n\r\nGET"[..], Ok((5, true))),
            (b"3\r\nabc\r\n0\r\n\r\nGET", Ok((13, true))),
            (b"A\r\n0123456789\r\n00\r\n\r\n", Ok((21, true))),
            (b"3;name=value\r\nabc\r\n0 ;x\r\nTrailer: 1\r\nMore: 2\r\n\r\nGET", Ok((48, true))),
            (b"5\r\nabc", Ok((6, false))),
            (b"", Ok((0, false))),
            (b"\r\n", Err(Malformed::Http)),
            (b"x\r\n", Err(Malformed::Http)),
            (b"-1\r\n", Err(Malformed::Http)),
            (b"3\nabc\r\n0\r\n\r\n", Err(Malformed::Http)),
            (b"3\r\nabcd\r\n", Err(Malformed::Http)),
            (b"3\r\nabc\n0\r\n\r\n", Err(Malformed::Http)),
            (b"3;a\nb\r\nabc", Err(Malformed::Http)),
            (b"1111111111111111\r\n", Err(Malformed::Http)),
            (b"0\r\nTrailer\n\r\n", Err(Malformed::Http)),
        ] {
            assert_eq!(rest(Body::Chunked, bytes), wanted, "{:?}", String::from_utf8_lossy(bytes));
        }
        assert_eq!(Rest::new(Body::Length(7)).at_most(), Some(7));
        assert_eq!(Rest::new(Body::Chunked).at_most(), None);
    }

    #[test]
    fn answers_say_that_the_connection_ends() {
        let forwarded = |head: &str| match Answer::parse(head.as_bytes()) {
            Ok(Parsed::Done(answer, len)) => {
                assert_eq!(len, head.len());
                String::from_utf8(written(|out| answer.forward(out))).unwrap()
            }
            other => panic!("{other:?}"),
        };
        assert_eq!(
            forwarded(
                "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nKeep-Alive: 5\r\nContent-Length: 2\r\n\r\n"
            ),
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n"
        );
        assert_eq!(forwarded("HTTP/1.0 204\r\n\r\n"), "HTTP/1.0 204\r\nConnection: close\r\n\r\n");
        assert_eq!(forwarded("HTTP/1.1 100 Continue\r\n\r\n"), "HTTP/1.1 100 Continue\r\n\r\n");
        for (status, interim) in [(100, true), (101, false), (103, true), (200, false)] {
            let head = ["HTTP/1.1 ", &status.to_string(), " x\r\n\r\n"].concat();
            let Ok(Parsed::Done(answer, _)) = Answer::parse(head.as_bytes()) else { panic!("{head}") };
            assert_eq!((answer.status(), answer.is_interim()), (status, interim));
        }
        for bad in [
            "HTTP/2 200 OK\r\n\r\n",
            "HTTP/1.1 2x0 OK\r\n\r\n",
            "ICY 200 OK\r\n\r\n",
            "HTTP/1.1 200 OK\r\nx\r\n\r\n",
            "HTTP/1.1 200 OK\nConnection: keep-alive\r\n\r\n",
            "HTTP/1.1 200 OK\r\nx: y\nz: 1\r\n\r\n",
        ] {
            assert_eq!(Answer::parse(bad.as_bytes()), Err(Malformed::Http), "{bad:?}");
        }
        for (own, status) in [
            (Own::Established, 200),
            (Own::BadRequest, 400),
            (Own::LoginNeeded, 407),
            (Own::Forbidden, 403),
            (Own::BadGateway, 502),
            (Own::TimedOut, 504),
        ] {
            let bytes = own.encode();
            let Ok(Parsed::Done(answer, len)) = Answer::parse(bytes) else { panic!("{own:?}") };
            assert_eq!((answer.status(), len), (status, bytes.len()));
        }
    }

    #[test]
    fn where_an_answer_ends() {
        let body = |status: &str, headers: &str, to_head| {
            let head = ["HTTP/1.", status, " x\r\n", headers, "\r\n"].concat();
            let Ok(Parsed::Done(answer, _)) = Answer::parse(head.as_bytes()) else { panic!("{head}") };
            answer.body(to_head)
        };
        let nothing = Some(Body::Length(0));
        for (status, headers, wanted) in [
            ("1 200", "Content-Length: 5\r\n", Some(Body::Length(5))),
            ("1 200", "Content-Length: 5\r\ncontent-length: 5\r\n", Some(Body::Length(5))),
            ("1 200", "Transfer-Encoding: Chunked\r\n", Some(Body::Chunked)),
            // With both, the length does not count.
            ("1 200", "Content-Length: 5\r\nTransfer-Encoding: chunked\r\n", Some(Body::Chunked)),
            ("1 200", "", None),
            ("1 200", "Content-Length: 5\r\nContent-Length: 6\r\n", None),
            ("1 200", "Content-Length: -5\r\n", None),
            ("1 200", "Transfer-Encoding: gzip, chunked\r\n", None),
            ("0 200", "Transfer-Encoding: chunked\r\n", None),
            ("1 204", "Content-Length: 5\r\n", nothing),
            ("1 304", "Content-Length: 5\r\n", nothing),
            ("1 100", "", nothing),
            ("1 101", "", None),
        ] {
            assert_eq!(body(status, headers, false), wanted, "{status} {headers}");
            assert_eq!(body(status, headers, true), nothing, "to HEAD");
        }
    }

    #[test]
    fn heads_cannot_be_made_to_cost_much() {
        let head = |line: &str, count: usize| ["HTTP/1.1 200 OK\r\n", &line.repeat(count), "\r\n"].concat();
        let good = |text: &str| matches!(Answer::parse(text.as_bytes()), Ok(Parsed::Done(..)));
        assert!(good(&head("a:\r\n", MOST_LINES)) && !good(&head("a:\r\n", MOST_LINES + 1)));
        assert!(good(&head("Connection: x\r\n", 8)) && !good(&head("Connection: x\r\n", 9)));
        let long = ["Connection: ", &"a,".repeat(600), "\r\n"].concat();
        assert!(!good(&head(&long, 1)));
        // A wrong line is found wherever it is.
        assert!(!good(&[&head("a:\r\n", 200)[..], "x"].concat().replace("\r\n\r\nx", "\r\nwrong\r\n\r\n")));
    }

    #[test]
    fn the_search_for_the_end_can_resume_anywhere() {
        let head = b"GET x\r\n\r\nrest";
        for seen in 0..=head.len() {
            let first = head_end(&head[..seen], 0);
            assert_eq!(first.or_else(|| head_end(head, seen)), Some(9), "{seen}");
        }
    }
}
