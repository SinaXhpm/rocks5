//! One client connection, from its first byte to its last.

use std::fmt;
use std::future::poll_fn;
use std::net::{IpAddr, SocketAddr};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Poll, ready};
use std::time::{Duration, SystemTime};

use rocks5_net::{Ended, RelayOptions, Stream, Why, close_gently, cut_off, relay, with_buffer};
use rocks5_proto::socks5::{Choice, Command, Greeting, LoginResult, Method, Reply, Status};
use rocks5_proto::{Host, Malformed, Name, Parsed, Target, http, socks4, socks5};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio::sync::Notify;
use tokio::time::{Instant, sleep, timeout};

use crate::account::{Denied, Seat};
use crate::engine::{Engine, Profile, Settings};
use crate::forward::OneRequest;
use crate::lobby::Waiting;
use crate::route::{Destination, Failure, Reached, connect_within};
use crate::rules::{Answer, Question};

/// The language a client speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    /// SOCKS version 5.
    Socks5,
    /// SOCKS version 4 or 4a.
    Socks4,
    /// An HTTP proxy request.
    Http,
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Socks5 => "socks5",
            Self::Socks4 => "socks4",
            Self::Http => "http",
        })
    }
}

/// How a session ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum End {
    /// The client hung up before it had asked for anything.
    Gone,
    /// The client took too long to ask.
    Slow,
    /// What the client sent makes no sense.
    Garbage,
    /// The client had not said what it wants when the server needed the room for a newer one.
    Crowded,
    /// The login or the account was refused.
    Denied(Denied),
    /// The request could not be served.
    Failed(Failure),
    /// Data was relayed until this happened.
    Relayed(Why),
}

/// What is known about a session when it is over.
#[derive(Debug, Clone)]
pub struct Session {
    /// The client's address.
    pub client: SocketAddr,
    /// The protocol, if the client got far enough to show it.
    pub protocol: Option<Protocol>,
    /// The account.
    pub account: Option<Arc<str>>,
    /// The command.
    pub command: Option<Command>,
    /// The target, `host:port`. Only there if the settings ask for targets.
    pub target: Option<String>,
    /// Bytes from the client.
    pub up: u64,
    /// Bytes to the client.
    pub down: u64,
    /// How long it lasted.
    pub time: Duration,
    /// How it ended.
    pub end: End,
}

/// A name and a password, as a client sent them.
#[derive(Clone, Copy)]
pub struct Credentials<'a> {
    /// The name. Any bytes, can be empty.
    pub user: &'a [u8],
    /// The password. Any bytes, can be empty. SOCKS4 clients have none.
    pub password: &'a [u8],
    /// Where the client connects from.
    pub client: SocketAddr,
    /// How it speaks.
    pub protocol: Protocol,
}

impl fmt::Debug for Credentials<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials").field("client", &self.client).finish_non_exhaustive()
    }
}

/// The host a client asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Goal {
    Ip(IpAddr),
    Name(Box<str>),
}

impl Goal {
    fn new(target: Target<'_>) -> (Self, u16) {
        let goal = match target.normalised().host {
            Host::Name(name) => Self::Name(name.as_str().into()),
            host => host.ip().map_or_else(|| Self::Name("".into()), Self::Ip),
        };
        (goal, target.port)
    }

    fn host(&self) -> Option<Host<'_>> {
        match self {
            Self::Ip(ip) => Some((*ip).into()),
            Self::Name(name) => Name::new(name).ok().map(Host::Name),
        }
    }
}

/// How to answer this client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Dialect {
    Socks5,
    Socks4,
    Tunnel,
    /// The target's own answer is the answer.
    Forward,
}

/// Speaks to the client. Answers to a client that does not wait for them are sent together.
pub(crate) struct Voice {
    dialect: Dialect,
    unsaid: Vec<u8>,
    limit: Duration,
}

impl Voice {
    /// Says it now, after everything that was put off.
    async fn say<C: Stream>(&mut self, client: &mut C, bytes: &[u8]) -> Result<(), End> {
        if self.unsaid.is_empty() {
            return say(client, bytes, self.limit).await;
        }
        self.unsaid.extend_from_slice(bytes);
        self.catch_up(client).await
    }

    /// Says it before the client is listened to again, or together with the next answer.
    fn say_later(&mut self, bytes: &[u8]) {
        self.unsaid.extend_from_slice(bytes);
    }

    async fn catch_up<C: Stream>(&mut self, client: &mut C) -> Result<(), End> {
        let unsaid = std::mem::take(&mut self.unsaid);
        if unsaid.is_empty() { Ok(()) } else { say(client, &unsaid, self.limit).await }
    }

    /// Says that it worked.
    pub(crate) async fn accept<C: Stream>(
        &mut self,
        client: &mut C,
        bound: Option<SocketAddr>,
    ) -> Result<(), End> {
        let bound = bound.map(|addr| Target::from(addr).normalised());
        match self.dialect {
            Dialect::Socks5 => {
                let reply = Reply { status: Status::Succeeded, bound: bound.unwrap_or(Target::NOWHERE) };
                self.say(client, &reply.encode()).await
            }
            Dialect::Socks4 => {
                let mut reply = socks4::Reply::new(socks4::Reply::GRANTED);
                if let Some(SocketAddr::V4(addr)) = bound.and_then(Target::socket_addr) {
                    reply.bound = addr;
                }
                self.say(client, &reply.encode()).await
            }
            Dialect::Tunnel => self.say(client, http::Own::Established.encode()).await,
            Dialect::Forward => Ok(()),
        }
    }

    /// Says why it did not, and ends the conversation.
    pub(crate) async fn refuse<C: Stream>(&mut self, client: &mut C, why: Failure) -> End {
        let said = match self.dialect {
            Dialect::Socks5 => self.say(client, &Reply::new(why.status()).encode()).await,
            Dialect::Socks4 => self.say(client, &socks4::Reply::new(socks4::Reply::REJECTED).encode()).await,
            Dialect::Tunnel | Dialect::Forward => {
                let answer = match why {
                    Failure::NotAllowed => http::Own::Forbidden,
                    Failure::TimedOut => http::Own::TimedOut,
                    _ => http::Own::BadGateway,
                };
                self.say(client, answer.encode()).await
            }
        };
        if said.is_ok() {
            close_gently(client, FAREWELL).await;
        }
        End::Failed(why)
    }

    /// Says that this is no HTTP, and ends the conversation.
    async fn refuse_garbage<C: Stream>(&mut self, client: &mut C) -> End {
        if self.say(client, http::Own::BadRequest.encode()).await.is_ok() {
            close_gently(client, FAREWELL).await;
        }
        End::Garbage
    }
}

async fn say<C: Stream>(client: &mut C, bytes: &[u8], limit: Duration) -> Result<(), End> {
    let said = async {
        client.write_all(bytes).await?;
        // Some streams collect before they send.
        client.flush().await
    };
    match timeout(limit, said).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(End::Gone),
        Err(_) => Err(End::Slow),
    }
}

/// How long a refused client may take to read why.
const FAREWELL: Duration = Duration::from_secs(2);
/// The longest request head over HTTP. Browsers send cookies along.
const LONGEST_HEAD: usize = 32 * 1024;
/// How much is taken from a client that talks on while it waits for its connection.
const LONGEST_EARLY: usize = 16 * 1024;
/// How long the last bytes may take to a client whose session is stopped.
const LAST_BYTES: Duration = Duration::from_secs(1);

/// Completes when the server needs the room for someone else. Who does not have to wait never gets here, and so
/// never takes a place.
async fn sent_away(engine: &Engine, place: &mut Option<Waiting>) {
    place.get_or_insert_with(|| engine.wait_in_lobby()).sent_away().await;
}

/// Completes when the client has hung up. It does not read, so it stops watching when the client says something.
///
/// `waits` says that the client has said all it has to say. Then it may have finished sending, and wait for its
/// answer.
async fn hung_up<C: Stream>(client: &C, waits: bool) {
    // A look, not a readiness flag: on Windows the flag can be left over from the last read, and a reset shows
    // only as the end of what comes in.
    if let Some(tcp) = client.as_tcp() {
        match tcp.peek(&mut [0; 1]).await {
            Err(_) => return,
            Ok(0) if !waits => return,
            // More to read, or a half-close of a client that still waits for its answer.
            _ => {}
        }
    }
    std::future::pending().await
}

/// What the client has sent and nobody has looked at yet.
struct Inbox<'a> {
    engine: &'a Engine,
    bytes: Vec<u8>,
    at: usize,
    limit: Duration,
}

/// Turns a parser's answer into "this long" or "not yet".
fn size<T>(parsed: Result<Parsed<T>, Malformed>) -> Result<Option<usize>, Malformed> {
    Ok(match parsed? {
        Parsed::Done(_, size) => Some(size),
        Parsed::Need(_) => None,
    })
}

impl Inbox<'_> {
    /// Waits for a whole message. `check` says how long it is, once it is there. Returns it, and whether there is
    /// more behind it.
    ///
    /// The time limit is for the message, not for each byte, so sending slowly does not extend it.
    async fn whole<C: Stream>(
        &mut self,
        client: &mut C,
        voice: &mut Voice,
        check: impl FnMut(&[u8]) -> Result<Option<usize>, Malformed>,
    ) -> Result<(&[u8], bool), Broken> {
        let whole = timeout(self.limit, self.collect(client, voice, check)).await;
        let len = whole.unwrap_or(Err(Broken::End(End::Slow)))?;
        let message = self.bytes.get(self.at..self.at + len).unwrap_or_default();
        self.at += len;
        Ok((message, self.at < self.bytes.len()))
    }

    async fn collect<C: Stream>(
        &mut self,
        client: &mut C,
        voice: &mut Voice,
        mut check: impl FnMut(&[u8]) -> Result<Option<usize>, Malformed>,
    ) -> Result<usize, Broken> {
        // Only who keeps us waiting can be sent away, not who waits for us.
        let mut place = None;
        loop {
            if let Some(len) = check(&self.bytes[self.at..]).map_err(Broken::Malformed)? {
                return Ok(len);
            }
            if self.bytes.len() - self.at >= LONGEST_HEAD {
                return Err(Broken::Malformed(Malformed::TooLong));
            }
            // Now it is the client's turn, so it has to know everything we have to say.
            voice.catch_up(client).await.map_err(Broken::End)?;
            self.bytes.reserve(256);
            let got = tokio::select! {
                biased;
                got = client.read_buf(&mut self.bytes) => got,
                () = sent_away(self.engine, &mut place) => return Err(Broken::End(End::Crowded)),
            };
            if !matches!(got, Ok(1..)) {
                return Err(Broken::End(End::Gone));
            }
        }
    }

    /// What came behind the last message.
    fn rest(mut self) -> Vec<u8> {
        if self.at == self.bytes.len() {
            return Vec::new();
        }
        self.bytes.drain(..self.at);
        self.bytes
    }
}

enum Broken {
    End(End),
    Malformed(Malformed),
}

impl From<Broken> for End {
    fn from(broken: Broken) -> Self {
        match broken {
            Broken::End(end) => end,
            Broken::Malformed(_) => Self::Garbage,
        }
    }
}

/// Waits for a message and reads it.
macro_rules! receive {
    ($inbox:expr, $client:expr, $voice:expr, $parse:path) => {
        match $inbox.whole($client, $voice, |bytes| size($parse(bytes))).await {
            Ok((bytes, more)) => match $parse(bytes) {
                Ok(Parsed::Done(message, _)) => Ok((message, more)),
                _ => Err(Broken::End(End::Garbage)),
            },
            Err(broken) => Err(broken),
        }
    };
}

/// What the target gets before the relay starts: data the client sent without waiting for our answer.
#[derive(Default)]
struct Early {
    bytes: Vec<u8>,
    request: Option<Plain>,
}

/// A plain HTTP request, which is not all the client may have to say.
struct Plain {
    /// What is missing of it.
    rest: http::Rest,
    /// Its method is `HEAD`.
    to_head: bool,
}

impl Early {
    /// Takes what the client has sent. Of a plain HTTP request, only what belongs to it.
    fn add(&mut self, sent: &[u8]) -> Result<(), Malformed> {
        let mine = self.request.as_mut().map_or(Ok(sent.len()), |plain| plain.rest.take(sent))?;
        self.bytes.extend_from_slice(&sent[..mine]);
        Ok(())
    }

    /// Listens to the client while it waits for us, until it hangs up.
    async fn listen<C: Stream>(&mut self, client: &mut C) -> End {
        poll_fn(|cx| {
            // More can wait until the relay reads it.
            while self.bytes.len() < LONGEST_EARLY {
                let end = with_buffer(|shared| {
                    let mut buf = ReadBuf::new(&mut shared[..4096]);
                    let got = ready!(Pin::new(&mut *client).poll_read(cx, &mut buf));
                    Poll::Ready(match got {
                        Ok(()) if !buf.filled().is_empty() => {
                            self.add(buf.filled()).err().map(|_| End::Garbage)
                        }
                        // It has sent everything it has to say, and now waits for the answer. The relay will
                        // find the end again.
                        Ok(()) if !self.bytes.is_empty() => return Poll::Pending,
                        _ => Some(End::Gone),
                    })
                });
                if let Some(end) = ready!(end) {
                    return Poll::Ready(end);
                }
            }
            Poll::Pending
        })
        .await
    }
}

/// A client that is logged in and has said what it wants.
struct Opened {
    seat: Seat,
    voice: Voice,
    command: Command,
    goal: Goal,
    port: u16,
    early: Early,
}

/// What a session does once everything about it is settled.
enum Ready {
    /// Both connections stand.
    Relay { seat: Seat, target: Box<dyn Stream>, early: Early },
    /// UDP or BIND.
    Other(Opened),
}

/// What a session needs to know about itself.
#[derive(Clone, Copy)]
pub(crate) struct Context<'a> {
    pub(crate) engine: &'a Engine,
    pub(crate) set: &'a Settings,
    pub(crate) peer: SocketAddr,
}

impl Engine {
    /// Serves one client on any kind of stream, to the end.
    ///
    /// `peer` is the client's address. UDP packets are accepted from there only.
    pub async fn handle<C: Stream>(&self, client: C, peer: SocketAddr, profile: &Profile) -> Session {
        let _alive = self.count_in();
        self.converse(client, peer, profile).await
    }

    /// Serves a client that is counted already.
    pub(crate) async fn converse<C: Stream>(
        &self,
        mut client: C,
        peer: SocketAddr,
        profile: &Profile,
    ) -> Session {
        let set = self.settings();
        let begin = Instant::now();
        let mut session = Session {
            client: peer,
            protocol: None,
            account: None,
            command: None,
            target: None,
            up: 0,
            down: 0,
            time: Duration::ZERO,
            end: End::Gone,
        };
        let cx = Context { engine: self, set: &set, peer };
        // Boxed, so that the memory for getting here is free again when the long part begins.
        let ready = Box::pin(cx.prepare(&mut client, profile, &mut session)).await;
        let ended = match ready {
            Ok(Ready::Relay { seat, target, early: Early { bytes, request: None } }) => {
                Ok(cx.relay(&mut client, target, &seat, bytes).await)
            }
            Ok(Ready::Relay { seat, target, early: Early { bytes, request: Some(plain) } }) => {
                Ok(Box::pin(cx.relay_request(&mut client, target, &seat, bytes, plain)).await)
            }
            // Version 4 uses the same number for nothing.
            Ok(Ready::Other(opened))
                if opened.command == Command::UdpAssociate && opened.voice.dialect == Dialect::Socks5 =>
            {
                Box::pin(cx.associate(&mut client, opened)).await
            }
            Ok(Ready::Other(opened)) => Box::pin(cx.bind(&mut client, opened)).await,
            Err(end) => Err(end),
        };
        session.end = match ended {
            Ok(Ended { up, down, why, .. }) => {
                (session.up, session.down) = (up, down);
                End::Relayed(why)
            }
            Err(end) => end,
        };
        session.time = begin.elapsed();
        self.finished(&set, &session);
        session
    }
}

impl<'a> Context<'a> {
    /// Everything until the session does what the client wants.
    async fn prepare<C: Stream>(
        self,
        client: &mut C,
        profile: &Profile,
        session: &mut Session,
    ) -> Result<Ready, End> {
        let opened = self.open(client, profile, session).await?;
        session.account = Some(opened.seat.name().clone());
        session.command = Some(opened.command);
        if self.set.targets
            && let Some(host) = opened.goal.host()
        {
            session.target = Some(Target::new(host, opened.port).to_string());
        }
        match opened.command {
            Command::Connect => self.connect(client, opened).await,
            _ => Ok(Ready::Other(opened)),
        }
    }

    async fn open<C: Stream>(
        self,
        client: &mut C,
        profile: &Profile,
        session: &mut Session,
    ) -> Result<Opened, End> {
        let limit = self.set.handshake;
        let mut inbox = Inbox { engine: self.engine, bytes: Vec::with_capacity(1024), at: 0, limit };
        let mut voice = Voice { dialect: Dialect::Socks5, unsaid: Vec::new(), limit };
        inbox.whole(client, &mut voice, |bytes| Ok((!bytes.is_empty()).then_some(0))).await?;
        let allowed = profile.protocols;
        match inbox.bytes.first() {
            Some(&socks5::VERSION) if allowed.socks5 => {
                session.protocol = Some(Protocol::Socks5);
                self.open_socks5(client, profile, inbox, voice).await
            }
            Some(&socks4::VERSION) if allowed.socks4 => {
                session.protocol = Some(Protocol::Socks4);
                self.open_socks4(client, profile, inbox, voice).await
            }
            Some(b'A'..=b'Z') if allowed.http => {
                session.protocol = Some(Protocol::Http);
                self.open_http(client, profile, inbox, voice).await
            }
            _ => Err(End::Garbage),
        }
    }

    async fn open_socks5<C: Stream>(
        self,
        client: &mut C,
        profile: &Profile,
        mut inbox: Inbox<'a>,
        mut voice: Voice,
    ) -> Result<Opened, End> {
        let (greeting, _) = receive!(inbox, client, &mut voice, Greeting::parse)?;
        // Some clients offer a password only. Where none is needed, any will do.
        let method = [Method::NONE, Method::PASSWORD]
            .into_iter()
            .find(|method| greeting.offers(*method) && !(profile.login && *method == Method::NONE))
            .unwrap_or(Method::NO_MATCH);
        voice.say_later(&Choice(method).encode());
        if method == Method::NO_MATCH {
            voice.catch_up(client).await?;
            close_gently(client, FAREWELL).await;
            return Err(End::Denied(Denied::BadLogin));
        }
        let seat = if method == Method::PASSWORD {
            let (login, more) = receive!(inbox, client, &mut voice, socks5::Login::parse)?;
            let admitted = if profile.login {
                self.admit(client, more, Protocol::Socks5, login).await
            } else {
                self.engine.admit_anyone(self.set)
            };
            match &admitted {
                Ok(_) => voice.say_later(&LoginResult::WELCOME.encode()),
                Err(why) => {
                    // "Wrong password" would be a lie if the accounts just cannot be reached.
                    if *why != Denied::Unavailable {
                        voice.say_later(&LoginResult::REFUSED.encode());
                    }
                    voice.catch_up(client).await?;
                    close_gently(client, FAREWELL).await;
                }
            }
            admitted
        } else {
            self.engine.admit_anyone(self.set)
        };
        let seat = seat.map_err(End::Denied)?;
        let request = match receive!(inbox, client, &mut voice, socks5::Request::parse) {
            Ok((request, _)) => request,
            Err(broken) => {
                if let Broken::Malformed(why) = &broken {
                    let status = match why {
                        Malformed::AddressType(_) => Status::AddressTypeNotSupported,
                        _ => Status::GeneralFailure,
                    };
                    voice.say(client, &Reply::new(status).encode()).await?;
                    close_gently(client, FAREWELL).await;
                }
                return Err(broken.into());
            }
        };
        let (goal, port) = Goal::new(request.target);
        let command = request.command;
        let early = Early { bytes: inbox.rest(), request: None };
        Ok(Opened { seat, voice, command, goal, port, early })
    }

    async fn open_socks4<C: Stream>(
        self,
        client: &mut C,
        profile: &Profile,
        mut inbox: Inbox<'a>,
        mut voice: Voice,
    ) -> Result<Opened, End> {
        voice.dialect = Dialect::Socks4;
        let (request, _) = receive!(inbox, client, &mut voice, socks4::Request::parse)?;
        let admitted = if profile.login {
            // This version has no password. Accounts that use a secret name still work.
            let login = socks5::Login { user: request.user, password: b"" };
            self.admit(client, true, Protocol::Socks4, login).await
        } else {
            self.engine.admit_anyone(self.set)
        };
        let seat = match admitted {
            Ok(seat) => seat,
            Err(why) => {
                voice.refuse(client, Failure::NotAllowed).await;
                return Err(End::Denied(why));
            }
        };
        let (goal, port) = Goal::new(request.target);
        let command = request.command;
        let early = Early { bytes: inbox.rest(), request: None };
        Ok(Opened { seat, voice, command, goal, port, early })
    }

    async fn open_http<C: Stream>(
        self,
        client: &mut C,
        profile: &Profile,
        mut inbox: Inbox<'a>,
        mut voice: Voice,
    ) -> Result<Opened, End> {
        let mut checked = 0;
        let whole = inbox
            .whole(client, &mut voice, |bytes| {
                let end = http::head_end(bytes, checked);
                checked = bytes.len();
                Ok(end)
            })
            .await;
        let head = match whole {
            Ok((head, _)) => http::Request::parse(head).map_err(Broken::Malformed),
            Err(broken) => Err(broken),
        };
        let request = match head {
            Ok(Parsed::Done(request, _)) => request,
            Ok(Parsed::Need(_)) => return Err(End::Garbage),
            Err(Broken::Malformed(_)) => return Err(voice.refuse_garbage(client).await),
            Err(Broken::End(end)) => return Err(end),
        };
        let admitted = if profile.login {
            let mut buf = [0; http::MAX_LOGIN];
            match request.login(&mut buf) {
                Some(login) => self.admit(client, true, Protocol::Http, login).await,
                None => Err(Denied::BadLogin),
            }
        } else {
            self.engine.admit_anyone(self.set)
        };
        let seat = match admitted {
            Ok(seat) => seat,
            Err(why) => {
                let answer =
                    if why == Denied::BadLogin { http::Own::LoginNeeded } else { http::Own::Forbidden };
                voice.say(client, answer.encode()).await?;
                close_gently(client, FAREWELL).await;
                return Err(End::Denied(why));
            }
        };
        let (goal, port) = Goal::new(request.target());
        let mut early = Early::default();
        voice.dialect = match request.kind() {
            http::Kind::Connect => Dialect::Tunnel,
            http::Kind::Forward(_) => {
                request.forward(|part| early.bytes.extend_from_slice(part));
                let (rest, to_head) = (http::Rest::new(request.body()), request.method() == "HEAD");
                early.request = Some(Plain { rest, to_head });
                Dialect::Forward
            }
        };
        if early.add(&inbox.rest()).is_err() {
            return Err(voice.refuse_garbage(client).await);
        }
        Ok(Opened { seat, voice, command: Command::Connect, goal, port, early })
    }

    /// Checks a login and takes a seat in its account. `waits` says that the client has said all it has to say.
    async fn admit<C: Stream>(
        self,
        client: &C,
        waits: bool,
        protocol: Protocol,
        login: socks5::Login<'_>,
    ) -> Result<Seat, Denied> {
        let socks5::Login { user, password } = login;
        let credentials = Credentials { user, password, client: self.peer, protocol };
        let (engine, mut place) = (self.engine, None);
        // Who has to wait because of wrong logins makes room when others need it, or when it has gone already.
        let leave = async {
            tokio::select! {
                () = sent_away(engine, &mut place) => {}
                () = hung_up(client, waits) => {}
            }
        };
        let login = engine.login(&credentials);
        let grant = engine.guard().check(&self.set.guard, &credentials, login, leave).await?;
        engine.enter(&grant.name, &grant.policy)
    }

    /// Asks the rules.
    pub(crate) fn judge(
        &self,
        seat: &Seat,
        command: Command,
        name: Option<&str>,
        ip: Option<IpAddr>,
        port: u16,
    ) -> Answer {
        self.ask(seat, command, port, |question| {
            self.set.rules.judge(question, name, ip, &self.engine.own_addresses())
        })
    }

    fn ask<T>(&self, seat: &Seat, command: Command, port: u16, ask: impl FnOnce(&Question<'_>) -> T) -> T {
        let policy = seat.policy();
        ask(&Question { user: seat.name(), groups: &policy.groups, command, port, now: SystemTime::now() })
    }

    async fn connect<C: Stream>(self, client: &mut C, opened: Opened) -> Result<Ready, End> {
        let Opened { seat, mut voice, goal, port, mut early, .. } = opened;
        let reached = tokio::select! {
            biased;
            reached = self.reach(&seat, &goal, port) => reached,
            () = seat.until_stopped() => Err(Failure::NotAllowed),
            end = early.listen(client) => return Err(match end {
                End::Garbage => voice.refuse_garbage(client).await,
                other => other,
            }),
        };
        let Reached { stream: target, local } = match reached {
            Ok(reached) => reached,
            Err(failure) => {
                // Saying goodbye can take a moment. Another session of this account can have the place already.
                drop(seat);
                return Err(voice.refuse(client, failure).await);
            }
        };
        // Asking the system for the address costs a call, so do it only if someone wants to know.
        let bound = match self.set.reveal_address {
            true => local.or_else(|| target.as_tcp()?.local_addr().ok()),
            false => None,
        };
        voice.accept(client, bound).await?;
        Ok(Ready::Relay { seat, target, early })
    }

    /// Carries data until the session is over, and ends both connections.
    async fn relay<C: Stream>(
        &self,
        client: &mut C,
        mut target: Box<dyn Stream>,
        seat: &Seat,
        early: Vec<u8>,
    ) -> Ended {
        let ended = self.carry(client, &mut target, seat, early, pin!(seat.until_stopped())).await;
        Self::hang_up(client, target, &ended).await;
        ended
    }

    /// The same for a plain HTTP request. The session is over with the answer.
    async fn relay_request<C: Stream>(
        &self,
        client: &mut C,
        mut target: Box<dyn Stream>,
        seat: &Seat,
        early: Vec<u8>,
        plain: Plain,
    ) -> Ended {
        let done = Notify::new();
        let mut one = OneRequest::new(client, plain.rest, plain.to_head, &done);
        let stop = pin!(async {
            tokio::select! {
                () = seat.until_stopped() => {}
                () = done.notified() => {}
            }
        });
        let mut ended = self.carry(&mut one, &mut target, seat, early, stop).await;
        if one.is_complete() {
            ended = Ended { up_done: true, down_done: true, why: Why::Finished, ..ended };
        }
        let client = one.into_client(LAST_BYTES).await;
        Self::hang_up(client, target, &ended).await;
        if ended.why == Why::Finished {
            // It may have sent another request, which nobody has read. That must not cost it the answer.
            close_gently(client, FAREWELL).await;
        }
        ended
    }

    /// Not an `async fn`, because that would keep its arguments twice, for as long as the session lasts.
    fn carry<'s, C: Stream, S: Future<Output = ()>>(
        &self,
        client: &'s mut C,
        target: &'s mut Box<dyn Stream>,
        seat: &'s Seat,
        early: Vec<u8>,
        stop: Pin<&'s mut S>,
    ) -> impl Future<Output = Ended> + 's {
        let options = RelayOptions {
            early,
            idle: self.set.idle,
            half_closed: self.set.half_closed,
            splice: self.set.splice,
        };
        relay(client, target, &***seat, options, stop)
    }

    /// Ends both connections. Who has got only a part of something must not take it for complete, so its
    /// connection ends with an error.
    async fn hang_up<C: Stream>(client: &mut C, target: Box<dyn Stream>, ended: &Ended) {
        if !ended.up_done {
            cut_off(&target);
        }
        drop(target);
        match ended.why {
            // Many servers end like this after their last word, which should still arrive. The price is that a
            // download which really broke off looks like one that has ended.
            Why::Target(_) => close_gently(client, FAREWELL).await,
            // The system still delivers the rest to a slow client, as long as nobody cuts it off.
            _ if ended.down_done => {}
            Why::Stopped => {
                // What was paid for may still arrive.
                sleep(LAST_BYTES).await;
                cut_off(client);
            }
            _ => cut_off(client),
        }
    }

    /// Looks a name up, when it is this account's turn.
    async fn find(&self, seat: &Seat, name: &str) -> Result<Arc<[IpAddr]>, Failure> {
        let found = async {
            let _turn = seat.lookups().acquire().await;
            self.engine.lookup(name).await.map_err(|_| Failure::NoSuchName)
        };
        timeout(self.set.connect, found).await.unwrap_or(Err(Failure::TimedOut))
    }

    async fn reach(&self, seat: &Seat, goal: &Goal, port: u16) -> Result<Reached, Failure> {
        let (route, limit) = (self.engine.route(), self.set.connect);
        let host = goal.host().ok_or(Failure::NoSuchName)?;
        let to = |addresses| Destination { host, port, addresses, account: seat.name() };
        let found;
        let (name, addresses) = match goal {
            Goal::Ip(ip) => (None, std::slice::from_ref(ip)),
            Goal::Name(name) if route.takes_names() => {
                let rules = &self.set.rules;
                if !self.ask(seat, Command::Connect, port, |question| rules.allows_name(question, name)) {
                    return Err(Failure::NotAllowed);
                }
                return connect_within(route, to(&[]), limit).await;
            }
            Goal::Name(name) => {
                if self.judge(seat, Command::Connect, Some(name), None, port) == Answer::Deny {
                    return Err(Failure::NotAllowed);
                }
                found = self.find(seat, name).await?;
                (Some(&**name), &*found)
            }
        };
        let is_allowed =
            |ip: &IpAddr| self.judge(seat, Command::Connect, name, Some(*ip), port) == Answer::Allow;
        // Nearly always all addresses are fine, so copy them only if one is not.
        if addresses.iter().all(is_allowed) {
            return connect_within(route, to(addresses), limit).await;
        }
        let allowed: Vec<IpAddr> = addresses.iter().copied().filter(is_allowed).collect();
        if allowed.is_empty() {
            return Err(Failure::NotAllowed);
        }
        connect_within(route, to(&allowed), limit).await
    }
}

/// The address the client connected to, if the stream can tell.
pub(crate) fn local_address<C: Stream>(client: &C) -> Option<SocketAddr> {
    client.as_tcp().and_then(|tcp| tcp.local_addr().ok())
}

/// The same address with no port yet. The socket it comes from may take both families, but one made for this
/// client alone should take the client's own only.
pub(crate) fn without_port(mut addr: SocketAddr) -> SocketAddr {
    if let IpAddr::V4(ip) = addr.ip().to_canonical() {
        addr = SocketAddr::new(ip.into(), 0);
    }
    // An IPv6 address keeps its zone.
    addr.set_port(0);
    addr
}

mod bind {
    //! BIND: the client waits for one connection from outside, as active FTP needs it.

    use rocks5_net::{ListenOptions, Listener};

    use super::{
        Answer, Arc, Command, Context, End, Ended, Failure, Goal, IpAddr, Opened, SocketAddr, Stream,
        local_address, timeout, without_port,
    };

    impl Context<'_> {
        pub(super) async fn bind<C: Stream>(self, client: &mut C, opened: Opened) -> Result<Ended, End> {
            let Opened { seat, mut voice, command, goal, port, mut early } = opened;
            let local = match local_address(client) {
                Some(local) if command == Command::Bind && self.set.bind.enabled => local,
                _ => return Err(voice.refuse(client, Failure::NotSupported).await),
            };
            // If it is a name, its partner may come from any of the addresses.
            let expected: Option<Arc<[IpAddr]>> = match goal {
                Goal::Ip(ip) if !ip.is_unspecified() => Some(Arc::from([ip])),
                Goal::Ip(_) => None,
                Goal::Name(name) => match self.find(&seat, &name).await {
                    Ok(found) => Some(found),
                    Err(failure) => return Err(voice.refuse(client, failure).await),
                },
            };
            let is_allowed =
                |ip: IpAddr| self.judge(&seat, Command::Bind, None, Some(ip), port) == Answer::Allow;
            if expected.as_ref().is_some_and(|all| !all.iter().any(|ip| is_allowed(*ip))) {
                return Err(voice.refuse(client, Failure::NotAllowed).await);
            }
            let listener = Listener::bind(without_port(local), &ListenOptions::default())
                .and_then(|listener| Ok((listener.local_addr()?, listener)));
            let (mut bound, mut listener) = match listener {
                Ok(ready) => ready,
                Err(e) => return Err(voice.refuse(client, e.into()).await),
            };
            bound.set_ip(self.set.bind.advertised(local.ip()));
            voice.accept(client, Some(bound)).await?;

            let partner = async {
                loop {
                    if let Ok((stream, from)) = listener.accept().await {
                        let ip = from.ip().to_canonical();
                        if expected.as_ref().is_none_or(|all| all.contains(&ip)) && is_allowed(ip) {
                            return (stream, from);
                        }
                        // Someone else found the port. The client's partner may still come.
                    }
                }
            };
            let (stream, from): (_, SocketAddr) = tokio::select! {
                biased;
                came = timeout(self.set.bind.wait, partner) => match came {
                    Ok(came) => came,
                    Err(_) => return Err(voice.refuse(client, Failure::TimedOut).await),
                },
                () = seat.until_stopped() => return Err(End::Failed(Failure::NotAllowed)),
                end = early.listen(client) => return Err(end),
            };
            drop(listener);
            voice.accept(client, Some(from)).await?;
            Ok(self.relay(client, Box::new(stream), &seat, early.bytes).await)
        }
    }
}

mod udp {
    //! Glue between a session and its UDP association.

    use super::{Context, End, Ended, Failure, Goal, Opened, Stream, local_address};
    use crate::udp::Association;

    impl Context<'_> {
        pub(super) async fn associate<C: Stream>(self, client: &mut C, opened: Opened) -> Result<Ended, End> {
            let Opened { seat, mut voice, goal, port, .. } = opened;
            // The port is only reliable if the client sees the same address for itself as we do. Behind a
            // NAT it does not know its real port.
            let from_port = match goal {
                Goal::Ip(ip) if ip == self.peer.ip().to_canonical() && port != 0 => Some(port),
                _ => None,
            };
            let local = local_address(client).filter(|_| self.set.udp.enabled);
            let association = match local {
                Some(local) => Association::open(self, &seat, local, from_port),
                None => Err(Failure::NotSupported),
            };
            let (association, address) = match association {
                Ok(ready) => ready,
                Err(failure) => return Err(voice.refuse(client, failure).await),
            };
            voice.accept(client, Some(address)).await?;
            Ok(association.run(client).await)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_session_takes_little_memory() {
        // Most sessions do nothing most of the time, so this is what a server with many of them consists of.
        let engine = Engine::builder().build();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = tokio::net::TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let profile = Profile::default();
        let size = size_of_val(&engine.converse(client, "192.0.2.1:5".parse().unwrap(), &profile));
        assert!(size <= 1200, "{size} bytes");
    }
}
