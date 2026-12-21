//! The data relay: carries bytes both ways between two streams until both sides are done.
//!
//! Three things keep it cheap:
//! * One read buffer per thread instead of two per session. A session holds memory only while its
//!   receiver is slower than its sender, and then little: for a slow one, less is read at a time.
//! * A read that comes back short is taken as "nothing more there", which saves asking again.
//! * On Linux, a stream that keeps the buffer full is handed to the kernel (`splice`), which passes the
//!   data on without copying it.

use std::cell::Cell;
use std::future::{Future, poll_fn};
use std::io;
use std::pin::{Pin, pin};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use socket2::SockRef;
use tokio::io::{AsyncWriteExt, ReadBuf};
use tokio::time::{Instant, Sleep, sleep, timeout};

use crate::Stream;
#[cfg(any(target_os = "linux", target_os = "android"))]
use crate::pipe::Pipe;

/// The size of the shared read buffer: any UDP packet with space for a header in front of it.
pub const BUFFER: usize = 64 * 1024 + 512;
/// How much of it one read of a stream may fill.
const READ: usize = 64 * 1024;
/// The same for a receiver that is slow. What it does not take has to wait in memory, and on average that is half
/// of a read.
const SMALL_READ: usize = 8 * 1024;
/// A receiver that needs this long until it takes more is slow. The system says so when about 128 KB of what it keeps
/// are gone, so this means less than 40 Mbit/s.
const SLOW: Duration = Duration::from_millis(25);
/// It is fast again when it has taken this much without such a pause.
const FAST_AGAIN: u64 = 1024 * 1024;
/// When nothing has moved for this long, the relay looks once by itself. The system tells only once that something
/// has come, and a read ends in front of an "urgent" byte, even if there is more behind it.
const LOOK_AGAIN: Duration = Duration::from_secs(1);
/// How much one direction may move before other sessions get their turn. Without this, a small message had to
/// wait 50 ms next to 40 heavy streams, and now it waits one.
const TURN: u64 = 256 * 1024;
/// The average read from which on a stream is worth a pipe.
#[cfg(any(target_os = "linux", target_os = "android"))]
const BULK: usize = 24 * 1024;
/// The most that is asked to go through a pipe at once.
#[cfg(any(target_os = "linux", target_os = "android"))]
const PIPED: usize = 1024 * 1024;
/// When no pipe is to be had, how many bytes are copied until asking for one again.
#[cfg(any(target_os = "linux", target_os = "android"))]
const WITHOUT_PIPE: u64 = 16 * 1024 * 1024;

thread_local! {
    static SHARED: Cell<Option<Box<[u8]>>> = const { Cell::new(None) };
}

/// Lends out this thread's buffer of [`BUFFER`] bytes. What it holds is left over from others.
///
/// If `work` borrows a buffer itself, as a stream can that runs a relay inside, it gets a new one.
pub fn with_buffer<R>(work: impl FnOnce(&mut [u8]) -> R) -> R {
    let mut buffer = SHARED.take().unwrap_or_else(|| vec![0; BUFFER].into_boxed_slice());
    let result = work(&mut buffer);
    SHARED.set(Some(buffer));
    result
}

/// The direction of data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Way {
    /// From the client to the target.
    Up,
    /// From the target to the client.
    Down,
}

/// What a [`Gate`] says to a request for moving data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Permit {
    /// Move up to this many bytes, at least one. They are set aside for the caller.
    Go(usize),
    /// Too fast: ask again after this time.
    Wait(Duration),
    /// No more data may flow. The session ends.
    Stop,
}

/// Decides how much data may flow, and counts it. Both directions share one gate.
///
/// Every byte of a [`Permit::Go`] comes back exactly once, through [`Gate::moved`] or
/// [`Gate::give_back`], even if the session is dropped halfway.
pub trait Gate {
    /// The relay would like to move up to `want` bytes.
    fn ask(&self, way: Way, want: usize) -> Permit {
        let _ = way;
        Permit::Go(want)
    }

    /// Bytes from a permit that were not used.
    fn give_back(&self, way: Way, bytes: usize) {
        let _ = (way, bytes);
    }

    /// Bytes from a permit that were handed to the receiver.
    fn moved(&self, way: Way, bytes: usize) {
        let _ = (way, bytes);
    }
}

/// A gate that lets everything through.
#[derive(Debug, Clone, Copy, Default)]
pub struct Open;

impl Gate for Open {}

/// Settings of one relay.
#[derive(Debug, Clone)]
pub struct RelayOptions {
    /// Bytes the client has already sent. They go to the target first.
    pub early: Vec<u8>,
    /// End the session when nothing moved for this long in either direction. It can take up to twice as
    /// long until it is noticed.
    pub idle: Option<Duration>,
    /// The same, once one side has finished sending. A client that is gone looks like one that has only
    /// finished sending, so this should be short.
    pub half_closed: Duration,
    /// Allow the kernel's shortcut. There is no reason to switch it off except for comparing.
    pub splice: bool,
}

impl Default for RelayOptions {
    fn default() -> Self {
        Self { early: Vec::new(), idle: None, half_closed: Duration::from_secs(60), splice: true }
    }
}

/// Why a relay ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// Both sides finished.
    Finished,
    /// The connection to the client broke.
    Client(io::ErrorKind),
    /// The connection to the target broke.
    Target(io::ErrorKind),
    /// Nothing moved for too long.
    Idle,
    /// One side finished, and the other stayed silent for too long.
    HalfClosed,
    /// The [`Gate`] closed, or the stop signal came.
    Stopped,
}

/// The result of a relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ended {
    /// Bytes handed to the target.
    pub up: u64,
    /// Bytes handed to the client.
    pub down: u64,
    /// The target got everything the client had to say, and was told that this was all.
    pub up_done: bool,
    /// The same for the client.
    pub down_done: bool,
    /// The reason.
    pub why: Why,
}

/// Carries data both ways until both sides are done, something breaks, or `stop` completes.
///
/// When one side finishes sending, the other is told, and can go on sending. `stop` is pinned by the caller, as in
/// `relay(client, target, gate, options, pin!(stop))`: a session lasts long, and so it is kept only once.
pub fn relay<'a, C, T, G, S>(
    client: &'a mut C,
    target: &'a mut T,
    gate: &'a G,
    options: RelayOptions,
    mut stop: Pin<&'a mut S>,
) -> impl Future<Output = Ended> + 'a
where
    C: Stream + ?Sized,
    T: Stream + ?Sized,
    G: Gate + ?Sized,
    S: Future<Output = ()> + ?Sized,
{
    // Taken apart here, so that the future does not keep the options as well as their parts.
    let RelayOptions { early, idle, half_closed, splice } = options;
    let mut up = Pump::new(Way::Up, gate, early, splice);
    let mut down = Pump::new(Way::Down, gate, Vec::new(), splice);
    let mut watch = Watch::default();
    // What had been moved when the relay last looked by itself.
    let mut looked_at = 0;
    async move {
        let why = poll_fn(|cx| {
            loop {
                if stop.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Why::Stopped);
                }
                if let Poll::Ready(Err(why)) = up.poll(cx, client, target) {
                    return Poll::Ready(why);
                }
                if let Poll::Ready(Err(why)) = down.poll(cx, target, client) {
                    return Poll::Ready(why);
                }
                let (period, why) = match (up.end, down.end) {
                    (Some(up), Some(down)) => return Poll::Ready(up.or(down).unwrap_or(Why::Finished)),
                    (None, None) => (idle, Why::Idle),
                    _ => (Some(half_closed), Why::HalfClosed),
                };
                let moved = up.moved + down.moved;
                if moved == looked_at {
                    return if watch.poll(cx, moved, period) { Poll::Ready(why) } else { Poll::Pending };
                }
                let silence = period.map_or(LOOK_AGAIN, |period| period.min(LOOK_AGAIN));
                if !watch.poll(cx, moved, Some(silence)) {
                    return Poll::Pending;
                }
                (looked_at, up.look, down.look) = (moved, true, true);
            }
        })
        .await;
        let (up_done, down_done) = (up.end == Some(None), down.end == Some(None));
        Ended { up: up.moved, down: down.moved, up_done, down_done, why }
    }
}

/// Ends a connection so that the last bytes sent still arrive.
///
/// Closing a socket while it has unread input makes the system send a reset, and the other side then
/// throws away what it has not read yet, such as an error message. So: say "done", and swallow what still
/// comes, for at most `limit`.
pub async fn close_gently<S: Stream + ?Sized>(stream: &mut S, limit: Duration) {
    let goodbye = async {
        if stream.shutdown().await.is_err() {
            return;
        }
        poll_fn(|cx| {
            with_buffer(|shared| {
                loop {
                    let mut buf = ReadBuf::new(shared);
                    match ready!(Pin::new(&mut *stream).poll_read(cx, &mut buf)) {
                        Ok(()) if !buf.filled().is_empty() => {}
                        _ => return Poll::Ready(()),
                    }
                }
            })
        })
        .await;
    };
    let _ = timeout(limit, goodbye).await;
}

/// Lets everyone else go first: the other tasks, and whoever the network has news for. Then the task is
/// polled again. Waking it directly would put it in front of the news, and make other threads fight for it.
pub fn step_back(cx: &mut Context<'_>) {
    let _ = pin!(tokio::task::yield_now()).poll(cx);
}

/// Prepares a connection to end with an error. When it is dropped, the other side does not take what it has
/// for complete, as it would after a normal end. Use this when a transfer was broken off.
pub fn cut_off<S: Stream + ?Sized>(stream: &S) {
    if let Some(tcp) = stream.as_tcp() {
        let _ = SockRef::from(tcp).set_linger(Some(Duration::ZERO));
    }
}

/// One direction of a relay.
struct Pump<'g, G: Gate + ?Sized> {
    gate: &'g G,
    way: Way,
    splice: bool,
    /// Read, but not yet handed over: `held[sent..]`.
    held: Vec<u8>,
    sent: usize,
    /// Arrived before the relay started.
    early: Vec<u8>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pipe: Option<Pipe>,
    /// Do not ask for a pipe before this many bytes were moved.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    next_pipe: u64,
    /// Ask the system itself whether there is something, and not tokio, which waits to be told.
    look: bool,
    /// Average size of the last reads.
    average: usize,
    /// When the receiver stopped taking more.
    stuck: Option<Instant>,
    /// It counts as slow until this many bytes were moved.
    slow_until: u64,
    pause: Option<Pin<Box<Sleep>>>,
    paused: bool,
    unflushed: bool,
    /// The sender has finished.
    finished: bool,
    /// This direction is over, with the error if one ended it.
    end: Option<Option<Why>>,
    moved: u64,
}

impl<'g, G: Gate + ?Sized> Pump<'g, G> {
    fn new(way: Way, gate: &'g G, early: Vec<u8>, splice: bool) -> Self {
        Self {
            gate,
            way,
            splice,
            held: Vec::new(),
            sent: 0,
            early,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            pipe: None,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            next_pipe: 0,
            look: false,
            average: 0,
            stuck: None,
            slow_until: 0,
            pause: None,
            paused: false,
            unflushed: false,
            finished: false,
            end: None,
            moved: 0,
        }
    }

    /// An error ends the whole relay. The end of one direction, for whatever reason, does not.
    fn poll<A, B>(&mut self, cx: &mut Context<'_>, from: &mut A, to: &mut B) -> Poll<Result<(), Why>>
    where
        A: Stream + ?Sized,
        B: Stream + ?Sized,
    {
        if self.end.is_some() {
            return Poll::Ready(Ok(()));
        }
        // Only between two plain sockets can the kernel move the data.
        let direct = self.splice && from.as_tcp().is_some() && to.as_tcp().is_some();
        let stop_at = self.moved + TURN;
        loop {
            if self.moved >= stop_at {
                step_back(cx);
                return Poll::Pending;
            }
            let delivered = self.poll_deliver(cx, to);
            if delivered.is_pending() {
                self.stuck = self.stuck.or_else(|| Some(Instant::now()));
                return Poll::Pending;
            }
            if self.stuck.take().is_some_and(|since| since.elapsed() >= SLOW) {
                self.slow_until = self.moved + FAST_AGAIN;
            }
            if let Poll::Ready(Err(e)) = delivered {
                // The receiver is gone, but may have sent something before: an HTTP server that refuses an
                // upload answers and hangs up. The other direction still carries that.
                self.give_back_held();
                self.end = Some(Some(self.broken(false, &e)));
                return Poll::Ready(Ok(()));
            }
            if self.finished {
                // An error here means the receiver is gone, which the other direction will notice.
                let _ = ready!(Pin::new(&mut *to).poll_shutdown(cx));
                self.let_go();
                self.end = Some(None);
                return Poll::Ready(Ok(()));
            }
            if self.paused {
                if self.pause.as_mut().is_some_and(|pause| pause.as_mut().poll(cx).is_pending()) {
                    return self.poll_rest(cx, to);
                }
                self.paused = false;
            }
            let look = std::mem::take(&mut self.look);
            // Ask the gate only when there is something to move.
            if self.early.is_empty()
                && !look
                && let Some(tcp) = from.as_tcp()
                && tcp.poll_read_ready(cx).is_pending()
            {
                return self.poll_rest(cx, to);
            }
            match self.gate.ask(self.way, self.want(direct)) {
                Permit::Stop | Permit::Go(0) => return Poll::Ready(Err(Why::Stopped)),
                Permit::Wait(time) => {
                    self.look = look;
                    self.pause_for(time);
                }
                Permit::Go(permit) => match self.poll_take(cx, from, to, permit, look) {
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(self.broken(true, &e))),
                    Poll::Pending => return self.poll_rest(cx, to),
                },
            }
        }
    }

    /// Hands over everything that was read but not delivered.
    fn poll_deliver<B: Stream + ?Sized>(&mut self, cx: &mut Context<'_>, to: &mut B) -> Poll<io::Result<()>> {
        while self.sent < self.held.len() {
            let n = ready!(Pin::new(&mut *to).poll_write(cx, &self.held[self.sent..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sent += n;
            self.count(n);
        }
        self.held.clear();
        self.sent = 0;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Some(pipe) = &mut self.pipe
            && let Some(to) = to.as_tcp()
        {
            while pipe.held() > 0 {
                ready!(to.poll_write_ready(cx))?;
                match to.try_io(tokio::io::Interest::WRITABLE, || pipe.drain(to)) {
                    Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                    Ok(n) => {
                        self.moved += n as u64;
                        self.gate.moved(self.way, n);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Poll::Ready(Err(e)),
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    /// Reads once, and hands over as much as the receiver takes right away. An error is the sender's.
    /// `look` says to do it past tokio.
    fn poll_take<A, B>(
        &mut self,
        cx: &mut Context<'_>,
        from: &mut A,
        to: &mut B,
        permit: usize,
        look: bool,
    ) -> Poll<io::Result<()>>
    where
        A: Stream + ?Sized,
        B: Stream + ?Sized,
    {
        if !self.early.is_empty() {
            let rest = self.early.split_off(permit.min(self.early.len()));
            self.held = std::mem::replace(&mut self.early, rest);
            self.gate.give_back(self.way, permit - self.held.len());
            return Poll::Ready(Ok(()));
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if permit > READ
            && !look
            && let (Some(from), Some(_)) = (from.as_tcp(), to.as_tcp())
        {
            if self.pipe.is_none() {
                self.pipe = Pipe::get();
                if self.pipe.is_none() {
                    self.next_pipe = self.moved + WITHOUT_PIPE;
                }
            }
            if let Some(pipe) = &mut self.pipe {
                let held = &mut self.held;
                let result = from.try_io(tokio::io::Interest::READABLE, || match pipe.fill(from, permit) {
                    Ok(n @ 1..) => Ok(n),
                    Err(e) if e.kind() != io::ErrorKind::WouldBlock => Err(e),
                    // "Nothing there" and "the end" are also what splice says in front of an "urgent" byte, for
                    // ever. An ordinary read goes past it, and knows better.
                    _ => with_buffer(|buffer| {
                        let n = io::Read::read(&mut &*SockRef::from(from), &mut buffer[..READ])?;
                        held.extend_from_slice(&buffer[..n]);
                        Ok(n)
                    }),
                });
                self.gate.give_back(self.way, permit - result.as_ref().map_or(0, |n| *n));
                match result {
                    Ok(n) => self.took(n),
                    // The next round waits for more.
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Poll::Ready(Err(e)),
                }
                return Poll::Ready(Ok(()));
            }
        }
        with_buffer(|shared| {
            let most = permit.min(READ);
            let (result, n) = match from.as_tcp().filter(|_| look) {
                Some(tcp) => match io::Read::read(&mut &*SockRef::from(tcp), &mut shared[..most]) {
                    Ok(n) => (Poll::Ready(Ok(())), n),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        self.gate.give_back(self.way, permit);
                        return Poll::Ready(Ok(()));
                    }
                    Err(e) => (Poll::Ready(Err(e)), 0),
                },
                None => {
                    let mut buf = ReadBuf::new(&mut shared[..most]);
                    (Pin::new(&mut *from).poll_read(cx, &mut buf), buf.filled().len())
                }
            };
            self.gate.give_back(self.way, permit - n);
            ready!(result)?;
            // Go on like this until there is really nothing.
            self.look = look && n > 0;
            self.took(n);
            let mut data = &shared[..n];
            while !data.is_empty() {
                match Pin::new(&mut *to).poll_write(cx, data) {
                    Poll::Ready(Ok(n @ 1..)) => {
                        self.count(n);
                        data = &data[n..];
                    }
                    // An error comes again when the rest is delivered, and is handled there.
                    _ => {
                        self.held.extend_from_slice(data);
                        return Poll::Ready(Ok(()));
                    }
                }
            }
            // The receiver keeps up: no need to hold memory for it.
            if self.held.capacity() > 0 {
                self.held = Vec::new();
            }
            Poll::Ready(Ok(()))
        })
    }

    fn took(&mut self, n: usize) {
        self.average = (self.average * 3 + n) / 4;
        self.finished = n == 0;
    }

    fn count(&mut self, n: usize) {
        self.moved += n as u64;
        self.unflushed = true;
        self.gate.moved(self.way, n);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    const fn in_bulk(&self, direct: bool) -> bool {
        direct
            && self.average >= BULK
            && self.moved >= self.slow_until
            && (self.pipe.is_some() || self.moved >= self.next_pipe)
    }

    const fn want(&self, direct: bool) -> usize {
        if self.moved < self.slow_until {
            return SMALL_READ;
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if self.in_bulk(direct) {
            return PIPED;
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let _ = direct;
        READ
    }

    fn pause_for(&mut self, time: Duration) {
        match &mut self.pause {
            Some(pause) => pause.as_mut().reset(Instant::now() + time),
            None => self.pause = Some(Box::pin(sleep(time))),
        }
        self.paused = true;
    }

    /// Nothing to do for now: everything read was delivered. Hold nothing that others could use, and leave
    /// nothing in a stream that collects before it sends.
    fn poll_rest<B: Stream + ?Sized>(&mut self, cx: &mut Context<'_>, to: &mut B) -> Poll<Result<(), Why>> {
        self.let_go();
        if self.unflushed {
            // An error shows up again at the next write.
            let _ = ready!(Pin::new(to).poll_flush(cx));
            self.unflushed = false;
        }
        Poll::Pending
    }

    /// Frees what is only needed while data is on its way. Everything has been delivered.
    fn let_go(&mut self) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Some(pipe) = self.pipe.take() {
            pipe.put_back();
        }
        if self.held.capacity() > 0 {
            self.held = Vec::new();
        }
    }

    fn give_back_held(&mut self) {
        #[cfg_attr(not(any(target_os = "linux", target_os = "android")), expect(unused_mut))]
        let mut bytes = self.held.len() - self.sent;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Some(pipe) = self.pipe.take() {
            bytes += pipe.held();
            pipe.put_back();
        }
        self.held = Vec::new();
        self.sent = 0;
        if bytes > 0 {
            self.gate.give_back(self.way, bytes);
        }
    }

    fn broken(&self, sender: bool, e: &io::Error) -> Why {
        if sender == (self.way == Way::Up) { Why::Client(e.kind()) } else { Why::Target(e.kind()) }
    }
}

impl<G: Gate + ?Sized> Drop for Pump<'_, G> {
    fn drop(&mut self) {
        self.give_back_held();
    }
}

/// Notices when nothing moves for a whole period, with one timer per period instead of one per packet.
#[derive(Debug, Default)]
pub struct Watch {
    timer: Option<Pin<Box<Sleep>>>,
    period: Duration,
    seen: u64,
}

impl Watch {
    /// Whether a period has passed without `moved` changing. If not, wakes the task when to ask again.
    pub fn poll(&mut self, cx: &mut Context<'_>, moved: u64, period: Option<Duration>) -> bool {
        let Some(period) = period else { return false };
        match &mut self.timer {
            Some(_) if self.period == period => {}
            // The same timer for the next period: a session that goes quiet switches often.
            Some(timer) => {
                timer.as_mut().reset(Instant::now() + period);
                (self.period, self.seen) = (period, moved);
            }
            None => {
                self.timer = Some(Box::pin(sleep(period)));
                (self.period, self.seen) = (period, moved);
            }
        }
        while let Some(timer) = &mut self.timer
            && timer.as_mut().poll(cx).is_ready()
        {
            if self.seen == moved {
                return true;
            }
            self.seen = moved;
            timer.as_mut().reset(Instant::now() + period);
        }
        false
    }
}
