//! The control socket: how `rocks5 status` and the other commands talk to a running server, and how a new
//! version takes over its listening sockets without losing a connection.
//!
//! Only the server's own user (and root) can open it. A client sends one line. The answer starts with `ok`,
//! `error` or `moved`, then comes text until the end.
//!
//! A takeover goes like this. The new server asks for the sockets, reads its files and says `ready`. The old one
//! answers `go` and takes no new clients from then on. Without that word the new one quits, and without `ready`
//! the old one carries on, so there is always exactly one. The line between them stays open: when the new server
//! is told to stop, the old one has to hear of it too.

use std::io::{self, BufRead, BufReader, IoSlice, IoSliceMut, Read, Write};
use std::mem::MaybeUninit;
use std::net::TcpListener;
use std::os::fd::AsFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex, TryLockError};
use std::time::{Duration, Instant};

use rustix::io::{FdFlags, fcntl_setfd};
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer, SendAncillaryMessage,
    SendFlags, recvmsg, sendmsg,
};
use rustix::process::{Pid, test_kill_process};
use tokio::sync::{mpsc, oneshot};
use tokio::task::spawn_blocking;
use tracing::{error, info};

use crate::Unanswered;
use crate::serve::{Order, Server};

/// How long either side waits for the other.
const PATIENCE: Duration = Duration::from_secs(15);
/// How long a new version may take to start.
const START: Duration = Duration::from_secs(60);
/// The most listening sockets that can be handed over. The kernel passes 253 at a time.
pub(crate) const MOST: usize = 250;

/// The socket, ready but not yet where others look for it.
pub(crate) struct Control {
    path: PathBuf,
    /// Where it is until then.
    new: PathBuf,
    listener: UnixListener,
}

/// The socket in its place.
pub(crate) struct OpenControl {
    path: PathBuf,
    /// The file's number, to tell it from that of a server that came later.
    number: u64,
}

impl Control {
    /// `instead` says whether this server may take the place of another one.
    pub(crate) fn prepare(path: &Path, instead: bool) -> io::Result<Self> {
        if !instead && UnixStream::connect(path).is_ok() {
            return Err(io::Error::new(io::ErrorKind::AddrInUse, "another server answers there"));
        }
        // A name of its own: when several new servers start at once, none may take another's file away. The one
        // that takes over renames its file to `path`, which would otherwise lead to a server that has given up.
        let new = path.with_extension(format!("new-{}", std::process::id()));
        // One that a crash has left behind.
        let _ = std::fs::remove_file(&new);
        let listener = UnixListener::bind(&new)?;
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o600))?;
        Ok(Self { path: path.to_owned(), new, listener })
    }

    /// Starts to listen. In one step, `path` leads here instead of to the old server.
    pub(crate) fn open(self, server: Arc<Server>, orders: mpsc::Sender<Order>) -> io::Result<OpenControl> {
        let (path, listener) = (self.path.clone(), self.listener.try_clone()?);
        if std::fs::symlink_metadata(&path).is_ok_and(|found| !found.file_type().is_socket()) {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, "something else is there"));
        }
        std::fs::rename(&self.new, &path)?;
        let number = std::fs::symlink_metadata(&path)?.ino();
        let runtime = tokio::runtime::Handle::current();
        let (replaced, handing_over) = (AtomicBool::new(false), Mutex::new(()));
        let desk = Arc::new(Desk { server, orders, replaced, handing_over, runtime });
        // Rarely used, and simpler with plain threads.
        std::thread::Builder::new().name("control".into()).spawn(move || {
            for stream in listener.incoming() {
                let desk = desk.clone();
                let served = stream.and_then(|stream| {
                    let serve = move || {
                        if let Err(e) = desk.serve(&stream) {
                            info!("control connection: {e}");
                        }
                    };
                    std::thread::Builder::new().name("control".into()).spawn(serve).map(drop)
                });
                if let Err(e) = served {
                    error!("control connection: {e}");
                    // Out of open files, for example. Trying again at once would not help.
                    std::thread::sleep(Duration::from_millis(200));
                }
            }
        })?;
        Ok(OpenControl { path, number })
    }
}

impl Drop for Control {
    fn drop(&mut self) {
        // It is not there any more if the socket was opened.
        let _ = std::fs::remove_file(&self.new);
    }
}

impl OpenControl {
    pub(crate) fn close(&self) {
        if std::fs::symlink_metadata(&self.path).is_ok_and(|found| found.ino() == self.number) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

struct Desk {
    server: Arc<Server>,
    orders: mpsc::Sender<Order>,
    /// Another server has taken over.
    replaced: AtomicBool,
    /// Locked during a takeover. There can be only one at a time.
    handing_over: Mutex<()>,
    runtime: tokio::runtime::Handle,
}

impl Desk {
    fn serve(&self, mut stream: &UnixStream) -> io::Result<()> {
        stream.set_read_timeout(Some(PATIENCE))?;
        stream.set_write_timeout(Some(PATIENCE))?;
        let mut line = String::new();
        BufReader::new(Read::take(stream, 1024)).read_line(&mut line)?;
        // A name can end with a space.
        let line = line.trim_end_matches('\n');
        let (word, rest) = line.split_once(' ').unwrap_or((line, ""));
        if self.replaced.load(SeqCst) {
            return stream.write_all(b"moved\n");
        }
        let answer = match word {
            "status" => Ok(self.server.status()),
            "pid" => Ok(std::process::id().to_string()),
            "accounts" => {
                let answer = self.server.reload_accounts();
                // Who was banned does not have to wait for it.
                self.runtime.block_on(self.server.engine.refresh());
                answer
            }
            "reload" => {
                let (tell, told) = oneshot::channel();
                let sent = self.orders.blocking_send(Order::Reload(tell));
                sent.ok()
                    .and_then(|()| told.blocking_recv().ok())
                    .unwrap_or(Err("the server is stopping".into()))
            }
            "stop" => {
                let _ = self.orders.blocking_send(Order::Stop);
                Ok(format!("stopping, {} connections open", self.server.engine.open()))
            }
            "reset" => {
                // What was used until now has to be in the total first, or it would count again afterwards.
                let report = self.runtime.block_on(self.server.engine.report());
                let reset = report.and_then(|()| self.server.store.reset(rest));
                self.runtime.block_on(self.server.engine.refresh());
                reset.map(|()| "counting from zero".into()).map_err(|e| e.to_string())
            }
            "upgrade" => start_next(),
            "takeover" => return self.hand_over(stream),
            _ => Err(format!("unknown command {word:?}")),
        };
        match answer {
            Ok(text) => write!(stream, "ok\n{text}"),
            Err(text) => write!(stream, "error\n{text}"),
        }
    }

    /// Gives the listening sockets to a new server and steps back once it is up.
    fn hand_over(&self, mut stream: &UnixStream) -> io::Result<()> {
        let only = match self.handing_over.try_lock() {
            Err(TryLockError::WouldBlock) => {
                return stream.write_all(b"error\nanother server is taking over right now");
            }
            Err(TryLockError::Poisoned(lock)) => lock.into_inner(),
            Ok(lock) => lock,
        };
        if self.replaced.load(SeqCst) {
            return stream.write_all(b"error\nanother server has taken over already");
        }
        info!("another server takes over");
        let sockets = self.server.sockets();
        let fds: Vec<_> = sockets.iter().map(AsFd::as_fd).collect();
        // From now on, only the new one writes the totals.
        self.server.store.retire();
        let done = (|| {
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MOST))];
            let mut message = SendAncillaryBuffer::new(&mut space);
            if !message.push(SendAncillaryMessage::ScmRights(&fds)) {
                return Err(io::Error::other("too many listening sockets"));
            }
            sendmsg(stream, &[IoSlice::new(b"ok\n")], &mut message, SendFlags::empty())?;
            stream.set_read_timeout(Some(START))?;
            expect(stream, "ready\n")?;
            stream.write_all(b"go\n")
        })();
        if let Err(e) = done {
            error!("the new server did not come up, carrying on: {e}");
            self.reclaim();
            return Err(e);
        }
        self.replaced.store(true, SeqCst);
        drop(only);
        // The line stays open for long, but these must not: an open copy keeps a port alive, with nobody behind it.
        drop(fds);
        drop(sockets);
        info!("the new server is up; this one finishes its sessions");
        let _ = self.orders.blocking_send(Order::StepBack);
        stream.set_read_timeout(None)?;
        for line in BufReader::new(stream).lines() {
            let order = match line?.as_str() {
                "stop" => Order::Stop,
                "now" => Order::Now,
                _ => break,
            };
            let _ = self.orders.blocking_send(order);
        }
        Ok(())
    }

    /// Takes the totals back, as soon as the other process is gone.
    fn reclaim(&self) {
        let begin = Instant::now();
        while let Err(e) = self.server.store.reclaim() {
            if begin.elapsed() > START {
                // Everything is still counted in this process's log. The next server puts it together.
                return error!("cannot take the totals back: {e}");
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }
}

/// Reads one line, which has to be this one.
fn expect(stream: &UnixStream, wanted: &str) -> io::Result<()> {
    let mut answer = String::new();
    BufReader::new(Read::take(stream, 64)).read_line(&mut answer)?;
    if answer == wanted { Ok(()) } else { Err(io::ErrorKind::UnexpectedEof.into()) }
}

/// Starts the program that is on disk now, which then takes over. Returns the number of its process.
fn start_next() -> Result<String, String> {
    let program = crate::program();
    let mut args: Vec<_> = std::env::args_os().skip(1).collect();
    if !args.iter().any(|arg| arg == "--take-over") {
        args.push("--take-over".into());
    }
    let mut child = Command::new(&program)
        .args(args)
        .stdin(Stdio::null())
        .spawn()
        .map_err(|e| format!("cannot start {}: {e}", program.display()))?;
    let pid = child.id();
    std::thread::spawn(move || child.wait());
    Ok(pid.to_string())
}

/// The new server's side of a takeover.
pub(crate) struct Handover {
    pub(crate) sockets: Vec<TcpListener>,
    stream: UnixStream,
}

impl Handover {
    /// Asks the running server for its sockets.
    pub(crate) async fn ask(path: &Path) -> Result<Self, String> {
        let path = path.to_owned();
        let asked = spawn_blocking(move || {
            Self::ask_now(&path).map_err(|e| format!("cannot take over by {}: {e}", path.display()))
        });
        asked.await.map_err(|e| e.to_string())?
    }

    fn ask_now(path: &Path) -> io::Result<Self> {
        let mut stream = UnixStream::connect(path)?;
        stream.set_read_timeout(Some(PATIENCE))?;
        stream.write_all(b"takeover\n")?;
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MOST))];
        let mut message = RecvAncillaryBuffer::new(&mut space);
        let mut text = [0; 256];
        let got = recvmsg(&stream, &mut [IoSliceMut::new(&mut text)], &mut message, RecvFlags::empty())?;
        if text[..got.bytes] != *b"ok\n" {
            let why = String::from_utf8_lossy(&text[..got.bytes]).replace('\n', ": ");
            return Err(io::Error::other(format!("the running server refused ({why})")));
        }
        let mut sockets = Vec::new();
        for part in message.drain() {
            if let RecvAncillaryMessage::ScmRights(fds) = part {
                for fd in fds {
                    // Programs we start must not get them.
                    fcntl_setfd(&fd, FdFlags::CLOEXEC)?;
                    sockets.push(TcpListener::from(fd));
                }
            }
        }
        Ok(Self { sockets, stream })
    }

    /// Tells the old server that it can go, and waits until it agrees. Returns the line to it.
    pub(crate) async fn finish(self) -> Result<UnixStream, String> {
        let agreed = spawn_blocking(move || {
            (&self.stream).write_all(b"ready\n")?;
            expect(&self.stream, "go\n").map(|()| self.stream)
        });
        let agreed = agreed.await.map_err(|e| e.to_string())?;
        agreed.map_err(|e| format!("the old server has given up waiting for this one: {e}"))
    }
}

/// Sends one line to a running server and returns its answer.
pub(crate) fn ask(path: &Path, line: &str) -> Result<String, Unanswered> {
    let begin = Instant::now();
    loop {
        match ask_once(path, line)?.split_once('\n') {
            Some(("ok", text)) => return Ok(text.to_owned()),
            // It has handed over this very moment. The next one answers there any time now.
            Some(("moved", _)) if begin.elapsed() < Duration::from_secs(5) => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Some(("error", text)) => return Err(Unanswered::Refused(text.to_owned())),
            _ => return Err(Unanswered::Refused("the server hung up".into())),
        }
    }
}

fn ask_once(path: &Path, line: &str) -> Result<String, Unanswered> {
    let why = |e: io::Error| match e.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
            Unanswered::NoServer(format!("no server is running (nobody answers at {})", path.display()))
        }
        _ => Unanswered::Refused(format!("{}: {e}", path.display())),
    };
    let mut stream = UnixStream::connect(path).map_err(why)?;
    stream.set_read_timeout(Some(PATIENCE)).map_err(why)?;
    stream.write_all(format!("{line}\n").as_bytes()).map_err(why)?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer).map_err(why)?;
    Ok(answer)
}

/// Starts a new server in place of the running one, and waits until it has taken over.
pub(crate) fn upgrade(path: &Path) -> Result<String, String> {
    let pid = ask(path, "upgrade").map_err(|e| e.to_string())?;
    let process = pid.parse().ok().and_then(Pid::from_raw).ok_or("the server's answer makes no sense")?;
    let begin = Instant::now();
    while begin.elapsed() < START + PATIENCE {
        std::thread::sleep(Duration::from_millis(50));
        if ask(path, "pid").is_ok_and(|answer| answer == pid) {
            return Ok(format!("process {pid} has taken over; the old one finishes its sessions"));
        }
        if test_kill_process(process) == Err(rustix::io::Errno::SRCH) {
            return Err("the new server has ended, and the old one carries on. The log says why".into());
        }
    }
    Err(format!("process {pid} is still not up. The log may say why"))
}
