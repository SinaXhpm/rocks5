//! `rocks5 serve`: the running server.

use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use rocks5_core::{Balance, Engine, Profile, Route};
use rocks5_net::{ListenOptions, Listener, raise_open_files};
use rocks5_store::{FileStore, Size};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{error, info, warn};

use crate::config::{Config, Format, Level, Log};
use crate::notify;

/// What can be asked of a running server.
#[cfg_attr(not(unix), expect(dead_code))]
#[derive(Debug)]
pub(crate) enum Order {
    /// Read the files again. The answer goes back.
    Reload(tokio::sync::oneshot::Sender<Result<String, String>>),
    /// Finish.
    Stop,
    /// The same, but another process is the server now, so sessions get more time.
    StepBack,
    /// The same, but they get none.
    Now,
}

/// A server that is up.
pub(crate) struct Server {
    path: PathBuf,
    pub(crate) engine: Engine,
    pub(crate) store: FileStore,
    #[cfg_attr(not(unix), expect(dead_code))]
    began: Instant,
    /// Kept open here as well, so that one can be given to another process or get another profile.
    listeners: Mutex<HashMap<SocketAddr, Held>>,
    /// Turns true when it is this server's turn to take clients.
    open: watch::Sender<bool>,
    config: Mutex<Config>,
    /// The settings at the start. Some of them hold until the end.
    first: Config,
    /// The line to the server before this one, which may still have sessions.
    #[cfg(unix)]
    older: Mutex<Option<std::os::unix::net::UnixStream>>,
}

struct Held {
    socket: TcpListener,
    profile: Profile,
    serving: JoinHandle<()>,
}

fn start_log(log: &Log) {
    use tracing_subscriber::filter::LevelFilter;
    let level = match log.level {
        Level::Error => LevelFilter::ERROR,
        Level::Warn => LevelFilter::WARN,
        Level::Info => LevelFilter::INFO,
        Level::Debug => LevelFilter::DEBUG,
    };
    let lines = tracing_subscriber::fmt().with_max_level(level).with_writer(io::stderr).with_target(false);
    // Only the first call in a process counts, and there is only one.
    let _ = match log.format {
        Format::Text => lines.with_ansi(io::IsTerminal::is_terminal(&io::stderr())).try_init(),
        Format::Json => lines.json().flatten_event(true).try_init(),
    };
}

/// How many connections fit into this many open files. Each session needs two, and UDP sessions, name
/// lookups and the kernel pipes of large streams need some more.
fn connections_for(files: u64) -> usize {
    let files = usize::try_from(files).unwrap_or(usize::MAX);
    (files.saturating_sub(64) / 5).saturating_mul(2).max(16)
}

/// Who wants more than this has to ask for it, and needs the memory for it.
const PLENTY: usize = 50_000;

/// Fills in the number of connections, or lowers it to what the system allows.
fn limit_connections(config: &mut Config) {
    let files = raise_open_files().unwrap_or(u64::MAX);
    let most = connections_for(files);
    let wanted = &mut config.settings.connections;
    if *wanted > most {
        warn!("{wanted} connections are too many for {files} open files, using {most}");
    }
    *wanted = if *wanted == 0 { most.min(PLENTY) } else { most.min(*wanted) };
}

pub(crate) fn run(path: &Path, take_over: bool) -> Result<ExitCode, String> {
    let config = Config::read(path)?;
    start_log(&config.log);
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    if config.threads > 0 {
        runtime.worker_threads(config.threads);
    }
    let runtime = runtime.enable_all().build().map_err(|e| format!("cannot start threads: {e}"))?;
    let result = runtime.block_on(serve(path, config, take_over));
    // A name lookup that hangs in the operating system cannot be stopped, and is not worth waiting for.
    runtime.shutdown_timeout(Duration::from_secs(1));
    result
}

async fn serve(path: &Path, config: Config, take_over: bool) -> Result<ExitCode, String> {
    // From the old server: its sockets, and later its end.
    #[cfg(unix)]
    let mut from = match take_over {
        true => Some(crate::control::Handover::ask(&config.control).await?),
        false => None,
    };
    #[cfg(unix)]
    let given = from.as_mut().map(|from| std::mem::take(&mut from.sockets)).unwrap_or_default();
    #[cfg(not(unix))]
    let given = match take_over {
        true => return Err("taking over from a running server does not work on this system".into()),
        false => Vec::<TcpListener>::new(),
    };

    let server = Arc::new(Server::start(path, config, given)?);
    let (orders, inbox) = mpsc::channel(8);
    #[cfg(unix)]
    let control = {
        use crate::control::Control;
        let place = &server.first.control;
        let why = |e| format!("cannot open {}: {e}", place.display());
        let control = Control::prepare(place, take_over).map_err(why)?;
        if let Some(from) = from {
            *server.older.lock().unwrap_or_else(PoisonError::into_inner) = Some(from.finish().await?);
        }
        control.open(server.clone(), orders.clone()).map_err(why)?
    };
    server.open.send_replace(true);
    listen_to_signals(orders);
    notify::ready();
    if take_over && let Err(e) = server.reload_accounts() {
        // Until a moment ago, changes were told to the old server only.
        warn!("cannot read the accounts again: {e}");
    }
    let code = server.obey(inbox).await;
    #[cfg(unix)]
    control.close();
    Ok(code)
}

impl Server {
    fn start(path: &Path, mut config: Config, given: Vec<TcpListener>) -> Result<Self, String> {
        limit_connections(&mut config);
        let users = config.read_users()?;
        for advice in config.advice(&users) {
            warn!("{advice}");
        }
        // These settings do not show a mistake before they are used. It can also be too early for them: a tunnel
        // may come up later than this server.
        if let Err(e) = config.route().udp(false) {
            warn!("connections to the outside do not work with these settings of [out] right now: {e}");
        }
        let store = FileStore::open(&config.users, &config.state)
            .map_err(|e| format!("{}: {e}", config.state.display()))?;
        let mut builder = Engine::builder()
            .settings(config.settings.clone())
            .accounts(store.clone())
            .ledger(store.clone())
            .route(config.route())
            .cache(config.cache.clone());
        if let Some(dns) = &config.dns {
            builder = builder.resolver(dns.clone());
        }
        let engine = builder.build();
        let server = Self {
            path: path.to_owned(),
            engine,
            store,
            began: Instant::now(),
            listeners: Mutex::default(),
            open: watch::Sender::new(false),
            first: config.clone(),
            config: Mutex::new(config),
            #[cfg(unix)]
            older: Mutex::default(),
        };
        server.listen(given)?;
        let config = server.config();
        info!(
            "rocks5 {} serves {} accounts, {} connections at most",
            env!("CARGO_PKG_VERSION"),
            users.list.len(),
            config.settings.connections
        );
        Ok(server)
    }

    pub(crate) fn config(&self) -> Config {
        self.config.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Opens, keeps and closes listeners until they are those of the settings. Takes sockets from `given`
    /// where they fit.
    fn listen(&self, given: Vec<TcpListener>) -> Result<(), String> {
        let Config { listen: wanted, out, .. } = self.config();
        let options = ListenOptions { tcp: out.tcp, ..Default::default() };
        let mut listeners = self.listeners.lock().unwrap_or_else(PoisonError::into_inner);
        let mut given: HashMap<_, _> =
            given.into_iter().filter_map(|s| Some((s.local_addr().ok()?, s))).collect();
        // Open all new ones first. If one fails, nothing has changed.
        let mut new = Vec::new();
        for place in &wanted {
            let socket = match (listeners.get(&place.address), given.remove(&place.address)) {
                (Some(held), _) if held.profile == place.profile => continue,
                (Some(held), _) => held.socket.try_clone(),
                (None, Some(socket)) => Ok(socket),
                (None, None) => open(place.address, &options),
            };
            let socket = socket.map_err(|e| format!("cannot listen on {}: {e}", place.address))?;
            let listener = socket.try_clone().and_then(|s| Listener::from_std(s, &options));
            let listener = listener.map_err(|e| format!("cannot listen on {}: {e}", place.address))?;
            new.push((*place, socket, listener));
        }
        for (place, socket, listener) in new {
            let (engine, mut open) = (self.engine.clone(), self.open.subscribe());
            let serving = tokio::spawn(async move {
                if open.wait_for(|open| *open).await.is_ok() {
                    engine.serve(listener, place.profile).await;
                }
            });
            let held = Held { socket, profile: place.profile, serving };
            if let Some(old) = listeners.insert(place.address, held) {
                old.serving.abort();
            }
            let login = if place.profile.login { "" } else { ", without a login" };
            info!("listening on {}{login}", place.address);
        }
        listeners.retain(|address, held| {
            let keep = wanted.iter().any(|place| place.address == *address);
            if !keep {
                held.serving.abort();
                info!("no longer listening on {address}");
            }
            keep
        });
        Ok(())
    }

    /// Copies of the listening sockets, for another process.
    #[cfg(unix)]
    pub(crate) fn sockets(&self) -> Vec<TcpListener> {
        let listeners = self.listeners.lock().unwrap_or_else(PoisonError::into_inner);
        listeners.values().filter_map(|held| held.socket.try_clone().ok()).collect()
    }

    /// Reads only the accounts again.
    #[cfg_attr(not(unix), expect(dead_code))]
    pub(crate) fn reload_accounts(&self) -> Result<String, String> {
        let count = self.store.reload().map_err(|e| format!("{}: {e}", self.config().users.display()))?;
        info!("read {count} accounts");
        Ok(format!("{count} accounts"))
    }

    /// Reads the settings and the accounts again. A mistake in either changes nothing.
    fn reload(&self) -> Result<String, String> {
        let mut new = Config::read(&self.path)?;
        limit_connections(&mut new);
        let users = new.read_users()?;
        let mut answer = format!("{} accounts", users.list.len());
        for advice in new.advice(&users) {
            answer += &format!("\nnote: {advice}");
        }
        let first = &self.first;
        let fixed = [
            ("state", first.state != new.state, "a restart"),
            ("control", first.control != new.control, "a restart"),
            ("threads", first.threads != new.threads, "`rocks5 upgrade`"),
            (
                "log.level and log.format",
                (first.log.level, first.log.format) != (new.log.level, new.log.format),
                "`rocks5 upgrade`",
            ),
            (
                "[dns]",
                format!("{:?}{:?}", first.dns, first.cache) != format!("{:?}{:?}", new.dns, new.cache),
                "`rocks5 upgrade`",
            ),
            (
                "[out] or limits.stalled",
                (&first.out, first.prefer) != (&new.out, new.prefer),
                "`rocks5 upgrade`",
            ),
        ];
        for (name, _, when) in fixed.iter().filter(|(_, changed, _)| *changed) {
            answer += &format!("\nnote: a change of {name} takes effect after {when}");
        }
        let place = new.users.clone();
        let old = std::mem::replace(&mut *self.config.lock().unwrap_or_else(PoisonError::into_inner), new);
        if let Err(e) = self.listen(Vec::new()) {
            *self.config.lock().unwrap_or_else(PoisonError::into_inner) = old;
            return Err(e);
        }
        self.engine.set_settings(self.config().settings);
        self.store.use_accounts(place, &users);
        Ok(answer)
    }

    async fn obey(&self, mut inbox: mpsc::Receiver<Order>) -> ExitCode {
        while let Some(order) = inbox.recv().await {
            match order {
                Order::Reload(answer) => {
                    notify::reloading();
                    let result = self.reload();
                    match &result {
                        Ok(text) => info!("reloaded: {}", text.replace('\n', "; ")),
                        Err(why) => error!("not reloaded, the old settings stay: {why}"),
                    }
                    notify::ready();
                    let _ = answer.send(result);
                }
                last => return self.finish(last, inbox).await,
            }
        }
        ExitCode::SUCCESS
    }

    /// Lets sessions finish, and ends those that take too long.
    async fn finish(&self, mut order: Order, mut inbox: mpsc::Receiver<Order>) -> ExitCode {
        // The new server has all the clients now, and speaks for both of us.
        let replaced = matches!(order, Order::StepBack);
        if !replaced {
            notify::stopping();
        }
        // The engine's own loops end by themselves; these copies would keep the ports open.
        self.listeners.lock().unwrap_or_else(PoisonError::into_inner).clear();
        loop {
            let Config { stop, upgrade, .. } = self.config();
            let (grace, word) = match order {
                Order::StepBack => (upgrade, ""),
                Order::Stop => (stop, "stop\n"),
                _ => (Duration::ZERO, "now\n"),
            };
            self.tell_older(word);
            info!("stopping within {grace:?}, {} connections open", self.engine.open());
            tokio::select! {
                () = self.engine.close(grace) => {
                    info!("stopped");
                    return ExitCode::SUCCESS;
                }
                sooner = sooner(&mut inbox, &order, replaced) => order = sooner,
            }
        }
    }

    /// Passes an order on to the server before this one.
    fn tell_older(&self, word: &str) {
        #[cfg(unix)]
        if let Some(older) = &*self.older.lock().unwrap_or_else(PoisonError::into_inner) {
            // If it is gone already, all the better.
            let _ = io::Write::write_all(&mut &*older, word.as_bytes());
        }
        #[cfg(not(unix))]
        let _ = word;
    }

    /// What `rocks5 status` shows.
    #[cfg_attr(not(unix), expect(dead_code))]
    pub(crate) fn status(&self) -> String {
        let up = self.began.elapsed().as_secs();
        let mut out = format!(
            "rocks5 {}, process {}, up {}d {:02}:{:02}:{:02}\n{} connections open, {} at most\n",
            env!("CARGO_PKG_VERSION"),
            std::process::id(),
            up / 86_400,
            up / 3600 % 24,
            up / 60 % 60,
            up % 60,
            self.engine.open(),
            self.engine.settings().connections
        );
        let mut accounts = self.engine.accounts_in_use();
        accounts.retain(|account| account.sessions() > 0);
        accounts.sort_by_key(|account| std::cmp::Reverse(account.sessions()));
        if !accounts.is_empty() {
            out += &format!(
                "\n{:24} {:>8} {:>12} {:>12} {:>12}\n",
                "account", "sessions", "sent", "received", "left"
            );
        }
        for account in accounts {
            let total = self.store.total(account.name());
            let left = match account.balance() {
                Balance::Endless => "no limit".into(),
                Balance::Left(left) => Size(left).to_string(),
            };
            let (up, down) = (Size(total.up).to_string(), Size(total.down).to_string());
            out +=
                &format!("{:24} {:>8} {up:>12} {down:>12} {left:>12}\n", account.name(), account.sessions());
        }
        out += "\nsince the start:\n";
        for (name, count) in self.engine.stats().all() {
            if count > 0 {
                out += &format!("  {name:16} {count}\n");
            }
        }
        out
    }
}

/// The next order that gives sessions less time than the present one.
async fn sooner(inbox: &mut mpsc::Receiver<Order>, now: &Order, replaced: bool) -> Order {
    while let Some(order) = inbox.recv().await {
        match (now, order) {
            (Order::StepBack, Order::Stop) => return Order::Stop,
            (Order::StepBack | Order::Stop, Order::Now) => return Order::Now,
            // Told twice: now. But a server that was replaced hears everything twice, from the new one and from
            // the system.
            (Order::Stop, Order::Stop) if !replaced => return Order::Now,
            _ => {}
        }
    }
    std::future::pending().await
}

fn open(address: SocketAddr, options: &ListenOptions) -> io::Result<TcpListener> {
    let listener = Listener::bind(address, options)?;
    listener.into_std()
}

/// Turns signals into orders.
fn listen_to_signals(orders: mpsc::Sender<Order>) {
    #[cfg(unix)]
    tokio::spawn(async move {
        use tokio::signal::unix::{SignalKind, signal};
        let (Ok(mut hang_up), Ok(mut terminate), Ok(mut interrupt)) =
            (signal(SignalKind::hangup()), signal(SignalKind::terminate()), signal(SignalKind::interrupt()))
        else {
            return error!("cannot listen to signals");
        };
        loop {
            let order = tokio::select! {
                _ = hang_up.recv() => Order::Reload(tokio::sync::oneshot::channel().0),
                _ = terminate.recv() => Order::Stop,
                _ = interrupt.recv() => Order::Stop,
            };
            if orders.send(order).await.is_err() {
                return;
            }
        }
    });
    #[cfg(not(unix))]
    tokio::spawn(async move {
        while tokio::signal::ctrl_c().await.is_ok() && orders.send(Order::Stop).await.is_ok() {}
    });
}
