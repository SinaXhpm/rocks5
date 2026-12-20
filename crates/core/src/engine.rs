//! The engine: settings, plug-ins and everything that outlives a single session.

use std::collections::HashSet;
use std::io;
use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, PoisonError, RwLock, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rocks5_net::{Listener, own_addresses};
use rocks5_proto::socks5::Command;
use tokio::sync::{Mutex, Notify, watch};
use tokio::time::{Instant, MissedTickBehavior, interval, sleep, timeout};
use tracing::{debug, info, warn};

use crate::BoxFuture;
use crate::account::{Account, Balance, Denied, Policy, Registry, Seat, Usage};
use crate::guard::{Guard, GuardOptions};
use crate::lobby::{Lobby, Waiting};
use crate::lookup::{Cache, CacheOptions, LookupError, Resolve, SystemResolver};
use crate::route::{Direct, Route};
use crate::rules::Rules;
use crate::session::{Credentials, End, Session};
use crate::stats::{Brake, Stats};

/// What an accepted login leads to.
#[derive(Debug, Clone)]
pub struct Grant {
    /// The account's name. All sessions with the same name share their limits.
    pub name: Arc<str>,
    /// What it may do. Hand out the same `Arc` as long as nothing changes; that saves work.
    pub policy: Arc<Policy>,
}

/// News about an account in use.
#[derive(Debug, Clone)]
pub enum Change {
    /// Other limits.
    Policy(Arc<Policy>),
    /// It may not be used any more. Its sessions end.
    Ended(Denied),
}

/// Checks logins. Implement it to bring your own accounts.
pub trait Accounts: Send + Sync {
    /// Checks a login.
    fn login<'a>(&'a self, login: &'a Credentials<'a>) -> BoxFuture<'a, Result<Grant, Denied>>;

    /// Asked every few seconds for the accounts in use: what has changed? By default nothing ever does.
    ///
    /// A balance in a new policy counts at once, also for open sessions. It has to include every report
    /// the [`Ledger`] has accepted so far.
    fn refresh<'a>(&'a self, names: &'a [Arc<str>]) -> BoxFuture<'a, Vec<(Arc<str>, Change)>> {
        let _ = names;
        Box::pin(std::future::ready(Vec::new()))
    }
}

/// Traffic to be written down.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// Which run of the engine this is from.
    pub run: u64,
    /// The number of this report within the run. They come in order, without gaps.
    pub number: u64,
    /// Traffic since the report before.
    pub usage: Vec<Usage>,
}

/// What accounts have left, by name.
pub type Balances = Vec<(Arc<str>, Balance)>;

/// Writes traffic down. Implement it to bring your own billing.
pub trait Ledger: Send + Sync {
    /// Books a report and returns what is left, at least of accounts that have a limit.
    ///
    /// If it fails or takes too long, the same report comes again with the same numbers. An implementation
    /// must then not count it twice: remember the last number of each run.
    fn book<'a>(&'a self, report: &'a Report) -> BoxFuture<'a, io::Result<Balances>>;
}

/// Told about every session that has ended.
pub trait Observer: Send + Sync {
    /// Called once per session. It must not block.
    fn ended(&self, session: &Session);
}

/// The languages a listener understands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Protocols {
    /// SOCKS5.
    pub socks5: bool,
    /// SOCKS4 and 4a.
    pub socks4: bool,
    /// HTTP proxy requests.
    pub http: bool,
}

/// How a listener treats its clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Profile {
    /// What it understands.
    pub protocols: Protocols,
    /// Whether clients have to log in. Without it, everyone shares one account.
    pub login: bool,
}

impl Default for Profile {
    fn default() -> Self {
        Self { protocols: Protocols { socks5: true, socks4: true, http: true }, login: true }
    }
}

/// Picks the address to tell a client, given the one it connected to.
fn advertised(list: &[IpAddr], local: IpAddr) -> IpAddr {
    let local = local.to_canonical();
    list.iter().copied().find(|ip| ip.is_ipv4() == local.is_ipv4()).unwrap_or(local)
}

/// Settings for UDP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpSettings {
    /// Whether UDP is offered.
    pub enabled: bool,
    /// Ports for clients to send to. `None`: any. Set this if a firewall needs to know them.
    pub ports: Option<RangeInclusive<u16>>,
    /// This server's public addresses, if it is behind a NAT and does not know them.
    pub advertise: Vec<IpAddr>,
    /// End an association without packets after this time, up to twice as long.
    pub idle: Duration,
}

impl UdpSettings {
    pub(crate) fn advertised(&self, local: IpAddr) -> IpAddr {
        advertised(&self.advertise, local)
    }
}

impl Default for UdpSettings {
    fn default() -> Self {
        Self { enabled: true, ports: None, advertise: Vec::new(), idle: Duration::from_secs(300) }
    }
}

/// Settings for BIND.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindSettings {
    /// Whether BIND is offered. Off by default: hardly anyone needs it, and it opens ports.
    pub enabled: bool,
    /// How long to wait for the connection.
    pub wait: Duration,
    /// This server's public addresses, if it is behind a NAT and does not know them.
    pub advertise: Vec<IpAddr>,
}

impl BindSettings {
    pub(crate) fn advertised(&self, local: IpAddr) -> IpAddr {
        advertised(&self.advertise, local)
    }
}

impl Default for BindSettings {
    fn default() -> Self {
        Self { enabled: false, wait: Duration::from_secs(60), advertise: Vec::new() }
    }
}

/// Everything that can be changed while the engine runs. Sessions keep the settings they began with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// Connections at the same time. When there are more, clients that have been silent for a while have to
    /// leave. If there are none, new connections are closed at once.
    pub connections: usize,
    /// How long each message of the handshake may take.
    pub handshake: Duration,
    /// How long connecting to a target may take, and before that, looking its name up.
    pub connect: Duration,
    /// End a session in which nothing moves for this long, up to twice as long.
    pub idle: Option<Duration>,
    /// The same, once one side has finished sending.
    pub half_closed: Duration,
    /// Who may go where.
    pub rules: Rules,
    /// Protection against password guessing.
    pub guard: GuardOptions,
    /// The shared account of clients that do not have to log in.
    pub anonymous: Arc<Policy>,
    /// UDP.
    pub udp: UdpSettings,
    /// BIND.
    pub bind: BindSettings,
    /// Tell clients the address their connection leaves from, as RFC 1928 wants it. Off by default,
    /// because it can be an internal one. No common client looks at it.
    pub reveal_address: bool,
    /// Include targets in [`Session`] and in the log.
    pub targets: bool,
    /// Log a line for every session.
    pub sessions: bool,
    /// Let the kernel move large streams without copying. Linux only.
    pub splice: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            connections: 10_000,
            handshake: Duration::from_secs(10),
            connect: Duration::from_secs(10),
            // RFC 5382: not less than 2 hours and 4 minutes.
            idle: Some(Duration::from_secs(125 * 60)),
            half_closed: Duration::from_secs(60),
            rules: Rules::default(),
            guard: GuardOptions::default(),
            anonymous: Arc::new(Policy::unlimited()),
            udp: UdpSettings::default(),
            bind: BindSettings::default(),
            reveal_address: false,
            targets: false,
            sessions: false,
            splice: true,
        }
    }
}

/// The name of the account that clients without a login share.
pub const ANYONE: &str = "-";
/// How often traffic is reported. Also the most that a crash can lose.
const REPORT: Duration = Duration::from_secs(1);
/// How often accounts in use are refreshed, and this machine's addresses are read again.
const REFRESH: Duration = Duration::from_secs(5);
const ADDRESSES: Duration = Duration::from_secs(60);
/// How long a plug-in may take.
const PATIENCE: Duration = Duration::from_secs(10);

struct Inner {
    settings: RwLock<Arc<Settings>>,
    accounts: Option<Box<dyn Accounts>>,
    ledger: Option<Box<dyn Ledger>>,
    observer: Option<Box<dyn Observer>>,
    route: Box<dyn Route>,
    cache: Arc<Cache>,
    registry: Registry,
    guard: Guard,
    lobby: Lobby,
    stats: Stats,
    own: RwLock<Arc<HashSet<IpAddr>>>,
    anyone: Arc<str>,
    open: AtomicUsize,
    empty: Notify,
    closing: watch::Sender<bool>,
    /// The time to finish is over too.
    over: AtomicBool,
    working: AtomicBool,
    reports: Mutex<Reports>,
    brakes: Brakes,
}

/// One for each kind of message, so that a frequent one cannot hide another.
struct Brakes {
    accept: Brake,
    full: Brake,
    ledger: Brake,
}

impl Default for Brakes {
    fn default() -> Self {
        let brake = || Brake::new(Duration::from_secs(10));
        Self { accept: brake(), full: brake(), ledger: brake() }
    }
}

struct Reports {
    run: u64,
    number: u64,
    unsent: Option<Report>,
}

/// A proxy engine. Clones share everything.
#[derive(Clone)]
pub struct Engine(Arc<Inner>);

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine").field("open", &self.open()).finish_non_exhaustive()
    }
}

/// Puts an [`Engine`] together.
#[derive(Default)]
pub struct Builder {
    settings: Settings,
    accounts: Option<Box<dyn Accounts>>,
    ledger: Option<Box<dyn Ledger>>,
    observer: Option<Box<dyn Observer>>,
    route: Option<Box<dyn Route>>,
    resolver: Option<Box<dyn Resolve>>,
    cache: CacheOptions,
}

impl std::fmt::Debug for Builder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Builder").field("settings", &self.settings).finish_non_exhaustive()
    }
}

impl Builder {
    /// The settings to start with.
    #[must_use]
    pub fn settings(mut self, settings: Settings) -> Self {
        self.settings = settings;
        self
    }

    /// Who may log in. Without it, no login is ever accepted.
    #[must_use]
    pub fn accounts(mut self, accounts: impl Accounts + 'static) -> Self {
        self.accounts = Some(Box::new(accounts));
        self
    }

    /// Where traffic is written down.
    #[must_use]
    pub fn ledger(mut self, ledger: impl Ledger + 'static) -> Self {
        self.ledger = Some(Box::new(ledger));
        self
    }

    /// Who is told about ended sessions.
    #[must_use]
    pub fn observer(mut self, observer: impl Observer + 'static) -> Self {
        self.observer = Some(Box::new(observer));
        self
    }

    /// The way out. Straight to the target by default.
    #[must_use]
    pub fn route(mut self, route: impl Route + 'static) -> Self {
        self.route = Some(Box::new(route));
        self
    }

    /// How names are looked up. By default the operating system does it. Answers are cached either way.
    #[must_use]
    pub fn resolver(mut self, resolver: impl Resolve + 'static) -> Self {
        self.resolver = Some(Box::new(resolver));
        self
    }

    /// Settings of the name cache.
    #[must_use]
    pub const fn cache(mut self, options: CacheOptions) -> Self {
        self.cache = options;
        self
    }

    /// The engine, ready to serve.
    #[must_use]
    pub fn build(self) -> Engine {
        let resolver = self.resolver.unwrap_or_else(|| Box::new(SystemResolver::default()));
        let run = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_micros() as u64;
        Engine(Arc::new(Inner {
            settings: RwLock::new(Arc::new(self.settings)),
            accounts: self.accounts,
            ledger: self.ledger,
            observer: self.observer,
            route: self.route.unwrap_or_else(|| Box::new(Direct::default())),
            cache: Arc::new(Cache::new(resolver, self.cache)),
            registry: Registry::default(),
            guard: Guard::default(),
            lobby: Lobby::default(),
            stats: Stats::default(),
            own: RwLock::new(Arc::new(read_own_addresses().unwrap_or_default())),
            anyone: ANYONE.into(),
            open: AtomicUsize::new(0),
            empty: Notify::new(),
            closing: watch::Sender::new(false),
            over: AtomicBool::new(false),
            working: AtomicBool::new(false),
            reports: Mutex::new(Reports { run, number: 0, unsent: None }),
            brakes: Brakes::default(),
        }))
    }
}

fn read_own_addresses() -> Option<HashSet<IpAddr>> {
    match own_addresses() {
        Ok(list) => Some(list.into_iter().map(|ip| ip.to_canonical()).collect()),
        Err(e) => {
            warn!("cannot read this machine's addresses, so they are not protected: {e}");
            None
        }
    }
}

/// Counts a connection for as long as it lives.
pub(crate) struct Alive(Engine);

impl Drop for Alive {
    fn drop(&mut self) {
        let Engine(engine) = &self.0;
        if engine.open.fetch_sub(1, SeqCst) == 1 {
            engine.empty.notify_waiters();
        }
    }
}

impl Engine {
    /// Starts to put an engine together.
    #[must_use]
    pub fn builder() -> Builder {
        Builder::default()
    }

    /// Accepts connections until [`Engine::close`] is called.
    pub async fn serve(&self, mut listener: Listener, profile: Profile) {
        self.start_work();
        let mut closing = self.0.closing.subscribe();
        loop {
            let accepted = tokio::select! {
                accepted = listener.accept() => accepted,
                _ = closing.wait_for(|closing| *closing) => break,
            };
            match accepted {
                Ok((stream, peer)) => self.take(stream, peer, profile),
                Err(e) => {
                    if let Some(before) = self.0.brakes.accept.pass() {
                        warn!("cannot accept connections, waiting a moment: {e} ({before} more before)");
                    }
                }
            }
        }
        // Serve who was already in the queue, or they would see a reset.
        while let Ok(Ok((stream, peer))) = timeout(Duration::ZERO, listener.accept()).await {
            self.take(stream, peer, profile);
        }
    }

    fn take(&self, stream: tokio::net::TcpStream, peer: std::net::SocketAddr, profile: Profile) {
        self.0.stats.connections.add(1);
        if self.open() >= self.settings().connections && !self.0.lobby.make_room() {
            self.0.stats.full.add(1);
            if let Some(before) = self.0.brakes.full.pass() {
                warn!("full: closing new connections ({before} more before)");
            }
            return;
        }
        // Counted here and not in the task, which may start much later when many come at once.
        let alive = self.count_in();
        tokio::spawn(async move { alive.0.converse(stream, peer, &profile).await });
    }

    /// Shuts down: takes no new connections, gives open sessions up to `grace` to finish, then ends them
    /// and writes down the last traffic.
    pub async fn close(&self, grace: Duration) {
        self.0.closing.send_replace(true);
        let emptied = self.until_empty(grace).await;
        self.0.over.store(true, SeqCst);
        if !emptied {
            for account in self.0.registry.all() {
                account.stop(Denied::Closing);
            }
            // Enough for goodbyes. What hangs in a handshake has no traffic to lose.
            self.until_empty(Duration::from_secs(3)).await;
        }
        for pause in [1, 2, 0] {
            match self.report().await {
                Ok(()) => return,
                Err(e) => warn!("cannot write down the last traffic: {e}"),
            }
            sleep(Duration::from_secs(pause)).await;
        }
    }

    async fn until_empty(&self, limit: Duration) -> bool {
        timeout(limit, async {
            loop {
                let empty = self.0.empty.notified();
                tokio::pin!(empty);
                empty.as_mut().enable();
                if self.open() == 0 {
                    return;
                }
                empty.await;
            }
        })
        .await
        .is_ok()
    }

    /// The settings in force.
    #[must_use]
    pub fn settings(&self) -> Arc<Settings> {
        self.0.settings.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Puts new settings in force for new sessions.
    pub fn set_settings(&self, settings: Settings) {
        *self.0.settings.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(settings);
    }

    /// Counters since the start.
    #[must_use]
    pub fn stats(&self) -> &Stats {
        &self.0.stats
    }

    /// Open connections.
    #[must_use]
    pub fn open(&self) -> usize {
        self.0.open.load(SeqCst)
    }

    /// The accounts in use, in no particular order.
    #[must_use]
    pub fn accounts_in_use(&self) -> Vec<Arc<Account>> {
        self.0.registry.all()
    }

    /// Ends all sessions of an account. It can log in again unless its [`Accounts`] refuse it.
    pub fn end_sessions(&self, name: &str, why: Denied) {
        for account in self.0.registry.all() {
            if **account.name() == *name {
                account.stop(why);
            }
        }
    }

    /// Writes down all traffic until now. This happens by itself every second.
    ///
    /// # Errors
    /// If the [`Ledger`] does not take it. Nothing is lost: the same report is sent again next time.
    pub async fn report(&self) -> io::Result<()> {
        // One at a time, so that reports arrive in order.
        let mut reports = self.0.reports.lock().await;
        if reports.unsent.is_some() {
            // One that failed before. What came since is not in it.
            self.send(&mut reports).await?;
        }
        self.send(&mut reports).await
    }

    async fn send(&self, reports: &mut Reports) -> io::Result<()> {
        if reports.unsent.is_none() {
            let usage = self.0.registry.collect();
            if usage.is_empty() {
                return Ok(());
            }
            reports.number += 1;
            reports.unsent = Some(Report { run: reports.run, number: reports.number, usage });
        }
        let Some(report) = &reports.unsent else { return Ok(()) };
        let balances = match &self.0.ledger {
            Some(ledger) => timeout(PATIENCE, ledger.book(report))
                .await
                .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into())),
            None => Ok(Vec::new()),
        };
        let balances = balances.inspect_err(|_| self.0.stats.report_errors.add(1))?;
        self.0.registry.booked(&report.usage);
        for (name, balance) in balances {
            self.0.registry.correct(&name, balance);
        }
        reports.unsent = None;
        Ok(())
    }

    /// Runs the regular work until the engine is gone.
    pub(crate) fn start_work(&self) {
        if !self.0.working.load(SeqCst) && !self.0.working.swap(true, SeqCst) {
            tokio::spawn(work(Working(Arc::downgrade(&self.0))));
        }
    }

    /// Asks the [`Accounts`] for changes now. This happens by itself every five seconds.
    pub async fn refresh(&self) {
        let Some(accounts) = &self.0.accounts else { return };
        let names: Vec<_> = self
            .accounts_in_use()
            .iter()
            .filter(|account| account.sessions() > 0 && **account.name() != *ANYONE)
            .map(|account| account.name().clone())
            .collect();
        if names.is_empty() {
            return;
        }
        // Not while a report is on its way. A balance has to include all that was booked before it, and nothing
        // that comes after.
        let reports = self.0.reports.lock().await;
        // After a failed report, nobody knows whether it was booked. It comes again, and then the balance is right.
        let certain = reports.unsent.is_none();
        for (name, change) in timeout(PATIENCE, accounts.refresh(&names)).await.unwrap_or_default() {
            let Some(account) = self.0.registry.get(&name) else { continue };
            match change {
                Change::Policy(policy) => {
                    account.set_policy(&policy);
                    if certain {
                        account.set_balance(policy.balance);
                    }
                }
                Change::Ended(why) => account.stop(why),
            }
        }
    }

    pub(crate) fn count_in(&self) -> Alive {
        self.start_work();
        self.0.open.fetch_add(1, SeqCst);
        Alive(self.clone())
    }

    pub(crate) fn wait_in_lobby(&self) -> Waiting {
        self.0.lobby.enter()
    }

    pub(crate) fn guard(&self) -> &Guard {
        &self.0.guard
    }

    pub(crate) fn route(&self) -> &dyn Route {
        &*self.0.route
    }

    pub(crate) fn own_addresses(&self) -> Arc<HashSet<IpAddr>> {
        self.0.own.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    pub(crate) fn lookup(
        &self,
        name: &str,
    ) -> impl Future<Output = Result<Arc<[IpAddr]>, LookupError>> + Send + 'static {
        self.0.cache.lookup(name)
    }

    pub(crate) async fn login(&self, login: &Credentials<'_>) -> Result<Grant, Denied> {
        let Some(accounts) = &self.0.accounts else { return Err(Denied::BadLogin) };
        timeout(PATIENCE, accounts.login(login)).await.unwrap_or(Err(Denied::Unavailable))
    }

    pub(crate) fn enter(&self, name: &Arc<str>, policy: &Arc<Policy>) -> Result<Seat, Denied> {
        if self.0.over.load(SeqCst) {
            // Nobody would write down its traffic any more.
            return Err(Denied::Closing);
        }
        self.0.registry.enter(name, policy)
    }

    pub(crate) fn admit_anyone(&self, set: &Settings) -> Result<Seat, Denied> {
        self.enter(&self.0.anyone, &set.anonymous)
    }

    /// Counts and logs a session that is over.
    pub(crate) fn finished(&self, set: &Settings, session: &Session) {
        let stats = &self.0.stats;
        match session.end {
            End::Gone => stats.gone.add(1),
            End::Slow => stats.slow.add(1),
            End::Garbage => stats.garbage.add(1),
            End::Crowded => stats.crowded.add(1),
            End::Denied(_) => stats.denied.add(1),
            End::Failed(_) => stats.failed.add(1),
            End::Relayed(why) => {
                stats.relayed.add(1);
                stats.bytes_up.add(session.up);
                stats.bytes_down.add(session.down);
                if why == rocks5_net::Why::Stopped {
                    stats.stopped.add(1);
                }
            }
        }
        if set.sessions {
            // No passwords anywhere near here, and targets only if the owner wants them.
            info!(
                client = %session.client.ip(),
                protocol = session.protocol.map(tracing::field::display),
                account = session.account.as_deref(),
                command = session.command.map(name_of),
                target = session.target.as_deref(),
                up = session.up,
                down = session.down,
                seconds = session.time.as_secs_f32(),
                end = ?session.end,
                "session"
            );
        } else {
            debug!(end = ?session.end, "session");
        }
        if let Some(observer) = &self.0.observer {
            observer.ended(session);
        }
    }
}

const fn name_of(command: Command) -> &'static str {
    match command {
        Command::Connect => "connect",
        Command::Bind => "bind",
        Command::UdpAssociate => "udp",
        Command::Other(_) => "other",
    }
}

/// Held by the task with the regular work. If that ends because its runtime does, the next connection starts
/// it again.
struct Working(Weak<Inner>);

impl Drop for Working {
    fn drop(&mut self) {
        if let Some(engine) = self.0.upgrade() {
            engine.working.store(false, SeqCst);
        }
    }
}

async fn work(engine: Working) {
    let mut clock = interval(REPORT);
    clock.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let (mut refreshed, mut looked) = (Instant::now(), Instant::now());
    // By the clock and not by the number of reports: when the ledger hangs, a report takes ten seconds, and a ban
    // must not wait for that too. Half a tick early is better than one late.
    let is_due = |last: &mut Instant, period: Duration| {
        let due = last.elapsed() + REPORT / 2 >= period;
        if due {
            *last = Instant::now();
        }
        due
    };
    loop {
        clock.tick().await;
        let Some(engine) = engine.0.upgrade().map(Engine) else { return };
        let now = SystemTime::now();
        for account in engine.0.registry.all() {
            if account.policy().expires.is_some_and(|end| end <= now) {
                account.stop(Denied::Expired);
            }
        }
        if let Err(e) = engine.report().await
            && let Some(before) = engine.0.brakes.ledger.pass()
        {
            warn!("cannot write down traffic, trying again: {e} ({before} more before)");
        }
        if is_due(&mut refreshed, REFRESH) {
            engine.refresh().await;
        }
        if is_due(&mut looked, ADDRESSES)
            && let Some(own) = read_own_addresses()
        {
            *engine.0.own.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(own);
        }
    }
}
