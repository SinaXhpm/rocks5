//! Accounts while they are in use: limits, live sessions and the traffic count.
//!
//! All sessions of an account share one [`Account`], so a limit holds for all of them together, and a
//! byte that one session uses is gone for the others at once.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU8, AtomicU32, AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use rocks5_net::{Gate, Permit, Way};
use tokio::sync::{Notify, Semaphore};

/// How much traffic an account has left.
///
/// This is no `Option` on purpose: an entry that is missing in a database must not turn into "no limit".
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Balance {
    /// This many bytes.
    Left(u64),
    /// No limit.
    Endless,
}

/// What an account may do. Start from [`Policy::unlimited`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// Groups, for rules.
    pub groups: Vec<Arc<str>>,
    /// Sessions at the same time. `None`: no limit.
    pub sessions: Option<u32>,
    /// Bytes per second from the client. `None`: no limit.
    pub speed_up: Option<u64>,
    /// Bytes per second to the client. `None`: no limit.
    pub speed_down: Option<u64>,
    /// What is left at the moment this policy is handed out.
    ///
    /// While the account is in use, the engine counts down by itself and corrects the count with what the
    /// [`Ledger`](crate::Ledger) reports. So a login has to look up the balance each time; a policy that is
    /// handed out again must not bring back an old one.
    pub balance: Balance,
    /// How many thousandths of a byte one byte from the client takes off the balance.
    ///
    /// The weights an account comes into use with stay until it has no session left.
    pub weight_up: u32,
    /// The same for bytes to the client.
    pub weight_down: u32,
    /// The account works until this time.
    pub expires: Option<SystemTime>,
    /// Any number that stands for the account's login. When a policy with another one comes into force, all
    /// sessions from before end. That cuts off who came in with an old password, or still uses an account that
    /// had the same name.
    pub login: u64,
}

impl Policy {
    /// No limits at all.
    #[must_use]
    pub const fn unlimited() -> Self {
        Self {
            groups: Vec::new(),
            sessions: None,
            speed_up: None,
            speed_down: None,
            balance: Balance::Endless,
            weight_up: 1000,
            weight_down: 1000,
            expires: None,
            login: 0,
        }
    }
}

/// Why an account cannot be used, or its sessions were ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Denied {
    /// Unknown name or wrong password.
    BadLogin,
    /// The account is switched off or gone.
    Disabled,
    /// The end date has passed.
    Expired,
    /// The balance is used up.
    NoBalance,
    /// All allowed sessions are in use.
    TooManySessions,
    /// Too many wrong logins came from this address.
    Guessing,
    /// The accounts cannot be looked up right now.
    Unavailable,
    /// The server is shutting down.
    Closing,
}

impl std::fmt::Display for Denied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::BadLogin => "wrong name or password",
            Self::Disabled => "the account is disabled",
            Self::Expired => "the account has expired",
            Self::NoBalance => "no traffic left",
            Self::TooManySessions => "too many sessions",
            Self::Guessing => "too many wrong logins",
            Self::Unavailable => "accounts are unavailable",
            Self::Closing => "the server is shutting down",
        })
    }
}

impl std::error::Error for Denied {}

/// Balances are counted in thousandths of a byte, so that weights stay exact.
const BYTE: i64 = 1000;
/// What an account without a limit gets at a time, two petabytes. When they are used up, it gets more.
const ENDLESS: i64 = i64::MAX / 4;
/// Name lookups of one account at the same time.
const LOOKUPS: usize = 32;
/// How long a session waits when the rest of the balance is held by another one.
const HELD_ELSEWHERE: Duration = Duration::from_millis(50);

const fn index(way: Way) -> usize {
    match way {
        Way::Up => 0,
        Way::Down => 1,
    }
}

/// An account in use.
///
/// At any time, what was granted is the sum of what is left, held and spent. The totals since the start may
/// run over; only differences between them count, and those are small.
#[derive(Debug)]
pub struct Account {
    name: Arc<str>,
    policy: Mutex<Arc<Policy>>,
    /// The same as in the policy, for those who look often.
    login: AtomicU64,
    sessions: AtomicU32,
    /// Name lookups it may run at the same time. The rest wait, so that one account cannot take all of them.
    lookups: Arc<Semaphore>,
    /// Whether the balance has an end.
    limited: AtomicBool,
    /// The balance, without what is set aside.
    left: AtomicI64,
    /// Set aside for data that is on its way.
    held: AtomicI64,
    /// Everything used so far.
    spent: AtomicI64,
    weights: [AtomicU32; 2],
    pace: [Pace; 2],
    traffic: [AtomicU64; 2],
    /// 0 while in use, otherwise one more than the place in [`REASONS`].
    stopped: AtomicU8,
    stop: Notify,
    books: Mutex<Books>,
}

/// What the ledger knows already.
#[derive(Debug, Default)]
struct Books {
    traffic: [u64; 2],
    spent: i64,
    /// All that was ever put into the balance.
    granted: i64,
}

const REASONS: [Denied; 4] = [Denied::Disabled, Denied::Expired, Denied::NoBalance, Denied::Closing];

impl Account {
    fn new(name: Arc<str>) -> Self {
        Self {
            name,
            policy: Mutex::new(Arc::new(Policy::unlimited())),
            login: AtomicU64::new(0),
            sessions: AtomicU32::new(0),
            lookups: Arc::new(Semaphore::new(LOOKUPS)),
            limited: AtomicBool::new(false),
            left: AtomicI64::new(ENDLESS),
            held: AtomicI64::new(0),
            spent: AtomicI64::new(0),
            weights: [AtomicU32::new(1000), AtomicU32::new(1000)],
            pace: [Pace::default(), Pace::default()],
            traffic: [AtomicU64::new(0), AtomicU64::new(0)],
            stopped: AtomicU8::new(0),
            stop: Notify::new(),
            books: Mutex::new(Books { granted: ENDLESS, ..Default::default() }),
        }
    }

    /// The account's name.
    #[must_use]
    pub const fn name(&self) -> &Arc<str> {
        &self.name
    }

    /// The limits in force.
    #[must_use]
    pub fn policy(&self) -> Arc<Policy> {
        self.policy.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Open sessions.
    #[must_use]
    pub fn sessions(&self) -> u32 {
        self.sessions.load(SeqCst)
    }

    /// Bytes moved since this account came into use: from the client, and to the client.
    #[must_use]
    pub fn traffic(&self) -> [u64; 2] {
        [self.traffic[0].load(SeqCst), self.traffic[1].load(SeqCst)]
    }

    /// What is left.
    #[must_use]
    pub fn balance(&self) -> Balance {
        let books = self.books();
        if !self.limited.load(SeqCst) {
            return Balance::Endless;
        }
        let left = books.granted.wrapping_sub(self.spent.load(SeqCst)) / BYTE;
        Balance::Left(u64::try_from(left).unwrap_or(0))
    }

    pub(crate) const fn lookups(&self) -> &Arc<Semaphore> {
        &self.lookups
    }

    fn books(&self) -> MutexGuard<'_, Books> {
        self.books.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Puts limits in force, except for the balance. Whether the balance became limited or unlimited.
    pub(crate) fn set_policy(&self, policy: &Arc<Policy>) -> bool {
        let mut current = self.policy.lock().unwrap_or_else(PoisonError::into_inner);
        if Arc::ptr_eq(&current, policy) {
            return false;
        }
        self.pace[0].set_speed(policy.speed_up);
        self.pace[1].set_speed(policy.speed_down);
        let changed = (current.balance == Balance::Endless) != (policy.balance == Balance::Endless);
        *current = policy.clone();
        if self.login.swap(policy.login, SeqCst) != policy.login {
            self.stop.notify_waiters();
        }
        changed
    }

    /// Sets the balance to what the ledger says, as of the last booking. What was used since then comes
    /// off by itself: only booked numbers are used here, so traffic at this very moment cannot blur them.
    pub(crate) fn set_balance(&self, balance: Balance) {
        let thousandths = match balance {
            Balance::Endless => ENDLESS,
            Balance::Left(bytes) => {
                i64::try_from(bytes).map_or(ENDLESS, |bytes| bytes.saturating_mul(BYTE).min(ENDLESS))
            }
        };
        let mut books = self.books();
        self.limited.store(balance != Balance::Endless, SeqCst);
        let granted = books.spent.wrapping_add(thousandths);
        self.left.fetch_add(granted.wrapping_sub(books.granted), SeqCst);
        books.granted = granted;
    }

    /// Gives an account without a limit the next two petabytes.
    fn refill(&self) {
        let mut books = self.books();
        // Several sessions may have come here at once.
        if self.left.load(SeqCst) < ENDLESS / 2 {
            books.granted = books.granted.wrapping_add(ENDLESS);
            self.left.fetch_add(ENDLESS, SeqCst);
        }
    }

    /// Ends all sessions and keeps new ones out until the account is admitted again.
    pub(crate) fn stop(&self, why: Denied) {
        let code = REASONS.iter().position(|reason| *reason == why).unwrap_or(0) as u8 + 1;
        if self.stopped.compare_exchange(0, code, SeqCst, SeqCst).is_ok() {
            self.stop.notify_waiters();
        }
    }

    /// Why the account was stopped, if it was.
    #[must_use]
    pub fn stopped(&self) -> Option<Denied> {
        match self.stopped.load(SeqCst) {
            0 => None,
            code => REASONS.get(usize::from(code) - 1).copied(),
        }
    }

    fn cost(&self, way: Way, bytes: usize) -> i64 {
        bytes as i64 * i64::from(self.weights[index(way)].load(SeqCst))
    }

    /// Sets bytes aside: as many of `want` as the balance covers.
    fn set_aside(&self, way: Way, want: usize) -> Result<usize, Permit> {
        // Nothing is ever asked for in pieces this large, but a wrong answer here would be money.
        let want = want.min(1 << 30);
        let weight = i64::from(self.weights[index(way)].load(SeqCst));
        if weight == 0 || want == 0 {
            return Ok(want);
        }
        loop {
            // Announce it before taking it, so that nobody sees an empty balance with nothing held.
            let most = want as i64 * weight;
            self.held.fetch_add(most, SeqCst);
            let before = self.left.load(SeqCst);
            let cost = (before / weight).clamp(0, want as i64) * weight;
            let taken = cost > 0 && self.left.compare_exchange(before, before - cost, SeqCst, SeqCst).is_ok();
            self.held.fetch_sub(if taken { most - cost } else { most }, SeqCst);
            if taken {
                return Ok((cost / weight) as usize);
            }
            if cost == 0 {
                if !self.limited.load(SeqCst) {
                    self.refill();
                    continue;
                }
                // Data on its way in another session may still fail and free its share.
                if self.held.load(SeqCst) > 0 {
                    return Err(Permit::Wait(HELD_ELSEWHERE));
                }
                if self.left.load(SeqCst) < weight {
                    self.stop(Denied::NoBalance);
                    return Err(Permit::Stop);
                }
            }
        }
    }

    /// Asks for a whole packet: it passes or it does not.
    pub(crate) fn admit_packet(&self, way: Way, bytes: usize) -> bool {
        if self.stopped().is_some() || self.pace[index(way)].is_ahead_by(AHEAD_PACKETS) {
            return false;
        }
        match self.set_aside(way, bytes) {
            Ok(granted) if granted == bytes => true,
            Ok(granted) => {
                self.give_back(way, granted);
                false
            }
            Err(_) => false,
        }
    }

    /// What the ledger does not know yet.
    fn unbooked(&self) -> Usage {
        let books = self.books();
        let traffic = self.traffic();
        Usage {
            account: self.name.clone(),
            up: traffic[0] - books.traffic[0],
            down: traffic[1] - books.traffic[1],
            cost: u64::try_from(self.spent.load(SeqCst).wrapping_sub(books.spent)).unwrap_or(0),
        }
    }
}

impl Account {
    /// Counts a packet that went through. For the speed, an empty one counts as well.
    pub(crate) fn moved_packet(&self, way: Way, bytes: usize) {
        self.moved(way, bytes);
        self.pace[index(way)].spend(PACKET_HEAD);
    }
}

impl Gate for Account {
    fn ask(&self, way: Way, want: usize) -> Permit {
        if self.stopped().is_some() {
            return Permit::Stop;
        }
        let pace = &self.pace[index(way)];
        if let Some(time) = pace.wait() {
            return Permit::Wait(time);
        }
        self.set_aside(way, want.min(pace.portion())).map_or_else(|other| other, Permit::Go)
    }

    fn give_back(&self, way: Way, bytes: usize) {
        let cost = self.cost(way, bytes);
        if cost > 0 {
            self.left.fetch_add(cost, SeqCst);
            self.held.fetch_sub(cost, SeqCst);
        }
    }

    fn moved(&self, way: Way, bytes: usize) {
        self.traffic[index(way)].fetch_add(bytes as u64, SeqCst);
        self.pace[index(way)].spend(bytes);
        let cost = self.cost(way, bytes);
        if cost > 0 {
            self.spent.fetch_add(cost, SeqCst);
            self.held.fetch_sub(cost, SeqCst);
        }
    }
}

/// Keeps an average speed. It remembers one number: the time at which everything sent so far would be
/// paid for.
#[derive(Debug, Default)]
struct Pace {
    /// Bytes per second, 0 for no limit.
    speed: AtomicU64,
    paid_until: AtomicU64,
}

/// How far ahead of its speed a stream may run. Also the time one portion should take at most.
const AHEAD: Duration = Duration::from_millis(50);
/// The same for packets. A stream that goes as fast as it may is always up to one portion over its own mark. If
/// that were the mark for packets too, a download would leave no room for a call beside it. Packets are paid
/// for like everything else, so the stream makes room for them.
const AHEAD_PACKETS: Duration = Duration::from_millis(250);
/// What the network adds to every packet.
const PACKET_HEAD: usize = 28;

fn now_ns() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_nanos() as u64
}

impl Pace {
    fn set_speed(&self, speed: Option<u64>) {
        let speed = speed.map_or(0, |speed| speed.max(1));
        if self.speed.swap(speed, SeqCst) != speed {
            // What was sent so far was measured by the old speed. Start again from now.
            self.paid_until.store(0, SeqCst);
        }
    }

    fn ahead(&self) -> u64 {
        if self.speed.load(SeqCst) == 0 { 0 } else { self.paid_until.load(SeqCst).saturating_sub(now_ns()) }
    }

    fn is_ahead_by(&self, time: Duration) -> bool {
        u128::from(self.ahead()) > time.as_nanos()
    }

    /// How long to hold back, if at all.
    fn wait(&self) -> Option<Duration> {
        let ahead = self.ahead();
        let too_far = ahead.checked_sub(AHEAD.as_nanos() as u64).filter(|ns| *ns > 0)?;
        // Not longer than a second, in case the limit is raised meanwhile.
        Some(Duration::from_nanos(too_far.clamp(1_000_000, 1_000_000_000)))
    }

    /// The most to move in one go.
    fn portion(&self) -> usize {
        match self.speed.load(SeqCst) {
            0 => usize::MAX,
            speed => (speed as usize / (1000 / AHEAD.as_millis() as usize)).max(1500),
        }
    }

    fn spend(&self, bytes: usize) {
        let time = (bytes as u64).saturating_mul(1_000_000_000).checked_div(self.speed.load(SeqCst));
        if let Some(time) = time {
            let now = now_ns();
            // The closure always gives a value, so this cannot fail.
            let _ = self.paid_until.try_update(SeqCst, SeqCst, |until| Some(until.max(now) + time));
        }
    }
}

/// A session's place in its account. Dropping it gives the place back.
#[derive(Debug)]
pub(crate) struct Seat {
    account: Arc<Account>,
    /// The login it was opened with.
    login: u64,
}

impl Seat {
    /// Completes when this session has to end.
    pub(crate) async fn until_stopped(&self) {
        loop {
            let notified = self.stop.notified();
            tokio::pin!(notified);
            // Sign up first, then look: a stop in between is not missed.
            notified.as_mut().enable();
            if self.stopped().is_some() || self.account.login.load(SeqCst) != self.login {
                return;
            }
            notified.await;
        }
    }
}

impl std::ops::Deref for Seat {
    type Target = Arc<Account>;

    fn deref(&self) -> &Arc<Account> {
        &self.account
    }
}

impl Drop for Seat {
    fn drop(&mut self) {
        self.account.sessions.fetch_sub(1, SeqCst);
    }
}

/// Traffic of one account that is not in the ledger yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Usage {
    /// The account's name.
    pub account: Arc<str>,
    /// Bytes from the client.
    pub up: u64,
    /// Bytes to the client.
    pub down: u64,
    /// What to take off the balance, in thousandths of a byte. The weights are already in it.
    pub cost: u64,
}

impl Usage {
    const fn is_empty(&self) -> bool {
        self.up == 0 && self.down == 0 && self.cost == 0
    }
}

/// The accounts in use.
#[derive(Debug, Default)]
pub(crate) struct Registry {
    accounts: Mutex<HashMap<Arc<str>, Arc<Account>>>,
}

impl Registry {
    fn lock(&self) -> MutexGuard<'_, HashMap<Arc<str>, Arc<Account>>> {
        self.accounts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Opens a session for an account whose login was accepted.
    pub(crate) fn enter(&self, name: &Arc<str>, policy: &Arc<Policy>) -> Result<Seat, Denied> {
        if policy.expires.is_some_and(|end| end <= SystemTime::now()) {
            return Err(Denied::Expired);
        }
        let mut accounts = self.lock();
        let is_new = !accounts.contains_key(name);
        let account =
            accounts.entry(name.clone()).or_insert_with(|| Arc::new(Account::new(name.clone()))).clone();
        // The lock is held to the end, so the number of sessions can only go down meanwhile.
        let open = account.sessions();
        let switched = account.set_policy(policy);
        if is_new || switched {
            account.set_balance(policy.balance);
        } else if open == 0 && account.unbooked().is_empty() {
            // The login may have looked the balance up before the last traffic was booked.
            account.set_balance(policy.balance.min(account.balance()));
        }
        if open == 0 {
            account.stopped.store(0, SeqCst);
            // Data on its way was set aside by the old weights and has to come back by them.
            if account.held.load(SeqCst) == 0 {
                account.weights[0].store(policy.weight_up, SeqCst);
                account.weights[1].store(policy.weight_down, SeqCst);
            }
        } else if let Some(why) = account.stopped() {
            return Err(why);
        }
        if account.left.load(SeqCst) + account.held.load(SeqCst) < BYTE {
            return Err(Denied::NoBalance);
        }
        if policy.sessions.is_some_and(|most| open >= most) {
            return Err(Denied::TooManySessions);
        }
        account.sessions.fetch_add(1, SeqCst);
        Ok(Seat { account, login: policy.login })
    }

    /// The account with this name, if it is in use.
    pub(crate) fn get(&self, name: &str) -> Option<Arc<Account>> {
        self.lock().get(name).cloned()
    }

    /// The accounts in use, in no particular order.
    pub(crate) fn all(&self) -> Vec<Arc<Account>> {
        self.lock().values().cloned().collect()
    }

    /// Traffic since the last booking. Accounts with neither sessions nor traffic are forgotten.
    pub(crate) fn collect(&self) -> Vec<Usage> {
        let mut usage = Vec::new();
        self.lock().retain(|_, account| {
            // Look at the sessions first: one that ends in between leaves its traffic behind.
            let open = account.sessions() > 0;
            let entry = account.unbooked();
            let keep = open || !entry.is_empty();
            if !entry.is_empty() {
                usage.push(entry);
            }
            keep
        });
        usage
    }

    /// Notes that the ledger has these bytes. An account without sessions is forgotten with its last ones, so
    /// that the next login starts with what the ledger says then.
    pub(crate) fn booked(&self, usage: &[Usage]) {
        let mut accounts = self.lock();
        for entry in usage {
            if let Some(account) = accounts.get(&entry.account) {
                let mut books = account.books();
                books.traffic[0] += entry.up;
                books.traffic[1] += entry.down;
                books.spent = books.spent.wrapping_add(i64::try_from(entry.cost).unwrap_or(0));
                drop(books);
                if account.sessions() == 0 && account.unbooked().is_empty() {
                    accounts.remove(&entry.account);
                }
            }
        }
    }

    /// Corrects a balance with what the ledger said after the last booking.
    pub(crate) fn correct(&self, name: &str, balance: Balance) {
        if let Some(account) = self.get(name) {
            account.set_balance(balance);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Balance::{Endless, Left};
    use super::*;

    fn policy(balance: Balance) -> Arc<Policy> {
        Arc::new(Policy { balance, ..Policy::unlimited() })
    }

    fn enter(registry: &Registry, name: &str, policy: &Arc<Policy>) -> Result<Seat, Denied> {
        registry.enter(&name.into(), policy)
    }

    fn go(permit: Permit) -> usize {
        match permit {
            Permit::Go(n) => n,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_balance_never_goes_below_zero() {
        let registry = Registry::default();
        let seat = enter(&registry, "a", &policy(Left(1_000_000))).unwrap();
        let total = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        let mut sum = 0;
                        loop {
                            match seat.ask(Way::Down, 7_000) {
                                Permit::Go(n) => {
                                    let used = n - n / 3;
                                    seat.give_back(Way::Down, n - used);
                                    seat.moved(Way::Down, used);
                                    sum += used;
                                }
                                Permit::Wait(_) => std::thread::yield_now(),
                                Permit::Stop => return sum,
                            }
                        }
                    })
                })
                .collect();
            threads.into_iter().map(|t| t.join().unwrap()).sum::<usize>()
        });
        assert_eq!(total, 1_000_000);
        assert_eq!((seat.balance(), seat.stopped()), (Left(0), Some(Denied::NoBalance)));
        assert_eq!((seat.left.load(SeqCst), seat.held.load(SeqCst)), (0, 0));
        drop(seat);
        // Still nothing left, until the traffic is booked and the store says otherwise.
        assert_eq!(enter(&registry, "a", &policy(Left(5))).unwrap_err(), Denied::NoBalance);
        registry.booked(&registry.collect());
        assert!(enter(&registry, "a", &policy(Left(5))).is_ok());
    }

    #[test]
    fn corrections_are_exact_while_traffic_flows() {
        let registry = Registry::default();
        let seat = enter(&registry, "a", &policy(Left(1 << 40))).unwrap();
        // A ledger with other servers: it books what we report, and takes 10 bytes extra each time.
        let mut ledger = 1u64 << 40;
        std::thread::scope(|scope| {
            for way in [Way::Up, Way::Down, Way::Down] {
                let seat = &seat;
                scope.spawn(move || {
                    for i in 0..60_000 {
                        let n = go(seat.ask(way, 5000));
                        seat.give_back(way, n - i % 5000);
                        seat.moved(way, i % 5000);
                    }
                });
            }
            for _ in 0..3000 {
                let usage = registry.collect();
                let cost: u64 = usage.iter().map(|entry| entry.cost).sum();
                ledger -= cost / 1000 + 10;
                registry.booked(&usage);
                registry.correct("a", Left(ledger));
            }
        });
        let usage = registry.collect();
        let [up, down] = seat.traffic();
        registry.booked(&usage);
        ledger -= usage.iter().map(|entry| entry.cost).sum::<u64>() / 1000;
        assert_eq!(ledger, (1 << 40) - up - down - 30_000);
        assert_eq!(seat.balance(), Left(ledger));
        assert_eq!((seat.left.load(SeqCst), seat.held.load(SeqCst)), (ledger as i64 * 1000, 0));
    }

    #[test]
    fn weights_are_exact() {
        let registry = Registry::default();
        let policy = Arc::new(Policy { balance: Left(700), weight_up: 700, ..Policy::unlimited() });
        let seat = enter(&registry, "a", &policy).unwrap();
        assert_eq!(go(seat.ask(Way::Up, 5000)), 1000);
        seat.moved(Way::Up, 1000);
        assert_eq!(seat.ask(Way::Down, 1), Permit::Stop);
        assert_eq!(registry.collect(), [Usage { account: "a".into(), up: 1000, down: 0, cost: 700_000 }]);

        let free = Arc::new(Policy { balance: Left(1), weight_up: 0, ..Policy::unlimited() });
        let seat = enter(&registry, "b", &free).unwrap();
        assert_eq!(go(seat.ask(Way::Up, 5000)), 5000);
        seat.moved(Way::Up, 5000);
        assert_eq!((seat.balance(), seat.traffic()), (Left(1), [5000, 0]));
    }

    #[test]
    fn what_another_session_holds_is_waited_for() {
        let registry = Registry::default();
        let seat = enter(&registry, "a", &policy(Left(100))).unwrap();
        assert_eq!(go(seat.ask(Way::Down, 500)), 100);
        assert!(matches!(seat.ask(Way::Down, 1), Permit::Wait(_)));
        seat.give_back(Way::Down, 40);
        seat.moved(Way::Down, 60);
        assert_eq!(go(seat.ask(Way::Down, 500)), 40);
        assert!(!seat.admit_packet(Way::Down, 1));
    }

    #[test]
    fn a_limit_can_come_and_go_during_a_session() {
        let registry = Registry::default();
        let seat = enter(&registry, "a", &policy(Endless)).unwrap();
        seat.moved(Way::Down, go(seat.ask(Way::Down, 1000)));
        assert_eq!(seat.balance(), Endless);
        let _second = enter(&registry, "a", &policy(Left(1500))).unwrap();
        assert_eq!(seat.balance(), Left(500));
        assert_eq!(go(seat.ask(Way::Down, 1000)), 500);
        seat.give_back(Way::Down, 500);
        let _third = enter(&registry, "a", &policy(Endless)).unwrap();
        assert_eq!(go(seat.ask(Way::Down, 1000)), 1000);
    }

    #[test]
    fn sessions_are_limited_and_given_back() {
        let registry = Registry::default();
        let two = Arc::new(Policy { sessions: Some(2), ..Policy::unlimited() });
        let (first, _second) = (enter(&registry, "a", &two).unwrap(), enter(&registry, "a", &two).unwrap());
        assert_eq!(enter(&registry, "a", &two).unwrap_err(), Denied::TooManySessions);
        assert!(enter(&registry, "b", &two).is_ok());
        drop(first);
        assert!(enter(&registry, "a", &two).is_ok());
        let over = Arc::new(Policy { expires: Some(SystemTime::now()), ..Policy::unlimited() });
        assert_eq!(enter(&registry, "c", &over).unwrap_err(), Denied::Expired);
        assert!(registry.collect().is_empty());
        assert_eq!(registry.all().len(), 1);
    }

    #[tokio::test]
    async fn a_stop_reaches_waiting_sessions_and_late_ones() {
        let registry = Registry::default();
        let seat = enter(&registry, "a", &policy(Endless)).unwrap();
        let other = enter(&registry, "a", &policy(Endless)).unwrap();
        let waiting = tokio::spawn(async move { other.until_stopped().await });
        tokio::task::yield_now().await;
        seat.stop(Denied::Disabled);
        waiting.await.unwrap();
        seat.until_stopped().await;
        assert_eq!(enter(&registry, "a", &policy(Endless)).unwrap_err(), Denied::Disabled);
        drop(seat);
        assert!(enter(&registry, "a", &policy(Endless)).is_ok());
    }

    #[test]
    fn no_limit_means_no_limit() {
        let registry = Registry::default();
        let seat = enter(&registry, "a", &policy(Endless)).unwrap();
        let mut reported = 0;
        // Six petabytes. The first half is reported now and then, as the engine does it.
        for round in 0..600 {
            for _ in 0..10_000 {
                let n = go(seat.ask(Way::Down, 1 << 30));
                assert!(n > 0);
                seat.moved(Way::Down, n);
            }
            if round < 300 {
                let usage = registry.collect();
                assert_eq!(usage[0].cost, usage[0].down * 1000);
                reported += usage[0].down;
                registry.booked(&usage);
                assert_eq!(reported, seat.traffic()[1]);
            }
        }
        assert!(seat.traffic()[1] > 6_000_000_000_000_000);
        // And a limit set now is exact.
        registry.booked(&registry.collect());
        seat.set_balance(Left(1000));
        assert_eq!(go(seat.ask(Way::Down, 5000)), 1000);
    }

    #[test]
    fn other_weights_do_not_confuse_data_on_its_way() {
        let registry = Registry::default();
        let weighted =
            |weight_down| Arc::new(Policy { balance: Left(1_000_000), weight_down, ..Policy::unlimited() });
        let seat = enter(&registry, "a", &weighted(1000)).unwrap();
        let (one, two) = (go(seat.ask(Way::Down, 5000)), go(seat.ask(Way::Down, 5000)));
        seat.set_policy(&weighted(300));
        seat.moved(Way::Down, one);
        seat.give_back(Way::Down, two);
        assert_eq!(seat.held.load(SeqCst), 0);
        assert_eq!(seat.left.load(SeqCst) + seat.spent.load(SeqCst), 1_000_000 * BYTE);
    }

    #[test]
    fn an_older_balance_does_not_replace_a_newer_one() {
        let registry = Registry::default();
        let first = enter(&registry, "a", &policy(Left(1000))).unwrap();
        first.moved(Way::Down, go(first.ask(Way::Down, 300)));
        let second = enter(&registry, "a", &policy(Left(1000))).unwrap();
        registry.booked(&registry.collect());
        registry.correct("a", Left(700));
        drop((first, second));
        // This login asked the store before the 300 were booked.
        assert_eq!(enter(&registry, "a", &policy(Left(1000))).unwrap().balance(), Left(700));
        // Once the account is out of use, the store is right again.
        assert!(registry.collect().is_empty());
        assert_eq!(enter(&registry, "a", &policy(Left(1000))).unwrap().balance(), Left(1000));
    }

    #[test]
    fn a_download_leaves_room_for_a_call() {
        let registry = Registry::default();
        let limited = Arc::new(Policy { speed_down: Some(6_000_000), ..Policy::unlimited() });
        let seat = enter(&registry, "a", &limited).unwrap();
        let begin = Instant::now();
        let (mut stream, mut calls, mut lost) = (0, 0, 0);
        while begin.elapsed() < Duration::from_millis(1500) {
            // The download takes whatever it gets.
            while let Permit::Go(n) = seat.ask(Way::Down, 1 << 20) {
                seat.moved(Way::Down, n);
                stream += n;
            }
            // A video call: 200 packets a second.
            if seat.admit_packet(Way::Down, 1000) {
                seat.moved_packet(Way::Down, 1000);
                calls += 1;
            } else {
                lost += 1;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(lost == 0 && calls > 50, "{lost} of {} packets lost", lost + calls);
        // Together they keep to the speed.
        let speed = (stream + calls * 1028) as f64 / begin.elapsed().as_secs_f64();
        assert!((4e6..7.5e6).contains(&speed), "{speed}");
        // Packets alone do as well, also empty ones.
        let empty = Arc::new(Policy { speed_up: Some(28_000), ..Policy::unlimited() });
        let seat = enter(&registry, "b", &empty).unwrap();
        let passed = (0..100_000).filter(|_| {
            let passes = seat.admit_packet(Way::Up, 0);
            if passes {
                seat.moved_packet(Way::Up, 0);
            }
            passes
        });
        assert!(passed.count() < 1000);
    }

    #[test]
    fn a_higher_speed_counts_at_once() {
        let pace = Pace::default();
        pace.set_speed(Some(10));
        pace.spend(1500);
        assert!(pace.wait().is_some());
        // The debt of 150 seconds belongs to the old speed.
        pace.set_speed(Some(1_000_000));
        assert_eq!(pace.wait(), None);
        pace.spend(1_000_000);
        assert!(pace.wait().is_some());
        // The same limit again changes nothing.
        pace.set_speed(Some(1_000_000));
        assert!(pace.wait().is_some());
    }

    #[test]
    fn the_speed_is_kept() {
        let pace = Pace::default();
        assert_eq!((pace.wait(), pace.portion()), (None, usize::MAX));
        pace.set_speed(Some(10_000_000));
        let begin = Instant::now();
        let mut sent = 0;
        while begin.elapsed() < Duration::from_millis(500) {
            match pace.wait() {
                Some(time) => std::thread::sleep(time),
                None => {
                    pace.spend(pace.portion());
                    sent += pace.portion();
                }
            }
        }
        let speed = sent as f64 / begin.elapsed().as_secs_f64();
        assert!((1e6..12.5e6).contains(&speed), "{speed}");
    }
}
