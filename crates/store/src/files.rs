//! Accounts from a file, traffic into the journal.

use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::{Duration, Instant};

use rocks5_core::{
    Accounts, Balance, Balances, BoxFuture, Change, Credentials, Denied, Grant, Ledger, Policy, Report,
};
use sha2::{Digest, Sha256};
use tokio::sync::{OnceCell, Semaphore};
use tokio::task::spawn_blocking;
use tokio::time::timeout;

use crate::journal::{Journal, Stamp, Total, Totals, stamp_of};
use crate::password::Secret;
use crate::users::{User, Users, UsersError};

/// Logins that were right and may skip the slow hash.
const REMEMBERED: usize = 10_000;
/// How long a change is told to everyone who is asked about. A login that was checked just before it may take
/// this long until its session is open.
const NEWS: Duration = Duration::from_secs(30);
/// How long to wait for the disk before telling the news. They are in memory already.
const DISK: Duration = Duration::from_secs(1);

/// A change that sessions have to hear of.
#[derive(Clone, Copy)]
struct News {
    since: Instant,
    /// Everyone who was there has heard it. Before that, it does not get old.
    told: bool,
}

struct Entry {
    name: Arc<str>,
    password: Option<Secret>,
    /// In the file, an account without a quota has no limit.
    quota: Option<u64>,
    policy: Arc<Policy>,
    disabled: bool,
}

#[derive(Default)]
struct Table {
    by_name: HashMap<Vec<u8>, Arc<Entry>>,
    by_token: HashMap<Secret, Arc<Entry>>,
    has_slow: bool,
}

impl Table {
    fn new(users: &Users) -> Self {
        let mut table = Self::default();
        for user in &users.list {
            let User { name, password, token, quota, disabled, .. } = user;
            let entry = Arc::new(Entry {
                name: name.as_str().into(),
                password: password.clone(),
                quota: quota.map(|quota| quota.0),
                policy: Arc::new(user.policy()),
                disabled: *disabled,
            });
            table.has_slow |= password.as_ref().is_some_and(Secret::is_slow);
            if let Some(token) = token {
                table.by_token.insert(token.clone(), entry.clone());
            }
            table.by_name.insert(name.clone().into_bytes(), entry);
        }
        table
    }
}

/// The mark of one login: a hash with a key that never leaves this process.
type Fingerprint = [u8; 32];

struct Inner {
    path: Mutex<PathBuf>,
    /// The state of the file when the table was read from it.
    stamp: Mutex<Option<Stamp>>,
    table: RwLock<Arc<Table>>,
    /// Locked while the disk works. Logins must never wait for it, so they look at `totals`.
    journal: Mutex<Journal>,
    totals: Totals,
    /// The last report that was booked.
    last: Mutex<(u64, u64)>,
    news: Mutex<Option<News>>,
    /// Another process is the server now. This one is not told about changes any more.
    retired: AtomicBool,
    key: [u8; 32],
    /// Logins that were right.
    known: Mutex<HashMap<Fingerprint, Arc<str>>>,
    /// Checks that take long and are not finished yet.
    running: Mutex<HashMap<Fingerprint, Arc<OnceCell<bool>>>>,
    /// Limits how much of the machine wrong logins can keep busy.
    hashing: Arc<Semaphore>,
}

/// Waits for a running check, together with others who need the same one.
struct Waiting<'a> {
    store: &'a Inner,
    fingerprint: Fingerprint,
    check: Arc<OnceCell<bool>>,
}

impl<'a> Waiting<'a> {
    fn new(store: &'a Inner, fingerprint: Fingerprint) -> Self {
        let mut running = store.running.lock().unwrap_or_else(PoisonError::into_inner);
        let check = running.entry(fingerprint).or_default().clone();
        Self { store, fingerprint, check }
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        let mut running = self.store.running.lock().unwrap_or_else(PoisonError::into_inner);
        // This one and the one in the map: nobody else waits for it.
        if Arc::strong_count(&self.check) == 2 {
            running.remove(&self.fingerprint);
        }
    }
}

/// Accounts in a file and totals in a folder. Clones share everything.
#[derive(Clone)]
pub struct FileStore(Arc<Inner>);

impl std::fmt::Debug for FileStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileStore").field("path", &self.path()).finish_non_exhaustive()
    }
}

impl FileStore {
    /// Reads the accounts from `users` and opens the journal in `state`. Without the file there are no accounts.
    ///
    /// # Errors
    /// If one of them cannot be used.
    pub fn open(users: impl Into<PathBuf>, state: impl Into<PathBuf>) -> Result<Self, UsersError> {
        let path = users.into();
        let stamp = stamp_of(&path);
        let table = Table::new(&Users::read_if_any(&path)?);
        let mut key = [0; 32];
        getrandom::fill(&mut key).map_err(|e| UsersError::Content(e.to_string()))?;
        let cores = std::thread::available_parallelism().map_or(1, usize::from);
        let journal = Journal::open(state)?;
        Ok(Self(Arc::new(Inner {
            path: Mutex::new(path),
            stamp: Mutex::new(stamp),
            table: RwLock::new(Arc::new(table)),
            totals: journal.totals(),
            journal: Mutex::new(journal),
            last: Mutex::default(),
            news: Mutex::default(),
            retired: AtomicBool::new(false),
            key,
            known: Mutex::default(),
            running: Mutex::default(),
            hashing: Arc::new(Semaphore::new(cores.div_ceil(2))),
        })))
    }

    /// Reads the accounts again and returns their number. Sessions of accounts that are gone or have other
    /// limits are told within seconds. If the file has a mistake or is gone, nothing changes.
    ///
    /// # Errors
    /// If the file cannot be used.
    pub fn reload(&self) -> Result<usize, UsersError> {
        let path = self.path();
        let stamp = stamp_of(&path);
        // That the file has moved does not mean that everyone has to go. If there were no accounts before, it
        // may just not be needed.
        let nobody = self.table().by_name.is_empty();
        let read = if nobody { Users::read_if_any } else { Users::read };
        let users = read(&path)?;
        self.use_accounts(path, &users);
        *self.0.stamp.lock().unwrap_or_else(PoisonError::into_inner) = stamp;
        Ok(users.list.len())
    }

    /// Puts other accounts in force, in the same way as [`FileStore::reload`]. From now on, `path` is their file.
    pub fn use_accounts(&self, path: impl Into<PathBuf>, users: &Users) {
        *self.0.path.lock().unwrap_or_else(PoisonError::into_inner) = path.into();
        *self.0.table.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(Table::new(users));
        *self.0.stamp.lock().unwrap_or_else(PoisonError::into_inner) = None;
        self.changed();
    }

    fn path(&self) -> PathBuf {
        self.0.path.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Looks after the files: what another process has written, and changes nobody tells this one about.
    fn look_around(&self) {
        let _ = self.journal().follow();
        let stamp = *self.0.stamp.lock().unwrap_or_else(PoisonError::into_inner);
        if self.0.retired.load(SeqCst) && stamp_of(&self.path()) != stamp {
            // If there is a mistake in it, whoever made it has been told.
            let _ = self.reload();
        }
    }

    /// What an account has used.
    #[must_use]
    pub fn total(&self, name: &str) -> Total {
        self.0.totals.get(name)
    }

    /// Starts counting an account from zero.
    ///
    /// # Errors
    /// If it cannot be written down.
    pub fn reset(&self, name: &str) -> io::Result<()> {
        self.journal().reset(name)?;
        self.changed();
        Ok(())
    }

    fn changed(&self) {
        *self.news() = Some(News { since: Instant::now(), told: false });
    }

    fn news(&self) -> MutexGuard<'_, Option<News>> {
        self.0.news.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Hands over to another process. This one still writes down its own traffic, and watches the files so that
    /// its last sessions keep to the limits.
    pub fn retire(&self) {
        self.0.retired.store(true, SeqCst);
        self.journal().retire();
    }

    /// Takes the totals back if the other process did not make it.
    ///
    /// # Errors
    /// As long as the other process has them.
    pub fn reclaim(&self) -> io::Result<()> {
        self.journal().reclaim()?;
        self.0.retired.store(false, SeqCst);
        Ok(())
    }

    fn journal(&self) -> MutexGuard<'_, Journal> {
        self.0.journal.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn known(&self) -> MutexGuard<'_, HashMap<Fingerprint, Arc<str>>> {
        self.0.known.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn table(&self) -> Arc<Table> {
        self.0.table.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn balance(&self, entry: &Entry) -> Balance {
        let used = || self.total(&entry.name).cost.div_ceil(1000);
        entry.quota.map_or(Balance::Endless, |quota| Balance::Left(quota.saturating_sub(used())))
    }

    fn grant(&self, entry: &Entry) -> Result<Grant, Denied> {
        if entry.disabled {
            return Err(Denied::Disabled);
        }
        let policy = match self.balance(entry) {
            Balance::Endless => entry.policy.clone(),
            balance @ Balance::Left(_) => Arc::new(Policy { balance, ..Policy::clone(&entry.policy) }),
        };
        Ok(Grant { name: entry.name.clone(), policy })
    }

    async fn check(&self, user: &[u8], password: &[u8]) -> Result<Arc<Entry>, Denied> {
        let table = self.table();
        let Some(entry) = table.by_name.get(user).filter(|entry| entry.password.is_some()) else {
            if let Some(entry) = table.by_token.get(&Secret::of_random(user)) {
                return Ok(entry.clone());
            }
            if table.has_slow {
                self.waste(user, password).await;
            }
            return Err(Denied::BadLogin);
        };
        let right = match &entry.password {
            Some(secret) if secret.is_slow() => self.slow(entry, secret, password).await,
            Some(secret) => secret.matches(password),
            None => false,
        };
        if right {
            // The check takes a while. Meanwhile the accounts may have been read again.
            let now = self.table().by_name.get(user).cloned();
            return now.filter(|now| now.password == entry.password).ok_or(Denied::BadLogin);
        }
        if table.has_slow && !entry.password.as_ref().is_some_and(Secret::is_slow) {
            self.waste(user, password).await;
        }
        Err(Denied::BadLogin)
    }

    /// Takes as long as a slow hash, so that the time does not tell which names exist. Equal logins at the same
    /// moment share it, as they do with a real one.
    async fn waste(&self, user: &[u8], password: &[u8]) {
        let fingerprint: Fingerprint = Sha256::new()
            .chain_update(self.0.key)
            .chain_update(Sha256::digest(user))
            .chain_update(password)
            .finalize()
            .into();
        let waiting = Waiting::new(&self.0, fingerprint);
        waiting.check.get_or_init(|| self.hash(None, password)).await;
    }

    /// Checks a slow hash, but for each right login only once.
    async fn slow(&self, entry: &Entry, secret: &Secret, password: &[u8]) -> bool {
        // The stored hash is part of it, so a changed password does not match old fingerprints.
        let stored = Sha256::digest(secret.as_stored());
        let fingerprint: Fingerprint = Sha256::new()
            .chain_update(self.0.key)
            .chain_update(stored)
            .chain_update(password)
            .finalize()
            .into();
        if self.known().get(&fingerprint) == Some(&entry.name) {
            return true;
        }
        // Programs open many connections at once, all with the same login.
        let waiting = Waiting::new(&self.0, fingerprint);
        let right = *waiting.check.get_or_init(|| self.hash(Some(secret.clone()), password)).await;
        if right {
            let mut known = self.known();
            if known.len() >= REMEMBERED {
                // Make room. A hash map has no order, so this takes any of them.
                let mut spare = known.len() / 8;
                known.retain(|_, _| {
                    let drop = spare > 0;
                    spare -= usize::from(drop);
                    !drop
                });
            }
            known.insert(fingerprint, entry.name.clone());
        }
        right
    }

    /// Runs a slow hash on a thread of its own, or wastes the same time.
    async fn hash(&self, secret: Option<Secret>, password: &[u8]) -> bool {
        let Ok(turn) = self.0.hashing.clone().acquire_owned().await else { return false };
        let password = password.to_vec();
        let work = move || {
            // Held until the work is done. A client that does not wait for it must not let the next one in.
            let _turn = turn;
            match secret {
                Some(secret) => secret.matches(&password),
                None => Secret::from_password("").is_err(),
            }
        };
        spawn_blocking(work).await.unwrap_or(false)
    }
}

impl Accounts for FileStore {
    fn login<'a>(&'a self, login: &'a Credentials<'a>) -> BoxFuture<'a, Result<Grant, Denied>> {
        Box::pin(async move {
            let entry = self.check(login.user, login.password).await?;
            self.grant(&entry)
        })
    }

    fn refresh<'a>(&'a self, names: &'a [Arc<str>]) -> BoxFuture<'a, Vec<(Arc<str>, Change)>> {
        Box::pin(async move {
            let store = self.clone();
            let _ = timeout(DISK, spawn_blocking(move || store.look_around())).await;
            let news = *self.news();
            let Some(News { since, .. }) = news.filter(|news| !news.told || news.since.elapsed() <= NEWS)
            else {
                return Vec::new();
            };
            let table = self.table();
            let change = |name: &Arc<str>| match table.by_name.get(name.as_bytes()) {
                None => Change::Ended(Denied::Disabled),
                Some(entry) => {
                    self.grant(entry).map_or_else(Change::Ended, |grant| Change::Policy(grant.policy))
                }
            };
            let changes = names.iter().map(|name| (name.clone(), change(name))).collect();
            // Nothing is waited for any more, so whoever asked gets this. There may be newer news by now.
            if let Some(news) = self.news().as_mut().filter(|news| news.since == since) {
                news.told = true;
            }
            changes
        })
    }
}

impl Ledger for FileStore {
    fn book<'a>(&'a self, report: &'a Report) -> BoxFuture<'a, io::Result<Balances>> {
        Box::pin(async move {
            let (store, usage, id) = (self.clone(), report.usage.clone(), (report.run, report.number));
            // Writing to disk can take a while.
            let booked = spawn_blocking(move || {
                let mut last = store.0.last.lock().unwrap_or_else(PoisonError::into_inner);
                let mut journal = store.journal();
                if *last != id {
                    journal.add(&usage)?;
                    *last = id;
                }
                // During an upgrade, two processes use the same balances. What the other one has used is off ours.
                let _ = journal.follow();
                Ok::<_, io::Error>(())
            });
            booked.await.map_err(io::Error::other)??;
            let table = self.table();
            let balance = |name: &Arc<str>| {
                let balance = self.balance(table.by_name.get(name.as_bytes())?);
                (balance != Balance::Endless).then(|| (name.clone(), balance))
            };
            Ok(report.usage.iter().filter_map(|usage| balance(&usage.account)).collect())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Balance::Left;
    use super::*;
    use crate::units::Size;
    use rocks5_core::{Protocol, Usage};

    struct Files(PathBuf);

    impl Files {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("rocks5-store-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn write(&self, users: &[User]) {
            Users { list: users.to_vec() }.write(&self.0.join("users.toml")).unwrap();
        }

        fn open(&self) -> FileStore {
            FileStore::open(self.0.join("users.toml"), self.0.join("state")).unwrap()
        }
    }

    impl Drop for Files {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    async fn login(store: &FileStore, user: &str, password: &str) -> Result<Grant, Denied> {
        let client = "192.0.2.1:1".parse().unwrap();
        let (user, password) = (user.as_bytes(), password.as_bytes());
        store.login(&Credentials { user, password, client, protocol: Protocol::Socks5 }).await
    }

    fn user(name: &str, password: &Secret) -> User {
        User { password: Some(password.clone()), ..User::new(name.into()) }
    }

    #[tokio::test]
    async fn logins_by_password_and_by_token() {
        let files = Files::new("logins");
        let (token, stored_token) = Secret::random().unwrap();
        let (random, fast) = Secret::random().unwrap();
        files.write(&[
            user("alice", &Secret::from_password("chosen").unwrap()),
            user("bob", &fast),
            User { token: Some(stored_token), ..User::new("carol".into()) },
            User { disabled: true, ..user("dan", &fast) },
        ]);
        let store = files.open();
        assert_eq!(&*login(&store, "alice", "chosen").await.unwrap().name, "alice");
        assert_eq!(&*login(&store, "bob", &random).await.unwrap().name, "bob");
        for password in ["", "x", "anything"] {
            assert_eq!(&*login(&store, &token, password).await.unwrap().name, "carol");
        }
        // A token replaces the name; the name alone opens nothing.
        for (name, password) in [
            ("carol", ""),
            ("carol", &*token),
            ("alice", ""),
            ("alice", &random),
            ("nobody", "chosen"),
            ("", ""),
        ] {
            assert_eq!(login(&store, name, password).await.unwrap_err(), Denied::BadLogin, "{name}");
        }
        assert_eq!(login(&store, "dan", &random).await.unwrap_err(), Denied::Disabled);

        // The slow hash is paid once. A new password ends that.
        let begin = Instant::now();
        for _ in 0..100 {
            login(&store, "alice", "chosen").await.unwrap();
        }
        let each = begin.elapsed() / 100;
        let begin = Instant::now();
        assert!(login(&store, "alice", "wrong").await.is_err());
        assert!(each * 10 < begin.elapsed(), "{each:?} against {:?}", begin.elapsed());
        files.write(&[user("alice", &fast)]);
        store.reload().unwrap();
        assert_eq!(login(&store, "alice", "chosen").await.unwrap_err(), Denied::BadLogin);
        assert!(login(&store, "alice", &random).await.is_ok());
    }

    #[tokio::test]
    async fn logins_do_not_wait_for_the_disk() {
        let files = Files::new("disk");
        let (password, stored) = Secret::random().unwrap();
        files.write(&[User { quota: Some(Size(1000)), ..user("alice", &stored) }]);
        let store = files.open();
        // A report is being written, and the disk takes its time.
        let (busy, started) = (store.clone(), std::sync::mpsc::channel());
        let writing = std::thread::spawn(move || {
            let _journal = busy.0.journal.lock().unwrap();
            started.0.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(1500));
        });
        started.1.recv().unwrap();
        let begin = Instant::now();
        assert_eq!(login(&store, "alice", &password).await.unwrap().policy.balance, Left(1000));
        assert!(begin.elapsed().as_millis() < 700, "waited for {:?}", begin.elapsed());
        writing.join().unwrap();
    }

    #[tokio::test]
    async fn a_login_during_a_reload_hears_of_it_too() {
        let files = Files::new("during");
        let (password, stored) = Secret::random().unwrap();
        files.write(&[user("alice", &stored)]);
        let store = files.open();
        // The login was checked, but the session is not open yet when the next refresh asks who is there.
        login(&store, "alice", &password).await.unwrap();
        files.write(&[]);
        store.reload().unwrap();
        assert!(store.refresh(&[]).await.is_empty());
        let changes = store.refresh(&["alice".into()]).await;
        assert!(matches!(changes[..], [(_, Change::Ended(Denied::Disabled))]), "{changes:?}");
    }

    #[tokio::test]
    async fn quotas_reports_and_reloads() {
        let files = Files::new("quota");
        let (password, stored) = Secret::random().unwrap();
        let alice = User { quota: Some(Size(1000)), ..user("alice", &stored) };
        files.write(std::slice::from_ref(&alice));
        let store = files.open();
        assert_eq!(login(&store, "alice", &password).await.unwrap().policy.balance, Left(1000));
        let usage = vec![Usage { account: "alice".into(), up: 100, down: 200, cost: 300_000 }];
        let report = Report { run: 1, number: 1, usage };
        for _ in 0..3 {
            // The same report again counts once.
            assert_eq!(store.book(&report).await.unwrap(), [("alice".into(), Left(700))]);
        }
        store.book(&Report { number: 2, ..report }).await.unwrap();
        drop(store);
        let store = files.open();
        assert_eq!(login(&store, "alice", &password).await.unwrap().policy.balance, Left(400));
        assert_eq!(store.total("alice").down, 400);

        let names = ["alice".into()];
        assert!(store.refresh(&names).await.is_empty());
        files.write(&[User { quota: Some(Size(5000)), ..alice }]);
        store.reload().unwrap();
        let changes = store.refresh(&names).await;
        assert!(matches!(&changes[..], [(_, Change::Policy(policy))] if policy.balance == Left(4400)));
        store.reset("alice").unwrap();
        let changes = store.refresh(&names).await;
        assert!(matches!(&changes[..], [(_, Change::Policy(policy))] if policy.balance == Left(5000)));
        files.write(&[]);
        store.reload().unwrap();
        assert!(matches!(store.refresh(&names).await[..], [(_, Change::Ended(Denied::Disabled))]));

        // A broken file changes nothing.
        std::fs::write(files.0.join("users.toml"), "[[user]]\nname = 5").unwrap();
        assert!(store.reload().is_err());
    }

    #[tokio::test]
    async fn old_news_are_told_if_nobody_has_heard_them() {
        let files = Files::new("news");
        let (_, stored) = Secret::random().unwrap();
        files.write(&[user("alice", &stored)]);
        let store = files.open();
        files.write(&[]);
        store.reload().unwrap();
        // The server was busy for longer than news usually last.
        let ago = |store: &FileStore, time: Duration| {
            store.news().as_mut().unwrap().since = Instant::now().checked_sub(time).unwrap();
        };
        ago(&store, NEWS * 3);
        let names = ["alice".into()];
        assert!(matches!(store.refresh(&names).await[..], [(_, Change::Ended(Denied::Disabled))]));
        // From now on, they get old. But not at once: a login can still be on its way.
        assert!(store.refresh(&names).await.is_empty());
        ago(&store, NEWS / 2);
        assert_eq!(store.refresh(&names).await.len(), 1);
    }

    #[tokio::test]
    #[expect(clippy::await_holding_lock, reason = "as if the disk were busy all the time")]
    async fn news_do_not_wait_for_the_disk() {
        let files = Files::new("stall");
        let (_, stored) = Secret::random().unwrap();
        files.write(&[user("alice", &stored)]);
        let store = files.open();
        files.write(&[]);
        store.reload().unwrap();
        let journal = store.journal();
        let begin = Instant::now();
        let changes = store.refresh(&["alice".into()]).await;
        assert!(begin.elapsed() < Duration::from_secs(5), "{:?}", begin.elapsed());
        assert_eq!(changes.len(), 1);
        drop(journal);
    }

    #[tokio::test]
    async fn the_login_mark_changes_with_the_login() {
        let files = Files::new("marks");
        let (password, stored) = Secret::random().unwrap();
        let (other, other_stored) = Secret::random().unwrap();
        files.write(&[user("alice", &stored)]);
        let store = files.open();
        let first = login(&store, "alice", &password).await.unwrap().policy.login;
        // Other limits are no other login.
        files.write(&[User { sessions: Some(3), ..user("alice", &stored) }]);
        store.reload().unwrap();
        assert_eq!(login(&store, "alice", &password).await.unwrap().policy.login, first);
        files.write(&[user("alice", &other_stored)]);
        store.reload().unwrap();
        assert_ne!(login(&store, "alice", &other).await.unwrap().policy.login, first);
    }

    #[tokio::test]
    async fn a_file_that_is_gone_locks_nobody_out() {
        let files = Files::new("gone");
        let (password, stored) = Secret::random().unwrap();
        files.write(&[user("alice", &stored)]);
        let store = files.open();
        std::fs::rename(files.0.join("users.toml"), files.0.join("moved.toml")).unwrap();
        assert!(store.reload().is_err());
        assert!(login(&store, "alice", &password).await.is_ok());
        assert!(store.refresh(&["alice".into()]).await.is_empty());
    }

    #[tokio::test]
    async fn the_old_process_of_an_upgrade_keeps_to_the_limits() {
        let files = Files::new("both");
        let (password, stored) = Secret::random().unwrap();
        let alice = User { quota: Some(Size(1000)), ..user("alice", &stored) };
        files.write(&[alice.clone(), user("bob", &stored)]);
        let old = files.open();
        old.retire();
        let new = files.open();
        let report = |number, bytes| Report {
            run: 1,
            number,
            usage: vec![Usage { account: "alice".into(), up: bytes, down: 0, cost: bytes * 1000 }],
        };
        // Each of them knows what the other has used, and takes it off.
        assert_eq!(new.book(&report(1, 300)).await.unwrap(), [("alice".into(), Left(700))]);
        assert_eq!(old.book(&report(1, 500)).await.unwrap(), [("alice".into(), Left(200))]);
        assert_eq!(new.book(&report(2, 150)).await.unwrap(), [("alice".into(), Left(50))]);
        assert_eq!(login(&old, "alice", &password).await.unwrap().policy.balance, Left(200));
        old.refresh(&[]).await;
        assert_eq!(login(&old, "alice", &password).await.unwrap().policy.balance, Left(50));

        // Only the new one is told about changes. The old one finds them by itself.
        assert!(old.refresh(&["bob".into()]).await.is_empty());
        files.write(&[alice]);
        let changes = old.refresh(&["bob".into()]).await;
        assert!(matches!(changes[..], [(_, Change::Ended(Denied::Disabled))]), "{changes:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn equal_logins_at_the_same_time_are_checked_once() {
        let files = Files::new("equal");
        files.write(&[user("alice", &Secret::from_password("chosen").unwrap())]);
        let store = files.open();
        let begin = Instant::now();
        assert!(login(&store, "alice", "wrong").await.is_err());
        let one = begin.elapsed();
        let begin = Instant::now();
        let mut all = tokio::task::JoinSet::new();
        for i in 0..400 {
            let store = store.clone();
            all.spawn(async move {
                // Some give up halfway.
                let work = login(&store, "alice", "chosen");
                let patience = if i % 3 == 0 { Duration::from_millis(1) } else { Duration::from_secs(60) };
                timeout(patience, work).await.map(|login| assert!(login.is_ok()))
            });
        }
        while let Some(done) = all.join_next().await {
            let _ = done.unwrap();
        }
        assert!(begin.elapsed() < one * 40, "{:?} for 400, {one:?} for one", begin.elapsed());
        assert!(store.0.running.lock().unwrap().is_empty());
        // Reading the accounts again does not make it slow again.
        store.reload().unwrap();
        let begin = Instant::now();
        assert!(login(&store, "alice", "chosen").await.is_ok());
        assert!(begin.elapsed() * 5 < one, "{:?} against {one:?}", begin.elapsed());
    }

    #[tokio::test]
    async fn a_login_that_was_checked_too_late_is_worth_nothing() {
        let files = Files::new("late");
        files.write(&[user("alice", &Secret::from_password("chosen").unwrap())]);
        let store = files.open();
        let checking = store.clone();
        let checking = tokio::spawn(async move { login(&checking, "alice", "chosen").await });
        tokio::task::yield_now().await;
        files.write(&[user("alice", &Secret::random().unwrap().1)]);
        store.reload().unwrap();
        assert_eq!(checking.await.unwrap().unwrap_err(), Denied::BadLogin);
    }
}
