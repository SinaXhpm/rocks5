//! Makes guessing passwords slow without locking anyone out.
//!
//! Many people can share one address, so an address with wrong logins is not blocked. Logins from it are
//! checked one after the other with growing pauses, and only if it has more wrong logins than its right ones
//! explain. The same happens to a name that is guessed at, for addresses from which somebody has tried it and
//! was wrong. Who has logged in before does not even notice: logins that worked are remembered and skip the
//! queue.

use std::collections::HashMap;
use std::hash::{BuildHasher, Hash, RandomState};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::Semaphore;
use tokio::time::{Instant, sleep, timeout};

use crate::account::Denied;
use crate::network::Network;
use crate::session::Credentials;

/// Settings of the guard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardOptions {
    /// Wrong logins per minute an address may have before logins from it are slowed down. Addresses with many
    /// right logins may have more. 0 switches the guard off.
    pub free: u32,
    /// How long the answer to a wrong login is held back.
    pub delay: Duration,
    /// Addresses the guard ignores, such as a relay all clients come through.
    pub exempt: Vec<Network>,
}

impl Default for GuardOptions {
    fn default() -> Self {
        Self { free: 10, delay: Duration::from_millis(500), exempt: Vec::new() }
    }
}

/// Remembered logins: groups of slots. A login can be in any slot of its group, so that two of them rarely push
/// each other out.
const GROUPS: usize = 16_384;
const SLOTS: usize = 4;
/// The most addresses, and the most names, that are watched.
const WATCHED: usize = 16_384;
/// New logins of one name from one address that are checked at the same time. Without this, a thousand guesses
/// sent at once would all be checked before the first one has failed.
const AT_ONCE: usize = 8;
/// The same for all names together, or the thousand guesses would just use different ones.
const AT_ONCE_FROM_ADDRESS: usize = 32;
/// Fewer wrong logins than this are forgotten: three minutes after a single one.
const FORGIVEN: f32 = 0.1;
const FIRST_PAUSE: Duration = Duration::from_millis(500);
/// A login that would have to wait longer is refused.
const LONGEST_WAIT: Duration = Duration::from_secs(10);

pub(crate) struct Guard {
    key: RandomState,
    /// Marks of logins that worked, 0 for none.
    known: Box<[AtomicU64]>,
    watched: Mutex<Watched>,
}

#[derive(Default)]
struct Watched {
    addresses: HashMap<IpAddr, Suspect>,
    /// By a mark of the name, so that names do not take space.
    names: HashMap<u64, Suspect>,
    /// Who was wrong about which name.
    both: HashMap<(u64, IpAddr), Suspect>,
    /// By address and name, or address alone, as long as somebody uses them.
    turns: HashMap<(Option<u64>, IpAddr), Arc<Semaphore>>,
}

/// The right to have a login checked.
struct Turn<'a> {
    guard: &'a Guard,
    key: (Option<u64>, IpAddr),
    turns: Arc<Semaphore>,
    /// Its time has come. Before that, it only waits.
    taken: bool,
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let mut watched = self.guard.lock();
        if self.taken {
            self.turns.add_permits(1);
        }
        // This one and the one in the map: nobody else is waiting.
        if Arc::strong_count(&self.turns) == 2 {
            watched.turns.remove(&self.key);
        }
    }
}

struct Suspect {
    /// Wrong and right logins, halved every minute.
    wrong: f32,
    right: f32,
    seen: Instant,
    /// When the next login may be checked.
    next: Instant,
}

impl Suspect {
    fn new(now: Instant) -> Self {
        Self { wrong: 0.0, right: 0.0, seen: now, next: now }
    }

    fn fade(&mut self, now: Instant) {
        let half = 0.5_f32.powf(now.duration_since(self.seen).as_secs_f32() / 60.0);
        (self.wrong, self.right, self.seen) = (self.wrong * half, self.right * half, now);
    }
}

/// All addresses of one IPv6 customer count as one. Providers hand out up to 2^80 of them.
fn key_of(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(ip) => IpAddr::V6((ip.to_bits() >> 80 << 80).into()),
        v4 => v4,
    }
}

impl Default for Guard {
    fn default() -> Self {
        Self {
            key: RandomState::new(),
            known: (0..GROUPS * SLOTS).map(|_| AtomicU64::new(0)).collect(),
            watched: Mutex::default(),
        }
    }
}

impl Guard {
    /// Runs `login` when it is this login's turn, and draws conclusions from how it ends.
    ///
    /// While it waits, it is refused as soon as `leave` completes.
    pub(crate) async fn check<T>(
        &self,
        options: &GuardOptions,
        Credentials { user, password, client, .. }: &Credentials<'_>,
        login: impl Future<Output = Result<T, Denied>>,
        leave: impl Future<Output = ()>,
    ) -> Result<T, Denied> {
        let ip = client.ip();
        if options.free == 0 || options.exempt.iter().any(|network| network.contains(ip)) {
            return Self::slow_down(options, login.await).await;
        }
        let mark = self.key.hash_one((user, password)).max(1);
        let name = self.key.hash_one(user);
        let turn = match self.is_known(mark) {
            true => None,
            false => tokio::select! {
                biased;
                turn = self.until_turn(options, ip, name, mark) => turn?,
                () = leave => return Err(Denied::Guessing),
            },
        };
        let result = login.await;
        match &result {
            Ok(_) => self.right(mark, ip),
            Err(Denied::BadLogin) => self.wrong(mark, name, ip),
            Err(_) => {}
        }
        drop(turn);
        Self::slow_down(options, result).await
    }

    /// Waits until this login may be checked. `None`: it needs no turn any more.
    async fn until_turn(
        &self,
        options: &GuardOptions,
        ip: IpAddr,
        name: u64,
        mark: u64,
    ) -> Result<Option<[Turn<'_>; 2]>, Denied> {
        let ip = key_of(ip);
        let turns = async {
            [self.turn((Some(name), ip), AT_ONCE).await, self.turn((None, ip), AT_ONCE_FROM_ADDRESS).await]
        };
        let turns = timeout(LONGEST_WAIT, turns).await.map_err(|_| Denied::Guessing)?;
        // The same login can have worked meanwhile, on another connection of the same program.
        if self.is_known(mark) {
            return Ok(None);
        }
        let wait = self.wait(options, ip, name).ok_or(Denied::Guessing)?;
        if !wait.is_zero() {
            sleep(wait).await;
        }
        Ok(Some(turns))
    }

    async fn slow_down<T>(options: &GuardOptions, result: Result<T, Denied>) -> Result<T, Denied> {
        if matches!(result, Err(Denied::BadLogin)) {
            sleep(options.delay).await;
        }
        result
    }

    fn lock(&self) -> MutexGuard<'_, Watched> {
        self.watched.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn group(&self, mark: u64) -> &[AtomicU64] {
        let start = mark as usize % GROUPS * SLOTS;
        &self.known[start..start + SLOTS]
    }

    fn is_known(&self, mark: u64) -> bool {
        self.group(mark).iter().any(|slot| slot.load(Relaxed) == mark)
    }

    async fn turn(&self, key: (Option<u64>, IpAddr), at_once: usize) -> Turn<'_> {
        let turns = self.lock().turns.entry(key).or_insert_with(|| Arc::new(Semaphore::new(at_once))).clone();
        // Made before waiting, so that it also cleans up behind someone who gives up.
        let mut turn = Turn { guard: self, key, turns, taken: false };
        // Never closed, so this cannot fail. The permit comes back with the turn.
        if let Ok(permit) = turn.turns.acquire().await {
            permit.forget();
            turn.taken = true;
        }
        turn
    }

    /// How long a login has to wait before it is checked. `None`: too long, refuse it.
    fn wait(&self, options: &GuardOptions, ip: IpAddr, name: u64) -> Option<Duration> {
        let (now, free) = (Instant::now(), options.free as f32);
        let mut watched = self.lock();
        let Watched { addresses, names, both, .. } = &mut *watched;
        let mut worst: Option<(f32, &mut Suspect)> = None;
        if let Some(address) = addresses.get_mut(&ip) {
            address.fade(now);
            if address.wrong >= FORGIVEN {
                worst = Some((address.wrong - free - address.right / 2.0, address));
            }
        }
        // A name under attack stays open for everyone who comes from an address that has no part in it. That is
        // how its owner still gets in.
        let takes_part = both.get_mut(&(name, ip)).is_some_and(|one| {
            one.fade(now);
            one.wrong >= FORGIVEN
        });
        if takes_part && let Some(name) = names.get_mut(&name) {
            name.fade(now);
            let over = name.wrong - free;
            if worst.as_ref().is_none_or(|(most, _)| over > *most) {
                worst = Some((over, name));
            }
        }
        // Ten wrong logins within a second fade to a little under ten.
        let Some((over, suspect)) = worst.filter(|(over, _)| *over >= -0.5) else {
            return Some(Duration::ZERO);
        };
        let wait = suspect.next.saturating_duration_since(now);
        if wait > LONGEST_WAIT {
            return None;
        }
        let pause = FIRST_PAUSE.mul_f32(1.0 + over.max(0.0)).min(LONGEST_WAIT);
        suspect.next = now + wait + pause;
        Some(wait)
    }

    fn right(&self, mark: u64, ip: IpAddr) {
        if !self.is_known(mark) {
            let group = self.group(mark);
            let free = group.iter().find(|slot| slot.load(Relaxed) == 0);
            free.unwrap_or(&group[(mark >> 40) as usize % SLOTS]).store(mark, Relaxed);
        }
        if let Some(address) = self.lock().addresses.get_mut(&key_of(ip)) {
            address.right += 1.0;
        }
    }

    fn wrong(&self, mark: u64, name: u64, ip: IpAddr) {
        for slot in self.group(mark) {
            // It worked once, so the password is another one now.
            let _ = slot.compare_exchange(mark, 0, Relaxed, Relaxed);
        }
        let ip = key_of(ip);
        let mut watched = self.lock();
        count_wrong(&mut watched.addresses, ip);
        count_wrong(&mut watched.names, name);
        count_wrong(&mut watched.both, (name, ip));
    }
}

fn count_wrong<K: Eq + Hash>(suspects: &mut HashMap<K, Suspect>, key: K) {
    let now = Instant::now();
    if suspects.len() >= WATCHED && !suspects.contains_key(&key) {
        suspects.retain(|_, suspect| {
            suspect.fade(now);
            suspect.wrong > 1.0
        });
        if suspects.len() > WATCHED / 8 * 7 {
            // An attack from very many addresses, or on very many names. Slowing down single ones does not
            // help then. The memory stays limited, and so does the work: looking through all of them does not
            // pay if hardly any can go.
            suspects.clear();
        }
    }
    let suspect = suspects.entry(key).or_insert_with(|| Suspect::new(now));
    suspect.fade(now);
    suspect.wrong += 1.0;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::Protocol;
    use std::future::pending;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    const ATTACKER: &str = "198.51.100.7";

    struct Try {
        guard: Arc<Guard>,
        options: Arc<GuardOptions>,
        checked: Arc<AtomicUsize>,
    }

    impl Try {
        fn new(options: GuardOptions) -> Self {
            Self { guard: Arc::default(), options: Arc::new(options), checked: Arc::default() }
        }

        /// Logs in as alice, whose password is "right". Checking takes 30 ms.
        fn login(
            &self,
            ip: &str,
            user: &str,
            password: &str,
        ) -> impl Future<Output = (Result<(), Denied>, Duration)> + 'static {
            let (guard, options, checked) = (self.guard.clone(), self.options.clone(), self.checked.clone());
            let (ip, user, password): (IpAddr, _, _) =
                (ip.parse().unwrap(), user.to_owned(), password.to_owned());
            async move {
                let begin = Instant::now();
                let work = async {
                    checked.fetch_add(1, SeqCst);
                    sleep(Duration::from_millis(30)).await;
                    if password == "right" { Ok(()) } else { Err(Denied::BadLogin) }
                };
                let credentials = Credentials {
                    user: user.as_bytes(),
                    password: password.as_bytes(),
                    client: (ip, 1).into(),
                    protocol: Protocol::Socks5,
                };
                let result = guard.check(&options, &credentials, work, pending()).await;
                (result, begin.elapsed())
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn guessing_gets_slow_but_known_logins_pass() {
        let one = Try::new(GuardOptions::default());
        assert!(one.login(ATTACKER, "alice", "right").await.0.is_ok());
        let mut last = Duration::ZERO;
        for i in 0..25 {
            last = one.login(ATTACKER, "alice", &format!("guess {i}")).await.1;
        }
        assert!(last > Duration::from_secs(2), "{last:?}");
        // From the same address, at the same time.
        assert!(one.login(ATTACKER, "alice", "right").await.1 < Duration::from_millis(50));
        // Someone else from there has to wait, from elsewhere not.
        assert!(one.login(ATTACKER, "bob", "right").await.1 > Duration::from_millis(400));
        assert!(one.login("198.51.100.8", "carol", "right").await.1 < Duration::from_millis(50));
        // A name that is guessed at stays open for its owner, who comes from a clean address.
        assert!(one.login("198.51.100.9", "alice", "wrong once").await.0.is_err());
        assert!(one.login("203.0.113.1", "alice", "right").await.1 < Duration::from_millis(50));

        tokio::time::advance(Duration::from_secs(900)).await;
        assert!(one.login(ATTACKER, "dave", "right").await.1 < Duration::from_millis(50));
    }

    #[tokio::test(start_paused = true)]
    async fn a_thousand_guesses_at_once_are_not_a_way_around() {
        let one = Try::new(GuardOptions::default());
        let guesses: Vec<_> =
            (0..1000).map(|i| tokio::spawn(one.login(ATTACKER, "alice", &i.to_string()))).collect();
        let mut refused = 0;
        for guess in guesses {
            refused += usize::from(guess.await.unwrap().0 == Err(Denied::Guessing));
        }
        let checked = one.checked.load(SeqCst);
        assert!(checked < 40 && refused > 900, "{checked} checked, {refused} refused");
    }

    #[tokio::test(start_paused = true)]
    async fn a_thousand_guesses_at_many_names_are_no_way_around_either() {
        let one = Try::new(GuardOptions::default());
        let guesses: Vec<_> = (0..1000)
            .map(|i| tokio::spawn(one.login(ATTACKER, &format!("user{}", i / 3), &i.to_string())))
            .collect();
        for guess in guesses {
            assert!(guess.await.unwrap().0.is_err());
        }
        let checked = one.checked.load(SeqCst);
        assert!(checked < 60, "{checked} checked");
    }

    #[tokio::test(start_paused = true)]
    async fn a_name_under_attack_stays_open_for_its_owners_neighbourhood() {
        let one = Try::new(GuardOptions::default());
        let home = "203.0.113.1";
        assert!(one.login(home, "alice", "typo").await.0.is_err());
        tokio::time::advance(Duration::from_secs(24 * 3600)).await;
        let attack =
            Try { guard: one.guard.clone(), options: one.options.clone(), checked: one.checked.clone() };
        tokio::spawn(async move {
            for i in 0..12_000 {
                let from = format!("198.51.100.{}", i % 3 + 1);
                tokio::spawn(attack.login(&from, "alice", &i.to_string()));
                sleep(Duration::from_millis(50)).await;
            }
        });
        sleep(Duration::from_secs(120)).await;
        // A neighbour mistypes his own password at this very moment.
        assert!(one.login(home, "bob", "typo").await.0.is_err());
        let (result, time) = one.login(home, "alice", "right").await;
        assert!(result.is_ok() && time < Duration::from_millis(50), "{result:?} after {time:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn an_attack_on_a_name_does_not_keep_its_owner_out() {
        let one = Try::new(GuardOptions::default());
        for i in 0..5000 {
            tokio::spawn(one.login(ATTACKER, "alice", &i.to_string()));
        }
        sleep(Duration::from_secs(3)).await;
        // In the middle of it, and not seen before.
        assert!(one.login("203.0.113.1", "alice", "right").await.1 < Duration::from_millis(50));
    }

    #[tokio::test(start_paused = true)]
    async fn many_connections_of_one_client_get_in_at_once() {
        let one = Try::new(GuardOptions::default());
        let begin = Instant::now();
        let all: Vec<_> = (0..500).map(|_| tokio::spawn(one.login(ATTACKER, "alice", "right"))).collect();
        for login in all {
            assert!(login.await.unwrap().0.is_ok());
        }
        assert!(begin.elapsed() < Duration::from_millis(300), "{:?}", begin.elapsed());
    }

    #[tokio::test(start_paused = true)]
    async fn who_shares_an_address_with_many_others_is_not_slowed_down() {
        let one = Try::new(GuardOptions::default());
        // A provider that puts hundreds of people behind one address. Some of them mistype now and then.
        for i in 0..300 {
            let right = i % 10 != 0;
            let password = if right { "right" } else { "wrong" };
            let (result, time) = one.login("192.0.2.1", &format!("user{i}"), password).await;
            assert_eq!(result.is_ok(), right);
            assert!(!right || time < Duration::from_millis(50), "user{i} waited {time:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn exemptions_neighbours_and_limits() {
        let exempt = vec!["198.51.100.0/24".parse().unwrap()];
        let one = Try::new(GuardOptions { free: 1, exempt, ..Default::default() });
        for i in 0..9 {
            assert!(one.login(ATTACKER, "a", &i.to_string()).await.0.is_err());
            assert!(one.login("2001:db8::1", "b", &i.to_string()).await.0.is_err());
        }
        assert!(one.login(ATTACKER, "c", "right").await.1 < Duration::from_millis(50));
        // The same customer with another address waits, the next one does not.
        assert!(one.login("2001:db8:0:ff::1", "d", "right").await.1 > Duration::from_millis(400));
        assert!(one.login("2001:db8:1::1", "e", "right").await.1 < Duration::from_millis(50));

        let guard = &one.guard;
        for i in 0..WATCHED as u32 + 10 {
            guard.wrong(1, i.into(), IpAddr::V4(i.into()));
        }
        let watched = guard.lock();
        for len in [watched.addresses.len(), watched.names.len(), watched.both.len()] {
            assert!(len <= WATCHED);
        }
        assert!(watched.turns.is_empty());
    }

    #[test]
    fn thousands_of_logins_are_remembered() {
        let guard = Guard::default();
        let marks: Vec<u64> = (0..10_000).map(|i| guard.key.hash_one(i).max(1)).collect();
        marks.iter().for_each(|mark| guard.right(*mark, ATTACKER.parse().unwrap()));
        let lost = marks.iter().filter(|mark| !guard.is_known(**mark)).count();
        assert!(lost < 100, "{lost} of 10,000 forgotten");
    }
}
