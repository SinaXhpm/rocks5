//! From names to addresses: the plug-in point, the system's resolver, and a cache for any of them.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::{OnceCell, Semaphore};
use tokio::time::{Instant, timeout};

use crate::BoxFuture;

/// Why a name has no address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupError {
    /// The name does not exist, or has no address.
    NoSuchName,
    /// No resolver gave an answer.
    Failed,
}

impl fmt::Display for LookupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoSuchName => "no such name",
            Self::Failed => "the name could not be looked up",
        })
    }
}

impl std::error::Error for LookupError {}

/// The addresses of a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The addresses, at least one.
    pub addresses: Vec<IpAddr>,
    /// How long they may be kept.
    pub keep: Duration,
}

/// Looks names up. Implement it to bring your own resolver.
pub trait Resolve: Send + Sync {
    /// Finds the addresses of a name.
    fn lookup<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Found, LookupError>>;
}

/// The operating system's resolver. It uses the machine's settings and the hosts file.
#[derive(Debug)]
pub struct SystemResolver {
    /// Every lookup takes a thread while it runs.
    threads: Arc<Semaphore>,
}

impl Default for SystemResolver {
    fn default() -> Self {
        Self { threads: Arc::new(Semaphore::new(64)) }
    }
}

impl Resolve for SystemResolver {
    fn lookup<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Found, LookupError>> {
        Box::pin(async move {
            let thread = self.threads.clone().acquire_owned().await.map_err(|_| LookupError::Failed)?;
            let name = name.to_owned();
            let asked = tokio::task::spawn_blocking(move || {
                // Given back when the system has answered, not when we stop waiting. Otherwise a dead
                // resolver would take one thread after the other, also from those who write to disk.
                let _thread = thread;
                (name.as_str(), 0).to_socket_addrs().map(Iterator::collect::<Vec<_>>)
            });
            let found = asked.await.map_err(|_| LookupError::Failed)?.map_err(|e| classify(&e))?;
            let mut addresses: Vec<IpAddr> = Vec::new();
            for addr in found {
                if !addresses.contains(&addr.ip()) {
                    addresses.push(addr.ip());
                }
            }
            // The system does not say how long an answer is good for.
            let keep = Duration::from_secs(60);
            if addresses.is_empty() { Err(LookupError::NoSuchName) } else { Ok(Found { addresses, keep }) }
        })
    }
}

/// Tells "this name does not exist" from "nobody could say". The system has codes for that, but they arrive here
/// as text only.
fn classify(e: &std::io::Error) -> LookupError {
    let text = e.to_string();
    // glibc, musl, the BSDs and macOS, Windows.
    let gone = [
        "not known",
        "No address associated",
        "does not resolve",
        "has no usable address",
        "nodename nor servname",
        "No such host",
    ];
    if gone.iter().any(|one| text.contains(one)) { LookupError::NoSuchName } else { LookupError::Failed }
}

/// Settings of the name cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheOptions {
    /// The most names to remember.
    pub names: usize,
    /// The longest a lookup may take.
    pub timeout: Duration,
    /// Keep an answer at least this long.
    pub shortest: Duration,
    /// Keep an answer at most this long.
    pub longest: Duration,
    /// How long to remember that a lookup failed.
    pub failure: Duration,
}

impl Default for CacheOptions {
    fn default() -> Self {
        Self {
            names: 10_000,
            timeout: Duration::from_secs(5),
            shortest: Duration::from_secs(10),
            longest: Duration::from_secs(3600),
            failure: Duration::from_secs(5),
        }
    }
}

/// How long an old answer may stand in when the resolvers do not answer, and how long until the next try.
const STALE: (Duration, Duration) = (Duration::from_secs(24 * 3600), Duration::from_secs(30));

/// How many addresses of each kind are kept for a name. Whoever runs its DNS server could send thousands.
const MOST_ADDRESSES: usize = 16;

/// Lookups at the same time, whoever asks.
const AT_ONCE: usize = 256;

type Answer = Result<Arc<[IpAddr]>, LookupError>;

/// Remembers answers. Many lookups of the same name at once become one.
pub(crate) struct Cache {
    resolver: Box<dyn Resolve>,
    turns: Semaphore,
    options: CacheOptions,
    slots: Mutex<HashMap<Box<str>, Arc<Slot>>>,
}

#[derive(Default)]
struct Slot {
    answer: OnceCell<Kept>,
    /// The last good answer before this one, and when a resolver's word for it ended.
    old: Option<(Arc<[IpAddr]>, Instant)>,
}

struct Kept {
    answer: Answer,
    until: Instant,
    /// For an old answer that stands in: when it would have ended.
    ended: Option<Instant>,
}

impl Slot {
    /// Worth using: the answer is good, or someone is fetching it.
    fn is_fresh(&self, now: Instant) -> bool {
        self.answer.get().is_none_or(|kept| kept.until > now)
    }

    fn last_good(&self) -> Option<(Arc<[IpAddr]>, Instant)> {
        match self.answer.get() {
            Some(Kept { answer: Ok(addresses), until, ended }) => {
                Some((addresses.clone(), ended.unwrap_or(*until)))
            }
            _ => self.old.clone(),
        }
    }
}

impl Cache {
    pub(crate) fn new(resolver: Box<dyn Resolve>, options: CacheOptions) -> Self {
        Self { resolver, turns: Semaphore::new(AT_ONCE), options, slots: Mutex::default() }
    }

    pub(crate) fn lookup(self: &Arc<Self>, name: &str) -> impl Future<Output = Answer> + Send + 'static {
        let name: Box<str> = name.trim_end_matches('.').to_ascii_lowercase().into();
        let this = self.clone();
        // "." and its like name nothing with an address. No resolver is ever asked for an empty name.
        let slot = (!name.is_empty()).then(|| self.slot(&name));
        async move {
            let Some(slot) = slot else { return Err(LookupError::NoSuchName) };
            // If whoever asked first goes away, the next one waiting takes over.
            slot.answer.get_or_init(|| this.fetch(&name, &slot.old)).await.answer.clone()
        }
    }

    fn slot(&self, name: &str) -> Arc<Slot> {
        let now = Instant::now();
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        let old = match slots.get(name) {
            Some(slot) if slot.is_fresh(now) => return slot.clone(),
            Some(slot) => slot.last_good().filter(|(_, ended)| now < *ended + STALE.0),
            None => None,
        };
        if slots.len() >= self.options.names.max(1) {
            slots.retain(|_, slot| slot.is_fresh(now));
            // Still full of good answers: drop some. A hash map has no order, so any will do.
            let mut spare = (slots.len() + 1).saturating_sub(self.options.names.max(1) * 7 / 8);
            slots.retain(|_, _| {
                let drop = spare > 0;
                spare -= usize::from(drop);
                !drop
            });
        }
        let slot = Arc::new(Slot { answer: OnceCell::new(), old });
        slots.insert(name.into(), slot.clone());
        slot
    }

    async fn fetch(&self, name: &str, old: &Option<(Arc<[IpAddr]>, Instant)>) -> Kept {
        let lookup = async {
            let _turn = self.turns.acquire().await;
            self.resolver.lookup(name).await
        };
        let found = timeout(self.options.timeout, lookup).await;
        let now = Instant::now();
        // Settings can ask for more time than a clock can hold.
        let after = |time| now.checked_add(time).unwrap_or(now + STALE.0);
        let failure = after(self.options.failure);
        match found.unwrap_or(Err(LookupError::Failed)) {
            Ok(Found { mut addresses, keep }) if !addresses.is_empty() => {
                let mut count = [0; 2];
                addresses.retain(|ip| {
                    let count = &mut count[usize::from(ip.is_ipv6())];
                    *count += 1;
                    *count <= MOST_ADDRESSES
                });
                let keep = keep.clamp(self.options.shortest, self.options.longest.max(self.options.shortest));
                Kept { answer: Ok(addresses.into()), until: after(keep), ended: None }
            }
            Err(LookupError::Failed) if let Some((addresses, ended)) = old => {
                Kept { answer: Ok(addresses.clone()), until: now + STALE.1, ended: Some(*ended) }
            }
            Ok(_) => Kept { answer: Err(LookupError::NoSuchName), until: failure, ended: None },
            Err(e) => Kept { answer: Err(e), until: failure, ended: None },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::SeqCst};

    #[derive(Default, Clone)]
    struct Fake {
        asked: Arc<AtomicU32>,
        broken: Arc<AtomicBool>,
    }

    impl Resolve for Fake {
        fn lookup<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<Found, LookupError>> {
            Box::pin(async move {
                let n = self.asked.fetch_add(1, SeqCst);
                tokio::time::sleep(Duration::from_millis(20)).await;
                if self.broken.load(SeqCst) {
                    return Err(LookupError::Failed);
                }
                if name.starts_with("no") {
                    return Err(LookupError::NoSuchName);
                }
                Ok(Found { addresses: vec![IpAddr::V4(n.into())], keep: Duration::from_secs(60) })
            })
        }
    }

    fn cache(names: usize) -> (Arc<Cache>, Fake) {
        let fake = Fake::default();
        (Arc::new(Cache::new(Box::new(fake.clone()), CacheOptions { names, ..Default::default() })), fake)
    }

    #[tokio::test(start_paused = true)]
    async fn one_question_for_many_and_a_new_one_later() {
        let (cache, fake) = cache(100);
        let all: Vec<_> = (0..50).map(|_| tokio::spawn(cache.lookup("A.example."))).collect();
        // The first to ask gives up.
        all[0].abort();
        for one in all.into_iter().skip(1) {
            assert!(one.await.unwrap().is_ok());
        }
        assert!(fake.asked.load(SeqCst) <= 2);
        let asked = fake.asked.load(SeqCst);
        cache.lookup("a.example").await.unwrap();
        assert_eq!(fake.asked.load(SeqCst), asked);
        tokio::time::advance(Duration::from_secs(61)).await;
        cache.lookup("a.example").await.unwrap();
        assert_eq!(fake.asked.load(SeqCst), asked + 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_name_of_dots_only_is_nothing_to_ask_about() {
        let (cache, fake) = cache(100);
        for name in [".", "..", "..."] {
            assert_eq!(cache.lookup(name).await, Err(LookupError::NoSuchName));
        }
        assert_eq!(fake.asked.load(SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn failures_are_short_and_old_answers_stand_in() {
        let (cache, fake) = cache(100);
        let first = cache.lookup("a.example").await.unwrap();
        assert_eq!(cache.lookup("no.example").await, Err(LookupError::NoSuchName));
        assert_eq!(cache.lookup("no.example").await, Err(LookupError::NoSuchName));
        assert_eq!(fake.asked.load(SeqCst), 2);
        fake.broken.store(true, SeqCst);
        tokio::time::advance(Duration::from_secs(3600)).await;
        assert_eq!(cache.lookup("a.example").await, Ok(first.clone()));
        tokio::time::advance(Duration::from_secs(31)).await;
        assert_eq!(cache.lookup("a.example").await, Ok(first));
        assert_eq!(cache.lookup("b.example").await, Err(LookupError::Failed));
        // Asking again and again does not keep it alive for ever.
        for _ in 0..24 {
            tokio::time::advance(Duration::from_secs(3600)).await;
            let _ = cache.lookup("a.example").await;
        }
        assert_eq!(cache.lookup("a.example").await, Err(LookupError::Failed));
    }

    #[tokio::test(start_paused = true)]
    async fn the_size_is_limited() {
        let (cache, _) = cache(50);
        for i in 0..500 {
            cache.lookup(&format!("{i}.example")).await.unwrap();
            assert!(cache.slots.lock().unwrap().len() <= 50);
        }
    }

    #[tokio::test]
    async fn a_name_with_thousands_of_addresses_keeps_a_few() {
        struct Huge;
        impl Resolve for Huge {
            fn lookup<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Found, LookupError>> {
                let v6 = (0..6000_u128).map(|i| IpAddr::V6((i + 1).into()));
                let v4 = (0..6000_u32).map(|i| IpAddr::V4((i + 1).into()));
                let found = Found { addresses: v6.chain(v4).collect(), keep: Duration::from_secs(60) };
                Box::pin(std::future::ready(Ok(found)))
            }
        }
        let cache = Arc::new(Cache::new(Box::new(Huge), CacheOptions::default()));
        let found = cache.lookup("many.example").await.unwrap();
        // Of both kinds, or a server without IPv6 would be left with nothing.
        let v6 = found.iter().filter(|ip| ip.is_ipv6()).count();
        assert_eq!((v6, found.len()), (MOST_ADDRESSES, 2 * MOST_ADDRESSES));
    }

    #[tokio::test]
    async fn the_system_says_when_a_name_does_not_exist() {
        // ".invalid" never exists, and no packet has to leave the machine to know it. Without a resolver, the
        // answer is "nobody could say".
        let found = SystemResolver::default().lookup("rocks5.invalid").await;
        assert!(found.is_err());
        for (text, wanted) in [
            ("failed to lookup address information: Name or service not known", LookupError::NoSuchName),
            ("failed to lookup address information: Name does not resolve", LookupError::NoSuchName),
            (
                "failed to lookup address information: Temporary failure in name resolution",
                LookupError::Failed,
            ),
            ("failed to lookup address information: Try again", LookupError::Failed),
        ] {
            assert_eq!(classify(&std::io::Error::other(text)), wanted, "{text}");
        }
    }

    #[tokio::test]
    async fn the_system_knows_localhost() {
        let found = SystemResolver::default().lookup("localhost").await.unwrap();
        assert!(found.addresses.iter().all(IpAddr::is_loopback));
    }
}
