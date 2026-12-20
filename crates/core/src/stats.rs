//! Counters about the whole server, and a brake for log lines.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

/// A number that only goes up.
#[derive(Debug, Default)]
pub struct Counter(AtomicU64);

impl Counter {
    /// The count so far.
    #[must_use]
    pub fn get(&self) -> u64 {
        self.0.load(Relaxed)
    }

    pub(crate) fn add(&self, n: u64) {
        self.0.fetch_add(n, Relaxed);
    }
}

macro_rules! counters {
    ($($(#[$doc:meta])* $name:ident),* $(,)?) => {
        /// What happened since the engine started. None of it says who did what.
        #[derive(Debug, Default)]
        pub struct Stats {
            $($(#[$doc])* pub $name: Counter,)*
        }

        impl Stats {
            /// Every counter with its name.
            #[must_use]
            pub fn all(&self) -> Vec<(&'static str, u64)> {
                vec![$((stringify!($name), self.$name.get())),*]
            }
        }
    };
}

counters! {
    /// Connections accepted.
    connections,
    /// Connections closed at once because the server was full.
    full,
    /// Clients that hung up before asking for anything.
    gone,
    /// Clients that took too long to ask.
    slow,
    /// Clients that sent something else.
    garbage,
    /// Clients that had not said what they want when newer ones needed the room.
    crowded,
    /// Refused logins and accounts.
    denied,
    /// Requests that failed.
    failed,
    /// Sessions that relayed data.
    relayed,
    /// Of these, cut by this server: a limit, an end date, a shutdown.
    stopped,
    /// Bytes from clients, of sessions that are over.
    bytes_up,
    /// Bytes to clients, of sessions that are over.
    bytes_down,
    /// UDP packets from someone who is not the client.
    udp_stranger,
    /// UDP packets without a proper header.
    udp_malformed,
    /// UDP packets the rules forbid.
    udp_denied,
    /// UDP packets lost: too fast, too large, or no room.
    udp_dropped,
    /// Traffic reports the ledger did not take.
    report_errors,
}

/// Lets one line through per period and counts the others.
#[derive(Debug)]
pub struct Brake {
    period: Duration,
    start: Instant,
    /// Milliseconds since `start` from which on the next line may pass.
    next: AtomicU64,
    held: AtomicU64,
}

impl Brake {
    /// A brake with this period.
    #[must_use]
    pub fn new(period: Duration) -> Self {
        Self { period, start: Instant::now(), next: AtomicU64::new(0), held: AtomicU64::new(0) }
    }

    /// Whether to log now, and how many lines were held back before.
    pub fn pass(&self) -> Option<u64> {
        let now = self.start.elapsed().as_millis() as u64;
        let next = self.next.load(Relaxed);
        let after = now + self.period.as_millis() as u64;
        if now >= next && self.next.compare_exchange(next, after, Relaxed, Relaxed).is_ok() {
            return Some(self.held.swap(0, Relaxed));
        }
        self.held.fetch_add(1, Relaxed);
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_line_per_period() {
        let brake = Brake::new(Duration::from_millis(30));
        assert_eq!(brake.pass(), Some(0));
        assert_eq!((brake.pass(), brake.pass()), (None, None));
        std::thread::sleep(Duration::from_millis(40));
        assert_eq!((brake.pass(), brake.pass()), (Some(2), None));
    }

    #[test]
    fn every_counter_has_a_name() {
        let stats = Stats::default();
        stats.full.add(3);
        assert_eq!(stats.all()[1], ("full", 3));
    }
}
