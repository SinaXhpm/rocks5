//! Where clients wait until they have said what they want.
//!
//! When the server is full, the client that has been here longest makes room for a new one, so that thousands
//! of silent connections cannot keep out those that get on with it. Who has only just come stays: after a
//! restart everybody returns at once, and if they pushed each other out, nobody would ever get in.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::Instant;

/// Nobody is sent away sooner. Even over a slow line, saying hello takes less.
const PATIENCE: Duration = Duration::from_secs(2);
/// How many entries there may be before the dead ones are looked for.
const SWEEP: usize = 1024;

#[derive(Debug)]
pub(crate) struct Lobby(Mutex<Queue>);

#[derive(Debug)]
struct Queue {
    /// In order of arrival. Clients that have left stay as dead entries for a while.
    waiting: VecDeque<(Weak<Notify>, Instant)>,
    sweep_at: usize,
}

/// A client's place. It is free again when this is dropped.
#[derive(Debug)]
pub(crate) struct Waiting(Arc<Notify>);

impl Default for Lobby {
    fn default() -> Self {
        Self(Mutex::new(Queue { waiting: VecDeque::new(), sweep_at: SWEEP }))
    }
}

impl Lobby {
    pub(crate) fn enter(&self) -> Waiting {
        let place = Arc::new(Notify::new());
        let mut queue = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        queue.drop_dead();
        if queue.waiting.len() >= queue.sweep_at {
            queue.waiting.retain(|(one, _)| one.strong_count() > 0);
            // Twice as many as there are now, so that looking through all of them stays rare.
            queue.sweep_at = SWEEP.max(queue.waiting.len() * 2);
        }
        queue.waiting.push_back((Arc::downgrade(&place), Instant::now()));
        Waiting(place)
    }

    /// Sends the oldest client away. False if nobody has been here long enough.
    pub(crate) fn make_room(&self) -> bool {
        let mut queue = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        queue.drop_dead();
        let Some((oldest, _)) = queue.waiting.pop_front_if(|(_, since)| since.elapsed() >= PATIENCE) else {
            return false;
        };
        match oldest.upgrade() {
            Some(oldest) => oldest.notify_one(),
            // It has left by itself this very moment.
            None => return true,
        }
        true
    }
}

impl Queue {
    fn drop_dead(&mut self) {
        while self.waiting.front().is_some_and(|(oldest, _)| oldest.strong_count() == 0) {
            self.waiting.pop_front();
        }
    }
}

impl Waiting {
    /// Completes when the client has to leave.
    pub(crate) async fn sent_away(&self) {
        self.0.notified().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::{advance, timeout};

    async fn is_sent_away(place: &Waiting) -> bool {
        timeout(Duration::from_millis(1), place.sent_away()).await.is_ok()
    }

    #[tokio::test(start_paused = true)]
    async fn the_oldest_makes_room_but_not_too_soon() {
        let lobby = Lobby::default();
        assert!(!lobby.make_room());
        let mut places: Vec<_> = (0..3).map(|_| lobby.enter()).collect();
        assert!(!lobby.make_room());
        advance(PATIENCE).await;
        places.push(lobby.enter());
        // The first leaves by itself, so the second is the oldest.
        drop(places.remove(0));
        assert!(lobby.make_room() && is_sent_away(&places[0]).await);
        assert!(lobby.make_room() && is_sent_away(&places[1]).await);
        // The last one has only just come.
        assert!(!lobby.make_room() && !is_sent_away(&places[2]).await);
    }

    #[test]
    fn who_has_left_takes_no_space() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        runtime.block_on(async {
            let lobby = Lobby::default();
            // One stays at the front, so the others cannot simply be taken off it.
            let _first = lobby.enter();
            for _ in 0..50_000 {
                drop(lobby.enter());
                assert!(lobby.0.lock().unwrap().waiting.len() <= SWEEP);
            }
        });
    }
}
