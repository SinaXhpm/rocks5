//! Several tries at the same thing, each started a little after the one before.

use std::future::{Future, poll_fn};
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

use tokio::time::{Instant, sleep};

/// Runs the tries side by side and returns the first success. The next one starts after `gap`, or at once
/// when one fails. If all fail, returns every error.
pub(crate) async fn race<T, E, F>(gap: Duration, tries: impl IntoIterator<Item = F>) -> Result<T, Vec<E>>
where
    F: Future<Output = Result<T, E>>,
{
    let mut waiting = tries.into_iter().fuse();
    let mut running = Vec::new();
    let mut errors = Vec::new();
    let mut next = pin!(sleep(gap));
    poll_fn(|cx| {
        loop {
            let before = errors.len();
            let mut i = 0;
            while i < running.len() {
                let one: &mut std::pin::Pin<Box<F>> = &mut running[i];
                match one.as_mut().poll(cx) {
                    Poll::Ready(Ok(value)) => return Poll::Ready(Ok(value)),
                    Poll::Ready(Err(e)) => {
                        errors.push(e);
                        drop(running.swap_remove(i));
                    }
                    Poll::Pending => i += 1,
                }
            }
            let start = errors.len() > before || running.is_empty() || next.as_mut().poll(cx).is_ready();
            if start && let Some(one) = waiting.next() {
                running.push(Box::pin(one));
                next.as_mut().reset(Instant::now() + gap);
                continue;
            }
            if running.is_empty() {
                return Poll::Ready(Err(std::mem::take(&mut errors)));
            }
            return Poll::Pending;
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn run(plan: &[(u64, bool)]) -> (Result<usize, Vec<usize>>, u128) {
        let begin = Instant::now();
        let tries = plan.iter().enumerate().map(|(i, &(ms, good))| async move {
            sleep(Duration::from_millis(ms)).await;
            if good { Ok(i) } else { Err(i) }
        });
        (race(Duration::from_millis(250), tries).await, begin.elapsed().as_millis())
    }

    #[tokio::test(start_paused = true)]
    async fn the_first_success_wins() {
        assert_eq!(run(&[(50, true), (0, true)]).await, (Ok(0), 50));
        // The first hangs: the second starts after the gap.
        assert_eq!(run(&[(9000, true), (30, true)]).await, (Ok(1), 280));
        // The first fails: no reason to wait.
        assert_eq!(run(&[(10, false), (30, true)]).await, (Ok(1), 40));
        // A slow first one can still win.
        assert_eq!(run(&[(300, true), (200, true)]).await, (Ok(0), 300));
        assert_eq!(run(&[(9000, true), (9000, false), (10, true)]).await, (Ok(2), 510));
    }

    #[tokio::test(start_paused = true)]
    async fn all_errors_are_kept() {
        assert_eq!(run(&[(10, false), (20, false)]).await, (Err(vec![0, 1]), 30));
        assert_eq!(run(&[(400, false), (20, false)]).await, (Err(vec![1, 0]), 400));
        assert_eq!(run(&[]).await, (Err(vec![]), 0));
    }
}
