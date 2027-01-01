//! Holds the streams of one session to a byte rate. What is over it waits,
//! so the socket it came from is not read, and TCP slows its sender down.

use std::sync::Mutex;
use std::time::Duration;

use tokio::sync::Notify;
use tokio::time::{Instant, sleep};

/// A byte rate, with a burst that may go faster.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rate {
    /// Bytes a second, in each direction. Zero counts as one.
    pub bytes_per_sec: u64,
    /// Bytes that may pass at once after a pause.
    pub burst: u64,
}

/// One session's rate, each way on its own.
pub(super) struct Pace {
    pub to_client: Bucket,
    pub from_client: Bucket,
}

impl Pace {
    pub fn new(rate: Option<Rate>) -> Self {
        Pace {
            to_client: Bucket::new(rate),
            from_client: Bucket::new(rate),
        }
    }

    pub fn set(&self, rate: Option<Rate>) {
        self.to_client.set(rate);
        self.from_client.set(rate);
    }
}

pub(super) struct Bucket {
    state: Mutex<State>,
    changed: Notify,
}

/// Bytes are counted over the session's whole life: those asked for so far,
/// and those allowed so far. Whoever asks passes once the second count has
/// reached what the first one was for them, so everybody gets their turn in
/// order.
struct State {
    rate: Option<Rate>,
    asked: f64,
    allowed: f64,
    at: Instant,
}

impl State {
    fn refill(&mut self, rate: Rate) {
        let now = Instant::now();
        let passed = now.duration_since(self.at).as_secs_f64();
        self.at = now;
        let most = self.asked + rate.burst as f64;
        self.allowed = (self.allowed + passed * per_sec(rate)).min(most);
    }
}

fn per_sec(rate: Rate) -> f64 {
    rate.bytes_per_sec.max(1) as f64
}

impl Bucket {
    fn new(rate: Option<Rate>) -> Self {
        Bucket {
            state: Mutex::new(State {
                rate,
                asked: 0.0,
                allowed: rate.map_or(0.0, |rate| rate.burst as f64),
                at: Instant::now(),
            }),
            changed: Notify::new(),
        }
    }

    fn set(&self, rate: Option<Rate>) {
        let mut state = self.state.lock().unwrap();
        if state.rate == rate {
            return;
        }
        match (state.rate, rate) {
            (Some(old), _) => state.refill(old),
            // Nothing was counted until now.
            (None, Some(new)) => {
                state.at = Instant::now();
                state.allowed = state.asked + new.burst as f64;
            }
            (None, None) => {}
        }
        state.rate = rate;
        drop(state);
        self.changed.notify_waiters();
    }

    /// Waits until `bytes` more may pass.
    pub async fn take(&self, bytes: usize) {
        let mut turn = None;
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let wait = {
                let mut state = self.state.lock().unwrap();
                let Some(rate) = state.rate else { return };
                state.refill(rate);
                let turn = *turn.get_or_insert_with(|| {
                    state.asked += bytes as f64;
                    state.asked
                });
                let missing = turn - state.allowed;
                if missing <= 0.0 {
                    return;
                }
                // Rounded up, or the last wait could be none at all.
                Duration::from_secs_f64(missing / per_sec(rate)) + Duration::from_millis(1)
            };
            tokio::select! {
                () = sleep(wait) => {}
                () = changed => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn rate(bytes_per_sec: u64, burst: u64) -> Option<Rate> {
        Some(Rate {
            bytes_per_sec,
            burst,
        })
    }

    async fn took(bucket: &Bucket, times: usize, bytes: usize) -> u128 {
        let start = Instant::now();
        for _ in 0..times {
            bucket.take(bytes).await;
        }
        start.elapsed().as_millis()
    }

    fn near(got: u128, want: u128) {
        assert!((want..want + want / 20 + 20).contains(&got), "{got} ms");
    }

    #[tokio::test(start_paused = true)]
    async fn a_burst_passes_and_the_rest_keeps_the_rate() {
        let bucket = Bucket::new(rate(1000, 5000));
        assert_eq!(took(&bucket, 5, 1000).await, 0);
        near(took(&bucket, 10, 1000).await, 10_000);
        // A pause earns the burst again, and no more than that.
        sleep(Duration::from_secs(3600)).await;
        assert_eq!(took(&bucket, 5, 1000).await, 0);
        near(took(&bucket, 1, 1000).await, 1000);
        // More at once than the burst has room for still passes.
        near(took(&bucket, 1, 20_000).await, 20_000);
    }

    #[tokio::test(start_paused = true)]
    async fn streams_share_the_rate() {
        let bucket = Arc::new(Bucket::new(rate(1000, 0)));
        let streams: Vec<_> = (0..4)
            .map(|_| {
                let bucket = bucket.clone();
                tokio::spawn(async move { took(&bucket, 10, 100).await })
            })
            .collect();
        for stream in streams {
            let took = stream.await.unwrap();
            assert!((3700..4100).contains(&took), "{took} ms");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_new_rate_counts_for_who_waits_already() {
        let bucket = Arc::new(Bucket::new(rate(1, 0)));
        let waiting = tokio::spawn({
            let bucket = bucket.clone();
            async move { took(&bucket, 1, 10_000).await }
        });
        sleep(Duration::from_secs(1)).await;
        bucket.set(rate(10_000, 0));
        near(waiting.await.unwrap(), 2000);
        let waiting = tokio::spawn({
            let bucket = bucket.clone();
            async move { took(&bucket, 1, 1_000_000).await }
        });
        sleep(Duration::from_secs(1)).await;
        bucket.set(None);
        near(waiting.await.unwrap(), 1000);
        bucket.set(rate(1000, 1000));
        assert_eq!(took(&bucket, 1, 1000).await, 0);
        near(took(&bucket, 1, 1000).await, 1000);
    }
}
