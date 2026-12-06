//! A token bucket for per-tunnel speed limits. Bursts up to one second's
//! worth; a sender that goes over waits for exactly the deficit.

use std::sync::Mutex;
use std::time::{Duration, Instant};

pub struct Bucket {
    rate: f64,
    inner: Mutex<(f64, Instant)>,
}

impl Bucket {
    /// `bytes_per_sec` 0 means no limit.
    pub fn new(bytes_per_sec: u32) -> Self {
        let rate = f64::from(bytes_per_sec);
        Bucket { rate, inner: Mutex::new((rate, Instant::now())) }
    }

    /// Accounts for `n` bytes, sleeping first if the bucket is in deficit.
    pub async fn take(&self, n: usize) {
        if self.rate == 0.0 {
            return;
        }
        let wait = {
            let mut g = self.inner.lock().unwrap();
            let (tokens, last) = &mut *g;
            let now = Instant::now();
            *tokens = (*tokens + now.duration_since(*last).as_secs_f64() * self.rate).min(self.rate);
            *last = now;
            *tokens -= n as f64;
            (*tokens < 0.0).then(|| Duration::from_secs_f64(-*tokens / self.rate))
        };
        if let Some(w) = wait {
            tokio::time::sleep(w).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unlimited_never_waits_and_limited_paces() {
        let free = Bucket::new(0);
        let t = Instant::now();
        for _ in 0..1000 {
            free.take(1 << 20).await;
        }
        assert!(t.elapsed() < Duration::from_millis(50));

        // 100 KB/s: the first 100 KB is the burst, the next 50 KB takes ~0.5 s.
        let b = Bucket::new(100_000);
        let t = Instant::now();
        b.take(100_000).await;
        b.take(50_000).await;
        let e = t.elapsed();
        assert!(e >= Duration::from_millis(450) && e < Duration::from_millis(900), "{e:?}");
    }
}
