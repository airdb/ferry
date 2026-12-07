use std::time::{Duration, Instant};

/// Connection/response-level bandwidth shaper (Nginx `limit_rate` + `limit_rate_after` parity).
///
/// Example: `limit_after_bytes = 10MB`, `rate_bytes_per_sec = 2MB/s`:
/// The first 10MB transfers at full line speed, after which chunks are smoothly paced at 2MB/s.
#[derive(Debug, Clone)]
pub struct BandwidthLimiter {
    rate_bytes_per_sec: u64,
    limit_after_bytes: u64,
    transferred_bytes: u64,
    throttle_started: Option<Instant>,
}

impl BandwidthLimiter {
    pub fn new(rate_bytes_per_sec: u64, limit_after_bytes: u64) -> Self {
        Self {
            rate_bytes_per_sec,
            limit_after_bytes,
            transferred_bytes: 0,
            throttle_started: None,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.rate_bytes_per_sec > 0
    }

    /// Compute the required sleep duration for sending `chunk_len` bytes at `now`.
    pub fn consume_at(&mut self, chunk_len: usize, now: Instant) -> Duration {
        if self.rate_bytes_per_sec == 0 || chunk_len == 0 {
            return Duration::ZERO;
        }
        self.transferred_bytes = self.transferred_bytes.saturating_add(chunk_len as u64);
        if self.transferred_bytes <= self.limit_after_bytes {
            return Duration::ZERO;
        }

        let started = *self.throttle_started.get_or_insert(now);
        let throttled_bytes = self.transferred_bytes - self.limit_after_bytes;
        let expected_secs = throttled_bytes as f64 / self.rate_bytes_per_sec as f64;
        let expected_dur = Duration::from_secs_f64(expected_secs);
        let actual_dur = now.saturating_duration_since(started);
        expected_dur.saturating_sub(actual_dur)
    }

    /// Async pacing helper: sleeps only when exceeding `limit_after_bytes` and `rate_bytes_per_sec`.
    pub async fn pace(&mut self, chunk_len: usize) {
        let wait = self.consume_at(chunk_len, Instant::now());
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bandwidth_limit_after_and_pacing() {
        // Free first 1000 bytes, then 1000 bytes/sec
        let mut bw = BandwidthLimiter::new(1000, 1000);
        let t0 = Instant::now();
        assert_eq!(bw.consume_at(600, t0), Duration::ZERO);
        assert_eq!(bw.consume_at(400, t0), Duration::ZERO);
        // Next 500 bytes exceeds allowance -> 0.5s pacing
        let d = bw.consume_at(500, t0);
        assert!(d >= Duration::from_millis(490) && d <= Duration::from_millis(510));
    }
}
