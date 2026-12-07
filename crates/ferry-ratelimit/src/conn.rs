use dashmap::DashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// Thread-safe per-key concurrent connection limiter (Nginx `limit_conn` parity).
/// Uses RAII `ConnGuard` so active connection counters are guaranteed to decrement on drop.
#[derive(Clone, Default)]
pub struct ConnLimiter {
    counts: Arc<DashMap<String, Arc<AtomicU64>>>,
}

impl ConnLimiter {
    pub fn new() -> Self {
        Self {
            counts: Arc::new(DashMap::new()),
        }
    }

    pub fn try_acquire(&self, key: &str, max_conns: u64) -> Option<ConnGuard> {
        if max_conns == 0 {
            return None;
        }
        let counter = self
            .counts
            .entry(key.to_string())
            .or_insert_with(|| Arc::new(AtomicU64::new(0)))
            .clone();

        loop {
            let cur = counter.load(Ordering::Acquire);
            if cur >= max_conns {
                return None;
            }
            if counter
                .compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(ConnGuard {
                    counts: Arc::clone(&self.counts),
                    key: key.to_string(),
                    counter,
                });
            }
        }
    }

    pub fn active(&self, key: &str) -> u64 {
        self.counts
            .get(key)
            .map(|c| c.load(Ordering::Relaxed))
            .unwrap_or(0)
    }
}

pub struct ConnGuard {
    counts: Arc<DashMap<String, Arc<AtomicU64>>>,
    key: String,
    counter: Arc<AtomicU64>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let prev = self.counter.fetch_sub(1, Ordering::AcqRel);
        if prev <= 1 {
            // Opportunistically clean up zero-count keys when uncontended
            self.counts
                .remove_if(&self.key, |_, c| c.load(Ordering::Acquire) == 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_conn_limiter_raii_drop() {
        let limiter = ConnLimiter::new();
        let g1 = limiter.try_acquire("1.2.3.4", 2).expect("1st allowed");
        let g2 = limiter.try_acquire("1.2.3.4", 2).expect("2nd allowed");
        assert!(limiter.try_acquire("1.2.3.4", 2).is_none());
        assert_eq!(limiter.active("1.2.3.4"), 2);

        drop(g1);
        assert_eq!(limiter.active("1.2.3.4"), 1);
        let _g3 = limiter.try_acquire("1.2.3.4", 2).expect("3rd allowed after drop");
        drop(g2);
        drop(_g3);
        assert_eq!(limiter.active("1.2.3.4"), 0);
    }
}
