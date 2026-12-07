use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Algorithm {
    #[default]
    TokenBucket,
    /// Generic Cell Rate Algorithm (Leaky Bucket, Nginx `limit_req` parity)
    Gcra,
    /// Weighted two-bucket sliding window counter (O(1) memory, smooth boundaries)
    SlidingWindow,
}

#[derive(Debug, Clone)]
pub struct RateLimitSpec {
    pub algorithm: Algorithm,
    /// Allowed requests (or cost units) per second
    pub rps: f64,
    /// Extra burst capacity (for TokenBucket / GCRA)
    pub burst: u64,
    /// Window length in seconds (used by SlidingWindow; defaults to 1s)
    pub window_secs: u64,
    /// For GCRA: if false, burst excess within capacity returns a pacing `delay` instead of immediate pass
    pub nodelay: bool,
    /// Upper bound on distinct tracked keys to prevent memory OOM under IP flood/DDoS
    pub max_entries: usize,
    /// Idle TTL for evicting stale keys
    pub entry_ttl: Duration,
}

impl Default for RateLimitSpec {
    fn default() -> Self {
        Self {
            algorithm: Algorithm::TokenBucket,
            rps: 100.0,
            burst: 200,
            window_secs: 1,
            nodelay: true,
            max_entries: 100_000,
            entry_ttl: Duration::from_secs(300),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RateLimitDecision {
    Allowed {
        limit: u64,
        remaining: u64,
        reset_secs: u64,
        /// Non-zero when GCRA `nodelay = false` requests smooth pacing
        delay: Duration,
    },
    Rejected {
        limit: u64,
        retry_after_secs: u64,
        reason: &'static str,
    },
}

impl RateLimitDecision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, RateLimitDecision::Allowed { .. })
    }
}

#[derive(Debug, Clone)]
enum BucketState {
    TokenBucket {
        tokens: f64,
        last_refill: Instant,
    },
    Gcra {
        /// Theoretical Arrival Time
        tat: Instant,
    },
    SlidingWindow {
        window_start: Instant,
        prev_count: u64,
        curr_count: u64,
    },
}

#[derive(Debug, Clone)]
struct Entry {
    state: BucketState,
    last_seen: Instant,
}

pub struct RateLimiter {
    spec: RateLimitSpec,
    entries: DashMap<String, Entry>,
    ops_counter: AtomicU64,
}

impl RateLimiter {
    pub fn new(mut spec: RateLimitSpec) -> Self {
        if spec.window_secs == 0 {
            spec.window_secs = 1;
        }
        if spec.max_entries == 0 {
            spec.max_entries = 100_000;
        }
        if spec.burst == 0 && spec.rps > 0.0 {
            spec.burst = spec.rps.ceil().max(1.0) as u64;
        }
        Self {
            spec,
            entries: DashMap::new(),
            ops_counter: AtomicU64::new(0),
        }
    }

    pub fn spec(&self) -> &RateLimitSpec {
        &self.spec
    }

    pub fn tracked_keys(&self) -> usize {
        self.entries.len()
    }

    /// Check 1 unit against the given key
    pub fn check(&self, key: &str) -> RateLimitDecision {
        self.check_n(key, 1)
    }

    /// Cost-based check (e.g., `cost = 1` for HTTP request, or `cost = tokens` for AI/LLM Gateway)
    pub fn check_n(&self, key: &str, cost: u64) -> RateLimitDecision {
        self.check_n_at(key, cost, Instant::now())
    }

    pub fn check_n_at(&self, key: &str, cost: u64, now: Instant) -> RateLimitDecision {
        if self.spec.rps <= 0.0 || cost == 0 {
            return RateLimitDecision::Allowed {
                limit: u64::MAX,
                remaining: u64::MAX,
                reset_secs: 0,
                delay: Duration::ZERO,
            };
        }

        // Periodic / threshold stale eviction to bound memory
        let ops = self.ops_counter.fetch_add(1, Ordering::Relaxed);
        if self.entries.len() > self.spec.max_entries || (ops & 0xfff) == 0 {
            self.evict_stale(now);
        }

        // If still over hard cap and key is new, drop oldest/stale or reject safely
        if self.entries.len() >= self.spec.max_entries && !self.entries.contains_key(key) {
            self.evict_excess();
        }

        match self.spec.algorithm {
            Algorithm::TokenBucket => self.eval_token_bucket(key, cost, now),
            Algorithm::Gcra => self.eval_gcra(key, cost, now),
            Algorithm::SlidingWindow => self.eval_sliding_window(key, cost, now),
        }
    }

    fn eval_token_bucket(&self, key: &str, cost: u64, now: Instant) -> RateLimitDecision {
        let cap = self.spec.burst.max(1) as f64;
        let cost_f = cost as f64;
        let limit = self.spec.burst.max(self.spec.rps.ceil() as u64);

        let mut entry = self.entries.entry(key.to_string()).or_insert_with(|| Entry {
            state: BucketState::TokenBucket {
                tokens: cap,
                last_refill: now,
            },
            last_seen: now,
        });
        entry.last_seen = now;

        if let BucketState::TokenBucket {
            tokens,
            last_refill,
        } = &mut entry.state
        {
            let elapsed = now.saturating_duration_since(*last_refill).as_secs_f64();
            *tokens = (*tokens + elapsed * self.spec.rps).min(cap);
            *last_refill = now;

            if *tokens >= cost_f {
                *tokens -= cost_f;
                let remaining = tokens.floor().max(0.0) as u64;
                let reset_secs = ((cap - *tokens) / self.spec.rps).ceil().max(0.0) as u64;
                RateLimitDecision::Allowed {
                    limit,
                    remaining,
                    reset_secs,
                    delay: Duration::ZERO,
                }
            } else {
                let deficit = cost_f - *tokens;
                let retry_after_secs = (deficit / self.spec.rps).ceil().max(1.0) as u64;
                RateLimitDecision::Rejected {
                    limit,
                    retry_after_secs,
                    reason: "token_bucket_exhausted",
                }
            }
        } else {
            unreachable!("mismatched bucket state")
        }
    }

    fn eval_gcra(&self, key: &str, cost: u64, now: Instant) -> RateLimitDecision {
        // Emission interval T = 1 / rps; burst tolerance tau = (burst - 1) * T
        let emission = Duration::from_secs_f64(1.0 / self.spec.rps);
        let increment = emission.mul_f64(cost as f64);
        let burst_slots = self.spec.burst.max(1);
        let delay_variation_tolerance = emission.mul_f64(burst_slots.saturating_sub(1) as f64);
        let limit = burst_slots;

        let mut entry = self.entries.entry(key.to_string()).or_insert_with(|| Entry {
            state: BucketState::Gcra { tat: now },
            last_seen: now,
        });
        entry.last_seen = now;

        if let BucketState::Gcra { tat } = &mut entry.state {
            let base_tat = if *tat < now { now } else { *tat };
            let new_tat = base_tat + increment;
            let allow_at = new_tat.checked_sub(delay_variation_tolerance + emission);

            // Standard GCRA check: allow if (base_tat - now) <= delay_variation_tolerance
            let wait_before_burst = base_tat.saturating_duration_since(now);
            let max_allowed_wait = delay_variation_tolerance;

            if wait_before_burst > max_allowed_wait {
                let retry_dur = wait_before_burst - max_allowed_wait;
                let retry_after_secs = retry_dur.as_secs_f64().ceil().max(1.0) as u64;
                return RateLimitDecision::Rejected {
                    limit,
                    retry_after_secs,
                    reason: "gcra_rate_exceeded",
                };
            }

            let _ = allow_at;
            *tat = new_tat;

            let used_backlog = new_tat.saturating_duration_since(now);
            let remaining_dur = (delay_variation_tolerance + emission).saturating_sub(used_backlog);
            let remaining = (remaining_dur.as_secs_f64() * self.spec.rps).floor().max(0.0) as u64;
            let reset_secs = used_backlog.as_secs_f64().ceil().max(0.0) as u64;

            let delay = if self.spec.nodelay {
                Duration::ZERO
            } else {
                // Smooth pacing: delay by how far ahead base_tat already is
                wait_before_burst
            };

            RateLimitDecision::Allowed {
                limit,
                remaining,
                reset_secs,
                delay,
            }
        } else {
            unreachable!("mismatched bucket state")
        }
    }

    fn eval_sliding_window(&self, key: &str, cost: u64, now: Instant) -> RateLimitDecision {
        let win_dur = Duration::from_secs(self.spec.window_secs);
        let limit = (self.spec.rps * self.spec.window_secs as f64)
            .ceil()
            .max(1.0) as u64;

        let mut entry = self.entries.entry(key.to_string()).or_insert_with(|| Entry {
            state: BucketState::SlidingWindow {
                window_start: now,
                prev_count: 0,
                curr_count: 0,
            },
            last_seen: now,
        });
        entry.last_seen = now;

        if let BucketState::SlidingWindow {
            window_start,
            prev_count,
            curr_count,
        } = &mut entry.state
        {
            let elapsed = now.saturating_duration_since(*window_start);
            if elapsed >= win_dur * 2 {
                *prev_count = 0;
                *curr_count = 0;
                *window_start = now;
            } else if elapsed >= win_dur {
                *prev_count = *curr_count;
                *curr_count = 0;
                *window_start += win_dur;
            }

            let into_curr = now
                .saturating_duration_since(*window_start)
                .as_secs_f64()
                .clamp(0.0, self.spec.window_secs as f64);
            let prev_weight = 1.0 - (into_curr / self.spec.window_secs as f64);
            let estimated = (*prev_count as f64) * prev_weight + (*curr_count as f64);

            if estimated + (cost as f64) <= limit as f64 {
                *curr_count += cost;
                let remaining = (limit as f64 - (estimated + cost as f64))
                    .floor()
                    .max(0.0) as u64;
                let reset_secs = (self.spec.window_secs as f64 - into_curr)
                    .ceil()
                    .max(1.0) as u64;
                RateLimitDecision::Allowed {
                    limit,
                    remaining,
                    reset_secs,
                    delay: Duration::ZERO,
                }
            } else {
                let retry_after_secs = (self.spec.window_secs as f64 - into_curr)
                    .ceil()
                    .max(1.0) as u64;
                RateLimitDecision::Rejected {
                    limit,
                    retry_after_secs,
                    reason: "sliding_window_exceeded",
                }
            }
        } else {
            unreachable!("mismatched bucket state")
        }
    }

    pub fn evict_stale(&self, now: Instant) {
        let ttl = self.spec.entry_ttl;
        self.entries
            .retain(|_, v| now.saturating_duration_since(v.last_seen) < ttl);
    }

    fn evict_excess(&self) {
        // Evict ~10% oldest/arbitrary entries when hard cap is reached under flood
        let to_remove = (self.spec.max_entries / 10).max(1);
        let keys: Vec<String> = self
            .entries
            .iter()
            .take(to_remove)
            .map(|r| r.key().clone())
            .collect();
        for k in keys {
            self.entries.remove(&k);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_token_bucket_burst_and_refill() {
        let rl = RateLimiter::new(RateLimitSpec {
            algorithm: Algorithm::TokenBucket,
            rps: 10.0,
            burst: 3,
            ..Default::default()
        });
        let t0 = Instant::now();
        assert!(rl.check_n_at("ip1", 1, t0).is_allowed());
        assert!(rl.check_n_at("ip1", 1, t0).is_allowed());
        assert!(rl.check_n_at("ip1", 1, t0).is_allowed());
        assert!(!rl.check_n_at("ip1", 1, t0).is_allowed());

        // After 100ms at 10 rps -> 1 token refilled
        let t1 = t0 + Duration::from_millis(100);
        assert!(rl.check_n_at("ip1", 1, t1).is_allowed());
        assert!(!rl.check_n_at("ip1", 1, t1).is_allowed());
    }

    #[test]
    fn test_cost_based_token_limit() {
        let rl = RateLimiter::new(RateLimitSpec {
            algorithm: Algorithm::TokenBucket,
            rps: 100.0,
            burst: 1000,
            ..Default::default()
        });
        let t0 = Instant::now();
        assert!(rl.check_n_at("tenant-ai", 600, t0).is_allowed());
        assert!(!rl.check_n_at("tenant-ai", 500, t0).is_allowed());
        assert!(rl.check_n_at("tenant-ai", 400, t0).is_allowed());
    }

    #[test]
    fn test_gcra_nodelay_and_paced_delay() {
        let rl_paced = RateLimiter::new(RateLimitSpec {
            algorithm: Algorithm::Gcra,
            rps: 10.0, // 100ms per req
            burst: 3,
            nodelay: false,
            ..Default::default()
        });
        let t0 = Instant::now();
        match rl_paced.check_n_at("k", 1, t0) {
            RateLimitDecision::Allowed { delay, .. } => assert_eq!(delay, Duration::ZERO),
            _ => panic!("1st should allow"),
        }
        match rl_paced.check_n_at("k", 1, t0) {
            RateLimitDecision::Allowed { delay, .. } => {
                assert!(delay >= Duration::from_millis(90));
            }
            _ => panic!("2nd should allow with pacing delay"),
        }
        assert!(rl_paced.check_n_at("k", 1, t0).is_allowed());
        // 4th exceeds burst=3
        assert!(!rl_paced.check_n_at("k", 1, t0).is_allowed());
    }

    #[test]
    fn test_sliding_window_prevents_boundary_spike() {
        let rl = RateLimiter::new(RateLimitSpec {
            algorithm: Algorithm::SlidingWindow,
            rps: 4.0,
            window_secs: 1,
            ..Default::default()
        });
        let t0 = Instant::now();
        for _ in 0..4 {
            assert!(rl.check_n_at("sw", 1, t0).is_allowed());
        }
        assert!(!rl.check_n_at("sw", 1, t0).is_allowed());

        // Right after window flips (1.05s): prev_count=4 has weight 0.95 -> est 3.8, so cannot burst 4 again!
        let t1 = t0 + Duration::from_millis(1050);
        assert!(!rl.check_n_at("sw", 1, t1).is_allowed());

        // Halfway through next window (1.5s): prev_weight=0.5 -> est 2.0, allows 2 more
        let t2 = t0 + Duration::from_millis(1500);
        assert!(rl.check_n_at("sw", 1, t2).is_allowed());
        assert!(rl.check_n_at("sw", 1, t2).is_allowed());
        assert!(!rl.check_n_at("sw", 1, t2).is_allowed());
    }

    #[test]
    fn test_bounded_memory_eviction() {
        let rl = RateLimiter::new(RateLimitSpec {
            algorithm: Algorithm::TokenBucket,
            rps: 10.0,
            burst: 10,
            max_entries: 20,
            entry_ttl: Duration::from_secs(60),
            ..Default::default()
        });
        let t0 = Instant::now();
        for i in 0..100 {
            let _ = rl.check_n_at(&format!("ip-{i}"), 1, t0);
        }
        assert!(rl.tracked_keys() <= 21);
    }
}
