//! Production-grade rate limiting, concurrency limiting, and bandwidth shaping for Ferry.
//!
//! Provides:
//! - Multi-algorithm request rate limiting:
//!   - `TokenBucket` (smooth refill with configurable burst & cost-based `check_n`)
//!   - `Gcra` (Generic Cell Rate Algorithm / Leaky Bucket, Nginx `limit_req` parity with `nodelay` or pacing delay)
//!   - `SlidingWindow` (weighted two-window counter preventing fixed-window 2x boundary spikes)
//! - Bounded-memory anti-OOM stale-entry eviction (`max_entries` + `entry_ttl_secs`)
//! - RAII concurrent connection limiter (`ConnLimiter` + `ConnGuard` with Drop cleanup)
//! - Connection-level bandwidth shaper (`BandwidthLimiter`: Nginx `limit_rate` + `limit_rate_after` parity)
//! - Standard HTTP `X-RateLimit-*` & `Retry-After` header injection

pub mod bandwidth;
pub mod conn;
pub mod headers;
pub mod limiter;
pub mod token_quota;

pub use bandwidth::BandwidthLimiter;
pub use conn::{ConnGuard, ConnLimiter};
pub use headers::apply_ratelimit_headers;
pub use limiter::{Algorithm, RateLimitDecision, RateLimitSpec, RateLimiter};
pub use token_quota::{
    estimate_llm_request_tokens, extract_llm_response_usage, TokenQuotaDecision, TokenQuotaLimiter,
};
