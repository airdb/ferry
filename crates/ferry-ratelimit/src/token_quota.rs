use dashmap::DashMap;
use parking_lot::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

struct DualBucketState {
    req_tokens: f64,
    llm_tokens: f64,
    last_refill: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenQuotaDecision {
    Allowed {
        limit_rpm: u64,
        remaining_requests: u64,
        limit_tpm: u64,
        remaining_tokens: u64,
        reserved_tokens: u64,
    },
    DeniedRequests {
        limit_rpm: u64,
        retry_after_secs: u64,
    },
    DeniedTokens {
        limit_tpm: u64,
        remaining_tokens: u64,
        requested_tokens: u64,
        retry_after_secs: u64,
    },
}

/// Dual-dimension AI / LLM Quota Limiter enforcing both **RPM** (Requests Per Minute)
/// and **TPM** (Tokens Per Minute) with post-response actual `usage.total_tokens` reconciliation.
pub struct TokenQuotaLimiter {
    rpm: u64,
    tpm: u64,
    burst_tokens: u64,
    max_entries: usize,
    buckets: DashMap<String, Mutex<DualBucketState>>,
    ops: AtomicU64,
}

impl TokenQuotaLimiter {
    pub fn new(rpm: u64, tpm: u64, burst_tokens: Option<u64>, max_entries: usize) -> Self {
        let burst = burst_tokens.unwrap_or(tpm).max(tpm);
        Self {
            rpm,
            tpm,
            burst_tokens: burst,
            max_entries: max_entries.max(64),
            buckets: DashMap::new(),
            ops: AtomicU64::new(0),
        }
    }

    pub fn check_and_reserve(&self, key: &str, estimated_tokens: u64) -> TokenQuotaDecision {
        let count = self.ops.fetch_add(1, Ordering::Relaxed);
        if count % 2048 == 0 && self.buckets.len() > self.max_entries {
            self.evict_stale();
        }

        let now = Instant::now();
        let entry = self.buckets.entry(key.to_string()).or_insert_with(|| {
            Mutex::new(DualBucketState {
                req_tokens: self.rpm as f64,
                llm_tokens: self.burst_tokens as f64,
                last_refill: now,
            })
        });

        let mut st = entry.lock();
        let elapsed = now.saturating_duration_since(st.last_refill).as_secs_f64();
        st.last_refill = now;

        if self.rpm > 0 {
            let req_rate = self.rpm as f64 / 60.0;
            st.req_tokens = (st.req_tokens + elapsed * req_rate).min(self.rpm as f64);
        }
        if self.tpm > 0 {
            let tok_rate = self.tpm as f64 / 60.0;
            st.llm_tokens = (st.llm_tokens + elapsed * tok_rate).min(self.burst_tokens as f64);
        }

        // 1. Check RPM first
        if self.rpm > 0 && st.req_tokens < 1.0 {
            let deficit = 1.0 - st.req_tokens;
            let retry_secs = ((deficit / (self.rpm as f64 / 60.0)).ceil() as u64).max(1);
            return TokenQuotaDecision::DeniedRequests {
                limit_rpm: self.rpm,
                retry_after_secs: retry_secs,
            };
        }

        // 2. Check TPM against estimated prompt cost
        let cost = estimated_tokens as f64;
        if self.tpm > 0 && st.llm_tokens < cost {
            let deficit = cost - st.llm_tokens;
            let retry_secs = ((deficit / (self.tpm as f64 / 60.0)).ceil() as u64).max(1);
            return TokenQuotaDecision::DeniedTokens {
                limit_tpm: self.tpm,
                remaining_tokens: st.llm_tokens.max(0.0) as u64,
                requested_tokens: estimated_tokens,
                retry_after_secs: retry_secs,
            };
        }

        // 3. Deduct both RPM and reserved TPM atomically
        if self.rpm > 0 {
            st.req_tokens -= 1.0;
        }
        if self.tpm > 0 {
            st.llm_tokens -= cost;
        }

        TokenQuotaDecision::Allowed {
            limit_rpm: self.rpm,
            remaining_requests: if self.rpm > 0 {
                st.req_tokens.max(0.0) as u64
            } else {
                u64::MAX
            },
            limit_tpm: self.tpm,
            remaining_tokens: if self.tpm > 0 {
                st.llm_tokens.max(0.0) as u64
            } else {
                u64::MAX
            },
            reserved_tokens: estimated_tokens,
        }
    }

    /// Reconcile pre-reserved prompt tokens against actual `usage.total_tokens` returned by the LLM response.
    pub fn reconcile_actual_tokens(
        &self,
        key: &str,
        reserved_tokens: u64,
        actual_total_tokens: u64,
    ) -> Option<u64> {
        if self.tpm == 0 {
            return None;
        }
        let bucket = self.buckets.get(key)?;
        let mut st = bucket.lock();
        let delta = reserved_tokens as f64 - actual_total_tokens as f64;
        let floor = -(self.burst_tokens as f64);
        st.llm_tokens = (st.llm_tokens + delta).clamp(floor, self.burst_tokens as f64);
        Some(st.llm_tokens.max(0.0) as u64)
    }

    fn evict_stale(&self) {
        let now = Instant::now();
        self.buckets.retain(|_, m| {
            let g = m.lock();
            now.saturating_duration_since(g.last_refill).as_secs() < 180
        });
    }
}

/// Fast zero-dependency BPE token estimator & `"model"` extractor for OpenAI / Anthropic JSON requests.
pub fn estimate_llm_request_tokens(body: &[u8]) -> (Option<String>, u64) {
    if body.is_empty() {
        return (None, 1);
    }
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(body) {
        let model = val
            .get("model")
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned);

        let mut total: u64 = 0;
        if let Some(msgs) = val.get("messages").and_then(|m| m.as_array()) {
            for msg in msgs {
                total += 4; // OpenAI ChatML per-message framing overhead
                if let Some(c) = msg.get("content") {
                    total += estimate_json_text_value(c);
                }
            }
        }
        if let Some(sys) = val.get("system") {
            total += estimate_json_text_value(sys);
        }
        if let Some(p) = val.get("prompt") {
            total += estimate_json_text_value(p);
        }
        if let Some(inp) = val.get("input") {
            total += estimate_json_text_value(inp);
        }
        if total == 0 {
            total = estimate_str_bpe(&String::from_utf8_lossy(body));
        }
        return (model, total.max(1));
    }

    (None, estimate_str_bpe(&String::from_utf8_lossy(body)).max(1))
}

fn estimate_json_text_value(v: &serde_json::Value) -> u64 {
    match v {
        serde_json::Value::String(s) => estimate_str_bpe(s),
        serde_json::Value::Array(arr) => arr
            .iter()
            .map(|item| {
                if let Some(t) = item.get("text").and_then(|x| x.as_str()) {
                    estimate_str_bpe(t)
                } else {
                    estimate_json_text_value(item)
                }
            })
            .sum(),
        _ => 0,
    }
}

fn estimate_str_bpe(s: &str) -> u64 {
    let mut ascii_bytes = 0u64;
    let mut non_ascii_chars = 0u64;
    for ch in s.chars() {
        if ch.is_ascii() {
            ascii_bytes += 1;
        } else {
            non_ascii_chars += 1;
        }
    }
    // ~4 ASCII chars per token, ~1.8 CJK/Unicode chars per token
    let ascii_toks = ascii_bytes.div_ceil(4);
    let cjk_toks = (non_ascii_chars * 10).div_ceil(18);
    (ascii_toks + cjk_toks).max(1)
}

/// Extract actual total tokens from OpenAI (`usage.total_tokens`) or Anthropic (`usage.input_tokens + usage.output_tokens`) JSON responses.
pub fn extract_llm_response_usage(body: &[u8]) -> Option<u64> {
    let val: serde_json::Value = serde_json::from_slice(body).ok()?;
    let usage = val.get("usage")?;
    if let Some(tot) = usage.get("total_tokens").and_then(|v| v.as_u64()) {
        return Some(tot);
    }
    let input = usage
        .get("prompt_tokens")
        .or_else(|| usage.get("input_tokens"))
        .and_then(|v| v.as_u64());
    let output = usage
        .get("completion_tokens")
        .or_else(|| usage.get("output_tokens"))
        .and_then(|v| v.as_u64());
    match (input, output) {
        (Some(i), Some(o)) => Some(i + o),
        (Some(i), None) => Some(i),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tpm_rpm_quota_and_post_response_reconciliation() {
        let limiter = TokenQuotaLimiter::new(5, 100, None, 1024);

        let body = br#"{"model":"gpt-4o","messages":[{"role":"user","content":"Hello AI gateway world!"}]}"#;
        let (model, est) = estimate_llm_request_tokens(body);
        assert_eq!(model.as_deref(), Some("gpt-4o"));
        assert!(est >= 8 && est <= 20, "est={est}");

        // Reserve `est` tokens -> Allowed
        let dec1 = limiter.check_and_reserve("acme+gpt-4o", est);
        assert!(matches!(dec1, TokenQuotaDecision::Allowed { .. }));

        // Suppose LLM response actually consumed 95 tokens total -> reconcile leaves ~5 tokens!
        let rem = limiter
            .reconcile_actual_tokens("acme+gpt-4o", est, 95)
            .unwrap();
        assert_eq!(rem, 5);

        // Next request needing 20 tokens must now be rejected with DeniedTokens!
        let dec2 = limiter.check_and_reserve("acme+gpt-4o", 20);
        assert!(matches!(
            dec2,
            TokenQuotaDecision::DeniedTokens { limit_tpm: 100, .. }
        ));

        // Verify OpenAI and Anthropic usage extraction
        assert_eq!(
            extract_llm_response_usage(br#"{"id":"1","usage":{"prompt_tokens":12,"completion_tokens":38,"total_tokens":50}}"#),
            Some(50)
        );
        assert_eq!(
            extract_llm_response_usage(br#"{"id":"msg_1","usage":{"input_tokens":20,"output_tokens":45}}"#),
            Some(65)
        );
    }
}
