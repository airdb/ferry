use crate::limiter::RateLimitDecision;
use http::{header, HeaderMap, HeaderName, HeaderValue};

pub fn apply_ratelimit_headers(headers: &mut HeaderMap, decision: &RateLimitDecision) {
    match decision {
        RateLimitDecision::Allowed {
            limit,
            remaining,
            reset_secs,
            ..
        } => {
            if *limit == u64::MAX {
                return;
            }
            if let Ok(v) = HeaderValue::from_str(&limit.to_string()) {
                headers.insert(HeaderName::from_static("x-ratelimit-limit"), v);
            }
            if let Ok(v) = HeaderValue::from_str(&remaining.to_string()) {
                headers.insert(HeaderName::from_static("x-ratelimit-remaining"), v);
            }
            if let Ok(v) = HeaderValue::from_str(&reset_secs.to_string()) {
                headers.insert(HeaderName::from_static("x-ratelimit-reset"), v);
            }
        }
        RateLimitDecision::Rejected {
            limit,
            retry_after_secs,
            ..
        } => {
            if let Ok(v) = HeaderValue::from_str(&limit.to_string()) {
                headers.insert(HeaderName::from_static("x-ratelimit-limit"), v);
            }
            headers.insert(
                HeaderName::from_static("x-ratelimit-remaining"),
                HeaderValue::from_static("0"),
            );
            if let Ok(v) = HeaderValue::from_str(&retry_after_secs.to_string()) {
                headers.insert(header::RETRY_AFTER, v);
            }
        }
    }
}
