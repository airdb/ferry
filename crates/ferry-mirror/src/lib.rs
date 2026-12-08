//! Ferry Traffic Mirroring & Shadow Validation Engine (`ferry-mirror`):
//! - **Multi-Target Fanout**: mirror live HTTP requests to one or many shadow targets (`UpstreamPool` or direct `host:port`)
//!   with per-target Condition DSL filtering, sampling rate, timeout, and bounded `max_in_flight` backpressure.
//! - **Production Side-Effect Guardrails**: automatic `X-Ferry-Mirror: true` & `X-Ferry-Original-Host` tagging,
//!   Envoy-style `-shadow` or explicit `host_rewrite`, sensitive header stripping (`strip_headers`),
//!   and `mirror_request_body` / `max_body_bytes` caps.
//! - **Zero-Latency Shadow Diff Validation**: asynchronous comparison of primary vs shadow status codes,
//!   latency, and SHA-256 body hashes with real-time mismatch metrics and sample retention.

pub mod dispatcher;
pub mod sanitize;
pub mod stats;

pub use dispatcher::{
    CompiledMirrorRule, MirrorDiffHandle, MirrorFanout, MirrorRuleSpec, MirrorTarget,
};
pub use sanitize::{
    compute_shadow_host, prepare_mirror_request, MirrorSanitizeSpec, PreparedMirrorRequest,
};
pub use stats::{
    MirrorDiffRecord, MirrorStatsHub, MirrorStatsSnapshot, MirrorTargetStat, ResponseSnapshot,
    MAX_RECENT_DIFFS,
};

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use ferry_core::{ClientInfo, RequestContext};
    use http::{HeaderMap, HeaderValue};
    use std::collections::HashSet;
    use std::net::SocketAddr;
    use std::sync::Arc;

    fn sample_ctx(method: &str, host: &str, path: &str) -> RequestContext {
        let mut headers = HeaderMap::new();
        headers.insert("authorization", HeaderValue::from_static("Bearer prod-secret"));
        headers.insert("cookie", HeaderValue::from_static("sid=abc"));
        headers.insert("x-custom", HeaderValue::from_static("keep-me"));
        let client = ClientInfo::direct(
            "203.0.113.10:50000".parse::<SocketAddr>().unwrap(),
            "127.0.0.1:8080".parse::<SocketAddr>().unwrap(),
        );
        RequestContext::new(
            "http_8080",
            client,
            method,
            "http",
            "HTTP/1.1",
            host,
            path,
            Some("page=1".into()),
            headers,
        )
    }

    #[test]
    fn test_shadow_sanitization_host_rewrite_and_body_cap() {
        assert_eq!(
            compute_shadow_host("api.example.com:8080", None, true),
            "api.example.com-shadow:8080"
        );
        assert_eq!(
            compute_shadow_host("api.example.com", Some("staging.internal"), true),
            "staging.internal"
        );

        let ctx = sample_ctx("POST", "api.example.com", "/v1/orders");
        let mut strip = HashSet::new();
        strip.insert("authorization".into());
        strip.insert("cookie".into());

        let spec = MirrorSanitizeSpec {
            mirror_request_body: true,
            max_body_bytes: 5,
            inject_mirror_headers: true,
            host_rewrite: None,
            shadow_host_suffix: true,
            strip_headers: strip,
        };

        let raw_body = Bytes::from_static(b"0123456789");
        let prep = prepare_mirror_request(&ctx, &raw_body, &spec);

        assert_eq!(prep.effective_host, "api.example.com-shadow");
        assert_eq!(prep.headers.get("host").unwrap(), "api.example.com-shadow");
        assert!(prep.headers.get("authorization").is_none());
        assert!(prep.headers.get("cookie").is_none());
        assert_eq!(prep.headers.get("x-custom").unwrap(), "keep-me");
        assert_eq!(prep.headers.get("x-ferry-mirror").unwrap(), "true");
        assert_eq!(
            prep.headers.get("x-ferry-original-host").unwrap(),
            "api.example.com"
        );
        assert!(prep.body_truncated);
        assert_eq!(prep.body.as_ref(), b"01234");

        // Nginx `mirror_request_body off` parity
        let no_body_spec = MirrorSanitizeSpec {
            mirror_request_body: false,
            ..spec
        };
        let prep_empty = prepare_mirror_request(&ctx, &raw_body, &no_body_spec);
        assert!(prep_empty.body.is_empty());
        assert!(prep_empty.body_truncated);
    }

    #[test]
    fn test_shadow_diff_hub_status_and_body_comparison() {
        let hub = Arc::new(MirrorStatsHub::new());
        let p_ok = ResponseSnapshot::from_parts(200, 12, &Bytes::from_static(b"{\"v\":1}"));
        let s_ok = ResponseSnapshot::from_parts(200, 15, &Bytes::from_static(b"{\"v\":1}"));
        let s_body_diff = ResponseSnapshot::from_parts(200, 18, &Bytes::from_static(b"{\"v\":2}"));
        let s_status_diff = ResponseSnapshot::from_parts(500, 4, &Bytes::from_static(b"err"));

        hub.compare_and_record("r1", "api", "shadow_v2", "GET", "api.test", "/items", &p_ok, &s_ok);
        hub.compare_and_record(
            "r2",
            "api",
            "shadow_v2",
            "GET",
            "api.test",
            "/items",
            &p_ok,
            &s_body_diff,
        );
        hub.compare_and_record(
            "r3",
            "api",
            "shadow_v2",
            "GET",
            "api.test",
            "/items",
            &p_ok,
            &s_status_diff,
        );

        let snap = hub.snapshot();
        assert_eq!(snap.diff_checked, 3);
        assert_eq!(snap.diff_matched, 1);
        assert_eq!(snap.diff_body_mismatch, 1);
        assert_eq!(snap.diff_status_mismatch, 1);

        let diffs = hub.recent_diffs(10);
        assert_eq!(diffs.len(), 2);
        assert_eq!(diffs[0].request_id, "r3");
        assert_eq!(diffs[0].mismatch_kind, "status_mismatch");
        assert_eq!(diffs[1].request_id, "r2");
        assert_eq!(diffs[1].mismatch_kind, "body_mismatch");
    }

    #[test]
    fn test_condition_filter_skips_non_matching_requests_without_spawning() {
        let hub = Arc::new(MirrorStatsHub::new());
        let rule = CompiledMirrorRule::compile(MirrorRuleSpec {
            target: MirrorTarget::Endpoint {
                addr: "127.0.0.1:19999".into(),
            },
            condition: Some("req.method == \"GET\"".into()),
            sample_rate: 1.0,
            max_in_flight: 16,
            timeout_ms: 500,
            mirror_request_body: true,
            max_body_bytes: 4096,
            inject_mirror_headers: true,
            host_rewrite: None,
            shadow_host_suffix: false,
            strip_headers: vec![],
            compare_response: false,
        })
        .unwrap();

        let fanout = MirrorFanout::new(vec![rule]);
        let post_ctx = sample_ctx("POST", "api.example.com", "/v1/orders");
        let handle = fanout.dispatch("api", &post_ctx, &Bytes::new(), &hub, None);
        assert!(handle.dispatched_targets().is_empty());
        assert_eq!(hub.snapshot().skipped_condition, 1);
    }
}
