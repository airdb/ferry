use crate::recorder::{MatchStepRecord, StageSpan};
use http::HeaderMap;
use std::collections::BTreeMap;

/// Maps standardized Ferry `ING_*` / `EGR_*` reason codes to RFC 9209 `Proxy-Status` error tokens.
pub fn rfc9209_error_token(reason_code: &str) -> &'static str {
    match reason_code {
        "ING_NO_ROUTE" => "destination_not_found",
        "ING_IP_ACL_DENY"
        | "ING_AUTH_FAILED"
        | "ING_WAF_BLOCK"
        | "ING_WAF_CHALLENGE"
        | "ING_DLP_BLOCK"
        | "ING_FP_BLOCKED"
        | "ING_FP_UA_MISMATCH"
        | "ING_FP_DOMAIN_FRONTING"
        | "ING_AUDIT_ICAP_BLOCK"
        | "EGR_POLICY_DENY_DOMAIN"
        | "EGR_POLICY_NO_MATCH"
        | "EGR_DLP_BLOCK"
        | "EGR_FP_BLOCKED"
        | "EGR_ESCAPER_DENY" => "access_denied",
        "ING_RATE_LIMITED"
        | "EGR_RATE_LIMITED"
        | "ING_CONN_LIMIT_EXCEEDED"
        | "EGR_CONN_LIMIT_EXCEEDED"
        | "ING_LLM_TPM_LIMITED"
        | "ING_LLM_RPM_LIMITED"
        | "EGR_LLM_TPM_LIMITED"
        | "EGR_LLM_RPM_LIMITED" => "limit_exceeded",
        "ING_UPSTREAM_BLACKHOLE" | "ING_UPSTREAM_NO_HEALTHY" => "destination_unavailable",
        "ING_UPSTREAM_CONNECT_ERR" | "EGR_DIAL_CONNECT_ERR" => "connection_refused",
        "ING_UPSTREAM_TIMEOUT" | "EGR_DIAL_TIMEOUT" => "connection_timeout",
        "ING_PROXY_LOOP" | "EGR_PROXY_LOOP" => "proxy_loop_detected",
        "EGR_BAD_TARGET" | "ING_BAD_REQUEST" | "ING_MALFORMED_PATH" => "http_request_error",
        "EGR_AUTH_407" => "proxy_authentication_required",
        "EGR_DNS_FAILED" => "dns_error",
        "EGR_SSRF_PRIVATE_IP" => "destination_ip_prohibited",
        "EGR_CHAIN_PARENT_REJECT" | "ING_UPSTREAM_PROTOCOL" | "EGR_UPSTREAM_PROTOCOL" => {
            "http_response_error"
        }
        _ => "proxy_internal_error",
    }
}

/// Controls whether `Proxy-Status` masks internal topology (default public safe view)
/// or exposes node names, multi-hop chains, `next-hop`, and diagnostic details (authenticated X-Ray view).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyStatusMode {
    /// Public-safe view: masks node_id to `ferry`, hides internal multi-hop chain & `next-hop`,
    /// and formats `details="<REASON_CODE> (<request_id>)"`.
    Safe,
    /// Authenticated X-Ray view: exposes real `node_id`, upstream hop list, `next-hop`, and detailed root cause.
    Verbose,
}

/// Builds an RFC 9209 `Proxy-Status` header value in `Verbose` mode (preserving multi-hop chain).
pub fn format_proxy_status(
    node_id: &str,
    reason_code: &str,
    status: u16,
    detail: Option<&str>,
    upstream_existing: Option<&str>,
) -> String {
    format_proxy_status_scoped(
        ProxyStatusMode::Verbose,
        node_id,
        "",
        reason_code,
        status,
        None,
        detail,
        upstream_existing,
    )
}

/// Hard cap on total RFC 9209 `Proxy-Status` header bytes across multi-hop chains.
/// When exceeded, preserves the leftmost root-cause hop and rightmost current hop.
pub const MAX_PROXY_STATUS_BYTES: usize = 1024;

/// Builds an RFC 9209 `Proxy-Status` header respecting `Safe` (anti-topology-leakage) vs `Verbose` (X-Ray) mode.
#[allow(clippy::too_many_arguments)]
pub fn format_proxy_status_scoped(
    mode: ProxyStatusMode,
    node_id: &str,
    request_id: &str,
    reason_code: &str,
    status: u16,
    next_hop: Option<&str>,
    detail: Option<&str>,
    upstream_existing: Option<&str>,
) -> String {
    if mode == ProxyStatusMode::Safe {
        if reason_code == "OK" {
            return format!("ferry; received-status={status}");
        }
        let err_tok = rfc9209_error_token(reason_code);
        let safe_detail = if request_id.is_empty() {
            reason_code.to_string()
        } else {
            format!("{reason_code} ({})", sanitize_quoted(request_id))
        };
        return format!("ferry; error={err_tok}; details=\"{safe_detail}\"");
    }

    let clean_node = sanitize_token(node_id);
    let nh_part = match next_hop.filter(|s| !s.trim().is_empty()) {
        Some(nh) => format!("; next-hop=\"{}\"", sanitize_quoted(nh)),
        None => String::new(),
    };
    if let Some(prev) = upstream_existing.filter(|s| !s.trim().is_empty()) {
        let self_entry = if reason_code == "OK" || reason_code == "EGR_CHAIN_PARENT_REJECT" {
            format!("{clean_node}{nh_part}; received-status={status}")
        } else {
            let err_tok = rfc9209_error_token(reason_code);
            format!("{clean_node}; error={err_tok}{nh_part}; details=\"{reason_code}\"")
        };
        return join_proxy_status_bounded(prev, &self_entry);
    }

    if reason_code == "OK" {
        return format!("{clean_node}{nh_part}; received-status={status}");
    }

    let err_tok = rfc9209_error_token(reason_code);
    let msg = match detail {
        Some(d) if !d.is_empty() => {
            let compact = compact_proxy_status_detail(d, next_hop);
            format!("{reason_code}: {}", sanitize_quoted(compact))
        }
        _ => reason_code.to_string(),
    };
    format!("{clean_node}; error={err_tok}{nh_part}; details=\"{msg}\"")
}

/// Strip redundant `"upstream connect failed (<next_hop>): "` wrapper when `next-hop` is already emitted.
fn compact_proxy_status_detail<'a>(detail: &'a str, next_hop: Option<&str>) -> &'a str {
    if let Some(nh) = next_hop {
        if let Some(rest) = detail.strip_prefix("upstream connect failed (") {
            if let Some(after_nh) = rest.strip_prefix(nh) {
                if let Some(clean) = after_nh.strip_prefix("): ") {
                    return clean;
                }
            }
        }
    }
    detail
}

/// Join upstream `Proxy-Status` chain with current hop while enforcing `MAX_PROXY_STATUS_BYTES`.
/// On overflow, keeps the leftmost root-cause hop + `, ..., ` + current hop.
fn join_proxy_status_bounded(prev: &str, self_entry: &str) -> String {
    let combined = format!("{prev}, {self_entry}");
    if combined.len() <= MAX_PROXY_STATUS_BYTES {
        return combined;
    }
    let root_hop = split_first_proxy_status_member(prev);
    let elided = format!("{root_hop}, ..., {self_entry}");
    if elided.len() <= MAX_PROXY_STATUS_BYTES {
        elided
    } else {
        elided.chars().take(MAX_PROXY_STATUS_BYTES).collect()
    }
}

/// Extract the first RFC 9209 member from a comma-separated `Proxy-Status` header (ignoring commas inside quotes).
fn split_first_proxy_status_member(s: &str) -> &str {
    let mut in_quotes = false;
    for (idx, ch) in s.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => return s[..idx].trim(),
            _ => {}
        }
    }
    s.trim()
}

/// Builds a compact W3C `Server-Timing` header value (Level `1`, without `;desc`), prepending any downstream/parent hop timings.
pub fn format_server_timing(
    node_id: &str,
    stages: &[StageSpan],
    total_ms: f64,
    upstream_existing: Option<&str>,
) -> String {
    format_server_timing_with_desc(node_id, stages, total_ms, upstream_existing, false)
}

/// Builds a W3C `Server-Timing` header value, optionally appending `;desc="..."` annotations from `StageSpan.detail` (Level `>= 2`).
pub fn format_server_timing_with_desc(
    node_id: &str,
    stages: &[StageSpan],
    total_ms: f64,
    upstream_existing: Option<&str>,
    include_desc: bool,
) -> String {
    let clean_node = sanitize_token(node_id);
    let mut parts = Vec::with_capacity(stages.len() + 2);
    if let Some(prev) = upstream_existing.filter(|s| !s.trim().is_empty()) {
        parts.push(prev.trim().to_string());
    }
    for st in stages {
        let stage_tok = sanitize_token(&st.name);
        if include_desc {
            if let Some(d) = st.detail.as_deref().filter(|s| !s.trim().is_empty()) {
                parts.push(format!(
                    "{clean_node}.{stage_tok};dur={:.2};desc=\"{}\"",
                    st.duration_ms,
                    sanitize_quoted(d)
                ));
                continue;
            }
        }
        parts.push(format!("{clean_node}.{stage_tok};dur={:.2}", st.duration_ms));
    }
    parts.push(format!("{clean_node}.total;dur={:.2}", total_ms));
    parts.join(", ")
}

/// Formats rule-by-rule routing/policy evaluation trace (+ optional Egress DNS resolved IPs) into a compact single-line `x-ferry-diag-match` header (Level `3`).
pub fn format_match_steps_compact(
    steps: &[MatchStepRecord],
    dns_ips: Option<&[String]>,
) -> String {
    const MAX_INLINE_STEPS: usize = 8;
    let mut chain = if steps.is_empty() {
        "none".to_string()
    } else {
        let mut items = Vec::with_capacity(steps.len().min(MAX_INLINE_STEPS + 1));
        for s in steps.iter().take(MAX_INLINE_STEPS) {
            if s.outcome == "matched" || s.reason.is_empty() {
                items.push(format!("{}:{}", s.rule, s.outcome));
            } else {
                items.push(format!("{}:{}({})", s.rule, s.outcome, s.reason));
            }
        }
        if steps.len() > MAX_INLINE_STEPS {
            items.push(format!("...+{}more", steps.len() - MAX_INLINE_STEPS));
        }
        items.join(" -> ")
    };
    if let Some(ips) = dns_ips.filter(|v| !v.is_empty()) {
        chain.push_str(&format!(" | dns=[{}]", ips.join(",")));
    }
    sanitize_header_val(&chain)
}

/// Sanitizes an arbitrary diagnostic string so it is safe for an HTTP `HeaderValue` (printable ASCII, bounded length).
pub fn sanitize_header_val(s: &str) -> String {
    s.chars()
        .filter(|c| *c >= ' ' && *c != '\x7f')
        .map(|c| if c.is_ascii() { c } else { '_' })
        .take(512)
        .collect()
}

pub fn redact_header_map(headers: &HeaderMap) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in headers {
        let name = k.as_str().to_ascii_lowercase();
        let redacted = matches!(
            name.as_str(),
            "authorization"
                | "proxy-authorization"
                | "cookie"
                | "set-cookie"
                | "x-api-key"
                | "x-ferry-trace"
        );
        let val = if redacted {
            "[REDACTED]".to_string()
        } else {
            v.to_str().unwrap_or("[BINARY]").to_string()
        };
        out.insert(name, val);
    }
    out
}

fn sanitize_token(s: &str) -> String {
    let out: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() {
        "ferry".into()
    } else {
        out
    }
}

fn sanitize_quoted(s: &str) -> String {
    s.chars()
        .filter(|c| *c != '\r' && *c != '\n')
        .take(160)
        .map(|c| if c == '"' || c == '\\' { '\'' } else { c })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recorder::StageOutcome;

    #[test]
    fn test_multi_hop_proxy_status_and_server_timing() {
        let hop2_ps = format_proxy_status(
            "ferry-dmz-hk",
            "EGR_SSRF_PRIVATE_IP",
            403,
            Some("169.254.169.254"),
            None,
        );
        assert_eq!(
            hop2_ps,
            "ferry-dmz-hk; error=destination_ip_prohibited; details=\"EGR_SSRF_PRIVATE_IP: 169.254.169.254\""
        );

        let hop1_ps = format_proxy_status(
            "ferry-corp-bj",
            "EGR_CHAIN_PARENT_REJECT",
            403,
            None,
            Some(&hop2_ps),
        );
        assert_eq!(
            hop1_ps,
            "ferry-dmz-hk; error=destination_ip_prohibited; details=\"EGR_SSRF_PRIVATE_IP: 169.254.169.254\", ferry-corp-bj; received-status=403"
        );

        let stages = vec![StageSpan {
            name: "dns_resolve".into(),
            start_offset_ms: 0.1,
            duration_ms: 6.25,
            outcome: StageOutcome::Ok,
            detail: None,
        }];
        let st = format_server_timing(
            "ferry-corp-bj",
            &stages,
            12.5,
            Some("ferry-dmz-hk.dial;dur=4.10"),
        );
        assert!(st.starts_with("ferry-dmz-hk.dial;dur=4.10, ferry-corp-bj.dns_resolve;dur=6.25"));

        // Public Safe Mode masks topology (node_id -> "ferry", hides next-hop & raw IP details)
        let safe_ps = format_proxy_status_scoped(
            ProxyStatusMode::Safe,
            "ferry-docker-edge",
            "req-01J9X8K2M4",
            "EGR_SSRF_PRIVATE_IP",
            403,
            Some("169.254.169.254:80"),
            Some("anti-SSRF blocked private IP 169.254.169.254"),
            Some(&hop2_ps),
        );
        assert_eq!(
            safe_ps,
            "ferry; error=destination_ip_prohibited; details=\"EGR_SSRF_PRIVATE_IP (req-01J9X8K2M4)\""
        );

        // Verbose X-Ray Mode exposes real node_id, next-hop, and detailed root cause
        let verbose_ps = format_proxy_status_scoped(
            ProxyStatusMode::Verbose,
            "ferry-docker-edge",
            "req-01J9X8K2M4",
            "ING_UPSTREAM_TIMEOUT",
            504,
            Some("10.20.1.8:8080"),
            Some("attempt 2/2 after 3001ms"),
            None,
        );
        assert_eq!(
            verbose_ps,
            "ferry-docker-edge; error=connection_timeout; next-hop=\"10.20.1.8:8080\"; details=\"ING_UPSTREAM_TIMEOUT: attempt 2/2 after 3001ms\""
        );

        // Verbose X-Ray Mode on 200 OK also includes next-hop when available!
        let ok_ps = format_proxy_status_scoped(
            ProxyStatusMode::Verbose,
            "ferry-docker-edge",
            "req-01",
            "OK",
            200,
            Some("direct:ping"),
            None,
            None,
        );
        assert_eq!(
            ok_ps,
            "ferry-docker-edge; next-hop=\"direct:ping\"; received-status=200"
        );

        // Level 2+ Server-Timing includes ;desc="..." while Level 1 omits it
        let st_with_detail = vec![StageSpan {
            name: "route_match".into(),
            start_offset_ms: 0.01,
            duration_ms: 0.02,
            outcome: StageOutcome::Ok,
            detail: Some("ping -> ping".into()),
        }];
        let st_lvl1 =
            format_server_timing_with_desc("ferry-edge", &st_with_detail, 0.05, None, false);
        assert!(!st_lvl1.contains(";desc="));
        let st_lvl2 =
            format_server_timing_with_desc("ferry-edge", &st_with_detail, 0.05, None, true);
        assert_eq!(
            st_lvl2,
            "ferry-edge.route_match;dur=0.02;desc=\"ping -> ping\", ferry-edge.total;dur=0.05"
        );

        // Level 3 compact match chain + DNS IPs
        let steps = vec![
            MatchStepRecord {
                rule: "canary".into(),
                priority: 100,
                outcome: "skipped".into(),
                reason: "condition_false".into(),
            },
            MatchStepRecord {
                rule: "ping".into(),
                priority: 50,
                outcome: "matched".into(),
                reason: "path_exact=/ping".into(),
            },
        ];
        let dns = vec!["1.1.1.1".to_string()];
        assert_eq!(
            format_match_steps_compact(&steps, Some(&dns)),
            "canary:skipped(condition_false) -> ping:matched | dns=[1.1.1.1]"
        );
    }

    #[test]
    fn test_compact_dns_detail_and_proxy_status_max_bytes_cap() {
        // Redundant `upstream connect failed (<next-hop>): ` prefix is stripped
        let ps = format_proxy_status_scoped(
            ProxyStatusMode::Verbose,
            "proxy-3",
            "req-1",
            "EGR_DNS_FAILED",
            502,
            Some("xxx.aid.run:443"),
            Some("upstream connect failed (xxx.aid.run:443): dns=127.0.0.11; Name does not resolve"),
            None,
        );
        assert_eq!(
            ps,
            "proxy-3; error=dns_error; next-hop=\"xxx.aid.run:443\"; details=\"EGR_DNS_FAILED: dns=127.0.0.11; Name does not resolve\""
        );

        // Multi-hop chain exceeding MAX_PROXY_STATUS_BYTES preserves leftmost root hop + rightmost current hop
        let mut chain = ps;
        for i in (1..=20).rev() {
            chain = format_proxy_status_scoped(
                ProxyStatusMode::Verbose,
                &format!("ferry-hop-node-{i:02}"),
                "req-1",
                "EGR_CHAIN_PARENT_REJECT",
                502,
                Some(&format!("ferry-hop-node-{:02}.corp.internal:3128", i + 1)),
                None,
                Some(&chain),
            );
        }
        assert!(
            chain.len() <= MAX_PROXY_STATUS_BYTES,
            "expected <= {MAX_PROXY_STATUS_BYTES} bytes, got {}",
            chain.len()
        );
        assert!(chain.starts_with("proxy-3; error=dns_error;"));
        assert!(chain.contains(", ..., "));
        assert!(chain.ends_with("ferry-hop-node-01; next-hop=\"ferry-hop-node-02.corp.internal:3128\"; received-status=502"));
    }
}
