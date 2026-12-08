use crate::recorder::StageSpan;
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
        | "ING_AUDIT_ICAP_BLOCK"
        | "EGR_POLICY_DENY_DOMAIN"
        | "EGR_POLICY_NO_MATCH"
        | "EGR_ESCAPER_DENY" => "access_denied",
        "ING_RATE_LIMITED" | "EGR_RATE_LIMITED" => "limit_exceeded",
        "ING_UPSTREAM_BLACKHOLE" | "ING_UPSTREAM_NO_HEALTHY" => "destination_unavailable",
        "ING_UPSTREAM_CONNECT_ERR" | "EGR_DIAL_CONNECT_ERR" => "connection_refused",
        "ING_UPSTREAM_TIMEOUT" | "EGR_DIAL_TIMEOUT" => "connection_timeout",
        "ING_PROXY_LOOP" | "EGR_PROXY_LOOP" => "proxy_loop_detected",
        "EGR_BAD_TARGET" | "ING_BAD_REQUEST" => "http_request_error",
        "EGR_AUTH_407" => "proxy_authentication_required",
        "EGR_DNS_FAILED" => "dns_error",
        "EGR_SSRF_PRIVATE_IP" => "destination_ip_prohibited",
        "EGR_CHAIN_PARENT_REJECT" | "ING_UPSTREAM_PROTOCOL" | "EGR_UPSTREAM_PROTOCOL" => {
            "http_response_error"
        }
        _ => "proxy_internal_error",
    }
}

/// Builds an RFC 9209 `Proxy-Status` header value, preserving and appending onto any upstream/parent hop entry.
pub fn format_proxy_status(
    node_id: &str,
    reason_code: &str,
    status: u16,
    detail: Option<&str>,
    upstream_existing: Option<&str>,
) -> String {
    let clean_node = sanitize_token(node_id);
    if let Some(prev) = upstream_existing.filter(|s| !s.trim().is_empty()) {
        if reason_code == "OK" || reason_code == "EGR_CHAIN_PARENT_REJECT" {
            return format!("{prev}, {clean_node}; received-status={status}");
        }
        let err_tok = rfc9209_error_token(reason_code);
        return format!("{prev}, {clean_node}; error={err_tok}; details=\"{reason_code}\"");
    }

    if reason_code == "OK" {
        return format!("{clean_node}; received-status={status}");
    }

    let err_tok = rfc9209_error_token(reason_code);
    let msg = match detail {
        Some(d) if !d.is_empty() => format!("{reason_code}: {}", sanitize_quoted(d)),
        _ => reason_code.to_string(),
    };
    format!("{clean_node}; error={err_tok}; details=\"{msg}\"")
}

/// Builds a W3C `Server-Timing` header value, prepending any downstream/parent hop timings for multi-hop waterfalls.
pub fn format_server_timing(
    node_id: &str,
    stages: &[StageSpan],
    total_ms: f64,
    upstream_existing: Option<&str>,
) -> String {
    let clean_node = sanitize_token(node_id);
    let mut parts = Vec::with_capacity(stages.len() + 2);
    if let Some(prev) = upstream_existing.filter(|s| !s.trim().is_empty()) {
        parts.push(prev.trim().to_string());
    }
    for st in stages {
        let stage_tok = sanitize_token(&st.name);
        parts.push(format!("{clean_node}.{stage_tok};dur={:.2}", st.duration_ms));
    }
    parts.push(format!("{clean_node}.total;dur={:.2}", total_ms));
    parts.join(", ")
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
    }
}
