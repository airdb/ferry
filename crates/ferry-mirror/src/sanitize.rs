use bytes::Bytes;
use ferry_core::RequestContext;
use http::{header, HeaderMap, HeaderName, HeaderValue};
use std::collections::HashSet;

#[derive(Debug, Clone)]
pub struct MirrorSanitizeSpec {
    pub mirror_request_body: bool,
    pub max_body_bytes: usize,
    pub inject_mirror_headers: bool,
    pub host_rewrite: Option<String>,
    pub shadow_host_suffix: bool,
    pub strip_headers: HashSet<String>,
}

impl Default for MirrorSanitizeSpec {
    fn default() -> Self {
        Self {
            mirror_request_body: true,
            max_body_bytes: 1024 * 1024,
            inject_mirror_headers: true,
            host_rewrite: None,
            shadow_host_suffix: false,
            strip_headers: HashSet::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct PreparedMirrorRequest {
    pub method: String,
    pub uri_path_and_query: String,
    pub effective_host: String,
    pub headers: HeaderMap,
    pub body: Bytes,
    pub body_truncated: bool,
}

/// Sanitizes and prepares an outbound shadow HTTP request:
/// - Strips hop-by-hop headers and user-configured `strip_headers` (e.g. `authorization`, `cookie`)
/// - Applies explicit `host_rewrite` or Envoy-style `-shadow` Host suffix
/// - Injects `X-Ferry-Mirror: true`, `X-Ferry-Original-Host`, and `X-Request-Id`
/// - Honors `mirror_request_body = false` (Nginx `mirror_request_body off`) and `max_body_bytes` cap
pub fn prepare_mirror_request(
    ctx: &RequestContext,
    raw_body: &Bytes,
    spec: &MirrorSanitizeSpec,
) -> PreparedMirrorRequest {
    let effective_host = compute_shadow_host(
        &ctx.host,
        spec.host_rewrite.as_deref(),
        spec.shadow_host_suffix,
    );

    let mut headers = HeaderMap::with_capacity(ctx.request_headers.len() + 4);
    for (k, v) in &ctx.request_headers {
        let lower = k.as_str().to_ascii_lowercase();
        if is_hop_by_hop(&lower)
            || lower == "host"
            || lower == "content-length"
            || spec.strip_headers.contains(&lower)
        {
            continue;
        }
        headers.append(k.clone(), v.clone());
    }

    if let Ok(hv) = HeaderValue::from_str(&effective_host) {
        headers.insert(header::HOST, hv);
    }
    if let Ok(hv) = HeaderValue::from_str(&ctx.client.real_ip.to_string()) {
        headers.insert(HeaderName::from_static("x-real-ip"), hv);
    }

    if spec.inject_mirror_headers {
        headers.insert(
            HeaderName::from_static("x-ferry-mirror"),
            HeaderValue::from_static("true"),
        );
        if let Ok(orig) = HeaderValue::from_str(&ctx.host) {
            headers.insert(HeaderName::from_static("x-ferry-original-host"), orig);
        }
        if let Ok(rid) = HeaderValue::from_str(&ctx.request_id) {
            headers.insert(HeaderName::from_static("x-request-id"), rid);
        }
    }

    let (body, body_truncated) = if !spec.mirror_request_body || raw_body.is_empty() {
        (Bytes::new(), !raw_body.is_empty() && !spec.mirror_request_body)
    } else if spec.max_body_bytes > 0 && raw_body.len() > spec.max_body_bytes {
        (raw_body.slice(0..spec.max_body_bytes), true)
    } else {
        (raw_body.clone(), false)
    };

    if body_truncated && spec.inject_mirror_headers {
        headers.insert(
            HeaderName::from_static("x-ferry-mirror-body-truncated"),
            HeaderValue::from_static("true"),
        );
    }

    PreparedMirrorRequest {
        method: ctx.method.clone(),
        uri_path_and_query: ctx.full_uri_path(),
        effective_host,
        headers,
        body,
        body_truncated,
    }
}

pub fn compute_shadow_host(
    original_host: &str,
    explicit_rewrite: Option<&str>,
    shadow_suffix: bool,
) -> String {
    if let Some(explicit) = explicit_rewrite.filter(|s| !s.trim().is_empty()) {
        return explicit.trim().to_string();
    }
    if !shadow_suffix || original_host.is_empty() {
        return original_host.to_string();
    }
    // Preserve `:port` when appending `-shadow` (Envoy shadow host convention)
    if let Some(rest) = original_host.strip_prefix('[') {
        if let Some((v6, after)) = rest.split_once(']') {
            return format!("[{v6}]-shadow{after}");
        }
    }
    if original_host.matches(':').count() == 1 {
        if let Some((h, port)) = original_host.rsplit_once(':') {
            return format!("{h}-shadow:{port}");
        }
    }
    format!("{original_host}-shadow")
}

fn is_hop_by_hop(lower: &str) -> bool {
    matches!(
        lower,
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
    )
}
