use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Instant;
use uuid::Uuid;

/// Collapse consecutive `'/'` characters in an HTTP URI path into a single `'/'`
/// (e.g. `"///ping"` -> `"/ping"`, `"/v1//orders///123"` -> `"/v1/orders/123"`).
/// Fast-path: returns `(Cow::Borrowed(path), false)` with zero heap allocation when no `"//"` is present.
pub fn merge_consecutive_slashes(path: &str) -> (std::borrow::Cow<'_, str>, bool) {
    if !path.contains("//") {
        return (std::borrow::Cow::Borrowed(path), false);
    }
    let mut out = String::with_capacity(path.len());
    let mut prev_slash = false;
    for ch in path.chars() {
        if ch == '/' {
            if !prev_slash {
                out.push('/');
                prev_slash = true;
            }
        } else {
            out.push(ch);
            prev_slash = false;
        }
    }
    if out.is_empty() {
        out.push('/');
    }
    (std::borrow::Cow::Owned(out), true)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpSource {
    Direct,
    ProxyProtocol,
    XForwardedFor,
    CustomHeader,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficDirection {
    #[default]
    Ingress,
    Egress,
}

impl TrafficDirection {
    pub fn as_str(&self) -> &'static str {
        match self {
            TrafficDirection::Ingress => "ingress",
            TrafficDirection::Egress => "egress",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BufferingMode {
    #[default]
    Buffered,
    Streaming,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GeoInfo {
    pub country: Option<String>, // ISO 3166-1 alpha-2, e.g. "CN", "US", "DE", "SG"
    pub region: Option<String>,  // Macro region, e.g. "EU", "APAC", "NA"
    pub asn: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FingerprintInfo {
    /// Modern FoxIO TLS ClientHello fingerprint (sorted extensions, GREASE-stripped, e.g. `t13d1516h2_8daaf6152771_e5627efa2ab1`)
    pub ja4: Option<String>,
    /// Classic 32-char MD5 TLS ClientHello fingerprint
    pub ja3: Option<String>,
    /// HTTP client protocol & ordered header fingerprint (e.g. `ge11nn06enus_6795632f8239_000000000000`)
    pub ja4h: Option<String>,
    /// Inferred client stack family (`chrome` | `firefox` | `safari` | `edge` | `curl` | `python` | `go` | `rust` | `java` | `node` | `bot` | `unknown`)
    pub client_family: String,
    /// Inferred device form factor (`browser` | `mobile` | `cli` | `sdk` | `bot` | `unknown`)
    pub device_type: String,
    /// True if TLS ClientHello contained RFC 8701 GREASE values (strong browser TLS stack signal)
    pub tls_has_grease: bool,
    /// True if TLS ClientHello lacked SNI (direct IP TLS scan / probe)
    pub direct_ip_tls: bool,
    /// True if User-Agent / Sec-Ch-Ua claims a browser while TLS/HTTP stack belongs to a script/CLI tool
    pub ua_mismatch: bool,
    /// True if TLS SNI domain differs from HTTP `Host` header (Domain Fronting attempt)
    pub domain_fronting: bool,
    /// Specific anomaly flags (`ua_tls_mismatch`, `sec_ch_mismatch`, `domain_fronting`, `direct_ip_tls`)
    pub anomalies: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ClientInfo {
    pub remote_addr: SocketAddr,
    pub real_ip: IpAddr,
    pub ip_source: IpSource,
    pub local_addr: SocketAddr,
    pub tls_sni: Option<String>,
    pub tls_version: Option<String>,
    pub tls_alpn: Option<String>,
    pub client_cert_cn: Option<String>,
    pub fingerprint: FingerprintInfo,
}

impl ClientInfo {
    pub fn direct(remote_addr: SocketAddr, local_addr: SocketAddr) -> Self {
        Self {
            remote_addr,
            real_ip: remote_addr.ip(),
            ip_source: IpSource::Direct,
            local_addr,
            tls_sni: None,
            tls_version: None,
            tls_alpn: None,
            client_cert_cn: None,
            fingerprint: FingerprintInfo::default(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SimpleResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl SimpleResponse {
    pub fn new(status: StatusCode, body: impl Into<Bytes>) -> Self {
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        Self {
            status,
            headers,
            body: body.into(),
        }
    }

    pub fn json(status: StatusCode, value: &impl Serialize) -> Self {
        let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        Self {
            status,
            headers,
            body: Bytes::from(body),
        }
    }

    pub fn with_header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.insert(name, value);
        self
    }
}

#[derive(Debug)]
pub enum PluginAction {
    Continue,
    ShortCircuit(SimpleResponse),
}

#[derive(Debug, Clone)]
pub struct RequestContext {
    pub request_id: String,
    pub direction: TrafficDirection,
    pub start_time: Instant,
    pub listener_name: String,
    pub tenant_id: String,
    pub route_name: Option<String>,
    pub escaper_name: Option<String>,
    pub client: ClientInfo,
    pub method: String,
    pub scheme: String,
    pub proto: String,
    pub host: String,
    pub dst_host: Option<String>,
    pub dst_port: Option<u16>,
    pub path: String,
    pub query: Option<String>,
    pub content_length: u64,
    pub request_headers: HeaderMap,
    pub response_status: Option<StatusCode>,
    pub response_headers: HeaderMap,
    pub upstream_addr: Option<String>,
    pub upstream_subcluster: Option<String>,
    pub upstream_ttfb_ms: Option<u64>,
    pub retries: u32,
    pub tags: Vec<String>,
    pub geo: GeoInfo,
    pub auth_user: Option<String>,
    pub auth_groups: Vec<String>,
    pub cache_status: String,
    pub audit_verdict: String,
    pub short_circuit_plugin: Option<String>,
    pub buffering: BufferingMode,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub custom_vars: HashMap<String, String>,
}

impl RequestContext {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        listener_name: impl Into<String>,
        client: ClientInfo,
        method: impl Into<String>,
        scheme: impl Into<String>,
        proto: impl Into<String>,
        host: impl Into<String>,
        path: impl Into<String>,
        query: Option<String>,
        headers: HeaderMap,
    ) -> Self {
        let content_length = headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);

        let request_id = headers
            .get("x-request-id")
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| Uuid::new_v4().to_string());

        Self {
            request_id,
            direction: TrafficDirection::Ingress,
            start_time: Instant::now(),
            listener_name: listener_name.into(),
            tenant_id: "default".to_string(),
            route_name: None,
            escaper_name: None,
            client,
            method: method.into(),
            scheme: scheme.into(),
            proto: proto.into(),
            host: host.into(),
            dst_host: None,
            dst_port: None,
            path: path.into(),
            query,
            content_length,
            request_headers: headers,
            response_status: None,
            response_headers: HeaderMap::new(),
            upstream_addr: None,
            upstream_subcluster: None,
            upstream_ttfb_ms: None,
            retries: 0,
            tags: Vec::new(),
            geo: GeoInfo::default(),
            auth_user: None,
            auth_groups: Vec::new(),
            cache_status: "BYPASS".to_string(),
            audit_verdict: "ALLOW".to_string(),
            short_circuit_plugin: None,
            buffering: BufferingMode::Buffered,
            bytes_in: content_length,
            bytes_out: 0,
            custom_vars: HashMap::new(),
        }
    }

    pub fn elapsed_ms(&self) -> u64 {
        self.start_time.elapsed().as_millis() as u64
    }

    pub fn add_tag(&mut self, tag: impl Into<String>) {
        let t = tag.into();
        if !self.tags.contains(&t) {
            self.tags.push(t);
        }
    }

    pub fn has_tag(&self, tag: &str) -> bool {
        self.tags.iter().any(|t| t == tag)
    }

    pub fn has_group(&self, group: &str) -> bool {
        self.auth_groups.iter().any(|g| g.eq_ignore_ascii_case(group))
    }

    pub fn header_str(&self, name: &str) -> Option<&str> {
        self.request_headers
            .get(name)
            .and_then(|v| v.to_str().ok())
    }

    pub fn query_param(&self, key: &str) -> Option<String> {
        let q = self.query.as_deref()?;
        for pair in q.split('&') {
            let mut it = pair.splitn(2, '=');
            if it.next() == Some(key) {
                return Some(it.next().unwrap_or("").to_string());
            }
        }
        None
    }

    pub fn cookie(&self, key: &str) -> Option<String> {
        for hdr in self.request_headers.get_all(http::header::COOKIE) {
            if let Ok(s) = hdr.to_str() {
                for part in s.split(';') {
                    let trimmed = part.trim();
                    let mut it = trimmed.splitn(2, '=');
                    if it.next().map(str::trim) == Some(key) {
                        return Some(it.next().unwrap_or("").trim().to_string());
                    }
                }
            }
        }
        None
    }

    pub fn full_uri_path(&self) -> String {
        match &self.query {
            Some(q) if !q.is_empty() => format!("{}?{}", self.path, q),
            _ => self.path.clone(),
        }
    }

    pub fn interpolate(&self, template: &str) -> String {
        template
            .replace("$request_id", &self.request_id)
            .replace("$client_ip", &self.client.real_ip.to_string())
            .replace("$tenant", &self.tenant_id)
            .replace("$host", &self.host)
            .replace("$path", &self.path)
            .replace("$method", &self.method)
            .replace("$scheme", &self.scheme)
            .replace(
                "$upstream_addr",
                self.upstream_addr.as_deref().unwrap_or("-"),
            )
            .replace(
                "$upstream_subcluster",
                self.upstream_subcluster.as_deref().unwrap_or("-"),
            )
            .replace("$tags", &self.tags.join(","))
            .replace("$auth_user", self.auth_user.as_deref().unwrap_or("-"))
            .replace("$geo_country", self.geo.country.as_deref().unwrap_or("-"))
            .replace("$geo_region", self.geo.region.as_deref().unwrap_or("-"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::borrow::Cow;

    #[test]
    fn test_merge_consecutive_slashes_fast_path_and_collapse() {
        let (clean, merged) = merge_consecutive_slashes("/ping");
        assert!(!merged);
        assert!(matches!(clean, Cow::Borrowed("/ping")));

        let (m1, merged1) = merge_consecutive_slashes("///ping");
        assert!(merged1);
        assert_eq!(m1, "/ping");

        let (m2, merged2) = merge_consecutive_slashes("/v1//orders///123/");
        assert!(merged2);
        assert_eq!(m2, "/v1/orders/123/");

        let (m3, merged3) = merge_consecutive_slashes("////");
        assert!(merged3);
        assert_eq!(m3, "/");

        // Never produces protocol-relative "//evil.com" open-redirect targets
        let (m4, _) = merge_consecutive_slashes("///evil.com/path");
        assert_eq!(m4, "/evil.com/path");
        assert!(!m4.starts_with("//"));
    }
}
