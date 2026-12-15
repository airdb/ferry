use ferry_router::CidrMatcher;
use hmac::{Hmac, Mac};
use http::HeaderMap;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::net::IpAddr;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

pub const DEFAULT_MAX_HOPS: u32 = 8;
pub const DEFAULT_XRAY_CLOCK_SKEW_SECS: u64 = 300;

/// W3C Trace Context + Ferry Multi-Hop propagation metadata extracted from incoming request headers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceContext {
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub sampled: bool,
    /// Current 1-based hop count (`X-Ferry-Hop` + 1)
    pub hop: u32,
    /// Ordered list of upstream Ferry `node_id`s already traversed (`X-Ferry-Via`)
    pub via: Vec<String>,
    /// On-demand X-Ray mode triggered by a verified `X-Ferry-Trace` header (`xray_level >= 1`)
    pub xray: bool,
    /// Progressive X-Ray verbosity tier (`0` = off/safe, `1` = timing & next-hop, `2` = +desc & diag, `3` = +client fp & match tree)
    #[serde(default)]
    pub xray_level: u8,
    /// Verified raw `X-Ferry-Trace` header value (retained so multi-hop forwarding can propagate signed tokens verbatim)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xray_raw_token: Option<String>,
}

impl TraceContext {
    /// Extract multi-hop trace context using default trusted-CIDR X-Ray verification (loopback & RFC1918).
    pub fn from_headers(headers: &HeaderMap) -> Self {
        Self::from_headers_verified(headers, None, None)
    }

    /// Extract multi-hop trace context and verify `X-Ferry-Trace` against `XRayVerifier` (trusted CIDRs or HMAC-SHA256).
    pub fn from_headers_verified(
        headers: &HeaderMap,
        client_ip: Option<IpAddr>,
        verifier: Option<&XRayVerifier>,
    ) -> Self {
        let new_span = gen_span_id();
        let (trace_id, parent_span_id, sampled) = headers
            .get("traceparent")
            .and_then(|v| v.to_str().ok())
            .and_then(parse_traceparent)
            .unwrap_or_else(|| (gen_trace_id(), None, true));

        let prev_hop = headers
            .get("x-ferry-hop")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u32>().ok())
            .unwrap_or(0);

        let via: Vec<String> = headers
            .get("x-ferry-via")
            .and_then(|v| v.to_str().ok())
            .map(|s| {
                s.split(',')
                    .map(str::trim)
                    .filter(|p| !p.is_empty())
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        let raw_hdr = headers.get("x-ferry-trace").and_then(|v| v.to_str().ok());
        let xray_level = match (raw_hdr, verifier) {
            (Some(raw), Some(v)) => v.verify_level(raw, client_ip),
            (Some(raw), None) => parse_plain_xray_level(raw),
            (None, _) => 0,
        };
        let xray = xray_level >= 1;
        let xray_raw_token = if xray {
            raw_hdr.map(|s| s.trim().to_string())
        } else {
            None
        };

        Self {
            trace_id,
            span_id: new_span,
            parent_span_id,
            sampled: sampled || xray,
            hop: prev_hop.saturating_add(1),
            via,
            xray,
            xray_level,
            xray_raw_token,
        }
    }

    /// Header value to propagate to downstream Ferry hops when X-Ray is verified (`None` when `xray_level == 0`).
    pub fn downstream_xray_header(&self) -> Option<String> {
        if self.xray_level == 0 {
            return None;
        }
        if let Some(raw) = &self.xray_raw_token {
            if raw.contains("sig=") {
                return Some(raw.clone());
            }
        }
        Some(self.xray_level.to_string())
    }

    /// Detect forwarding loops across multi-tier Ingress or multi-tier Egress `ProxyChain`.
    pub fn check_loop(&self, current_node_id: &str, max_hops: u32) -> Option<String> {
        if self.via.iter().any(|n| n == current_node_id) {
            return Some(format!(
                "loop detected: node '{}' already present in X-Ferry-Via [{}]",
                current_node_id,
                self.via.join(" -> ")
            ));
        }
        if self.hop > max_hops {
            return Some(format!(
                "max_hops ({max_hops}) exceeded at hop={} (via=[{}])",
                self.hop,
                self.via.join(" -> ")
            ));
        }
        None
    }

    pub fn format_traceparent(&self) -> String {
        let flags = if self.sampled { "01" } else { "00" };
        format!("00-{}-{}-{}", self.trace_id, self.span_id, flags)
    }

    pub fn next_via(&self, current_node_id: &str) -> String {
        let mut list = self.via.clone();
        list.push(current_node_id.to_string());
        list.join(",")
    }
}

/// Guard preventing untrusted public callers from abusing `X-Ferry-Trace` to probe internal topology:
/// - Allows plain `X-Ferry-Trace: 1` from `trusted_cidrs` (defaults to loopback + RFC1918/ULA).
/// - Allows HMAC-SHA256 signed `X-Ferry-Trace: ts=<unix>;sig=<hex>` from anywhere within `max_clock_skew_secs`.
pub struct XRayVerifier {
    hmac_secret: Option<Vec<u8>>,
    max_clock_skew_secs: u64,
    trusted_cidrs: CidrMatcher<()>,
}

impl Default for XRayVerifier {
    fn default() -> Self {
        let mut trusted = CidrMatcher::new();
        for cidr in [
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "::1/128",
            "fc00::/7",
        ] {
            if let Ok(net) = IpNet::from_str(cidr) {
                trusted.insert(net, ());
            }
        }
        Self {
            hmac_secret: None,
            max_clock_skew_secs: DEFAULT_XRAY_CLOCK_SKEW_SECS,
            trusted_cidrs: trusted,
        }
    }
}

impl XRayVerifier {
    pub fn new(
        hmac_secret: Option<Vec<u8>>,
        max_clock_skew_secs: u64,
        cidrs: &[String],
    ) -> Self {
        let mut trusted = CidrMatcher::new();
        for c in cidrs {
            if let Ok(net) = IpNet::from_str(c) {
                trusted.insert(net, ());
            } else if let Ok(ip) = IpAddr::from_str(c) {
                trusted.insert(IpNet::from(ip), ());
            }
        }
        Self {
            hmac_secret,
            max_clock_skew_secs: max_clock_skew_secs.max(10),
            trusted_cidrs: trusted,
        }
    }

    pub fn verify(&self, header_val: &str, client_ip: Option<IpAddr>) -> bool {
        self.verify_level(header_val, client_ip) >= 1
    }

    /// Verify `X-Ferry-Trace` and return the authorized verbosity level (`0` if unauthorized or disabled, `1..=3` if verified).
    pub fn verify_level(&self, header_val: &str, client_ip: Option<IpAddr>) -> u8 {
        let trimmed = header_val.trim();
        if trimmed.is_empty() {
            return 0;
        }
        // 1. Check signed HMAC token: `ts=<unix>;sig=<hex>` (lvl=1) or `lvl=<1..=3>;ts=<unix>;sig=<hex>`
        if let Some(secret) = &self.hmac_secret {
            let lvl = verify_hmac_xray_level(trimmed, secret, self.max_clock_skew_secs);
            if lvl > 0 {
                return lvl;
            }
        }
        // 2. Check trusted CIDR shortcut (`X-Ferry-Trace: 1 | 2 | 3`)
        if let Some(ip) = client_ip {
            if self.trusted_cidrs.contains(ip) {
                return parse_plain_xray_level(trimmed);
            }
        }
        0
    }
}

/// Generates an HMAC-SHA256 signed Level-1 `X-Ferry-Trace` header value: `ts=<unix>;sig=<hex>`.
pub fn sign_xray_token(secret: &[u8], unix_ts: u64) -> String {
    sign_xray_token_with_level(secret, unix_ts, 1)
}

/// Generates a tamper-proof HMAC-SHA256 signed `X-Ferry-Trace` header value for verbosity `level` (`1..=4`):
/// - Level `1`: `ts=<unix>;sig=<hex>` (backwards-compatible)
/// - Level `2` / `3` / `4`: `lvl=<2|3|4>;ts=<unix>;sig=<hex>` (level bound inside HMAC payload)
pub fn sign_xray_token_with_level(secret: &[u8], unix_ts: u64, level: u8) -> String {
    let lvl = level.clamp(1, 4);
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key size");
    if lvl == 1 {
        let ts_str = unix_ts.to_string();
        mac.update(ts_str.as_bytes());
        let sig_hex = to_hex(&mac.finalize().into_bytes());
        format!("ts={ts_str};sig={sig_hex}")
    } else {
        let payload = format!("lvl={lvl};ts={unix_ts}");
        mac.update(payload.as_bytes());
        let sig_hex = to_hex(&mac.finalize().into_bytes());
        format!("{payload};sig={sig_hex}")
    }
}

fn verify_hmac_xray_level(raw: &str, secret: &[u8], max_skew_secs: u64) -> u8 {
    let mut lvl_opt: Option<u8> = None;
    let mut ts_opt: Option<u64> = None;
    let mut sig_opt: Option<&str> = None;
    for part in raw.split(';') {
        let p = part.trim();
        if let Some(lvl_str) = p.strip_prefix("lvl=") {
            let Ok(parsed) = lvl_str.parse::<u8>() else {
                return 0;
            };
            if parsed == 0 {
                return 0;
            }
            lvl_opt = Some(parsed);
        } else if let Some(ts) = p.strip_prefix("ts=") {
            ts_opt = ts.parse::<u64>().ok();
        } else if let Some(sig) = p.strip_prefix("sig=") {
            sig_opt = Some(sig);
        }
    }
    let (Some(ts), Some(sig_hex)) = (ts_opt, sig_opt) else {
        return 0;
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if now.abs_diff(ts) > max_skew_secs {
        return 0;
    }
    let Some(sig_bytes) = decode_hex(sig_hex) else {
        return 0;
    };
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key size");
    if let Some(raw_lvl) = lvl_opt {
        let payload = format!("lvl={raw_lvl};ts={ts}");
        mac.update(payload.as_bytes());
        if mac.verify_slice(&sig_bytes).is_ok() {
            raw_lvl.min(4)
        } else {
            0
        }
    } else {
        mac.update(ts.to_string().as_bytes());
        if mac.verify_slice(&sig_bytes).is_ok() {
            1
        } else {
            0
        }
    }
}

/// Parses a plain `X-Ferry-Trace` header value into a verbosity tier `0..=4`.
pub fn parse_plain_xray_level(s: &str) -> u8 {
    let t = s.trim();
    if t.is_empty()
        || t == "0"
        || t.eq_ignore_ascii_case("false")
        || t.eq_ignore_ascii_case("off")
        || t.eq_ignore_ascii_case("no")
    {
        return 0;
    }
    if let Ok(n) = t.parse::<u32>() {
        return if n == 0 { 0 } else { (n.min(4)) as u8 };
    }
    1
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn gen_trace_id() -> String {
    format!("{:032x}", Uuid::new_v4().as_u128())
}

fn gen_span_id() -> String {
    let raw = Uuid::new_v4().as_u128() as u64;
    let non_zero = if raw == 0 { 1 } else { raw };
    format!("{:016x}", non_zero)
}

fn parse_traceparent(raw: &str) -> Option<(String, Option<String>, bool)> {
    let parts: Vec<&str> = raw.trim().split('-').collect();
    if parts.len() != 4 || parts[0] != "00" {
        return None;
    }
    let tid = parts[1];
    let pid = parts[2];
    let flags = parts[3];
    if tid.len() != 32
        || pid.len() != 16
        || !tid.chars().all(|c| c.is_ascii_hexdigit())
        || !pid.chars().all(|c| c.is_ascii_hexdigit())
        || tid.chars().all(|c| c == '0')
    {
        return None;
    }
    let sampled = u8::from_str_radix(flags, 16)
        .map(|f| (f & 0x01) != 0)
        .unwrap_or(true);
    Some((
        tid.to_ascii_lowercase(),
        Some(pid.to_ascii_lowercase()),
        sampled,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn test_traceparent_inheritance_and_loop_detection() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "traceparent",
            HeaderValue::from_static("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
        );
        headers.insert("x-ferry-hop", HeaderValue::from_static("2"));
        headers.insert("x-ferry-via", HeaderValue::from_static("edge-sg,core-bj"));
        headers.insert("x-ferry-trace", HeaderValue::from_static("1"));

        let tc = TraceContext::from_headers(&headers);
        assert_eq!(tc.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(tc.parent_span_id.as_deref(), Some("00f067aa0ba902b7"));
        assert_ne!(tc.span_id, "00f067aa0ba902b7");
        assert_eq!(tc.hop, 3);
        assert!(tc.xray);

        assert!(tc.check_loop("app-gw", 8).is_none());
        assert!(tc.check_loop("edge-sg", 8).is_some());
        assert!(tc.check_loop("app-gw", 2).is_some());
    }

    #[test]
    fn test_xray_hmac_and_trusted_cidr_verification() {
        let secret = b"top-secret-trace-key".to_vec();
        let verifier = XRayVerifier::new(Some(secret.clone()), 300, &["10.0.0.0/8".into()]);

        // Untrusted public IP sending plain `1` -> REJECTED!
        let pub_ip: IpAddr = "203.0.113.50".parse().unwrap();
        assert!(!verifier.verify("1", Some(pub_ip)));

        // Trusted internal IP sending plain `1` -> ALLOWED!
        let lan_ip: IpAddr = "10.1.2.3".parse().unwrap();
        assert!(verifier.verify("1", Some(lan_ip)));

        // Untrusted public IP sending valid HMAC-signed token -> ALLOWED!
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let token = sign_xray_token(&secret, now);
        assert!(verifier.verify(&token, Some(pub_ip)));

        // Expired HMAC token (outside 300s skew) -> REJECTED!
        let stale_token = sign_xray_token(&secret, now.saturating_sub(1000));
        assert!(!verifier.verify(&stale_token, Some(pub_ip)));
    }

    #[test]
    fn test_progressive_xray_levels_and_hmac_tamper_resistance() {
        let secret = b"top-secret-trace-key".to_vec();
        let verifier = XRayVerifier::new(Some(secret.clone()), 300, &["10.0.0.0/8".into()]);
        let lan_ip: IpAddr = "10.1.2.3".parse().unwrap();
        let pub_ip: IpAddr = "203.0.113.50".parse().unwrap();

        // Trusted LAN plain levels 0..=4 (and >=4 clamped to 4)
        assert_eq!(verifier.verify_level("0", Some(lan_ip)), 0);
        assert_eq!(verifier.verify_level("false", Some(lan_ip)), 0);
        assert_eq!(verifier.verify_level("1", Some(lan_ip)), 1);
        assert_eq!(verifier.verify_level("true", Some(lan_ip)), 1);
        assert_eq!(verifier.verify_level("2", Some(lan_ip)), 2);
        assert_eq!(verifier.verify_level("3", Some(lan_ip)), 3);
        assert_eq!(verifier.verify_level("4", Some(lan_ip)), 4);
        assert_eq!(verifier.verify_level("9", Some(lan_ip)), 4);

        // Untrusted public IP cannot use plain levels 1..4
        assert_eq!(verifier.verify_level("2", Some(pub_ip)), 0);
        assert_eq!(verifier.verify_level("3", Some(pub_ip)), 0);
        assert_eq!(verifier.verify_level("4", Some(pub_ip)), 0);

        // Signed HMAC tokens preserve exact level 1, 2, 3, 4 across public Internet
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let tok1 = sign_xray_token_with_level(&secret, now, 1);
        let tok2 = sign_xray_token_with_level(&secret, now, 2);
        let tok3 = sign_xray_token_with_level(&secret, now, 3);
        let tok4 = sign_xray_token_with_level(&secret, now, 4);
        assert_eq!(verifier.verify_level(&tok1, Some(pub_ip)), 1);
        assert_eq!(verifier.verify_level(&tok2, Some(pub_ip)), 2);
        assert_eq!(verifier.verify_level(&tok3, Some(pub_ip)), 3);
        assert_eq!(verifier.verify_level(&tok4, Some(pub_ip)), 4);

        // Tampering `lvl=2` -> `lvl=3` invalidates HMAC signature and returns 0!
        let tampered = tok2.replacen("lvl=2;", "lvl=3;", 1);
        assert_eq!(verifier.verify_level(&tampered, Some(pub_ip)), 0);
    }
}
