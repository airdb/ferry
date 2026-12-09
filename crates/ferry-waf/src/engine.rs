use crate::fw_client::FirewallClient;
use crate::rules::{default_crs_rules, RuleHit, WafRule};
use dashmap::DashMap;
use ferry_core::{AtomicPosture, RequestContext, SecurityPosture, SimpleResponse};
use http::{header, HeaderValue, StatusCode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WafMode {
    #[default]
    Block,
    LogOnly,
    Challenge,
}

#[derive(Debug, Clone)]
pub struct WafSpec {
    pub mode: WafMode,
    /// OWASP CRS anomaly threshold (default 5 = 1 critical rule hit blocks)
    pub anomaly_threshold: u32,
    /// Auto-ban source IP in local cache & notify ferry-fw after this many blocked hits (0 = disabled)
    pub auto_ban_hits: u32,
    pub auto_ban_ttl_secs: u64,
    pub max_inspect_body_bytes: usize,
    pub firewall_socket: Option<String>,
    pub challenge_secret: String,
}

impl Default for WafSpec {
    fn default() -> Self {
        Self {
            mode: WafMode::Block,
            anomaly_threshold: 5,
            auto_ban_hits: 3,
            auto_ban_ttl_secs: 600,
            max_inspect_body_bytes: 1024 * 1024,
            firewall_socket: None,
            challenge_secret: "ferry-waf-challenge-key".into(),
        }
    }
}

#[derive(Debug, Clone)]
pub enum WafAction {
    Allow,
    LogOnly { total_score: u32, hits: Vec<RuleHit> },
    Block { total_score: u32, hits: Vec<RuleHit>, banned: bool },
    Challenge { total_score: u32, hits: Vec<RuleHit> },
}

#[derive(Debug, Clone)]
pub struct WafDecision {
    pub action: WafAction,
}

impl WafDecision {
    pub fn is_blocking(&self) -> bool {
        matches!(
            self.action,
            WafAction::Block { .. } | WafAction::Challenge { .. }
        )
    }
}

pub struct WafEngine {
    spec: WafSpec,
    rules: Vec<WafRule>,
    /// Fast-path temporary IP ban table (ip -> expires_at)
    temp_bans: DashMap<IpAddr, Instant>,
    /// Strike counter per IP for auto-ban escalation
    strikes: DashMap<IpAddr, (u32, Instant)>,
    fw_client: Option<FirewallClient>,
    posture: Option<Arc<AtomicPosture>>,
}

impl WafEngine {
    pub fn new(spec: WafSpec) -> Self {
        Self::new_inner(spec, None)
    }

    pub fn with_posture(spec: WafSpec, posture: Arc<AtomicPosture>) -> Self {
        Self::new_inner(spec, Some(posture))
    }

    fn new_inner(spec: WafSpec, posture: Option<Arc<AtomicPosture>>) -> Self {
        let fw_client = spec
            .firewall_socket
            .as_ref()
            .filter(|s| !s.is_empty())
            .map(FirewallClient::new);
        Self {
            spec,
            rules: default_crs_rules(),
            temp_bans: DashMap::new(),
            strikes: DashMap::new(),
            fw_client,
            posture,
        }
    }

    pub fn current_posture(&self) -> SecurityPosture {
        self.posture
            .as_ref()
            .map(|p| p.get())
            .unwrap_or(SecurityPosture::Normal)
    }

    pub fn spec(&self) -> &WafSpec {
        &self.spec
    }

    pub fn is_ip_banned(&self, ip: IpAddr) -> bool {
        if let Some(exp) = self.temp_bans.get(&ip) {
            if Instant::now() < *exp {
                return true;
            }
            drop(exp);
            self.temp_bans.remove(&ip);
        }
        false
    }

    /// Inspect request path, query, selected headers, and optional body slice using the attached posture.
    pub fn inspect(&self, ctx: &RequestContext, body: Option<&[u8]>) -> WafDecision {
        self.inspect_with_posture(ctx, body, self.current_posture())
    }

    /// Inspect request with an explicit `SecurityPosture` override (Normal / Alert / Wartime / Lockdown).
    pub fn inspect_with_posture(
        &self,
        ctx: &RequestContext,
        body: Option<&[u8]>,
        posture: SecurityPosture,
    ) -> WafDecision {
        let ip = ctx.client.real_ip;

        // Effective policy tightened dynamically by runtime SecurityPosture
        let (eff_threshold, eff_mode, eff_auto_ban_hits) = match posture {
            SecurityPosture::Normal => (
                self.spec.anomaly_threshold,
                self.spec.mode,
                self.spec.auto_ban_hits,
            ),
            SecurityPosture::Alert => (
                self.spec.anomaly_threshold.min(3),
                self.spec.mode,
                self.spec.auto_ban_hits,
            ),
            SecurityPosture::Wartime => (
                self.spec.anomaly_threshold.min(3),
                WafMode::Block,
                1,
            ),
            SecurityPosture::Lockdown => (
                self.spec.anomaly_threshold.min(2),
                WafMode::Block,
                1,
            ),
        };

        // Tier 1: O(1) Fast-path temp ban check
        if self.is_ip_banned(ip) {
            return WafDecision {
                action: WafAction::Block {
                    total_score: 100,
                    hits: vec![RuleHit {
                        rule_id: "000001".into(),
                        category: crate::rules::RuleCategory::Scanner,
                        score: 100,
                        checkpoint: "client_ip".into(),
                        message: "IP temporarily banned by WAF auto-ban".into(),
                    }],
                    banned: true,
                },
            };
        }

        // Check valid JS challenge cookie if effective mode == Challenge
        if eff_mode == WafMode::Challenge && self.has_valid_challenge_cookie(ctx) {
            return WafDecision {
                action: WafAction::Allow,
            };
        }

        // Tier 2: OWASP CRS semantic checkpoints
        let mut hits = Vec::new();
        let mut total_score = 0u32;

        // Checkpoint 1: URL path + decoded query
        let decoded_path = percent_decode_lossy(&ctx.path);
        self.scan_text("uri_path", &decoded_path, &mut hits, &mut total_score);
        if let Some(q) = &ctx.query {
            let decoded_q = percent_decode_lossy(q);
            self.scan_text("uri_query", &decoded_q, &mut hits, &mut total_score);
        }

        // Checkpoint 2: Key request headers
        for hdr_name in ["user-agent", "referer", "cookie", "x-forwarded-host"] {
            if let Some(val) = ctx.header_str(hdr_name) {
                self.scan_text(hdr_name, val, &mut hits, &mut total_score);
            }
        }

        // Checkpoint 2b: Cross-layer TLS / HTTP fingerprint spoofing & domain fronting (`ferry-fingerprint`)
        if ctx.client.fingerprint.domain_fronting {
            total_score += 5;
            hits.push(RuleHit {
                rule_id: "920610".into(),
                category: crate::rules::RuleCategory::Scanner,
                score: 5,
                checkpoint: "tls_sni_vs_host".into(),
                message: "TLS SNI does not match HTTP Host header (domain fronting)".into(),
            });
        }
        if ctx.client.fingerprint.ua_mismatch {
            let fp_score = if matches!(posture, SecurityPosture::Wartime | SecurityPosture::Lockdown)
            {
                5
            } else {
                2
            };
            total_score += fp_score;
            hits.push(RuleHit {
                rule_id: "920620".into(),
                category: crate::rules::RuleCategory::Scanner,
                score: fp_score,
                checkpoint: "fingerprint".into(),
                message: "User-Agent claims browser while TLS/HTTP stack matches script/CLI".into(),
            });
        }

        // Checkpoint 3: Bounded request body
        if let Some(b) = body {
            if !b.is_empty() {
                let slice = &b[..b.len().min(self.spec.max_inspect_body_bytes)];
                if let Ok(text) = std::str::from_utf8(slice) {
                    let decoded_body = percent_decode_lossy(text);
                    self.scan_text("request_body", &decoded_body, &mut hits, &mut total_score);
                }
            }
        }

        if total_score < eff_threshold {
            return WafDecision {
                action: WafAction::Allow,
            };
        }

        match eff_mode {
            WafMode::LogOnly => WafDecision {
                action: WafAction::LogOnly { total_score, hits },
            },
            WafMode::Challenge => WafDecision {
                action: WafAction::Challenge { total_score, hits },
            },
            WafMode::Block => {
                let banned = self.record_strike_and_maybe_ban(ip, eff_auto_ban_hits);
                WafDecision {
                    action: WafAction::Block {
                        total_score,
                        hits,
                        banned,
                    },
                }
            }
        }
    }

    fn scan_text(
        &self,
        checkpoint: &str,
        text: &str,
        hits: &mut Vec<RuleHit>,
        total_score: &mut u32,
    ) {
        if text.is_empty() {
            return;
        }
        for rule in &self.rules {
            if rule.regex.is_match(text) {
                *total_score = total_score.saturating_add(rule.score);
                hits.push(RuleHit {
                    rule_id: rule.id.to_string(),
                    category: rule.category,
                    score: rule.score,
                    checkpoint: checkpoint.to_string(),
                    message: rule.message.to_string(),
                });
            }
        }
    }

    fn record_strike_and_maybe_ban(&self, ip: IpAddr, auto_ban_hits: u32) -> bool {
        if auto_ban_hits == 0 {
            return false;
        }
        let now = Instant::now();
        let window = Duration::from_secs(300);
        let mut entry = self.strikes.entry(ip).or_insert((0, now));
        if now.saturating_duration_since(entry.1) > window {
            *entry = (1, now);
        } else {
            entry.0 += 1;
        }
        let count = entry.0;
        drop(entry);

        if count >= auto_ban_hits {
            let ttl = self.spec.auto_ban_ttl_secs.max(10);
            self.temp_bans
                .insert(ip, now + Duration::from_secs(ttl));
            self.strikes.remove(&ip);
            if let Some(fw) = &self.fw_client {
                fw.ban_ip_async(ip, ttl);
            }
            return true;
        }
        false
    }

    fn expected_challenge_token(&self, ip: IpAddr) -> String {
        let mut h = Sha256::new();
        h.update(self.spec.challenge_secret.as_bytes());
        h.update(ip.to_string().as_bytes());
        format!("{:x}", h.finalize())[..24].to_string()
    }

    fn has_valid_challenge_cookie(&self, ctx: &RequestContext) -> bool {
        let expected = self.expected_challenge_token(ctx.client.real_ip);
        ctx.cookie("__ferry_chal")
            .map(|c| c == expected)
            .unwrap_or(false)
    }

    pub fn build_block_response(
        &self,
        ctx: &RequestContext,
        total_score: u32,
        hits: &[RuleHit],
    ) -> SimpleResponse {
        let rule_ids: Vec<&str> = hits.iter().map(|h| h.rule_id.as_str()).collect();
        SimpleResponse::json(
            StatusCode::FORBIDDEN,
            &serde_json::json!({
                "error": "Request blocked by Ferry WAF",
                "request_id": ctx.request_id,
                "anomaly_score": total_score,
                "rules": rule_ids,
            }),
        )
    }

    pub fn build_challenge_response(&self, ctx: &RequestContext) -> SimpleResponse {
        let token = self.expected_challenge_token(ctx.client.real_ip);
        let html = format!(
            r#"<!doctype html><html><head><meta charset="utf-8"><title>Ferry Security Check</title></head>
<body style="font-family:sans-serif;background:#0d1117;color:#e6edf3;display:grid;place-items:center;height:100vh;margin:0">
<div><h2>Verifying your browser...</h2><p>Ferry Edge Security Challenge</p></div>
<script>document.cookie="__ferry_chal={token}; path=/; max-age=1800; SameSite=Lax";setTimeout(()=>location.reload(),300);</script>
</body></html>"#
        );
        let mut resp = SimpleResponse::new(StatusCode::TOO_MANY_REQUESTS, html);
        resp.headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        resp
    }
}

fn percent_decode_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (from_hex(bytes[i + 1]), from_hex(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn from_hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferry_core::ClientInfo;
    use http::{HeaderMap, HeaderValue};
    use std::net::SocketAddr;

    fn mk_ctx(path: &str, query: Option<&str>, ua: Option<&str>) -> RequestContext {
        let mut headers = HeaderMap::new();
        if let Some(u) = ua {
            headers.insert("user-agent", HeaderValue::from_str(u).unwrap());
        }
        let client = ClientInfo::direct(
            "203.0.113.99:44444".parse::<SocketAddr>().unwrap(),
            "127.0.0.1:8080".parse::<SocketAddr>().unwrap(),
        );
        RequestContext::new(
            "http",
            client,
            "GET",
            "http",
            "HTTP/1.1",
            "api.example.com",
            path,
            query.map(ToOwned::to_owned),
            headers,
        )
    }

    #[test]
    fn test_waf_blocks_sqli_xss_lfi_scanner_and_allows_clean() {
        let waf = WafEngine::new(WafSpec::default());

        let clean = mk_ctx("/v1/orders/123", Some("page=1&limit=20"), Some("Mozilla/5.0"));
        assert!(!waf.inspect(&clean, None).is_blocking());

        let sqli = mk_ctx("/v1/users", Some("id=1%20UNION%20SELECT%20password%20FROM%20users"), None);
        assert!(waf.inspect(&sqli, None).is_blocking());

        let xss = mk_ctx("/search", Some("q=<script>alert(1)</script>"), None);
        assert!(waf.inspect(&xss, None).is_blocking());

        let lfi = mk_ctx("/static/../../etc/passwd", None, None);
        assert!(waf.inspect(&lfi, None).is_blocking());

        // 3rd hit above triggers auto-ban! Subsequent clean request from same IP is fast-path blocked!
        assert!(waf.is_ip_banned("203.0.113.99".parse().unwrap()));
        assert!(waf.inspect(&clean, None).is_blocking());
    }

    #[test]
    fn test_waf_log_only_and_challenge_modes() {
        let log_waf = WafEngine::new(WafSpec {
            mode: WafMode::LogOnly,
            ..Default::default()
        });
        let probe = mk_ctx("/.env", None, Some("sqlmap/1.7"));
        assert!(!log_waf.inspect(&probe, None).is_blocking());

        let chal_waf = WafEngine::new(WafSpec {
            mode: WafMode::Challenge,
            ..Default::default()
        });
        assert!(matches!(
            chal_waf.inspect(&probe, None).action,
            WafAction::Challenge { .. }
        ));
    }

    #[test]
    fn test_waf_posture_escalation_wartime_overrides_log_only_and_bans_immediately() {
        let posture = Arc::new(AtomicPosture::new(SecurityPosture::Normal));
        let waf = WafEngine::with_posture(
            WafSpec {
                mode: WafMode::LogOnly,
                auto_ban_hits: 5,
                ..Default::default()
            },
            Arc::clone(&posture),
        );

        let sqli = mk_ctx("/v1/users", Some("id=1%20UNION%20SELECT%20password"), None);
        // Under Normal posture, LogOnly does not block
        assert!(!waf.inspect(&sqli, None).is_blocking());
        assert!(!waf.is_ip_banned("203.0.113.99".parse().unwrap()));

        // Switch atomically to Wartime: LogOnly is overridden to Block + 1-strike auto-ban!
        posture.set(SecurityPosture::Wartime);
        let dec = waf.inspect(&sqli, None);
        assert!(matches!(dec.action, WafAction::Block { banned: true, .. }));
        assert!(waf.is_ip_banned("203.0.113.99".parse().unwrap()));
    }
}
