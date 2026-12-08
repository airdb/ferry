use crate::chain::{AuditRecord, AuditSink};
use crate::dlp::{DlpFinding, DlpScanOutcome, DlpScanner, DlpSpec};
use crate::icap::{IcapClient, IcapConfig, IcapVerdict};
use bytes::Bytes;
use dashmap::DashMap;
use ferry_core::{AtomicPosture, RequestContext, SecurityPosture, SimpleResponse};
use http::StatusCode;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailMode {
    #[default]
    Open,
    Closed,
}

#[derive(Debug, Clone)]
pub struct AuditSpec {
    pub enabled: bool,
    /// Audit Ingress traffic immediately upon entering Upstream::Pool
    pub ingress_upstream_audit: bool,
    /// Record & aggregate Egress statistics whenever traffic departs via ferry-escaper
    pub egress_departure_stats: bool,
    pub output_file: Option<String>,
    pub redact_headers: Vec<String>,
    pub hash_chain: bool,
    pub icap: Option<IcapConfig>,
    pub icap_fail_mode: FailMode,
    pub dlp: DlpSpec,
}

impl Default for AuditSpec {
    fn default() -> Self {
        Self {
            enabled: true,
            ingress_upstream_audit: true,
            egress_departure_stats: true,
            output_file: None,
            redact_headers: vec![
                "authorization".into(),
                "cookie".into(),
                "set-cookie".into(),
                "x-api-key".into(),
            ],
            hash_chain: true,
            icap: None,
            icap_fail_mode: FailMode::Open,
            dlp: DlpSpec::default(),
        }
    }
}

#[derive(Debug)]
pub enum AuditDecision {
    Allow,
    Block(SimpleResponse),
}

struct StatCounter {
    requests: AtomicU64,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
}

impl Default for StatCounter {
    fn default() -> Self {
        Self {
            requests: AtomicU64::new(0),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DimensionStat {
    pub key: String,
    pub requests: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditStats {
    pub enabled: bool,
    pub ingress_upstream_audited: u64,
    pub ingress_upstream_blocked: u64,
    pub ingress_icap_errors: u64,
    pub egress_departures: u64,
    pub egress_bytes_in: u64,
    pub egress_bytes_out: u64,
    pub dlp_inspected: u64,
    pub dlp_blocked: u64,
    pub dlp_masked: u64,
    pub dlp_flagged: u64,
    pub chain_head_hash: String,
    pub egress_by_target: Vec<DimensionStat>,
    pub egress_by_escaper: Vec<DimensionStat>,
    pub egress_by_user: Vec<DimensionStat>,
    pub egress_by_country: Vec<DimensionStat>,
    pub dlp_by_rule: Vec<DimensionStat>,
}

pub struct AuditEngine {
    spec: AuditSpec,
    sink: AuditSink,
    icap: Option<IcapClient>,
    dlp_scanner: Option<DlpScanner>,
    posture: Option<Arc<AtomicPosture>>,
    ingress_upstream_audited: AtomicU64,
    ingress_upstream_blocked: AtomicU64,
    ingress_icap_errors: AtomicU64,
    egress_departures: AtomicU64,
    egress_bytes_in: AtomicU64,
    egress_bytes_out: AtomicU64,
    dlp_inspected: AtomicU64,
    dlp_blocked: AtomicU64,
    dlp_masked: AtomicU64,
    dlp_flagged: AtomicU64,
    egress_by_target: DashMap<String, StatCounter>,
    egress_by_escaper: DashMap<String, StatCounter>,
    egress_by_user: DashMap<String, StatCounter>,
    egress_by_country: DashMap<String, StatCounter>,
    dlp_by_rule: DashMap<String, StatCounter>,
}

impl AuditEngine {
    pub fn new(spec: AuditSpec) -> Self {
        Self::new_inner(spec, None)
    }

    pub fn with_posture(spec: AuditSpec, posture: Arc<AtomicPosture>) -> Self {
        Self::new_inner(spec, Some(posture))
    }

    fn new_inner(spec: AuditSpec, posture: Option<Arc<AtomicPosture>>) -> Self {
        let sink = AuditSink::new(
            spec.output_file.clone(),
            spec.redact_headers.clone(),
            spec.hash_chain,
        );
        let icap = spec.icap.clone().map(IcapClient::new);
        let dlp_scanner = if spec.dlp.enabled {
            let mode_str = match spec.dlp.mode {
                crate::dlp::DlpMode::Block => "block",
                crate::dlp::DlpMode::Mask => "mask",
                crate::dlp::DlpMode::AuditOnly => "audit_only",
            };
            DlpScanner::compile(
                mode_str,
                spec.dlp.max_scan_bytes,
                &spec.dlp.detectors,
                &spec.dlp.custom_patterns,
            )
            .ok()
        } else {
            None
        };
        Self {
            spec,
            sink,
            icap,
            dlp_scanner,
            posture,
            ingress_upstream_audited: AtomicU64::new(0),
            ingress_upstream_blocked: AtomicU64::new(0),
            ingress_icap_errors: AtomicU64::new(0),
            egress_departures: AtomicU64::new(0),
            egress_bytes_in: AtomicU64::new(0),
            egress_bytes_out: AtomicU64::new(0),
            dlp_inspected: AtomicU64::new(0),
            dlp_blocked: AtomicU64::new(0),
            dlp_masked: AtomicU64::new(0),
            dlp_flagged: AtomicU64::new(0),
            egress_by_target: DashMap::new(),
            egress_by_escaper: DashMap::new(),
            egress_by_user: DashMap::new(),
            egress_by_country: DashMap::new(),
            dlp_by_rule: DashMap::new(),
        }
    }

    fn current_posture(&self) -> SecurityPosture {
        self.posture
            .as_ref()
            .map(|p| p.get())
            .unwrap_or(SecurityPosture::Normal)
    }

    /// Inspect and optionally redact/block an Ingress payload via `[audit.dlp]` + ICAP + WORM chain.
    pub async fn audit_ingress_upstream_payload(
        &self,
        ctx: &mut RequestContext,
        upstream_name: &str,
        body: &mut Bytes,
    ) -> AuditDecision {
        if self.spec.enabled && self.spec.dlp.enabled && self.spec.dlp.inspect_ingress {
            if let Some(decision) = self.apply_dlp("ingress_dlp", ctx, upstream_name, body) {
                return decision;
            }
        }
        self.audit_ingress_upstream(ctx, upstream_name, Some(body))
            .await
    }

    /// Inspect and optionally redact/block an Egress outbound payload via `[audit.dlp]` + WORM chain.
    pub fn audit_egress_payload(
        &self,
        ctx: &mut RequestContext,
        escaper_name: &str,
        body: &mut Bytes,
    ) -> AuditDecision {
        if self.spec.enabled && self.spec.dlp.enabled && self.spec.dlp.inspect_egress {
            if let Some(decision) = self.apply_dlp("egress_dlp", ctx, escaper_name, body) {
                return decision;
            }
        }
        AuditDecision::Allow
    }

    /// Record a DLP finding triggered by a route/policy `DlpPlugin` into the tamper-evident `AuditSink` & metrics.
    pub fn record_external_dlp_event(
        &self,
        stage: &str,
        ctx: &RequestContext,
        target: &str,
        action: &str,
        findings: &[DlpFinding],
    ) {
        if !self.spec.enabled {
            return;
        }
        self.dlp_inspected.fetch_add(1, Ordering::Relaxed);
        let mut names = Vec::with_capacity(findings.len());
        for f in findings {
            names.push(f.rule.as_str());
            let entry = self.dlp_by_rule.entry(f.rule.clone()).or_default();
            entry.requests.fetch_add(f.count as u64, Ordering::Relaxed);
            entry.bytes_in.fetch_add(ctx.bytes_in, Ordering::Relaxed);
        }
        let status = match action {
            "BLOCK" => {
                self.dlp_blocked.fetch_add(1, Ordering::Relaxed);
                403
            }
            "MASK" => {
                self.dlp_masked.fetch_add(1, Ordering::Relaxed);
                200
            }
            _ => {
                self.dlp_flagged.fetch_add(1, Ordering::Relaxed);
                200
            }
        };
        let verdict = format!("DLP_{action}:{}", names.join(","));
        self.sink
            .emit(stage, ctx, target, status, ctx.bytes_in, 0, &verdict);
    }

    fn apply_dlp(
        &self,
        stage: &str,
        ctx: &mut RequestContext,
        target: &str,
        body: &mut Bytes,
    ) -> Option<AuditDecision> {
        let scanner = self.dlp_scanner.as_ref()?;
        if body.is_empty() {
            return None;
        }
        self.dlp_inspected.fetch_add(1, Ordering::Relaxed);
        match scanner.scan(body, self.current_posture()) {
            DlpScanOutcome::Clean => None,
            DlpScanOutcome::AuditOnly { findings } => {
                let rules = record_findings(&self.dlp_by_rule, &findings, ctx.bytes_in);
                self.dlp_flagged.fetch_add(1, Ordering::Relaxed);
                ctx.add_tag(format!("dlp:alert:{rules}"));
                let verdict = format!("DLP_ALERT:{rules}");
                self.sink
                    .emit(stage, ctx, target, 200, ctx.bytes_in, 0, &verdict);
                None
            }
            DlpScanOutcome::Masked {
                findings,
                sanitized_body,
            } => {
                let rules = record_findings(&self.dlp_by_rule, &findings, ctx.bytes_in);
                self.dlp_masked.fetch_add(1, Ordering::Relaxed);
                *body = sanitized_body;
                ctx.bytes_in = body.len() as u64;
                ctx.add_tag(format!("dlp:masked:{rules}"));
                let verdict = format!("DLP_MASK:{rules}");
                self.sink
                    .emit(stage, ctx, target, 200, ctx.bytes_in, 0, &verdict);
                None
            }
            DlpScanOutcome::Blocked { findings } => {
                let rules = record_findings(&self.dlp_by_rule, &findings, ctx.bytes_in);
                self.dlp_blocked.fetch_add(1, Ordering::Relaxed);
                ctx.audit_verdict = format!("DLP_BLOCK:{rules}");
                self.sink
                    .emit(stage, ctx, target, 403, ctx.bytes_in, 0, &ctx.audit_verdict);
                Some(AuditDecision::Block(SimpleResponse::json(
                    StatusCode::FORBIDDEN,
                    &serde_json::json!({
                        "error": "Sensitive data / prompt leak blocked by Ferry DLP",
                        "rules": findings.iter().map(|f| &f.rule).collect::<Vec<_>>(),
                        "request_id": ctx.request_id,
                        "stage": stage,
                    }),
                )))
            }
        }
    }

    /// Ingress Audit Hook: invoked as soon as Ingress traffic enters an Upstream pool.
    pub async fn audit_ingress_upstream(
        &self,
        ctx: &RequestContext,
        upstream_name: &str,
        body: Option<&[u8]>,
    ) -> AuditDecision {
        if !self.spec.enabled || !self.spec.ingress_upstream_audit {
            return AuditDecision::Allow;
        }
        self.ingress_upstream_audited.fetch_add(1, Ordering::Relaxed);

        let mut verdict = "AUDIT_ALLOW".to_string();
        if let Some(icap) = &self.icap {
            match icap.inspect_request(ctx, body).await {
                IcapVerdict::Allow => {
                    verdict = "ICAP_ALLOW".into();
                }
                IcapVerdict::Block { status, reason } => {
                    self.ingress_upstream_blocked.fetch_add(1, Ordering::Relaxed);
                    self.sink.emit(
                        "ingress_upstream",
                        ctx,
                        upstream_name,
                        status,
                        ctx.bytes_in,
                        0,
                        "ICAP_BLOCK",
                    );
                    return AuditDecision::Block(SimpleResponse::json(
                        StatusCode::from_u16(status).unwrap_or(StatusCode::FORBIDDEN),
                        &serde_json::json!({
                            "error": reason,
                            "request_id": ctx.request_id,
                            "stage": "ingress_upstream_audit"
                        }),
                    ));
                }
                IcapVerdict::Error(err) => {
                    self.ingress_icap_errors.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(request_id = %ctx.request_id, error = %err, "ICAP audit error");
                    let wartime_closed = self
                        .posture
                        .as_ref()
                        .map(|p| matches!(p.get(), SecurityPosture::Wartime | SecurityPosture::Lockdown))
                        .unwrap_or(false);
                    if self.spec.icap_fail_mode == FailMode::Closed || wartime_closed {
                        self.ingress_upstream_blocked.fetch_add(1, Ordering::Relaxed);
                        self.sink.emit(
                            "ingress_upstream",
                            ctx,
                            upstream_name,
                            503,
                            ctx.bytes_in,
                            0,
                            "ICAP_FAIL_CLOSED",
                        );
                        return AuditDecision::Block(SimpleResponse::json(
                            StatusCode::SERVICE_UNAVAILABLE,
                            &serde_json::json!({
                                "error": "Compliance audit service unavailable (fail_closed)",
                                "request_id": ctx.request_id,
                            }),
                        ));
                    }
                    verdict = "ICAP_FAIL_OPEN".into();
                }
            }
        }

        self.sink.emit(
            "ingress_upstream",
            ctx,
            upstream_name,
            0,
            ctx.bytes_in,
            0,
            &verdict,
        );
        AuditDecision::Allow
    }

    /// Egress Accounting Hook: invoked whenever traffic departs via `ferry-escaper`.
    pub fn record_egress_departure(
        &self,
        ctx: &RequestContext,
        escaper_name: &str,
        status: u16,
        bytes_in: u64,
        bytes_out: u64,
    ) {
        if !self.spec.enabled || !self.spec.egress_departure_stats {
            return;
        }
        self.egress_departures.fetch_add(1, Ordering::Relaxed);
        self.egress_bytes_in.fetch_add(bytes_in, Ordering::Relaxed);
        self.egress_bytes_out.fetch_add(bytes_out, Ordering::Relaxed);

        let dst_key = ctx
            .dst_host
            .as_deref()
            .unwrap_or(&ctx.host)
            .to_ascii_lowercase();
        bump(&self.egress_by_target, &dst_key, bytes_in, bytes_out);
        bump(&self.egress_by_escaper, escaper_name, bytes_in, bytes_out);

        let user_key = ctx.auth_user.as_deref().unwrap_or("anonymous");
        bump(&self.egress_by_user, user_key, bytes_in, bytes_out);

        let country_key = ctx.geo.country.as_deref().unwrap_or("UNKNOWN");
        bump(&self.egress_by_country, country_key, bytes_in, bytes_out);

        self.sink.emit(
            "egress_departure",
            ctx,
            escaper_name,
            status,
            bytes_in,
            bytes_out,
            "EGRESS_DEPARTED",
        );
    }

    pub fn stats(&self) -> AuditStats {
        AuditStats {
            enabled: self.spec.enabled,
            ingress_upstream_audited: self.ingress_upstream_audited.load(Ordering::Relaxed),
            ingress_upstream_blocked: self.ingress_upstream_blocked.load(Ordering::Relaxed),
            ingress_icap_errors: self.ingress_icap_errors.load(Ordering::Relaxed),
            egress_departures: self.egress_departures.load(Ordering::Relaxed),
            egress_bytes_in: self.egress_bytes_in.load(Ordering::Relaxed),
            egress_bytes_out: self.egress_bytes_out.load(Ordering::Relaxed),
            dlp_inspected: self.dlp_inspected.load(Ordering::Relaxed),
            dlp_blocked: self.dlp_blocked.load(Ordering::Relaxed),
            dlp_masked: self.dlp_masked.load(Ordering::Relaxed),
            dlp_flagged: self.dlp_flagged.load(Ordering::Relaxed),
            chain_head_hash: self.sink.last_chain_hash(),
            egress_by_target: top_stats(&self.egress_by_target, 20),
            egress_by_escaper: top_stats(&self.egress_by_escaper, 20),
            egress_by_user: top_stats(&self.egress_by_user, 20),
            egress_by_country: top_stats(&self.egress_by_country, 20),
            dlp_by_rule: top_stats(&self.dlp_by_rule, 20),
        }
    }

    pub fn recent_records(&self, limit: usize) -> Vec<AuditRecord> {
        self.sink.recent_records(limit)
    }

    pub fn render_prometheus(&self) -> String {
        let mut out = String::new();
        out.push_str("# HELP ferry_audit_ingress_upstream_total Ingress requests audited entering upstream\n");
        out.push_str("# TYPE ferry_audit_ingress_upstream_total counter\n");
        out.push_str(&format!(
            "ferry_audit_ingress_upstream_total {}\n",
            self.ingress_upstream_audited.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP ferry_audit_ingress_blocked_total Ingress requests blocked by compliance audit\n");
        out.push_str("# TYPE ferry_audit_ingress_blocked_total counter\n");
        out.push_str(&format!(
            "ferry_audit_ingress_blocked_total {}\n",
            self.ingress_upstream_blocked.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP ferry_audit_egress_departures_total Egress departures counted via ferry-escaper\n");
        out.push_str("# TYPE ferry_audit_egress_departures_total counter\n");
        out.push_str(&format!(
            "ferry_audit_egress_departures_total {}\n",
            self.egress_departures.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP ferry_audit_egress_bytes_total Egress bytes transferred across ferry-escaper\n");
        out.push_str("# TYPE ferry_audit_egress_bytes_total counter\n");
        out.push_str(&format!(
            "ferry_audit_egress_bytes_total{{flow=\"in\"}} {}\n",
            self.egress_bytes_in.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "ferry_audit_egress_bytes_total{{flow=\"out\"}} {}\n",
            self.egress_bytes_out.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP ferry_audit_dlp_actions_total DLP sensitive data actions linked with ferry-audit\n");
        out.push_str("# TYPE ferry_audit_dlp_actions_total counter\n");
        out.push_str(&format!(
            "ferry_audit_dlp_actions_total{{action=\"blocked\"}} {}\n",
            self.dlp_blocked.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "ferry_audit_dlp_actions_total{{action=\"masked\"}} {}\n",
            self.dlp_masked.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "ferry_audit_dlp_actions_total{{action=\"flagged\"}} {}\n",
            self.dlp_flagged.load(Ordering::Relaxed)
        ));
        out
    }
}

fn record_findings(
    map: &DashMap<String, StatCounter>,
    findings: &[DlpFinding],
    bytes_in: u64,
) -> String {
    let mut names = Vec::with_capacity(findings.len());
    for f in findings {
        names.push(f.rule.as_str());
        let entry = map.entry(f.rule.clone()).or_default();
        entry.requests.fetch_add(f.count as u64, Ordering::Relaxed);
        entry.bytes_in.fetch_add(bytes_in, Ordering::Relaxed);
    }
    names.join(",")
}

fn bump(map: &DashMap<String, StatCounter>, key: &str, bytes_in: u64, bytes_out: u64) {
    let counter = map.entry(key.to_string()).or_default();
    counter.requests.fetch_add(1, Ordering::Relaxed);
    counter.bytes_in.fetch_add(bytes_in, Ordering::Relaxed);
    counter.bytes_out.fetch_add(bytes_out, Ordering::Relaxed);
}

fn top_stats(map: &DashMap<String, StatCounter>, limit: usize) -> Vec<DimensionStat> {
    let mut rows: Vec<DimensionStat> = map
        .iter()
        .map(|r| DimensionStat {
            key: r.key().clone(),
            requests: r.value().requests.load(Ordering::Relaxed),
            bytes_in: r.value().bytes_in.load(Ordering::Relaxed),
            bytes_out: r.value().bytes_out.load(Ordering::Relaxed),
        })
        .collect();
    rows.sort_by(|a, b| b.requests.cmp(&a.requests).then_with(|| a.key.cmp(&b.key)));
    rows.truncate(limit);
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferry_core::{ClientInfo, TrafficDirection};
    use http::{HeaderMap, HeaderValue};
    use std::net::SocketAddr;

    fn sample_ctx(dir: TrafficDirection) -> RequestContext {
        let mut headers = HeaderMap::new();
        headers.insert("authorization", HeaderValue::from_static("Bearer top-secret"));
        let client = ClientInfo::direct(
            "10.0.1.5:55555".parse::<SocketAddr>().unwrap(),
            "127.0.0.1:8080".parse::<SocketAddr>().unwrap(),
        );
        let mut ctx = RequestContext::new(
            "l1",
            client,
            "POST",
            "https",
            "HTTP/1.1",
            "api.example.com",
            "/v1/pay",
            None,
            headers,
        );
        ctx.direction = dir;
        ctx.dst_host = Some("api.openai.com".into());
        ctx.auth_user = Some("alice".into());
        ctx.geo.country = Some("CN".into());
        ctx
    }

    #[tokio::test]
    async fn test_ingress_upstream_audit_and_egress_departure_stats() {
        let audit = AuditEngine::new(AuditSpec::default());

        // 1. Ingress entering upstream -> audited + redacted + hash chained
        let in_ctx = sample_ctx(TrafficDirection::Ingress);
        assert!(matches!(
            audit
                .audit_ingress_upstream(&in_ctx, "api_pool", Some(b"hello"))
                .await,
            AuditDecision::Allow
        ));

        // 2. Egress departing via escaper -> counted across all dimensions
        let eg_ctx = sample_ctx(TrafficDirection::Egress);
        audit.record_egress_departure(&eg_ctx, "direct_internet", 200, 512, 4096);
        audit.record_egress_departure(&eg_ctx, "direct_internet", 200, 128, 1024);

        let st = audit.stats();
        assert_eq!(st.ingress_upstream_audited, 1);
        assert_eq!(st.egress_departures, 2);
        assert_eq!(st.egress_bytes_in, 640);
        assert_eq!(st.egress_bytes_out, 5120);
        assert_eq!(st.egress_by_target[0].key, "api.openai.com");
        assert_eq!(st.egress_by_target[0].requests, 2);
        assert_eq!(st.egress_by_escaper[0].key, "direct_internet");
        assert_eq!(st.egress_by_user[0].key, "alice");
        assert_eq!(st.egress_by_country[0].key, "CN");

        // Verify redaction and hash chain on recent records
        let recent = audit.recent_records(10);
        assert_eq!(recent.len(), 3);
        assert_eq!(
            recent[0].redacted_headers.get("authorization").map(String::as_str),
            Some("[REDACTED]")
        );
        assert!(recent[0].chain_hash.is_some());
        assert_ne!(recent[0].chain_hash, recent[1].chain_hash);
    }
}
