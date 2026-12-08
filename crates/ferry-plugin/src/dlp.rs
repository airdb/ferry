use crate::{HttpPlugin, PluginResult};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use bytes::Bytes;
use ferry_audit::{AuditEngine, DlpScanOutcome, DlpScanner};
use ferry_core::{
    AtomicPosture, PluginAction, ProxyError, RequestContext, SimpleResponse, TrafficDirection,
};
use ferry_expr::Condition;
use http::{header, StatusCode};
use std::collections::BTreeMap;
use std::sync::Arc;

pub struct DlpPlugin {
    name: String,
    condition: Option<Condition>,
    scanner: DlpScanner,
    posture: Arc<AtomicPosture>,
    audit: Option<Arc<ArcSwap<AuditEngine>>>,
}

impl DlpPlugin {
    pub fn new(
        name: &str,
        condition_src: Option<&str>,
        mode: &str,
        max_scan_bytes: usize,
        detectors: &[String],
        custom_patterns: &BTreeMap<String, String>,
        posture: Arc<AtomicPosture>,
        audit: Option<Arc<ArcSwap<AuditEngine>>>,
    ) -> Result<Self, ProxyError> {
        let condition = match condition_src {
            Some(src) => Some(Condition::compile(src).map_err(|e| {
                ProxyError::Config(format!("plugin '{name}' condition compile error: {e}"))
            })?),
            None => None,
        };
        let scanner = DlpScanner::compile(mode, max_scan_bytes, detectors, custom_patterns)?;
        Ok(Self {
            name: name.to_string(),
            condition,
            scanner,
            posture,
            audit,
        })
    }

    fn record_to_audit(
        &self,
        ctx: &RequestContext,
        action: &str,
        findings: &[ferry_audit::DlpFinding],
    ) {
        if let Some(audit_swap) = &self.audit {
            let stage = match ctx.direction {
                TrafficDirection::Ingress => "ingress_dlp_plugin",
                TrafficDirection::Egress => "egress_dlp_plugin",
            };
            let target = ctx
                .escaper_name
                .as_deref()
                .unwrap_or(&self.name);
            audit_swap
                .load()
                .record_external_dlp_event(stage, ctx, target, action, findings);
        }
    }
}

#[async_trait]
impl HttpPlugin for DlpPlugin {
    fn name(&self) -> &str {
        &self.name
    }

    fn category(&self) -> &str {
        "dlp"
    }

    fn condition(&self) -> Option<&Condition> {
        self.condition.as_ref()
    }

    async fn on_request_filter(&self, ctx: &mut RequestContext) -> PluginResult {
        // Guard URL query string against leaked API keys / tokens (e.g. `?api_key=sk-...`)
        let Some(query) = ctx.query.clone() else {
            return Ok(PluginAction::Continue);
        };
        if query.is_empty() {
            return Ok(PluginAction::Continue);
        }
        match self.scanner.scan(query.as_bytes(), self.posture.get()) {
            DlpScanOutcome::Clean => Ok(PluginAction::Continue),
            DlpScanOutcome::AuditOnly { findings } => {
                self.record_to_audit(ctx, "ALERT", &findings);
                ctx.add_tag("dlp:query_alert");
                Ok(PluginAction::Continue)
            }
            DlpScanOutcome::Masked {
                findings,
                sanitized_body,
            } => {
                self.record_to_audit(ctx, "MASK", &findings);
                ctx.query = Some(String::from_utf8_lossy(&sanitized_body).into_owned());
                ctx.add_tag("dlp:masked");
                Ok(PluginAction::Continue)
            }
            DlpScanOutcome::Blocked { findings } => {
                self.record_to_audit(ctx, "BLOCK", &findings);
                let rules: Vec<String> = findings.iter().map(|f| f.rule.clone()).collect();
                ctx.audit_verdict = format!("DLP_BLOCK:{}", rules.join(","));
                Ok(PluginAction::ShortCircuit(SimpleResponse::json(
                    StatusCode::FORBIDDEN,
                    &serde_json::json!({
                        "error": "Sensitive data leak in query blocked by Ferry DLP",
                        "rules": rules,
                        "request_id": ctx.request_id,
                    }),
                )))
            }
        }
    }

    async fn on_request_body_chunk(
        &self,
        ctx: &mut RequestContext,
        chunk: &mut Bytes,
        _eos: bool,
    ) -> PluginResult {
        if chunk.is_empty() {
            return Ok(PluginAction::Continue);
        }
        match self.scanner.scan(chunk, self.posture.get()) {
            DlpScanOutcome::Clean => Ok(PluginAction::Continue),
            DlpScanOutcome::AuditOnly { findings } => {
                self.record_to_audit(ctx, "ALERT", &findings);
                let rules: Vec<&str> = findings.iter().map(|f| f.rule.as_str()).collect();
                ctx.add_tag(format!("dlp:alert:{}", rules.join(",")));
                Ok(PluginAction::Continue)
            }
            DlpScanOutcome::Masked {
                findings,
                sanitized_body,
            } => {
                self.record_to_audit(ctx, "MASK", &findings);
                let rules: Vec<&str> = findings.iter().map(|f| f.rule.as_str()).collect();
                *chunk = sanitized_body;
                ctx.bytes_in = chunk.len() as u64;
                ctx.request_headers.remove(header::CONTENT_LENGTH);
                ctx.add_tag(format!("dlp:masked:{}", rules.join(",")));
                Ok(PluginAction::Continue)
            }
            DlpScanOutcome::Blocked { findings } => {
                self.record_to_audit(ctx, "BLOCK", &findings);
                let rules: Vec<String> = findings.iter().map(|f| f.rule.clone()).collect();
                ctx.audit_verdict = format!("DLP_BLOCK:{}", rules.join(","));
                Ok(PluginAction::ShortCircuit(SimpleResponse::json(
                    StatusCode::FORBIDDEN,
                    &serde_json::json!({
                        "error": "Sensitive prompt / data leak blocked by Ferry DLP",
                        "rules": rules,
                        "request_id": ctx.request_id,
                    }),
                )))
            }
        }
    }
}
