use crate::{HttpPlugin, PluginResult};
use async_trait::async_trait;
use ferry_core::{
    AtomicPosture, PluginAction, ProxyError, RequestContext, SecurityPosture, SimpleResponse,
};
use ferry_expr::Condition;
use http::StatusCode;
use std::collections::HashSet;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FpGuardMode {
    Block,
    AuditOnly,
}

pub struct FingerprintPlugin {
    name: String,
    condition: Option<Condition>,
    mode: FpGuardMode,
    deny_ja4: HashSet<String>,
    deny_ja3: HashSet<String>,
    deny_families: HashSet<String>,
    block_ua_mismatch: bool,
    block_domain_fronting: bool,
    posture: Arc<AtomicPosture>,
}

impl FingerprintPlugin {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: &str,
        cond: Option<&str>,
        mode_str: &str,
        deny_ja4: &[String],
        deny_ja3: &[String],
        deny_families: &[String],
        block_ua_mismatch: bool,
        block_domain_fronting: bool,
        posture: Arc<AtomicPosture>,
    ) -> Result<Self, ProxyError> {
        let condition = cond.map(Condition::compile).transpose()?;
        let mode = if mode_str.trim().eq_ignore_ascii_case("audit_only") {
            FpGuardMode::AuditOnly
        } else {
            FpGuardMode::Block
        };
        Ok(Self {
            name: name.to_string(),
            condition,
            mode,
            deny_ja4: deny_ja4
                .iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
            deny_ja3: deny_ja3
                .iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
            deny_families: deny_families
                .iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
            block_ua_mismatch,
            block_domain_fronting,
            posture,
        })
    }

    fn effective_mode(&self) -> FpGuardMode {
        match self.posture.get() {
            SecurityPosture::Wartime | SecurityPosture::Lockdown => FpGuardMode::Block,
            _ => self.mode,
        }
    }
}

#[async_trait]
impl HttpPlugin for FingerprintPlugin {
    fn name(&self) -> &str {
        &self.name
    }

    fn category(&self) -> &str {
        "fingerprint"
    }

    fn condition(&self) -> Option<&Condition> {
        self.condition.as_ref()
    }

    async fn on_request_filter(&self, ctx: &mut RequestContext) -> PluginResult {
        let fp = &ctx.client.fingerprint;
        let mut violation: Option<(StatusCode, &'static str, String)> = None;

        if self.block_domain_fronting && fp.domain_fronting {
            violation = Some((
                StatusCode::MISDIRECTED_REQUEST,
                "FP_DOMAIN_FRONTING",
                "TLS SNI domain does not match HTTP Host header".to_string(),
            ));
        } else if let Some(ja4) = &fp.ja4 {
            if self.deny_ja4.contains(&ja4.to_ascii_lowercase()) {
                violation = Some((
                    StatusCode::FORBIDDEN,
                    "FP_DENY_JA4",
                    format!("TLS JA4 fingerprint '{ja4}' is blocked by policy"),
                ));
            }
        }

        if violation.is_none() {
            if let Some(ja3) = &fp.ja3 {
                if self.deny_ja3.contains(&ja3.to_ascii_lowercase()) {
                    violation = Some((
                        StatusCode::FORBIDDEN,
                        "FP_DENY_JA3",
                        format!("TLS JA3 fingerprint '{ja3}' is blocked by policy"),
                    ));
                }
            }
        }

        if violation.is_none()
            && !fp.client_family.is_empty()
            && self
                .deny_families
                .contains(&fp.client_family.to_ascii_lowercase())
        {
            violation = Some((
                StatusCode::FORBIDDEN,
                "FP_DENY_FAMILY",
                format!(
                    "client family '{}' is not permitted on this endpoint",
                    fp.client_family
                ),
            ));
        }

        if violation.is_none() && self.block_ua_mismatch && fp.ua_mismatch {
            violation = Some((
                StatusCode::FORBIDDEN,
                "FP_UA_MISMATCH",
                format!(
                    "cross-layer fingerprint mismatch ({})",
                    fp.anomalies.join(", ")
                ),
            ));
        }

        let Some((status, verdict, msg)) = violation else {
            return Ok(PluginAction::Continue);
        };

        ctx.tags.push(format!("fp:{}", verdict.to_ascii_lowercase()));
        if self.effective_mode() == FpGuardMode::AuditOnly {
            ctx.audit_verdict = format!("AUDIT_{verdict}");
            return Ok(PluginAction::Continue);
        }

        ctx.audit_verdict = verdict.to_string();
        Ok(PluginAction::ShortCircuit(SimpleResponse::json(
            status,
            &serde_json::json!({
                "error": "fingerprint_policy_violation",
                "code": verdict,
                "detail": msg,
                "request_id": ctx.request_id,
            }),
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferry_core::ClientInfo;
    use http::HeaderMap;

    #[tokio::test]
    async fn test_fingerprint_plugin_domain_fronting_and_wartime_escalation() {
        let posture = Arc::new(AtomicPosture::default());
        let plugin = FingerprintPlugin::new(
            "fp_guard",
            None,
            "audit_only",
            &["t13d190900_badc2beacon_000000000000".to_string()],
            &[],
            &["curl".to_string()],
            true,
            true,
            Arc::clone(&posture),
        )
        .unwrap();

        let mut client = ClientInfo::direct(
            "203.0.113.9:50000".parse().unwrap(),
            "127.0.0.1:8443".parse().unwrap(),
        );
        client.fingerprint.ja4 = Some("t13d190900_badc2beacon_000000000000".into());
        client.fingerprint.client_family = "curl".into();
        let mut ctx = RequestContext::new(
            "https",
            client,
            "GET",
            "https",
            "HTTP/1.1",
            "api.acme.test",
            "/v1/data",
            None,
            HeaderMap::new(),
        );

        // 1. Normal posture + audit_only -> tags & passes through without blocking
        assert!(matches!(
            plugin.on_request_filter(&mut ctx).await.unwrap(),
            PluginAction::Continue
        ));
        assert_eq!(ctx.audit_verdict, "AUDIT_FP_DENY_JA4");

        // 2. Switch to Wartime posture -> audit_only auto-escalates to 403 Block!
        posture.set(SecurityPosture::Wartime);
        match plugin.on_request_filter(&mut ctx).await.unwrap() {
            PluginAction::ShortCircuit(resp) => assert_eq!(resp.status, StatusCode::FORBIDDEN),
            PluginAction::Continue => panic!("expected Wartime block"),
        }

        // 3. Domain fronting (`TLS SNI != HTTP Host`) returns 421 Misdirected Request!
        ctx.client.fingerprint.domain_fronting = true;
        match plugin.on_request_filter(&mut ctx).await.unwrap() {
            PluginAction::ShortCircuit(resp) => {
                assert_eq!(resp.status, StatusCode::MISDIRECTED_REQUEST);
            }
            PluginAction::Continue => panic!("expected 421 Misdirected Request"),
        }
    }
}
