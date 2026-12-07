use crate::{HttpPlugin, PluginResult};
use async_trait::async_trait;
use ferry_core::{AtomicPosture, PluginAction, ProxyError, RequestContext, SecurityPosture, SimpleResponse};
use ferry_expr::Condition;
use http::{header, HeaderValue, StatusCode};
use std::sync::Arc;
use std::time::Duration;

/// Active Defense Honeypot & Tarpit Plugin (Red/Blue Team Deception):
/// - Intercepts high-signal reconnaissance probe paths (`/.env`, `/.git/config`, `/actuator/env`, etc.)
/// - Silently tags the request (`attacker:deceived`, `honeypot:hit`) for audit & downstream deception routing
/// - Applies optional asynchronous Tarpit delay (automatically doubled in Wartime/Lockdown posture)
/// - Serves realistic decoy payloads embedding a configurable Canary Token instead of an obvious 403
pub struct HoneypotPlugin {
    name: String,
    condition: Option<Condition>,
    trap_paths: Vec<String>,
    canary_token: String,
    tarpit_delay_ms: u64,
    status_code: StatusCode,
    posture: Arc<AtomicPosture>,
}

impl HoneypotPlugin {
    pub fn new(
        name: &str,
        cond: Option<&str>,
        trap_paths: Vec<String>,
        canary_token: String,
        tarpit_delay_ms: u64,
        status_code: u16,
        posture: Arc<AtomicPosture>,
    ) -> Result<Self, ProxyError> {
        let condition = cond.map(Condition::compile).transpose()?;
        let normalized_paths = trap_paths
            .into_iter()
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|p| !p.is_empty())
            .collect();
        let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::OK);
        Ok(Self {
            name: name.to_string(),
            condition,
            trap_paths: normalized_paths,
            canary_token,
            tarpit_delay_ms,
            status_code: status,
            posture,
        })
    }

    fn is_trapped_path(&self, path: &str) -> bool {
        let lower = path.to_ascii_lowercase();
        self.trap_paths.iter().any(|trap| {
            lower == *trap
                || (trap.ends_with('/') && lower.starts_with(trap.as_str()))
                || lower.starts_with(&format!("{trap}/"))
        })
    }

    fn build_decoy_response(&self, path: &str) -> SimpleResponse {
        let lower = path.to_ascii_lowercase();
        let token = &self.canary_token;

        let (content_type, body) = if lower.contains(".env") {
            (
                "text/plain; charset=utf-8",
                format!(
                    "APP_ENV=production\nAPP_DEBUG=false\nAWS_ACCESS_KEY_ID=AKIA{token}\nAWS_SECRET_ACCESS_KEY=decoy_secret_{token}\nDB_HOST=10.240.0.18\nDB_USERNAME=ferry_ro\nDB_PASSWORD=canary_{token}\n"
                ),
            )
        } else if lower.contains(".git") {
            (
                "text/plain; charset=utf-8",
                format!(
                    "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n[remote \"origin\"]\n\turl = https://git-ro:{token}@git.internal.corp/platform/core.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
                ),
            )
        } else if lower.contains("actuator") {
            (
                "application/json; charset=utf-8",
                serde_json::json!({
                    "activeProfiles": ["prod"],
                    "propertySources": [
                        {
                            "name": "applicationConfig: [classpath:/application-prod.yml]",
                            "properties": {
                                "spring.datasource.url": { "value": "jdbc:postgresql://10.240.0.18:5432/prod" },
                                "security.canary.token": { "value": token }
                            }
                        }
                    ]
                })
                .to_string(),
            )
        } else if lower.contains("wp-config") || lower.contains("phpinfo") {
            (
                "text/plain; charset=utf-8",
                format!(
                    "<?php\ndefine('DB_NAME', 'corp_portal');\ndefine('DB_USER', 'wp_canary');\ndefine('DB_PASSWORD', '{token}');\n"
                ),
            )
        } else {
            (
                "application/json; charset=utf-8",
                serde_json::json!({
                    "status": "ok",
                    "service": "internal-config",
                    "token": token
                })
                .to_string(),
            )
        };

        let mut resp = SimpleResponse::new(self.status_code, body);
        resp.headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(content_type),
        );
        resp.headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
        resp
    }
}

#[async_trait]
impl HttpPlugin for HoneypotPlugin {
    fn name(&self) -> &str {
        &self.name
    }

    fn category(&self) -> &str {
        "honeypot"
    }

    fn condition(&self) -> Option<&Condition> {
        self.condition.as_ref()
    }

    async fn on_request_filter(&self, ctx: &mut RequestContext) -> PluginResult {
        if !self.is_trapped_path(&ctx.path) {
            return Ok(PluginAction::Continue);
        }

        ctx.add_tag("attacker:deceived");
        ctx.add_tag("honeypot:hit");
        ctx.audit_verdict = format!("HONEYPOT_TRAPPED(path={})", ctx.path);

        let posture = self.posture.get();
        let delay_ms = match posture {
            SecurityPosture::Wartime | SecurityPosture::Lockdown => {
                self.tarpit_delay_ms.saturating_mul(2)
            }
            _ => self.tarpit_delay_ms,
        };

        tracing::warn!(
            request_id = %ctx.request_id,
            client_ip = %ctx.client.real_ip,
            path = %ctx.path,
            posture = posture.as_str(),
            tarpit_delay_ms = delay_ms,
            "honeypot deception triggered; serving canary decoy"
        );

        if delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }

        Ok(PluginAction::ShortCircuit(
            self.build_decoy_response(&ctx.path),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferry_core::ClientInfo;
    use http::HeaderMap;
    use std::net::SocketAddr;

    fn mk_ctx(path: &str) -> RequestContext {
        let client = ClientInfo::direct(
            "198.51.100.77:54321".parse::<SocketAddr>().unwrap(),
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
            None,
            HeaderMap::new(),
        )
    }

    #[tokio::test]
    async fn test_honeypot_traps_probe_and_passes_normal_traffic() {
        let posture = Arc::new(AtomicPosture::new(SecurityPosture::Normal));
        let hp = HoneypotPlugin::new(
            "hp",
            None,
            vec!["/.env".into(), "/actuator/env".into(), "/.git/config".into()],
            "CANARY-999".into(),
            0,
            200,
            posture,
        )
        .unwrap();

        // Clean API path passes straight through
        let mut normal = mk_ctx("/v1/orders");
        assert!(matches!(
            hp.on_request_filter(&mut normal).await.unwrap(),
            PluginAction::Continue
        ));
        assert!(!normal.has_tag("honeypot:hit"));

        // /.env probe is silently trapped with decoy credentials + canary token
        let mut env_probe = mk_ctx("/.env");
        let act = hp.on_request_filter(&mut env_probe).await.unwrap();
        assert!(env_probe.has_tag("attacker:deceived"));
        assert!(env_probe.has_tag("honeypot:hit"));
        assert!(env_probe.audit_verdict.starts_with("HONEYPOT_TRAPPED"));
        match act {
            PluginAction::ShortCircuit(resp) => {
                assert_eq!(resp.status, StatusCode::OK);
                let body = String::from_utf8(resp.body.to_vec()).unwrap();
                assert!(body.contains("AWS_ACCESS_KEY_ID=AKIACANARY-999"));
            }
            _ => panic!("expected honeypot short-circuit"),
        }

        // /actuator/env returns realistic JSON decoy
        let mut act_probe = mk_ctx("/actuator/env");
        match hp.on_request_filter(&mut act_probe).await.unwrap() {
            PluginAction::ShortCircuit(resp) => {
                let body = String::from_utf8(resp.body.to_vec()).unwrap();
                assert!(body.contains("CANARY-999"));
                assert!(body.contains("propertySources"));
            }
            _ => panic!("expected actuator decoy"),
        }
    }
}
