use crate::{HttpPlugin, PluginResult};
use async_trait::async_trait;
use bytes::Bytes;
use ferry_core::{PluginAction, ProxyError, RequestContext, SimpleResponse};
use ferry_expr::Condition;
use ferry_ratelimit::{
    estimate_llm_request_tokens, extract_llm_response_usage, TokenQuotaDecision, TokenQuotaLimiter,
};
use http::{header, HeaderName, HeaderValue, StatusCode};
use sha2::{Digest, Sha256};

const VAR_QUOTA_KEY: &str = "_llm_quota_key";
const VAR_QUOTA_RESERVED: &str = "_llm_quota_reserved";
const VAR_QUOTA_REM_REQ: &str = "_llm_quota_rem_req";
const VAR_QUOTA_REM_TOK: &str = "_llm_quota_rem_tok";

pub struct LlmQuotaPlugin {
    name: String,
    condition: Option<Condition>,
    key_spec: Vec<String>,
    rpm: u64,
    tpm: u64,
    emit_headers: bool,
    limiter: TokenQuotaLimiter,
}

impl LlmQuotaPlugin {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: &str,
        condition_src: Option<&str>,
        key: &str,
        rpm: u64,
        tpm: u64,
        burst_tokens: Option<u64>,
        max_entries: usize,
        emit_headers: bool,
    ) -> Result<Self, ProxyError> {
        let condition = match condition_src {
            Some(src) => Some(Condition::compile(src).map_err(|e| {
                ProxyError::Config(format!("plugin '{name}' condition compile error: {e}"))
            })?),
            None => None,
        };
        let key_spec: Vec<String> = key
            .split('+')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        Ok(Self {
            name: name.to_string(),
            condition,
            key_spec,
            rpm,
            tpm,
            emit_headers,
            limiter: TokenQuotaLimiter::new(rpm, tpm, burst_tokens, max_entries),
        })
    }

    fn build_quota_key(&self, ctx: &RequestContext, detected_model: Option<&str>) -> String {
        let model = detected_model
            .or_else(|| ctx.header_str("x-llm-model"))
            .unwrap_or("default-model");
        let mut parts = Vec::with_capacity(self.key_spec.len().max(1));
        for dim in &self.key_spec {
            let val = match dim.as_str() {
                "tenant" => ctx.tenant_id.clone(),
                "user" => ctx
                    .auth_user
                    .clone()
                    .unwrap_or_else(|| ctx.client.real_ip.to_string()),
                "model" => model.to_string(),
                "client_ip" => ctx.client.real_ip.to_string(),
                "api_key" => {
                    let raw = ctx
                        .header_str("x-api-key")
                        .or_else(|| ctx.header_str("authorization"))
                        .unwrap_or("anon");
                    let mut h = Sha256::new();
                    h.update(raw.as_bytes());
                    let digest = h.finalize();
                    format!(
                        "{:02x}{:02x}{:02x}{:02x}",
                        digest[0], digest[1], digest[2], digest[3]
                    )
                }
                other if other.starts_with("header:") => ctx
                    .header_str(&other["header:".len()..])
                    .unwrap_or("-")
                    .to_string(),
                _ => ctx.tenant_id.clone(),
            };
            parts.push(val);
        }
        parts.join("|")
    }
}

#[async_trait]
impl HttpPlugin for LlmQuotaPlugin {
    fn name(&self) -> &str {
        &self.name
    }

    fn category(&self) -> &str {
        "llm_quota"
    }

    fn condition(&self) -> Option<&Condition> {
        self.condition.as_ref()
    }

    async fn on_request_body_chunk(
        &self,
        ctx: &mut RequestContext,
        chunk: &mut Bytes,
        _eos: bool,
    ) -> PluginResult {
        let (body_model, mut estimated_tokens) = estimate_llm_request_tokens(chunk);
        if let Some(explicit_cost) = ctx
            .header_str("x-token-cost")
            .and_then(|s| s.trim().parse::<u64>().ok())
        {
            estimated_tokens = explicit_cost.max(1);
        }

        let qkey = self.build_quota_key(ctx, body_model.as_deref());
        match self.limiter.check_and_reserve(&qkey, estimated_tokens) {
            TokenQuotaDecision::Allowed {
                remaining_requests,
                remaining_tokens,
                reserved_tokens,
                ..
            } => {
                ctx.custom_vars.insert(VAR_QUOTA_KEY.into(), qkey);
                ctx.custom_vars
                    .insert(VAR_QUOTA_RESERVED.into(), reserved_tokens.to_string());
                ctx.custom_vars
                    .insert(VAR_QUOTA_REM_REQ.into(), remaining_requests.to_string());
                ctx.custom_vars
                    .insert(VAR_QUOTA_REM_TOK.into(), remaining_tokens.to_string());
                Ok(PluginAction::Continue)
            }
            TokenQuotaDecision::DeniedRequests {
                limit_rpm,
                retry_after_secs,
            } => {
                ctx.audit_verdict = "LLM_RPM_LIMITED".into();
                let mut resp = SimpleResponse::json(
                    StatusCode::TOO_MANY_REQUESTS,
                    &serde_json::json!({
                        "error": {
                            "type": "requests_exceeded",
                            "message": format!("LLM request quota exceeded (limit={} RPM)", limit_rpm),
                            "retry_after_secs": retry_after_secs,
                        }
                    }),
                );
                if let Ok(v) = HeaderValue::from_str(&retry_after_secs.to_string()) {
                    resp.headers.insert(header::RETRY_AFTER, v);
                }
                if self.emit_headers {
                    insert_u64_hdr(&mut resp.headers, "x-ratelimit-limit-requests", limit_rpm);
                    insert_u64_hdr(&mut resp.headers, "x-ratelimit-remaining-requests", 0);
                }
                Ok(PluginAction::ShortCircuit(resp))
            }
            TokenQuotaDecision::DeniedTokens {
                limit_tpm,
                remaining_tokens,
                requested_tokens,
                retry_after_secs,
            } => {
                ctx.audit_verdict = "LLM_TPM_LIMITED".into();
                let mut resp = SimpleResponse::json(
                    StatusCode::TOO_MANY_REQUESTS,
                    &serde_json::json!({
                        "error": {
                            "type": "tokens_exceeded",
                            "message": format!(
                                "LLM token quota exceeded (requested={} tokens, remaining={}, limit={} TPM)",
                                requested_tokens, remaining_tokens, limit_tpm
                            ),
                            "retry_after_secs": retry_after_secs,
                        }
                    }),
                );
                if let Ok(v) = HeaderValue::from_str(&retry_after_secs.to_string()) {
                    resp.headers.insert(header::RETRY_AFTER, v);
                }
                if self.emit_headers {
                    insert_u64_hdr(&mut resp.headers, "x-ratelimit-limit-tokens", limit_tpm);
                    insert_u64_hdr(
                        &mut resp.headers,
                        "x-ratelimit-remaining-tokens",
                        remaining_tokens,
                    );
                }
                Ok(PluginAction::ShortCircuit(resp))
            }
        }
    }

    async fn on_response_filter(&self, ctx: &mut RequestContext) -> PluginResult {
        if !self.emit_headers {
            return Ok(PluginAction::Continue);
        }
        if self.rpm > 0 {
            insert_u64_hdr(&mut ctx.response_headers, "x-ratelimit-limit-requests", self.rpm);
            if let Some(rem) = ctx
                .custom_vars
                .get(VAR_QUOTA_REM_REQ)
                .and_then(|s| s.parse::<u64>().ok())
            {
                insert_u64_hdr(&mut ctx.response_headers, "x-ratelimit-remaining-requests", rem);
            }
        }
        if self.tpm > 0 {
            insert_u64_hdr(&mut ctx.response_headers, "x-ratelimit-limit-tokens", self.tpm);
            if let Some(rem) = ctx
                .custom_vars
                .get(VAR_QUOTA_REM_TOK)
                .and_then(|s| s.parse::<u64>().ok())
            {
                insert_u64_hdr(&mut ctx.response_headers, "x-ratelimit-remaining-tokens", rem);
            }
        }
        if let Some(resv) = ctx
            .custom_vars
            .get(VAR_QUOTA_RESERVED)
            .and_then(|s| s.parse::<u64>().ok())
        {
            insert_u64_hdr(&mut ctx.response_headers, "x-ferry-estimated-tokens", resv);
        }
        Ok(PluginAction::Continue)
    }

    async fn on_response_body_chunk(
        &self,
        ctx: &mut RequestContext,
        chunk: &mut Bytes,
        _eos: bool,
    ) -> PluginResult {
        let Some(actual_tokens) = extract_llm_response_usage(chunk) else {
            return Ok(PluginAction::Continue);
        };
        let qkey = ctx.custom_vars.get(VAR_QUOTA_KEY).cloned();
        let reserved = ctx
            .custom_vars
            .get(VAR_QUOTA_RESERVED)
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        if let Some(k) = qkey {
            if let Some(updated_rem) =
                self.limiter
                    .reconcile_actual_tokens(&k, reserved, actual_tokens)
            {
                if self.emit_headers && self.tpm > 0 {
                    insert_u64_hdr(
                        &mut ctx.response_headers,
                        "x-ratelimit-remaining-tokens",
                        updated_rem,
                    );
                }
            }
        }
        if self.emit_headers {
            insert_u64_hdr(
                &mut ctx.response_headers,
                "x-ferry-actual-tokens",
                actual_tokens,
            );
        }
        Ok(PluginAction::Continue)
    }
}

fn insert_u64_hdr(headers: &mut http::HeaderMap, name: &'static str, val: u64) {
    if let Ok(v) = HeaderValue::from_str(&val.to_string()) {
        headers.insert(HeaderName::from_static(name), v);
    }
}
