use crate::{HttpPlugin, PluginResult};
use async_trait::async_trait;
use bytes::Bytes;
use dashmap::DashMap;
use ferry_core::{PluginAction, ProxyError, RequestContext, SimpleResponse};
use ferry_expr::Condition;
use ferry_ratelimit::{
    apply_ratelimit_headers, Algorithm, BandwidthLimiter, ConnGuard, ConnLimiter,
    RateLimitDecision, RateLimitSpec, RateLimiter,
};
use http::{HeaderValue, StatusCode};
use std::time::Duration;

pub struct RateLimitPlugin {
    name: String,
    condition: Option<Condition>,
    key_spec: String,
    limiter: RateLimiter,
    conn_limiter: ConnLimiter,
    max_conns: u64,
    emit_headers: bool,
    limit_rate_bytes: u64,
    limit_rate_after_bytes: u64,
    /// Holds active RAII ConnGuards per request_id until on_logging cleans up
    active_guards: DashMap<String, ConnGuard>,
    /// Holds per-request bandwidth shapers when limit_rate_bytes > 0
    bw_shapers: DashMap<String, BandwidthLimiter>,
    /// Last decision per request_id so on_response_filter can emit X-RateLimit-* headers
    decisions: DashMap<String, RateLimitDecision>,
}

impl RateLimitPlugin {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: &str,
        cond: Option<&str>,
        key_spec: &str,
        algorithm: &str,
        rps: f64,
        burst: u64,
        window_secs: u64,
        nodelay: bool,
        max_conns: u64,
        max_entries: usize,
        entry_ttl_secs: u64,
        emit_headers: bool,
        limit_rate_bytes: u64,
        limit_rate_after_bytes: u64,
    ) -> Result<Self, ProxyError> {
        let condition = cond.map(Condition::compile).transpose()?;
        let algo = match algorithm {
            "gcra" => Algorithm::Gcra,
            "sliding_window" => Algorithm::SlidingWindow,
            _ => Algorithm::TokenBucket,
        };
        let limiter = RateLimiter::new(RateLimitSpec {
            algorithm: algo,
            rps,
            burst,
            window_secs,
            nodelay,
            max_entries,
            entry_ttl: Duration::from_secs(entry_ttl_secs.max(1)),
        });
        Ok(Self {
            name: name.to_string(),
            condition,
            key_spec: key_spec.to_string(),
            limiter,
            conn_limiter: ConnLimiter::new(),
            max_conns,
            emit_headers,
            limit_rate_bytes,
            limit_rate_after_bytes,
            active_guards: DashMap::new(),
            bw_shapers: DashMap::new(),
            decisions: DashMap::new(),
        })
    }

    /// Supports composite keys separated by '+', e.g. "client_ip+path", "tenant+header:x-api-key"
    fn resolve_key(&self, ctx: &RequestContext) -> String {
        let mut parts = Vec::new();
        for seg in self.key_spec.split('+') {
            let s = seg.trim();
            let val = match s {
                "tenant" => ctx.tenant_id.clone(),
                "path" => ctx.path.clone(),
                "host" => ctx.host.clone(),
                "auth_user" => ctx
                    .auth_user
                    .clone()
                    .unwrap_or_else(|| "anonymous".to_string()),
                "ja4" => ctx
                    .client
                    .fingerprint
                    .ja4
                    .clone()
                    .unwrap_or_else(|| ctx.client.real_ip.to_string()),
                "ja4h" => ctx
                    .client
                    .fingerprint
                    .ja4h
                    .clone()
                    .unwrap_or_else(|| ctx.client.real_ip.to_string()),
                "fp_family" => ctx.client.fingerprint.client_family.clone(),
                "global" => "global".into(),
                k if k.starts_with("header:") => {
                    let h = &k["header:".len()..];
                    ctx.header_str(h).unwrap_or("missing").to_string()
                }
                _ => ctx.client.real_ip.to_string(),
            };
            parts.push(val);
        }
        parts.join("|")
    }
}

#[async_trait]
impl HttpPlugin for RateLimitPlugin {
    fn name(&self) -> &str {
        &self.name
    }

    fn category(&self) -> &str {
        "rate_limit"
    }

    fn condition(&self) -> Option<&Condition> {
        self.condition.as_ref()
    }

    async fn on_request_filter(&self, ctx: &mut RequestContext) -> PluginResult {
        let key = self.resolve_key(ctx);

        // 1. Concurrency guard (limit_conn) with RAII ConnGuard
        if self.max_conns > 0 {
            match self.conn_limiter.try_acquire(&key, self.max_conns) {
                Some(guard) => {
                    self.active_guards.insert(ctx.request_id.clone(), guard);
                }
                None => {
                    ctx.audit_verdict = "BLOCK_LIMIT_CONN".into();
                    return Ok(PluginAction::ShortCircuit(
                        SimpleResponse::new(
                            StatusCode::TOO_MANY_REQUESTS,
                            "Concurrent connection limit exceeded",
                        )
                        .with_header(http::header::RETRY_AFTER, HeaderValue::from_static("1")),
                    ));
                }
            }
        }

        // 2. Request rate limiter (TokenBucket / GCRA / SlidingWindow)
        let decision = self.limiter.check(&key);
        match &decision {
            RateLimitDecision::Allowed { delay, .. } => {
                if !delay.is_zero() {
                    tokio::time::sleep(*delay).await;
                }
                if self.emit_headers {
                    self.decisions.insert(ctx.request_id.clone(), decision);
                }
                if self.limit_rate_bytes > 0 {
                    self.bw_shapers.insert(
                        ctx.request_id.clone(),
                        BandwidthLimiter::new(self.limit_rate_bytes, self.limit_rate_after_bytes),
                    );
                }
                Ok(PluginAction::Continue)
            }
            RateLimitDecision::Rejected { .. } => {
                // Release conn guard immediately on reject
                self.active_guards.remove(&ctx.request_id);
                ctx.audit_verdict = "BLOCK_RATE_LIMIT".into();
                let mut resp =
                    SimpleResponse::new(StatusCode::TOO_MANY_REQUESTS, "Rate limit exceeded");
                if self.emit_headers {
                    apply_ratelimit_headers(&mut resp.headers, &decision);
                }
                Ok(PluginAction::ShortCircuit(resp))
            }
        }
    }

    async fn on_response_filter(&self, ctx: &mut RequestContext) -> PluginResult {
        if self.emit_headers {
            if let Some((_, decision)) = self.decisions.remove(&ctx.request_id) {
                apply_ratelimit_headers(&mut ctx.response_headers, &decision);
            }
        }
        Ok(PluginAction::Continue)
    }

    async fn on_response_body_chunk(
        &self,
        ctx: &mut RequestContext,
        chunk: &mut Bytes,
        _eos: bool,
    ) -> PluginResult {
        if self.limit_rate_bytes > 0 {
            if let Some(mut entry) = self.bw_shapers.get_mut(&ctx.request_id) {
                let wait = entry.consume_at(chunk.len(), std::time::Instant::now());
                drop(entry);
                if !wait.is_zero() {
                    tokio::time::sleep(wait).await;
                }
            }
        }
        Ok(PluginAction::Continue)
    }

    async fn on_logging(&self, ctx: &RequestContext) {
        self.active_guards.remove(&ctx.request_id);
        self.bw_shapers.remove(&ctx.request_id);
        self.decisions.remove(&ctx.request_id);
    }
}
