pub mod audit_log;
pub mod auth;
pub mod compress;
pub mod dlp;
pub mod fingerprint;
pub mod headers;
pub mod honeypot;
pub mod ip_acl;
pub mod llm_quota;
pub mod rate_limit;
pub mod rewrite;
pub mod tag;
pub mod waf;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use bytes::Bytes;
use ferry_audit::AuditEngine;
use ferry_config::PluginConfig;
use ferry_core::{AtomicPosture, PluginAction, ProxyError, RequestContext, SimpleResponse};
use ferry_expr::Condition;
use std::sync::Arc;

pub type PluginResult = Result<PluginAction, ProxyError>;

#[async_trait]
pub trait HttpPlugin: Send + Sync {
    fn name(&self) -> &str;
    fn category(&self) -> &str;

    fn condition(&self) -> Option<&Condition> {
        None
    }

    fn matches(&self, ctx: &RequestContext) -> bool {
        self.condition().map(|c| c.eval(ctx)).unwrap_or(true)
    }

    async fn on_request_filter(&self, _ctx: &mut RequestContext) -> PluginResult {
        Ok(PluginAction::Continue)
    }

    async fn on_request_body_chunk(
        &self,
        _ctx: &mut RequestContext,
        _chunk: &mut Bytes,
        _eos: bool,
    ) -> PluginResult {
        Ok(PluginAction::Continue)
    }

    async fn on_upstream_request(&self, _ctx: &mut RequestContext) -> PluginResult {
        Ok(PluginAction::Continue)
    }

    async fn on_response_filter(&self, _ctx: &mut RequestContext) -> PluginResult {
        Ok(PluginAction::Continue)
    }

    async fn on_response_body_chunk(
        &self,
        _ctx: &mut RequestContext,
        _chunk: &mut Bytes,
        _eos: bool,
    ) -> PluginResult {
        Ok(PluginAction::Continue)
    }

    async fn on_error(
        &self,
        _ctx: &mut RequestContext,
        _err: &ProxyError,
    ) -> Option<SimpleResponse> {
        None
    }

    async fn on_logging(&self, _ctx: &RequestContext) {}
}

pub fn build_plugin(name: &str, cfg: &PluginConfig) -> Result<Arc<dyn HttpPlugin>, ProxyError> {
    build_plugin_with_posture(name, cfg, Arc::new(AtomicPosture::default()))
}

pub fn build_plugin_with_posture(
    name: &str,
    cfg: &PluginConfig,
    posture: Arc<AtomicPosture>,
) -> Result<Arc<dyn HttpPlugin>, ProxyError> {
    build_plugin_with_runtime(name, cfg, posture, None)
}

pub fn build_plugin_with_runtime(
    name: &str,
    cfg: &PluginConfig,
    posture: Arc<AtomicPosture>,
    audit: Option<Arc<ArcSwap<AuditEngine>>>,
) -> Result<Arc<dyn HttpPlugin>, ProxyError> {
    match cfg {
        PluginConfig::IpAcl {
            condition,
            allow,
            deny,
            deny_status,
        } => Ok(Arc::new(ip_acl::IpAclPlugin::new(
            name,
            condition.as_deref(),
            allow,
            deny,
            *deny_status,
        )?)),
        PluginConfig::RateLimit {
            condition,
            key,
            algorithm,
            rps,
            burst,
            window_secs,
            nodelay,
            max_conns,
            max_entries,
            entry_ttl_secs,
            emit_headers,
            limit_rate_bytes,
            limit_rate_after_bytes,
        } => Ok(Arc::new(rate_limit::RateLimitPlugin::new(
            name,
            condition.as_deref(),
            key,
            algorithm,
            *rps,
            *burst,
            *window_secs,
            *nodelay,
            *max_conns,
            *max_entries,
            *entry_ttl_secs,
            *emit_headers,
            *limit_rate_bytes,
            *limit_rate_after_bytes,
        )?)),
        PluginConfig::Headers {
            condition,
            request_set,
            request_remove,
            response_set,
            response_remove,
        } => Ok(Arc::new(headers::HeadersPlugin::new(
            name,
            condition.as_deref(),
            request_set.clone(),
            request_remove.clone(),
            response_set.clone(),
            response_remove.clone(),
        )?)),
        PluginConfig::Rewrite {
            condition,
            strip_prefix,
            regex,
            replacement,
        } => Ok(Arc::new(rewrite::RewritePlugin::new(
            name,
            condition.as_deref(),
            strip_prefix.clone(),
            regex.as_deref(),
            replacement.clone(),
        )?)),
        PluginConfig::Redirect {
            condition,
            location,
            status,
        } => Ok(Arc::new(rewrite::RedirectPlugin::new(
            name,
            condition.as_deref(),
            location.clone(),
            *status,
        )?)),
        PluginConfig::Auth {
            condition,
            mode,
            users,
            tokens,
            jwt_secret,
            realm,
        } => Ok(Arc::new(auth::AuthPlugin::new(
            name,
            condition.as_deref(),
            mode,
            users,
            tokens,
            jwt_secret.as_deref(),
            realm,
        )?)),
        PluginConfig::Tag {
            condition,
            tag,
            inject_header,
        } => Ok(Arc::new(tag::TagPlugin::new(
            name,
            condition.as_deref(),
            tag.clone(),
            *inject_header,
        )?)),
        PluginConfig::AuditLog {
            condition,
            output_file,
            redact_headers,
            hash_chain,
        } => Ok(Arc::new(audit_log::AuditLogPlugin::new(
            name,
            condition.as_deref(),
            output_file.clone(),
            redact_headers.clone(),
            *hash_chain,
        )?)),
        PluginConfig::Waf {
            condition,
            mode,
            anomaly_threshold,
            auto_ban_hits,
            auto_ban_ttl_secs,
            firewall_socket,
            max_inspect_body_bytes,
        } => Ok(Arc::new(waf::WafPlugin::new(
            name,
            condition.as_deref(),
            mode,
            *anomaly_threshold,
            *auto_ban_hits,
            *auto_ban_ttl_secs,
            firewall_socket.clone(),
            *max_inspect_body_bytes,
            posture,
        )?)),
        PluginConfig::Honeypot {
            condition,
            trap_paths,
            canary_token,
            tarpit_delay_ms,
            status_code,
        } => Ok(Arc::new(honeypot::HoneypotPlugin::new(
            name,
            condition.as_deref(),
            trap_paths.clone(),
            canary_token.clone(),
            *tarpit_delay_ms,
            *status_code,
            posture,
        )?)),
        PluginConfig::Dlp {
            condition,
            mode,
            max_scan_bytes,
            detectors,
            custom_patterns,
        } => Ok(Arc::new(dlp::DlpPlugin::new(
            name,
            condition.as_deref(),
            mode,
            *max_scan_bytes,
            detectors,
            custom_patterns,
            posture,
            audit,
        )?)),
        PluginConfig::LlmQuota {
            condition,
            key,
            rpm,
            tpm,
            burst_tokens,
            max_entries,
            emit_headers,
        } => Ok(Arc::new(llm_quota::LlmQuotaPlugin::new(
            name,
            condition.as_deref(),
            key,
            *rpm,
            *tpm,
            *burst_tokens,
            *max_entries,
            *emit_headers,
        )?)),
        PluginConfig::Compress {
            condition,
            algorithms,
            min_bytes,
            level,
            mime_types,
        } => Ok(Arc::new(compress::CompressPlugin::new(
            name,
            condition.as_deref(),
            algorithms,
            *min_bytes,
            *level,
            mime_types,
        )?)),
        PluginConfig::Fingerprint {
            condition,
            mode,
            deny_ja4,
            deny_ja3,
            deny_families,
            block_ua_mismatch,
            block_domain_fronting,
        } => Ok(Arc::new(fingerprint::FingerprintPlugin::new(
            name,
            condition.as_deref(),
            mode,
            deny_ja4,
            deny_ja3,
            deny_families,
            *block_ua_mismatch,
            *block_domain_fronting,
            posture,
        )?)),
    }
}
