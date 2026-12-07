use crate::{HttpPlugin, PluginResult};
use async_trait::async_trait;
use bytes::Bytes;
use ferry_core::{AtomicPosture, PluginAction, ProxyError, RequestContext};
use ferry_expr::Condition;
use ferry_waf::{WafAction, WafEngine, WafMode, WafSpec};
use std::sync::Arc;

pub struct WafPlugin {
    name: String,
    condition: Option<Condition>,
    engine: WafEngine,
}

impl WafPlugin {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        name: &str,
        cond: Option<&str>,
        mode_str: &str,
        anomaly_threshold: u32,
        auto_ban_hits: u32,
        auto_ban_ttl_secs: u64,
        firewall_socket: Option<String>,
        max_inspect_body_bytes: usize,
        posture: Arc<AtomicPosture>,
    ) -> Result<Self, ProxyError> {
        let condition = cond.map(Condition::compile).transpose()?;
        let mode = match mode_str {
            "log_only" => WafMode::LogOnly,
            "challenge" => WafMode::Challenge,
            _ => WafMode::Block,
        };
        let engine = WafEngine::with_posture(
            WafSpec {
                mode,
                anomaly_threshold,
                auto_ban_hits,
                auto_ban_ttl_secs,
                max_inspect_body_bytes,
                firewall_socket,
                ..Default::default()
            },
            posture,
        );
        Ok(Self {
            name: name.to_string(),
            condition,
            engine,
        })
    }
}

#[async_trait]
impl HttpPlugin for WafPlugin {
    fn name(&self) -> &str {
        &self.name
    }

    fn category(&self) -> &str {
        "waf"
    }

    fn condition(&self) -> Option<&Condition> {
        self.condition.as_ref()
    }

    async fn on_request_filter(&self, ctx: &mut RequestContext) -> PluginResult {
        let decision = self.engine.inspect(ctx, None);
        match decision.action {
            WafAction::Allow => Ok(PluginAction::Continue),
            WafAction::LogOnly { total_score, hits } => {
                ctx.audit_verdict = format!("WAF_LOG_ONLY(score={total_score})");
                tracing::warn!(
                    request_id = %ctx.request_id,
                    client_ip = %ctx.client.real_ip,
                    score = total_score,
                    hits = hits.len(),
                    "WAF shadow mode triggered"
                );
                Ok(PluginAction::Continue)
            }
            WafAction::Challenge { total_score, .. } => {
                ctx.audit_verdict = format!("WAF_CHALLENGE(score={total_score})");
                Ok(PluginAction::ShortCircuit(
                    self.engine.build_challenge_response(ctx),
                ))
            }
            WafAction::Block {
                total_score,
                hits,
                banned,
            } => {
                ctx.audit_verdict = if banned {
                    format!("WAF_BLOCK_BANNED(score={total_score})")
                } else {
                    format!("WAF_BLOCK(score={total_score})")
                };
                Ok(PluginAction::ShortCircuit(
                    self.engine.build_block_response(ctx, total_score, &hits),
                ))
            }
        }
    }

    async fn on_request_body_chunk(
        &self,
        ctx: &mut RequestContext,
        chunk: &mut Bytes,
        _eos: bool,
    ) -> PluginResult {
        let decision = self.engine.inspect(ctx, Some(chunk.as_ref()));
        match decision.action {
            WafAction::Block {
                total_score, hits, ..
            } => {
                ctx.audit_verdict = format!("WAF_BODY_BLOCK(score={total_score})");
                Ok(PluginAction::ShortCircuit(
                    self.engine.build_block_response(ctx, total_score, &hits),
                ))
            }
            _ => Ok(PluginAction::Continue),
        }
    }
}
