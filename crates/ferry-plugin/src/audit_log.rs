use crate::HttpPlugin;
use async_trait::async_trait;
use chrono::Utc;
use ferry_core::{ProxyError, RequestContext};
use ferry_expr::Condition;
use parking_lot::Mutex;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs::OpenOptions;
use std::io::Write;

#[derive(Serialize)]
struct AuditRecord<'a> {
    timestamp: String,
    direction: &'a str,
    request_id: &'a str,
    tenant: &'a str,
    route: &'a str,
    client_ip: String,
    auth_user: Option<&'a str>,
    method: &'a str,
    host: &'a str,
    path: &'a str,
    status: u16,
    latency_ms: u64,
    upstream_addr: Option<&'a str>,
    upstream_subcluster: Option<&'a str>,
    tags: &'a [String],
    verdict: &'a str,
    bytes_in: u64,
    bytes_out: u64,
    redacted_headers: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    chain_hash: Option<String>,
}

pub struct AuditLogPlugin {
    name: String,
    condition: Option<Condition>,
    output_file: Option<String>,
    redact_headers: HashSet<String>,
    hash_chain: bool,
    last_hash: Mutex<String>,
    file_lock: Mutex<()>,
}

impl AuditLogPlugin {
    pub fn new(
        name: &str,
        cond: Option<&str>,
        output_file: Option<String>,
        redact_headers: Vec<String>,
        hash_chain: bool,
    ) -> Result<Self, ProxyError> {
        let redact_set = redact_headers
            .into_iter()
            .map(|h| h.to_ascii_lowercase())
            .collect();
        Ok(Self {
            name: name.to_string(),
            condition: cond.map(Condition::compile).transpose()?,
            output_file,
            redact_headers: redact_set,
            hash_chain,
            last_hash: Mutex::new("0".repeat(64)),
            file_lock: Mutex::new(()),
        })
    }
}

#[async_trait]
impl HttpPlugin for AuditLogPlugin {
    fn name(&self) -> &str {
        &self.name
    }

    fn category(&self) -> &str {
        "audit_log"
    }

    fn condition(&self) -> Option<&Condition> {
        self.condition.as_ref()
    }

    async fn on_logging(&self, ctx: &RequestContext) {
        let mut redacted_headers = BTreeMap::new();
        for (k, v) in &ctx.request_headers {
            let lower = k.as_str().to_ascii_lowercase();
            if self.redact_headers.contains(&lower) {
                redacted_headers.insert(lower, "[REDACTED]".to_string());
            } else if let Ok(val) = v.to_str() {
                redacted_headers.insert(lower, val.to_string());
            }
        }

        let ts = Utc::now().to_rfc3339();
        let status = ctx.response_status.map(|s| s.as_u16()).unwrap_or(0);
        let route = ctx.route_name.as_deref().unwrap_or("-");

        let chain_hash = if self.hash_chain {
            let mut prev = self.last_hash.lock();
            let mut hasher = Sha256::new();
            hasher.update(prev.as_bytes());
            hasher.update(ts.as_bytes());
            hasher.update(ctx.request_id.as_bytes());
            hasher.update(ctx.tenant_id.as_bytes());
            hasher.update(ctx.path.as_bytes());
            hasher.update(status.to_be_bytes());
            let hex = format!("{:x}", hasher.finalize());
            *prev = hex.clone();
            Some(hex)
        } else {
            None
        };

        let record = AuditRecord {
            timestamp: ts,
            direction: ctx.direction.as_str(),
            request_id: &ctx.request_id,
            tenant: &ctx.tenant_id,
            route,
            client_ip: ctx.client.real_ip.to_string(),
            auth_user: ctx.auth_user.as_deref(),
            method: &ctx.method,
            host: &ctx.host,
            path: &ctx.path,
            status,
            latency_ms: ctx.elapsed_ms(),
            upstream_addr: ctx.upstream_addr.as_deref(),
            upstream_subcluster: ctx.upstream_subcluster.as_deref(),
            tags: &ctx.tags,
            verdict: &ctx.audit_verdict,
            bytes_in: ctx.bytes_in,
            bytes_out: ctx.bytes_out,
            redacted_headers,
            chain_hash,
        };

        if let Ok(line) = serde_json::to_string(&record) {
            if let Some(path) = &self.output_file {
                let _g = self.file_lock.lock();
                if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
                    let _ = writeln!(f, "{line}");
                }
            } else {
                tracing::info!(target: "ferry_audit", audit = %line);
            }
        }
    }
}
