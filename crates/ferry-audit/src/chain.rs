use chrono::Utc;
use ferry_core::RequestContext;
use parking_lot::Mutex;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fs::OpenOptions;
use std::io::Write;

const MAX_RECENT_RECORDS: usize = 200;

#[derive(Debug, Clone, Serialize)]
pub struct AuditRecord {
    pub timestamp: String,
    pub stage: String, // "ingress_upstream" | "egress_departure"
    pub direction: String,
    pub request_id: String,
    pub tenant: String,
    pub rule: String,
    pub target: String,
    pub client_ip: String,
    pub geo_country: Option<String>,
    pub geo_region: Option<String>,
    pub auth_user: Option<String>,
    pub method: String,
    pub host: String,
    pub path: String,
    pub status: u16,
    pub latency_ms: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub verdict: String,
    pub redacted_headers: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain_hash: Option<String>,
}

pub struct AuditSink {
    output_file: Option<String>,
    redact_headers: HashSet<String>,
    hash_chain: bool,
    last_hash: Mutex<String>,
    file_lock: Mutex<()>,
    recent: Mutex<VecDeque<AuditRecord>>,
}

impl AuditSink {
    pub fn new(output_file: Option<String>, redact_headers: Vec<String>, hash_chain: bool) -> Self {
        let redact_set = redact_headers
            .into_iter()
            .map(|h| h.to_ascii_lowercase())
            .collect();
        Self {
            output_file,
            redact_headers: redact_set,
            hash_chain,
            last_hash: Mutex::new("0".repeat(64)),
            file_lock: Mutex::new(()),
            recent: Mutex::new(VecDeque::with_capacity(MAX_RECENT_RECORDS)),
        }
    }

    pub fn last_chain_hash(&self) -> String {
        self.last_hash.lock().clone()
    }

    pub fn recent_records(&self, limit: usize) -> Vec<AuditRecord> {
        self.recent
            .lock()
            .iter()
            .rev()
            .take(limit)
            .cloned()
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn emit(
        &self,
        stage: &str,
        ctx: &RequestContext,
        target: &str,
        status: u16,
        bytes_in: u64,
        bytes_out: u64,
        verdict: &str,
    ) -> AuditRecord {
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
        let chain_hash = if self.hash_chain {
            let mut prev = self.last_hash.lock();
            let mut hasher = Sha256::new();
            hasher.update(prev.as_bytes());
            hasher.update(ts.as_bytes());
            hasher.update(stage.as_bytes());
            hasher.update(ctx.direction.as_str().as_bytes());
            hasher.update(ctx.request_id.as_bytes());
            hasher.update(target.as_bytes());
            hasher.update(status.to_be_bytes());
            hasher.update(verdict.as_bytes());
            let hex = format!("{:x}", hasher.finalize());
            *prev = hex.clone();
            Some(hex)
        } else {
            None
        };

        let record = AuditRecord {
            timestamp: ts,
            stage: stage.to_string(),
            direction: ctx.direction.as_str().to_string(),
            request_id: ctx.request_id.clone(),
            tenant: ctx.tenant_id.clone(),
            rule: ctx.route_name.clone().unwrap_or_else(|| "-".into()),
            target: target.to_string(),
            client_ip: ctx.client.real_ip.to_string(),
            geo_country: ctx.geo.country.clone(),
            geo_region: ctx.geo.region.clone(),
            auth_user: ctx.auth_user.clone(),
            method: ctx.method.clone(),
            host: ctx.host.clone(),
            path: ctx.path.clone(),
            status,
            latency_ms: ctx.elapsed_ms(),
            bytes_in,
            bytes_out,
            verdict: verdict.to_string(),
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
                tracing::info!(target: "ferry_audit", stage = %stage, audit = %line);
            }
        }

        {
            let mut q = self.recent.lock();
            if q.len() >= MAX_RECENT_RECORDS {
                q.pop_front();
            }
            q.push_back(record.clone());
        }

        record
    }
}
