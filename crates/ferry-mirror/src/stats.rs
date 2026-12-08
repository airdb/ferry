use bytes::Bytes;
use chrono::{DateTime, Utc};
use dashmap::DashMap;
use parking_lot::Mutex;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};

pub const MAX_RECENT_DIFFS: usize = 100;
const DIFF_PREVIEW_BYTES: usize = 256;

#[derive(Debug, Clone)]
pub struct ResponseSnapshot {
    pub status: u16,
    pub latency_ms: u64,
    pub body_len: usize,
    pub body_sha256: String,
    pub body_preview: String,
}

impl ResponseSnapshot {
    pub fn from_parts(status: u16, latency_ms: u64, body: &Bytes) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(body.as_ref());
        let hash_hex = format!("{:x}", hasher.finalize())[..16].to_string();
        let preview_slice = &body[..body.len().min(DIFF_PREVIEW_BYTES)];
        let body_preview = String::from_utf8_lossy(preview_slice)
            .chars()
            .filter(|c| *c != '\r' && *c != '\n')
            .take(160)
            .collect();
        Self {
            status,
            latency_ms,
            body_len: body.len(),
            body_sha256: hash_hex,
            body_preview,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct MirrorDiffRecord {
    pub timestamp: DateTime<Utc>,
    pub request_id: String,
    pub route: String,
    pub shadow_target: String,
    pub method: String,
    pub host: String,
    pub path: String,
    pub mismatch_kind: String, // "status_mismatch" | "body_mismatch"
    pub primary_status: u16,
    pub shadow_status: u16,
    pub primary_latency_ms: u64,
    pub shadow_latency_ms: u64,
    pub primary_body_len: usize,
    pub shadow_body_len: usize,
    pub primary_body_hash: String,
    pub shadow_body_hash: String,
    pub primary_preview: String,
    pub shadow_preview: String,
}

#[derive(Default)]
struct TargetCounters {
    dispatched: AtomicU64,
    dropped_backpressure: AtomicU64,
    shadow_errors: AtomicU64,
    diff_checked: AtomicU64,
    diff_matched: AtomicU64,
    diff_status_mismatch: AtomicU64,
    diff_body_mismatch: AtomicU64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MirrorTargetStat {
    pub target: String,
    pub dispatched: u64,
    pub dropped_backpressure: u64,
    pub shadow_errors: u64,
    pub diff_checked: u64,
    pub diff_matched: u64,
    pub diff_status_mismatch: u64,
    pub diff_body_mismatch: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MirrorStatsSnapshot {
    pub dispatched: u64,
    pub dropped_backpressure: u64,
    pub skipped_condition: u64,
    pub skipped_sample: u64,
    pub shadow_errors: u64,
    pub diff_checked: u64,
    pub diff_matched: u64,
    pub diff_status_mismatch: u64,
    pub diff_body_mismatch: u64,
    pub diff_match_rate_pct: f64,
    pub by_target: Vec<MirrorTargetStat>,
}

/// Shared telemetry & Shadow Diff hub across all mirror policies (survives hot reloads).
pub struct MirrorStatsHub {
    dispatched: AtomicU64,
    dropped_backpressure: AtomicU64,
    skipped_condition: AtomicU64,
    skipped_sample: AtomicU64,
    shadow_errors: AtomicU64,
    diff_checked: AtomicU64,
    diff_matched: AtomicU64,
    diff_status_mismatch: AtomicU64,
    diff_body_mismatch: AtomicU64,
    by_target: DashMap<String, TargetCounters>,
    recent_diffs: Mutex<VecDeque<MirrorDiffRecord>>,
}

impl Default for MirrorStatsHub {
    fn default() -> Self {
        Self::new()
    }
}

impl MirrorStatsHub {
    pub fn new() -> Self {
        Self {
            dispatched: AtomicU64::new(0),
            dropped_backpressure: AtomicU64::new(0),
            skipped_condition: AtomicU64::new(0),
            skipped_sample: AtomicU64::new(0),
            shadow_errors: AtomicU64::new(0),
            diff_checked: AtomicU64::new(0),
            diff_matched: AtomicU64::new(0),
            diff_status_mismatch: AtomicU64::new(0),
            diff_body_mismatch: AtomicU64::new(0),
            by_target: DashMap::new(),
            recent_diffs: Mutex::new(VecDeque::with_capacity(MAX_RECENT_DIFFS)),
        }
    }

    pub fn inc_skipped_condition(&self) {
        self.skipped_condition.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_skipped_sample(&self) {
        self.skipped_sample.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_dispatched(&self, target: &str) {
        self.dispatched.fetch_add(1, Ordering::Relaxed);
        self.by_target
            .entry(target.to_string())
            .or_default()
            .dispatched
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_dropped(&self, target: &str) {
        self.dropped_backpressure.fetch_add(1, Ordering::Relaxed);
        self.by_target
            .entry(target.to_string())
            .or_default()
            .dropped_backpressure
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_shadow_error(&self, target: &str) {
        self.shadow_errors.fetch_add(1, Ordering::Relaxed);
        self.by_target
            .entry(target.to_string())
            .or_default()
            .shadow_errors
            .fetch_add(1, Ordering::Relaxed);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn compare_and_record(
        &self,
        request_id: &str,
        route: &str,
        shadow_target: &str,
        method: &str,
        host: &str,
        path: &str,
        primary: &ResponseSnapshot,
        shadow: &ResponseSnapshot,
    ) {
        self.diff_checked.fetch_add(1, Ordering::Relaxed);
        let tentry = self.by_target.entry(shadow_target.to_string()).or_default();
        tentry.diff_checked.fetch_add(1, Ordering::Relaxed);

        let mismatch_kind = if primary.status != shadow.status {
            self.diff_status_mismatch.fetch_add(1, Ordering::Relaxed);
            tentry.diff_status_mismatch.fetch_add(1, Ordering::Relaxed);
            Some("status_mismatch")
        } else if primary.body_sha256 != shadow.body_sha256 {
            self.diff_body_mismatch.fetch_add(1, Ordering::Relaxed);
            tentry.diff_body_mismatch.fetch_add(1, Ordering::Relaxed);
            Some("body_mismatch")
        } else {
            self.diff_matched.fetch_add(1, Ordering::Relaxed);
            tentry.diff_matched.fetch_add(1, Ordering::Relaxed);
            None
        };
        drop(tentry);

        if let Some(kind) = mismatch_kind {
            let mut guard = self.recent_diffs.lock();
            if guard.len() >= MAX_RECENT_DIFFS {
                guard.pop_front();
            }
            guard.push_back(MirrorDiffRecord {
                timestamp: Utc::now(),
                request_id: request_id.to_string(),
                route: route.to_string(),
                shadow_target: shadow_target.to_string(),
                method: method.to_string(),
                host: host.to_string(),
                path: path.to_string(),
                mismatch_kind: kind.to_string(),
                primary_status: primary.status,
                shadow_status: shadow.status,
                primary_latency_ms: primary.latency_ms,
                shadow_latency_ms: shadow.latency_ms,
                primary_body_len: primary.body_len,
                shadow_body_len: shadow.body_len,
                primary_body_hash: primary.body_sha256.clone(),
                shadow_body_hash: shadow.body_sha256.clone(),
                primary_preview: primary.body_preview.clone(),
                shadow_preview: shadow.body_preview.clone(),
            });
        }
    }

    pub fn snapshot(&self) -> MirrorStatsSnapshot {
        let checked = self.diff_checked.load(Ordering::Relaxed);
        let matched = self.diff_matched.load(Ordering::Relaxed);
        let rate = if checked > 0 {
            ((matched as f64 / checked as f64) * 10000.0).round() / 100.0
        } else {
            100.0
        };
        let mut by_target: Vec<MirrorTargetStat> = self
            .by_target
            .iter()
            .map(|r| MirrorTargetStat {
                target: r.key().clone(),
                dispatched: r.value().dispatched.load(Ordering::Relaxed),
                dropped_backpressure: r.value().dropped_backpressure.load(Ordering::Relaxed),
                shadow_errors: r.value().shadow_errors.load(Ordering::Relaxed),
                diff_checked: r.value().diff_checked.load(Ordering::Relaxed),
                diff_matched: r.value().diff_matched.load(Ordering::Relaxed),
                diff_status_mismatch: r.value().diff_status_mismatch.load(Ordering::Relaxed),
                diff_body_mismatch: r.value().diff_body_mismatch.load(Ordering::Relaxed),
            })
            .collect();
        by_target.sort_by(|a, b| b.dispatched.cmp(&a.dispatched).then_with(|| a.target.cmp(&b.target)));

        MirrorStatsSnapshot {
            dispatched: self.dispatched.load(Ordering::Relaxed),
            dropped_backpressure: self.dropped_backpressure.load(Ordering::Relaxed),
            skipped_condition: self.skipped_condition.load(Ordering::Relaxed),
            skipped_sample: self.skipped_sample.load(Ordering::Relaxed),
            shadow_errors: self.shadow_errors.load(Ordering::Relaxed),
            diff_checked: checked,
            diff_matched: matched,
            diff_status_mismatch: self.diff_status_mismatch.load(Ordering::Relaxed),
            diff_body_mismatch: self.diff_body_mismatch.load(Ordering::Relaxed),
            diff_match_rate_pct: rate,
            by_target,
        }
    }

    pub fn recent_diffs(&self, limit: usize) -> Vec<MirrorDiffRecord> {
        self.recent_diffs
            .lock()
            .iter()
            .rev()
            .take(limit.clamp(1, MAX_RECENT_DIFFS))
            .cloned()
            .collect()
    }

    pub fn clear_diffs(&self) -> usize {
        let mut guard = self.recent_diffs.lock();
        let n = guard.len();
        guard.clear();
        n
    }

    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(512);
        out.push_str("# HELP ferry_mirror_dispatched_total Total shadow requests dispatched by ferry-mirror\n");
        out.push_str("# TYPE ferry_mirror_dispatched_total counter\n");
        out.push_str(&format!(
            "ferry_mirror_dispatched_total {}\n",
            self.dispatched.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP ferry_mirror_errors_total Shadow upstream errors during mirror delivery\n");
        out.push_str("# TYPE ferry_mirror_errors_total counter\n");
        out.push_str(&format!(
            "ferry_mirror_errors_total {}\n",
            self.shadow_errors.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP ferry_mirror_diff_checked_total Shadow responses compared against primary responses\n");
        out.push_str("# TYPE ferry_mirror_diff_checked_total counter\n");
        out.push_str(&format!(
            "ferry_mirror_diff_checked_total {}\n",
            self.diff_checked.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP ferry_mirror_diff_mismatch_total Primary vs shadow response mismatches by kind\n");
        out.push_str("# TYPE ferry_mirror_diff_mismatch_total counter\n");
        out.push_str(&format!(
            "ferry_mirror_diff_mismatch_total{{kind=\"status\"}} {}\n",
            self.diff_status_mismatch.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "ferry_mirror_diff_mismatch_total{{kind=\"body\"}} {}\n",
            self.diff_body_mismatch.load(Ordering::Relaxed)
        ));
        out
    }
}
