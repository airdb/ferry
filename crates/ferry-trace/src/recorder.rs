use chrono::{DateTime, Utc};
use dashmap::DashMap;
use ferry_core::{FingerprintInfo, GeoInfo, TrafficDirection};
use ferry_router::TraceStep;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::broadcast;

pub const DEFAULT_FLIGHT_RECORDER_MAX_ENTRIES: usize = 500;
pub const DEFAULT_SLOW_THRESHOLD_MS: f64 = 500.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StageOutcome {
    Ok,
    ShortCircuit,
    Retried,
    Error,
    Skipped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StageSpan {
    pub name: String,
    pub start_offset_ms: f64,
    pub duration_ms: f64,
    pub outcome: StageOutcome,
    pub detail: Option<String>,
}

/// Lightweight stack-friendly per-request timer (zero heap serialization on fast 2xx path).
#[derive(Debug, Clone)]
pub struct RequestTimeline {
    origin: Instant,
    stages: Vec<StageSpan>,
}

impl RequestTimeline {
    pub fn new(origin: Instant) -> Self {
        Self {
            origin,
            stages: Vec::with_capacity(10),
        }
    }

    pub fn begin(&self) -> Instant {
        Instant::now()
    }

    pub fn end_stage(
        &mut self,
        name: impl Into<String>,
        stage_start: Instant,
        outcome: StageOutcome,
        detail: Option<String>,
    ) {
        let start_offset_ms = round_ms(
            stage_start
                .saturating_duration_since(self.origin)
                .as_secs_f64()
                * 1000.0,
        );
        let duration_ms = round_ms(stage_start.elapsed().as_secs_f64() * 1000.0);
        self.stages.push(StageSpan {
            name: name.into(),
            start_offset_ms,
            duration_ms,
            outcome,
            detail,
        });
    }

    pub fn total_ms(&self) -> f64 {
        round_ms(self.origin.elapsed().as_secs_f64() * 1000.0)
    }

    pub fn stages(&self) -> &[StageSpan] {
        &self.stages
    }

    pub fn into_stages(self) -> Vec<StageSpan> {
        self.stages
    }
}

fn round_ms(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatchStepRecord {
    pub rule: String,
    pub priority: i32,
    pub outcome: String,
    pub reason: String,
}

pub fn convert_trace_steps(steps: &[TraceStep]) -> Vec<MatchStepRecord> {
    steps
        .iter()
        .map(|s| MatchStepRecord {
            rule: s.rule.clone(),
            priority: s.priority,
            outcome: format!("{:?}", s.outcome).to_ascii_lowercase(),
            reason: s.reason.clone(),
        })
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamAttemptRecord {
    pub attempt: u32,
    pub target: String,
    pub subcluster: Option<String>,
    pub duration_ms: f64,
    pub outcome: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DomainTraceDetail {
    Ingress {
        tenant: String,
        route: Option<String>,
        upstream: Option<String>,
        subcluster: Option<String>,
        buffering: String,
        cache_status: String,
        audit_verdict: String,
        attempts: Vec<UpstreamAttemptRecord>,
        mirrored_to: Option<String>,
        fallback_used: bool,
    },
    Egress {
        policy: Option<String>,
        escaper: Option<String>,
        escaper_kind: Option<String>,
        dst_host: String,
        dst_port: u16,
        dns_resolved_ips: Vec<String>,
        ssrf_checked: bool,
        ssrf_blocked_ip: Option<String>,
        dialed_addr: Option<String>,
        tunnel_mode: bool,
        #[serde(default)]
        mitm_decrypted: bool,
        close_reason: Option<String>,
        parent_proxy_status: Option<String>,
        parent_server_timing: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestTrace {
    pub node_id: String,
    pub request_id: String,
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub hop: u32,
    pub via: Vec<String>,
    pub timestamp: DateTime<Utc>,
    pub direction: TrafficDirection,
    pub listener: String,
    pub client_ip: String,
    pub ip_source: String,
    pub geo: GeoInfo,
    #[serde(default)]
    pub fingerprint: FingerprintInfo,
    pub auth_user: Option<String>,
    pub auth_groups: Vec<String>,
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub path: String,
    pub status: u16,
    pub total_ms: f64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub reason_code: String,
    pub reason_detail: Option<String>,
    pub tags: Vec<String>,
    pub trigger_reasons: Vec<String>,
    pub stages: Vec<StageSpan>,
    pub match_trace: Vec<MatchStepRecord>,
    pub domain_detail: DomainTraceDetail,
    pub redacted_req_headers: BTreeMap<String, String>,
    pub redacted_resp_headers: BTreeMap<String, String>,
}

impl RequestTrace {
    pub fn now_utc() -> DateTime<Utc> {
        Utc::now()
    }
}

struct RecorderInner {
    ring: VecDeque<Arc<RequestTrace>>,
    by_request_id: HashMap<String, Vec<Arc<RequestTrace>>>,
    by_trace_id: HashMap<String, Vec<Arc<RequestTrace>>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReasonCountRow {
    pub direction: String,
    pub reason_code: String,
    pub count: u64,
}

#[derive(Debug, Clone, Default)]
pub struct TapFilter {
    pub direction: Option<String>,
    pub host: Option<String>,
    pub path_prefix: Option<String>,
    pub status_min: Option<u16>,
    pub reason: Option<String>,
    pub client_ip: Option<String>,
}

impl TapFilter {
    pub fn matches(&self, t: &RequestTrace) -> bool {
        if let Some(d) = self.direction.as_deref().filter(|s| !s.is_empty()) {
            if !t.direction.as_str().eq_ignore_ascii_case(d) {
                return false;
            }
        }
        if let Some(h) = self.host.as_deref().filter(|s| !s.is_empty()) {
            if !t
                .host
                .to_ascii_lowercase()
                .contains(&h.to_ascii_lowercase())
            {
                return false;
            }
        }
        if let Some(p) = self.path_prefix.as_deref().filter(|s| !s.is_empty()) {
            if !t.path.starts_with(p) {
                return false;
            }
        }
        if let Some(smin) = self.status_min {
            if t.status < smin {
                return false;
            }
        }
        if let Some(rc) = self.reason.as_deref().filter(|s| !s.is_empty()) {
            if !t
                .reason_code
                .to_ascii_lowercase()
                .contains(&rc.to_ascii_lowercase())
            {
                return false;
            }
        }
        if let Some(cip) = self.client_ip.as_deref().filter(|s| !s.is_empty()) {
            if t.client_ip != cip {
                return false;
            }
        }
        true
    }
}

/// RAII Live Tap subscription handle: automatically decrements active tap counter when dropped.
pub struct TapSubscription {
    rx: broadcast::Receiver<Arc<RequestTrace>>,
    active_counter: Arc<AtomicUsize>,
}

impl TapSubscription {
    pub async fn recv(&mut self) -> Result<Arc<RequestTrace>, broadcast::error::RecvError> {
        self.rx.recv().await
    }
}

impl Drop for TapSubscription {
    fn drop(&mut self) {
        self.active_counter.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Bounded in-memory Flight Recorder storing recent anomalies, blocks, slow requests, X-Ray traces,
/// plus zero-overhead ephemeral Live Tap streaming and standardized per-reason counters.
pub struct FlightRecorder {
    max_entries: AtomicUsize,
    slow_threshold_ms_bits: AtomicU64,
    inner: RwLock<RecorderInner>,
    tap_tx: broadcast::Sender<Arc<RequestTrace>>,
    active_taps: Arc<AtomicUsize>,
    reason_counts: DashMap<(String, String), AtomicU64>,
}

impl Default for FlightRecorder {
    fn default() -> Self {
        Self::new(DEFAULT_FLIGHT_RECORDER_MAX_ENTRIES, DEFAULT_SLOW_THRESHOLD_MS)
    }
}

impl FlightRecorder {
    pub fn new(max_entries: usize, slow_threshold_ms: f64) -> Self {
        let cap = max_entries.max(16);
        let (tap_tx, _) = broadcast::channel(256);
        Self {
            max_entries: AtomicUsize::new(cap),
            slow_threshold_ms_bits: AtomicU64::new(slow_threshold_ms.to_bits()),
            inner: RwLock::new(RecorderInner {
                ring: VecDeque::with_capacity(cap),
                by_request_id: HashMap::new(),
                by_trace_id: HashMap::new(),
            }),
            tap_tx,
            active_taps: Arc::new(AtomicUsize::new(0)),
            reason_counts: DashMap::new(),
        }
    }

    pub fn update_limits(&self, max_entries: usize, slow_threshold_ms: f64) {
        self.max_entries
            .store(max_entries.max(16), Ordering::Relaxed);
        self.slow_threshold_ms_bits
            .store(slow_threshold_ms.to_bits(), Ordering::Relaxed);
    }

    pub fn observe_outcome(&self, direction: &str, reason_code: &str) {
        let key = (direction.to_string(), reason_code.to_string());
        if let Some(existing) = self.reason_counts.get(&key) {
            existing.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.reason_counts
            .entry(key)
            .or_insert_with(|| AtomicU64::new(0))
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn subscribe_tap(&self) -> TapSubscription {
        self.active_taps.fetch_add(1, Ordering::Relaxed);
        TapSubscription {
            rx: self.tap_tx.subscribe(),
            active_counter: Arc::clone(&self.active_taps),
        }
    }

    pub fn active_tap_count(&self) -> usize {
        self.active_taps.load(Ordering::Relaxed)
    }

    pub fn should_record(
        &self,
        status: u16,
        total_ms: f64,
        reason_code: &str,
        xray: bool,
        has_retries_or_fallback: bool,
    ) -> Vec<String> {
        let mut triggers = Vec::new();
        let slow_ms = f64::from_bits(self.slow_threshold_ms_bits.load(Ordering::Relaxed));
        if xray {
            triggers.push("xray_trace".into());
        }
        if status >= 400 {
            triggers.push(format!("status_{status}"));
        }
        if reason_code != "OK" && !triggers.iter().any(|t| t.starts_with("status_")) {
            triggers.push(format!("reason:{reason_code}"));
        }
        if total_ms >= slow_ms {
            triggers.push(format!("slow>={}ms", slow_ms as u64));
        }
        if has_retries_or_fallback {
            triggers.push("retry_or_fallback".into());
        }
        if triggers.is_empty() && self.active_taps.load(Ordering::Relaxed) > 0 {
            triggers.push("live_tap".into());
        }
        triggers
    }

    pub fn record(&self, trace: RequestTrace) {
        let tap_only =
            trace.trigger_reasons.len() == 1 && trace.trigger_reasons[0] == "live_tap";
        let arc = Arc::new(trace);
        if self.active_taps.load(Ordering::Relaxed) > 0 {
            let _ = self.tap_tx.send(Arc::clone(&arc));
        }
        // Ephemeral 2xx tap-only events do NOT evict persistent anomaly/X-Ray traces in the ring buffer!
        if tap_only {
            return;
        }

        let max_cap = self.max_entries.load(Ordering::Relaxed);
        let mut guard = self.inner.write();
        while guard.ring.len() >= max_cap {
            if let Some(evicted) = guard.ring.pop_front() {
                remove_arc_entry(&mut guard.by_request_id, &evicted.request_id, &evicted);
                remove_arc_entry(&mut guard.by_trace_id, &evicted.trace_id, &evicted);
            } else {
                break;
            }
        }
        guard
            .by_request_id
            .entry(arc.request_id.clone())
            .or_default()
            .push(Arc::clone(&arc));
        guard
            .by_trace_id
            .entry(arc.trace_id.clone())
            .or_default()
            .push(Arc::clone(&arc));
        guard.ring.push_back(arc);
    }

    pub fn get_by_id(&self, id: &str) -> Vec<Arc<RequestTrace>> {
        let guard = self.inner.read();
        let mut out = Vec::new();
        if let Some(list) = guard.by_request_id.get(id) {
            out.extend(list.iter().cloned());
        }
        if let Some(list) = guard.by_trace_id.get(id) {
            for item in list {
                if !out.iter().any(|x| Arc::ptr_eq(x, item)) {
                    out.push(Arc::clone(item));
                }
            }
        }
        out.sort_by(|a, b| a.hop.cmp(&b.hop).then_with(|| a.timestamp.cmp(&b.timestamp)));
        out
    }

    pub fn query(
        &self,
        direction: Option<&str>,
        status_min: Option<u16>,
        min_ms: Option<f64>,
        reason: Option<&str>,
        trace_id: Option<&str>,
        limit: usize,
    ) -> Vec<Arc<RequestTrace>> {
        let guard = self.inner.read();
        let max = limit.clamp(1, 500);
        guard
            .ring
            .iter()
            .rev()
            .filter(|t| {
                if let Some(d) = direction.filter(|s| !s.is_empty()) {
                    if !t.direction.as_str().eq_ignore_ascii_case(d) {
                        return false;
                    }
                }
                if let Some(smin) = status_min {
                    if t.status < smin {
                        return false;
                    }
                }
                if let Some(mms) = min_ms {
                    if t.total_ms < mms {
                        return false;
                    }
                }
                if let Some(rc) = reason.filter(|s| !s.is_empty()) {
                    if !t
                        .reason_code
                        .to_ascii_lowercase()
                        .contains(&rc.to_ascii_lowercase())
                    {
                        return false;
                    }
                }
                if let Some(tid) = trace_id.filter(|s| !s.is_empty()) {
                    if t.trace_id != tid && t.request_id != tid {
                        return false;
                    }
                }
                true
            })
            .take(max)
            .cloned()
            .collect()
    }

    pub fn len(&self) -> usize {
        self.inner.read().ring.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn clear(&self) -> usize {
        let mut guard = self.inner.write();
        let count = guard.ring.len();
        guard.ring.clear();
        guard.by_request_id.clear();
        guard.by_trace_id.clear();
        count
    }

    pub fn reason_summary(&self) -> Vec<ReasonCountRow> {
        let mut rows: Vec<ReasonCountRow> = self
            .reason_counts
            .iter()
            .map(|r| ReasonCountRow {
                direction: r.key().0.clone(),
                reason_code: r.key().1.clone(),
                count: r.value().load(Ordering::Relaxed),
            })
            .collect();
        rows.sort_by(|a, b| {
            b.count
                .cmp(&a.count)
                .then_with(|| a.direction.cmp(&b.direction))
                .then_with(|| a.reason_code.cmp(&b.reason_code))
        });
        rows
    }

    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(512);
        out.push_str("# HELP ferry_trace_tap_subscribers Active real-time Live Tap subscribers\n");
        out.push_str("# TYPE ferry_trace_tap_subscribers gauge\n");
        out.push_str(&format!(
            "ferry_trace_tap_subscribers {}\n",
            self.active_tap_count()
        ));
        out.push_str("# HELP ferry_trace_reason_total Requests observed by direction and standardized ING_*/EGR_* reason code\n");
        out.push_str("# TYPE ferry_trace_reason_total counter\n");
        for row in self.reason_summary() {
            out.push_str(&format!(
                "ferry_trace_reason_total{{direction=\"{}\",code=\"{}\"}} {}\n",
                row.direction, row.reason_code, row.count
            ));
        }
        out
    }
}

fn remove_arc_entry(
    map: &mut HashMap<String, Vec<Arc<RequestTrace>>>,
    key: &str,
    target: &Arc<RequestTrace>,
) {
    let mut empty = false;
    if let Some(vec) = map.get_mut(key) {
        vec.retain(|item| !Arc::ptr_eq(item, target));
        empty = vec.is_empty();
    }
    if empty {
        map.remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_flight_recorder_bounded_ring_and_dual_id_lookup() {
        let rec = FlightRecorder::new(16, 500.0);
        assert!(rec.should_record(200, 12.0, "OK", false, false).is_empty());
        assert!(!rec.should_record(200, 12.0, "OK", true, false).is_empty());
        assert!(!rec
            .should_record(403, 1.0, "EGR_SSRF_PRIVATE_IP", false, false)
            .is_empty());

        for i in 0..20 {
            rec.record(RequestTrace {
                node_id: "node-a".into(),
                request_id: format!("req-{i}"),
                trace_id: format!("trace-{}", i / 2),
                span_id: format!("span-{i}"),
                parent_span_id: None,
                hop: (i % 2 + 1) as u32,
                via: vec![],
                timestamp: Utc::now(),
                direction: TrafficDirection::Egress,
                listener: "corp".into(),
                client_ip: "10.0.1.5".into(),
                ip_source: "direct".into(),
                geo: GeoInfo::default(),
                fingerprint: FingerprintInfo::default(),
                auth_user: None,
                auth_groups: vec![],
                method: "CONNECT".into(),
                scheme: "https".into(),
                host: "ifconfig.io:443".into(),
                path: "ifconfig.io:443".into(),
                status: 403,
                total_ms: 5.0,
                bytes_in: 0,
                bytes_out: 0,
                reason_code: "EGR_POLICY_NO_MATCH".into(),
                reason_detail: None,
                tags: vec![],
                trigger_reasons: vec!["status_403".into()],
                stages: vec![],
                match_trace: vec![],
                domain_detail: DomainTraceDetail::Egress {
                    policy: None,
                    escaper: None,
                    escaper_kind: None,
                    dst_host: "ifconfig.io".into(),
                    dst_port: 443,
                    dns_resolved_ips: vec![],
                    ssrf_checked: false,
                    ssrf_blocked_ip: None,
                    dialed_addr: None,
                    tunnel_mode: true,
                    mitm_decrypted: false,
                    close_reason: None,
                    parent_proxy_status: None,
                    parent_server_timing: None,
                },
                redacted_req_headers: BTreeMap::new(),
                redacted_resp_headers: BTreeMap::new(),
            });
        }

        assert_eq!(rec.len(), 16);
        assert!(rec.get_by_id("req-0").is_empty());
        let pair = rec.get_by_id("trace-9");
        assert_eq!(pair.len(), 2);
        assert_eq!(pair[0].hop, 1);
        assert_eq!(pair[1].hop, 2);
    }

    #[tokio::test]
    async fn test_live_tap_raii_and_reason_summary_without_ring_pollution() {
        let rec = FlightRecorder::new(16, 500.0);
        rec.observe_outcome("ingress", "ING_DLP_BLOCK");
        rec.observe_outcome("ingress", "ING_DLP_BLOCK");
        rec.observe_outcome("egress", "EGR_SSRF_PRIVATE_IP");
        let summary = rec.reason_summary();
        assert_eq!(summary[0].reason_code, "ING_DLP_BLOCK");
        assert_eq!(summary[0].count, 2);

        // Zero overhead when no tap subscriber is active
        assert_eq!(rec.active_tap_count(), 0);
        assert!(rec.should_record(200, 5.0, "OK", false, false).is_empty());

        {
            let mut sub = rec.subscribe_tap();
            assert_eq!(rec.active_tap_count(), 1);
            let triggers = rec.should_record(200, 5.0, "OK", false, false);
            assert_eq!(triggers, vec!["live_tap".to_string()]);

            rec.record(RequestTrace {
                node_id: "node-tap".into(),
                request_id: "req-tap-1".into(),
                trace_id: "trace-tap-1".into(),
                span_id: "span-tap-1".into(),
                parent_span_id: None,
                hop: 1,
                via: vec![],
                timestamp: Utc::now(),
                direction: TrafficDirection::Ingress,
                listener: "http".into(),
                client_ip: "127.0.0.1".into(),
                ip_source: "direct".into(),
                geo: GeoInfo::default(),
                fingerprint: FingerprintInfo::default(),
                auth_user: None,
                auth_groups: vec![],
                method: "POST".into(),
                scheme: "http".into(),
                host: "ai.acme.test".into(),
                path: "/v1/chat/completions".into(),
                status: 200,
                total_ms: 5.0,
                bytes_in: 64,
                bytes_out: 128,
                reason_code: "OK".into(),
                reason_detail: None,
                tags: vec![],
                trigger_reasons: triggers,
                stages: vec![],
                match_trace: vec![],
                domain_detail: DomainTraceDetail::Ingress {
                    tenant: "default".into(),
                    route: Some("llm".into()),
                    upstream: Some("pool".into()),
                    subcluster: None,
                    buffering: "buffered".into(),
                    cache_status: "BYPASS".into(),
                    audit_verdict: "ALLOW".into(),
                    attempts: vec![],
                    mirrored_to: None,
                    fallback_used: false,
                },
                redacted_req_headers: BTreeMap::new(),
                redacted_resp_headers: BTreeMap::new(),
            });

            let tapped = sub.recv().await.unwrap();
            assert_eq!(tapped.request_id, "req-tap-1");
            let filter = TapFilter {
                host: Some("ai.acme".into()),
                ..Default::default()
            };
            assert!(filter.matches(&tapped));
            // Persistent anomaly ring buffer remains untouched (0 entries)!
            assert_eq!(rec.len(), 0);
        }

        // Dropping `sub` decrements active tap count back to 0 automatically!
        assert_eq!(rec.active_tap_count(), 0);
    }
}
