use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const RING_SECONDS: usize = 900; // 15-minute sliding window
const MAX_RECENT_EVENTS: usize = 200;

#[derive(Debug, Clone, Default)]
struct SecondBucket {
    epoch_sec: u64,
    requests: u64,
    s2xx: u64,
    s3xx: u64,
    s4xx: u64,
    s5xx: u64,
    blocked: u64,
    bytes_in: u64,
    bytes_out: u64,
    latencies_ms: Vec<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RecentEvent {
    pub timestamp: DateTime<Utc>,
    pub direction: String,
    pub request_id: String,
    pub tenant: String,
    pub route: String,
    pub client_ip: String,
    pub method: String,
    pub host: String,
    pub path: String,
    pub status: u16,
    pub latency_ms: u64,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SeriesPoint {
    pub epoch_sec: u64,
    pub rps: u64,
    pub s5xx: u64,
    pub blocked: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MetricsSnapshot {
    pub uptime_secs: u64,
    pub active_connections: u64,
    pub total_requests: u64,
    pub ingress_requests: u64,
    pub egress_requests: u64,
    pub egress_ssrf_blocked: u64,
    pub honeypot_hits: u64,
    pub window_seconds: usize,
    pub window_requests: u64,
    pub s2xx: u64,
    pub s3xx: u64,
    pub s4xx: u64,
    pub s5xx: u64,
    pub blocked: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub p50_ms: u64,
    pub p95_ms: u64,
    pub p99_ms: u64,
    pub by_tenant: HashMap<String, u64>,
    pub recent_series_60s: Vec<SeriesPoint>,
    pub recent_events: Vec<RecentEvent>,
}

pub struct MetricsStore {
    started_epoch: u64,
    active_connections: AtomicU64,
    total_requests: AtomicU64,
    total_ingress_requests: AtomicU64,
    total_egress_requests: AtomicU64,
    total_egress_ssrf_blocked: AtomicU64,
    total_honeypot_hits: AtomicU64,
    total_2xx: AtomicU64,
    total_3xx: AtomicU64,
    total_4xx: AtomicU64,
    total_5xx: AtomicU64,
    total_blocked: AtomicU64,
    total_blackholed: AtomicU64,
    total_mirrored: AtomicU64,
    total_mirror_dropped: AtomicU64,
    total_reloads: AtomicU64,
    ring: Mutex<Vec<SecondBucket>>,
    tenant_counts: Mutex<HashMap<String, u64>>,
    recent_events: Mutex<VecDeque<RecentEvent>>,
}

impl Default for MetricsStore {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricsStore {
    pub fn new() -> Self {
        Self {
            started_epoch: now_epoch_sec(),
            active_connections: AtomicU64::new(0),
            total_requests: AtomicU64::new(0),
            total_ingress_requests: AtomicU64::new(0),
            total_egress_requests: AtomicU64::new(0),
            total_egress_ssrf_blocked: AtomicU64::new(0),
            total_honeypot_hits: AtomicU64::new(0),
            total_2xx: AtomicU64::new(0),
            total_3xx: AtomicU64::new(0),
            total_4xx: AtomicU64::new(0),
            total_5xx: AtomicU64::new(0),
            total_blocked: AtomicU64::new(0),
            total_blackholed: AtomicU64::new(0),
            total_mirrored: AtomicU64::new(0),
            total_mirror_dropped: AtomicU64::new(0),
            total_reloads: AtomicU64::new(0),
            ring: Mutex::new(vec![SecondBucket::default(); RING_SECONDS]),
            tenant_counts: Mutex::new(HashMap::new()),
            recent_events: Mutex::new(VecDeque::with_capacity(MAX_RECENT_EVENTS)),
        }
    }

    pub fn inc_conn(&self) {
        self.active_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dec_conn(&self) {
        self.active_connections.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn inc_blackholed(&self) {
        self.total_blackholed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_egress_ssrf_blocked(&self) {
        self.total_egress_ssrf_blocked.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_honeypot_hit(&self) {
        self.total_honeypot_hits.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_mirrored(&self) {
        self.total_mirrored.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_mirror_dropped(&self) {
        self.total_mirror_dropped.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_reloads(&self) {
        self.total_reloads.fetch_add(1, Ordering::Relaxed);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_request(
        &self,
        request_id: &str,
        tenant: &str,
        route: &str,
        client_ip: &str,
        method: &str,
        host: &str,
        path: &str,
        status: u16,
        latency_ms: u64,
        bytes_in: u64,
        bytes_out: u64,
        blocked_reason: Option<&str>,
    ) {
        self.record_directed_request(
            "ingress",
            request_id,
            tenant,
            route,
            client_ip,
            method,
            host,
            path,
            status,
            latency_ms,
            bytes_in,
            bytes_out,
            blocked_reason,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_directed_request(
        &self,
        direction: &str,
        request_id: &str,
        tenant: &str,
        route: &str,
        client_ip: &str,
        method: &str,
        host: &str,
        path: &str,
        status: u16,
        latency_ms: u64,
        bytes_in: u64,
        bytes_out: u64,
        blocked_reason: Option<&str>,
    ) {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        if direction == "egress" {
            self.total_egress_requests.fetch_add(1, Ordering::Relaxed);
        } else {
            self.total_ingress_requests.fetch_add(1, Ordering::Relaxed);
        }
        match status {
            200..=299 => {
                self.total_2xx.fetch_add(1, Ordering::Relaxed);
            }
            300..=399 => {
                self.total_3xx.fetch_add(1, Ordering::Relaxed);
            }
            400..=499 => {
                self.total_4xx.fetch_add(1, Ordering::Relaxed);
            }
            500..=599 => {
                self.total_5xx.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
        if blocked_reason.is_some() {
            self.total_blocked.fetch_add(1, Ordering::Relaxed);
        }

        let sec = now_epoch_sec();
        let idx = (sec as usize) % RING_SECONDS;
        {
            let mut ring = self.ring.lock();
            let bucket = &mut ring[idx];
            if bucket.epoch_sec != sec {
                *bucket = SecondBucket {
                    epoch_sec: sec,
                    ..Default::default()
                };
            }
            bucket.requests += 1;
            match status {
                200..=299 => bucket.s2xx += 1,
                300..=399 => bucket.s3xx += 1,
                400..=499 => bucket.s4xx += 1,
                500..=599 => bucket.s5xx += 1,
                _ => {}
            }
            if blocked_reason.is_some() {
                bucket.blocked += 1;
            }
            bucket.bytes_in += bytes_in;
            bucket.bytes_out += bytes_out;
            if bucket.latencies_ms.len() < 1024 {
                bucket.latencies_ms.push(latency_ms);
            }
        }

        {
            let mut tc = self.tenant_counts.lock();
            *tc.entry(tenant.to_string()).or_insert(0) += 1;
        }

        if status >= 500 || blocked_reason.is_some() {
            let mut events = self.recent_events.lock();
            if events.len() >= MAX_RECENT_EVENTS {
                events.pop_front();
            }
            events.push_back(RecentEvent {
                timestamp: Utc::now(),
                direction: direction.to_string(),
                request_id: request_id.to_string(),
                tenant: tenant.to_string(),
                route: route.to_string(),
                client_ip: client_ip.to_string(),
                method: method.to_string(),
                host: host.to_string(),
                path: path.to_string(),
                status,
                latency_ms,
                reason: blocked_reason.unwrap_or("upstream_or_server_error").to_string(),
            });
        }
    }

    pub fn snapshot(&self) -> MetricsSnapshot {
        let now = now_epoch_sec();
        let cutoff = now.saturating_sub(RING_SECONDS as u64);
        let cutoff_60 = now.saturating_sub(60);

        let mut window_requests = 0;
        let mut s2xx = 0;
        let mut s3xx = 0;
        let mut s4xx = 0;
        let mut s5xx = 0;
        let mut blocked = 0;
        let mut bytes_in = 0;
        let mut bytes_out = 0;
        let mut all_lat = Vec::new();
        let mut series = Vec::new();

        {
            let ring = self.ring.lock();
            for b in ring.iter() {
                if b.epoch_sec > cutoff && b.epoch_sec <= now {
                    window_requests += b.requests;
                    s2xx += b.s2xx;
                    s3xx += b.s3xx;
                    s4xx += b.s4xx;
                    s5xx += b.s5xx;
                    blocked += b.blocked;
                    bytes_in += b.bytes_in;
                    bytes_out += b.bytes_out;
                    all_lat.extend_from_slice(&b.latencies_ms);
                    if b.epoch_sec > cutoff_60 {
                        series.push(SeriesPoint {
                            epoch_sec: b.epoch_sec,
                            rps: b.requests,
                            s5xx: b.s5xx,
                            blocked: b.blocked,
                        });
                    }
                }
            }
        }

        series.sort_by_key(|p| p.epoch_sec);
        all_lat.sort_unstable();

        let p50_ms = percentile(&all_lat, 50.0);
        let p95_ms = percentile(&all_lat, 95.0);
        let p99_ms = percentile(&all_lat, 99.0);

        let by_tenant = self.tenant_counts.lock().clone();
        let recent_events: Vec<RecentEvent> =
            self.recent_events.lock().iter().rev().cloned().collect();

        MetricsSnapshot {
            uptime_secs: now.saturating_sub(self.started_epoch),
            active_connections: self.active_connections.load(Ordering::Relaxed),
            total_requests: self.total_requests.load(Ordering::Relaxed),
            ingress_requests: self.total_ingress_requests.load(Ordering::Relaxed),
            egress_requests: self.total_egress_requests.load(Ordering::Relaxed),
            egress_ssrf_blocked: self.total_egress_ssrf_blocked.load(Ordering::Relaxed),
            honeypot_hits: self.total_honeypot_hits.load(Ordering::Relaxed),
            window_seconds: RING_SECONDS,
            window_requests,
            s2xx,
            s3xx,
            s4xx,
            s5xx,
            blocked,
            bytes_in,
            bytes_out,
            p50_ms,
            p95_ms,
            p99_ms,
            by_tenant,
            recent_series_60s: series,
            recent_events,
        }
    }

    pub fn render_prometheus(&self) -> String {
        let snap = self.snapshot();
        let mut out = String::with_capacity(1024);
        out.push_str("# HELP ferry_active_connections Current active client connections\n");
        out.push_str("# TYPE ferry_active_connections gauge\n");
        out.push_str(&format!("ferry_active_connections {}\n", snap.active_connections));

        out.push_str("# HELP ferry_requests_total Total HTTP requests handled\n");
        out.push_str("# TYPE ferry_requests_total counter\n");
        out.push_str(&format!(
            "ferry_requests_total{{class=\"2xx\"}} {}\n",
            self.total_2xx.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "ferry_requests_total{{class=\"3xx\"}} {}\n",
            self.total_3xx.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "ferry_requests_total{{class=\"4xx\"}} {}\n",
            self.total_4xx.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "ferry_requests_total{{class=\"5xx\"}} {}\n",
            self.total_5xx.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP ferry_direction_requests_total Total requests split by traffic direction (ingress vs egress)\n");
        out.push_str("# TYPE ferry_direction_requests_total counter\n");
        out.push_str(&format!(
            "ferry_direction_requests_total{{direction=\"ingress\"}} {}\n",
            self.total_ingress_requests.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "ferry_direction_requests_total{{direction=\"egress\"}} {}\n",
            self.total_egress_requests.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP ferry_egress_ssrf_blocked_total Total egress requests blocked by anti-SSRF private IP filter\n");
        out.push_str("# TYPE ferry_egress_ssrf_blocked_total counter\n");
        out.push_str(&format!(
            "ferry_egress_ssrf_blocked_total {}\n",
            self.total_egress_ssrf_blocked.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP ferry_honeypot_hits_total Total requests trapped by deception honeypot plugin\n");
        out.push_str("# TYPE ferry_honeypot_hits_total counter\n");
        out.push_str(&format!(
            "ferry_honeypot_hits_total {}\n",
            self.total_honeypot_hits.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP ferry_blocked_requests_total Total requests blocked by plugins/WAF\n");
        out.push_str("# TYPE ferry_blocked_requests_total counter\n");
        out.push_str(&format!(
            "ferry_blocked_requests_total {}\n",
            self.total_blocked.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP ferry_blackhole_shed_total Total requests shed by BLACKHOLE subcluster\n");
        out.push_str("# TYPE ferry_blackhole_shed_total counter\n");
        out.push_str(&format!(
            "ferry_blackhole_shed_total {}\n",
            self.total_blackholed.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP ferry_mirror_requests_total Shadow mirror requests dispatched\n");
        out.push_str("# TYPE ferry_mirror_requests_total counter\n");
        out.push_str(&format!(
            "ferry_mirror_requests_total {}\n",
            self.total_mirrored.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP ferry_mirror_dropped_total Shadow mirror requests dropped on backpressure\n");
        out.push_str("# TYPE ferry_mirror_dropped_total counter\n");
        out.push_str(&format!(
            "ferry_mirror_dropped_total {}\n",
            self.total_mirror_dropped.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP ferry_config_reloads_total Successful atomic hot reloads\n");
        out.push_str("# TYPE ferry_config_reloads_total counter\n");
        out.push_str(&format!(
            "ferry_config_reloads_total {}\n",
            self.total_reloads.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP ferry_request_latency_ms_quantile Recent 15m request latency quantiles in ms\n");
        out.push_str("# TYPE ferry_request_latency_ms_quantile gauge\n");
        out.push_str(&format!(
            "ferry_request_latency_ms_quantile{{quantile=\"0.5\"}} {}\n",
            snap.p50_ms
        ));
        out.push_str(&format!(
            "ferry_request_latency_ms_quantile{{quantile=\"0.95\"}} {}\n",
            snap.p95_ms
        ));
        out.push_str(&format!(
            "ferry_request_latency_ms_quantile{{quantile=\"0.99\"}} {}\n",
            snap.p99_ms
        ));

        for (tenant, count) in &snap.by_tenant {
            out.push_str(&format!(
                "ferry_tenant_requests_total{{tenant=\"{}\"}} {}\n",
                tenant, count
            ));
        }

        out
    }
}

fn now_epoch_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn percentile(sorted: &[u64], pct: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((pct / 100.0) * (sorted.len() - 1) as f64).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}
