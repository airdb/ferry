use dashmap::DashMap;
use ferry_core::{FingerprintInfo, TrafficDirection};
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Clone, Serialize)]
pub struct TopFingerprintEntry {
    pub fingerprint: String,
    pub family: String,
    pub hits: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct FingerprintStatsSnapshot {
    pub tls_inspected_ingress: u64,
    pub tls_inspected_egress: u64,
    pub http_inspected_total: u64,
    pub anomalies_ua_tls_mismatch: u64,
    pub anomalies_sec_ch_mismatch: u64,
    pub anomalies_domain_fronting: u64,
    pub anomalies_direct_ip_tls: u64,
    pub blocked_total: u64,
    pub by_family: BTreeMap<String, u64>,
    pub top_ja4: Vec<TopFingerprintEntry>,
}

struct Ja4Entry {
    family: String,
    hits: AtomicU64,
}

/// Bounded lock-free telemetry hub for TLS (`JA4`) & HTTP (`JA4H`) fingerprints across Ingress and Egress.
pub struct FpStatsHub {
    tls_ingress: AtomicU64,
    tls_egress: AtomicU64,
    http_total: AtomicU64,
    anom_ua_tls: AtomicU64,
    anom_sec_ch: AtomicU64,
    anom_fronting: AtomicU64,
    anom_direct_ip: AtomicU64,
    blocked: AtomicU64,
    families: DashMap<String, AtomicU64>,
    ja4_table: DashMap<String, Ja4Entry>,
}

impl Default for FpStatsHub {
    fn default() -> Self {
        Self::new()
    }
}

impl FpStatsHub {
    pub fn new() -> Self {
        Self {
            tls_ingress: AtomicU64::new(0),
            tls_egress: AtomicU64::new(0),
            http_total: AtomicU64::new(0),
            anom_ua_tls: AtomicU64::new(0),
            anom_sec_ch: AtomicU64::new(0),
            anom_fronting: AtomicU64::new(0),
            anom_direct_ip: AtomicU64::new(0),
            blocked: AtomicU64::new(0),
            families: DashMap::new(),
            ja4_table: DashMap::new(),
        }
    }

    pub fn observe(&self, direction: TrafficDirection, fp: &FingerprintInfo) {
        if fp.ja4h.is_some() {
            self.http_total.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(ja4) = &fp.ja4 {
            match direction {
                TrafficDirection::Ingress => {
                    self.tls_ingress.fetch_add(1, Ordering::Relaxed);
                }
                TrafficDirection::Egress => {
                    self.tls_egress.fetch_add(1, Ordering::Relaxed);
                }
            }
            if self.ja4_table.len() < 4096 || self.ja4_table.contains_key(ja4) {
                let entry = self.ja4_table.entry(ja4.clone()).or_insert_with(|| Ja4Entry {
                    family: fp.client_family.clone(),
                    hits: AtomicU64::new(0),
                });
                entry.hits.fetch_add(1, Ordering::Relaxed);
            }
        }
        if !fp.client_family.is_empty() && self.families.len() < 128 {
            let f = self
                .families
                .entry(fp.client_family.clone())
                .or_insert_with(|| AtomicU64::new(0));
            f.fetch_add(1, Ordering::Relaxed);
        }
        for a in &fp.anomalies {
            match a.as_str() {
                "ua_tls_mismatch" => {
                    self.anom_ua_tls.fetch_add(1, Ordering::Relaxed);
                }
                "sec_ch_mismatch" => {
                    self.anom_sec_ch.fetch_add(1, Ordering::Relaxed);
                }
                "domain_fronting" => {
                    self.anom_fronting.fetch_add(1, Ordering::Relaxed);
                }
                "direct_ip_tls" => {
                    self.anom_direct_ip.fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
        }
    }

    pub fn observe_egress_connect_ja4(&self, ja4: &str, sni_present: bool) {
        self.tls_egress.fetch_add(1, Ordering::Relaxed);
        if !sni_present {
            self.anom_direct_ip.fetch_add(1, Ordering::Relaxed);
        }
        if self.ja4_table.len() < 4096 || self.ja4_table.contains_key(ja4) {
            let entry = self
                .ja4_table
                .entry(ja4.to_string())
                .or_insert_with(|| Ja4Entry {
                    family: "egress_tunnel".into(),
                    hits: AtomicU64::new(0),
                });
            entry.hits.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn inc_blocked(&self) {
        self.blocked.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self, top_limit: usize) -> FingerprintStatsSnapshot {
        let mut by_family = BTreeMap::new();
        for item in self.families.iter() {
            by_family.insert(item.key().clone(), item.value().load(Ordering::Relaxed));
        }
        let mut top_ja4: Vec<TopFingerprintEntry> = self
            .ja4_table
            .iter()
            .map(|item| TopFingerprintEntry {
                fingerprint: item.key().clone(),
                family: item.value().family.clone(),
                hits: item.value().hits.load(Ordering::Relaxed),
            })
            .collect();
        top_ja4.sort_by(|a, b| b.hits.cmp(&a.hits));
        top_ja4.truncate(top_limit.clamp(1, 200));

        FingerprintStatsSnapshot {
            tls_inspected_ingress: self.tls_ingress.load(Ordering::Relaxed),
            tls_inspected_egress: self.tls_egress.load(Ordering::Relaxed),
            http_inspected_total: self.http_total.load(Ordering::Relaxed),
            anomalies_ua_tls_mismatch: self.anom_ua_tls.load(Ordering::Relaxed),
            anomalies_sec_ch_mismatch: self.anom_sec_ch.load(Ordering::Relaxed),
            anomalies_domain_fronting: self.anom_fronting.load(Ordering::Relaxed),
            anomalies_direct_ip_tls: self.anom_direct_ip.load(Ordering::Relaxed),
            blocked_total: self.blocked.load(Ordering::Relaxed),
            by_family,
            top_ja4,
        }
    }

    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(768);
        out.push_str("# HELP ferry_fp_inspected_total Total traffic fingerprints extracted\n");
        out.push_str("# TYPE ferry_fp_inspected_total counter\n");
        out.push_str(&format!(
            "ferry_fp_inspected_total{{layer=\"tls\",direction=\"ingress\"}} {}\n",
            self.tls_ingress.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "ferry_fp_inspected_total{{layer=\"tls\",direction=\"egress\"}} {}\n",
            self.tls_egress.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "ferry_fp_inspected_total{{layer=\"http\",direction=\"all\"}} {}\n",
            self.http_total.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP ferry_fp_anomalies_total Cross-layer client spoofing & TLS anomalies detected\n");
        out.push_str("# TYPE ferry_fp_anomalies_total counter\n");
        for (kind, val) in [
            ("ua_tls_mismatch", self.anom_ua_tls.load(Ordering::Relaxed)),
            ("sec_ch_mismatch", self.anom_sec_ch.load(Ordering::Relaxed)),
            ("domain_fronting", self.anom_fronting.load(Ordering::Relaxed)),
            ("direct_ip_tls", self.anom_direct_ip.load(Ordering::Relaxed)),
        ] {
            out.push_str(&format!("ferry_fp_anomalies_total{{kind=\"{kind}\"}} {val}\n"));
        }
        out.push_str("# HELP ferry_fp_blocked_total Requests blocked by fingerprint policy\n");
        out.push_str("# TYPE ferry_fp_blocked_total counter\n");
        out.push_str(&format!(
            "ferry_fp_blocked_total {}\n",
            self.blocked.load(Ordering::Relaxed)
        ));
        out
    }
}
