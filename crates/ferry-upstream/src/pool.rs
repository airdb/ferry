use bytes::Bytes;
use ferry_config::{resolve_secret, HealthCheckConfig, RetryConfig, TargetConfig, UpstreamPoolConfig};
use ferry_core::{ProxyError, RequestContext};
use ferry_tls::{UpstreamTlsConnector, UpstreamTlsSpec};
use parking_lot::Mutex;
use rand::Rng;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LbAlgorithm {
    Swrr,
    Wlc,
    ConsistentHash,
    PriorityFailover,
}

#[derive(Debug)]
pub struct BackendInstance {
    pub addr: String,
    pub base_weight: u32,
    pub model_override: Option<String>,
    pub host_override: Option<String>,
    pub api_key: Option<String>,
    pub path_override: Option<String>,
    pub active_conns: AtomicU64,
    pub healthy: AtomicBool,
    pub consecutive_failures: AtomicU32,
    pub consecutive_successes: AtomicU32,
    ejected_until: Mutex<Option<Instant>>,
    recovered_at: Mutex<Option<Instant>>,
    swrr_current: Mutex<i64>,
}

impl BackendInstance {
    fn new(cfg: &TargetConfig) -> Result<Self, ProxyError> {
        let resolved_key = match &cfg.api_key {
            Some(raw) => Some(resolve_secret(raw)?),
            None => None,
        };
        Ok(Self {
            addr: cfg.addr.clone(),
            base_weight: cfg.weight.max(1),
            model_override: cfg.model_override.clone(),
            host_override: cfg.host_override.clone(),
            api_key: resolved_key,
            path_override: cfg.path_override.clone(),
            active_conns: AtomicU64::new(0),
            healthy: AtomicBool::new(true),
            consecutive_failures: AtomicU32::new(0),
            consecutive_successes: AtomicU32::new(0),
            ejected_until: Mutex::new(None),
            recovered_at: Mutex::new(None),
            swrr_current: Mutex::new(0),
        })
    }

    pub fn is_available(&self) -> bool {
        if !self.healthy.load(Ordering::Relaxed) {
            return false;
        }
        if let Some(until) = *self.ejected_until.lock() {
            if Instant::now() < until {
                return false;
            }
            *self.ejected_until.lock() = None;
            *self.recovered_at.lock() = Some(Instant::now());
        }
        true
    }

    pub fn effective_weight(&self, slow_start_secs: u64) -> i64 {
        if slow_start_secs == 0 {
            return self.base_weight as i64;
        }
        if let Some(rec) = *self.recovered_at.lock() {
            let elapsed = rec.elapsed().as_secs_f64();
            if elapsed < slow_start_secs as f64 {
                let factor = (elapsed / slow_start_secs as f64).clamp(0.1, 1.0);
                return ((self.base_weight as f64 * factor).round() as i64).max(1);
            } else {
                *self.recovered_at.lock() = None;
            }
        }
        self.base_weight as i64
    }

    pub fn record_success(&self) {
        self.consecutive_failures.store(0, Ordering::Relaxed);
    }

    pub fn record_passive_failure(&self, max_ejection_allowed: bool) {
        let fails = self.consecutive_failures.fetch_add(1, Ordering::Relaxed) + 1;
        if fails >= 3 && max_ejection_allowed {
            let secs = (5u64 * (1u64 << (fails - 3).min(4))).min(60);
            *self.ejected_until.lock() = Some(Instant::now() + Duration::from_secs(secs));
        }
    }
}

pub struct SubCluster {
    pub name: String,
    pub instances: Vec<Arc<BackendInstance>>,
    pub model_override: Option<String>,
    pub host_override: Option<String>,
    pub api_key: Option<String>,
    pub path_override: Option<String>,
    swrr_lock: Mutex<()>,
}

impl SubCluster {
    fn pick(
        &self,
        algo: LbAlgorithm,
        hash_key: Option<&str>,
        ctx: &RequestContext,
        slow_start_secs: u64,
        exclude: &[String],
    ) -> Option<Arc<BackendInstance>> {
        let candidates: Vec<&Arc<BackendInstance>> = self
            .instances
            .iter()
            .filter(|i| i.is_available() && !exclude.contains(&i.addr))
            .collect();

        if candidates.is_empty() {
            return None;
        }

        match algo {
            LbAlgorithm::Swrr => {
                let _g = self.swrr_lock.lock();
                let mut total_weight: i64 = 0;
                let mut best_idx = 0usize;
                let mut best_val = i64::MIN;

                for (idx, inst) in candidates.iter().enumerate() {
                    let ew = inst.effective_weight(slow_start_secs);
                    total_weight += ew;
                    let mut cur = inst.swrr_current.lock();
                    *cur += ew;
                    if *cur > best_val {
                        best_val = *cur;
                        best_idx = idx;
                    }
                }
                let chosen = candidates[best_idx];
                *chosen.swrr_current.lock() -= total_weight;
                Some(Arc::clone(chosen))
            }
            LbAlgorithm::Wlc => {
                let mut best = candidates[0];
                let mut best_score = f64::INFINITY;
                for inst in &candidates {
                    let conns = inst.active_conns.load(Ordering::Relaxed) as f64;
                    let w = inst.effective_weight(slow_start_secs).max(1) as f64;
                    let score = (conns + 1.0) / w;
                    if score < best_score {
                        best_score = score;
                        best = inst;
                    }
                }
                Some(Arc::clone(best))
            }
            LbAlgorithm::ConsistentHash => {
                let key = match hash_key.unwrap_or("client_ip") {
                    "path" => ctx.path.clone(),
                    k if k.starts_with("header:") => {
                        let h = &k["header:".len()..];
                        ctx.header_str(h).unwrap_or("").to_string()
                    }
                    _ => ctx.client.real_ip.to_string(),
                };
                // Rendezvous / HRW consistent hashing
                let mut best = candidates[0];
                let mut best_hash = 0u64;
                for inst in &candidates {
                    let combined = format!("{}::{}", key, inst.addr);
                    let h = fnv1a_64(combined.as_bytes());
                    if h >= best_hash {
                        best_hash = h;
                        best = inst;
                    }
                }
                Some(Arc::clone(best))
            }
            LbAlgorithm::PriorityFailover => {
                // Deterministic ordered priority selection: always pick the first available candidate!
                Some(Arc::clone(candidates[0]))
            }
        }
    }
}

pub struct SelectedPeer {
    pub subcluster: String,
    pub instance: Arc<BackendInstance>,
    pub scheme: String,
    pub tls_connector: Option<UpstreamTlsConnector>,
    pub model_override: Option<String>,
    pub host_override: Option<String>,
    pub api_key: Option<String>,
    pub path_override: Option<String>,
}

impl SelectedPeer {
    pub fn addr(&self) -> &str {
        &self.instance.addr
    }

    pub fn release_conn(&self) {
        self.instance.active_conns.fetch_sub(1, Ordering::Relaxed);
    }
}

pub struct UpstreamPool {
    pub name: String,
    pub scheme: String,
    pub tls_connector: Option<UpstreamTlsConnector>,
    pub algo: LbAlgorithm,
    pub failover_order: Vec<String>,
    pub hash_key: Option<String>,
    pub slow_start_secs: u64,
    pub retry: RetryConfig,
    pub health_check: Option<HealthCheckConfig>,
    pub subclusters: BTreeMap<String, Arc<SubCluster>>,
    pub gslb: BTreeMap<String, u32>,
    total_requests: AtomicU64,
    total_retries: AtomicU64,
}

impl UpstreamPool {
    pub fn new(name: &str, cfg: &UpstreamPoolConfig) -> Result<Self, ProxyError> {
        let algo = match cfg.lb.as_str() {
            "wlc" => LbAlgorithm::Wlc,
            "consistent_hash" => LbAlgorithm::ConsistentHash,
            "priority_failover" => LbAlgorithm::PriorityFailover,
            _ => LbAlgorithm::Swrr,
        };

        let mut subclusters = BTreeMap::new();
        let mut gslb = cfg.gslb.clone();

        if !cfg.subclusters.is_empty() {
            for (sc_name, sc_cfg) in &cfg.subclusters {
                let mut instances = Vec::with_capacity(sc_cfg.targets.len());
                for t in &sc_cfg.targets {
                    instances.push(Arc::new(BackendInstance::new(t)?));
                }
                let sc_key = match &sc_cfg.api_key {
                    Some(raw) => Some(resolve_secret(raw)?),
                    None => None,
                };
                subclusters.insert(
                    sc_name.clone(),
                    Arc::new(SubCluster {
                        name: sc_name.clone(),
                        instances,
                        model_override: sc_cfg.model_override.clone(),
                        host_override: sc_cfg.host_override.clone(),
                        api_key: sc_key,
                        path_override: sc_cfg.path_override.clone(),
                        swrr_lock: Mutex::new(()),
                    }),
                );
            }
            if gslb.is_empty() {
                for sc_name in subclusters.keys() {
                    gslb.insert(sc_name.clone(), 100);
                }
            }
        } else {
            let mut instances = Vec::with_capacity(cfg.targets.len());
            for t in &cfg.targets {
                instances.push(Arc::new(BackendInstance::new(t)?));
            }
            subclusters.insert(
                "default".into(),
                Arc::new(SubCluster {
                    name: "default".into(),
                    instances,
                    model_override: None,
                    host_override: None,
                    api_key: None,
                    path_override: None,
                    swrr_lock: Mutex::new(()),
                }),
            );
            gslb.insert("default".into(), 100);
        }

        let tls_connector = if cfg.scheme.trim().eq_ignore_ascii_case("https") {
            Some(UpstreamTlsConnector::build(&UpstreamTlsSpec {
                sni_override: cfg.tls_sni.clone(),
                ca_path: cfg.tls_ca_path.clone(),
                insecure_skip_verify: cfg.tls_insecure_skip_verify,
                client_cert_path: cfg.tls_client_cert_path.clone(),
                client_key_path: cfg.tls_client_key_path.clone(),
            })?)
        } else {
            None
        };

        Ok(Self {
            name: name.to_string(),
            scheme: cfg.scheme.clone(),
            tls_connector,
            algo,
            failover_order: cfg.failover_order.clone(),
            hash_key: cfg.consistent_hash_key.clone(),
            slow_start_secs: cfg.slow_start_secs,
            retry: cfg.retry.clone(),
            health_check: cfg.health_check.clone(),
            subclusters,
            gslb,
            total_requests: AtomicU64::new(0),
            total_retries: AtomicU64::new(0),
        })
    }

    fn build_selected_peer(&self, sc: &SubCluster, inst: Arc<BackendInstance>) -> SelectedPeer {
        inst.active_conns.fetch_add(1, Ordering::Relaxed);
        SelectedPeer {
            subcluster: sc.name.clone(),
            model_override: inst
                .model_override
                .clone()
                .or_else(|| sc.model_override.clone()),
            host_override: inst
                .host_override
                .clone()
                .or_else(|| sc.host_override.clone()),
            api_key: inst.api_key.clone().or_else(|| sc.api_key.clone()),
            path_override: inst
                .path_override
                .clone()
                .or_else(|| sc.path_override.clone()),
            instance: inst,
            scheme: self.scheme.clone(),
            tls_connector: self.tls_connector.clone(),
        }
    }

    /// Two-tier BFE-style selection OR deterministic Multi-Model Priority Failover!
    pub fn select_peer(
        &self,
        ctx: &RequestContext,
        exclude_addrs: &[String],
    ) -> Result<SelectedPeer, ProxyError> {
        self.total_requests.fetch_add(1, Ordering::Relaxed);

        // Deterministic Multi-Model / Multi-Provider Failover path
        if self.algo == LbAlgorithm::PriorityFailover || !self.failover_order.is_empty() {
            if !self.failover_order.is_empty() {
                for sc_name in &self.failover_order {
                    if let Some(sc) = self.subclusters.get(sc_name) {
                        if let Some(inst) = sc.pick(
                            self.algo,
                            self.hash_key.as_deref(),
                            ctx,
                            self.slow_start_secs,
                            exclude_addrs,
                        ) {
                            return Ok(self.build_selected_peer(sc, inst));
                        }
                    }
                }
            }
            for sc in self.subclusters.values() {
                if let Some(inst) = sc.pick(
                    self.algo,
                    self.hash_key.as_deref(),
                    ctx,
                    self.slow_start_secs,
                    exclude_addrs,
                ) {
                    return Ok(self.build_selected_peer(sc, inst));
                }
            }
            return Err(ProxyError::NoHealthyUpstream(self.name.clone()));
        }

        let total_gslb: u32 = self.gslb.values().copied().sum();
        if total_gslb == 0 {
            return Err(ProxyError::NoHealthyUpstream(self.name.clone()));
        }

        // Weighted pick of SubCluster (including virtual BLACKHOLE)
        let mut r = rand::thread_rng().gen_range(0..total_gslb);
        let mut chosen_sc_name: Option<&str> = None;
        for (sc_name, &w) in &self.gslb {
            if w == 0 {
                continue;
            }
            if r < w {
                chosen_sc_name = Some(sc_name.as_str());
                break;
            }
            r -= w;
        }

        if chosen_sc_name == Some("BLACKHOLE") {
            return Err(ProxyError::Blackhole(self.name.clone()));
        }

        // Try chosen subcluster first, then spillover to other healthy subclusters
        if let Some(sc_name) = chosen_sc_name {
            if let Some(sc) = self.subclusters.get(sc_name) {
                if let Some(inst) = sc.pick(
                    self.algo,
                    self.hash_key.as_deref(),
                    ctx,
                    self.slow_start_secs,
                    exclude_addrs,
                ) {
                    return Ok(self.build_selected_peer(sc, inst));
                }
            }
        }

        // Locality spillover across remaining subclusters
        for (sc_name, sc) in &self.subclusters {
            if Some(sc_name.as_str()) == chosen_sc_name {
                continue;
            }
            if self.gslb.get(sc_name).copied().unwrap_or(0) == 0 {
                continue;
            }
            if let Some(inst) = sc.pick(
                self.algo,
                self.hash_key.as_deref(),
                ctx,
                self.slow_start_secs,
                exclude_addrs,
            ) {
                return Ok(self.build_selected_peer(sc, inst));
            }
        }

        Err(ProxyError::NoHealthyUpstream(self.name.clone()))
    }

    pub fn can_retry(&self, method: &str, attempt: u32) -> bool {
        if attempt >= self.retry.max_tries {
            return false;
        }
        let idempotent = matches!(method, "GET" | "HEAD" | "OPTIONS" | "PUT" | "DELETE");
        if !idempotent && !self.retry.allow_non_idempotent {
            return false;
        }
        let reqs = self.total_requests.load(Ordering::Relaxed).max(10);
        let retries = self.total_retries.load(Ordering::Relaxed);
        if (retries as f64 / reqs as f64) > self.retry.budget_ratio {
            return false;
        }
        self.total_retries.fetch_add(1, Ordering::Relaxed);
        true
    }

    pub fn should_retry_status(&self, status: u16) -> bool {
        let token = format!("http_{status}");
        self.retry.on.iter().any(|r| r == &token)
    }

    pub fn record_peer_failure(&self, peer: &SelectedPeer) {
        let allow_eject = self
            .subclusters
            .get(&peer.subcluster)
            .map(|sc| {
                let total = sc.instances.len();
                let available = sc.instances.iter().filter(|i| i.is_available()).count();
                // Max ejection 50% guard (at least 1 instance remains)
                total > 1 && available * 2 > total
            })
            .unwrap_or(false);
        peer.instance.record_passive_failure(allow_eject);
    }

    /// Spawn background active health checker if configured
    pub fn spawn_health_checker(self: &Arc<Self>) -> Option<tokio::task::JoinHandle<()>> {
        let hc = self.health_check.clone()?;
        let pool = Arc::clone(self);
        Some(tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(hc.interval_secs.max(1)));
            loop {
                interval.tick().await;
                for sc in pool.subclusters.values() {
                    for inst in &sc.instances {
                        let host_hint = inst
                            .host_override
                            .as_deref()
                            .or(sc.host_override.as_deref());
                        let ok = probe_upstream(
                            &inst.addr,
                            &hc.path,
                            hc.timeout_secs,
                            pool.tls_connector.as_ref(),
                            host_hint,
                        )
                        .await;
                        if ok {
                            inst.consecutive_failures.store(0, Ordering::Relaxed);
                            let succ = inst.consecutive_successes.fetch_add(1, Ordering::Relaxed) + 1;
                            if !inst.healthy.load(Ordering::Relaxed) && succ >= hc.healthy_threshold {
                                inst.healthy.store(true, Ordering::Relaxed);
                                *inst.recovered_at.lock() = Some(Instant::now());
                                tracing::info!(pool = %pool.name, target = %inst.addr, "upstream recovered healthy");
                            }
                        } else {
                            inst.consecutive_successes.store(0, Ordering::Relaxed);
                            let fail = inst.consecutive_failures.fetch_add(1, Ordering::Relaxed) + 1;
                            if inst.healthy.load(Ordering::Relaxed) && fail >= hc.unhealthy_threshold {
                                inst.healthy.store(false, Ordering::Relaxed);
                                tracing::warn!(pool = %pool.name, target = %inst.addr, "upstream marked unhealthy");
                            }
                        }
                    }
                }
            }
        }))
    }
}

async fn probe_upstream(
    addr: &str,
    path: &str,
    timeout_secs: u64,
    tls_connector: Option<&UpstreamTlsConnector>,
    host_override: Option<&str>,
) -> bool {
    let dur = Duration::from_secs(timeout_secs.max(1));
    let host_hdr = host_override.unwrap_or(addr);
    let res = tokio::time::timeout(dur, async {
        let tcp = TcpStream::connect(addr).await.ok()?;
        let _ = tcp.set_nodelay(true);
        let req = format!("GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n");
        let mut buf = [0u8; 64];
        let n = if let Some(tls) = tls_connector {
            let mut tls_s = tls.connect_stream(tcp, host_override, addr).await.ok()?;
            tls_s.write_all(req.as_bytes()).await.ok()?;
            tls_s.read(&mut buf).await.ok()?
        } else {
            let mut plain = tcp;
            plain.write_all(req.as_bytes()).await.ok()?;
            plain.read(&mut buf).await.ok()?
        };
        let line = std::str::from_utf8(&buf[..n]).ok()?;
        let code = line.split_whitespace().nth(1)?.parse::<u16>().ok()?;
        Some((200..400).contains(&code))
    })
    .await;
    matches!(res, Ok(Some(true)))
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// Rewrite the `"model"` field inside an OpenAI / Anthropic JSON request body on Multi-Model Failover.
pub fn rewrite_json_model_field(body: &Bytes, new_model: &str) -> Bytes {
    if body.is_empty() {
        return body.clone();
    }
    let Ok(mut val) = serde_json::from_slice::<serde_json::Value>(body) else {
        return body.clone();
    };
    if let Some(obj) = val.as_object_mut() {
        obj.insert(
            "model".to_string(),
            serde_json::Value::String(new_model.to_string()),
        );
        if let Ok(encoded) = serde_json::to_vec(&val) {
            return Bytes::from(encoded);
        }
    }
    body.clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferry_config::SubClusterConfig;
    use ferry_core::ClientInfo;
    use http::HeaderMap;
    use std::net::SocketAddr;

    fn dummy_ctx() -> RequestContext {
        let client = ClientInfo::direct(
            "192.0.2.1:1234".parse::<SocketAddr>().unwrap(),
            "127.0.0.1:8080".parse::<SocketAddr>().unwrap(),
        );
        RequestContext::new(
            "http",
            client,
            "GET",
            "http",
            "HTTP/1.1",
            "example.com",
            "/test",
            None,
            HeaderMap::new(),
        )
    }

    fn simple_target(addr: &str, weight: u32) -> TargetConfig {
        TargetConfig {
            addr: addr.into(),
            weight,
            model_override: None,
            host_override: None,
            api_key: None,
            path_override: None,
        }
    }

    #[test]
    fn test_swrr_distribution() {
        let cfg = UpstreamPoolConfig {
            lb: "swrr".into(),
            targets: vec![simple_target("a:80", 3), simple_target("b:80", 1)],
            ..Default::default()
        };
        let pool = UpstreamPool::new("test", &cfg).unwrap();
        let ctx = dummy_ctx();
        let mut counts = BTreeMap::new();
        for _ in 0..8 {
            let p = pool.select_peer(&ctx, &[]).unwrap();
            *counts.entry(p.addr().to_string()).or_insert(0) += 1;
            p.release_conn();
        }
        assert_eq!(counts.get("a:80"), Some(&6));
        assert_eq!(counts.get("b:80"), Some(&2));
    }

    #[test]
    fn test_gslb_blackhole_shedding() {
        let mut gslb = BTreeMap::new();
        gslb.insert("BLACKHOLE".into(), 100);
        let mut subclusters = BTreeMap::new();
        subclusters.insert(
            "bj".into(),
            SubClusterConfig {
                targets: vec![simple_target("10.0.0.1:80", 10)],
                ..Default::default()
            },
        );
        let cfg = UpstreamPoolConfig {
            lb: "swrr".into(),
            gslb,
            subclusters,
            ..Default::default()
        };
        let pool = UpstreamPool::new("shed", &cfg).unwrap();
        let err = pool.select_peer(&dummy_ctx(), &[]).err().unwrap();
        assert!(matches!(err, ProxyError::Blackhole(_)));
    }

    #[test]
    fn test_multi_model_priority_failover_and_json_rewrite() {
        let mut subclusters = BTreeMap::new();
        subclusters.insert(
            "primary_openai".into(),
            SubClusterConfig {
                targets: vec![simple_target("10.0.1.1:8080", 10)],
                model_override: Some("gpt-4o".into()),
                host_override: Some("api.openai.com".into()),
                ..Default::default()
            },
        );
        subclusters.insert(
            "fallback_qwen".into(),
            SubClusterConfig {
                targets: vec![simple_target("10.0.2.1:8080", 10)],
                model_override: Some("qwen2.5-72b-instruct".into()),
                host_override: Some("vllm.internal".into()),
                ..Default::default()
            },
        );
        let cfg = UpstreamPoolConfig {
            lb: "priority_failover".into(),
            failover_order: vec!["primary_openai".into(), "fallback_qwen".into()],
            subclusters,
            ..Default::default()
        };
        let pool = UpstreamPool::new("llm_router", &cfg).unwrap();
        let ctx = dummy_ctx();

        // Attempt 1 always picks primary_openai
        let p1 = pool.select_peer(&ctx, &[]).unwrap();
        assert_eq!(p1.subcluster, "primary_openai");
        assert_eq!(p1.model_override.as_deref(), Some("gpt-4o"));
        p1.release_conn();

        // Attempt 2 (after primary 429/503 excluded) deterministically fails over to fallback_qwen!
        let p2 = pool
            .select_peer(&ctx, &[String::from("10.0.1.1:8080")])
            .unwrap();
        assert_eq!(p2.subcluster, "fallback_qwen");
        assert_eq!(p2.model_override.as_deref(), Some("qwen2.5-72b-instruct"));
        p2.release_conn();

        let rewritten = rewrite_json_model_field(
            &Bytes::from_static(br#"{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}"#),
            "qwen2.5-72b-instruct",
        );
        let text = String::from_utf8(rewritten.to_vec()).unwrap();
        assert!(text.contains("\"model\":\"qwen2.5-72b-instruct\""));
    }
}
