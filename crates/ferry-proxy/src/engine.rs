use crate::admin::handle_admin_request;
use crate::rbac::AdminRbac;
use arc_swap::ArcSwap;
use ferry_audit::{AuditEngine, AuditSpec, DlpMode, DlpSpec, FailMode, IcapConfig};
use ferry_config::{AuditConfig, FerryConfig, FileConfigStore};
use ferry_conn::{ConnLimits, ConnManager, ConnManagerSpec, RelayConfig, SocketTuneConfig};
use ferry_core::{AtomicPosture, MetricsStore, ProxyError};
use ferry_egress::{CompiledEgressSnapshot, EgressServer};
use ferry_fingerprint::FpStatsHub;
use ferry_ingress::{CompiledIngressSnapshot, IngressServer};
use ferry_mirror::MirrorStatsHub;
use ferry_trace::FlightRecorder;
use ferry_transport::{HttpKeepAlivePool, L4StreamManager};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

fn build_audit_engine(cfg: &AuditConfig, posture: Arc<AtomicPosture>) -> Arc<AuditEngine> {
    let icap = cfg.icap.as_ref().map(|ic| IcapConfig {
        addr: ic.addr.clone(),
        service_uri: ic.service_uri.clone(),
        preview_bytes: ic.preview_bytes,
        timeout: Duration::from_millis(ic.timeout_ms.max(100)),
    });
    let icap_fail_mode = if cfg.icap_fail_mode.eq_ignore_ascii_case("closed") {
        FailMode::Closed
    } else {
        FailMode::Open
    };
    let dlp = DlpSpec {
        enabled: cfg.dlp.enabled,
        mode: DlpMode::parse_str(&cfg.dlp.mode).unwrap_or(DlpMode::Block),
        inspect_ingress: cfg.dlp.inspect_ingress,
        inspect_egress: cfg.dlp.inspect_egress,
        max_scan_bytes: cfg.dlp.max_scan_bytes,
        detectors: cfg.dlp.detectors.clone(),
        custom_patterns: cfg.dlp.custom_patterns.clone(),
    };
    Arc::new(AuditEngine::with_posture(
        AuditSpec {
            enabled: cfg.enabled,
            ingress_upstream_audit: cfg.ingress_upstream_audit,
            egress_departure_stats: cfg.egress_departure_stats,
            output_file: cfg.output_file.clone(),
            redact_headers: cfg.redact_headers.clone(),
            hash_chain: cfg.hash_chain,
            icap,
            icap_fail_mode,
            dlp,
        },
        posture,
    ))
}

fn build_conn_manager_spec(cfg: &FerryConfig) -> ConnManagerSpec {
    let mut listener_limits = HashMap::new();
    for (name, l) in &cfg.listeners {
        if let Some(mc) = l.max_conns.filter(|&v| v > 0) {
            listener_limits.insert(name.clone(), mc);
        }
    }
    for (name, l) in &cfg.egress.listeners {
        if let Some(mc) = l.max_conns.filter(|&v| v > 0) {
            listener_limits.insert(name.clone(), mc);
        }
    }
    for (name, s) in &cfg.streams {
        if let Some(mc) = s.max_conns.filter(|&v| v > 0) {
            listener_limits.insert(name.clone(), mc);
        }
    }

    let mut tenant_limits = HashMap::new();
    for (name, t) in &cfg.tenants {
        if let Some(mc) = t.max_conns.filter(|&v| v > 0) {
            tenant_limits.insert(name.clone(), mc);
        }
    }

    let c = &cfg.connections;
    ConnManagerSpec {
        limits: ConnLimits {
            max_global_conns: c.max_global_conns,
            soft_watermark_ratio: c.soft_watermark_ratio,
            max_conns_per_ip: c.max_conns_per_ip,
            listener_limits,
            tenant_limits,
        },
        tuner: SocketTuneConfig {
            tcp_nodelay: c.tcp_nodelay,
            keepalive_idle_secs: c.tcp_keepalive_idle_secs,
            keepalive_interval_secs: c.tcp_keepalive_interval_secs,
            keepalive_retries: c.tcp_keepalive_retries,
        },
        relay: RelayConfig {
            buffer_size_bytes: c.relay_buffer_size_bytes,
            idle_timeout_secs: c.idle_timeout_secs,
            max_lifetime_secs: c.max_lifetime_secs,
        },
        drain_healthcheck_503: c.drain_healthcheck_503,
    }
}

pub struct FerryEngine {
    ingress_snapshot: Arc<ArcSwap<CompiledIngressSnapshot>>,
    egress_snapshot: Arc<ArcSwap<CompiledEgressSnapshot>>,
    audit_engine: Arc<ArcSwap<AuditEngine>>,
    admin_rbac: ArcSwap<AdminRbac>,
    l4_manager: ArcSwap<L4StreamManager>,
    ingress_server: Arc<IngressServer>,
    egress_server: Arc<EgressServer>,
    metrics: Arc<MetricsStore>,
    posture: Arc<AtomicPosture>,
    recorder: Arc<FlightRecorder>,
    mirror_hub: Arc<MirrorStatsHub>,
    conn_pool: Arc<HttpKeepAlivePool>,
    conn_mgr: Arc<ConnManager>,
    fp_hub: Arc<FpStatsHub>,
}

impl FerryEngine {
    pub fn new(mut cfg: FerryConfig) -> Result<Arc<Self>, ProxyError> {
        cfg.normalize();
        let posture = Arc::new(AtomicPosture::default());
        let recorder = Arc::new(FlightRecorder::new(
            cfg.trace.max_entries,
            cfg.trace.slow_threshold_ms,
        ));
        let mirror_hub = Arc::new(MirrorStatsHub::default());
        let conn_pool = Arc::new(HttpKeepAlivePool::default());
        let conn_mgr = Arc::new(ConnManager::new(build_conn_manager_spec(&cfg)));
        let fp_hub = Arc::new(FpStatsHub::default());
        let rbac_compiled = Arc::new(AdminRbac::compile(&cfg.admin)?);
        let audit = build_audit_engine(&cfg.audit, Arc::clone(&posture));
        let audit_engine = Arc::new(ArcSwap::from(audit));
        let ingress_compiled = Arc::new(CompiledIngressSnapshot::compile_with_runtime(
            cfg,
            Arc::clone(&posture),
            Some(Arc::clone(&audit_engine)),
        )?);
        let egress_compiled = Arc::new(CompiledEgressSnapshot::compile_with_full_runtime(
            &ingress_compiled.config,
            Arc::clone(&posture),
            Some(Arc::clone(&audit_engine)),
            ingress_compiled.auto_tls.clone(),
        )?);
        let l4_compiled = Arc::new(L4StreamManager::compile(
            &ingress_compiled.config,
            &ingress_compiled.upstreams,
        )?);

        let metrics = Arc::new(MetricsStore::new());
        let ingress_snapshot = Arc::new(ArcSwap::from(ingress_compiled));
        let egress_snapshot = Arc::new(ArcSwap::from(egress_compiled));
        let admin_rbac = ArcSwap::from(rbac_compiled);
        let l4_manager = ArcSwap::from(l4_compiled);

        let ingress_server = IngressServer::with_fingerprint_hub(
            Arc::clone(&ingress_snapshot),
            Arc::clone(&audit_engine),
            Arc::clone(&metrics),
            Arc::clone(&recorder),
            Arc::clone(&mirror_hub),
            Arc::clone(&conn_pool),
            Arc::clone(&conn_mgr),
            Arc::clone(&fp_hub),
        );
        let egress_server = EgressServer::with_fingerprint_hub(
            Arc::clone(&egress_snapshot),
            Arc::clone(&audit_engine),
            Arc::clone(&metrics),
            Arc::clone(&recorder),
            Arc::clone(&mirror_hub),
            Arc::clone(&conn_pool),
            Arc::clone(&conn_mgr),
            Arc::clone(&fp_hub),
        );

        Ok(Arc::new(Self {
            ingress_snapshot,
            egress_snapshot,
            audit_engine,
            admin_rbac,
            l4_manager,
            ingress_server,
            egress_server,
            metrics,
            posture,
            recorder,
            mirror_hub,
            conn_pool,
            conn_mgr,
            fp_hub,
        }))
    }

    pub fn snapshot(&self) -> Arc<CompiledIngressSnapshot> {
        self.ingress_snapshot.load_full()
    }

    pub fn egress_snapshot(&self) -> Arc<CompiledEgressSnapshot> {
        self.egress_snapshot.load_full()
    }

    pub fn audit(&self) -> Arc<AuditEngine> {
        self.audit_engine.load_full()
    }

    pub fn metrics(&self) -> &Arc<MetricsStore> {
        &self.metrics
    }

    pub fn posture(&self) -> &Arc<AtomicPosture> {
        &self.posture
    }

    pub fn recorder(&self) -> &Arc<FlightRecorder> {
        &self.recorder
    }

    pub fn mirror_hub(&self) -> &Arc<MirrorStatsHub> {
        &self.mirror_hub
    }

    pub fn conn_pool(&self) -> &Arc<HttpKeepAlivePool> {
        &self.conn_pool
    }

    pub fn conn_manager(&self) -> &Arc<ConnManager> {
        &self.conn_mgr
    }

    pub fn fp_hub(&self) -> &Arc<FpStatsHub> {
        &self.fp_hub
    }

    pub fn admin_rbac(&self) -> Arc<AdminRbac> {
        self.admin_rbac.load_full()
    }

    pub fn l4_streams(&self) -> Arc<L4StreamManager> {
        self.l4_manager.load_full()
    }

    /// Atomic zero-downtime hot reload for Ingress, Egress, L4 Streams, Admin RBAC, and Audit Engine (preserving runtime SecurityPosture).
    pub fn reload_config(&self, mut new_cfg: FerryConfig) -> Result<(), ProxyError> {
        new_cfg.normalize();
        let new_rbac = Arc::new(AdminRbac::compile(&new_cfg.admin)?);
        let new_audit = build_audit_engine(&new_cfg.audit, Arc::clone(&self.posture));
        let trace_max = new_cfg.trace.max_entries;
        let trace_slow = new_cfg.trace.slow_threshold_ms;
        let ingress_compiled = Arc::new(CompiledIngressSnapshot::compile_with_runtime(
            new_cfg,
            Arc::clone(&self.posture),
            Some(Arc::clone(&self.audit_engine)),
        )?);
        let egress_compiled = Arc::new(CompiledEgressSnapshot::compile_with_full_runtime(
            &ingress_compiled.config,
            Arc::clone(&self.posture),
            Some(Arc::clone(&self.audit_engine)),
            ingress_compiled.auto_tls.clone(),
        )?);
        let l4_compiled = Arc::new(L4StreamManager::compile(
            &ingress_compiled.config,
            &ingress_compiled.upstreams,
        )?);

        self.recorder.update_limits(trace_max, trace_slow);
        self.conn_mgr
            .update_spec(build_conn_manager_spec(&ingress_compiled.config));
        self.ingress_snapshot.store(Arc::clone(&ingress_compiled));
        self.egress_snapshot.store(egress_compiled);
        self.audit_engine.store(new_audit);
        self.admin_rbac.store(new_rbac);
        self.l4_manager.store(l4_compiled);
        self.ingress_server.restart_health_checkers();
        self.metrics.inc_reloads();

        tracing::info!(
            ingress_routes = ingress_compiled.config.routes.len(),
            ingress_upstreams = ingress_compiled.config.upstreams.len(),
            egress_policies = ingress_compiled.config.egress.policies.len(),
            egress_escapers = ingress_compiled.config.egress.escapers.len(),
            "atomic hot reload succeeded (ferry-ingress + ferry-egress)"
        );
        Ok(())
    }

    /// Run Ingress listeners, Egress listeners, embedded Admin UI, and config file hot-reload watcher.
    pub async fn serve(
        self: Arc<Self>,
        store: Option<FileConfigStore>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<(), ProxyError> {
        let snap = self.snapshot();
        let mut tasks: Vec<JoinHandle<()>> = Vec::new();

        // 1. Ingress domain (`ferry-ingress` -> `ferry-upstream`)
        tasks.extend(self.ingress_server.spawn_listeners(&shutdown_rx)?);

        // 2. Egress domain (`ferry-egress` -> `ferry-escaper`)
        tasks.extend(self.egress_server.spawn_listeners(&shutdown_rx)?);

        // 2b. L4 TCP/UDP transparent stream proxies (`ferry-transport::l4`)
        tasks.extend(self.l4_streams().spawn_listeners(&self.conn_mgr, &shutdown_rx)?);

        // 2c. Long-connection 5s coarse IdleReaper (`ferry-conn`)
        tasks.push(self.conn_mgr.spawn_reaper(&shutdown_rx));

        // 3. Embedded Admin UI & Prometheus `/metrics`
        if let Some(admin_addr_str) = snap.config.basic.admin_addr.clone() {
            let admin_addr: SocketAddr = admin_addr_str.parse().map_err(|e| {
                ProxyError::Config(format!("invalid admin_addr '{admin_addr_str}': {e}"))
            })?;
            let admin_tcp = TcpListener::bind(admin_addr).await.map_err(|e| {
                ProxyError::Internal(format!("failed binding admin_addr {admin_addr}: {e}"))
            })?;
            tracing::info!(addr = %admin_addr, "embedded admin UI & metrics server started");

            let engine = Arc::clone(&self);
            let mut rx = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = rx.changed() => {
                            if *rx.borrow() { break; }
                        }
                        accept_res = admin_tcp.accept() => {
                            let Ok((stream, _)) = accept_res else { continue; };
                            let eng = Arc::clone(&engine);
                            tokio::spawn(async move {
                                let io = TokioIo::new(stream);
                                let builder = AutoServerBuilder::new(TokioExecutor::new());
                                let svc = service_fn(move |req| {
                                    let e = Arc::clone(&eng);
                                    async move {
                                        Ok::<_, std::convert::Infallible>(handle_admin_request(e, req).await)
                                    }
                                });
                                let _ = builder.serve_connection(io, svc).await;
                            });
                        }
                    }
                }
            }));
        }

        // 4. Config file hot-reload watcher
        if let Some(file_store) = store {
            let engine = Arc::clone(&self);
            let mut rx = shutdown_rx.clone();
            let mut last_mtime = file_store.modified_time();
            tasks.push(tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_secs(2));
                loop {
                    tokio::select! {
                        _ = rx.changed() => {
                            if *rx.borrow() { break; }
                        }
                        _ = interval.tick() => {
                            let mtime = file_store.modified_time();
                            if mtime != last_mtime {
                                last_mtime = mtime;
                                match file_store.load_sync() {
                                    Ok(new_cfg) => {
                                        if let Err(e) = engine.reload_config(new_cfg) {
                                            tracing::error!(error = %e, "hot reload rejected; keeping previous snapshot");
                                        }
                                    }
                                    Err(e) => {
                                        tracing::error!(error = %e, "config file validation failed; keeping previous snapshot");
                                    }
                                }
                            }
                        }
                    }
                }
            }));
        }

        while !*shutdown_rx.borrow() {
            if shutdown_rx.changed().await.is_err() {
                break;
            }
        }

        // Enter Draining state: Wait up to `graceful_shutdown_secs` for active long connections (WebSocket/SSE/CONNECT/L4)
        self.conn_mgr.drain().begin_drain();
        let drain_secs = self.snapshot().config.basic.graceful_shutdown_secs;
        if drain_secs > 0 && !self.conn_mgr.registry().is_empty() {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(drain_secs);
            while !self.conn_mgr.registry().is_empty() && tokio::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
        self.conn_mgr.drain().terminate();

        for t in tasks {
            t.abort();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferry_conn::{ConnProtocol, KillFilter, KillReason, RegisterConnSpec};
    use ferry_core::TrafficDirection;

    #[test]
    fn test_engine_conn_manager_limits_drain_and_prometheus() {
        let raw = r#"
[basic]
name = "ferry-conn-unit"

[connections]
max_global_conns = 50000
soft_watermark_ratio = 0.85
max_conns_per_ip = 128
relay_buffer_size_bytes = 4096
idle_timeout_secs = 180
drain_healthcheck_503 = true
kill_on_lockdown = true

[listeners.http]
addr = "127.0.0.1:18080"
max_conns = 20000

[tenants.acme]
hosts = ["ws.acme.test"]
max_conns = 2
"#;
        let cfg: FerryConfig = toml::from_str(raw).unwrap();
        let engine = FerryEngine::new(cfg).unwrap();
        let cm = engine.conn_manager();
        assert_eq!(cm.stats().admission.global_limit, 50000);
        assert!(!cm.drain().should_fail_healthcheck());

        // Register a mock WebSocket connection & verify Prometheus metrics
        let tracked = cm.registry().register(RegisterConnSpec {
            protocol: ConnProtocol::WebSocket,
            direction: TrafficDirection::Ingress,
            listener: "http".into(),
            tenant: "acme".into(),
            route_or_policy: Some("ws".into()),
            client_ip: "203.0.113.77".parse().unwrap(),
            auth_user: None,
            target: "10.0.0.1:8080".into(),
            ja4: None,
        });
        tracked.add_bytes_in(1024);
        let prom = cm.render_prometheus();
        assert!(prom.contains("ferry_conn_global_limit 50000"));
        assert!(prom.contains("ferry_conn_active{protocol=\"websocket\"} 1"));

        // Lockdown kill-switch & graceful drain state transition
        assert_eq!(
            cm.registry().kill_matching(
                &KillFilter {
                    all: true,
                    ..Default::default()
                },
                KillReason::SecurityLockdown
            ),
            1
        );
        assert_eq!(*tracked.subscribe_kill().borrow(), Some(KillReason::SecurityLockdown));
        assert!(cm.drain().begin_drain());
        assert!(cm.drain().should_fail_healthcheck());
        drop(tracked);
        assert_eq!(cm.registry().len(), 0);
    }
}
