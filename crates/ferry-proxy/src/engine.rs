use crate::admin::handle_admin_request;
use arc_swap::ArcSwap;
use ferry_config::{FerryConfig, FileConfigStore};
use ferry_core::{MetricsStore, ProxyError};
use ferry_egress::{CompiledEgressSnapshot, EgressServer};
use ferry_ingress::{CompiledIngressSnapshot, IngressServer};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

pub struct FerryEngine {
    ingress_snapshot: Arc<ArcSwap<CompiledIngressSnapshot>>,
    egress_snapshot: Arc<ArcSwap<CompiledEgressSnapshot>>,
    ingress_server: Arc<IngressServer>,
    egress_server: Arc<EgressServer>,
    metrics: Arc<MetricsStore>,
}

impl FerryEngine {
    pub fn new(mut cfg: FerryConfig) -> Result<Arc<Self>, ProxyError> {
        cfg.normalize();
        let egress_compiled = Arc::new(CompiledEgressSnapshot::compile(&cfg)?);
        let ingress_compiled = Arc::new(CompiledIngressSnapshot::compile(cfg)?);

        let metrics = Arc::new(MetricsStore::new());
        let ingress_snapshot = Arc::new(ArcSwap::from(ingress_compiled));
        let egress_snapshot = Arc::new(ArcSwap::from(egress_compiled));

        let ingress_server = IngressServer::new(Arc::clone(&ingress_snapshot), Arc::clone(&metrics));
        let egress_server = EgressServer::new(Arc::clone(&egress_snapshot), Arc::clone(&metrics));

        Ok(Arc::new(Self {
            ingress_snapshot,
            egress_snapshot,
            ingress_server,
            egress_server,
            metrics,
        }))
    }

    pub fn snapshot(&self) -> Arc<CompiledIngressSnapshot> {
        self.ingress_snapshot.load_full()
    }

    pub fn egress_snapshot(&self) -> Arc<CompiledEgressSnapshot> {
        self.egress_snapshot.load_full()
    }

    pub fn metrics(&self) -> &Arc<MetricsStore> {
        &self.metrics
    }

    /// Atomic zero-downtime hot reload for both Ingress (`ferry-ingress`) and Egress (`ferry-egress`).
    pub fn reload_config(&self, mut new_cfg: FerryConfig) -> Result<(), ProxyError> {
        new_cfg.normalize();
        let egress_compiled = Arc::new(CompiledEgressSnapshot::compile(&new_cfg)?);
        let ingress_compiled = Arc::new(CompiledIngressSnapshot::compile(new_cfg)?);

        self.ingress_snapshot.store(Arc::clone(&ingress_compiled));
        self.egress_snapshot.store(egress_compiled);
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
        for t in tasks {
            t.abort();
        }
        Ok(())
    }
}
