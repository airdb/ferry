//! Ferry Long-Connection Lifecycle Governance Engine (`ferry-conn` · 50K Single-Node Baseline):
//! - **`SocketTuner`**: cross-platform `TCP_NODELAY` & OS-level `TCP Keepalive` dead-peer detection.
//! - **`ConnAdmission`**: four-tier atomic concurrency limits (`Global -> Listener -> ClientIp -> Tenant`)
//!   with 85% soft-watermark early cold-connection eviction and RAII `ConnPermit`.
//! - **`ConnRegistry` & `IdleReaper`**: `DashMap`-backed real-time active connection registry with
//!   lock-free per-connection byte accounting and sub-millisecond targeted kill (`KillFilter`).
//! - **`ManagedRelay` & `TrackedStreamBody`**: compact-buffer bidirectional relay (WebSocket, `CONNECT`, L4 TCP)
//!   and streaming HTTP/SSE body wrapper.
//! - **`DrainCoordinator`**: zero-downtime `Serving -> Draining -> Terminated` rolling drain state machine.

pub mod admission;
pub mod drain;
pub mod registry;
pub mod relay;
pub mod tuner;

pub use admission::{
    AdmissionStats, ConnAdmission, ConnLimits, ConnPermit, ConnRejectLevel, TenantPermit,
};
pub use drain::{DrainCoordinator, DrainState};
pub use registry::{
    now_epoch_secs, ConnProtocol, ConnRegistry, KillFilter, KillReason, KilledReasonStats,
    LiveConnCounters, LiveConnMeta, LiveConnSnapshot, ProtocolActiveStats, RegisterConnSpec,
    TrackedConn,
};
pub use relay::{
    relay_bidirectional_managed, relay_bidirectional_managed_with_sniff, RelayConfig, RelayOutcome,
    TrackedStreamBody,
};
pub use tuner::{SocketTuneConfig, SocketTuner};

use parking_lot::RwLock;
use serde::Serialize;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;

#[derive(Debug, Clone, Default)]
pub struct ConnManagerSpec {
    pub limits: ConnLimits,
    pub tuner: SocketTuneConfig,
    pub relay: RelayConfig,
    pub drain_healthcheck_503: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnManagerStats {
    pub drain_state: String,
    pub active_long_connections: usize,
    pub admission: AdmissionStats,
    pub by_protocol: ProtocolActiveStats,
    pub killed: KilledReasonStats,
}

/// Unified runtime manager shared across `ferry-ingress`, `ferry-egress`, `ferry-transport::l4`, and Admin `:9090`.
pub struct ConnManager {
    admission: Arc<ConnAdmission>,
    registry: Arc<ConnRegistry>,
    drain: Arc<DrainCoordinator>,
    tuner: RwLock<SocketTuner>,
    relay_cfg: RwLock<RelayConfig>,
}

impl Default for ConnManager {
    fn default() -> Self {
        Self::new(ConnManagerSpec::default())
    }
}

impl ConnManager {
    pub fn new(spec: ConnManagerSpec) -> Self {
        Self {
            admission: Arc::new(ConnAdmission::new(spec.limits)),
            registry: Arc::new(ConnRegistry::new()),
            drain: Arc::new(DrainCoordinator::new(spec.drain_healthcheck_503)),
            tuner: RwLock::new(SocketTuner::new(spec.tuner)),
            relay_cfg: RwLock::new(spec.relay),
        }
    }

    pub fn update_spec(&self, spec: ConnManagerSpec) {
        self.admission.update_limits(spec.limits);
        self.drain
            .set_drain_healthcheck_503(spec.drain_healthcheck_503);
        *self.tuner.write() = SocketTuner::new(spec.tuner);
        *self.relay_cfg.write() = spec.relay;
    }

    pub fn admission(&self) -> &Arc<ConnAdmission> {
        &self.admission
    }

    pub fn registry(&self) -> &Arc<ConnRegistry> {
        &self.registry
    }

    pub fn drain(&self) -> &Arc<DrainCoordinator> {
        &self.drain
    }

    pub fn tune_tcp(&self, stream: &tokio::net::TcpStream) {
        self.tuner.read().tune_tcp(stream);
    }

    pub fn relay_config(&self) -> RelayConfig {
        self.relay_cfg.read().clone()
    }

    pub fn stats(&self) -> ConnManagerStats {
        ConnManagerStats {
            drain_state: self.drain.state().as_str().to_string(),
            active_long_connections: self.registry.len(),
            admission: self.admission.stats(),
            by_protocol: self.registry.active_by_protocol(),
            killed: self.registry.killed_stats(),
        }
    }

    /// Spawn the 5-second coarse `IdleReaper` task watching for idle & max-lifetime expired connections.
    pub fn spawn_reaper(self: &Arc<Self>, shutdown_rx: &watch::Receiver<bool>) -> JoinHandle<()> {
        let mgr = Arc::clone(self);
        let mut rx = shutdown_rx.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(5));
            loop {
                tokio::select! {
                    _ = rx.changed() => {
                        if *rx.borrow() { break; }
                    }
                    _ = interval.tick() => {
                        let rcfg = mgr.relay_config();
                        let soft = mgr.admission.is_above_soft_watermark();
                        let reaped = mgr.registry.reap_expired(
                            rcfg.idle_timeout_secs,
                            rcfg.max_lifetime_secs,
                            soft,
                        );
                        if reaped > 0 {
                            tracing::debug!(reaped, soft_watermark = soft, "idle reaper evicted expired long connections");
                        }
                    }
                }
            }
        })
    }

    pub fn render_prometheus(&self) -> String {
        let st = self.stats();
        let mut out = String::with_capacity(1024);
        out.push_str("# HELP ferry_conn_global_active Active concurrent sockets admitted across node\n");
        out.push_str("# TYPE ferry_conn_global_active gauge\n");
        out.push_str(&format!(
            "ferry_conn_global_active {}\n",
            st.admission.global_active
        ));
        out.push_str("# HELP ferry_conn_global_limit Node-wide concurrent connection limit\n");
        out.push_str("# TYPE ferry_conn_global_limit gauge\n");
        out.push_str(&format!(
            "ferry_conn_global_limit {}\n",
            st.admission.global_limit
        ));
        out.push_str("# HELP ferry_conn_draining Node graceful drain state (0=serving, 1=draining)\n");
        out.push_str("# TYPE ferry_conn_draining gauge\n");
        out.push_str(&format!(
            "ferry_conn_draining {}\n",
            u8::from(self.drain.is_draining())
        ));
        out.push_str("# HELP ferry_conn_active Active tracked long-lived connections by protocol\n");
        out.push_str("# TYPE ferry_conn_active gauge\n");
        for (proto, val) in [
            ("websocket", st.by_protocol.websocket),
            ("sse_stream", st.by_protocol.sse_stream),
            ("egress_connect", st.by_protocol.egress_connect),
            ("l4_tcp", st.by_protocol.l4_tcp),
            ("l4_udp", st.by_protocol.l4_udp),
        ] {
            out.push_str(&format!(
                "ferry_conn_active{{protocol=\"{proto}\"}} {val}\n"
            ));
        }
        out.push_str("# HELP ferry_conn_rejected_total Connections rejected by 4-tier admission gate\n");
        out.push_str("# TYPE ferry_conn_rejected_total counter\n");
        for (lvl, val) in [
            ("global", st.admission.rejected_global),
            ("listener", st.admission.rejected_listener),
            ("ip", st.admission.rejected_ip),
            ("tenant", st.admission.rejected_tenant),
        ] {
            out.push_str(&format!(
                "ferry_conn_rejected_total{{level=\"{lvl}\"}} {val}\n"
            ));
        }
        out.push_str("# HELP ferry_conn_killed_total Long-lived connections terminated by control/reaper reason\n");
        out.push_str("# TYPE ferry_conn_killed_total counter\n");
        for (reason, val) in [
            ("admin_kill", st.killed.admin_kill),
            ("security_lockdown", st.killed.security_lockdown),
            ("idle_timeout", st.killed.idle_timeout),
            ("max_lifetime", st.killed.max_lifetime),
            ("drain_timeout", st.killed.drain_timeout),
        ] {
            out.push_str(&format!(
                "ferry_conn_killed_total{{reason=\"{reason}\"}} {val}\n"
            ));
        }
        out
    }
}
