use dashmap::DashMap;
use ferry_core::TrafficDirection;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::ops::Deref;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::watch;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnProtocol {
    WebSocket,
    SseStream,
    EgressConnect,
    L4Tcp,
    L4Udp,
}

impl ConnProtocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::WebSocket => "websocket",
            Self::SseStream => "sse_stream",
            Self::EgressConnect => "egress_connect",
            Self::L4Tcp => "l4_tcp",
            Self::L4Udp => "l4_udp",
        }
    }

    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "websocket" | "ws" => Some(Self::WebSocket),
            "sse_stream" | "sse" => Some(Self::SseStream),
            "egress_connect" | "connect" => Some(Self::EgressConnect),
            "l4_tcp" | "tcp" => Some(Self::L4Tcp),
            "l4_udp" | "udp" => Some(Self::L4Udp),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KillReason {
    AdminKill,
    SecurityLockdown,
    IdleTimeout,
    MaxLifetime,
    GracefulDrainTimeout,
}

impl KillReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AdminKill => "admin_kill",
            Self::SecurityLockdown => "security_lockdown",
            Self::IdleTimeout => "idle_timeout",
            Self::MaxLifetime => "max_lifetime",
            Self::GracefulDrainTimeout => "drain_timeout",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KillFilter {
    pub conn_id: Option<u64>,
    pub client_ip: Option<String>,
    pub tenant: Option<String>,
    pub protocol: Option<String>,
    pub target: Option<String>,
    #[serde(default)]
    pub all: bool,
}

impl KillFilter {
    pub fn is_empty(&self) -> bool {
        self.conn_id.is_none()
            && self.client_ip.as_deref().unwrap_or("").is_empty()
            && self.tenant.as_deref().unwrap_or("").is_empty()
            && self.protocol.as_deref().unwrap_or("").is_empty()
            && self.target.as_deref().unwrap_or("").is_empty()
            && !self.all
    }
}

/// Cache-line aligned hot byte & activity counters updated lock-free during long-connection streaming.
#[repr(align(64))]
pub struct LiveConnCounters {
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
    pub last_active_epoch_sec: AtomicU64,
}

pub struct LiveConnMeta {
    pub conn_id: u64,
    pub protocol: ConnProtocol,
    pub direction: TrafficDirection,
    pub listener: String,
    pub tenant: String,
    pub route_or_policy: Option<String>,
    pub client_ip: IpAddr,
    pub auth_user: Option<String>,
    pub target: String,
    pub established_epoch_sec: u64,
    pub counters: LiveConnCounters,
    pub ja4: RwLock<Option<String>>,
    kill_tx: watch::Sender<Option<KillReason>>,
}

impl LiveConnMeta {
    pub fn trigger_kill(&self, reason: KillReason) -> bool {
        if self.kill_tx.borrow().is_some() {
            return false;
        }
        let _ = self.kill_tx.send(Some(reason));
        true
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveConnSnapshot {
    pub conn_id: u64,
    pub protocol: String,
    pub direction: String,
    pub listener: String,
    pub tenant: String,
    pub route_or_policy: Option<String>,
    pub client_ip: String,
    pub auth_user: Option<String>,
    pub target: String,
    pub age_secs: u64,
    pub idle_secs: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    #[serde(default)]
    pub ja4: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProtocolActiveStats {
    pub websocket: u64,
    pub sse_stream: u64,
    pub egress_connect: u64,
    pub l4_tcp: u64,
    pub l4_udp: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct KilledReasonStats {
    pub admin_kill: u64,
    pub security_lockdown: u64,
    pub idle_timeout: u64,
    pub max_lifetime: u64,
    pub drain_timeout: u64,
}

/// Sharded live long-connection registry (`DashMap<u64, Arc<LiveConnMeta>>`):
/// - Touched only twice per connection (`register` on upgrade/open, `Drop` on close).
/// - Zero map locks during multi-hour packet forwarding.
pub struct ConnRegistry {
    next_id: AtomicU64,
    conns: DashMap<u64, Arc<LiveConnMeta>>,
    ws_active: AtomicU64,
    sse_active: AtomicU64,
    connect_active: AtomicU64,
    l4_tcp_active: AtomicU64,
    l4_udp_active: AtomicU64,
    killed_admin: AtomicU64,
    killed_lockdown: AtomicU64,
    killed_idle: AtomicU64,
    killed_lifetime: AtomicU64,
    killed_drain: AtomicU64,
}

impl Default for ConnRegistry {
    fn default() -> Self {
        Self::new()
    }
}

pub struct RegisterConnSpec {
    pub protocol: ConnProtocol,
    pub direction: TrafficDirection,
    pub listener: String,
    pub tenant: String,
    pub route_or_policy: Option<String>,
    pub client_ip: IpAddr,
    pub auth_user: Option<String>,
    pub target: String,
    pub ja4: Option<String>,
}

impl ConnRegistry {
    pub fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            conns: DashMap::with_capacity(1024),
            ws_active: AtomicU64::new(0),
            sse_active: AtomicU64::new(0),
            connect_active: AtomicU64::new(0),
            l4_tcp_active: AtomicU64::new(0),
            l4_udp_active: AtomicU64::new(0),
            killed_admin: AtomicU64::new(0),
            killed_lockdown: AtomicU64::new(0),
            killed_idle: AtomicU64::new(0),
            killed_lifetime: AtomicU64::new(0),
            killed_drain: AtomicU64::new(0),
        }
    }

    pub fn register(self: &Arc<Self>, spec: RegisterConnSpec) -> TrackedConn {
        let conn_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let now = now_epoch_secs();
        let (kill_tx, kill_rx) = watch::channel(None);
        let meta = Arc::new(LiveConnMeta {
            conn_id,
            protocol: spec.protocol,
            direction: spec.direction,
            listener: spec.listener,
            tenant: spec.tenant,
            route_or_policy: spec.route_or_policy,
            client_ip: spec.client_ip,
            auth_user: spec.auth_user,
            target: spec.target,
            established_epoch_sec: now,
            counters: LiveConnCounters {
                bytes_in: AtomicU64::new(0),
                bytes_out: AtomicU64::new(0),
                last_active_epoch_sec: AtomicU64::new(now),
            },
            ja4: RwLock::new(spec.ja4),
            kill_tx,
        });

        self.protocol_counter(spec.protocol)
            .fetch_add(1, Ordering::Relaxed);
        self.conns.insert(conn_id, Arc::clone(&meta));

        TrackedConn {
            registry: Arc::clone(self),
            meta,
            kill_rx,
        }
    }

    pub fn len(&self) -> usize {
        self.conns.len()
    }

    pub fn is_empty(&self) -> bool {
        self.conns.is_empty()
    }

    pub fn active_by_protocol(&self) -> ProtocolActiveStats {
        ProtocolActiveStats {
            websocket: self.ws_active.load(Ordering::Relaxed),
            sse_stream: self.sse_active.load(Ordering::Relaxed),
            egress_connect: self.connect_active.load(Ordering::Relaxed),
            l4_tcp: self.l4_tcp_active.load(Ordering::Relaxed),
            l4_udp: self.l4_udp_active.load(Ordering::Relaxed),
        }
    }

    pub fn killed_stats(&self) -> KilledReasonStats {
        KilledReasonStats {
            admin_kill: self.killed_admin.load(Ordering::Relaxed),
            security_lockdown: self.killed_lockdown.load(Ordering::Relaxed),
            idle_timeout: self.killed_idle.load(Ordering::Relaxed),
            max_lifetime: self.killed_lifetime.load(Ordering::Relaxed),
            drain_timeout: self.killed_drain.load(Ordering::Relaxed),
        }
    }

    pub fn list(
        &self,
        protocol: Option<&str>,
        direction: Option<&str>,
        tenant: Option<&str>,
        client_ip: Option<&str>,
        sort_by: Option<&str>,
        limit: usize,
    ) -> Vec<LiveConnSnapshot> {
        let now = now_epoch_secs();
        let proto_filter = protocol.filter(|s| !s.is_empty()).and_then(ConnProtocol::parse_str);
        let mut rows: Vec<LiveConnSnapshot> = self
            .conns
            .iter()
            .filter_map(|item| {
                let m = item.value();
                if let Some(pf) = proto_filter {
                    if m.protocol != pf {
                        return None;
                    }
                }
                if let Some(df) = direction.filter(|s| !s.is_empty()) {
                    if !m.direction.as_str().eq_ignore_ascii_case(df) {
                        return None;
                    }
                }
                if let Some(tf) = tenant.filter(|s| !s.is_empty()) {
                    if !m.tenant.eq_ignore_ascii_case(tf) {
                        return None;
                    }
                }
                if let Some(ipf) = client_ip.filter(|s| !s.is_empty()) {
                    if m.client_ip.to_string() != ipf {
                        return None;
                    }
                }
                let last_act = m.counters.last_active_epoch_sec.load(Ordering::Relaxed);
                Some(LiveConnSnapshot {
                    conn_id: m.conn_id,
                    protocol: m.protocol.as_str().to_string(),
                    direction: m.direction.as_str().to_string(),
                    listener: m.listener.clone(),
                    tenant: m.tenant.clone(),
                    route_or_policy: m.route_or_policy.clone(),
                    client_ip: m.client_ip.to_string(),
                    auth_user: m.auth_user.clone(),
                    target: m.target.clone(),
                    age_secs: now.saturating_sub(m.established_epoch_sec),
                    idle_secs: now.saturating_sub(last_act),
                    bytes_in: m.counters.bytes_in.load(Ordering::Relaxed),
                    bytes_out: m.counters.bytes_out.load(Ordering::Relaxed),
                    ja4: m.ja4.read().clone(),
                })
            })
            .collect();

        match sort_by.unwrap_or("bytes") {
            "age" => rows.sort_by(|a, b| b.age_secs.cmp(&a.age_secs)),
            "idle" => rows.sort_by(|a, b| b.idle_secs.cmp(&a.idle_secs)),
            _ => rows.sort_by(|a, b| {
                (b.bytes_in + b.bytes_out)
                    .cmp(&(a.bytes_in + a.bytes_out))
                    .then_with(|| b.age_secs.cmp(&a.age_secs))
            }),
        }
        rows.truncate(limit.clamp(1, 1000));
        rows
    }

    pub fn kill_matching(&self, filter: &KillFilter, reason: KillReason) -> usize {
        if filter.is_empty() {
            return 0;
        }
        let mut killed = 0usize;
        if let Some(id) = filter.conn_id {
            if let Some(entry) = self.conns.get(&id) {
                if entry.value().trigger_kill(reason) {
                    killed += 1;
                }
            }
            self.bump_killed(reason, killed as u64);
            return killed;
        }

        let proto_filter = filter
            .protocol
            .as_deref()
            .filter(|s| !s.is_empty())
            .and_then(ConnProtocol::parse_str);

        for item in self.conns.iter() {
            let m = item.value();
            if !filter.all {
                if let Some(pf) = proto_filter {
                    if m.protocol != pf {
                        continue;
                    }
                }
                if let Some(tf) = filter.tenant.as_deref().filter(|s| !s.is_empty()) {
                    if !m.tenant.eq_ignore_ascii_case(tf) {
                        continue;
                    }
                }
                if let Some(ipf) = filter.client_ip.as_deref().filter(|s| !s.is_empty()) {
                    if m.client_ip.to_string() != ipf {
                        continue;
                    }
                }
                if let Some(tgf) = filter.target.as_deref().filter(|s| !s.is_empty()) {
                    if !m.target.contains(tgf) {
                        continue;
                    }
                }
            }
            if m.trigger_kill(reason) {
                killed += 1;
            }
        }
        self.bump_killed(reason, killed as u64);
        killed
    }

    /// Coarse background reaper scan (~1ms for 50,000 entries): evicts idle & max-lifetime expired connections.
    pub fn reap_expired(
        &self,
        idle_timeout_secs: u64,
        max_lifetime_secs: u64,
        soft_watermark_active: bool,
    ) -> usize {
        if idle_timeout_secs == 0 && max_lifetime_secs == 0 {
            return 0;
        }
        let effective_idle = if idle_timeout_secs == 0 {
            0
        } else if soft_watermark_active {
            (idle_timeout_secs / 2).max(5)
        } else {
            idle_timeout_secs
        };

        let now = now_epoch_secs();
        let mut reaped = 0usize;
        for item in self.conns.iter() {
            let m = item.value();
            if max_lifetime_secs > 0
                && now.saturating_sub(m.established_epoch_sec) >= max_lifetime_secs
            {
                if m.trigger_kill(KillReason::MaxLifetime) {
                    self.killed_lifetime.fetch_add(1, Ordering::Relaxed);
                    reaped += 1;
                }
                continue;
            }
            if effective_idle > 0 {
                let last_act = m.counters.last_active_epoch_sec.load(Ordering::Relaxed);
                if now.saturating_sub(last_act) >= effective_idle
                    && m.trigger_kill(KillReason::IdleTimeout)
                {
                    self.killed_idle.fetch_add(1, Ordering::Relaxed);
                    reaped += 1;
                }
            }
        }
        reaped
    }

    fn protocol_counter(&self, p: ConnProtocol) -> &AtomicU64 {
        match p {
            ConnProtocol::WebSocket => &self.ws_active,
            ConnProtocol::SseStream => &self.sse_active,
            ConnProtocol::EgressConnect => &self.connect_active,
            ConnProtocol::L4Tcp => &self.l4_tcp_active,
            ConnProtocol::L4Udp => &self.l4_udp_active,
        }
    }

    fn bump_killed(&self, reason: KillReason, count: u64) {
        if count == 0 {
            return;
        }
        match reason {
            KillReason::AdminKill => self.killed_admin.fetch_add(count, Ordering::Relaxed),
            KillReason::SecurityLockdown => {
                self.killed_lockdown.fetch_add(count, Ordering::Relaxed)
            }
            KillReason::IdleTimeout => self.killed_idle.fetch_add(count, Ordering::Relaxed),
            KillReason::MaxLifetime => self.killed_lifetime.fetch_add(count, Ordering::Relaxed),
            KillReason::GracefulDrainTimeout => {
                self.killed_drain.fetch_add(count, Ordering::Relaxed)
            }
        };
    }
}

pub struct TrackedConn {
    registry: Arc<ConnRegistry>,
    meta: Arc<LiveConnMeta>,
    kill_rx: watch::Receiver<Option<KillReason>>,
}

impl TrackedConn {
    pub fn subscribe_kill(&self) -> watch::Receiver<Option<KillReason>> {
        self.kill_rx.clone()
    }

    pub fn add_bytes_in(&self, n: u64) {
        if n > 0 {
            self.meta.counters.bytes_in.fetch_add(n, Ordering::Relaxed);
            self.meta
                .counters
                .last_active_epoch_sec
                .store(now_epoch_secs(), Ordering::Relaxed);
        }
    }

    pub fn add_bytes_out(&self, n: u64) {
        if n > 0 {
            self.meta.counters.bytes_out.fetch_add(n, Ordering::Relaxed);
            self.meta
                .counters
                .last_active_epoch_sec
                .store(now_epoch_secs(), Ordering::Relaxed);
        }
    }

    pub fn bytes_in(&self) -> u64 {
        self.meta.counters.bytes_in.load(Ordering::Relaxed)
    }

    pub fn bytes_out(&self) -> u64 {
        self.meta.counters.bytes_out.load(Ordering::Relaxed)
    }

    pub fn set_ja4(&self, ja4: String) {
        *self.meta.ja4.write() = Some(ja4);
    }
}

impl Deref for TrackedConn {
    type Target = LiveConnMeta;
    fn deref(&self) -> &Self::Target {
        &self.meta
    }
}

impl Drop for TrackedConn {
    fn drop(&mut self) {
        self.registry.conns.remove(&self.meta.conn_id);
        self.registry
            .protocol_counter(self.meta.protocol)
            .fetch_sub(1, Ordering::Relaxed);
    }
}

pub fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_registry_register_list_kill_and_raii_drop() {
        let reg = Arc::new(ConnRegistry::new());
        let c1 = reg.register(RegisterConnSpec {
            protocol: ConnProtocol::WebSocket,
            direction: TrafficDirection::Ingress,
            listener: "http_8080".into(),
            tenant: "acme".into(),
            route_or_policy: Some("ws_chat".into()),
            client_ip: "203.0.113.10".parse().unwrap(),
            auth_user: Some("alice".into()),
            target: "10.0.1.5:8080".into(),
            ja4: None,
        });
        c1.add_bytes_in(512);
        c1.add_bytes_out(2048);

        let c2 = reg.register(RegisterConnSpec {
            protocol: ConnProtocol::EgressConnect,
            direction: TrafficDirection::Egress,
            listener: "corp_3128".into(),
            tenant: "default".into(),
            route_or_policy: Some("allowlist".into()),
            client_ip: "10.20.1.9".parse().unwrap(),
            auth_user: None,
            target: "ifconfig.io:443".into(),
            ja4: None,
        });

        assert_eq!(reg.len(), 2);
        assert_eq!(reg.active_by_protocol().websocket, 1);
        assert_eq!(reg.active_by_protocol().egress_connect, 1);

        let rows = reg.list(Some("websocket"), None, Some("acme"), None, None, 10);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].bytes_in, 512);
        assert_eq!(rows[0].bytes_out, 2048);

        // Targeted kill by IP
        let rx2 = c2.subscribe_kill();
        let killed = reg.kill_matching(
            &KillFilter {
                client_ip: Some("10.20.1.9".into()),
                ..Default::default()
            },
            KillReason::AdminKill,
        );
        assert_eq!(killed, 1);
        assert_eq!(*rx2.borrow(), Some(KillReason::AdminKill));
        assert_eq!(*c1.subscribe_kill().borrow(), None);

        drop(c1);
        drop(c2);
        assert_eq!(reg.len(), 0);
        assert_eq!(reg.active_by_protocol().websocket, 0);
    }
}
