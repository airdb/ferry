use dashmap::DashMap;
use ferry_config::validate::parse_cidr_or_ip;
use ferry_config::{FerryConfig, RetryConfig, UpstreamPoolConfig};
use ferry_conn::{
    relay_bidirectional_managed_with_sniff, ConnManager, ConnProtocol, RegisterConnSpec,
    TrackedConn,
};
use ferry_core::{ClientInfo, ProxyError, RequestContext, TrafficDirection};
use ferry_fingerprint::parse_tls_client_hello;
use ferry_router::CidrMatcher;
use ferry_upstream::{Upstream, UpstreamPool};
use http::HeaderMap;
use serde::Serialize;
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinHandle;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum L4Protocol {
    Tcp,
    Udp,
}

impl L4Protocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct L4StreamSummary {
    pub name: String,
    pub protocol: String,
    pub listen: String,
    pub upstream: String,
    pub proxy_protocol_v1: bool,
    pub connections_total: u64,
    pub active_connections: u64,
    pub blocked_acl_total: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

pub struct CompiledL4Stream {
    pub name: String,
    pub protocol: L4Protocol,
    pub listen: SocketAddr,
    pub upstream_label: String,
    pub pool: Arc<UpstreamPool>,
    pub proxy_protocol_v1: bool,
    allow_cidrs: Option<CidrMatcher<()>>,
    deny_cidrs: CidrMatcher<()>,
    has_deny_cidrs: bool,
    pub connect_timeout: Duration,
    pub idle_timeout: Duration,
    connections_total: AtomicU64,
    active_connections: AtomicU64,
    blocked_acl_total: AtomicU64,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
}

impl CompiledL4Stream {
    pub fn is_ip_allowed(&self, ip: IpAddr) -> bool {
        if self.has_deny_cidrs && self.deny_cidrs.contains(ip) {
            return false;
        }
        if let Some(allow) = &self.allow_cidrs {
            return allow.contains(ip);
        }
        true
    }

    pub fn summary(&self) -> L4StreamSummary {
        L4StreamSummary {
            name: self.name.clone(),
            protocol: self.protocol.as_str().to_string(),
            listen: self.listen.to_string(),
            upstream: self.upstream_label.clone(),
            proxy_protocol_v1: self.proxy_protocol_v1,
            connections_total: self.connections_total.load(Ordering::Relaxed),
            active_connections: self.active_connections.load(Ordering::Relaxed),
            blocked_acl_total: self.blocked_acl_total.load(Ordering::Relaxed),
            bytes_in: self.bytes_in.load(Ordering::Relaxed),
            bytes_out: self.bytes_out.load(Ordering::Relaxed),
        }
    }
}

/// Format an outbound HAProxy `PROXY protocol v1` line (`PROXY TCP4/TCP6 <src_ip> <dst_ip> <src_port> <dst_port>\r\n`).
pub fn format_proxy_protocol_v1(client_addr: SocketAddr, local_addr: SocketAddr) -> String {
    match (client_addr, local_addr) {
        (SocketAddr::V4(src), SocketAddr::V4(dst)) => format!(
            "PROXY TCP4 {} {} {} {}\r\n",
            src.ip(),
            dst.ip(),
            src.port(),
            dst.port()
        ),
        (src, dst) => format!(
            "PROXY TCP6 {} {} {} {}\r\n",
            to_ipv6_string(src.ip()),
            to_ipv6_string(dst.ip()),
            src.port(),
            dst.port()
        ),
    }
}

fn to_ipv6_string(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().to_string(),
        IpAddr::V6(v6) => v6.to_string(),
    }
}

#[derive(Default)]
pub struct L4StreamManager {
    streams: Vec<Arc<CompiledL4Stream>>,
}

impl L4StreamManager {
    pub fn compile(
        cfg: &FerryConfig,
        shared_upstreams: &BTreeMap<String, Upstream>,
    ) -> Result<Self, ProxyError> {
        let mut streams = Vec::with_capacity(cfg.streams.len());
        for (name, scfg) in &cfg.streams {
            let protocol = match scfg.protocol.trim().to_ascii_lowercase().as_str() {
                "tcp" => L4Protocol::Tcp,
                "udp" => L4Protocol::Udp,
                other => {
                    return Err(ProxyError::Config(format!(
                        "stream '{name}' invalid protocol '{other}'"
                    )))
                }
            };
            let listen: SocketAddr = scfg.listen.parse().map_err(|e| {
                ProxyError::Config(format!("stream '{name}' invalid listen addr: {e}"))
            })?;

            let (upstream_label, pool) = if let Some(up_name) = &scfg.upstream {
                match shared_upstreams.get(up_name) {
                    Some(Upstream::Pool(p)) => (up_name.clone(), Arc::clone(p)),
                    _ => {
                        return Err(ProxyError::Config(format!(
                            "stream '{name}' upstream '{up_name}' must be an upstream_pool"
                        )))
                    }
                }
            } else {
                let inline_cfg = UpstreamPoolConfig {
                    lb: "swrr".into(),
                    consistent_hash_key: None,
                    failover_order: vec![],
                    scheme: protocol.as_str().into(),
                    slow_start_secs: 0,
                    retry: RetryConfig::default(),
                    health_check: None,
                    targets: scfg.targets.clone(),
                    gslb: BTreeMap::new(),
                    subclusters: BTreeMap::new(),
                };
                let p = Arc::new(UpstreamPool::new(name, &inline_cfg)?);
                (format!("inline({})", scfg.targets.len()), p)
            };

            let allow_cidrs = if scfg.allow_cidrs.is_empty() {
                None
            } else {
                let mut m = CidrMatcher::new();
                for c in &scfg.allow_cidrs {
                    m.insert(parse_cidr_or_ip(c).map_err(ProxyError::Config)?, ());
                }
                Some(m)
            };

            let mut deny_cidrs = CidrMatcher::new();
            for c in &scfg.deny_cidrs {
                deny_cidrs.insert(parse_cidr_or_ip(c).map_err(ProxyError::Config)?, ());
            }

            streams.push(Arc::new(CompiledL4Stream {
                name: name.clone(),
                protocol,
                listen,
                upstream_label,
                pool,
                proxy_protocol_v1: scfg.proxy_protocol_v1,
                allow_cidrs,
                deny_cidrs,
                has_deny_cidrs: !scfg.deny_cidrs.is_empty(),
                connect_timeout: Duration::from_secs(scfg.connect_timeout_secs.max(1)),
                idle_timeout: Duration::from_secs(scfg.idle_timeout_secs.max(5)),
                connections_total: AtomicU64::new(0),
                active_connections: AtomicU64::new(0),
                blocked_acl_total: AtomicU64::new(0),
                bytes_in: AtomicU64::new(0),
                bytes_out: AtomicU64::new(0),
            }));
        }

        Ok(Self { streams })
    }

    pub fn len(&self) -> usize {
        self.streams.len()
    }

    pub fn is_empty(&self) -> bool {
        self.streams.is_empty()
    }

    pub fn summaries(&self) -> Vec<L4StreamSummary> {
        self.streams.iter().map(|s| s.summary()).collect()
    }

    pub fn render_prometheus(&self) -> String {
        let mut out = String::new();
        if self.streams.is_empty() {
            return out;
        }
        out.push_str("# HELP ferry_l4_connections_total Total L4 TCP/UDP sessions handled\n");
        out.push_str("# TYPE ferry_l4_connections_total counter\n");
        for s in &self.streams {
            out.push_str(&format!(
                "ferry_l4_connections_total{{stream=\"{}\",protocol=\"{}\"}} {}\n",
                s.name,
                s.protocol.as_str(),
                s.connections_total.load(Ordering::Relaxed)
            ));
        }
        out.push_str("# HELP ferry_l4_active_connections Currently active L4 TCP/UDP sessions\n");
        out.push_str("# TYPE ferry_l4_active_connections gauge\n");
        for s in &self.streams {
            out.push_str(&format!(
                "ferry_l4_active_connections{{stream=\"{}\",protocol=\"{}\"}} {}\n",
                s.name,
                s.protocol.as_str(),
                s.active_connections.load(Ordering::Relaxed)
            ));
        }
        out.push_str("# HELP ferry_l4_bytes_total Total L4 bytes relayed\n");
        out.push_str("# TYPE ferry_l4_bytes_total counter\n");
        for s in &self.streams {
            out.push_str(&format!(
                "ferry_l4_bytes_total{{stream=\"{}\",protocol=\"{}\",flow=\"in\"}} {}\n",
                s.name,
                s.protocol.as_str(),
                s.bytes_in.load(Ordering::Relaxed)
            ));
            out.push_str(&format!(
                "ferry_l4_bytes_total{{stream=\"{}\",protocol=\"{}\",flow=\"out\"}} {}\n",
                s.name,
                s.protocol.as_str(),
                s.bytes_out.load(Ordering::Relaxed)
            ));
        }
        out
    }

    pub fn spawn_listeners(
        &self,
        conn_mgr: &Arc<ConnManager>,
        shutdown_rx: &watch::Receiver<bool>,
    ) -> Result<Vec<JoinHandle<()>>, ProxyError> {
        let mut handles = Vec::new();
        for st in &self.streams {
            let st_c = Arc::clone(st);
            let cm = Arc::clone(conn_mgr);
            let rx = shutdown_rx.clone();
            match st.protocol {
                L4Protocol::Tcp => handles.push(tokio::spawn(run_tcp_stream(st_c, cm, rx))),
                L4Protocol::Udp => handles.push(tokio::spawn(run_udp_stream(st_c, cm, rx))),
            }
        }
        Ok(handles)
    }
}

fn synthetic_l4_ctx(stream_name: &str, client_addr: SocketAddr, local_addr: SocketAddr) -> RequestContext {
    RequestContext::new(
        stream_name,
        ClientInfo::direct(client_addr, local_addr),
        "STREAM",
        "l4",
        "L4",
        local_addr.to_string(),
        "/",
        None,
        HeaderMap::new(),
    )
}

async fn run_tcp_stream(
    st: Arc<CompiledL4Stream>,
    conn_mgr: Arc<ConnManager>,
    mut rx: watch::Receiver<bool>,
) {
    let listener = match TcpListener::bind(st.listen).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(stream = %st.name, addr = %st.listen, error = %e, "failed binding L4 TCP stream");
            return;
        }
    };
    tracing::info!(stream = %st.name, addr = %st.listen, protocol = "tcp", "L4 TCP stream proxy started");

    loop {
        tokio::select! {
            _ = rx.changed() => {
                if *rx.borrow() { break; }
            }
            accept_res = listener.accept() => {
                let Ok((mut client_sock, peer_addr)) = accept_res else { continue; };
                if !st.is_ip_allowed(peer_addr.ip()) {
                    st.blocked_acl_total.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let Ok(permit) = conn_mgr.admission().try_acquire(&st.name, peer_addr.ip()) else {
                    continue;
                };
                conn_mgr.tune_tcp(&client_sock);
                let local_addr = client_sock.local_addr().unwrap_or(st.listen);
                let st_c = Arc::clone(&st);
                let cm_c = Arc::clone(&conn_mgr);
                tokio::spawn(async move {
                    let _permit = permit;
                    st_c.connections_total.fetch_add(1, Ordering::Relaxed);
                    st_c.active_connections.fetch_add(1, Ordering::Relaxed);

                    let ctx = synthetic_l4_ctx(&st_c.name, peer_addr, local_addr);
                    let mut excluded = Vec::new();
                    let mut dialed = None;
                    for _ in 0..3 {
                        let Ok(peer) = st_c.pool.select_peer(&ctx, &excluded) else {
                            break;
                        };
                        let addr = peer.addr().to_string();
                        match tokio::time::timeout(st_c.connect_timeout, TcpStream::connect(&addr)).await {
                            Ok(Ok(up_sock)) => {
                                cm_c.tune_tcp(&up_sock);
                                peer.instance.record_success();
                                dialed = Some((up_sock, peer, addr));
                                break;
                            }
                            _ => {
                                st_c.pool.record_peer_failure(&peer);
                                peer.release_conn();
                                excluded.push(addr);
                            }
                        }
                    }

                    if let Some((mut up_sock, peer, target_addr)) = dialed {
                        let tracked = cm_c.registry().register(RegisterConnSpec {
                            protocol: ConnProtocol::L4Tcp,
                            direction: TrafficDirection::Ingress,
                            listener: st_c.name.clone(),
                            tenant: "default".into(),
                            route_or_policy: Some(st_c.name.clone()),
                            client_ip: peer_addr.ip(),
                            auth_user: None,
                            target: target_addr,
                            ja4: None,
                        });
                        let mut ok_to_relay = true;
                        if st_c.proxy_protocol_v1 {
                            let pp = format_proxy_protocol_v1(peer_addr, local_addr);
                            if up_sock.write_all(pp.as_bytes()).await.is_err() {
                                ok_to_relay = false;
                            }
                        }
                        if ok_to_relay {
                            let outcome = relay_bidirectional_managed_with_sniff(
                                &mut client_sock,
                                &mut up_sock,
                                &tracked,
                                &cm_c.relay_config(),
                                cm_c.drain().subscribe_hard_stop(),
                                |chunk| {
                                    if let Some(tfp) = parse_tls_client_hello(chunk) {
                                        tracked.set_ja4(tfp.ja4);
                                    }
                                },
                            )
                            .await;
                            st_c.bytes_in.fetch_add(outcome.bytes_in, Ordering::Relaxed);
                            st_c.bytes_out
                                .fetch_add(outcome.bytes_out, Ordering::Relaxed);
                        }
                        peer.release_conn();
                    }

                    st_c.active_connections.fetch_sub(1, Ordering::Relaxed);
                });
            }
        }
    }
}

struct UdpNatSession {
    backend_sock: Arc<UdpSocket>,
    tracked: TrackedConn,
    last_active_ms: AtomicU64,
}

async fn run_udp_stream(
    st: Arc<CompiledL4Stream>,
    conn_mgr: Arc<ConnManager>,
    mut rx: watch::Receiver<bool>,
) {
    let sock = match UdpSocket::bind(st.listen).await {
        Ok(s) => Arc::new(s),
        Err(e) => {
            tracing::error!(stream = %st.name, addr = %st.listen, error = %e, "failed binding L4 UDP stream");
            return;
        }
    };
    tracing::info!(stream = %st.name, addr = %st.listen, protocol = "udp", "L4 UDP stream proxy started");

    let origin = Instant::now();
    let sessions: Arc<DashMap<SocketAddr, Arc<UdpNatSession>>> = Arc::new(DashMap::new());
    let mut buf = vec![0u8; 65535];

    loop {
        tokio::select! {
            _ = rx.changed() => {
                if *rx.borrow() { break; }
            }
            recv_res = sock.recv_from(&mut buf) => {
                let Ok((n, client_addr)) = recv_res else { continue; };
                if !st.is_ip_allowed(client_addr.ip()) {
                    st.blocked_acl_total.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let now_ms = origin.elapsed().as_millis() as u64;

                if let Some(existing) = sessions.get(&client_addr) {
                    st.bytes_in.fetch_add(n as u64, Ordering::Relaxed);
                    existing.tracked.add_bytes_in(n as u64);
                    existing.last_active_ms.store(now_ms, Ordering::Relaxed);
                    let _ = existing.backend_sock.send(&buf[..n]).await;
                    continue;
                }

                let Ok(permit) = conn_mgr.admission().try_acquire(&st.name, client_addr.ip()) else {
                    continue;
                };
                st.bytes_in.fetch_add(n as u64, Ordering::Relaxed);

                // New UDP client NAT session
                let ctx = synthetic_l4_ctx(&st.name, client_addr, st.listen);
                let Ok(peer) = st.pool.select_peer(&ctx, &[]) else { continue; };
                let target_addr_str = peer.addr().to_string();
                let target_addr: SocketAddr = match target_addr_str.parse() {
                    Ok(a) => a,
                    Err(_) => {
                        peer.release_conn();
                        continue;
                    }
                };
                let bind_any = if target_addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
                let Ok(up_udp) = UdpSocket::bind(bind_any).await else {
                    peer.release_conn();
                    continue;
                };
                if up_udp.connect(target_addr).await.is_err() {
                    peer.release_conn();
                    continue;
                }

                let tracked = conn_mgr.registry().register(RegisterConnSpec {
                    protocol: ConnProtocol::L4Udp,
                    direction: TrafficDirection::Ingress,
                    listener: st.name.clone(),
                    tenant: "default".into(),
                    route_or_policy: Some(st.name.clone()),
                    client_ip: client_addr.ip(),
                    auth_user: None,
                    target: target_addr_str,
                    ja4: None,
                });
                tracked.add_bytes_in(n as u64);
                let mut kill_rx = tracked.subscribe_kill();

                let up_arc = Arc::new(up_udp);
                let _ = up_arc.send(&buf[..n]).await;

                let session = Arc::new(UdpNatSession {
                    backend_sock: Arc::clone(&up_arc),
                    tracked,
                    last_active_ms: AtomicU64::new(now_ms),
                });
                sessions.insert(client_addr, Arc::clone(&session));
                st.connections_total.fetch_add(1, Ordering::Relaxed);
                st.active_connections.fetch_add(1, Ordering::Relaxed);

                let listener_sock = Arc::clone(&sock);
                let sessions_map = Arc::clone(&sessions);
                let st_c = Arc::clone(&st);
                let idle_dur = st.idle_timeout;
                tokio::spawn(async move {
                    let _permit = permit;
                    let mut rbuf = vec![0u8; 65535];
                    loop {
                        tokio::select! {
                            _ = kill_rx.changed() => {
                                break;
                            }
                            res = tokio::time::timeout(idle_dur, up_arc.recv(&mut rbuf)) => {
                                match res {
                                    Ok(Ok(rn)) => {
                                        session.last_active_ms.store(
                                            origin.elapsed().as_millis() as u64,
                                            Ordering::Relaxed,
                                        );
                                        session.tracked.add_bytes_out(rn as u64);
                                        if listener_sock.send_to(&rbuf[..rn], client_addr).await.is_ok() {
                                            st_c.bytes_out.fetch_add(rn as u64, Ordering::Relaxed);
                                        }
                                    }
                                    _ => break,
                                }
                            }
                        }
                    }
                    sessions_map.remove(&client_addr);
                    peer.release_conn();
                    st_c.active_connections.fetch_sub(1, Ordering::Relaxed);
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_proxy_protocol_v1_ipv4_and_ipv6() {
        let src4: SocketAddr = "203.0.113.9:51422".parse().unwrap();
        let dst4: SocketAddr = "127.0.0.1:15432".parse().unwrap();
        assert_eq!(
            format_proxy_protocol_v1(src4, dst4),
            "PROXY TCP4 203.0.113.9 127.0.0.1 51422 15432\r\n"
        );

        let src6: SocketAddr = "[2001:db8::1]:42000".parse().unwrap();
        let dst6: SocketAddr = "[::1]:15432".parse().unwrap();
        assert_eq!(
            format_proxy_protocol_v1(src6, dst6),
            "PROXY TCP6 2001:db8::1 ::1 42000 15432\r\n"
        );
    }

    #[test]
    fn test_l4_stream_compile_and_cidr_acl() {
        let raw = r#"
[streams.redis_l4]
protocol = "tcp"
listen = "127.0.0.1:16379"
proxy_protocol_v1 = true
allow_cidrs = ["10.0.0.0/8", "127.0.0.1/32"]
deny_cidrs = ["10.0.99.0/24"]
targets = [{ addr = "127.0.0.1:6379", weight = 10 }]
"#;
        let cfg: FerryConfig = toml::from_str(raw).unwrap();
        let mgr = L4StreamManager::compile(&cfg, &BTreeMap::new()).unwrap();
        assert_eq!(mgr.len(), 1);
        let s = &mgr.streams[0];
        assert!(s.is_ip_allowed("10.0.1.5".parse().unwrap()));
        assert!(!s.is_ip_allowed("10.0.99.5".parse().unwrap())); // denied subnet
        assert!(!s.is_ip_allowed("203.0.113.1".parse().unwrap())); // outside allow_cidrs
    }
}
