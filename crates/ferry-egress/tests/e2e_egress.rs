use arc_swap::ArcSwap;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ferry_audit::{AuditEngine, AuditSpec};
use ferry_config::FerryConfig;
use ferry_core::MetricsStore;
use ferry_egress::{CompiledEgressSnapshot, EgressServer};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

async fn start_echo_target() -> SocketAddr {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = tcp.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                if let Ok(n) = sock.read(&mut buf).await {
                    let mut reply = b"ECHO:".to_vec();
                    reply.extend_from_slice(&buf[..n]);
                    let _ = sock.write_all(&reply).await;
                }
            });
        }
    });
    addr
}

async fn free_addr() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap()
}

async fn send_raw_connect(
    proxy: SocketAddr,
    target: &str,
    auth: Option<(&str, &str)>,
) -> (u16, TcpStream) {
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    let mut req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let Some((u, p)) = auth {
        let tok = STANDARD.encode(format!("{u}:{p}"));
        req.push_str(&format!("Proxy-Authorization: Basic {tok}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();

    let mut resp_buf = Vec::new();
    let mut b = [0u8; 1];
    while !resp_buf.ends_with(b"\r\n\r\n") && resp_buf.len() < 4096 {
        let n = stream.read(&mut b).await.unwrap();
        if n == 0 {
            break;
        }
        resp_buf.push(b[0]);
    }
    let header_str = String::from_utf8_lossy(&resp_buf);
    let code = header_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (code, stream)
}

#[tokio::test]
async fn test_egress_auth_acl_ssrf_connect_and_proxy_chain() {
    let target_addr = start_echo_target().await;
    let proxy_a_addr = free_addr().await;
    let proxy_b_addr = free_addr().await;

    // Proxy B: parent proxy allowing local echo target (block_private_ips = false for test)
    let cfg_b_raw = format!(
        r#"
[egress.listeners.parent]
addr = "{proxy_b_addr}"
require_auth = true
users = {{ "chain" = "chainpass" }}

[egress.escapers.direct]
type = "direct"

[egress.policies.allow_local]
listener = "parent"
allow_domains = ["127.0.0.1", "localhost"]
allow_ports = [{port}]
block_private_ips = false
escaper = "direct"
"#,
        port = target_addr.port()
    );
    let mut cfg_b: FerryConfig = toml::from_str(&cfg_b_raw).unwrap();
    cfg_b.normalize();
    let metrics_b = Arc::new(MetricsStore::new());
    let audit_b = Arc::new(ArcSwap::from_pointee(AuditEngine::new(AuditSpec::default())));
    let snap_b = Arc::new(ArcSwap::from_pointee(
        CompiledEgressSnapshot::compile(&cfg_b).unwrap(),
    ));
    let server_b = EgressServer::new(snap_b, audit_b, Arc::clone(&metrics_b));

    // Proxy A: front egress proxy with Auth + Deny ACL + Anti-SSRF policy + ProxyChain policy
    let cfg_a_raw = format!(
        r#"
[egress.listeners.corp]
addr = "{proxy_a_addr}"
require_auth = true
users = {{ "alice" = "wonderland" }}

[egress.escapers.direct_safe]
type = "direct"

[egress.escapers.via_parent]
type = "proxy_chain"
proxy_addr = "{proxy_b_addr}"
username = "chain"
password = "chainpass"

# High priority policy: deny evil domain (fall through for non-evil targets)
[egress.policies.block_evil]
listener = "corp"
priority = 100
deny_domains = ["*.evil.test"]
allow_domains = ["*.evil.test"]
allow_ports = [80, 443, {port}]
block_private_ips = true
escaper = "direct_safe"

# Anti-SSRF policy for metadata/private IP on port 80
[egress.policies.ssrf_guarded]
listener = "corp"
priority = 50
allow_domains = ["*"]
allow_ports = [80]
block_private_ips = true
escaper = "direct_safe"

# ProxyChain policy to reach echo target via Proxy B
[egress.policies.chained_local]
listener = "corp"
priority = 20
allow_domains = ["127.0.0.1"]
allow_ports = [{port}]
block_private_ips = false
escaper = "via_parent"
"#,
        port = target_addr.port()
    );
    let mut cfg_a: FerryConfig = toml::from_str(&cfg_a_raw).unwrap();
    cfg_a.normalize();
    let metrics_a = Arc::new(MetricsStore::new());
    let audit_a = Arc::new(ArcSwap::from_pointee(AuditEngine::new(AuditSpec::default())));
    let snap_a = Arc::new(ArcSwap::from_pointee(
        CompiledEgressSnapshot::compile(&cfg_a).unwrap(),
    ));
    let server_a = EgressServer::new(snap_a, Arc::clone(&audit_a), Arc::clone(&metrics_a));

    let (tx, rx) = watch::channel(false);
    let _hb = server_b.spawn_listeners(&rx).unwrap();
    let _ha = server_a.spawn_listeners(&rx).unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    // 1. Missing Proxy-Authorization -> 407
    let (code, _) = send_raw_connect(proxy_a_addr, "example.com:80", None).await;
    assert_eq!(code, 407);

    // 2. Denied domain (*.evil.test) -> 403
    let (code, _) =
        send_raw_connect(proxy_a_addr, "exfil.evil.test:80", Some(("alice", "wonderland"))).await;
    assert_eq!(code, 403);

    // 3. Anti-SSRF blocks cloud metadata IP 169.254.169.254:80 -> 403 + metric incremented
    let (code, _) = send_raw_connect(
        proxy_a_addr,
        "169.254.169.254:80",
        Some(("alice", "wonderland")),
    )
    .await;
    assert_eq!(code, 403);
    assert_eq!(metrics_a.snapshot().egress_ssrf_blocked, 1);

    // 4. Two-hop ProxyChain CONNECT tunnel: Client -> Proxy A -> Proxy B -> Echo Target!
    let (code, mut tunnel) = send_raw_connect(
        proxy_a_addr,
        &target_addr.to_string(),
        Some(("alice", "wonderland")),
    )
    .await;
    assert_eq!(code, 200);

    tunnel.write_all(b"hello-ferry-egress").await.unwrap();
    let mut reply = [0u8; 64];
    let n = tunnel.read(&mut reply).await.unwrap();
    assert_eq!(&reply[..n], b"ECHO:hello-ferry-egress");
    drop(tunnel);

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let snap = metrics_a.snapshot();
    assert!(snap.egress_requests >= 4);
    assert_eq!(snap.ingress_requests, 0);
    // Verify ferry-audit recorded egress departure stats automatically
    let astats = audit_a.load().stats();
    assert_eq!(astats.egress_departures, 1);
    assert!(astats.egress_bytes_in > 0);
    assert!(astats.egress_bytes_out > 0);

    let _ = tx.send(true);
}
