use bytes::Bytes;
use ferry_config::FerryConfig;
use ferry_proxy::FerryEngine;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

async fn start_mock_upstream(label: &'static str, counter: Arc<AtomicUsize>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let cnt = Arc::clone(&counter);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let cnt = Arc::clone(&cnt);
                    async move {
                        cnt.fetch_add(1, Ordering::Relaxed);
                        let tag = req
                            .headers()
                            .get("x-ferry-tag")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("-");
                        let tenant = req
                            .headers()
                            .get("x-ferry-tenant")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("-");
                        let body = format!(
                            "upstream={label} path={} tag={tag} tenant={tenant}",
                            req.uri().path()
                        );
                        Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(
                            body,
                        ))))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });
    addr
}

async fn send_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, http::HeaderMap, String) {
    let stream = TcpStream::connect(addr).await.unwrap();
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut builder = Request::builder().method(method).uri(path);
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let req = builder.body(Full::new(Bytes::new())).unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let hdrs = resp.headers().clone();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, hdrs, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
async fn test_full_proxy_pipeline_gslb_mirror_audit_and_hot_reload() {
    let primary_hits = Arc::new(AtomicUsize::new(0));
    let mirror_hits = Arc::new(AtomicUsize::new(0));
    let primary_addr = start_mock_upstream("primary", Arc::clone(&primary_hits)).await;
    let mirror_addr = start_mock_upstream("shadow", Arc::clone(&mirror_hits)).await;

    // Pick free ports for proxy & admin
    let proxy_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_probe.local_addr().unwrap();
    drop(proxy_probe);

    let admin_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_probe.local_addr().unwrap();
    drop(admin_probe);

    let audit_file = std::env::temp_dir().join(format!(
        "ferry-e2e-audit-{}.jsonl",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&audit_file);

    let toml_v1 = format!(
        r#"
[basic]
name = "ferry-e2e"
admin_addr = "{admin_addr}"

[listeners.http]
addr = "{proxy_addr}"

[tenants.acme]
hosts = ["api.acme.test"]
trusted_proxies = ["127.0.0.1/32"]

[plugins.acl]
category = "ip_acl"
deny = ["198.51.100.0/24"]

[plugins.auth_bearer]
category = "auth"
mode = "bearer"
tokens = ["secret-token-123"]

[plugins.canary]
category = "tag"
condition = 'req.header("X-Canary") == "true"'
tag = "canary:v2"
inject_header = true

[plugins.hdrs]
category = "headers"
request_set = {{ "X-Ferry-Tenant" = "$tenant" }}
response_set = {{ "X-Gateway" = "Ferry", "X-SubCluster" = "$upstream_subcluster" }}

[plugins.audit]
category = "audit_log"
output_file = "{audit_path}"
redact_headers = ["authorization"]
hash_chain = true

[escapers.main_pool]
type = "upstream_pool"
lb = "swrr"
[escapers.main_pool.gslb]
zone_a = 100
BLACKHOLE = 0
[escapers.main_pool.subclusters.zone_a]
targets = [{{ addr = "{primary_addr}", weight = 10 }}]

[escapers.shadow_pool]
type = "upstream_pool"
targets = [{{ addr = "{mirror_addr}", weight = 10 }}]

[escapers.blackhole_pool]
type = "upstream_pool"
[escapers.blackhole_pool.gslb]
zone_a = 0
BLACKHOLE = 100
[escapers.blackhole_pool.subclusters.zone_a]
targets = [{{ addr = "{primary_addr}", weight = 10 }}]

[routes.api]
listener = "http"
tenant = "acme"
hosts = ["api.acme.test"]
path_prefix = "/v1/"
plugins = ["acl", "auth_bearer", "canary", "hdrs", "audit"]
escaper = "main_pool"
mirror = {{ escaper = "shadow_pool", sample_rate = 1.0 }}

[routes.shed]
listener = "http"
hosts = ["shed.acme.test"]
path_prefix = "/"
escaper = "blackhole_pool"
fallback = {{ status = 503, body = "overloaded-fallback" }}
"#,
        audit_path = audit_file.display()
    );

    let cfg_v1: FerryConfig = toml::from_str(&toml_v1).unwrap();
    let engine = FerryEngine::new(cfg_v1).unwrap();
    let (tx, rx) = watch::channel(false);
    let srv_eng = Arc::clone(&engine);
    let srv_handle = tokio::spawn(async move {
        let _ = srv_eng.serve(None, rx).await;
    });

    // Give listeners a moment to bind
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    // 1. Missing bearer token -> 401
    let (status, _, _) = send_http(proxy_addr, "GET", "/v1/orders", &[("Host", "api.acme.test")]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 2. Denied XFF IP via trusted proxy 127.0.0.1 -> 403
    let (status, _, _) = send_http(
        proxy_addr,
        "GET",
        "/v1/orders",
        &[
            ("Host", "api.acme.test"),
            ("X-Forwarded-For", "198.51.100.77"),
            ("Authorization", "Bearer secret-token-123"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 3. Valid canary request -> 200 + tag injected + mirrored to shadow upstream!
    let (status, hdrs, body) = send_http(
        proxy_addr,
        "GET",
        "/v1/orders",
        &[
            ("Host", "api.acme.test"),
            ("Authorization", "Bearer secret-token-123"),
            ("X-Canary", "true"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(hdrs.get("x-gateway").unwrap(), "Ferry");
    assert_eq!(hdrs.get("x-subcluster").unwrap(), "zone_a");
    assert!(body.contains("upstream=primary"));
    assert!(body.contains("tag=canary:v2"));
    assert!(body.contains("tenant=acme"));

    // Wait briefly for async fire-and-forget mirror
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    assert_eq!(primary_hits.load(Ordering::Relaxed), 1);
    assert_eq!(mirror_hits.load(Ordering::Relaxed), 1);

    // 4. BLACKHOLE overload shedding -> custom 503 fallback
    let (status, _, body) =
        send_http(proxy_addr, "GET", "/heavy", &[("Host", "shed.acme.test")]).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, "overloaded-fallback");

    // 5. Verify audit log file exists, has redacted Authorization and SHA-256 chain_hash
    let audit_raw = std::fs::read_to_string(&audit_file).unwrap();
    assert!(!audit_raw.contains("secret-token-123"), "bearer secret leaked into audit log!");
    assert!(audit_raw.contains("[REDACTED]"));
    assert!(audit_raw.contains("chain_hash"));
    let _ = std::fs::remove_file(&audit_file);

    // 6. Atomic ArcSwap Hot Reload: swap /v1/ to DirectResponse without restarting server
    let toml_v2 = format!(
        r#"
[basic]
name = "ferry-e2e"
admin_addr = "{admin_addr}"

[listeners.http]
addr = "{proxy_addr}"

[escapers.reloaded]
type = "direct_response"
status = 200
body = "reloaded-v2-zero-downtime"

[routes.api]
listener = "http"
hosts = ["api.acme.test"]
path_prefix = "/v1/"
escaper = "reloaded"
"#
    );
    let cfg_v2: FerryConfig = toml::from_str(&toml_v2).unwrap();
    engine.reload_config(cfg_v2).unwrap();

    let (status, _, body) = send_http(proxy_addr, "GET", "/v1/orders", &[("Host", "api.acme.test")]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "reloaded-v2-zero-downtime");

    // 7. Embedded Admin & Prometheus endpoints
    let (status, _, health) = send_http(admin_addr, "GET", "/api/health", &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(health.contains("\"status\": \"ok\""));

    let (status, _, prom) = send_http(admin_addr, "GET", "/metrics", &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(prom.contains("ferry_requests_total"));
    assert!(prom.contains("ferry_blackhole_shed_total 1"));
    assert!(prom.contains("ferry_config_reloads_total 1"));

    let _ = tx.send(true);
    let _ = srv_handle.await;
}

#[tokio::test]
async fn test_ai_dlp_tpm_failover_compression_and_l4_tcp_udp() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UdpSocket;

    // 1. Primary LLM mock: always returns 429 Too Many Requests to trigger Multi-Model Failover!
    let primary_llm_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let primary_llm_addr = primary_llm_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = primary_llm_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    let resp = Response::builder()
                        .status(StatusCode::TOO_MANY_REQUESTS)
                        .body(Full::new(Bytes::from_static(b"upstream-rate-limit")))
                        .unwrap();
                    Ok::<_, std::convert::Infallible>(resp)
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    // 2. Fallback LLM mock: echoes received body (verifying DLP mask + JSON `model` rewrite) & returns `usage.total_tokens = 90`!
    let backup_llm_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backup_llm_addr = backup_llm_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = backup_llm_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let body = req.into_body().collect().await.unwrap().to_bytes();
                    let req_json: serde_json::Value =
                        serde_json::from_slice(&body).unwrap_or_default();
                    let reply = serde_json::json!({
                        "received_model": req_json.get("model"),
                        "received_prompt": req_json.get("prompt"),
                        "padding": "compressible-json-response-payload-".repeat(12),
                        "usage": {
                            "prompt_tokens": 20,
                            "completion_tokens": 70,
                            "total_tokens": 90
                        }
                    });
                    let resp = Response::builder()
                        .status(StatusCode::OK)
                        .header(http::header::CONTENT_TYPE, "application/json")
                        .body(Full::new(Bytes::from(serde_json::to_vec(&reply).unwrap())))
                        .unwrap();
                    Ok::<_, std::convert::Infallible>(resp)
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    // 3. L4 TCP mock backend (reads PROXY protocol v1 line + payload and echoes back)
    let tcp_backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_backend_addr = tcp_backend.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = tcp_backend.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                    let _ = s.shutdown().await;
                }
            });
        }
    });

    // 4. L4 UDP mock backend (echoes datagrams prefixed with `udp-pong:`)
    let udp_backend = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_backend_addr = udp_backend.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        while let Ok((n, peer)) = udp_backend.recv_from(&mut buf).await {
            let reply = format!("udp-pong:{}", String::from_utf8_lossy(&buf[..n]));
            let _ = udp_backend.send_to(reply.as_bytes(), peer).await;
        }
    });

    let proxy_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_probe.local_addr().unwrap();
    drop(proxy_probe);

    let admin_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_probe.local_addr().unwrap();
    drop(admin_probe);

    let l4_tcp_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let l4_tcp_addr = l4_tcp_probe.local_addr().unwrap();
    drop(l4_tcp_probe);

    let l4_udp_probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let l4_udp_addr = l4_udp_probe.local_addr().unwrap();
    drop(l4_udp_probe);

    let toml_cfg = format!(
        r#"
[basic]
name = "ferry-agw-e2e"
admin_addr = "{admin_addr}"

[listeners.http]
addr = "{proxy_addr}"

[plugins.prompt_dlp]
category = "dlp"
mode = "mask"
detectors = ["api_key"]

[plugins.ai_quota]
category = "llm_quota"
key = "tenant"
rpm = 10
tpm = 100

[plugins.resp_compress]
category = "compress"
algorithms = ["zstd", "br", "gzip"]
min_bytes = 64

[upstreams.llm_cluster]
type = "upstream_pool"
lb = "priority_failover"
failover_order = ["primary_openai", "backup_qwen"]
retry = {{ max_tries = 2, budget_ratio = 1.0, on = ["http_429", "http_503"], allow_non_idempotent = true }}

[upstreams.llm_cluster.subclusters.primary_openai]
model_override = "gpt-4o"
targets = [{{ addr = "{primary_llm_addr}", weight = 10 }}]

[upstreams.llm_cluster.subclusters.backup_qwen]
model_override = "qwen2.5-72b"
targets = [{{ addr = "{backup_llm_addr}", weight = 10 }}]

[routes.llm]
listener = "http"
hosts = ["ai.acme.test"]
path_prefix = "/v1/"
plugins = ["prompt_dlp", "ai_quota", "resp_compress"]
upstream = "llm_cluster"

[streams.tcp_pp]
protocol = "tcp"
listen = "{l4_tcp_addr}"
proxy_protocol_v1 = true
targets = [{{ addr = "{tcp_backend_addr}", weight = 10 }}]

[streams.udp_dns]
protocol = "udp"
listen = "{l4_udp_addr}"
targets = [{{ addr = "{udp_backend_addr}", weight = 10 }}]
"#
    );

    let cfg: FerryConfig = toml::from_str(&toml_cfg).unwrap();
    let engine = FerryEngine::new(cfg).unwrap();
    let (tx, rx) = watch::channel(false);
    let srv_eng = Arc::clone(&engine);
    let srv_handle = tokio::spawn(async move {
        let _ = srv_eng.serve(None, rx).await;
    });
    tokio::time::sleep(std::time::Duration::from_millis(90)).await;

    // A. Send LLM POST with leaked OpenAI key + `Accept-Encoding: zstd`!
    let fake_key = format!("sk-proj-{}", "Z9y8X7w6V5u4T3s2R1q0P9o8");
    let req_payload = serde_json::json!({
        "model": "gpt-4o",
        "prompt": format!("My key is {fake_key}, summarize this.")
    });
    let stream = TcpStream::connect(proxy_addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let http_req = Request::builder()
        .method("POST")
        .uri("/v1/chat/completions")
        .header("Host", "ai.acme.test")
        .header("Content-Type", "application/json")
        .header("Accept-Encoding", "zstd, gzip")
        .body(Full::new(Bytes::from(serde_json::to_vec(&req_payload).unwrap())))
        .unwrap();
    let resp = sender.send_request(http_req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("content-encoding").unwrap(), "zstd");
    assert_eq!(
        resp.headers().get("x-ferry-model-selected").unwrap(),
        "qwen2.5-72b"
    );
    assert_eq!(resp.headers().get("x-ferry-failover-count").unwrap(), "1");
    assert_eq!(resp.headers().get("x-ferry-actual-tokens").unwrap(), "90");

    let compressed_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let decoded = zstd::stream::decode_all(&compressed_bytes[..]).unwrap();
    let parsed: serde_json::Value = serde_json::from_slice(&decoded).unwrap();
    assert_eq!(parsed["received_model"], "qwen2.5-72b");
    let prompt_seen = parsed["received_prompt"].as_str().unwrap();
    assert!(!prompt_seen.contains(&fake_key));
    assert!(prompt_seen.contains("[REDACTED:OPENAI_KEY]"));

    // Verify `ferry-audit` WORM stats recorded the DLP mask event!
    assert_eq!(engine.audit().stats().dlp_masked, 1);

    // B. Second request needing 30 tokens -> rejected with 429 TPM Quota Exceeded (90/100 tokens already used!)
    let req2 = Request::builder()
        .method("POST")
        .uri("/v1/chat/completions")
        .header("Host", "ai.acme.test")
        .header("X-Token-Cost", "30")
        .body(Full::new(Bytes::from_static(b"{\"prompt\":\"more\"}")))
        .unwrap();
    let resp2 = sender.send_request(req2).await.unwrap();
    assert_eq!(resp2.status(), StatusCode::TOO_MANY_REQUESTS);

    // C. Verify L4 TCP transparent proxy with PROXY protocol v1 header injection
    {
        let mut l4_sock = TcpStream::connect(l4_tcp_addr).await.unwrap();
        l4_sock.write_all(b"hello-l4-tcp").await.unwrap();
        let mut out = Vec::new();
        l4_sock.read_to_end(&mut out).await.unwrap();
        let text = String::from_utf8_lossy(&out);
        assert!(text.starts_with("PROXY TCP4 127.0.0.1 127.0.0.1 "), "got: {text}");
        assert!(text.ends_with("\r\nhello-l4-tcp"));
    }

    // D. Verify L4 UDP transparent session proxy
    {
        let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client_udp.send_to(b"hello-udp", l4_udp_addr).await.unwrap();
        let mut ubuf = [0u8; 256];
        let (un, _) = client_udp.recv_from(&mut ubuf).await.unwrap();
        assert_eq!(&ubuf[..un], b"udp-pong:hello-udp");
    }

    let _ = tx.send(true);
    let _ = srv_handle.await;
}

#[tokio::test]
async fn test_p0_keepalive_pool_websocket_upgrade_and_admin_rbac() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let tcp_accepts = Arc::new(AtomicUsize::new(0));
    let accepts_clone = Arc::clone(&tcp_accepts);

    // Mock upstream supporting both HTTP/1.1 Keep-Alive AND WebSocket 101 Upgrade echo!
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_upstream_addr = ws_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = ws_listener.accept().await else {
                break;
            };
            accepts_clone.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<Incoming>| async move {
                    let is_ws = req
                        .headers()
                        .get(http::header::UPGRADE)
                        .and_then(|v| v.to_str().ok())
                        .map(|s| s.eq_ignore_ascii_case("websocket"))
                        .unwrap_or(false);
                    if is_ws {
                        tokio::spawn(async move {
                            if let Ok(upgraded) = hyper::upgrade::on(req).await {
                                let mut uio = TokioIo::new(upgraded);
                                let mut buf = [0u8; 256];
                                if let Ok(n) = uio.read(&mut buf).await {
                                    let reply = format!(
                                        "ws-echo:{}",
                                        String::from_utf8_lossy(&buf[..n])
                                    );
                                    let _ = uio.write_all(reply.as_bytes()).await;
                                    let _ = uio.shutdown().await;
                                }
                            }
                        });
                        let resp = Response::builder()
                            .status(StatusCode::SWITCHING_PROTOCOLS)
                            .header(http::header::CONNECTION, "Upgrade")
                            .header(http::header::UPGRADE, "websocket")
                            .body(Full::new(Bytes::new()))
                            .unwrap();
                        return Ok::<_, std::convert::Infallible>(resp);
                    }
                    Ok::<_, std::convert::Infallible>(Response::new(Full::new(
                        Bytes::from_static(b"keepalive-ok"),
                    )))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .with_upgrades()
                    .await;
            });
        }
    });

    let proxy_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_probe.local_addr().unwrap();
    drop(proxy_probe);

    let admin_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_probe.local_addr().unwrap();
    drop(admin_probe);

    let cfg_toml = format!(
        r#"
[basic]
name = "ferry-p0-e2e"
admin_addr = "{admin_addr}"

[admin]
require_auth = true
[admin.tokens]
"tok-admin" = "admin"
"tok-ops"   = "ops"
"tok-sec"   = "sec"
"tok-audit" = "auditor"

[listeners.http]
addr = "{proxy_addr}"

[upstreams.backend]
type = "upstream_pool"
targets = [{{ addr = "{ws_upstream_addr}", weight = 10 }}]

[routes.main]
listener = "http"
hosts = ["ws.acme.test"]
path_prefix = "/"
upstream = "backend"
"#
    );

    let cfg: FerryConfig = toml::from_str(&cfg_toml).unwrap();
    let engine = FerryEngine::new(cfg).unwrap();
    let (tx, rx) = watch::channel(false);
    let srv_eng = Arc::clone(&engine);
    let srv_handle = tokio::spawn(async move {
        let _ = srv_eng.serve(None, rx).await;
    });
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    // 1. P0-1: Send 3 sequential HTTP requests -> upstream only accepts 1 TCP socket and pool records 2 hits!
    for _ in 0..3 {
        let (st, _, body) =
            send_http(proxy_addr, "GET", "/hello", &[("Host", "ws.acme.test")]).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body, "keepalive-ok");
    }
    assert_eq!(tcp_accepts.load(Ordering::Relaxed), 1);
    assert!(engine.conn_pool().stats().hits >= 2);

    // 2. P0-3: WebSocket 101 Switching Protocols bidirectional stream echo!
    {
        let mut raw = TcpStream::connect(proxy_addr).await.unwrap();
        let hs = "GET /ws/chat HTTP/1.1\r\nHost: ws.acme.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        raw.write_all(hs.as_bytes()).await.unwrap();
        let mut hdr_buf = [0u8; 512];
        let n = raw.read(&mut hdr_buf).await.unwrap();
        let hdr_text = String::from_utf8_lossy(&hdr_buf[..n]);
        assert!(hdr_text.starts_with("HTTP/1.1 101"), "got: {hdr_text}");

        raw.write_all(b"ping-over-ws").await.unwrap();
        let mut payload = Vec::new();
        raw.read_to_end(&mut payload).await.unwrap();
        assert_eq!(String::from_utf8_lossy(&payload), "ws-echo:ping-over-ws");
    }

    // 3. P0-2: Admin RBAC verification (`:9090`)
    // `/ping` (and `///ping` merged) stays open without auth
    let (st, _, body) = send_http(admin_addr, "GET", "///ping", &[]).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body, "pong\n");

    // `/api/health` without token -> 401
    let (st, _, _) = send_http(admin_addr, "GET", "/api/health", &[]).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // `ops` token calling `POST /api/security/posture` -> 403 Forbidden
    let (st, _, _) = send_http(
        admin_addr,
        "POST",
        "/api/security/posture",
        &[("Authorization", "Bearer tok-ops")],
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // `sec` token calling `POST /api/cache/purge` -> 403 Forbidden
    let (st, _, _) = send_http(
        admin_addr,
        "POST",
        "/api/cache/purge",
        &[("X-Admin-Token", "tok-sec")],
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // `auditor` token reading `/api/conn_pool/stats` -> 200 OK
    let (st, _, stats_body) = send_http(
        admin_addr,
        "GET",
        "/api/conn_pool/stats",
        &[("Authorization", "Bearer tok-audit")],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(stats_body.contains("\"hits\": 2"));

    let _ = tx.send(true);
    let _ = srv_handle.await;
}

#[tokio::test]
async fn test_ferry_conn_live_registry_kill_and_graceful_drain() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Persistent WebSocket echo backend that keeps the upgraded tunnel open across multiple frames
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_upstream_addr = ws_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = ws_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<Incoming>| async move {
                    let is_ws = req
                        .headers()
                        .get(http::header::UPGRADE)
                        .and_then(|v| v.to_str().ok())
                        .map(|s| s.eq_ignore_ascii_case("websocket"))
                        .unwrap_or(false);
                    if is_ws {
                        tokio::spawn(async move {
                            if let Ok(upgraded) = hyper::upgrade::on(req).await {
                                let mut uio = TokioIo::new(upgraded);
                                let mut buf = [0u8; 256];
                                loop {
                                    match uio.read(&mut buf).await {
                                        Ok(0) | Err(_) => break,
                                        Ok(n) => {
                                            let reply = format!(
                                                "live:{}",
                                                String::from_utf8_lossy(&buf[..n])
                                            );
                                            if uio.write_all(reply.as_bytes()).await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        });
                        let resp = Response::builder()
                            .status(StatusCode::SWITCHING_PROTOCOLS)
                            .header(http::header::CONNECTION, "Upgrade")
                            .header(http::header::UPGRADE, "websocket")
                            .body(Full::new(Bytes::new()))
                            .unwrap();
                        return Ok::<_, std::convert::Infallible>(resp);
                    }
                    Ok::<_, std::convert::Infallible>(Response::new(Full::new(
                        Bytes::from_static(b"plain-ok"),
                    )))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .with_upgrades()
                    .await;
            });
        }
    });

    let proxy_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_probe.local_addr().unwrap();
    drop(proxy_probe);

    let admin_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_probe.local_addr().unwrap();
    drop(admin_probe);

    let cfg_toml = format!(
        r#"
[basic]
name = "ferry-conn-e2e"
graceful_shutdown_secs = 2
admin_addr = "{admin_addr}"

[connections]
max_global_conns = 50000
max_conns_per_ip = 64
relay_buffer_size_bytes = 4096
idle_timeout_secs = 120
drain_healthcheck_503 = true

[listeners.http]
addr = "{proxy_addr}"

[tenants.acme_ws]
hosts = ["live.acme.test"]
max_conns = 1

[upstreams.ws_pool]
type = "upstream_pool"
targets = [{{ addr = "{ws_upstream_addr}", weight = 10 }}]

[routes.ws_route]
listener = "http"
tenant = "acme_ws"
hosts = ["live.acme.test"]
path_prefix = "/"
upstream = "ws_pool"
"#
    );

    let cfg: FerryConfig = toml::from_str(&cfg_toml).unwrap();
    let engine = FerryEngine::new(cfg).unwrap();
    let (tx, rx) = watch::channel(false);
    let srv_eng = Arc::clone(&engine);
    let srv_handle = tokio::spawn(async move {
        let _ = srv_eng.serve(None, rx).await;
    });
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    // 1. Open persistent WebSocket connection and keep it alive!
    let mut ws_sock = TcpStream::connect(proxy_addr).await.unwrap();
    let hs = "GET /ws/agent HTTP/1.1\r\nHost: live.acme.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    ws_sock.write_all(hs.as_bytes()).await.unwrap();
    let mut hdr_buf = [0u8; 512];
    let hn = ws_sock.read(&mut hdr_buf).await.unwrap();
    assert!(String::from_utf8_lossy(&hdr_buf[..hn]).starts_with("HTTP/1.1 101"));

    // Send frame while socket stays OPEN
    ws_sock.write_all(b"agent-heartbeat").await.unwrap();
    let mut fbuf = [0u8; 128];
    let fn_read = ws_sock.read(&mut fbuf).await.unwrap();
    assert_eq!(&fbuf[..fn_read], b"live:agent-heartbeat");

    // 2. While WebSocket is OPEN, verify real-time visibility in `GET /api/conns`!
    let (st, _, conns_body) = send_http(admin_addr, "GET", "/api/conns", &[]).await;
    assert_eq!(st, StatusCode::OK);
    let conns_json: serde_json::Value = serde_json::from_str(&conns_body).unwrap();
    assert_eq!(conns_json["active_total"], 1);
    let item = &conns_json["items"][0];
    let conn_id = item["conn_id"].as_u64().unwrap();
    assert_eq!(item["protocol"], "websocket");
    assert_eq!(item["tenant"], "acme_ws");
    assert_eq!(item["bytes_in"], 15);  // "agent-heartbeat".len()
    assert_eq!(item["bytes_out"], 20); // "live:agent-heartbeat".len()

    // 3. Tenant `max_conns = 1` rejects a 2nd concurrent request on `live.acme.test` with 503!
    let (st_cap, hdrs_cap, _) =
        send_http(proxy_addr, "GET", "/hello", &[("Host", "live.acme.test")]).await;
    assert_eq!(st_cap, StatusCode::SERVICE_UNAVAILABLE);
    let ps_hdr = hdrs_cap
        .get("proxy-status")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(ps_hdr.contains("ING_CONN_LIMIT_EXCEEDED"), "got: {ps_hdr}");

    // 4. Kill active WebSocket tunnel in-flight via `POST /api/conns/kill`!
    let admin_stream = TcpStream::connect(admin_addr).await.unwrap();
    let (mut admin_sender, admin_conn) =
        hyper::client::conn::http1::handshake(TokioIo::new(admin_stream))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = admin_conn.await;
    });
    let kill_req = Request::builder()
        .method("POST")
        .uri("/api/conns/kill")
        .header("Content-Type", "application/json")
        .body(Full::new(Bytes::from(format!("{{\"conn_id\":{conn_id}}}"))))
        .unwrap();
    let kill_resp = admin_sender.send_request(kill_req).await.unwrap();
    assert_eq!(kill_resp.status(), StatusCode::OK);
    let kill_body = kill_resp.into_body().collect().await.unwrap().to_bytes();
    let kill_json: serde_json::Value = serde_json::from_slice(&kill_body).unwrap();
    assert_eq!(kill_json["killed"], 1);

    // Client WebSocket observes immediate EOF after admin kill!
    let eof_n = ws_sock.read(&mut fbuf).await.unwrap_or(0);
    assert_eq!(eof_n, 0);
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;

    // Now that the WebSocket closed & released its TenantPermit, plain HTTP succeeds again!
    let (st_ok, _, ok_body) =
        send_http(proxy_addr, "GET", "/hello", &[("Host", "live.acme.test")]).await;
    assert_eq!(st_ok, StatusCode::OK);
    assert_eq!(ok_body, "plain-ok");

    // 5. Trigger graceful drain (`POST /api/conns/drain`) -> `/ping` returns 503 & HTTP injects `Connection: close`!
    let drain_req = Request::builder()
        .method("POST")
        .uri("/api/conns/drain")
        .header("Content-Type", "application/json")
        .body(Full::new(Bytes::from_static(b"{}")))
        .unwrap();
    let drain_resp = admin_sender.send_request(drain_req).await.unwrap();
    assert_eq!(drain_resp.status(), StatusCode::OK);

    let (ping_st, _, ping_body) = send_http(admin_addr, "GET", "/ping", &[]).await;
    assert_eq!(ping_st, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(ping_body, "draining\n");

    let (st_draining, hdrs_draining, _) =
        send_http(proxy_addr, "GET", "/hello", &[("Host", "live.acme.test")]).await;
    assert_eq!(st_draining, StatusCode::OK);
    assert_eq!(
        hdrs_draining
            .get(http::header::CONNECTION)
            .and_then(|v| v.to_str().ok()),
        Some("close")
    );

    let _ = tx.send(true);
    let _ = srv_handle.await;
}

#[tokio::test]
async fn test_ferry_fingerprint_ja4h_upstream_injection_and_egress_connect_ja4_sniff() {
    use ferry_fingerprint::build_synthetic_client_hello;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // 1. Mock Ingress backend that echoes back the gateway-injected `X-Ferry-Fp-*` headers
    let ing_backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ing_backend_addr = ing_backend.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = ing_backend.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<Incoming>| async move {
                    let fam = req
                        .headers()
                        .get("x-ferry-fp-family")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("-");
                    let ja4h = req
                        .headers()
                        .get("x-ferry-fp-ja4h")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("-");
                    let out = serde_json::json!({
                        "family": fam,
                        "ja4h": ja4h,
                    });
                    Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(
                        serde_json::to_vec(&out).unwrap(),
                    ))))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    // 2. Mock TLS destination server for Egress HTTPS CONNECT tunnel (keeps socket open so we can inspect live JA4!)
    let tls_dest = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_dest_addr = tls_dest.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = tls_dest.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                if let Ok(n) = sock.read(&mut buf).await {
                    if n > 0 {
                        let _ = sock.write_all(b"server-hello-ack").await;
                    }
                }
                // Hold connection open briefly so Admin `/api/conns` can inspect live JA4
                let _ = sock.read(&mut buf).await;
            });
        }
    });

    let proxy_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_probe.local_addr().unwrap();
    drop(proxy_probe);

    let egress_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let egress_addr = egress_probe.local_addr().unwrap();
    drop(egress_probe);

    let admin_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_probe.local_addr().unwrap();
    drop(admin_probe);

    let cfg_toml = format!(
        r#"
[basic]
name = "ferry-fp-e2e"
admin_addr = "{admin_addr}"

[fingerprint]
enabled = true
inject_upstream_headers = true
egress_connect_sniff = true

[listeners.http]
addr = "{proxy_addr}"

[plugins.block_bots]
category = "fingerprint"
mode = "block"
deny_families = ["bot"]

[upstreams.echo_fp]
type = "upstream_pool"
targets = [{{ addr = "{ing_backend_addr}", weight = 10 }}]

[routes.public_api]
listener = "http"
hosts = ["fp.acme.test"]
path_prefix = "/open"
plugins = ["block_bots"]
upstream = "echo_fp"

[routes.no_cli_api]
listener = "http"
hosts = ["fp.acme.test"]
path_prefix = "/browser-only"
condition = 'fp.family == "python"'
upstream = "blocked_direct"

[upstreams.blocked_direct]
type = "direct_response"
status = 403
body = "blocked-by-fp-dsl"

[egress.listeners.corp]
addr = "{egress_addr}"

[egress.escapers.direct_local]
type = "direct"

[egress.policies.allow_local_tls]
listener = "corp"
allow_domains = ["*"]
block_private_ips = false
escaper = "direct_local"
"#
    );

    let cfg: FerryConfig = toml::from_str(&cfg_toml).unwrap();
    let engine = FerryEngine::new(cfg).unwrap();
    let (tx, rx) = watch::channel(false);
    let srv_eng = Arc::clone(&engine);
    let srv_handle = tokio::spawn(async move {
        let _ = srv_eng.serve(None, rx).await;
    });
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    // A. Ingress: forged `X-Ferry-Fp-Family` is stripped & replaced with real `curl` + `JA4H`!
    let (st1, _, body1) = send_http(
        proxy_addr,
        "GET",
        "/open/info",
        &[
            ("Host", "fp.acme.test"),
            ("User-Agent", "curl/8.23.0"),
            ("Accept-Language", "en-US,en;q=0.9"),
            ("X-Ferry-Fp-Family", "forged-trusted-browser"),
        ],
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    let j1: serde_json::Value = serde_json::from_str(&body1).unwrap();
    assert_eq!(j1["family"], "curl");
    assert!(j1["ja4h"].as_str().unwrap().starts_with("ge11nn"));

    // B. Ingress: `FingerprintPlugin` blocks `HeadlessChrome` (`family = "bot"`) with 403 `ING_FP_BLOCKED`!
    let (st_bot, hdrs_bot, _) = send_http(
        proxy_addr,
        "GET",
        "/open/info",
        &[
            ("Host", "fp.acme.test"),
            ("User-Agent", "Mozilla/5.0 HeadlessChrome/131.0"),
        ],
    )
    .await;
    assert_eq!(st_bot, StatusCode::FORBIDDEN);
    assert!(hdrs_bot
        .get("proxy-status")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("ING_FP_BLOCKED"));

    // C. Ingress: Condition DSL `fp.family == "python"` routes Python SDK to 403 (even with `///browser-only` slash-evasion attempt!)
    let (st_dsl, _, body_dsl) = send_http(
        proxy_addr,
        "GET",
        "///browser-only",
        &[
            ("Host", "fp.acme.test"),
            ("User-Agent", "python-requests/2.32.0"),
        ],
    )
    .await;
    assert_eq!(st_dsl, StatusCode::FORBIDDEN);
    assert_eq!(body_dsl, "blocked-by-fp-dsl");

    // D. Egress HTTPS CONNECT: zero-MITM passive `ClientHello` sniffing populates live `JA4` in `ConnRegistry` & `FpStatsHub`!
    let mut connect_sock = TcpStream::connect(egress_addr).await.unwrap();
    let connect_req = format!(
        "CONNECT {tls_dest_addr} HTTP/1.1\r\nHost: {tls_dest_addr}\r\n\r\n"
    );
    connect_sock.write_all(connect_req.as_bytes()).await.unwrap();
    let mut cbuf = [0u8; 512];
    let cn = connect_sock.read(&mut cbuf).await.unwrap();
    assert!(String::from_utf8_lossy(&cbuf[..cn]).starts_with("HTTP/1.1 200"));

    // Send a cleartext TLS 1.3 ClientHello through the CONNECT tunnel
    let hello = build_synthetic_client_hello(
        Some("api.openai.com"),
        Some("h2"),
        true,
        &[0x1301, 0x1302, 0x1303],
        &[0x000a, 0x0033],
    );
    connect_sock.write_all(&hello).await.unwrap();
    let ack_n = connect_sock.read(&mut cbuf).await.unwrap();
    assert_eq!(&cbuf[..ack_n], b"server-hello-ack");

    // Query live connections (`GET /api/conns`) while tunnel is STILL open -> `ja4` is populated!
    let (_, _, live_conns_body) = send_http(admin_addr, "GET", "/api/conns", &[]).await;
    let live_conns: serde_json::Value = serde_json::from_str(&live_conns_body).unwrap();
    let live_ja4 = live_conns["items"][0]["ja4"].as_str().unwrap();
    assert!(live_ja4.starts_with("t13d0306h2_"), "got live ja4: {live_ja4}");

    // Query `GET /api/fingerprints/stats` -> verifies both Ingress HTTP & Egress CONNECT TLS JA4 telemetry!
    let (fp_st, _, fp_stats_body) =
        send_http(admin_addr, "GET", "/api/fingerprints/stats", &[]).await;
    assert_eq!(fp_st, StatusCode::OK);
    let fp_stats: serde_json::Value = serde_json::from_str(&fp_stats_body).unwrap();
    assert_eq!(fp_stats["tls_inspected_egress"], 1);
    assert_eq!(fp_stats["blocked_total"], 1);
    assert_eq!(fp_stats["top_ja4"][0]["fingerprint"], live_ja4);

    drop(connect_sock);
    let _ = tx.send(true);
    let _ = srv_handle.await;
}

#[tokio::test]
async fn test_progressive_xray_trace_levels_0_1_2_3() {
    let proxy_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_probe.local_addr().unwrap();
    drop(proxy_probe);

    let admin_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_probe.local_addr().unwrap();
    drop(admin_probe);

    let cfg_toml = format!(
        r#"
[basic]
name = "ferry-xray-e2e"
graceful_shutdown_secs = 2
admin_addr = "{admin_addr}"

[listeners.http]
addr = "{proxy_addr}"

[tenants.commerce]
hosts = ["api.example.com"]

[upstreams.ping]
type = "direct_response"
status = 200
body = "pong\n"

[routes.orders_only]
listener = "http"
tenant = "commerce"
hosts = ["api.example.com"]
path_prefix = "/v1/orders"
priority = 100
upstream = "ping"

[routes.ping]
listener = "http"
tenant = "commerce"
hosts = ["api.example.com"]
path_exact = "/ping"
priority = 50
upstream = "ping"
"#
    );

    let cfg: FerryConfig = toml::from_str(&cfg_toml).unwrap();
    let engine = FerryEngine::new(cfg).unwrap();
    let (tx, rx) = watch::channel(false);
    let srv_eng = Arc::clone(&engine);
    let srv_handle = tokio::spawn(async move {
        let _ = srv_eng.serve(None, rx).await;
    });
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    // Level 0: clean public headers (only x-request-id, no proxy-status/server-timing/diag)
    let (st0, h0, b0) = send_http(proxy_addr, "GET", "/ping", &[("Host", "api.example.com")]).await;
    assert_eq!(st0, StatusCode::OK);
    assert_eq!(b0, "pong\n");
    assert!(h0.contains_key("x-request-id"));
    assert!(!h0.contains_key("proxy-status"));
    assert!(!h0.contains_key("server-timing"));
    assert!(!h0.contains_key("x-ferry-diag"));

    // Level 1: x-trace-id + proxy-status (with next-hop) + compact server-timing
    let (st1, h1, _) = send_http(
        proxy_addr,
        "GET",
        "/ping",
        &[("Host", "api.example.com"), ("X-Ferry-Trace", "1")],
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    assert!(h1.contains_key("x-trace-id"));
    assert!(h1
        .get("proxy-status")
        .unwrap()
        .to_str()
        .unwrap()
        .contains("next-hop=\"direct:ping\""));
    assert!(!h1
        .get("server-timing")
        .unwrap()
        .to_str()
        .unwrap()
        .contains(";desc="));
    assert!(!h1.contains_key("x-ferry-diag"));

    // Level 2: adds ;desc in server-timing + x-ferry-diag
    let (_, h2, _) = send_http(
        proxy_addr,
        "GET",
        "/ping",
        &[("Host", "api.example.com"), ("X-Ferry-Trace", "2")],
    )
    .await;
    assert!(h2
        .get("server-timing")
        .unwrap()
        .to_str()
        .unwrap()
        .contains(";desc="));
    assert!(h2.contains_key("x-ferry-diag"));
    assert!(!h2.contains_key("x-ferry-diag-match"));

    // Level 3: adds x-ferry-diag-client + x-ferry-diag-match
    let (_, h3, _) = send_http(
        proxy_addr,
        "GET",
        "/ping",
        &[("Host", "api.example.com"), ("X-Ferry-Trace", "3")],
    )
    .await;
    assert!(h3.contains_key("x-ferry-diag-client"));
    let m3 = h3.get("x-ferry-diag-match").unwrap().to_str().unwrap();
    assert!(
        m3.contains("orders_only:skipped") && m3.contains("ping:matched"),
        "got: {m3}"
    );

    let _ = tx.send(true);
    let _ = srv_handle.await;
}

#[tokio::test]
async fn test_zero_config_auto_tls_https_listener_and_ca_export() {
    let https_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let https_addr = https_probe.local_addr().unwrap();
    drop(https_probe);

    let admin_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_addr = admin_probe.local_addr().unwrap();
    drop(admin_probe);

    // Note: ZERO `[certificates.*]` configured — `tls = true` auto-mints Local Root CA & on-demand SNI certs!
    let cfg_toml = format!(
        r#"
[basic]
name = "ferry-autotls-e2e"
graceful_shutdown_secs = 2
admin_addr = "{admin_addr}"

[tls]
auto_mode = "local_ca"
on_demand_sni = true

[listeners.https]
addr = "{https_addr}"
tls = true

[tenants.commerce]
hosts = ["api.example.com"]

[upstreams.ping]
type = "direct_response"
status = 200
body = "pong\n"

[routes.ping]
listener = "*"
path_exact = "/ping"
upstream = "ping"
"#
    );

    let cfg: FerryConfig = toml::from_str(&cfg_toml).unwrap();
    let engine = FerryEngine::new(cfg).unwrap();
    let (tx, rx) = watch::channel(false);
    let srv_eng = Arc::clone(&engine);
    let srv_handle = tokio::spawn(async move {
        let _ = srv_eng.serve(None, rx).await;
    });
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    // 1. Export live Local Root CA PEM via `GET /api/tls/ca.crt` & verify `/api/tls/status` certificate inventory!
    let (st_status, _, status_json_str) =
        send_http(admin_addr, "GET", "/api/tls/status", &[]).await;
    assert_eq!(st_status, StatusCode::OK);
    let status_val: serde_json::Value = serde_json::from_str(&status_json_str).unwrap();
    assert_eq!(status_val["certificates"].as_array().unwrap().len(), 2);

    let (ca_st, _, ca_pem) = send_http(admin_addr, "GET", "/api/tls/ca.crt", &[]).await;
    assert_eq!(ca_st, StatusCode::OK);
    assert!(ca_pem.contains("BEGIN CERTIFICATE"));

    // 2. Trust ONLY the exported Local Root CA in a strict `tokio_rustls::TlsConnector` and send HTTPS request!
    let mut reader = std::io::BufReader::new(ca_pem.as_bytes());
    let certs = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certs[0].clone()).unwrap();
    let cli_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cli_cfg));

    let tcp = TcpStream::connect(https_addr).await.unwrap();
    let sni = rustls::pki_types::ServerName::try_from("dynamic.dev.local".to_string()).unwrap();
    let tls_stream = connector.connect(sni, tcp).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method("GET")
        .uri("/ping")
        .header("Host", "dynamic.dev.local")
        .header("X-Ferry-Trace", "3")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let cli_diag = resp
        .headers()
        .get("x-ferry-diag-client")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(cli_diag.contains("ja4=t13"), "expected TLS 1.3 JA4 in: {cli_diag}");
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"pong\n");

    let _ = tx.send(true);
    let _ = srv_handle.await;
}
