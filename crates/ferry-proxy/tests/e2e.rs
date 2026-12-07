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
