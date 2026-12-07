use crate::admin::handle_admin_request;
use crate::snapshot::{CompiledRoute, CompiledSnapshot};
use arc_swap::ArcSwap;
use bytes::Bytes;
use ferry_config::{FerryConfig, FileConfigStore};
use ferry_core::{
    BufferingMode, ClientInfo, IpSource, MetricsStore, PluginAction, ProxyError, RequestContext,
    SimpleResponse,
};
use ferry_escaper::{Escaper, UpstreamPool};
use ferry_transport::{parse_proxy_protocol_v1, resolve_client_ip};
use http::{header, HeaderName, HeaderValue, Request, Response, StatusCode, Uri, Version};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use rand::Rng;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;

type ProxyBody = BoxBody<Bytes, hyper::Error>;

pub struct FerryEngine {
    snapshot: ArcSwap<CompiledSnapshot>,
    metrics: Arc<MetricsStore>,
    hc_handles: parking_lot::Mutex<Vec<JoinHandle<()>>>,
    mirror_in_flight: Arc<AtomicUsize>,
}

impl FerryEngine {
    pub fn new(cfg: FerryConfig) -> Result<Arc<Self>, ProxyError> {
        let compiled = Arc::new(CompiledSnapshot::compile(cfg)?);
        let engine = Arc::new(Self {
            snapshot: ArcSwap::from(Arc::clone(&compiled)),
            metrics: Arc::new(MetricsStore::new()),
            hc_handles: parking_lot::Mutex::new(Vec::new()),
            mirror_in_flight: Arc::new(AtomicUsize::new(0)),
        });
        engine.restart_health_checkers(&compiled);
        Ok(engine)
    }

    pub fn snapshot(&self) -> Arc<CompiledSnapshot> {
        self.snapshot.load_full()
    }

    pub fn metrics(&self) -> &Arc<MetricsStore> {
        &self.metrics
    }

    /// Atomic zero-downtime hot reload: builds & validates full snapshot before swapping ArcSwap.
    pub fn reload_config(&self, new_cfg: FerryConfig) -> Result<(), ProxyError> {
        let compiled = Arc::new(CompiledSnapshot::compile(new_cfg)?);
        self.snapshot.store(Arc::clone(&compiled));
        self.restart_health_checkers(&compiled);
        self.metrics.inc_reloads();
        tracing::info!(
            routes = compiled.config.routes.len(),
            escapers = compiled.config.escapers.len(),
            "atomic hot reload succeeded"
        );
        Ok(())
    }

    fn restart_health_checkers(&self, snap: &CompiledSnapshot) {
        let mut guard = self.hc_handles.lock();
        for h in guard.drain(..) {
            h.abort();
        }
        for esc in snap.escapers.values() {
            if let Escaper::UpstreamPool(pool) = esc {
                if let Some(h) = pool.spawn_health_checker() {
                    guard.push(h);
                }
            }
        }
    }

    pub async fn handle_http_request(
        self: Arc<Self>,
        listener_name: String,
        mut client: ClientInfo,
        is_tls: bool,
        req: Request<Incoming>,
    ) -> Result<Response<ProxyBody>, std::convert::Infallible> {
        let snap = self.snapshot();
        let method = req.method().to_string();
        let proto = match req.version() {
            Version::HTTP_10 => "HTTP/1.0",
            Version::HTTP_11 => "HTTP/1.1",
            Version::HTTP_2 => "HTTP/2",
            Version::HTTP_3 => "HTTP/3",
            _ => "HTTP/1.1",
        };
        let scheme = if is_tls { "https" } else { "http" };
        let host = req
            .headers()
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .or_else(|| req.uri().authority().map(|a| a.as_str()))
            .unwrap_or("")
            .to_string();
        let path = req.uri().path().to_string();
        let query = req.uri().query().map(ToOwned::to_owned);
        let headers = req.headers().clone();

        // Stage 1: Tenant resolution + tenant-isolated Real IP extraction
        let tenant = snap.resolve_tenant(&host, &client.local_addr.ip().to_string());
        if client.ip_source == IpSource::Direct {
            let (real_ip, ip_src) = resolve_client_ip(
                client.remote_addr.ip(),
                &headers,
                &tenant.trusted_proxies,
                tenant.trusted_ip_header.as_deref(),
            );
            client.real_ip = real_ip;
            client.ip_source = ip_src;
        }

        let mut ctx = RequestContext::new(
            &listener_name,
            client,
            method,
            scheme,
            proto,
            host,
            path,
            query,
            headers,
        );
        ctx.tenant_id = tenant.id.clone();

        // Stage 2 & 3: Route & Condition DSL matching
        let Some(route) = snap.match_route(&listener_name, &ctx) else {
            let err = ProxyError::NoRoute {
                host: ctx.host.clone(),
                path: ctx.path.clone(),
            };
            let resp = simple_to_hyper(SimpleResponse::new(err.status_code(), err.to_string()));
            self.metrics.record_request(
                &ctx.request_id,
                &ctx.tenant_id,
                "-",
                &ctx.client.real_ip.to_string(),
                &ctx.method,
                &ctx.host,
                &ctx.path,
                404,
                ctx.elapsed_ms(),
                ctx.bytes_in,
                0,
                None,
            );
            return Ok(resp);
        };

        ctx.route_name = Some(route.name.clone());
        ctx.escaper_name = Some(route.escaper_name.clone());
        ctx.buffering = route.buffering;

        // Hook 2: on_request_filter (ordered plugin chain)
        for plugin in &route.plugins {
            if !plugin.matches(&ctx) {
                continue;
            }
            match plugin.on_request_filter(&mut ctx).await {
                Ok(PluginAction::Continue) => {}
                Ok(PluginAction::ShortCircuit(mut sresp)) => {
                    ctx.short_circuit_plugin = Some(plugin.name().to_string());
                    ctx.response_status = Some(sresp.status);
                    ctx.response_headers = sresp.headers.clone();
                    // Allow response plugins to decorate headers if needed
                    for rp in &route.plugins {
                        if rp.matches(&ctx) {
                            let _ = rp.on_response_filter(&mut ctx).await;
                        }
                    }
                    sresp.headers = ctx.response_headers.clone();
                    ctx.bytes_out = sresp.body.len() as u64;
                    let blocked = if sresp.status.as_u16() >= 400 {
                        Some(ctx.audit_verdict.as_str())
                    } else {
                        None
                    };
                    self.finish_logging(&route, &ctx, blocked).await;
                    return Ok(simple_to_hyper(sresp));
                }
                Err(err) => {
                    let resp = self.handle_error(&route, &mut ctx, err).await;
                    return Ok(resp);
                }
            }
        }

        // Hook 5: on_upstream_request
        for plugin in &route.plugins {
            if !plugin.matches(&ctx) {
                continue;
            }
            if let Ok(PluginAction::ShortCircuit(sresp)) = plugin.on_upstream_request(&mut ctx).await {
                ctx.response_status = Some(sresp.status);
                ctx.bytes_out = sresp.body.len() as u64;
                self.finish_logging(&route, &ctx, Some(plugin.name())).await;
                return Ok(simple_to_hyper(sresp));
            }
        }

        // Execute Escaper
        let final_resp = match &route.escaper {
            Escaper::DirectResponse {
                status,
                body,
                content_type,
            } => {
                let mut sresp = Escaper::direct_response_value(*status, body.clone(), content_type);
                ctx.response_status = Some(sresp.status);
                ctx.response_headers = sresp.headers.clone();
                for rp in &route.plugins {
                    if rp.matches(&ctx) {
                        let _ = rp.on_response_filter(&mut ctx).await;
                    }
                }
                sresp.headers = ctx.response_headers.clone();
                ctx.bytes_out = sresp.body.len() as u64;
                self.finish_logging(&route, &ctx, None).await;
                simple_to_hyper(sresp)
            }
            Escaper::StaticFs(fs) => {
                let mut sresp = fs.serve(&ctx).await;
                ctx.response_status = Some(sresp.status);
                ctx.response_headers = sresp.headers.clone();
                for rp in &route.plugins {
                    if rp.matches(&ctx) {
                        let _ = rp.on_response_filter(&mut ctx).await;
                    }
                }
                sresp.headers = ctx.response_headers.clone();
                ctx.bytes_out = sresp.body.len() as u64;
                self.finish_logging(&route, &ctx, None).await;
                simple_to_hyper(sresp)
            }
            Escaper::UpstreamPool(pool) => {
                // Collect body for buffered / retryable / mirrored requests
                let req_body_bytes = match req.into_body().collect().await {
                    Ok(c) => c.to_bytes(),
                    Err(e) => {
                        let err = ProxyError::BadRequest(format!("read request body failed: {e}"));
                        return Ok(self.handle_error(&route, &mut ctx, err).await);
                    }
                };
                ctx.bytes_in = req_body_bytes.len() as u64;

                // Optional async fire-and-forget Traffic Mirror (zero backpressure)
                if let Some((mcfg, Escaper::UpstreamPool(mirror_pool))) = &route.mirror {
                    let should_sample = mcfg.sample_rate >= 1.0
                        || rand::thread_rng().gen::<f64>() < mcfg.sample_rate;
                    if should_sample {
                        let current = self.mirror_in_flight.load(Ordering::Relaxed);
                        if current < mcfg.max_in_flight {
                            self.mirror_in_flight.fetch_add(1, Ordering::Relaxed);
                            self.metrics.inc_mirrored();
                            let counter = Arc::clone(&self.mirror_in_flight);
                            let mpool = Arc::clone(mirror_pool);
                            let mctx = ctx.clone();
                            let mbody = req_body_bytes.clone();
                            let mtimeouts = snap.timeouts.clone();
                            tokio::spawn(async move {
                                let _ = forward_once(&mpool, &mctx, mbody, &mtimeouts, &[]).await;
                                counter.fetch_sub(1, Ordering::Relaxed);
                            });
                        } else {
                            self.metrics.inc_mirror_dropped();
                        }
                    }
                }

                // Forward with safe retry + Retry Budget + two-tier SubCluster/BLACKHOLE
                let mut tried_addrs = Vec::new();
                let mut attempt = 0u32;
                loop {
                    attempt += 1;
                    match forward_once(pool, &ctx, req_body_bytes.clone(), &snap.timeouts, &tried_addrs).await {
                        Ok((mut resp, peer_addr, subcluster, ttfb_ms)) => {
                            let status_u16 = resp.status().as_u16();
                            if pool.should_retry_status(status_u16)
                                && pool.can_retry(&ctx.method, attempt)
                            {
                                tried_addrs.push(peer_addr);
                                ctx.retries += 1;
                                continue;
                            }

                            ctx.upstream_addr = Some(peer_addr);
                            ctx.upstream_subcluster = Some(subcluster);
                            ctx.upstream_ttfb_ms = Some(ttfb_ms);
                            ctx.response_status = Some(resp.status());
                            ctx.response_headers = resp.headers().clone();

                            for rp in &route.plugins {
                                if rp.matches(&ctx) {
                                    let _ = rp.on_response_filter(&mut ctx).await;
                                }
                            }
                            *resp.headers_mut() = ctx.response_headers.clone();

                            // Streaming (SSE/LLM) passes body frames directly; Buffered collects body
                            let out_resp = match ctx.buffering {
                                BufferingMode::Streaming => {
                                    self.finish_logging(&route, &ctx, None).await;
                                    resp.map(|b| b.boxed())
                                }
                                BufferingMode::Buffered => {
                                    let (parts, body) = resp.into_parts();
                                    let bytes = match body.collect().await {
                                        Ok(c) => c.to_bytes(),
                                        Err(e) => {
                                            let err = ProxyError::UpstreamProtocol {
                                                target: ctx
                                                    .upstream_addr
                                                    .clone()
                                                    .unwrap_or_default(),
                                                detail: e.to_string(),
                                            };
                                            return Ok(self.handle_error(&route, &mut ctx, err).await);
                                        }
                                    };
                                    ctx.bytes_out = bytes.len() as u64;
                                    self.finish_logging(&route, &ctx, None).await;
                                    let mut rebuilt =
                                        Response::from_parts(parts, full_body(bytes));
                                    rebuilt.headers_mut().remove(header::TRANSFER_ENCODING);
                                    rebuilt
                                }
                            };
                            break out_resp;
                        }
                        Err((err, failed_addr)) => {
                            if matches!(err, ProxyError::Blackhole(_)) {
                                self.metrics.inc_blackholed();
                                ctx.audit_verdict = "SHED_BLACKHOLE".into();
                                break self.handle_error(&route, &mut ctx, err).await;
                            }
                            if let Some(addr) = failed_addr {
                                tried_addrs.push(addr);
                            }
                            if err.is_retryable() && pool.can_retry(&ctx.method, attempt) {
                                ctx.retries += 1;
                                continue;
                            }
                            break self.handle_error(&route, &mut ctx, err).await;
                        }
                    }
                }
            }
        };

        Ok(final_resp)
    }

    async fn handle_error(
        &self,
        route: &CompiledRoute,
        ctx: &mut RequestContext,
        err: ProxyError,
    ) -> Response<ProxyBody> {
        // 1. Plugin on_error hooks
        for p in &route.plugins {
            if let Some(sresp) = p.on_error(ctx, &err).await {
                ctx.response_status = Some(sresp.status);
                ctx.bytes_out = sresp.body.len() as u64;
                self.finish_logging(route, ctx, Some(&err.to_string())).await;
                return simple_to_hyper(sresp);
            }
        }
        // 2. Route custom fallback (Nginx error_page / BFE degradation)
        let sresp = if let Some(fb) = &route.fallback {
            let status = StatusCode::from_u16(fb.status).unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
            let mut r = SimpleResponse::new(status, fb.body.clone());
            if let Some(ct) = &fb.content_type {
                if let Ok(v) = HeaderValue::from_str(ct) {
                    r.headers.insert(header::CONTENT_TYPE, v);
                }
            }
            r
        } else {
            SimpleResponse::new(err.status_code(), err.to_string())
        };
        ctx.response_status = Some(sresp.status);
        ctx.bytes_out = sresp.body.len() as u64;
        self.finish_logging(route, ctx, Some(&err.to_string())).await;
        simple_to_hyper(sresp)
    }

    async fn finish_logging(
        &self,
        route: &CompiledRoute,
        ctx: &RequestContext,
        blocked_reason: Option<&str>,
    ) {
        let status = ctx.response_status.map(|s| s.as_u16()).unwrap_or(500);
        self.metrics.record_request(
            &ctx.request_id,
            &ctx.tenant_id,
            &route.name,
            &ctx.client.real_ip.to_string(),
            &ctx.method,
            &ctx.host,
            &ctx.path,
            status,
            ctx.elapsed_ms(),
            ctx.bytes_in,
            ctx.bytes_out,
            blocked_reason,
        );
        for p in &route.plugins {
            if p.matches(ctx) {
                p.on_logging(ctx).await;
            }
        }
    }

    /// Run all listeners, optional embedded admin UI, and config file hot-reload watcher
    pub async fn serve(
        self: Arc<Self>,
        store: Option<FileConfigStore>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<(), ProxyError> {
        let snap = self.snapshot();
        let mut tasks: Vec<JoinHandle<()>> = Vec::new();

        // Start proxy listeners
        for (lname, lcfg) in snap.config.listeners.clone() {
            let addr: SocketAddr = lcfg
                .addr
                .parse()
                .map_err(|e| ProxyError::Config(format!("invalid listener addr: {e}")))?;
            let tcp = TcpListener::bind(addr).await.map_err(|e| {
                ProxyError::Internal(format!("failed binding listener '{lname}' on {addr}: {e}"))
            })?;
            tracing::info!(listener = %lname, addr = %addr, tls = lcfg.tls, "listener started");

            let engine = Arc::clone(&self);
            let mut rx = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = rx.changed() => {
                            if *rx.borrow() { break; }
                        }
                        accept_res = tcp.accept() => {
                            let Ok((mut stream, peer_addr)) = accept_res else { continue; };
                            let local_addr = stream.local_addr().unwrap_or(addr);
                            let eng = Arc::clone(&engine);
                            let name = lname.clone();
                            let use_tls = lcfg.tls;
                            let use_pp = lcfg.proxy_protocol;

                            tokio::spawn(async move {
                                eng.metrics().inc_conn();
                                let mut client = ClientInfo::direct(peer_addr, local_addr);

                                if use_pp {
                                    if let Some(pp_src) = parse_proxy_protocol_v1(&mut stream).await {
                                        client.real_ip = pp_src.ip();
                                        client.ip_source = IpSource::ProxyProtocol;
                                    }
                                }

                                let builder = AutoServerBuilder::new(TokioExecutor::new());
                                if use_tls {
                                    let acceptor = eng.snapshot().tls_acceptors.get(&name).cloned();
                                    if let Some(acc) = acceptor {
                                        let hs_timeout = Duration::from_secs(eng.snapshot().timeouts.tls_handshake_secs);
                                        if let Ok(Ok(tls_stream)) = tokio::time::timeout(hs_timeout, acc.accept(stream)).await {
                                            let (_, conn) = tls_stream.get_ref();
                                            client.tls_sni = conn.server_name().map(ToOwned::to_owned);
                                            client.tls_alpn = conn.alpn_protocol().and_then(|a| std::str::from_utf8(a).ok()).map(ToOwned::to_owned);
                                            let io = TokioIo::new(tls_stream);
                                            let eng_c = Arc::clone(&eng);
                                            let svc = service_fn(move |req| {
                                                Arc::clone(&eng_c).handle_http_request(name.clone(), client.clone(), true, req)
                                            });
                                            let _ = builder.serve_connection_with_upgrades(io, svc).await;
                                        }
                                    }
                                } else {
                                    let io = TokioIo::new(stream);
                                    let eng_c = Arc::clone(&eng);
                                    let svc = service_fn(move |req| {
                                        Arc::clone(&eng_c).handle_http_request(name.clone(), client.clone(), false, req)
                                    });
                                    let _ = builder.serve_connection_with_upgrades(io, svc).await;
                                }
                                eng.metrics().dec_conn();
                            });
                        }
                    }
                }
            }));
        }

        // Start optional embedded Admin UI & Metrics server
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

        // Start config file hot-reload watcher (2s poll, zero extra OS deps)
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

        // Wait for shutdown signal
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

async fn forward_once(
    pool: &UpstreamPool,
    ctx: &RequestContext,
    body: Bytes,
    timeouts: &ferry_config::TimeoutConfig,
    exclude: &[String],
) -> Result<(Response<Incoming>, String, String, u64), (ProxyError, Option<String>)> {
    let peer = pool.select_peer(ctx, exclude).map_err(|e| (e, None))?;
    let target_addr = peer.addr().to_string();
    let subcluster = peer.subcluster.clone();

    let connect_dur = Duration::from_secs(timeouts.upstream_connect_secs.max(1));
    let t0 = Instant::now();
    let stream = match tokio::time::timeout(connect_dur, TcpStream::connect(&target_addr)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            pool.record_peer_failure(&peer);
            peer.release_conn();
            return Err((
                ProxyError::UpstreamConnect {
                    target: target_addr.clone(),
                    detail: e.to_string(),
                },
                Some(target_addr),
            ));
        }
        Err(_) => {
            pool.record_peer_failure(&peer);
            peer.release_conn();
            return Err((
                ProxyError::UpstreamTimeout {
                    target: target_addr.clone(),
                    detail: "connect timeout".into(),
                },
                Some(target_addr),
            ));
        }
    };

    let io = TokioIo::new(stream);
    let (mut sender, conn) = match hyper::client::conn::http1::handshake(io).await {
        Ok(pair) => pair,
        Err(e) => {
            pool.record_peer_failure(&peer);
            peer.release_conn();
            return Err((
                ProxyError::UpstreamProtocol {
                    target: target_addr.clone(),
                    detail: e.to_string(),
                },
                Some(target_addr),
            ));
        }
    };
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let uri_str = ctx.full_uri_path();
    let uri: Uri = uri_str.parse().unwrap_or_else(|_| Uri::from_static("/"));

    let mut req_builder = Request::builder().method(ctx.method.as_str()).uri(uri);
    for (k, v) in &ctx.request_headers {
        if is_hop_by_hop(k.as_str()) {
            continue;
        }
        req_builder = req_builder.header(k, v);
    }

    // Standard forwarding headers
    req_builder = req_builder
        .header(HeaderName::from_static("x-request-id"), &ctx.request_id)
        .header(
            HeaderName::from_static("x-real-ip"),
            ctx.client.real_ip.to_string(),
        )
        .header(HeaderName::from_static("x-forwarded-proto"), &ctx.scheme);

    let xff_val = match ctx.header_str("x-forwarded-for") {
        Some(existing) if !existing.is_empty() => format!("{existing}, {}", ctx.client.real_ip),
        _ => ctx.client.real_ip.to_string(),
    };
    req_builder = req_builder.header(HeaderName::from_static("x-forwarded-for"), xff_val);

    let out_req = req_builder
        .body(Full::new(body))
        .map_err(|e| {
            peer.release_conn();
            (ProxyError::Internal(e.to_string()), Some(target_addr.clone()))
        })?;

    let ttfb_dur = Duration::from_secs(timeouts.upstream_first_byte_secs.max(1));
    let resp = match tokio::time::timeout(ttfb_dur, sender.send_request(out_req)).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            pool.record_peer_failure(&peer);
            peer.release_conn();
            return Err((
                ProxyError::UpstreamProtocol {
                    target: target_addr.clone(),
                    detail: e.to_string(),
                },
                Some(target_addr),
            ));
        }
        Err(_) => {
            pool.record_peer_failure(&peer);
            peer.release_conn();
            return Err((
                ProxyError::UpstreamTimeout {
                    target: target_addr.clone(),
                    detail: "first byte timeout".into(),
                },
                Some(target_addr),
            ));
        }
    };

    peer.instance.record_success();
    peer.release_conn();
    let ttfb_ms = t0.elapsed().as_millis() as u64;
    Ok((resp, target_addr, subcluster, ttfb_ms))
}

fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn full_body(b: Bytes) -> ProxyBody {
    Full::new(b).map_err(|never| match never {}).boxed()
}

fn simple_to_hyper(sresp: SimpleResponse) -> Response<ProxyBody> {
    let mut builder = Response::builder().status(sresp.status);
    for (k, v) in &sresp.headers {
        builder = builder.header(k, v);
    }
    builder
        .body(full_body(sresp.body))
        .unwrap_or_else(|_| Response::new(full_body(Bytes::new())))
}
