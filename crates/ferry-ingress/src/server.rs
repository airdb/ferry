use crate::snapshot::{CompiledIngressSnapshot, CompiledRoute};
use arc_swap::ArcSwap;
use bytes::Bytes;
use ferry_audit::{AuditDecision, AuditEngine};
use ferry_cache::singleflight::CoalesceRole;
use ferry_cache::CacheLookup;
use ferry_conn::{
    relay_bidirectional_managed, ConnManager, ConnProtocol, RegisterConnSpec, TenantPermit,
    TrackedStreamBody,
};
use ferry_core::{
    merge_consecutive_slashes, BufferingMode, ClientInfo, IpSource, MetricsStore, PluginAction,
    ProxyError, RequestContext, SimpleResponse, TrafficDirection,
};
use ferry_escaper::EgressDnsResolver;
use ferry_fingerprint::{
    evaluate_client_fingerprint, peek_tls_client_hello, sanitize_and_inject_fp_headers, FpStatsHub,
    PrefixedStream, TlsFingerprint,
};
use ferry_mirror::MirrorStatsHub;
use ferry_tls::{extract_peer_cert_identity, PeerCertIdentity};
use ferry_trace::{
    convert_trace_steps, format_match_steps_compact, format_proxy_status_scoped,
    format_server_timing_with_desc, redact_header_map, sanitize_header_val, DomainTraceDetail,
    FlightRecorder, MatchStepRecord, ProxyStatusMode, RequestTimeline, RequestTrace, StageOutcome,
    TraceContext, UpstreamAttemptRecord,
};
use ferry_transport::{parse_proxy_protocol_v1, resolve_client_ip, HttpKeepAlivePool};
use ferry_upstream::{rewrite_json_model_field, Upstream, UpstreamPool};
use http::{header, HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode, Uri, Version};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http1::SendRequest;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use parking_lot::Mutex;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;

type ProxyBody = BoxBody<Bytes, hyper::Error>;

pub struct IngressServer {
    snapshot: Arc<ArcSwap<CompiledIngressSnapshot>>,
    audit: Arc<ArcSwap<AuditEngine>>,
    metrics: Arc<MetricsStore>,
    recorder: Arc<FlightRecorder>,
    mirror_hub: Arc<MirrorStatsHub>,
    conn_pool: Arc<HttpKeepAlivePool>,
    conn_mgr: Arc<ConnManager>,
    fp_hub: Arc<FpStatsHub>,
    hc_handles: Mutex<Vec<JoinHandle<()>>>,
}

struct IngressTraceState {
    node_id: String,
    trace_ctx: TraceContext,
    timeline: RequestTimeline,
    match_steps: Vec<MatchStepRecord>,
    attempts: Vec<UpstreamAttemptRecord>,
    mirrored_to: Option<String>,
    fallback_used: bool,
    conn_reused: Option<bool>,
    next_hop_label: Option<String>,
    upstream_proxy_status: Option<String>,
    upstream_server_timing: Option<String>,
}

impl IngressServer {
    pub fn new(
        snapshot: Arc<ArcSwap<CompiledIngressSnapshot>>,
        audit: Arc<ArcSwap<AuditEngine>>,
        metrics: Arc<MetricsStore>,
    ) -> Arc<Self> {
        Self::with_recorder(snapshot, audit, metrics, Arc::new(FlightRecorder::default()))
    }

    pub fn with_recorder(
        snapshot: Arc<ArcSwap<CompiledIngressSnapshot>>,
        audit: Arc<ArcSwap<AuditEngine>>,
        metrics: Arc<MetricsStore>,
        recorder: Arc<FlightRecorder>,
    ) -> Arc<Self> {
        Self::with_observability(
            snapshot,
            audit,
            metrics,
            recorder,
            Arc::new(MirrorStatsHub::default()),
        )
    }

    pub fn with_observability(
        snapshot: Arc<ArcSwap<CompiledIngressSnapshot>>,
        audit: Arc<ArcSwap<AuditEngine>>,
        metrics: Arc<MetricsStore>,
        recorder: Arc<FlightRecorder>,
        mirror_hub: Arc<MirrorStatsHub>,
    ) -> Arc<Self> {
        Self::with_full_runtime(
            snapshot,
            audit,
            metrics,
            recorder,
            mirror_hub,
            Arc::new(HttpKeepAlivePool::default()),
        )
    }

    pub fn with_full_runtime(
        snapshot: Arc<ArcSwap<CompiledIngressSnapshot>>,
        audit: Arc<ArcSwap<AuditEngine>>,
        metrics: Arc<MetricsStore>,
        recorder: Arc<FlightRecorder>,
        mirror_hub: Arc<MirrorStatsHub>,
        conn_pool: Arc<HttpKeepAlivePool>,
    ) -> Arc<Self> {
        Self::with_conn_manager(
            snapshot,
            audit,
            metrics,
            recorder,
            mirror_hub,
            conn_pool,
            Arc::new(ConnManager::default()),
        )
    }

    pub fn with_conn_manager(
        snapshot: Arc<ArcSwap<CompiledIngressSnapshot>>,
        audit: Arc<ArcSwap<AuditEngine>>,
        metrics: Arc<MetricsStore>,
        recorder: Arc<FlightRecorder>,
        mirror_hub: Arc<MirrorStatsHub>,
        conn_pool: Arc<HttpKeepAlivePool>,
        conn_mgr: Arc<ConnManager>,
    ) -> Arc<Self> {
        Self::with_fingerprint_hub(
            snapshot,
            audit,
            metrics,
            recorder,
            mirror_hub,
            conn_pool,
            conn_mgr,
            Arc::new(FpStatsHub::default()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_fingerprint_hub(
        snapshot: Arc<ArcSwap<CompiledIngressSnapshot>>,
        audit: Arc<ArcSwap<AuditEngine>>,
        metrics: Arc<MetricsStore>,
        recorder: Arc<FlightRecorder>,
        mirror_hub: Arc<MirrorStatsHub>,
        conn_pool: Arc<HttpKeepAlivePool>,
        conn_mgr: Arc<ConnManager>,
        fp_hub: Arc<FpStatsHub>,
    ) -> Arc<Self> {
        let srv = Arc::new(Self {
            snapshot,
            audit,
            metrics,
            recorder,
            mirror_hub,
            conn_pool,
            conn_mgr,
            fp_hub,
            hc_handles: Mutex::new(Vec::new()),
        });
        srv.restart_health_checkers();
        srv
    }

    pub fn snapshot(&self) -> Arc<CompiledIngressSnapshot> {
        self.snapshot.load_full()
    }

    pub fn restart_health_checkers(&self) {
        let snap = self.snapshot.load_full();
        let mut guard = self.hc_handles.lock();
        for h in guard.drain(..) {
            h.abort();
        }
        for up in snap.upstreams.values() {
            if let Upstream::Pool(pool) = up {
                if let Some(h) = pool.spawn_health_checker() {
                    guard.push(h);
                }
            }
        }
    }

    pub fn spawn_listeners(
        self: &Arc<Self>,
        shutdown_rx: &watch::Receiver<bool>,
    ) -> Result<Vec<JoinHandle<()>>, ProxyError> {
        let snap = self.snapshot.load_full();
        let mut handles = Vec::new();

        for (lname, lcfg) in snap.config.listeners.clone() {
            let addr: SocketAddr = lcfg
                .addr
                .parse()
                .map_err(|e| ProxyError::Config(format!("invalid listener addr: {e}")))?;
            let srv = Arc::clone(self);
            let mut rx = shutdown_rx.clone();

            handles.push(tokio::spawn(async move {
                let tcp = match TcpListener::bind(addr).await {
                    Ok(t) => t,
                    Err(e) => {
                        tracing::error!(listener = %lname, addr = %addr, error = %e, "failed binding ingress listener");
                        return;
                    }
                };
                tracing::info!(listener = %lname, addr = %addr, tls = lcfg.tls, direction = "ingress", "ingress listener started");

                loop {
                    tokio::select! {
                        _ = rx.changed() => {
                            if *rx.borrow() { break; }
                        }
                        accept_res = tcp.accept() => {
                            let Ok((mut stream, peer_addr)) = accept_res else { continue; };
                            let Ok(mut conn_permit) = srv.conn_mgr.admission().try_acquire(&lname, peer_addr.ip()) else {
                                continue;
                            };
                            srv.conn_mgr.tune_tcp(&stream);
                            let local_addr = stream.local_addr().unwrap_or(addr);
                            let srv_c = Arc::clone(&srv);
                            let name = lname.clone();
                            let use_tls = lcfg.tls;
                            let use_pp = lcfg.proxy_protocol;

                            tokio::spawn(async move {
                                let _conn_permit_guard = &mut conn_permit;
                                srv_c.metrics.inc_conn();
                                let srv_dec = Arc::clone(&srv_c);
                                let mut client = ClientInfo::direct(peer_addr, local_addr);

                                if use_pp {
                                    if let Some(pp_src) = parse_proxy_protocol_v1(&mut stream).await {
                                        if _conn_permit_guard.rebind_real_ip(pp_src.ip()).is_err() {
                                            srv_dec.metrics.dec_conn();
                                            return;
                                        }
                                        client.real_ip = pp_src.ip();
                                        client.ip_source = IpSource::ProxyProtocol;
                                    }
                                }

                                let builder = AutoServerBuilder::new(TokioExecutor::new());
                                if use_tls {
                                    let snap_cur = srv_c.snapshot();
                                    let acceptor = snap_cur.tls_acceptors.get(&name).cloned();
                                    if let Some(acc) = acceptor {
                                        let hs_timeout = Duration::from_secs(snap_cur.timeouts.tls_handshake_secs);
                                        let (prefixed, tls_fp_opt) = if snap_cur.config.fingerprint.enabled {
                                            let (p, fp) = peek_tls_client_hello(stream, hs_timeout).await;
                                            (p, fp.map(Arc::new))
                                        } else {
                                            (PrefixedStream::new(Bytes::new(), stream), None)
                                        };
                                        if let Ok(Ok(tls_stream)) = tokio::time::timeout(hs_timeout, acc.accept(prefixed)).await {
                                            let (_, conn) = tls_stream.get_ref();
                                            client.tls_sni = conn.server_name().map(ToOwned::to_owned);
                                            client.tls_alpn = conn.alpn_protocol().and_then(|a| std::str::from_utf8(a).ok()).map(ToOwned::to_owned);
                                            if let Some(tfp) = &tls_fp_opt {
                                                client.tls_version = Some(tfp.tls_version_label.clone());
                                            }
                                            let peer_cert_opt =
                                                extract_peer_cert_identity(conn.peer_certificates())
                                                    .map(Arc::new);
                                            let io = TokioIo::new(tls_stream);
                                            let svc = service_fn(move |req| {
                                                Arc::clone(&srv_c).handle_http_request(
                                                    name.clone(),
                                                    client.clone(),
                                                    true,
                                                    tls_fp_opt.clone(),
                                                    peer_cert_opt.clone(),
                                                    req,
                                                )
                                            });
                                            let _ = builder.serve_connection_with_upgrades(io, svc).await;
                                        }
                                    }
                                } else {
                                    let io = TokioIo::new(stream);
                                    let svc = service_fn(move |req| {
                                        Arc::clone(&srv_c).handle_http_request(
                                            name.clone(),
                                            client.clone(),
                                            false,
                                            None,
                                            None,
                                            req,
                                        )
                                    });
                                    let _ = builder.serve_connection_with_upgrades(io, svc).await;
                                }
                                srv_dec.metrics.dec_conn();
                                drop(conn_permit);
                            });
                        }
                    }
                }
            }));
        }

        Ok(handles)
    }

    pub async fn handle_http_request(
        self: Arc<Self>,
        listener_name: String,
        mut client: ClientInfo,
        is_tls: bool,
        tls_fp: Option<Arc<TlsFingerprint>>,
        peer_cert: Option<Arc<PeerCertIdentity>>,
        req: Request<Incoming>,
    ) -> Result<Response<ProxyBody>, std::convert::Infallible> {
        let snap = self.snapshot();
        let node_id = snap.config.basic.name.clone();
        let id_t0 = Instant::now();

        let req_version = req.version();
        let method = req.method().to_string();
        let proto = match req_version {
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
        let slash_mode = snap
            .config
            .listeners
            .get(&listener_name)
            .map(|l| l.effective_slash_mode())
            .unwrap_or("merge");
        let raw_uri_path = req.uri().path();
        let (merged_path_cow, had_consecutive_slashes) = merge_consecutive_slashes(raw_uri_path);
        let normalized_redirect_target = merged_path_cow.to_string();
        let path = if slash_mode == "merge" {
            normalized_redirect_target.clone()
        } else {
            raw_uri_path.to_string()
        };
        let query = req.uri().query().map(ToOwned::to_owned);
        let mut headers = req.headers().clone();

        // Multi-layer passive TLS (`JA3`/`JA4`) + HTTP (`JA4H`) fingerprinting & spoofing detection (`ferry-fingerprint`)
        if snap.config.fingerprint.enabled {
            let known_map: std::collections::HashMap<String, String> = snap
                .config
                .fingerprint
                .known_ja4
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            client.fingerprint = evaluate_client_fingerprint(
                tls_fp.as_deref(),
                client.tls_sni.as_deref(),
                &method,
                req_version,
                &host,
                is_tls,
                &headers,
                &known_map,
            );
            self.fp_hub
                .observe(TrafficDirection::Ingress, &client.fingerprint);
        }
        sanitize_and_inject_fp_headers(
            &mut headers,
            &client.fingerprint,
            snap.config.fingerprint.enabled && snap.config.fingerprint.inject_upstream_headers,
        );
        // Strip spoofed mTLS client headers and inject verified mTLS identity when present
        headers.remove("x-ferry-client-cert-cn");
        headers.remove("x-ferry-client-cert-sha256");
        if let Some(pc) = peer_cert.as_deref() {
            if let Ok(hv) = HeaderValue::from_str(&pc.fingerprint_sha256) {
                headers.insert(HeaderName::from_static("x-ferry-client-cert-sha256"), hv);
            }
            if let Some(cn) = &pc.cn {
                if let Ok(hv) = HeaderValue::from_str(cn) {
                    headers.insert(HeaderName::from_static("x-ferry-client-cert-cn"), hv);
                }
            }
        }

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
        // Align request & timeline clock origin to entry `id_t0` so `sum(stages) <= total`
        ctx.start_time = id_t0;
        ctx.tenant_id = tenant.id.clone();
        if peer_cert.is_some() {
            ctx.add_tag("mtls:verified");
        }
        let trace_ctx = TraceContext::from_headers_verified(
            &ctx.request_headers,
            Some(ctx.client.real_ip),
            Some(&snap.xray_verifier),
        );

        // Populate Geo & trusted identity headers
        let is_trusted_peer = tenant.trusted_proxies.contains(ctx.client.remote_addr.ip());
        ctx.geo = snap
            .geo_resolver
            .resolve(ctx.client.real_ip, &ctx.request_headers, is_trusted_peer);
        if is_trusted_peer {
            if let Some(uh) = &tenant.trusted_user_header {
                if let Some(u) = ctx.header_str(uh) {
                    ctx.auth_user = Some(u.trim().to_string());
                }
            }
            if let Some(gh) = &tenant.trusted_groups_header {
                if let Some(gs) = ctx.header_str(gh) {
                    ctx.auth_groups = gs
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                }
            }
        }

        let mut timeline = RequestTimeline::new(ctx.start_time);
        timeline.end_stage(
            "client_identity",
            id_t0,
            StageOutcome::Ok,
            Some(format!(
                "ip={} src={:?} country={}",
                ctx.client.real_ip,
                ctx.client.ip_source,
                ctx.geo.country.as_deref().unwrap_or("-")
            )),
        );

        let mut tstate = IngressTraceState {
            node_id: node_id.clone(),
            trace_ctx: trace_ctx.clone(),
            timeline,
            match_steps: Vec::new(),
            attempts: Vec::new(),
            mirrored_to: None,
            fallback_used: false,
            conn_reused: None,
            next_hop_label: None,
            upstream_proxy_status: None,
            upstream_server_timing: None,
        };

        // Consecutive-slash policy enforcement (`slash_mode = "reject" | "redirect"`)
        if had_consecutive_slashes && matches!(slash_mode, "reject" | "redirect") {
            if slash_mode == "reject" {
                let msg = "consecutive slashes in URI path are prohibited";
                ctx.audit_verdict = "BLOCK_MALFORMED_PATH".into();
                ctx.response_status = Some(StatusCode::BAD_REQUEST);
                let mut resp =
                    simple_to_hyper(SimpleResponse::new(StatusCode::BAD_REQUEST, msg));
                self.finalize_and_record(
                    &ctx,
                    &mut tstate,
                    400,
                    "ING_MALFORMED_PATH",
                    Some(msg),
                    resp.headers_mut(),
                );
                self.metrics.record_request(
                    &ctx.request_id,
                    &ctx.tenant_id,
                    "-",
                    &ctx.client.real_ip.to_string(),
                    &ctx.method,
                    &ctx.host,
                    &ctx.path,
                    400,
                    ctx.elapsed_ms(),
                    ctx.bytes_in,
                    0,
                    Some("ING_MALFORMED_PATH"),
                );
                return Ok(resp);
            } else {
                let loc = match &ctx.query {
                    Some(q) if !q.is_empty() => format!("{normalized_redirect_target}?{q}"),
                    _ => normalized_redirect_target,
                };
                ctx.response_status = Some(StatusCode::PERMANENT_REDIRECT);
                let mut sresp = SimpleResponse::new(StatusCode::PERMANENT_REDIRECT, Bytes::new());
                if let Ok(hv) = HeaderValue::from_str(&loc) {
                    sresp.headers.insert(header::LOCATION, hv);
                }
                let mut resp = simple_to_hyper(sresp);
                self.finalize_and_record(
                    &ctx,
                    &mut tstate,
                    308,
                    "ING_SLASH_REDIRECT",
                    Some(&loc),
                    resp.headers_mut(),
                );
                self.metrics.record_request(
                    &ctx.request_id,
                    &ctx.tenant_id,
                    "-",
                    &ctx.client.real_ip.to_string(),
                    &ctx.method,
                    &ctx.host,
                    &ctx.path,
                    308,
                    ctx.elapsed_ms(),
                    ctx.bytes_in,
                    0,
                    None,
                );
                return Ok(resp);
            }
        }

        // Multi-hop loop check (`X-Ferry-Via` / `X-Ferry-Hop`)
        if let Some(loop_err) = trace_ctx.check_loop(&node_id, snap.max_hops) {
            ctx.audit_verdict = "BLOCK_PROXY_LOOP".into();
            ctx.response_status = Some(StatusCode::LOOP_DETECTED);
            let mut resp = simple_to_hyper(SimpleResponse::new(
                StatusCode::LOOP_DETECTED,
                loop_err.clone(),
            ));
            self.finalize_and_record(
                &ctx,
                &mut tstate,
                508,
                "ING_PROXY_LOOP",
                Some(&loop_err),
                resp.headers_mut(),
            );
            self.metrics.record_request(
                &ctx.request_id,
                &ctx.tenant_id,
                "-",
                &ctx.client.real_ip.to_string(),
                &ctx.method,
                &ctx.host,
                &ctx.path,
                508,
                ctx.elapsed_ms(),
                ctx.bytes_in,
                0,
                Some("ING_PROXY_LOOP"),
            );
            return Ok(resp);
        }

        // 4th-Tier Tenant Concurrency Quota (`tenants.<id>.max_conns` via `ferry-conn`)
        let mut tenant_permit = match self.conn_mgr.admission().try_acquire_tenant(&tenant.id) {
            Ok(tp) => tp,
            Err(_) => {
                let msg = format!(
                    "tenant '{}' concurrent connection limit exceeded",
                    tenant.id
                );
                ctx.audit_verdict = "BLOCK_TENANT_CONN_LIMIT".into();
                ctx.response_status = Some(StatusCode::SERVICE_UNAVAILABLE);
                let mut resp = simple_to_hyper(SimpleResponse::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    msg.clone(),
                ));
                self.finalize_and_record(
                    &ctx,
                    &mut tstate,
                    503,
                    "ING_CONN_LIMIT_EXCEEDED",
                    Some(&msg),
                    resp.headers_mut(),
                );
                self.metrics.record_request(
                    &ctx.request_id,
                    &ctx.tenant_id,
                    "-",
                    &ctx.client.real_ip.to_string(),
                    &ctx.method,
                    &ctx.host,
                    &ctx.path,
                    503,
                    ctx.elapsed_ms(),
                    ctx.bytes_in,
                    0,
                    Some("ING_CONN_LIMIT_EXCEEDED"),
                );
                return Ok(resp);
            }
        };

        // Stage 2 & 3: Route & Condition DSL matching
        let route_t0 = tstate.timeline.begin();
        let matched_opt = if trace_ctx.xray {
            let (r, steps) = snap.match_route_with_trace(&listener_name, &ctx);
            tstate.match_steps = convert_trace_steps(&steps);
            r
        } else {
            snap.match_route(&listener_name, &ctx)
        };

        let Some(route) = matched_opt else {
            if !trace_ctx.xray {
                let (_, steps) = snap.match_route_with_trace(&listener_name, &ctx);
                tstate.match_steps = convert_trace_steps(&steps);
            }
            let err = ProxyError::NoRoute {
                host: ctx.host.clone(),
                path: ctx.path.clone(),
            };
            let msg = err.to_string();
            tstate.timeline.end_stage(
                "route_match",
                route_t0,
                StageOutcome::ShortCircuit,
                Some(msg.clone()),
            );
            ctx.response_status = Some(err.status_code());
            let mut resp = simple_to_hyper(SimpleResponse::new(err.status_code(), msg.clone()));
            self.finalize_and_record(
                &ctx,
                &mut tstate,
                404,
                "ING_NO_ROUTE",
                Some(&msg),
                resp.headers_mut(),
            );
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
                Some("ING_NO_ROUTE"),
            );
            return Ok(resp);
        };

        tstate.timeline.end_stage(
            "route_match",
            route_t0,
            StageOutcome::Ok,
            Some(format!("{} -> {}", route.name, route.upstream_name)),
        );
        ctx.route_name = Some(route.name.clone());
        ctx.escaper_name = Some(route.upstream_name.clone());
        ctx.buffering = route.buffering;

        // Hook 2: on_request_filter (ordered plugin chain)
        for plugin in &route.plugins {
            if !plugin.matches(&ctx) {
                continue;
            }
            let pt0 = tstate.timeline.begin();
            let stage_name = format!("plugin:{}", plugin.name());
            match plugin.on_request_filter(&mut ctx).await {
                Ok(PluginAction::Continue) => {
                    tstate
                        .timeline
                        .end_stage(stage_name, pt0, StageOutcome::Ok, None);
                }
                Ok(PluginAction::ShortCircuit(mut sresp)) => {
                    ctx.short_circuit_plugin = Some(plugin.name().to_string());
                    ctx.response_status = Some(sresp.status);
                    ctx.response_headers = sresp.headers.clone();
                    for rp in &route.plugins {
                        if rp.matches(&ctx) {
                            let _ = rp.on_response_filter(&mut ctx).await;
                        }
                    }
                    sresp.headers = ctx.response_headers.clone();
                    ctx.bytes_out = sresp.body.len() as u64;
                    let is_honeypot = ctx.has_tag("honeypot:hit");
                    if is_honeypot {
                        self.metrics.inc_honeypot_hit();
                    }
                    if plugin.category() == "fingerprint" {
                        self.fp_hub.inc_blocked();
                    }
                    let sc = sresp.status.as_u16();
                    let rcode = if is_honeypot {
                        "ING_HONEYPOT_TRAPPED"
                    } else if sc >= 400 {
                        classify_ingress_plugin_code(plugin.category(), sc, &ctx.audit_verdict)
                    } else {
                        "OK"
                    };
                    tstate.timeline.end_stage(
                        stage_name,
                        pt0,
                        StageOutcome::ShortCircuit,
                        Some(format!("status={sc} code={rcode}")),
                    );
                    let mut resp = simple_to_hyper(sresp);
                    // IMPORTANT: do NOT leak Proxy-Status on deception honeypot responses unless X-Ray is explicitly active!
                    if !is_honeypot || trace_ctx.xray {
                        self.finalize_and_record(
                            &ctx,
                            &mut tstate,
                            sc,
                            rcode,
                            Some(&ctx.audit_verdict),
                            resp.headers_mut(),
                        );
                    } else {
                        self.record_trace_snapshot(
                            &ctx,
                            &tstate,
                            sc,
                            rcode,
                            Some(&ctx.audit_verdict),
                            resp.headers(),
                        );
                    }
                    let blocked = if is_honeypot || sc >= 400 {
                        Some(ctx.audit_verdict.as_str())
                    } else {
                        None
                    };
                    self.finish_logging(&route, &ctx, blocked).await;
                    return Ok(resp);
                }
                Err(err) => {
                    tstate.timeline.end_stage(
                        stage_name,
                        pt0,
                        StageOutcome::Error,
                        Some(err.to_string()),
                    );
                    let resp = self.handle_error(&route, &mut ctx, &mut tstate, err).await;
                    return Ok(resp);
                }
            }
        }

        // Hook 3: Multi-tier Cache Lookup + Singleflight Coalescing (GET/HEAD only)
        let mut cache_key_opt: Option<String> = None;
        let mut _coalesce_guard = None;
        if let Some((ccfg, cache_store)) = &route.cache {
            if matches!(ctx.method.as_str(), "GET" | "HEAD") {
                let ct0 = tstate.timeline.begin();
                let ckey = format!("{}:{}:{}", ctx.method, ctx.host, ctx.full_uri_path());
                match cache_store.get(&ckey) {
                    CacheLookup::Hit(entry) => {
                        ctx.cache_status = "HIT".into();
                        tstate.timeline.end_stage(
                            "cache_lookup",
                            ct0,
                            StageOutcome::ShortCircuit,
                            Some("HIT".into()),
                        );
                        return Ok(self
                            .serve_cached(&route, &mut ctx, &mut tstate, entry, "HIT")
                            .await);
                    }
                    CacheLookup::Stale(entry) => {
                        ctx.cache_status = "STALE".into();
                        tstate.timeline.end_stage(
                            "cache_lookup",
                            ct0,
                            StageOutcome::ShortCircuit,
                            Some("STALE".into()),
                        );
                        return Ok(self
                            .serve_cached(&route, &mut ctx, &mut tstate, entry, "STALE")
                            .await);
                    }
                    CacheLookup::Miss => {
                        if ccfg.coalesce {
                            match snap.singleflight.acquire(&ckey) {
                                CoalesceRole::Leader(guard) => {
                                    _coalesce_guard = Some(guard);
                                }
                                CoalesceRole::Waiter(notify) => {
                                    let _ = tokio::time::timeout(
                                        Duration::from_secs(5),
                                        notify.notified(),
                                    )
                                    .await;
                                    if let CacheLookup::Hit(entry) = cache_store.get(&ckey) {
                                        ctx.cache_status = "HIT".into();
                                        tstate.timeline.end_stage(
                                            "cache_lookup",
                                            ct0,
                                            StageOutcome::ShortCircuit,
                                            Some("COALESCED_HIT".into()),
                                        );
                                        return Ok(self
                                            .serve_cached(
                                                &route,
                                                &mut ctx,
                                                &mut tstate,
                                                entry,
                                                "HIT",
                                            )
                                            .await);
                                    }
                                }
                            }
                        }
                        ctx.cache_status = "MISS".into();
                        tstate.timeline.end_stage(
                            "cache_lookup",
                            ct0,
                            StageOutcome::Ok,
                            Some("MISS".into()),
                        );
                        cache_key_opt = Some(ckey);
                    }
                }
            }
        }

        // Hook 5: on_upstream_request
        for plugin in &route.plugins {
            if !plugin.matches(&ctx) {
                continue;
            }
            if let Ok(PluginAction::ShortCircuit(sresp)) = plugin.on_upstream_request(&mut ctx).await
            {
                let sc = sresp.status.as_u16();
                ctx.response_status = Some(sresp.status);
                ctx.bytes_out = sresp.body.len() as u64;
                let mut resp = simple_to_hyper(sresp);
                self.finalize_and_record(
                    &ctx,
                    &mut tstate,
                    sc,
                    "ING_PLUGIN_SHORTCIRCUIT",
                    Some(plugin.name()),
                    resp.headers_mut(),
                );
                self.finish_logging(&route, &ctx, Some(plugin.name())).await;
                return Ok(resp);
            }
        }

        // Execute Ingress Upstream (ferry-upstream)
        let final_resp = match &route.upstream {
            Upstream::DirectResponse {
                status,
                body,
                content_type,
            } => {
                let ut0 = tstate.timeline.begin();
                tstate.next_hop_label = Some(format!("direct:{}", route.upstream_name));
                let mut sresp = Upstream::direct_response_value(*status, body.clone(), content_type);
                ctx.response_status = Some(sresp.status);
                ctx.response_headers = sresp.headers.clone();
                for rp in &route.plugins {
                    if rp.matches(&ctx) {
                        let _ = rp.on_response_filter(&mut ctx).await;
                    }
                }
                self.run_response_body_plugins(&route, &mut ctx, &mut sresp.body)
                    .await;
                sresp.headers = ctx.response_headers.clone();
                ctx.bytes_out = sresp.body.len() as u64;
                tstate.timeline.end_stage(
                    "direct_response",
                    ut0,
                    StageOutcome::Ok,
                    Some(format!("status={}", sresp.status.as_u16())),
                );
                let sc = sresp.status.as_u16();
                let mut resp = simple_to_hyper(sresp);
                self.finalize_and_record(&ctx, &mut tstate, sc, "OK", None, resp.headers_mut());
                self.finish_logging(&route, &ctx, None).await;
                resp
            }
            Upstream::StaticFs(fs) => {
                let ut0 = tstate.timeline.begin();
                tstate.next_hop_label = Some(format!("static_fs:{}", route.upstream_name));
                let mut sresp = fs.serve(&ctx).await;
                ctx.response_status = Some(sresp.status);
                ctx.response_headers = sresp.headers.clone();
                for rp in &route.plugins {
                    if rp.matches(&ctx) {
                        let _ = rp.on_response_filter(&mut ctx).await;
                    }
                }
                self.run_response_body_plugins(&route, &mut ctx, &mut sresp.body)
                    .await;
                sresp.headers = ctx.response_headers.clone();
                ctx.bytes_out = sresp.body.len() as u64;
                tstate.timeline.end_stage(
                    "static_fs",
                    ut0,
                    StageOutcome::Ok,
                    Some(format!("status={}", sresp.status.as_u16())),
                );
                let sc = sresp.status.as_u16();
                let mut resp = simple_to_hyper(sresp);
                self.finalize_and_record(&ctx, &mut tstate, sc, "OK", None, resp.headers_mut());
                self.finish_logging(&route, &ctx, None).await;
                resp
            }
            Upstream::Pool(pool) => {
                // Check for HTTP/1.1 Upgrade (e.g. WebSocket `Upgrade: websocket`) before consuming `req`!
                if is_upgrade_request(&ctx.request_headers) {
                    return Ok(self
                        .handle_websocket_upgrade(
                            req,
                            &route,
                            pool,
                            ctx,
                            tstate,
                            &snap.timeouts,
                            &trace_ctx,
                            &node_id,
                            tenant_permit.take(),
                        )
                        .await);
                }

                let mut req_body_bytes = match req.into_body().collect().await {
                    Ok(c) => c.to_bytes(),
                    Err(e) => {
                        let err = ProxyError::BadRequest(format!("read request body failed: {e}"));
                        return Ok(self.handle_error(&route, &mut ctx, &mut tstate, err).await);
                    }
                };
                ctx.bytes_in = req_body_bytes.len() as u64;

                // Hook 5b: on_request_body_chunk (e.g. Prompt DLP masking/blocking & LLM TPM/RPM quota reservation!)
                for plugin in &route.plugins {
                    if !plugin.matches(&ctx) {
                        continue;
                    }
                    let pbt0 = tstate.timeline.begin();
                    let stage_name = format!("plugin_body:{}", plugin.name());
                    match plugin
                        .on_request_body_chunk(&mut ctx, &mut req_body_bytes, true)
                        .await
                    {
                        Ok(PluginAction::Continue) => {
                            if matches!(plugin.category(), "dlp" | "llm_quota" | "waf") {
                                tstate.timeline.end_stage(
                                    stage_name,
                                    pbt0,
                                    StageOutcome::Ok,
                                    None,
                                );
                            }
                        }
                        Ok(PluginAction::ShortCircuit(mut sresp)) => {
                            ctx.short_circuit_plugin = Some(plugin.name().to_string());
                            ctx.response_status = Some(sresp.status);
                            ctx.bytes_out = sresp.body.len() as u64;
                            let sc = sresp.status.as_u16();
                            let rcode =
                                classify_ingress_plugin_code(plugin.category(), sc, &ctx.audit_verdict);
                            tstate.timeline.end_stage(
                                stage_name,
                                pbt0,
                                StageOutcome::ShortCircuit,
                                Some(format!("status={sc} code={rcode}")),
                            );
                            sresp.headers.remove(header::TRANSFER_ENCODING);
                            let mut resp = simple_to_hyper(sresp);
                            self.finalize_and_record(
                                &ctx,
                                &mut tstate,
                                sc,
                                rcode,
                                Some(&ctx.audit_verdict),
                                resp.headers_mut(),
                            );
                            self.finish_logging(&route, &ctx, Some(rcode)).await;
                            return Ok(resp);
                        }
                        Err(err) => {
                            tstate.timeline.end_stage(
                                stage_name,
                                pbt0,
                                StageOutcome::Error,
                                Some(err.to_string()),
                            );
                            return Ok(self.handle_error(&route, &mut ctx, &mut tstate, err).await);
                        }
                    }
                }

                // Ferry Audit Hook: Ingress traffic entering Upstream::Pool is audited (+ `[audit.dlp]` inspected/masked!)
                let at0 = tstate.timeline.begin();
                let audit_engine = self.audit.load_full();
                if let AuditDecision::Block(sresp) = audit_engine
                    .audit_ingress_upstream_payload(&mut ctx, &route.upstream_name, &mut req_body_bytes)
                    .await
                {
                    let sc = sresp.status.as_u16();
                    let rcode = if ctx.audit_verdict.starts_with("DLP_BLOCK") {
                        "ING_DLP_BLOCK"
                    } else if sc == 503 {
                        "ING_AUDIT_ICAP_FAIL_CLOSED"
                    } else {
                        "ING_AUDIT_ICAP_BLOCK"
                    };
                    tstate.timeline.end_stage(
                        "audit_upstream",
                        at0,
                        StageOutcome::ShortCircuit,
                        Some(rcode.into()),
                    );
                    if !ctx.audit_verdict.starts_with("DLP_BLOCK") {
                        ctx.audit_verdict = "AUDIT_BLOCK".into();
                    }
                    ctx.response_status = Some(sresp.status);
                    ctx.bytes_out = sresp.body.len() as u64;
                    let mut resp = simple_to_hyper(sresp);
                    self.finalize_and_record(
                        &ctx,
                        &mut tstate,
                        sc,
                        rcode,
                        Some(&ctx.audit_verdict),
                        resp.headers_mut(),
                    );
                    self.finish_logging(&route, &ctx, Some(rcode)).await;
                    return Ok(resp);
                }
                tstate.timeline.end_stage(
                    "audit_upstream",
                    at0,
                    StageOutcome::Ok,
                    Some("ALLOW".into()),
                );

                // Async fire-and-forget Traffic Mirror & Shadow Diff (`ferry-mirror`)
                let mut mirror_handle = if !route.mirror_fanout.is_empty() {
                    let h = route.mirror_fanout.dispatch(
                        &route.name,
                        &ctx,
                        &req_body_bytes,
                        &self.mirror_hub,
                        Some(&self.metrics),
                    );
                    if !h.dispatched_targets().is_empty() {
                        tstate.mirrored_to = Some(h.dispatched_targets().join(", "));
                    }
                    Some(h)
                } else {
                    None
                };

                // Forward with safe retry + Retry Budget + two-tier SubCluster/BLACKHOLE
                let upstream_dns = snap.resolve_upstream_dns(&route.upstream_name);
                let mut tried_addrs = Vec::new();
                let mut attempt = 0u32;
                loop {
                    attempt += 1;
                    let att_t0 = tstate.timeline.begin();
                    match forward_once(
                        pool,
                        &self.conn_pool,
                        &ctx,
                        req_body_bytes.clone(),
                        &snap.timeouts,
                        &tried_addrs,
                        &trace_ctx,
                        &node_id,
                        upstream_dns.as_deref(),
                    )
                    .await
                    {
                        Ok((
                            mut resp,
                            sender,
                            peer_addr,
                            pool_key,
                            subcluster,
                            selected_model,
                            ttfb_ms,
                            reused,
                        )) => {
                            let status_u16 = resp.status().as_u16();
                            let att_dur = att_t0.elapsed().as_secs_f64() * 1000.0;
                            if pool.should_retry_status(status_u16)
                                && pool.can_retry(&ctx.method, attempt)
                            {
                                tstate.attempts.push(UpstreamAttemptRecord {
                                    attempt,
                                    target: peer_addr.clone(),
                                    subcluster: Some(subcluster.clone()),
                                    duration_ms: (att_dur * 1000.0).round() / 1000.0,
                                    outcome: format!("retry_on_http_{status_u16}"),
                                });
                                tstate.timeline.end_stage(
                                    format!("upstream_attempt#{attempt}"),
                                    att_t0,
                                    StageOutcome::Retried,
                                    Some(format!("{peer_addr} ({subcluster}) -> {status_u16}")),
                                );
                                tried_addrs.push(peer_addr);
                                ctx.retries += 1;
                                continue;
                            }

                            tstate.conn_reused = Some(reused);
                            tstate.next_hop_label = Some(peer_addr.clone());
                            tstate.attempts.push(UpstreamAttemptRecord {
                                attempt,
                                target: peer_addr.clone(),
                                subcluster: Some(subcluster.clone()),
                                duration_ms: (att_dur * 1000.0).round() / 1000.0,
                                outcome: format!("http_{status_u16} (reused={reused})"),
                            });
                            tstate.timeline.end_stage(
                                "upstream_ttfb",
                                att_t0,
                                StageOutcome::Ok,
                                Some(format!(
                                    "{peer_addr} ({subcluster}) reused={reused} -> {status_u16}"
                                )),
                            );

                            // Capture any downstream hop Proxy-Status / Server-Timing before overriding!
                            tstate.upstream_proxy_status = resp
                                .headers()
                                .get("proxy-status")
                                .and_then(|v| v.to_str().ok())
                                .map(ToOwned::to_owned);
                            tstate.upstream_server_timing = resp
                                .headers()
                                .get("server-timing")
                                .and_then(|v| v.to_str().ok())
                                .map(ToOwned::to_owned);

                            let peer_key_for_pool = pool_key;
                            ctx.upstream_addr = Some(peer_addr);
                            ctx.upstream_subcluster = Some(subcluster);
                            ctx.upstream_ttfb_ms = Some(ttfb_ms);
                            ctx.response_status = Some(resp.status());
                            ctx.response_headers = resp.headers().clone();

                            if let Some(m) = &selected_model {
                                if let Ok(v) = HeaderValue::from_str(m) {
                                    ctx.response_headers.insert(
                                        HeaderName::from_static("x-ferry-model-selected"),
                                        v,
                                    );
                                }
                            }
                            if ctx.retries > 0 {
                                if let Ok(v) = HeaderValue::from_str(&ctx.retries.to_string()) {
                                    ctx.response_headers.insert(
                                        HeaderName::from_static("x-ferry-failover-count"),
                                        v,
                                    );
                                }
                            }

                            for rp in &route.plugins {
                                if rp.matches(&ctx) {
                                    let _ = rp.on_response_filter(&mut ctx).await;
                                }
                            }
                            *resp.headers_mut() = ctx.response_headers.clone();

                            let out_resp = match ctx.buffering {
                                BufferingMode::Streaming => {
                                    self.finalize_and_record(
                                        &ctx,
                                        &mut tstate,
                                        status_u16,
                                        "OK",
                                        None,
                                        resp.headers_mut(),
                                    );
                                    self.finish_logging(&route, &ctx, None).await;
                                    let tracked =
                                        self.conn_mgr.registry().register(RegisterConnSpec {
                                            protocol: ConnProtocol::SseStream,
                                            direction: TrafficDirection::Ingress,
                                            listener: ctx.listener_name.clone(),
                                            tenant: ctx.tenant_id.clone(),
                                            route_or_policy: ctx.route_name.clone(),
                                            client_ip: ctx.client.real_ip,
                                            auth_user: ctx.auth_user.clone(),
                                            target: ctx.upstream_addr.clone().unwrap_or_default(),
                                            ja4: ctx.client.fingerprint.ja4.clone(),
                                        });
                                    let tp = tenant_permit.take();
                                    resp.map(|b| TrackedStreamBody::new(b, tracked, tp).boxed())
                                }
                                BufferingMode::Buffered => {
                                    let xfer_t0 = tstate.timeline.begin();
                                    let (mut parts, body) = resp.into_parts();
                                    let mut bytes = match body.collect().await {
                                        Ok(c) => c.to_bytes(),
                                        Err(e) => {
                                            let err = ProxyError::UpstreamProtocol {
                                                target: ctx
                                                    .upstream_addr
                                                    .clone()
                                                    .unwrap_or_default(),
                                                detail: e.to_string(),
                                            };
                                            return Ok(self
                                                .handle_error(&route, &mut ctx, &mut tstate, err)
                                                .await);
                                        }
                                    };
                                    // Recycle warm Keep-Alive connection back to per-host LIFO pool!
                                    self.conn_pool
                                        .put_back(peer_key_for_pool, sender, &parts.headers);
                                    if let Some(mh) = mirror_handle.take() {
                                        mh.notify_primary(status_u16, ctx.elapsed_ms(), &bytes);
                                    }

                                    // Store uncompressed representation in TieredCache BEFORE per-client Accept-Encoding compression!
                                    if let (Some(ckey), Some((ccfg, cache_store))) =
                                        (&cache_key_opt, &route.cache)
                                    {
                                        if parts.status == StatusCode::OK {
                                            let mut hdr_map = std::collections::BTreeMap::new();
                                            for (k, v) in &parts.headers {
                                                if let Ok(vs) = v.to_str() {
                                                    hdr_map
                                                        .insert(k.as_str().to_string(), vs.to_string());
                                                }
                                            }
                                            cache_store.put(
                                                ckey.clone(),
                                                parts.status.as_u16(),
                                                hdr_map,
                                                bytes.clone(),
                                                ccfg.ttl_secs,
                                                ccfg.stale_while_revalidate_secs,
                                            );
                                        }
                                    }

                                    // Run response-body plugins (1st: LLM usage token reconciliation; 2nd: Gzip/Zstd/Brotli compression!)
                                    ctx.response_headers = parts.headers.clone();
                                    self.run_response_body_plugins(&route, &mut ctx, &mut bytes)
                                        .await;
                                    parts.headers = ctx.response_headers.clone();
                                    ctx.bytes_out = bytes.len() as u64;

                                    tstate.timeline.end_stage(
                                        "response_transfer",
                                        xfer_t0,
                                        StageOutcome::Ok,
                                        Some(format!("bytes={}", ctx.bytes_out)),
                                    );

                                    let mut rebuilt = Response::from_parts(parts, full_body(bytes));
                                    rebuilt.headers_mut().remove(header::TRANSFER_ENCODING);
                                    if cache_key_opt.is_some() {
                                        rebuilt.headers_mut().insert(
                                            HeaderName::from_static("x-cache-status"),
                                            HeaderValue::from_static("MISS"),
                                        );
                                    }
                                    self.finalize_and_record(
                                        &ctx,
                                        &mut tstate,
                                        status_u16,
                                        "OK",
                                        None,
                                        rebuilt.headers_mut(),
                                    );
                                    self.finish_logging(&route, &ctx, None).await;
                                    rebuilt
                                }
                            };
                            break out_resp;
                        }
                        Err((err, failed_addr)) => {
                            let att_dur = att_t0.elapsed().as_secs_f64() * 1000.0;
                            let target_label = failed_addr
                                .clone()
                                .unwrap_or_else(|| route.upstream_name.clone());
                            tstate.attempts.push(UpstreamAttemptRecord {
                                attempt,
                                target: target_label.clone(),
                                subcluster: None,
                                duration_ms: (att_dur * 1000.0).round() / 1000.0,
                                outcome: err.to_string(),
                            });

                            if matches!(err, ProxyError::Blackhole(_)) {
                                self.metrics.inc_blackholed();
                                ctx.audit_verdict = "SHED_BLACKHOLE".into();
                                tstate.timeline.end_stage(
                                    "upstream_pick",
                                    att_t0,
                                    StageOutcome::ShortCircuit,
                                    Some("BLACKHOLE".into()),
                                );
                                break self.handle_error(&route, &mut ctx, &mut tstate, err).await;
                            }
                            if let Some(addr) = failed_addr {
                                tried_addrs.push(addr);
                            }
                            if err.is_retryable() && pool.can_retry(&ctx.method, attempt) {
                                tstate.timeline.end_stage(
                                    format!("upstream_attempt#{attempt}"),
                                    att_t0,
                                    StageOutcome::Retried,
                                    Some(err.to_string()),
                                );
                                ctx.retries += 1;
                                continue;
                            }
                            tstate.timeline.end_stage(
                                format!("upstream_attempt#{attempt}"),
                                att_t0,
                                StageOutcome::Error,
                                Some(err.to_string()),
                            );
                            break self.handle_error(&route, &mut ctx, &mut tstate, err).await;
                        }
                    }
                }
            }
        };

        Ok(final_resp)
    }

    async fn serve_cached(
        &self,
        route: &CompiledRoute,
        ctx: &mut RequestContext,
        tstate: &mut IngressTraceState,
        entry: ferry_cache::CacheEntry,
        cache_tag: &'static str,
    ) -> Response<ProxyBody> {
        tstate.next_hop_label = Some(format!("cache:{cache_tag}"));
        let status = StatusCode::from_u16(entry.status).unwrap_or(StatusCode::OK);
        let mut sresp = SimpleResponse::new(status, entry.body);
        sresp.headers.clear();
        for (k, v) in &entry.headers {
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                sresp.headers.insert(hn, hv);
            }
        }
        sresp.headers.insert(
            HeaderName::from_static("x-cache-status"),
            HeaderValue::from_static(cache_tag),
        );
        ctx.response_status = Some(sresp.status);
        ctx.response_headers = sresp.headers.clone();
        for rp in &route.plugins {
            if rp.matches(ctx) {
                let _ = rp.on_response_filter(ctx).await;
            }
        }
        self.run_response_body_plugins(route, ctx, &mut sresp.body)
            .await;
        sresp.headers = ctx.response_headers.clone();
        ctx.bytes_out = sresp.body.len() as u64;
        let sc = sresp.status.as_u16();
        let mut resp = simple_to_hyper(sresp);
        self.finalize_and_record(ctx, tstate, sc, "OK", None, resp.headers_mut());
        self.finish_logging(route, ctx, None).await;
        resp
    }

    async fn run_response_body_plugins(
        &self,
        route: &CompiledRoute,
        ctx: &mut RequestContext,
        body: &mut Bytes,
    ) {
        // Phase 1: run inspection/accounting hooks (e.g. `llm_quota` JSON usage reconciliation) BEFORE compression!
        for rp in &route.plugins {
            if rp.matches(ctx) && rp.category() != "compress" {
                let _ = rp.on_response_body_chunk(ctx, body, true).await;
            }
        }
        // Phase 2: run encoding hooks (`compress`: zstd / br / gzip)
        for rp in &route.plugins {
            if rp.matches(ctx) && rp.category() == "compress" {
                let _ = rp.on_response_body_chunk(ctx, body, true).await;
            }
        }
    }

    async fn handle_error(
        &self,
        route: &CompiledRoute,
        ctx: &mut RequestContext,
        tstate: &mut IngressTraceState,
        err: ProxyError,
    ) -> Response<ProxyBody> {
        let rcode = classify_proxy_error(&err);
        let msg = err.to_string();
        for p in &route.plugins {
            if let Some(sresp) = p.on_error(ctx, &err).await {
                let sc = sresp.status.as_u16();
                ctx.response_status = Some(sresp.status);
                ctx.bytes_out = sresp.body.len() as u64;
                let mut resp = simple_to_hyper(sresp);
                self.finalize_and_record(ctx, tstate, sc, rcode, Some(&msg), resp.headers_mut());
                self.finish_logging(route, ctx, Some(rcode)).await;
                return resp;
            }
        }
        let sresp = if let Some(fb) = &route.fallback {
            tstate.fallback_used = true;
            let status = StatusCode::from_u16(fb.status).unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
            let mut r = SimpleResponse::new(status, fb.body.clone());
            if let Some(ct) = &fb.content_type {
                if let Ok(v) = HeaderValue::from_str(ct) {
                    r.headers.insert(header::CONTENT_TYPE, v);
                }
            }
            r
        } else {
            SimpleResponse::new(err.status_code(), msg.clone())
        };
        let sc = sresp.status.as_u16();
        ctx.response_status = Some(sresp.status);
        ctx.bytes_out = sresp.body.len() as u64;
        let mut resp = simple_to_hyper(sresp);
        self.finalize_and_record(ctx, tstate, sc, rcode, Some(&msg), resp.headers_mut());
        self.finish_logging(route, ctx, Some(rcode)).await;
        resp
    }

    fn finalize_and_record(
        &self,
        ctx: &RequestContext,
        tstate: &mut IngressTraceState,
        status: u16,
        reason_code: &str,
        detail: Option<&str>,
        resp_headers: &mut HeaderMap,
    ) {
        let total_ms = tstate.timeline.total_ms();
        if status != 101 && self.conn_mgr.drain().is_draining() {
            resp_headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
        }
        inject_ingress_trace_headers(
            ctx,
            tstate,
            status,
            reason_code,
            detail,
            total_ms,
            resp_headers,
        );
        self.record_trace_snapshot(ctx, tstate, status, reason_code, detail, resp_headers);
    }

    fn record_trace_snapshot(
        &self,
        ctx: &RequestContext,
        tstate: &IngressTraceState,
        status: u16,
        reason_code: &str,
        detail: Option<&str>,
        resp_headers: &HeaderMap,
    ) {
        self.recorder.observe_outcome("ingress", reason_code);
        let total_ms = tstate.timeline.total_ms();
        let has_retry_or_fb = ctx.retries > 0 || tstate.fallback_used;
        let triggers = self.recorder.should_record(
            status,
            total_ms,
            reason_code,
            tstate.trace_ctx.xray,
            has_retry_or_fb,
        );
        if triggers.is_empty() {
            return;
        }
        self.recorder.record(RequestTrace {
            node_id: tstate.node_id.clone(),
            request_id: ctx.request_id.clone(),
            trace_id: tstate.trace_ctx.trace_id.clone(),
            span_id: tstate.trace_ctx.span_id.clone(),
            parent_span_id: tstate.trace_ctx.parent_span_id.clone(),
            hop: tstate.trace_ctx.hop,
            via: tstate.trace_ctx.via.clone(),
            timestamp: RequestTrace::now_utc(),
            direction: TrafficDirection::Ingress,
            listener: ctx.listener_name.clone(),
            client_ip: ctx.client.real_ip.to_string(),
            ip_source: format!("{:?}", ctx.client.ip_source).to_ascii_lowercase(),
            geo: ctx.geo.clone(),
            fingerprint: ctx.client.fingerprint.clone(),
            auth_user: ctx.auth_user.clone(),
            auth_groups: ctx.auth_groups.clone(),
            method: ctx.method.clone(),
            scheme: ctx.scheme.clone(),
            host: ctx.host.clone(),
            path: ctx.path.clone(),
            status,
            total_ms,
            bytes_in: ctx.bytes_in,
            bytes_out: ctx.bytes_out,
            reason_code: reason_code.to_string(),
            reason_detail: detail.map(ToOwned::to_owned),
            tags: ctx.tags.clone(),
            trigger_reasons: triggers,
            stages: tstate.timeline.stages().to_vec(),
            match_trace: tstate.match_steps.clone(),
            domain_detail: DomainTraceDetail::Ingress {
                tenant: ctx.tenant_id.clone(),
                route: ctx.route_name.clone(),
                upstream: ctx.escaper_name.clone(),
                subcluster: ctx.upstream_subcluster.clone(),
                buffering: format!("{:?}", ctx.buffering).to_ascii_lowercase(),
                cache_status: ctx.cache_status.clone(),
                audit_verdict: ctx.audit_verdict.clone(),
                attempts: tstate.attempts.clone(),
                mirrored_to: tstate.mirrored_to.clone(),
                fallback_used: tstate.fallback_used,
            },
            redacted_req_headers: redact_header_map(&ctx.request_headers),
            redacted_resp_headers: redact_header_map(resp_headers),
        });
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

    #[allow(clippy::too_many_arguments)]
    async fn handle_websocket_upgrade(
        self: &Arc<Self>,
        req: Request<Incoming>,
        route: &Arc<CompiledRoute>,
        pool: &Arc<UpstreamPool>,
        mut ctx: RequestContext,
        mut tstate: IngressTraceState,
        timeouts: &ferry_config::TimeoutConfig,
        trace_ctx: &TraceContext,
        node_id: &str,
        tenant_permit: Option<TenantPermit>,
    ) -> Response<ProxyBody> {
        // 1. Run Compliance Audit Hook before dialing upstream WebSocket
        let at0 = tstate.timeline.begin();
        let audit_engine = self.audit.load_full();
        if let AuditDecision::Block(sresp) = audit_engine
            .audit_ingress_upstream(&ctx, &route.upstream_name, None)
            .await
        {
            let sc = sresp.status.as_u16();
            let rcode = if sc == 503 {
                "ING_AUDIT_ICAP_FAIL_CLOSED"
            } else {
                "ING_AUDIT_ICAP_BLOCK"
            };
            tstate.timeline.end_stage(
                "audit_upstream",
                at0,
                StageOutcome::ShortCircuit,
                Some(rcode.into()),
            );
            ctx.audit_verdict = "AUDIT_BLOCK".into();
            ctx.response_status = Some(sresp.status);
            ctx.bytes_out = sresp.body.len() as u64;
            let mut resp = simple_to_hyper(sresp);
            self.finalize_and_record(
                &ctx,
                &mut tstate,
                sc,
                rcode,
                Some("blocked by ferry-audit"),
                resp.headers_mut(),
            );
            self.finish_logging(route, &ctx, Some(rcode)).await;
            return resp;
        }
        tstate.timeline.end_stage(
            "audit_upstream",
            at0,
            StageOutcome::Ok,
            Some("ALLOW_UPGRADE".into()),
        );

        // 2. Select backend instance & dial dedicated upgradeable TCP connection
        let att_t0 = tstate.timeline.begin();
        let peer = match pool.select_peer(&ctx, &[]) {
            Ok(p) => p,
            Err(err) => {
                if matches!(err, ProxyError::Blackhole(_)) {
                    self.metrics.inc_blackholed();
                    ctx.audit_verdict = "SHED_BLACKHOLE".into();
                }
                tstate.timeline.end_stage(
                    "upstream_pick",
                    att_t0,
                    StageOutcome::Error,
                    Some(err.to_string()),
                );
                return self.handle_error(route, &mut ctx, &mut tstate, err).await;
            }
        };
        let target_addr = peer.addr().to_string();
        let subcluster = peer.subcluster.clone();

        let connect_dur = Duration::from_secs(timeouts.upstream_connect_secs.max(1));
        let ws_dns = self.snapshot.load().resolve_upstream_dns(&route.upstream_name);
        let stream = match tokio::time::timeout(
            connect_dur,
            connect_ingress_upstream_tcp(&target_addr, ws_dns.as_deref()),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                pool.record_peer_failure(&peer);
                peer.release_conn();
                let err = ProxyError::UpstreamConnect {
                    target: target_addr,
                    detail: e.to_string(),
                };
                tstate.timeline.end_stage(
                    "upstream_connect",
                    att_t0,
                    StageOutcome::Error,
                    Some(err.to_string()),
                );
                return self.handle_error(route, &mut ctx, &mut tstate, err).await;
            }
            Err(_) => {
                pool.record_peer_failure(&peer);
                peer.release_conn();
                let err = ProxyError::UpstreamTimeout {
                    target: target_addr,
                    detail: "websocket connect timeout".into(),
                };
                tstate.timeline.end_stage(
                    "upstream_connect",
                    att_t0,
                    StageOutcome::Error,
                    Some(err.to_string()),
                );
                return self.handle_error(route, &mut ctx, &mut tstate, err).await;
            }
        };

        self.conn_mgr.tune_tcp(&stream);
        let hs_res = if let Some(tls_conn) = &peer.tls_connector {
            match tokio::time::timeout(
                connect_dur,
                tls_conn.connect_stream(stream, peer.host_override.as_deref(), &target_addr),
            )
            .await
            {
                Ok(Ok(tls_s)) => self.conn_pool.handshake_io(tls_s, &target_addr, true).await,
                Ok(Err(err)) => Err(err),
                Err(_) => Err(ProxyError::UpstreamTimeout {
                    target: target_addr.clone(),
                    detail: "wss TLS handshake timeout".into(),
                }),
            }
        } else {
            self.conn_pool
                .handshake_stream(stream, &target_addr, true)
                .await
        };
        let mut sender = match hs_res {
            Ok(s) => s,
            Err(err) => {
                pool.record_peer_failure(&peer);
                peer.release_conn();
                tstate.timeline.end_stage(
                    "upstream_connect",
                    att_t0,
                    StageOutcome::Error,
                    Some(err.to_string()),
                );
                return self.handle_error(route, &mut ctx, &mut tstate, err).await;
            }
        };

        // 3. Build upstream Upgrade request preserving `Connection: Upgrade` and `Upgrade` headers
        let uri_str = ctx.full_uri_path();
        let uri: Uri = uri_str.parse().unwrap_or_else(|_| Uri::from_static("/"));
        let mut req_builder = Request::builder().method(ctx.method.as_str()).uri(uri);
        for (k, v) in &ctx.request_headers {
            let lower = k.as_str().to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "keep-alive"
                    | "proxy-authenticate"
                    | "proxy-authorization"
                    | "te"
                    | "trailers"
                    | "transfer-encoding"
                    | "x-request-id"
                    | "traceparent"
                    | "x-ferry-hop"
                    | "x-ferry-via"
                    | "x-ferry-trace"
            ) {
                continue;
            }
            req_builder = req_builder.header(k, v);
        }
        req_builder = req_builder
            .header(HeaderName::from_static("x-request-id"), &ctx.request_id)
            .header(
                HeaderName::from_static("traceparent"),
                trace_ctx.format_traceparent(),
            )
            .header(
                HeaderName::from_static("x-ferry-hop"),
                trace_ctx.hop.to_string(),
            )
            .header(
                HeaderName::from_static("x-ferry-via"),
                trace_ctx.next_via(node_id),
            );
        if let Some(xh) = trace_ctx.downstream_xray_header() {
            req_builder = req_builder.header(HeaderName::from_static("x-ferry-trace"), xh);
        }
        req_builder = req_builder
            .header(
                HeaderName::from_static("x-real-ip"),
                ctx.client.real_ip.to_string(),
            )
            .header(HeaderName::from_static("x-forwarded-proto"), &ctx.scheme);

        let out_req = match req_builder.body(Full::new(Bytes::new())) {
            Ok(r) => r,
            Err(e) => {
                peer.release_conn();
                return self
                    .handle_error(route, &mut ctx, &mut tstate, ProxyError::Internal(e.to_string()))
                    .await;
            }
        };

        let ttfb_dur = Duration::from_secs(timeouts.upstream_first_byte_secs.max(1));
        let up_resp = match tokio::time::timeout(ttfb_dur, sender.send_request(out_req)).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                pool.record_peer_failure(&peer);
                peer.release_conn();
                let err = ProxyError::UpstreamProtocol {
                    target: target_addr,
                    detail: e.to_string(),
                };
                return self.handle_error(route, &mut ctx, &mut tstate, err).await;
            }
            Err(_) => {
                pool.record_peer_failure(&peer);
                peer.release_conn();
                let err = ProxyError::UpstreamTimeout {
                    target: target_addr,
                    detail: "websocket upgrade handshake timeout".into(),
                };
                return self.handle_error(route, &mut ctx, &mut tstate, err).await;
            }
        };

        peer.instance.record_success();
        let ttfb_ms = att_t0.elapsed().as_millis() as u64;
        ctx.upstream_addr = Some(target_addr.clone());
        ctx.upstream_subcluster = Some(subcluster.clone());
        ctx.upstream_ttfb_ms = Some(ttfb_ms);
        ctx.response_status = Some(up_resp.status());
        ctx.response_headers = up_resp.headers().clone();

        for rp in &route.plugins {
            if rp.matches(&ctx) {
                let _ = rp.on_response_filter(&mut ctx).await;
            }
        }

        // 4. If upstream did NOT accept 101 Switching Protocols, return its plain HTTP response normally
        if up_resp.status() != StatusCode::SWITCHING_PROTOCOLS {
            peer.release_conn();
            let sc = up_resp.status().as_u16();
            tstate.timeline.end_stage(
                "websocket_handshake",
                att_t0,
                StageOutcome::ShortCircuit,
                Some(format!("rejected_http_{sc}")),
            );
            let (mut parts, body) = up_resp.into_parts();
            parts.headers = ctx.response_headers.clone();
            let bytes = body
                .collect()
                .await
                .map(|c| c.to_bytes())
                .unwrap_or_default();
            ctx.bytes_out = bytes.len() as u64;
            let mut rebuilt = Response::from_parts(parts, full_body(bytes));
            self.finalize_and_record(&ctx, &mut tstate, sc, "OK", None, rebuilt.headers_mut());
            self.finish_logging(route, &ctx, None).await;
            return rebuilt;
        }

        // 5. Upstream accepted `101 Switching Protocols`! Bridge client <-> upstream upgrades bidirectionally!
        tstate.timeline.end_stage(
            "websocket_handshake",
            att_t0,
            StageOutcome::Ok,
            Some(format!("{target_addr} ({subcluster}) -> 101")),
        );

        tstate.conn_reused = Some(false);
        tstate.next_hop_label = Some(target_addr.clone());

        let mut client_resp = Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .body(full_body(Bytes::new()))
            .unwrap();
        *client_resp.headers_mut() = ctx.response_headers.clone();
        let hs_ms = tstate.timeline.total_ms();
        inject_ingress_trace_headers(
            &ctx,
            &tstate,
            101,
            "OK",
            None,
            hs_ms,
            client_resp.headers_mut(),
        );
        let captured_headers = client_resp.headers().clone();

        let srv_c = Arc::clone(self);
        let route_c = Arc::clone(route);
        let target_for_reg = target_addr.clone();
        tokio::spawn(async move {
            let _tp = tenant_permit;
            let ws_t0 = tstate.timeline.begin();
            let upg_res = tokio::join!(hyper::upgrade::on(req), hyper::upgrade::on(up_resp));
            match upg_res {
                (Ok(client_upgraded), Ok(upstream_upgraded)) => {
                    let mut c_io = TokioIo::new(client_upgraded);
                    let mut u_io = TokioIo::new(upstream_upgraded);
                    let tracked = srv_c.conn_mgr.registry().register(RegisterConnSpec {
                        protocol: ConnProtocol::WebSocket,
                        direction: TrafficDirection::Ingress,
                        listener: ctx.listener_name.clone(),
                        tenant: ctx.tenant_id.clone(),
                        route_or_policy: ctx.route_name.clone(),
                        client_ip: ctx.client.real_ip,
                        auth_user: ctx.auth_user.clone(),
                        target: target_for_reg,
                        ja4: ctx.client.fingerprint.ja4.clone(),
                    });
                    let rcfg = srv_c.conn_mgr.relay_config();
                    let hard_stop = srv_c.conn_mgr.drain().subscribe_hard_stop();
                    let outcome = relay_bidirectional_managed(
                        &mut c_io,
                        &mut u_io,
                        &tracked,
                        &rcfg,
                        hard_stop,
                    )
                    .await;
                    ctx.bytes_in = outcome.bytes_in;
                    ctx.bytes_out = outcome.bytes_out;
                    let close_note = format!(
                        "tx={}B rx={}B {}",
                        outcome.bytes_in, outcome.bytes_out, outcome.close_reason
                    );
                    tstate.timeline.end_stage(
                        "websocket_tunnel",
                        ws_t0,
                        StageOutcome::Ok,
                        Some(close_note),
                    );
                    srv_c.record_trace_snapshot(&ctx, &tstate, 101, "OK", None, &captured_headers);
                    srv_c.finish_logging(&route_c, &ctx, None).await;
                }
                (Err(e), _) | (_, Err(e)) => {
                    tracing::debug!(error = %e, "websocket upgrade stream bridge failed");
                }
            }
            peer.release_conn();
        });

        client_resp
    }
}

fn inject_ingress_trace_headers(
    ctx: &RequestContext,
    tstate: &IngressTraceState,
    status: u16,
    reason_code: &str,
    detail: Option<&str>,
    total_ms: f64,
    resp_headers: &mut HeaderMap,
) {
    let lvl = tstate.trace_ctx.xray_level;
    if let Ok(v) = HeaderValue::from_str(&ctx.request_id) {
        resp_headers.insert(HeaderName::from_static("x-request-id"), v);
    }
    if status >= 400
        || reason_code != "OK"
        || tstate.upstream_proxy_status.is_some()
        || lvl >= 1
    {
        let mode = if lvl >= 1 {
            ProxyStatusMode::Verbose
        } else {
            ProxyStatusMode::Safe
        };
        let next_hop = ctx
            .upstream_addr
            .as_deref()
            .or(tstate.next_hop_label.as_deref())
            .or_else(|| tstate.attempts.last().map(|a| a.target.as_str()));
        let ps = format_proxy_status_scoped(
            mode,
            &tstate.node_id,
            &ctx.request_id,
            reason_code,
            status,
            next_hop,
            detail,
            tstate.upstream_proxy_status.as_deref(),
        );
        if let Ok(v) = HeaderValue::from_str(&ps) {
            resp_headers.insert(HeaderName::from_static("proxy-status"), v);
        }
    }
    if lvl >= 1 {
        if let Ok(v) = HeaderValue::from_str(&tstate.trace_ctx.trace_id) {
            resp_headers.insert(HeaderName::from_static("x-trace-id"), v);
        }
        let st = format_server_timing_with_desc(
            &tstate.node_id,
            tstate.timeline.stages(),
            total_ms,
            tstate.upstream_server_timing.as_deref(),
            lvl >= 2,
        );
        if let Ok(v) = HeaderValue::from_str(&st) {
            resp_headers.insert(HeaderName::from_static("server-timing"), v);
        }
    }
    if lvl >= 2 {
        let conn_str = match tstate.conn_reused {
            Some(true) => "reused",
            Some(false) => "new",
            None => "none",
        };
        let tags_str = if ctx.tags.is_empty() {
            "-".to_string()
        } else {
            ctx.tags.join("|")
        };
        let diag = sanitize_header_val(&format!(
            "hop={} tenant={} route={} upstream={} sub={} conn={} tries={} cache={} mode={} tags={}",
            tstate.trace_ctx.hop,
            ctx.tenant_id,
            ctx.route_name.as_deref().unwrap_or("-"),
            ctx.escaper_name.as_deref().unwrap_or("-"),
            ctx.upstream_subcluster.as_deref().unwrap_or("-"),
            conn_str,
            ctx.retries,
            ctx.cache_status,
            format!("{:?}", ctx.buffering).to_ascii_lowercase(),
            tags_str,
        ));
        if let Ok(v) = HeaderValue::from_str(&diag) {
            resp_headers.insert(HeaderName::from_static("x-ferry-diag"), v);
        }
    }
    if lvl >= 3 {
        let fp = &ctx.client.fingerprint;
        let fam = if fp.client_family.is_empty() {
            "-"
        } else {
            &fp.client_family
        };
        let dev = if fp.device_type.is_empty() {
            "-"
        } else {
            &fp.device_type
        };
        let anom = if fp.anomalies.is_empty() {
            "-".to_string()
        } else {
            fp.anomalies.join("|")
        };
        let cli_diag = sanitize_header_val(&format!(
            "ip={}({}) geo={}/{} user={} fp={}({}) ja4={} ja4h={} anom={}",
            ctx.client.real_ip,
            format!("{:?}", ctx.client.ip_source).to_ascii_lowercase(),
            ctx.geo.country.as_deref().unwrap_or("-"),
            ctx.geo.region.as_deref().unwrap_or("-"),
            ctx.auth_user.as_deref().unwrap_or("-"),
            fam,
            dev,
            fp.ja4.as_deref().unwrap_or("-"),
            fp.ja4h.as_deref().unwrap_or("-"),
            anom,
        ));
        if let Ok(v) = HeaderValue::from_str(&cli_diag) {
            resp_headers.insert(HeaderName::from_static("x-ferry-diag-client"), v);
        }
        let match_diag = format_match_steps_compact(&tstate.match_steps, None);
        if let Ok(v) = HeaderValue::from_str(&match_diag) {
            resp_headers.insert(HeaderName::from_static("x-ferry-diag-match"), v);
        }
    }
    if lvl >= 4 {
        let net_diag = format!(
            "scheme={} listener={} upstream={} sub={} dialed={}",
            ctx.scheme,
            ctx.listener_name,
            ctx.escaper_name.as_deref().unwrap_or("-"),
            ctx.upstream_subcluster.as_deref().unwrap_or("-"),
            ctx.upstream_addr.as_deref().unwrap_or("-"),
        );
        if let Ok(v) = HeaderValue::from_str(&net_diag) {
            resp_headers.insert(HeaderName::from_static("x-ferry-diag-net"), v);
        }
    }
}

fn classify_ingress_plugin_code(category: &str, status: u16, verdict: &str) -> &'static str {
    match category {
        "ip_acl" => "ING_IP_ACL_DENY",
        "auth" => "ING_AUTH_FAILED",
        "rate_limit" => "ING_RATE_LIMITED",
        "dlp" => "ING_DLP_BLOCK",
        "fingerprint" => {
            if status == 421 || verdict.contains("DOMAIN_FRONTING") {
                "ING_FP_DOMAIN_FRONTING"
            } else if verdict.contains("UA_MISMATCH") {
                "ING_FP_UA_MISMATCH"
            } else {
                "ING_FP_BLOCKED"
            }
        }
        "llm_quota" => {
            if verdict.contains("RPM") {
                "ING_LLM_RPM_LIMITED"
            } else {
                "ING_LLM_TPM_LIMITED"
            }
        }
        "waf" => {
            if verdict.contains("CHALLENGE") || status == 429 {
                "ING_WAF_CHALLENGE"
            } else {
                "ING_WAF_BLOCK"
            }
        }
        "honeypot" => "ING_HONEYPOT_TRAPPED",
        _ => "ING_PLUGIN_SHORTCIRCUIT",
    }
}

fn classify_proxy_error(err: &ProxyError) -> &'static str {
    match err {
        ProxyError::NoRoute { .. } => "ING_NO_ROUTE",
        ProxyError::Blackhole(_) => "ING_UPSTREAM_BLACKHOLE",
        ProxyError::NoHealthyUpstream(_) => "ING_UPSTREAM_NO_HEALTHY",
        ProxyError::UpstreamConnect { .. } => "ING_UPSTREAM_CONNECT_ERR",
        ProxyError::UpstreamTimeout { .. } => "ING_UPSTREAM_TIMEOUT",
        ProxyError::UpstreamProtocol { .. } => "ING_UPSTREAM_PROTOCOL",
        ProxyError::RateLimited(_) => "ING_RATE_LIMITED",
        ProxyError::Forbidden(_) => "ING_IP_ACL_DENY",
        ProxyError::Unauthorized(_) => "ING_AUTH_FAILED",
        ProxyError::BadRequest(_) => "ING_BAD_REQUEST",
        _ => "ING_INTERNAL_ERR",
    }
}

fn is_upgrade_request(headers: &HeaderMap) -> bool {
    let has_upgrade_hdr = headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    if !has_upgrade_hdr {
        return false;
    }
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|s| {
            s.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
        })
}

async fn connect_ingress_upstream_tcp(
    target_addr: &str,
    dns_resolver: Option<&EgressDnsResolver>,
) -> std::io::Result<TcpStream> {
    if let Some(resolver) = dns_resolver {
        if target_addr.parse::<SocketAddr>().is_err() {
            if let Some((raw_host, raw_port)) = target_addr.rsplit_once(':') {
                if let Ok(port) = raw_port.parse::<u16>() {
                    let host = raw_host.trim_matches(|c| c == '[' || c == ']');
                    let ips = resolver.resolve_ips(host).await.map_err(|e| {
                        std::io::Error::new(
                            std::io::ErrorKind::Other,
                            format!(
                                "DNS resolution failed ({}): {e}",
                                resolver.diagnostic_tag()
                            ),
                        )
                    })?;
                    let mut last_err = std::io::Error::new(
                        std::io::ErrorKind::AddrNotAvailable,
                        "no resolved addresses",
                    );
                    for ip in ips {
                        match TcpStream::connect(SocketAddr::new(ip, port)).await {
                            Ok(s) => return Ok(s),
                            Err(e) => last_err = e,
                        }
                    }
                    return Err(last_err);
                }
            }
        }
    }
    TcpStream::connect(target_addr).await
}

#[allow(clippy::too_many_arguments)]
async fn forward_once(
    pool: &UpstreamPool,
    conn_pool: &HttpKeepAlivePool,
    ctx: &RequestContext,
    body: Bytes,
    timeouts: &ferry_config::TimeoutConfig,
    exclude: &[String],
    trace_ctx: &TraceContext,
    node_id: &str,
    dns_resolver: Option<&EgressDnsResolver>,
) -> Result<
    (
        Response<Incoming>,
        SendRequest<Full<Bytes>>,
        String,
        String,
        String,
        Option<String>,
        u64,
        bool,
    ),
    (ProxyError, Option<String>),
> {
    let peer = pool.select_peer(ctx, exclude).map_err(|e| (e, None))?;
    let target_addr = peer.addr().to_string();
    let subcluster = peer.subcluster.clone();
    let selected_model = peer.model_override.clone();
    let host_override = peer.host_override.clone();
    let api_key_override = peer.api_key.clone();
    let path_override = peer.path_override.clone();
    let tls_connector = peer.tls_connector.clone();
    let pool_key = if let Some(ref tc) = tls_connector {
        let sni = tc.effective_sni(host_override.as_deref(), &target_addr);
        format!("https://{sni}@{target_addr}")
    } else {
        target_addr.clone()
    };

    let effective_body = match &selected_model {
        Some(m) => rewrite_json_model_field(&body, m),
        None => body,
    };

    let build_upstream_req = |body_clone: Bytes| -> Result<Request<Full<Bytes>>, ProxyError> {
        let uri_str = match &path_override {
            Some(po) => match &ctx.query {
                Some(q) if !q.is_empty() => format!("{po}?{q}"),
                _ => po.clone(),
            },
            None => ctx.full_uri_path(),
        };
        let uri: Uri = uri_str.parse().unwrap_or_else(|_| Uri::from_static("/"));

        let mut req_builder = Request::builder().method(ctx.method.as_str()).uri(uri);
        for (k, v) in &ctx.request_headers {
            let lower = k.as_str().to_ascii_lowercase();
            if is_hop_by_hop(&lower)
                || matches!(
                    lower.as_str(),
                    "content-length"
                        | "x-request-id"
                        | "traceparent"
                        | "x-ferry-hop"
                        | "x-ferry-via"
                        | "x-ferry-trace"
                )
                || (host_override.is_some() && lower == "host")
                || (api_key_override.is_some() && lower == "authorization")
            {
                continue;
            }
            req_builder = req_builder.header(k, v);
        }
        if let Some(ho) = &host_override {
            req_builder = req_builder.header(header::HOST, ho.as_str());
        }
        if let Some(ak) = &api_key_override {
            req_builder = req_builder.header(header::AUTHORIZATION, format!("Bearer {ak}"));
        }

        req_builder = req_builder
            .header(HeaderName::from_static("x-request-id"), &ctx.request_id)
            .header(
                HeaderName::from_static("traceparent"),
                trace_ctx.format_traceparent(),
            )
            .header(
                HeaderName::from_static("x-ferry-hop"),
                trace_ctx.hop.to_string(),
            )
            .header(
                HeaderName::from_static("x-ferry-via"),
                trace_ctx.next_via(node_id),
            )
            .header(
                HeaderName::from_static("x-real-ip"),
                ctx.client.real_ip.to_string(),
            )
            .header(HeaderName::from_static("x-forwarded-proto"), &ctx.scheme);
        if let Some(xh) = trace_ctx.downstream_xray_header() {
            req_builder = req_builder.header(HeaderName::from_static("x-ferry-trace"), xh);
        }

        let xff_val = match ctx.header_str("x-forwarded-for") {
            Some(existing) if !existing.is_empty() => format!("{existing}, {}", ctx.client.real_ip),
            _ => ctx.client.real_ip.to_string(),
        };
        req_builder = req_builder.header(HeaderName::from_static("x-forwarded-for"), xff_val);

        req_builder
            .body(Full::new(body_clone))
            .map_err(|e| ProxyError::Internal(e.to_string()))
    };

    let t0 = Instant::now();
    let ttfb_dur = Duration::from_secs(timeouts.upstream_first_byte_secs.max(1));

    // Fast path: try reusing an idle Keep-Alive connection from LIFO pool (keyed by scheme + SNI + addr)
    if let Some(mut pooled_sender) = conn_pool.checkout(&pool_key) {
        let out_req = build_upstream_req(effective_body.clone()).map_err(|e| {
            peer.release_conn();
            (e, Some(target_addr.clone()))
        })?;
        match tokio::time::timeout(ttfb_dur, pooled_sender.send_request(out_req)).await {
            Ok(Ok(resp)) => {
                peer.instance.record_success();
                peer.release_conn();
                let ttfb_ms = t0.elapsed().as_millis() as u64;
                return Ok((
                    resp,
                    pooled_sender,
                    target_addr,
                    pool_key,
                    subcluster,
                    selected_model,
                    ttfb_ms,
                    true,
                ));
            }
            Ok(Err(_)) => {
                // Idle connection was concurrently closed by upstream FIN; fall through to dial a fresh socket transparently!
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
        }
    }

    // Slow path: dial a fresh TCP socket (resolving hostnames via `[ingress.dns.*]` when configured)
    conn_pool.record_miss();
    let connect_dur = Duration::from_secs(timeouts.upstream_connect_secs.max(1));
    let stream = match tokio::time::timeout(
        connect_dur,
        connect_ingress_upstream_tcp(&target_addr, dns_resolver),
    )
    .await
    {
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

    let hs_res = if let Some(tls_conn) = &tls_connector {
        let _ = stream.set_nodelay(true);
        match tokio::time::timeout(
            connect_dur,
            tls_conn.connect_stream(stream, host_override.as_deref(), &target_addr),
        )
        .await
        {
            Ok(Ok(tls_s)) => conn_pool.handshake_io(tls_s, &target_addr, false).await,
            Ok(Err(err)) => Err(err),
            Err(_) => Err(ProxyError::UpstreamTimeout {
                target: target_addr.clone(),
                detail: "upstream TLS handshake timeout".into(),
            }),
        }
    } else {
        conn_pool.handshake_stream(stream, &target_addr, false).await
    };
    let mut sender = match hs_res {
        Ok(s) => s,
        Err(err) => {
            pool.record_peer_failure(&peer);
            peer.release_conn();
            return Err((err, Some(target_addr)));
        }
    };

    let out_req = build_upstream_req(effective_body).map_err(|e| {
        peer.release_conn();
        (e, Some(target_addr.clone()))
    })?;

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
    Ok((
        resp,
        sender,
        target_addr,
        pool_key,
        subcluster,
        selected_model,
        ttfb_ms,
        false,
    ))
}

fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_upgrade_request_websocket_detection() {
        let mut h = HeaderMap::new();
        assert!(!is_upgrade_request(&h));

        // Upgrade header without Connection: Upgrade is invalid per RFC 9110
        h.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        assert!(!is_upgrade_request(&h));

        // Multi-token Connection header containing Upgrade (case-insensitive)
        h.insert(
            header::CONNECTION,
            HeaderValue::from_static("keep-alive, Upgrade"),
        );
        assert!(is_upgrade_request(&h));

        // Non-upgrade Connection header
        let mut normal = HeaderMap::new();
        normal.insert(header::CONNECTION, HeaderValue::from_static("keep-alive"));
        assert!(!is_upgrade_request(&normal));
    }

    #[test]
    fn test_progressive_ingress_trace_headers_levels_0_1_2_3_and_clock_origin() {
        let peer: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        let local: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let id_t0 = Instant::now();
        std::thread::sleep(Duration::from_micros(50));

        let mut client = ClientInfo::direct(peer, local);
        client.fingerprint.client_family = "curl".into();
        client.fingerprint.device_type = "cli".into();
        client.fingerprint.ja4h = Some("ge11nn030000_000000000000_000000000000".into());

        let mut ctx = RequestContext::new(
            "http_8080",
            client,
            "GET",
            "http",
            "HTTP/1.1",
            "127.0.0.1:8080",
            "/ping",
            None,
            HeaderMap::new(),
        );
        // Align clock origin to `id_t0`
        ctx.start_time = id_t0;
        ctx.tenant_id = "commerce".into();
        ctx.route_name = Some("ping".into());
        ctx.escaper_name = Some("ping".into());

        let mut timeline = RequestTimeline::new(ctx.start_time);
        timeline.end_stage(
            "client_identity",
            id_t0,
            StageOutcome::Ok,
            Some("ip=127.0.0.1 src=Direct country=-".into()),
        );
        let rt0 = timeline.begin();
        timeline.end_stage(
            "route_match",
            rt0,
            StageOutcome::Ok,
            Some("ping -> ping".into()),
        );
        let total_ms = timeline.total_ms();
        let stage_sum: f64 = timeline.stages().iter().map(|s| s.duration_ms).sum();
        assert!(
            stage_sum <= total_ms + 0.002,
            "expected sum(stages)={stage_sum} <= total={total_ms}"
        );

        let steps = vec![
            MatchStepRecord {
                rule: "orders_v1".into(),
                priority: 100,
                outcome: "skipped".into(),
                reason: "path_mismatch".into(),
            },
            MatchStepRecord {
                rule: "ping".into(),
                priority: 50,
                outcome: "matched".into(),
                reason: "path_exact=/ping".into(),
            },
        ];

        let run_at_level = |lvl_hdr: Option<&'static str>| -> HeaderMap {
            let mut req_h = HeaderMap::new();
            if let Some(v) = lvl_hdr {
                req_h.insert("x-ferry-trace", HeaderValue::from_static(v));
            }
            let tc = TraceContext::from_headers(&req_h);
            let tstate = IngressTraceState {
                node_id: "ferry-docker-edge".into(),
                trace_ctx: tc,
                timeline: timeline.clone(),
                match_steps: steps.clone(),
                attempts: Vec::new(),
                mirrored_to: None,
                fallback_used: false,
                conn_reused: None,
                next_hop_label: Some("direct:ping".into()),
                upstream_proxy_status: None,
                upstream_server_timing: None,
            };
            let mut out = HeaderMap::new();
            inject_ingress_trace_headers(&ctx, &tstate, 200, "OK", None, total_ms, &mut out);
            out
        };

        // Level 0: ONLY x-request-id on 200 OK (zero topology leakage)
        let h0 = run_at_level(None);
        assert!(h0.contains_key("x-request-id"));
        assert!(!h0.contains_key("x-trace-id"));
        assert!(!h0.contains_key("proxy-status"));
        assert!(!h0.contains_key("server-timing"));
        assert!(!h0.contains_key("x-ferry-diag"));

        // Level 1: x-request-id + x-trace-id + proxy-status (with next-hop) + clean server-timing (no ;desc)
        let h1 = run_at_level(Some("1"));
        assert!(h1.contains_key("x-trace-id"));
        assert_eq!(
            h1.get("proxy-status").unwrap().to_str().unwrap(),
            "ferry-docker-edge; next-hop=\"direct:ping\"; received-status=200"
        );
        let st1 = h1.get("server-timing").unwrap().to_str().unwrap();
        assert!(!st1.contains(";desc="), "Level 1 must stay compact: {st1}");
        assert!(!h1.contains_key("x-ferry-diag"));
        assert!(!h1.contains_key("x-ferry-diag-client"));

        // Level 2: adds ;desc in server-timing + x-ferry-diag, still omits client/match headers
        let h2 = run_at_level(Some("2"));
        let st2 = h2.get("server-timing").unwrap().to_str().unwrap();
        assert!(st2.contains(";desc=\"ping -> ping\""), "got: {st2}");
        let diag2 = h2.get("x-ferry-diag").unwrap().to_str().unwrap();
        assert!(
            diag2.contains("tenant=commerce route=ping upstream=ping sub=- conn=none"),
            "got: {diag2}"
        );
        assert!(!h2.contains_key("x-ferry-diag-client"));
        assert!(!h2.contains_key("x-ferry-diag-match"));

        // Level 3: adds x-ferry-diag-client + x-ferry-diag-match
        let h3 = run_at_level(Some("3"));
        assert!(h3.contains_key("x-ferry-diag"));
        let c3 = h3.get("x-ferry-diag-client").unwrap().to_str().unwrap();
        assert!(c3.contains("ip=127.0.0.1(direct)") && c3.contains("fp=curl(cli)"));
        let m3 = h3.get("x-ferry-diag-match").unwrap().to_str().unwrap();
        assert_eq!(m3, "orders_v1:skipped(path_mismatch) -> ping:matched");
    }
}
