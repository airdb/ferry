use crate::mitm::{serve_selective_mitm_tunnel, MitmDecision, MitmTunnelContext};
use crate::policy::{CompiledEgressListener, CompiledEgressPolicy, CompiledEgressSnapshot};
use arc_swap::ArcSwap;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bytes::Bytes;
use ferry_audit::{AuditDecision, AuditEngine};
use ferry_conn::{
    relay_bidirectional_managed_with_sniff, ConnManager, ConnProtocol, RegisterConnSpec,
};
use ferry_core::{
    ClientInfo, MetricsStore, PluginAction, ProxyError, RequestContext, SimpleResponse,
    TrafficDirection,
};
use ferry_escaper::{
    is_private_or_metadata_ip, resolve_and_verify_target_with_resolver, ConnectTraceMeta,
    EgressEscaper,
};
use ferry_fingerprint::{evaluate_client_fingerprint, parse_tls_client_hello, FpStatsHub};
use ferry_mirror::MirrorStatsHub;
use ferry_trace::{
    convert_trace_steps, format_match_steps_compact, format_proxy_status_scoped,
    format_server_timing_with_desc, redact_header_map, sanitize_header_val, DomainTraceDetail,
    FlightRecorder, MatchStepRecord, ProxyStatusMode, RequestTimeline, RequestTrace, StageOutcome,
    StageSpan, TraceContext,
};
use ferry_transport::HttpKeepAlivePool;
use http::{header, HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

pub(crate) type ProxyBody = BoxBody<Bytes, hyper::Error>;

pub struct EgressServer {
    pub(crate) snapshot: Arc<ArcSwap<CompiledEgressSnapshot>>,
    pub(crate) audit: Arc<ArcSwap<AuditEngine>>,
    pub(crate) metrics: Arc<MetricsStore>,
    pub(crate) recorder: Arc<FlightRecorder>,
    pub(crate) mirror_hub: Arc<MirrorStatsHub>,
    pub(crate) conn_pool: Arc<HttpKeepAlivePool>,
    pub(crate) conn_mgr: Arc<ConnManager>,
    pub(crate) fp_hub: Arc<FpStatsHub>,
}

pub(crate) struct EgressTraceState {
    pub(crate) node_id: String,
    pub(crate) trace_ctx: TraceContext,
    pub(crate) timeline: RequestTimeline,
    pub(crate) match_steps: Vec<MatchStepRecord>,
    pub(crate) policy_name: Option<String>,
    pub(crate) escaper_name: Option<String>,
    pub(crate) escaper_kind: Option<String>,
    pub(crate) dst_host: String,
    pub(crate) dst_port: u16,
    pub(crate) dns_resolved_ips: Vec<String>,
    pub(crate) ssrf_checked: bool,
    pub(crate) ssrf_blocked_ip: Option<String>,
    pub(crate) dialed_addr: Option<String>,
    pub(crate) conn_reused: Option<bool>,
    pub(crate) tunnel_mode: bool,
    pub(crate) mitm_decrypted: bool,
    pub(crate) close_reason: Option<String>,
    pub(crate) parent_proxy_status: Option<String>,
    pub(crate) parent_server_timing: Option<String>,
    pub(crate) dns_source: Option<String>,
    pub(crate) egress_bind: Option<String>,
    pub(crate) tls_mode: Option<String>,
}

impl EgressServer {
    pub fn new(
        snapshot: Arc<ArcSwap<CompiledEgressSnapshot>>,
        audit: Arc<ArcSwap<AuditEngine>>,
        metrics: Arc<MetricsStore>,
    ) -> Arc<Self> {
        Self::with_recorder(snapshot, audit, metrics, Arc::new(FlightRecorder::default()))
    }

    pub fn with_recorder(
        snapshot: Arc<ArcSwap<CompiledEgressSnapshot>>,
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
        snapshot: Arc<ArcSwap<CompiledEgressSnapshot>>,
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
        snapshot: Arc<ArcSwap<CompiledEgressSnapshot>>,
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
        snapshot: Arc<ArcSwap<CompiledEgressSnapshot>>,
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
        snapshot: Arc<ArcSwap<CompiledEgressSnapshot>>,
        audit: Arc<ArcSwap<AuditEngine>>,
        metrics: Arc<MetricsStore>,
        recorder: Arc<FlightRecorder>,
        mirror_hub: Arc<MirrorStatsHub>,
        conn_pool: Arc<HttpKeepAlivePool>,
        conn_mgr: Arc<ConnManager>,
        fp_hub: Arc<FpStatsHub>,
    ) -> Arc<Self> {
        Arc::new(Self {
            snapshot,
            audit,
            metrics,
            recorder,
            mirror_hub,
            conn_pool,
            conn_mgr,
            fp_hub,
        })
    }

    pub fn spawn_listeners(
        self: &Arc<Self>,
        shutdown_rx: &watch::Receiver<bool>,
    ) -> Result<Vec<JoinHandle<()>>, ProxyError> {
        let snap = self.snapshot.load_full();
        let mut handles = Vec::new();

        for (lname, lcfg) in &snap.listeners {
            let addr: SocketAddr = lcfg.addr.parse().map_err(|e| {
                ProxyError::Config(format!("invalid egress listener '{lname}' addr: {e}"))
            })?;
            let srv = Arc::clone(self);
            let name = lname.clone();
            let mut rx = shutdown_rx.clone();

            handles.push(tokio::spawn(async move {
                let tcp = match TcpListener::bind(addr).await {
                    Ok(t) => t,
                    Err(e) => {
                        tracing::error!(listener = %name, addr = %addr, error = %e, "failed binding egress listener");
                        return;
                    }
                };
                tracing::info!(listener = %name, addr = %addr, direction = "egress", "egress proxy listener started");

                loop {
                    tokio::select! {
                        _ = rx.changed() => {
                            if *rx.borrow() { break; }
                        }
                        accept_res = tcp.accept() => {
                            let Ok((stream, peer_addr)) = accept_res else { continue; };
                            let Ok(conn_permit) = srv.conn_mgr.admission().try_acquire(&name, peer_addr.ip()) else {
                                continue;
                            };
                            srv.conn_mgr.tune_tcp(&stream);
                            let local_addr = stream.local_addr().unwrap_or(addr);
                            let srv_c = Arc::clone(&srv);
                            let name_c = name.clone();
                            tokio::spawn(async move {
                                let _conn_permit = conn_permit;
                                srv_c.metrics.inc_conn();
                                let srv_dec = Arc::clone(&srv_c);
                                let io = TokioIo::new(stream);
                                let client = ClientInfo::direct(peer_addr, local_addr);
                                let svc = service_fn(move |req| {
                                    Arc::clone(&srv_c).handle_request(name_c.clone(), client.clone(), req)
                                });
                                let _ = hyper::server::conn::http1::Builder::new()
                                    .preserve_header_case(true)
                                    .title_case_headers(true)
                                    .serve_connection(io, svc)
                                    .with_upgrades()
                                    .await;
                                srv_dec.metrics.dec_conn();
                            });
                        }
                    }
                }
            }));
        }

        Ok(handles)
    }

    async fn handle_request(
        self: Arc<Self>,
        listener_name: String,
        mut client: ClientInfo,
        req: Request<Incoming>,
    ) -> Result<Response<ProxyBody>, std::convert::Infallible> {
        let snap = self.snapshot.load_full();
        let node_id = snap.node_name.clone();
        let trace_ctx = TraceContext::from_headers_verified(
            req.headers(),
            Some(client.real_ip),
            Some(&snap.xray_verifier),
        );
        let Some(listener) = snap.listeners.get(&listener_name) else {
            return Ok(text_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "Egress listener unavailable",
            ));
        };

        let method = req.method().clone();
        let parse_t0 = std::time::Instant::now();
        let (dst_host, dst_port) = match extract_destination(&req) {
            Some(pair) => pair,
            None => {
                let mut resp = text_response(
                    StatusCode::BAD_REQUEST,
                    "Unable to determine egress destination host:port",
                );
                attach_standard_headers(
                    resp.headers_mut(),
                    &node_id,
                    "req-invalid",
                    "EGR_BAD_TARGET",
                    400,
                    None,
                    Some("missing destination authority"),
                    &trace_ctx,
                    &[],
                    0.1,
                    None,
                    None,
                );
                return Ok(resp);
            }
        };

        let target_authority = format_host_port(&dst_host, dst_port);
        let path = if method == Method::CONNECT {
            target_authority.clone()
        } else {
            req.uri().path().to_string()
        };
        let query = req.uri().query().map(ToOwned::to_owned);
        let req_version = req.version();
        let headers = req.headers().clone();

        if snap.fingerprint_cfg.enabled {
            let known_map: std::collections::HashMap<String, String> = snap
                .fingerprint_cfg
                .known_ja4
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            client.fingerprint = evaluate_client_fingerprint(
                None,
                None,
                method.as_str(),
                req_version,
                &target_authority,
                false,
                &headers,
                &known_map,
            );
            self.fp_hub
                .observe(TrafficDirection::Egress, &client.fingerprint);
        }

        let mut ctx = RequestContext::new(
            &listener_name,
            client,
            method.as_str(),
            if method == Method::CONNECT {
                "https"
            } else {
                "http"
            },
            "HTTP/1.1",
            target_authority,
            path,
            query,
            headers,
        );
        // Align request & timeline clock origin to entry `parse_t0` so `sum(stages) <= total`
        ctx.start_time = parse_t0;
        ctx.direction = TrafficDirection::Egress;
        ctx.dst_host = Some(dst_host.clone());
        ctx.dst_port = Some(dst_port);
        ctx.geo = snap
            .geo_resolver
            .resolve(ctx.client.real_ip, &ctx.request_headers, false);

        let mut timeline = RequestTimeline::new(ctx.start_time);
        timeline.end_stage(
            "parse_target",
            parse_t0,
            StageOutcome::Ok,
            Some(format!("{dst_host}:{dst_port}")),
        );

        let mut tstate = EgressTraceState {
            node_id: node_id.clone(),
            trace_ctx: trace_ctx.clone(),
            timeline,
            match_steps: Vec::new(),
            policy_name: None,
            escaper_name: None,
            escaper_kind: None,
            dst_host: dst_host.clone(),
            dst_port,
            dns_resolved_ips: Vec::new(),
            ssrf_checked: false,
            ssrf_blocked_ip: None,
            dialed_addr: None,
            conn_reused: None,
            tunnel_mode: method == Method::CONNECT,
            mitm_decrypted: false,
            close_reason: None,
            parent_proxy_status: None,
            parent_server_timing: None,
            dns_source: None,
            egress_bind: None,
            tls_mode: None,
        };

        // 0. Multi-hop Proxy Loop Detection (`X-Ferry-Via` / `X-Ferry-Hop`)
        if let Some(loop_err) = trace_ctx.check_loop(&node_id, snap.max_hops) {
            ctx.audit_verdict = "BLOCK_PROXY_LOOP".into();
            ctx.response_status = Some(StatusCode::LOOP_DETECTED);
            let mut resp = text_response(StatusCode::LOOP_DETECTED, &loop_err);
            self.finalize_and_record(
                &ctx,
                &mut tstate,
                508,
                "EGR_PROXY_LOOP",
                Some(&loop_err),
                resp.headers_mut(),
            );
            self.record_egress(&ctx, "-", 508, Some("EGR_PROXY_LOOP"));
            return Ok(resp);
        }

        // 1. Proxy-Authorization Basic Auth (if enabled on egress listener)
        if listener.require_auth {
            let t0 = tstate.timeline.begin();
            match verify_proxy_auth(&ctx, listener) {
                Some(user) => {
                    if let Some(gs) = listener.user_groups.get(&user) {
                        ctx.auth_groups = gs.clone();
                    }
                    tstate.timeline.end_stage(
                        "proxy_auth",
                        t0,
                        StageOutcome::Ok,
                        Some(format!("user={user}")),
                    );
                    ctx.auth_user = Some(user);
                }
                None => {
                    tstate.timeline.end_stage(
                        "proxy_auth",
                        t0,
                        StageOutcome::ShortCircuit,
                        Some("missing_or_invalid_credentials".into()),
                    );
                    ctx.audit_verdict = "BLOCK_PROXY_AUTH".into();
                    ctx.response_status = Some(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
                    let mut resp = text_response(
                        StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                        "Proxy Auth Required",
                    );
                    resp.headers_mut().insert(
                        header::PROXY_AUTHENTICATE,
                        HeaderValue::from_static("Basic realm=\"Ferry Egress\""),
                    );
                    self.finalize_and_record(
                        &ctx,
                        &mut tstate,
                        407,
                        "EGR_AUTH_407",
                        Some("Proxy-Authorization required"),
                        resp.headers_mut(),
                    );
                    self.record_egress(&ctx, "-", 407, Some("EGR_AUTH_407"));
                    return Ok(resp);
                }
            }
        }

        // 2. Match Egress Policy (domain allow/deny, port allowlist, Geo/User/Group, Condition DSL)
        let pol_t0 = tstate.timeline.begin();
        let (pol_res, raw_trace) =
            snap.match_policy_with_trace(&listener_name, &dst_host, dst_port, &ctx);
        let policy = match pol_res {
            Ok(p) => {
                if trace_ctx.xray {
                    tstate.match_steps = convert_trace_steps(&raw_trace);
                }
                tstate.timeline.end_stage(
                    "policy_match",
                    pol_t0,
                    StageOutcome::Ok,
                    Some(format!("{} -> {}", p.name, p.escaper_name)),
                );
                p
            }
            Err(err) => {
                tstate.match_steps = convert_trace_steps(&raw_trace);
                let msg = err.to_string();
                let rcode = if msg.contains("denied by egress policy") {
                    "EGR_POLICY_DENY_DOMAIN"
                } else {
                    "EGR_POLICY_NO_MATCH"
                };
                tstate.timeline.end_stage(
                    "policy_match",
                    pol_t0,
                    StageOutcome::ShortCircuit,
                    Some(msg.clone()),
                );
                ctx.audit_verdict = "BLOCK_EGRESS_POLICY".into();
                let sc = err.status_code();
                ctx.response_status = Some(sc);
                let mut resp = text_response(sc, &msg);
                self.finalize_and_record(
                    &ctx,
                    &mut tstate,
                    sc.as_u16(),
                    rcode,
                    Some(&msg),
                    resp.headers_mut(),
                );
                self.record_egress(&ctx, "-", sc.as_u16(), Some(rcode));
                return Ok(resp);
            }
        };
        ctx.route_name = Some(policy.name.clone());
        ctx.escaper_name = Some(policy.escaper_name.clone());
        tstate.policy_name = Some(policy.name.clone());
        tstate.escaper_name = Some(policy.escaper_name.clone());
        tstate.escaper_kind = Some(policy.escaper.kind_str().to_string());

        // 3. Run shared plugin pipeline (e.g., ip_acl, rate_limit)
        for plugin in &policy.plugins {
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
                Ok(PluginAction::ShortCircuit(sresp)) => {
                    if plugin.category() == "fingerprint" {
                        self.fp_hub.inc_blocked();
                    }
                    let sc = sresp.status.as_u16();
                    let rcode = classify_plugin_code("EGR", plugin.category(), sc);
                    tstate.timeline.end_stage(
                        stage_name,
                        pt0,
                        StageOutcome::ShortCircuit,
                        Some(format!("status={sc}")),
                    );
                    ctx.response_status = Some(sresp.status);
                    let mut resp = simple_to_hyper(sresp);
                    self.finalize_and_record(
                        &ctx,
                        &mut tstate,
                        sc,
                        rcode,
                        Some(plugin.name()),
                        resp.headers_mut(),
                    );
                    self.finish_policy_logging(&policy, &ctx, Some(rcode)).await;
                    return Ok(resp);
                }
                Err(err) => {
                    let sc = err.status_code();
                    let msg = err.to_string();
                    tstate.timeline.end_stage(
                        stage_name,
                        pt0,
                        StageOutcome::Error,
                        Some(msg.clone()),
                    );
                    ctx.response_status = Some(sc);
                    let mut resp = text_response(sc, &msg);
                    self.finalize_and_record(
                        &ctx,
                        &mut tstate,
                        sc.as_u16(),
                        "EGR_PLUGIN_ERR",
                        Some(&msg),
                        resp.headers_mut(),
                    );
                    self.finish_policy_logging(&policy, &ctx, Some("EGR_PLUGIN_ERR"))
                        .await;
                    return Ok(resp);
                }
            }
        }

        // 4. Anti-SSRF DNS resolution & private-IP guard (via ferry-escaper)
        let verified_addr = match policy.escaper.as_ref() {
            EgressEscaper::Direct {
                bind_ip,
                interface,
                resolver,
                ..
            } => {
                tstate.egress_bind = Some(match (interface, bind_ip) {
                    (Some(i), Some(b)) => format!("iface={i},bind={b}"),
                    (Some(i), None) => format!("iface={i}"),
                    (None, Some(b)) => format!("bind={b}"),
                    (None, None) => "default".into(),
                });
                let dt0 = tstate.timeline.begin();
                match resolve_and_verify_target_with_resolver(
                    &dst_host,
                    dst_port,
                    policy.block_private_ips,
                    resolver.as_deref(),
                )
                .await
                {
                    Ok(resolved) => {
                        tstate.dns_source = Some(match resolved.dns_cache_hit {
                            Some(true) => format!("{},HIT", resolved.dns_source),
                            Some(false) => format!("{},MISS", resolved.dns_source),
                            None => resolved.dns_source.clone(),
                        });
                        tstate.dns_resolved_ips =
                            resolved.all_ips.iter().map(|ip| ip.to_string()).collect();
                        tstate.ssrf_checked = policy.block_private_ips;
                        tstate.timeline.end_stage(
                            "dns_resolve",
                            dt0,
                            StageOutcome::Ok,
                            Some(format!("ips=[{}]", tstate.dns_resolved_ips.join(","))),
                        );
                        if policy.block_private_ips {
                            let st0 = tstate.timeline.begin();
                            tstate.timeline.end_stage(
                                "anti_ssrf",
                                st0,
                                StageOutcome::Ok,
                                Some("clean_public_ip".into()),
                            );
                        }
                        Some(resolved.chosen)
                    }
                    Err(ssrf_err) => {
                        tstate.dns_resolved_ips = ssrf_err
                            .resolved_ips
                            .iter()
                            .map(|ip| ip.to_string())
                            .collect();
                        tstate.ssrf_checked = policy.block_private_ips;
                        tstate.ssrf_blocked_ip = ssrf_err.blocked_ip.map(|ip| ip.to_string());
                        let msg = ssrf_err.error.to_string();
                        let sc = ssrf_err.error.status_code();
                        let rcode = if matches!(ssrf_err.error, ProxyError::Forbidden(_)) {
                            self.metrics.inc_egress_ssrf_blocked();
                            ctx.audit_verdict = "BLOCK_SSRF".into();
                            tstate.timeline.end_stage(
                                "dns_resolve",
                                dt0,
                                StageOutcome::Ok,
                                Some(format!("ips=[{}]", tstate.dns_resolved_ips.join(","))),
                            );
                            let st0 = tstate.timeline.begin();
                            tstate.timeline.end_stage(
                                "anti_ssrf",
                                st0,
                                StageOutcome::ShortCircuit,
                                Some(msg.clone()),
                            );
                            "EGR_SSRF_PRIVATE_IP"
                        } else {
                            tstate.timeline.end_stage(
                                "dns_resolve",
                                dt0,
                                StageOutcome::Error,
                                Some(msg.clone()),
                            );
                            "EGR_DNS_FAILED"
                        };
                        ctx.response_status = Some(sc);
                        let mut resp = text_response(sc, &msg);
                        self.finalize_and_record(
                            &ctx,
                            &mut tstate,
                            sc.as_u16(),
                            rcode,
                            Some(&msg),
                            resp.headers_mut(),
                        );
                        self.finish_policy_logging(&policy, &ctx, Some(rcode)).await;
                        return Ok(resp);
                    }
                }
            }
            EgressEscaper::ProxyChain { .. } => {
                if policy.block_private_ips {
                    tstate.ssrf_checked = true;
                    let clean_host = strip_ipv6_brackets(&dst_host);
                    if let Ok(ip) = clean_host.parse::<std::net::IpAddr>() {
                        tstate.dns_resolved_ips.push(ip.to_string());
                        if is_private_or_metadata_ip(ip) {
                            let st0 = tstate.timeline.begin();
                            tstate.ssrf_blocked_ip = Some(ip.to_string());
                            let msg = format!("anti-SSRF blocked private/metadata IP {ip}");
                            tstate.timeline.end_stage(
                                "anti_ssrf",
                                st0,
                                StageOutcome::ShortCircuit,
                                Some(msg.clone()),
                            );
                            self.metrics.inc_egress_ssrf_blocked();
                            ctx.audit_verdict = "BLOCK_SSRF".into();
                            ctx.response_status = Some(StatusCode::FORBIDDEN);
                            let mut resp = text_response(StatusCode::FORBIDDEN, &msg);
                            self.finalize_and_record(
                                &ctx,
                                &mut tstate,
                                403,
                                "EGR_SSRF_PRIVATE_IP",
                                Some(&msg),
                                resp.headers_mut(),
                            );
                            self.finish_policy_logging(&policy, &ctx, Some("EGR_SSRF_PRIVATE_IP"))
                                .await;
                            return Ok(resp);
                        }
                    }
                }
                None
            }
            EgressEscaper::Deny { status, message } => {
                ctx.audit_verdict = "BLOCK_ESCAPER_DENY".into();
                ctx.response_status = Some(*status);
                let mut resp = text_response(*status, message);
                self.finalize_and_record(
                    &ctx,
                    &mut tstate,
                    status.as_u16(),
                    "EGR_ESCAPER_DENY",
                    Some(message),
                    resp.headers_mut(),
                );
                self.finish_policy_logging(&policy, &ctx, Some("EGR_ESCAPER_DENY"))
                    .await;
                return Ok(resp);
            }
        };

        // 5. Connect / Forward (with LIFO Keep-Alive connection pooling for Plain HTTP Direct!)
        let connect_meta = ConnectTraceMeta {
            request_id: ctx.request_id.clone(),
            traceparent: trace_ctx.format_traceparent(),
            hop: trace_ctx.hop,
            via: trace_ctx.next_via(&node_id),
            xray: trace_ctx.xray,
            xray_header: trace_ctx.downstream_xray_header(),
        };

        // 5a. HTTPS CONNECT Tunnel
        if method == Method::CONNECT {
            let dial_t0 = tstate.timeline.begin();
            let dial_outcome = match policy
                .escaper
                .connect_with_trace(&dst_host, dst_port, verified_addr, Some(&connect_meta))
                .await
            {
                Ok(out) => {
                    tstate.parent_proxy_status = out.parent_proxy_status.clone();
                    tstate.parent_server_timing = out.parent_server_timing.clone();
                    let dialed = verified_addr
                        .map(|a| a.to_string())
                        .unwrap_or_else(|| {
                            format!("chain->{}", format_host_port(&dst_host, dst_port))
                        });
                    tstate.dialed_addr = Some(dialed.clone());
                    tstate.timeline.end_stage(
                        "escaper_dial",
                        dial_t0,
                        StageOutcome::Ok,
                        Some(dialed),
                    );
                    out
                }
                Err(dial_err) => {
                    tstate.parent_proxy_status = dial_err.parent_proxy_status.clone();
                    tstate.parent_server_timing = dial_err.parent_server_timing.clone();
                    let msg = dial_err.error.to_string();
                    let rcode = if dial_err.parent_status.is_some() {
                        "EGR_CHAIN_PARENT_REJECT"
                    } else if matches!(dial_err.error, ProxyError::UpstreamTimeout { .. }) {
                        "EGR_DIAL_TIMEOUT"
                    } else {
                        "EGR_DIAL_CONNECT_ERR"
                    };
                    let sc = dial_err
                        .parent_status
                        .and_then(|c| StatusCode::from_u16(c).ok())
                        .filter(|s| s.as_u16() >= 400)
                        .unwrap_or_else(|| dial_err.error.status_code());
                    tstate.timeline.end_stage(
                        "escaper_dial",
                        dial_t0,
                        StageOutcome::Error,
                        Some(msg.clone()),
                    );
                    ctx.response_status = Some(sc);
                    let mut resp = text_response(sc, &msg);
                    self.finalize_and_record(
                        &ctx,
                        &mut tstate,
                        sc.as_u16(),
                        rcode,
                        Some(&msg),
                        resp.headers_mut(),
                    );
                    self.finish_policy_logging(&policy, &ctx, Some(rcode)).await;
                    return Ok(resp);
                }
            };
            let upstream_stream = dial_outcome.stream;
            self.conn_mgr.tune_tcp(&upstream_stream);
            ctx.upstream_addr = tstate.dialed_addr.clone();

            let mitm_decision = snap.mitm.decide(&dst_host, policy.mitm);
            let mitm_pair = if mitm_decision == MitmDecision::Decrypt {
                match (snap.cert_agent.clone(), snap.mitm.upstream_tls.clone()) {
                    (Some(cert_agent), Some(up_tls)) => {
                        tstate.mitm_decrypted = true;
                        tstate.tls_mode = Some(format!("mitm({})", cert_agent.mode()));
                        ctx.add_tag("mitm:selective");
                        Some((cert_agent, up_tls))
                    }
                    _ => None,
                }
            } else {
                if mitm_decision == MitmDecision::BypassPinned {
                    tstate.tls_mode = Some("bypass_pinned".into());
                    ctx.add_tag("mitm:bypass_pinned");
                } else {
                    tstate.tls_mode = Some("passthrough".into());
                }
                None
            };

            let mut resp = Response::builder()
                .status(StatusCode::OK)
                .body(full_body(Bytes::new()))
                .unwrap();

            // Attach X-Request-Id, and on X-Ray (Level 1/2/3) or parent headers attach progressive diagnostic headers on CONNECT 200!
            inject_egress_trace_headers(
                &ctx,
                &tstate,
                200,
                "OK",
                None,
                tstate.timeline.total_ms(),
                resp.headers_mut(),
            );
            let captured_resp_headers = resp.headers().clone();

            let srv_c = Arc::clone(&self);
            let pol_c = Arc::clone(&policy);
            let snap_c = Arc::clone(&snap);
            let sniff_connect =
                snap.fingerprint_cfg.enabled && snap.fingerprint_cfg.egress_connect_sniff;
            let known_ja4_clone = snap.fingerprint_cfg.known_ja4.clone();
            ctx.response_status = Some(StatusCode::OK);
            tokio::spawn(async move {
                let relay_t0 = tstate.timeline.begin();
                match hyper::upgrade::on(req).await {
                    Ok(upgraded) => {
                        if let Some((cert_agent, upstream_tls)) = mitm_pair {
                            let mctx = MitmTunnelContext {
                                listener_name: ctx.listener_name.clone(),
                                base_client: ctx.client.clone(),
                                geo: ctx.geo.clone(),
                                auth_user: ctx.auth_user.clone(),
                                auth_groups: ctx.auth_groups.clone(),
                                tenant_id: ctx.tenant_id.clone(),
                                dst_host: tstate.dst_host.clone(),
                                dst_port: tstate.dst_port,
                                verified_addr,
                                outer_ctx: ctx,
                                outer_tstate: tstate,
                                outer_resp_headers: captured_resp_headers,
                                policy: pol_c,
                                snap: snap_c,
                                cert_agent,
                                upstream_tls,
                            };
                            serve_selective_mitm_tunnel(
                                srv_c,
                                upgraded,
                                upstream_stream,
                                mctx,
                                relay_t0,
                            )
                            .await;
                            return;
                        }
                        let mut client_io = TokioIo::new(upgraded);
                        let mut up_io = upstream_stream;
                        let tracked = srv_c.conn_mgr.registry().register(RegisterConnSpec {
                            protocol: ConnProtocol::EgressConnect,
                            direction: TrafficDirection::Egress,
                            listener: ctx.listener_name.clone(),
                            tenant: ctx.tenant_id.clone(),
                            route_or_policy: Some(pol_c.name.clone()),
                            client_ip: ctx.client.real_ip,
                            auth_user: ctx.auth_user.clone(),
                            target: format_host_port(&tstate.dst_host, tstate.dst_port),
                            ja4: None,
                        });
                        let rcfg = srv_c.conn_mgr.relay_config();
                        let hard_stop = srv_c.conn_mgr.drain().subscribe_hard_stop();
                        let mut sniffed_tls = None;
                        let outcome = relay_bidirectional_managed_with_sniff(
                            &mut client_io,
                            &mut up_io,
                            &tracked,
                            &rcfg,
                            hard_stop,
                            |chunk| {
                                if sniff_connect {
                                    if let Some(tfp) = parse_tls_client_hello(chunk) {
                                        tracked.set_ja4(tfp.ja4.clone());
                                        srv_c.fp_hub.observe_egress_connect_ja4(
                                            &tfp.ja4,
                                            tfp.sni.is_some(),
                                        );
                                        sniffed_tls = Some(tfp);
                                    }
                                }
                            },
                        )
                        .await;
                        if let Some(tfp) = sniffed_tls {
                            if let Some(label) = known_ja4_clone.get(&tfp.ja4) {
                                ctx.client.fingerprint.client_family = label.clone();
                            }
                            ctx.client.tls_sni = tfp.sni.clone();
                            ctx.client.tls_alpn = tfp.alpn.clone();
                            ctx.client.tls_version = Some(tfp.tls_version_label);
                            ctx.client.fingerprint.ja4 = Some(tfp.ja4);
                            ctx.client.fingerprint.ja3 = Some(tfp.ja3);
                            ctx.client.fingerprint.tls_has_grease = tfp.has_grease;
                            ctx.client.fingerprint.direct_ip_tls = tfp.sni.is_none();
                        }
                        ctx.bytes_in = outcome.bytes_in;
                        ctx.bytes_out = outcome.bytes_out;
                        let close_reason = outcome.close_reason;
                        tstate.close_reason = Some(close_reason.clone());
                        tstate.timeline.end_stage(
                            "tunnel_relay",
                            relay_t0,
                            StageOutcome::Ok,
                            Some(format!(
                                "tx={}B rx={}B close={}",
                                ctx.bytes_in, ctx.bytes_out, close_reason
                            )),
                        );
                        srv_c.audit.load_full().record_egress_departure(
                            &ctx,
                            &pol_c.escaper_name,
                            200,
                            ctx.bytes_in,
                            ctx.bytes_out,
                        );
                        srv_c.record_trace_snapshot(
                            &ctx,
                            &tstate,
                            200,
                            "OK",
                            None,
                            &captured_resp_headers,
                        );
                        srv_c.finish_policy_logging(&pol_c, &ctx, None).await;
                    }
                    Err(e) => {
                        tracing::debug!(error = %e, "CONNECT upgrade failed");
                    }
                }
            });
            return Ok(resp);
        }

        // 5b. Plain HTTP Forward Proxy
        let mut body_bytes = match req.into_body().collect().await {
            Ok(c) => c.to_bytes(),
            Err(e) => {
                return Ok(text_response(StatusCode::BAD_REQUEST, &e.to_string()));
            }
        };
        ctx.bytes_in = body_bytes.len() as u64;

        // Outbound Body Plugin Pipeline (Prompt DLP Masking/Blocking & LLM Token Quota!)
        for plugin in &policy.plugins {
            if !plugin.matches(&ctx) {
                continue;
            }
            let pbt0 = tstate.timeline.begin();
            let stage_name = format!("plugin_body:{}", plugin.name());
            match plugin
                .on_request_body_chunk(&mut ctx, &mut body_bytes, true)
                .await
            {
                Ok(PluginAction::Continue) => {
                    if matches!(plugin.category(), "dlp" | "llm_quota" | "waf") {
                        tstate
                            .timeline
                            .end_stage(stage_name, pbt0, StageOutcome::Ok, None);
                    }
                }
                Ok(PluginAction::ShortCircuit(sresp)) => {
                    if plugin.category() == "fingerprint" {
                        self.fp_hub.inc_blocked();
                    }
                    let sc = sresp.status.as_u16();
                    let rcode = classify_plugin_code("EGR", plugin.category(), sc);
                    tstate.timeline.end_stage(
                        stage_name,
                        pbt0,
                        StageOutcome::ShortCircuit,
                        Some(format!("status={sc} code={rcode}")),
                    );
                    ctx.response_status = Some(sresp.status);
                    let mut resp = simple_to_hyper(sresp);
                    self.finalize_and_record(
                        &ctx,
                        &mut tstate,
                        sc,
                        rcode,
                        Some(&ctx.audit_verdict),
                        resp.headers_mut(),
                    );
                    self.finish_policy_logging(&policy, &ctx, Some(rcode)).await;
                    return Ok(resp);
                }
                Err(err) => {
                    let sc = err.status_code();
                    let msg = err.to_string();
                    tstate
                        .timeline
                        .end_stage(stage_name, pbt0, StageOutcome::Error, Some(msg.clone()));
                    ctx.response_status = Some(sc);
                    let mut resp = text_response(sc, &msg);
                    self.finalize_and_record(
                        &ctx,
                        &mut tstate,
                        sc.as_u16(),
                        "EGR_PLUGIN_ERR",
                        Some(&msg),
                        resp.headers_mut(),
                    );
                    self.finish_policy_logging(&policy, &ctx, Some("EGR_PLUGIN_ERR"))
                        .await;
                    return Ok(resp);
                }
            }
        }

        // Global `[audit.dlp]` Outbound Payload Guard (linked with `ferry-audit` WORM chain!)
        if let AuditDecision::Block(sresp) =
            self.audit
                .load_full()
                .audit_egress_payload(&mut ctx, &policy.escaper_name, &mut body_bytes)
        {
            let sc = sresp.status.as_u16();
            ctx.response_status = Some(sresp.status);
            let mut resp = simple_to_hyper(sresp);
            self.finalize_and_record(
                &ctx,
                &mut tstate,
                sc,
                "EGR_DLP_BLOCK",
                Some(&ctx.audit_verdict),
                resp.headers_mut(),
            );
            self.finish_policy_logging(&policy, &ctx, Some("EGR_DLP_BLOCK"))
                .await;
            return Ok(resp);
        }

        let mut mirror_handle = if !policy.mirror_fanout.is_empty() {
            Some(policy.mirror_fanout.dispatch(
                &policy.name,
                &ctx,
                &body_bytes,
                &self.mirror_hub,
                Some(&self.metrics),
            ))
        } else {
            None
        };

        let build_egress_req = |b: Bytes| -> Request<Full<Bytes>> {
            let path_and_query = ctx.full_uri_path();
            let uri: Uri = path_and_query
                .parse()
                .unwrap_or_else(|_| Uri::from_static("/"));
            let mut out_req = Request::builder().method(method.clone()).uri(uri);
            for (k, v) in &ctx.request_headers {
                let lower = k.as_str().to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "proxy-authorization"
                        | "proxy-connection"
                        | "connection"
                        | "keep-alive"
                        | "x-ferry-hop"
                        | "x-ferry-via"
                        | "x-ferry-trace"
                ) {
                    continue;
                }
                out_req = out_req.header(k, v);
            }
            if !ctx.request_headers.contains_key(header::HOST) {
                let host_val = if dst_host.contains(':') {
                    format!("[{dst_host}]")
                } else {
                    dst_host.clone()
                };
                out_req = out_req.header(header::HOST, host_val);
            }
            out_req = out_req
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
                    trace_ctx.next_via(&node_id),
                );
            if let Some(xh) = trace_ctx.downstream_xray_header() {
                out_req = out_req.header(HeaderName::from_static("x-ferry-trace"), xh);
            }
            out_req.body(Full::new(b)).unwrap()
        };

        let pool_key_opt = match (verified_addr, policy.escaper.as_ref()) {
            (Some(vaddr), EgressEscaper::Direct { .. }) => {
                Some(format!("egress://{}:{vaddr}", policy.escaper_name))
            }
            _ => None,
        };

        // Fast path: reuse warm Keep-Alive connection keyed by Anti-SSRF-verified SocketAddr
        let mut reused_resp_opt = None;
        if let Some(ref pool_key) = pool_key_opt {
            if let Some(mut pooled_sender) = self.conn_pool.checkout(pool_key) {
                let reuse_t0 = tstate.timeline.begin();
                if let Ok(resp) = pooled_sender
                    .send_request(build_egress_req(body_bytes.clone()))
                    .await
                {
                    let dialed = verified_addr.map(|a| a.to_string()).unwrap_or_default();
                    tstate.dialed_addr = Some(dialed.clone());
                    tstate.timeline.end_stage(
                        "escaper_dial",
                        reuse_t0,
                        StageOutcome::Ok,
                        Some(format!("{dialed} (reused=true)")),
                    );
                    reused_resp_opt = Some((resp, pooled_sender, reuse_t0, true));
                }
            }
        }

        let (resp, sender, fwd_t0, reused) = if let Some(hit) = reused_resp_opt {
            hit
        } else {
            if pool_key_opt.is_some() {
                self.conn_pool.record_miss();
            }
            let dial_t0 = tstate.timeline.begin();
            let dial_outcome = match policy
                .escaper
                .connect_with_trace(&dst_host, dst_port, verified_addr, Some(&connect_meta))
                .await
            {
                Ok(out) => {
                    tstate.parent_proxy_status = out.parent_proxy_status.clone();
                    tstate.parent_server_timing = out.parent_server_timing.clone();
                    let dialed = verified_addr
                        .map(|a| a.to_string())
                        .unwrap_or_else(|| {
                            format!("chain->{}", format_host_port(&dst_host, dst_port))
                        });
                    tstate.dialed_addr = Some(dialed.clone());
                    tstate.timeline.end_stage(
                        "escaper_dial",
                        dial_t0,
                        StageOutcome::Ok,
                        Some(dialed),
                    );
                    out
                }
                Err(dial_err) => {
                    tstate.parent_proxy_status = dial_err.parent_proxy_status.clone();
                    tstate.parent_server_timing = dial_err.parent_server_timing.clone();
                    let msg = dial_err.error.to_string();
                    let rcode = if dial_err.parent_status.is_some() {
                        "EGR_CHAIN_PARENT_REJECT"
                    } else if matches!(dial_err.error, ProxyError::UpstreamTimeout { .. }) {
                        "EGR_DIAL_TIMEOUT"
                    } else {
                        "EGR_DIAL_CONNECT_ERR"
                    };
                    let sc = dial_err
                        .parent_status
                        .and_then(|c| StatusCode::from_u16(c).ok())
                        .filter(|s| s.as_u16() >= 400)
                        .unwrap_or_else(|| dial_err.error.status_code());
                    tstate.timeline.end_stage(
                        "escaper_dial",
                        dial_t0,
                        StageOutcome::Error,
                        Some(msg.clone()),
                    );
                    ctx.response_status = Some(sc);
                    let mut resp = text_response(sc, &msg);
                    self.finalize_and_record(
                        &ctx,
                        &mut tstate,
                        sc.as_u16(),
                        rcode,
                        Some(&msg),
                        resp.headers_mut(),
                    );
                    self.finish_policy_logging(&policy, &ctx, Some(rcode)).await;
                    return Ok(resp);
                }
            };

            let out_req = build_egress_req(body_bytes);
            let fwd_t0 = tstate.timeline.begin();
            let mut sender = match self
                .conn_pool
                .handshake_stream(dial_outcome.stream, &dst_host, false)
                .await
            {
                Ok(s) => s,
                Err(e) => {
                    ctx.upstream_addr = tstate.dialed_addr.clone();
                    let msg = e.to_string();
                    tstate.timeline.end_stage(
                        "http_forward",
                        fwd_t0,
                        StageOutcome::Error,
                        Some(msg.clone()),
                    );
                    ctx.response_status = Some(StatusCode::BAD_GATEWAY);
                    let mut resp = text_response(StatusCode::BAD_GATEWAY, &msg);
                    self.finalize_and_record(
                        &ctx,
                        &mut tstate,
                        502,
                        "EGR_UPSTREAM_PROTOCOL",
                        Some(&msg),
                        resp.headers_mut(),
                    );
                    self.finish_policy_logging(&policy, &ctx, Some("EGR_UPSTREAM_PROTOCOL"))
                        .await;
                    return Ok(resp);
                }
            };

            match sender.send_request(out_req).await {
                Ok(r) => (r, sender, fwd_t0, false),
                Err(e) => {
                    ctx.upstream_addr = tstate.dialed_addr.clone();
                    let msg = e.to_string();
                    tstate.timeline.end_stage(
                        "http_forward",
                        fwd_t0,
                        StageOutcome::Error,
                        Some(msg.clone()),
                    );
                    ctx.response_status = Some(StatusCode::BAD_GATEWAY);
                    let mut resp = text_response(StatusCode::BAD_GATEWAY, &msg);
                    self.finalize_and_record(
                        &ctx,
                        &mut tstate,
                        502,
                        "EGR_UPSTREAM_PROTOCOL",
                        Some(&msg),
                        resp.headers_mut(),
                    );
                    self.finish_policy_logging(&policy, &ctx, Some("EGR_UPSTREAM_PROTOCOL"))
                        .await;
                    return Ok(resp);
                }
            }
        };
        tstate.conn_reused = Some(reused);
        ctx.upstream_addr = tstate.dialed_addr.clone();

        let sc = resp.status();
        ctx.response_status = Some(sc);
        let (parts, body) = resp.into_parts();
        let bytes = body
            .collect()
            .await
            .map(|c| c.to_bytes())
            .unwrap_or_default();
        if let Some(pool_key) = pool_key_opt {
            self.conn_pool.put_back(pool_key, sender, &parts.headers);
        }
        ctx.bytes_out = bytes.len() as u64;
        if let Some(mh) = mirror_handle.take() {
            mh.notify_primary(sc.as_u16(), ctx.elapsed_ms(), &bytes);
        }
        tstate.timeline.end_stage(
            "http_forward",
            fwd_t0,
            StageOutcome::Ok,
            Some(format!(
                "status={} bytes={} reused={reused}",
                sc.as_u16(),
                ctx.bytes_out
            )),
        );

        // Merge any upstream Proxy-Status / Server-Timing returned by a downstream HTTP hop
        if tstate.parent_proxy_status.is_none() {
            tstate.parent_proxy_status = parts
                .headers
                .get("proxy-status")
                .and_then(|v| v.to_str().ok())
                .map(ToOwned::to_owned);
        }
        if tstate.parent_server_timing.is_none() {
            tstate.parent_server_timing = parts
                .headers
                .get("server-timing")
                .and_then(|v| v.to_str().ok())
                .map(ToOwned::to_owned);
        }

        self.audit.load_full().record_egress_departure(
            &ctx,
            &policy.escaper_name,
            parts.status.as_u16(),
            ctx.bytes_in,
            ctx.bytes_out,
        );
        let mut rebuilt = Response::from_parts(parts, full_body(bytes));
        rebuilt.headers_mut().remove(header::TRANSFER_ENCODING);
        self.finalize_and_record(
            &ctx,
            &mut tstate,
            sc.as_u16(),
            "OK",
            None,
            rebuilt.headers_mut(),
        );
        self.finish_policy_logging(&policy, &ctx, None).await;
        Ok(rebuilt)
    }

    pub(crate) fn finalize_and_record(
        &self,
        ctx: &RequestContext,
        tstate: &mut EgressTraceState,
        status: u16,
        reason_code: &str,
        detail: Option<&str>,
        resp_headers: &mut HeaderMap,
    ) {
        if self.conn_mgr.drain().is_draining() {
            resp_headers.insert(header::CONNECTION, HeaderValue::from_static("close"));
        }
        let total_ms = tstate.timeline.total_ms();
        inject_egress_trace_headers(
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

    pub(crate) fn record_trace_snapshot(
        &self,
        ctx: &RequestContext,
        tstate: &EgressTraceState,
        status: u16,
        reason_code: &str,
        detail: Option<&str>,
        resp_headers: &HeaderMap,
    ) {
        self.recorder.observe_outcome("egress", reason_code);
        let total_ms = tstate.timeline.total_ms();
        let triggers = self.recorder.should_record(
            status,
            total_ms,
            reason_code,
            tstate.trace_ctx.xray,
            false,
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
            direction: TrafficDirection::Egress,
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
            domain_detail: DomainTraceDetail::Egress {
                policy: tstate.policy_name.clone(),
                escaper: tstate.escaper_name.clone(),
                escaper_kind: tstate.escaper_kind.clone(),
                dst_host: tstate.dst_host.clone(),
                dst_port: tstate.dst_port,
                dns_resolved_ips: tstate.dns_resolved_ips.clone(),
                ssrf_checked: tstate.ssrf_checked,
                ssrf_blocked_ip: tstate.ssrf_blocked_ip.clone(),
                dialed_addr: tstate.dialed_addr.clone(),
                tunnel_mode: tstate.tunnel_mode,
                mitm_decrypted: tstate.mitm_decrypted,
                close_reason: tstate.close_reason.clone(),
                parent_proxy_status: tstate.parent_proxy_status.clone(),
                parent_server_timing: tstate.parent_server_timing.clone(),
            },
            redacted_req_headers: redact_header_map(&ctx.request_headers),
            redacted_resp_headers: redact_header_map(resp_headers),
        });
    }

    pub(crate) fn record_egress(
        &self,
        ctx: &RequestContext,
        policy: &str,
        status: u16,
        blocked_reason: Option<&str>,
    ) {
        self.metrics.record_directed_request(
            "egress",
            &ctx.request_id,
            &ctx.tenant_id,
            policy,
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
    }

    pub(crate) async fn finish_policy_logging(
        &self,
        policy: &CompiledEgressPolicy,
        ctx: &RequestContext,
        blocked_reason: Option<&str>,
    ) {
        let status = ctx.response_status.map(|s| s.as_u16()).unwrap_or(500);
        self.record_egress(ctx, &policy.name, status, blocked_reason);
        for p in &policy.plugins {
            if p.matches(ctx) {
                p.on_logging(ctx).await;
            }
        }
    }
}

fn inject_egress_trace_headers(
    ctx: &RequestContext,
    tstate: &EgressTraceState,
    status: u16,
    reason_code: &str,
    detail: Option<&str>,
    total_ms: f64,
    headers: &mut HeaderMap,
) {
    let next_hop_str = tstate.dialed_addr.clone().unwrap_or_else(|| {
        if tstate.escaper_kind.as_deref() == Some("deny") {
            "deny".to_string()
        } else {
            format_host_port(&tstate.dst_host, tstate.dst_port)
        }
    });
    attach_standard_headers(
        headers,
        &tstate.node_id,
        &ctx.request_id,
        reason_code,
        status,
        Some(&next_hop_str),
        detail,
        &tstate.trace_ctx,
        tstate.timeline.stages(),
        total_ms,
        tstate.parent_proxy_status.as_deref(),
        tstate.parent_server_timing.as_deref(),
    );

    let lvl = tstate.trace_ctx.xray_level;
    if lvl >= 2 {
        let conn_str = if tstate.tunnel_mode && status == 200 {
            if tstate.mitm_decrypted {
                "mitm_tunnel"
            } else if ctx.tags.iter().any(|t| t == "mitm:bypass_pinned") {
                "tunnel(bypass_pinned)"
            } else {
                "tunnel"
            }
        } else if tstate.mitm_decrypted {
            match tstate.conn_reused {
                Some(true) => "mitm_reused",
                Some(false) => "mitm_new",
                None => "mitm",
            }
        } else {
            match tstate.conn_reused {
                Some(true) => "reused",
                Some(false) => "new",
                None => "none",
            }
        };
        let ssrf_str = if tstate.ssrf_checked {
            "checked"
        } else {
            "bypass"
        };
        let diag = sanitize_header_val(&format!(
            "hop={} listener={} policy={} escaper={}({}) dst={} conn={} ssrf={}",
            tstate.trace_ctx.hop,
            ctx.listener_name,
            tstate.policy_name.as_deref().unwrap_or("-"),
            tstate.escaper_name.as_deref().unwrap_or("-"),
            tstate.escaper_kind.as_deref().unwrap_or("-"),
            format_host_port(&tstate.dst_host, tstate.dst_port),
            conn_str,
            ssrf_str,
        ));
        if let Ok(v) = HeaderValue::from_str(&diag) {
            headers.insert(HeaderName::from_static("x-ferry-diag"), v);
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
            headers.insert(HeaderName::from_static("x-ferry-diag-client"), v);
        }
        let match_diag =
            format_match_steps_compact(&tstate.match_steps, Some(&tstate.dns_resolved_ips));
        if let Ok(v) = HeaderValue::from_str(&match_diag) {
            headers.insert(HeaderName::from_static("x-ferry-diag-match"), v);
        }
    }
    if lvl >= 4 {
        let net_diag = format!(
            "dns={} egress={} tls={} dialed={}",
            tstate.dns_source.as_deref().unwrap_or("-"),
            tstate.egress_bind.as_deref().unwrap_or("default"),
            tstate.tls_mode.as_deref().unwrap_or(if tstate.tunnel_mode {
                "passthrough"
            } else {
                "plain"
            }),
            tstate.dialed_addr.as_deref().unwrap_or("-"),
        );
        if let Ok(v) = HeaderValue::from_str(&net_diag) {
            headers.insert(HeaderName::from_static("x-ferry-diag-net"), v);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn attach_standard_headers(
    headers: &mut HeaderMap,
    node_id: &str,
    request_id: &str,
    reason_code: &str,
    status: u16,
    next_hop: Option<&str>,
    detail: Option<&str>,
    trace_ctx: &TraceContext,
    stages: &[StageSpan],
    total_ms: f64,
    parent_proxy_status: Option<&str>,
    parent_server_timing: Option<&str>,
) {
    let lvl = trace_ctx.xray_level;
    if let Ok(v) = HeaderValue::from_str(request_id) {
        headers.insert(HeaderName::from_static("x-request-id"), v);
    }
    if status >= 400 || reason_code != "OK" || parent_proxy_status.is_some() || lvl >= 1 {
        let mode = if lvl >= 1 {
            ProxyStatusMode::Verbose
        } else {
            ProxyStatusMode::Safe
        };
        let ps = format_proxy_status_scoped(
            mode,
            node_id,
            request_id,
            reason_code,
            status,
            next_hop,
            detail,
            parent_proxy_status,
        );
        if let Ok(v) = HeaderValue::from_str(&ps) {
            headers.insert(HeaderName::from_static("proxy-status"), v);
        }
    }
    if lvl >= 1 {
        if let Ok(v) = HeaderValue::from_str(&trace_ctx.trace_id) {
            headers.insert(HeaderName::from_static("x-trace-id"), v);
        }
        let st = format_server_timing_with_desc(
            node_id,
            stages,
            total_ms,
            parent_server_timing,
            lvl >= 2,
        );
        if let Ok(v) = HeaderValue::from_str(&st) {
            headers.insert(HeaderName::from_static("server-timing"), v);
        }
    }
}

pub(crate) fn classify_plugin_code(prefix: &str, category: &str, status: u16) -> &'static str {
    match (prefix, category, status) {
        (_, "ip_acl", _) => "EGR_IP_ACL_DENY",
        (_, "dlp", _) => "EGR_DLP_BLOCK",
        (_, "fingerprint", _) => "EGR_FP_BLOCKED",
        (_, "llm_quota", _) => "EGR_LLM_TPM_LIMITED",
        (_, "rate_limit", _) | (_, _, 429) => "EGR_RATE_LIMITED",
        (_, "waf", _) => "EGR_WAF_BLOCK",
        _ => "EGR_PLUGIN_BLOCK",
    }
}

fn verify_proxy_auth(ctx: &RequestContext, listener: &CompiledEgressListener) -> Option<String> {
    let hdr = ctx.header_str("proxy-authorization")?;
    let encoded = hdr.strip_prefix("Basic ")?;
    let decoded = STANDARD.decode(encoded.trim()).ok()?;
    let pair = String::from_utf8(decoded).ok()?;
    let (u, p) = pair.split_once(':')?;
    if listener.users.get(u).map(|s| s == p).unwrap_or(false) {
        Some(u.to_string())
    } else {
        None
    }
}

pub(crate) fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn strip_ipv6_brackets(host: &str) -> String {
    host.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string()
}

fn parse_host_header(host_hdr: &str, default_port: u16) -> (String, u16) {
    let trimmed = host_hdr.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((v6, after)) = rest.split_once(']') {
            if let Some(port_str) = after.strip_prefix(':') {
                if let Ok(port) = port_str.parse::<u16>() {
                    return (v6.to_string(), port);
                }
            }
            return (v6.to_string(), default_port);
        }
    }
    if trimmed.matches(':').count() > 1 {
        return (trimmed.to_string(), default_port);
    }
    if let Some((h, p)) = trimmed.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (h.to_string(), port);
        }
    }
    (trimmed.to_string(), default_port)
}

fn extract_destination(req: &Request<Incoming>) -> Option<(String, u16)> {
    if req.method() == Method::CONNECT {
        let auth = req.uri().authority()?;
        let host = strip_ipv6_brackets(auth.host());
        let port = auth.port_u16().unwrap_or(443);
        return Some((host, port));
    }
    if let Some(auth) = req.uri().authority() {
        let host = strip_ipv6_brackets(auth.host());
        let default_port = if req.uri().scheme_str() == Some("https") {
            443
        } else {
            80
        };
        let port = auth.port_u16().unwrap_or(default_port);
        return Some((host, port));
    }
    let host_hdr = req.headers().get(header::HOST)?.to_str().ok()?;
    Some(parse_host_header(host_hdr, 80))
}

pub(crate) fn full_body(b: Bytes) -> ProxyBody {
    Full::new(b).map_err(|never| match never {}).boxed()
}

pub(crate) fn text_response(status: StatusCode, msg: &str) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(full_body(Bytes::from(msg.to_string())))
        .unwrap()
}

pub(crate) fn simple_to_hyper(sresp: SimpleResponse) -> Response<ProxyBody> {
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
    fn test_parse_host_header_ipv4_ipv6_and_domain() {
        assert_eq!(parse_host_header("ifconfig.io", 80), ("ifconfig.io".into(), 80));
        assert_eq!(
            parse_host_header("ifconfig.io:8080", 80),
            ("ifconfig.io".into(), 8080)
        );
        assert_eq!(parse_host_header("1.1.1.1", 80), ("1.1.1.1".into(), 80));
        assert_eq!(parse_host_header("1.1.1.1:443", 80), ("1.1.1.1".into(), 443));
        assert_eq!(
            parse_host_header("[2606:4700:4700::1111]", 80),
            ("2606:4700:4700::1111".into(), 80)
        );
        assert_eq!(
            parse_host_header("[2606:4700:4700::1111]:8443", 80),
            ("2606:4700:4700::1111".into(), 8443)
        );
        assert_eq!(
            parse_host_header("2606:4700:4700::1111", 80),
            ("2606:4700:4700::1111".into(), 80)
        );
        assert_eq!(
            format_host_port("2606:4700:4700::1111", 443),
            "[2606:4700:4700::1111]:443"
        );
        assert_eq!(format_host_port("1.1.1.1", 80), "1.1.1.1:80");
    }
}
