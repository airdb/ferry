use crate::engine::FerryEngine;
use crate::rbac::AuthVerdict;
use bytes::Bytes;
use ferry_conn::{KillFilter, KillReason};
use ferry_core::{merge_consecutive_slashes, SecurityPosture};
use ferry_egress::{EgressEscaper, EgressSimulateRequest};
use ferry_ingress::{SimulateRequest, Upstream};
use ferry_trace::{RequestTrace, TapFilter};
use http::{header, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming};
use serde::Serialize;
use std::collections::BTreeMap;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::mpsc;

type BoxBody = http_body_util::combinators::BoxBody<Bytes, std::convert::Infallible>;

struct ChannelBody {
    rx: mpsc::Receiver<Bytes>,
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.rx
            .poll_recv(cx)
            .map(|opt| opt.map(|b| Ok(Frame::data(b))))
    }
}

fn full_box(bytes: impl Into<Bytes>) -> BoxBody {
    Full::new(bytes.into()).boxed()
}

#[derive(Serialize)]
struct IngressListenerSummary {
    name: String,
    addr: String,
    tls: bool,
    ssl_reject_handshake: bool,
    proxy_protocol: bool,
}

#[derive(Serialize)]
struct RouteSummary {
    name: String,
    listener: String,
    tenant: String,
    hosts: Vec<String>,
    path_prefix: Option<String>,
    path_exact: Option<String>,
    priority: i32,
    buffering: String,
    countries: Vec<String>,
    regions: Vec<String>,
    users: Vec<String>,
    groups: Vec<String>,
    condition: Option<String>,
    upstream: String,
    mirror_upstream: Option<String>,
    plugins: Vec<String>,
}

#[derive(Serialize)]
struct UpstreamTargetSummary {
    addr: String,
    weight: u32,
    healthy: bool,
    active_conns: u64,
}

#[derive(Serialize)]
struct UpstreamSummary {
    name: String,
    kind: String,
    lb: Option<String>,
    gslb: BTreeMap<String, u32>,
    subclusters: BTreeMap<String, Vec<UpstreamTargetSummary>>,
}

#[derive(Serialize)]
struct IngressOverview {
    listeners: Vec<IngressListenerSummary>,
    tenants: Vec<String>,
    routes: Vec<RouteSummary>,
    upstreams: Vec<UpstreamSummary>,
}

#[derive(Serialize)]
struct EgressListenerSummary {
    name: String,
    addr: String,
    protocol: String,
    require_auth: bool,
    users_count: usize,
}

#[derive(Serialize)]
struct EgressPolicySummary {
    name: String,
    listener: String,
    priority: i32,
    allow_domains: Vec<String>,
    deny_domains: Vec<String>,
    allow_ports: Vec<u16>,
    block_private_ips: bool,
    countries: Vec<String>,
    regions: Vec<String>,
    users: Vec<String>,
    groups: Vec<String>,
    condition: Option<String>,
    escaper: String,
    plugins: Vec<String>,
}

#[derive(Serialize)]
struct EgressEscaperSummary {
    name: String,
    kind: String,
    detail: String,
}

#[derive(Serialize)]
struct EgressOverview {
    listeners: Vec<EgressListenerSummary>,
    policies: Vec<EgressPolicySummary>,
    escapers: Vec<EgressEscaperSummary>,
}

pub async fn handle_admin_request(
    engine: Arc<FerryEngine>,
    req: Request<Incoming>,
) -> Response<BoxBody> {
    let path = merge_consecutive_slashes(req.uri().path()).0.into_owned();
    let query_str = req.uri().query().unwrap_or("").to_string();
    let method = req.method().clone();

    // Enforce Admin Control Plane Authentication & 4-Role RBAC (`admin` | `ops` | `sec` | `auditor`)
    let rbac = engine.admin_rbac();
    let principal = match rbac.verify(&method, &path, req.headers()) {
        AuthVerdict::Allow(p) => p,
        AuthVerdict::Unauthorized(msg) => {
            let mut resp = json_response(
                StatusCode::UNAUTHORIZED,
                &serde_json::json!({
                    "error": "unauthorized",
                    "detail": msg,
                }),
            );
            resp.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"Ferry Admin Control Plane\""),
            );
            return resp;
        }
        AuthVerdict::Forbidden {
            principal,
            required_hint,
        } => {
            return json_response(
                StatusCode::FORBIDDEN,
                &serde_json::json!({
                    "error": "forbidden",
                    "subject": principal.subject,
                    "role": principal.role.as_str(),
                    "detail": format!(
                        "role '{}' is not permitted to invoke {} {} ({})",
                        principal.role.as_str(),
                        method,
                        path,
                        required_hint
                    ),
                }),
            );
        }
    };

    if let Some(trace_id) = path.strip_prefix("/api/traces/") {
        if method == Method::GET
            && !trace_id.is_empty()
            && !matches!(trace_id, "tap" | "summary")
        {
            let spans = engine.recorder().get_by_id(trace_id);
            if spans.is_empty() {
                return json_response(
                    StatusCode::NOT_FOUND,
                    &serde_json::json!({"error": format!("no trace found for id '{trace_id}'")}),
                );
            }
            let refs: Vec<&RequestTrace> = spans.iter().map(|s| s.as_ref()).collect();
            return json_response(
                StatusCode::OK,
                &serde_json::json!({
                    "id": trace_id,
                    "count": refs.len(),
                    "spans": refs,
                }),
            );
        }
    }

    match (method, path.as_str()) {
        (Method::GET, "/")
        | (Method::GET, "/ingress")
        | (Method::GET, "/egress")
        | (Method::GET, "/traces") => {
            html_response(DASHBOARD_HTML)
        }
        (Method::GET, "/favicon.svg") | (Method::GET, "/favicon.ico") => {
            let mut resp = Response::new(full_box(Bytes::from_static(FAVICON_SVG.as_bytes())));
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("image/svg+xml; charset=utf-8"),
            );
            resp.headers_mut().insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=86400"),
            );
            resp
        }
        (Method::GET, "/ping") => {
            let (status, body_txt) = if engine.conn_manager().drain().should_fail_healthcheck() {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Bytes::from_static(b"draining\n"),
                )
            } else {
                (StatusCode::OK, Bytes::from_static(b"pong\n"))
            };
            let mut resp = Response::new(full_box(body_txt));
            *resp.status_mut() = status;
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            );
            resp
        }
        (Method::GET, "/api/whoami") | (Method::GET, "/api/auth/whoami") => json_response(
            StatusCode::OK,
            &serde_json::json!({
                "require_auth": rbac.require_auth(),
                "authenticated": principal.authenticated,
                "subject": principal.subject,
                "role": principal.role.as_str(),
            }),
        ),
        (Method::GET, "/api/health") => {
            let snap = engine.snapshot();
            let posture = engine.posture().get();
            let pool_stats = engine.conn_pool().stats();
            json_response(
                StatusCode::OK,
                &serde_json::json!({
                    "status": "ok",
                    "name": snap.config.basic.name,
                    "mode": snap.config.basic.mode,
                    "security_posture": posture.as_str(),
                    "ingress_listeners": snap.config.listeners.len(),
                    "ingress_routes": snap.config.routes.len(),
                    "ingress_upstreams": snap.config.upstreams.len(),
                    "egress_listeners": snap.config.egress.listeners.len(),
                    "egress_policies": snap.config.egress.policies.len(),
                    "egress_escapers": snap.config.egress.escapers.len(),
                    "l4_streams": snap.config.streams.len(),
                    "conn_pool": pool_stats,
                    "conn_stats": engine.conn_manager().stats(),
                    "fingerprint_stats": engine.fp_hub().snapshot(5),
                    "auto_tls_enabled": snap.auto_tls.is_some(),
                }),
            )
        }
        (Method::GET, "/api/tls/status") => {
            let snap = engine.snapshot();
            let esnap = engine.egress_snapshot();
            if let Some(rt) = &snap.auto_tls {
                let mut val = serde_json::to_value(rt.status()).unwrap_or_default();
                if let Some(obj) = val.as_object_mut() {
                    obj.insert(
                        "static_certificates".into(),
                        serde_json::json!(snap.config.certificates.len()),
                    );
                    obj.insert(
                        "certificates".into(),
                        serde_json::to_value(&snap.tls_inventory.certificates).unwrap_or_default(),
                    );
                    obj.insert(
                        "egress_mitm_enabled".into(),
                        serde_json::json!(esnap.mitm.enabled),
                    );
                    obj.insert(
                        "egress_mitm_domains".into(),
                        serde_json::json!(esnap.mitm.mitm_domains),
                    );
                    obj.insert(
                        "egress_bypass_domains".into(),
                        serde_json::json!(esnap.mitm.effective_bypass_domains),
                    );
                }
                json_response(StatusCode::OK, &val)
            } else {
                let tls_listeners: Vec<String> = snap
                    .config
                    .listeners
                    .iter()
                    .filter(|(_, l)| l.tls)
                    .map(|(k, _)| k.clone())
                    .collect();
                json_response(
                    StatusCode::OK,
                    &serde_json::json!({
                        "enabled": false,
                        "auto_mode": snap.config.tls.auto_mode,
                        "on_demand_sni": false,
                        "ca_subject": null,
                        "ca_fingerprint_sha256": null,
                        "ca_persisted_path": null,
                        "default_sans": [],
                        "cached_sni_count": 0,
                        "https_listeners": tls_listeners,
                        "static_certificates": snap.config.certificates.len(),
                        "certificates": snap.tls_inventory.certificates,
                    }),
                )
            }
        }
        (Method::GET, "/api/tls/ca.crt") => {
            let snap = engine.snapshot();
            if let Some(pem) = snap.auto_tls.as_ref().and_then(|rt| rt.ca_cert_pem()) {
                let mut resp = Response::new(full_box(pem.to_string()));
                *resp.status_mut() = StatusCode::OK;
                resp.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/x-x509-ca-cert; charset=utf-8"),
                );
                resp.headers_mut().insert(
                    header::CONTENT_DISPOSITION,
                    HeaderValue::from_static("inline; filename=\"ferry-local-ca.crt\""),
                );
                resp
            } else {
                json_response(
                    StatusCode::NOT_FOUND,
                    &serde_json::json!({
                        "error": "local_root_ca_unavailable",
                        "detail": "no Local Root CA is active (enable a tls=true listener with [tls] auto_mode = \"local_ca\")"
                    }),
                )
            }
        }
        (Method::GET, "/api/fingerprints/stats") => {
            let qp = parse_query_params(&query_str);
            let top = qp
                .get("top")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(20);
            let st = engine.fp_hub().snapshot(top);
            json_response(StatusCode::OK, &st)
        }
        (Method::GET, "/api/conns") => {
            let qp = parse_query_params(&query_str);
            let protocol = qp.get("protocol").map(String::as_str);
            let direction = qp.get("direction").map(String::as_str);
            let tenant = qp.get("tenant").map(String::as_str);
            let ip = qp
                .get("ip")
                .or_else(|| qp.get("client_ip"))
                .map(String::as_str);
            let sort = qp.get("sort").map(String::as_str);
            let limit = qp
                .get("limit")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(50);
            let reg = engine.conn_manager().registry();
            let items = reg.list(protocol, direction, tenant, ip, sort, limit);
            json_response(
                StatusCode::OK,
                &serde_json::json!({
                    "active_total": reg.len(),
                    "items": items,
                }),
            )
        }
        (Method::GET, "/api/conns/stats") => {
            let st = engine.conn_manager().stats();
            json_response(StatusCode::OK, &st)
        }
        (Method::POST, "/api/conns/kill") => {
            let bytes = match req.into_body().collect().await {
                Ok(c) => c.to_bytes(),
                Err(e) => {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        &serde_json::json!({"error": format!("read body failed: {e}")}),
                    )
                }
            };
            match serde_json::from_slice::<KillFilter>(&bytes) {
                Ok(filter) => {
                    if filter.is_empty() {
                        return json_response(
                            StatusCode::BAD_REQUEST,
                            &serde_json::json!({
                                "error": "empty kill filter rejected; specify conn_id, client_ip, tenant, protocol, target, or all=true"
                            }),
                        );
                    }
                    let killed = engine
                        .conn_manager()
                        .registry()
                        .kill_matching(&filter, KillReason::AdminKill);
                    tracing::warn!(
                        actor = %principal.subject,
                        role = principal.role.as_str(),
                        killed,
                        "terminated active long connections via admin API"
                    );
                    json_response(
                        StatusCode::OK,
                        &serde_json::json!({
                            "actor": principal.subject,
                            "role": principal.role.as_str(),
                            "killed": killed,
                        }),
                    )
                }
                Err(e) => json_response(
                    StatusCode::BAD_REQUEST,
                    &serde_json::json!({"error": format!("invalid kill filter json: {e}")}),
                ),
            }
        }
        (Method::POST, "/api/conns/drain") => {
            let transitioned = engine.conn_manager().drain().begin_drain();
            let active = engine.conn_manager().registry().len();
            tracing::warn!(
                actor = %principal.subject,
                role = principal.role.as_str(),
                transitioned,
                active_long_connections = active,
                "node entered graceful draining mode via admin API"
            );
            json_response(
                StatusCode::OK,
                &serde_json::json!({
                    "actor": principal.subject,
                    "role": principal.role.as_str(),
                    "transitioned": transitioned,
                    "drain_state": engine.conn_manager().drain().state().as_str(),
                    "active_long_connections": active,
                }),
            )
        }
        (Method::GET, "/api/streams") => {
            let list = engine.l4_streams().summaries();
            json_response(StatusCode::OK, &list)
        }
        (Method::GET, "/api/conn_pool/stats") => {
            let st = engine.conn_pool().stats();
            json_response(StatusCode::OK, &st)
        }
        (Method::GET, "/api/security/posture") => {
            let p = engine.posture().get();
            json_response(
                StatusCode::OK,
                &serde_json::json!({
                    "posture": p.as_str(),
                    "level": p.as_u8(),
                    "description": p.description(),
                }),
            )
        }
        (Method::POST, "/api/security/posture") => {
            let bytes = match req.into_body().collect().await {
                Ok(c) => c.to_bytes(),
                Err(e) => {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        &serde_json::json!({"error": format!("read body failed: {e}")}),
                    )
                }
            };
            #[derive(serde::Deserialize)]
            struct PostureReq {
                posture: String,
                #[serde(default)]
                kill_existing: Option<bool>,
            }
            match serde_json::from_slice::<PostureReq>(&bytes) {
                Ok(pr) => match SecurityPosture::parse_str(&pr.posture) {
                    Some(next) => {
                        let prev = engine.posture().set(next);
                        let should_kill = pr.kill_existing.unwrap_or_else(|| {
                            next == SecurityPosture::Lockdown
                                && engine.snapshot().config.connections.kill_on_lockdown
                        });
                        let killed_connections = if should_kill {
                            engine.conn_manager().registry().kill_matching(
                                &KillFilter {
                                    all: true,
                                    ..Default::default()
                                },
                                KillReason::SecurityLockdown,
                            )
                        } else {
                            0
                        };
                        tracing::warn!(
                            actor = %principal.subject,
                            role = principal.role.as_str(),
                            previous = prev.as_str(),
                            current = next.as_str(),
                            killed_connections,
                            "security posture switched via admin API"
                        );
                        json_response(
                            StatusCode::OK,
                            &serde_json::json!({
                                "actor": principal.subject,
                                "role": principal.role.as_str(),
                                "previous": prev.as_str(),
                                "posture": next.as_str(),
                                "level": next.as_u8(),
                                "description": next.description(),
                                "killed_connections": killed_connections,
                            }),
                        )
                    }
                    None => json_response(
                        StatusCode::BAD_REQUEST,
                        &serde_json::json!({
                            "error": format!("invalid posture '{}'; expected normal | alert | wartime | lockdown", pr.posture)
                        }),
                    ),
                },
                Err(e) => json_response(
                    StatusCode::BAD_REQUEST,
                    &serde_json::json!({"error": format!("invalid json: {e}")}),
                ),
            }
        }
        (Method::GET, "/api/metrics/realtime") => {
            let m = engine.metrics().snapshot();
            json_response(StatusCode::OK, &m)
        }
        (Method::GET, "/metrics") => {
            let mut prom = engine.metrics().render_prometheus();
            prom.push_str(&engine.audit().render_prometheus());
            prom.push_str(&engine.mirror_hub().render_prometheus());
            prom.push_str(&engine.conn_pool().render_prometheus());
            prom.push_str(&engine.conn_manager().render_prometheus());
            prom.push_str(&engine.fp_hub().render_prometheus());
            prom.push_str(&engine.recorder().render_prometheus());
            prom.push_str(&engine.l4_streams().render_prometheus());
            prom.push_str(&engine.snapshot().tls_inventory.render_prometheus());
            let posture = engine.posture().get();
            prom.push_str("# HELP ferry_security_posture Active security posture (0=normal, 1=alert, 2=wartime, 3=lockdown)\n");
            prom.push_str("# TYPE ferry_security_posture gauge\n");
            prom.push_str(&format!("ferry_security_posture {}\n", posture.as_u8()));
            prom.push_str("# HELP ferry_flight_recorder_entries Buffered request traces in FlightRecorder\n");
            prom.push_str("# TYPE ferry_flight_recorder_entries gauge\n");
            prom.push_str(&format!(
                "ferry_flight_recorder_entries {}\n",
                engine.recorder().len()
            ));
            let mut resp = Response::new(full_box(prom));
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
            );
            resp
        }
        (Method::GET, "/api/traces/summary") => {
            let reasons = engine.recorder().reason_summary();
            json_response(
                StatusCode::OK,
                &serde_json::json!({
                    "buffered_entries": engine.recorder().len(),
                    "active_tap_subscribers": engine.recorder().active_tap_count(),
                    "reasons": reasons,
                }),
            )
        }
        (Method::GET, "/api/traces/tap") => {
            let qp = parse_query_params(&query_str);
            let ttl_secs = qp
                .get("ttl_secs")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(30)
                .clamp(1, 300);
            let max_events = qp
                .get("max_events")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(50)
                .clamp(1, 1000);
            let filter = TapFilter {
                direction: qp.get("direction").cloned(),
                host: qp.get("host").cloned(),
                path_prefix: qp.get("path_prefix").cloned(),
                status_min: qp.get("status_min").and_then(|s| s.parse::<u16>().ok()),
                reason: qp.get("reason").cloned(),
                client_ip: qp.get("client_ip").cloned(),
            };

            let mut sub = engine.recorder().subscribe_tap();
            let (tx, rx) = mpsc::channel::<Bytes>(64);
            tokio::spawn(async move {
                let banner = format!(
                    "{{\"event\":\"tap_started\",\"ttl_secs\":{ttl_secs},\"max_events\":{max_events}}}\n"
                );
                if tx.send(Bytes::from(banner)).await.is_err() {
                    return;
                }
                let deadline = tokio::time::sleep(Duration::from_secs(ttl_secs));
                tokio::pin!(deadline);
                let mut sent = 0usize;
                loop {
                    tokio::select! {
                        _ = &mut deadline => {
                            let _ = tx.send(Bytes::from_static(b"{\"event\":\"tap_expired\"}\n")).await;
                            break;
                        }
                        item = sub.recv() => {
                            match item {
                                Ok(trace) => {
                                    if !filter.matches(&trace) {
                                        continue;
                                    }
                                    if let Ok(mut line) = serde_json::to_vec(&*trace) {
                                        line.push(b'\n');
                                        if tx.send(Bytes::from(line)).await.is_err() {
                                            break;
                                        }
                                        sent += 1;
                                        if sent >= max_events {
                                            let _ = tx.send(Bytes::from_static(b"{\"event\":\"tap_limit_reached\"}\n")).await;
                                            break;
                                        }
                                    }
                                }
                                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                                Err(_) => break,
                            }
                        }
                    }
                }
            });

            let mut resp = Response::new(ChannelBody { rx }.boxed());
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/x-ndjson; charset=utf-8"),
            );
            resp.headers_mut().insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-cache, no-store"),
            );
            resp
        }
        (Method::GET, "/api/audit/stats") => {
            let st = engine.audit().stats();
            json_response(StatusCode::OK, &st)
        }
        (Method::GET, "/api/audit/recent") => {
            let recs = engine.audit().recent_records(50);
            json_response(StatusCode::OK, &recs)
        }
        (Method::GET, "/api/traces") => {
            let qp = parse_query_params(&query_str);
            let direction = qp.get("direction").map(String::as_str);
            let status_min = qp.get("status_min").and_then(|s| s.parse::<u16>().ok());
            let min_ms = qp.get("min_ms").and_then(|s| s.parse::<f64>().ok());
            let reason = qp.get("reason").map(String::as_str);
            let trace_id = qp.get("trace_id").map(String::as_str);
            let limit = qp
                .get("limit")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(50);
            let items =
                engine
                    .recorder()
                    .query(direction, status_min, min_ms, reason, trace_id, limit);
            let refs: Vec<&RequestTrace> = items.iter().map(|s| s.as_ref()).collect();
            json_response(
                StatusCode::OK,
                &serde_json::json!({
                    "total_buffered": engine.recorder().len(),
                    "items": refs,
                }),
            )
        }
        (Method::DELETE, "/api/traces") => {
            let cleared = engine.recorder().clear();
            json_response(StatusCode::OK, &serde_json::json!({"cleared": cleared}))
        }
        (Method::GET, "/api/mirror/stats") => {
            let st = engine.mirror_hub().snapshot();
            json_response(StatusCode::OK, &st)
        }
        (Method::GET, "/api/mirror/diffs") => {
            let diffs = engine.mirror_hub().recent_diffs(50);
            json_response(StatusCode::OK, &diffs)
        }
        (Method::DELETE, "/api/mirror/diffs") => {
            let cleared = engine.mirror_hub().clear_diffs();
            json_response(StatusCode::OK, &serde_json::json!({"cleared": cleared}))
        }
        (Method::GET, "/api/routes") => {
            let routes = collect_ingress_routes(&engine);
            json_response(StatusCode::OK, &routes)
        }
        (Method::GET, "/api/ingress") => {
            let overview = collect_ingress_overview(&engine);
            json_response(StatusCode::OK, &overview)
        }
        (Method::GET, "/api/egress") => {
            let overview = collect_egress_overview(&engine);
            json_response(StatusCode::OK, &overview)
        }
        (Method::GET, "/api/cache/stats") => {
            let snap = engine.snapshot();
            let stats: BTreeMap<String, _> = snap
                .caches
                .iter()
                .map(|(k, c)| (k.clone(), c.stats()))
                .collect();
            json_response(StatusCode::OK, &stats)
        }
        (Method::POST, "/api/cache/purge") => {
            let bytes = match req.into_body().collect().await {
                Ok(c) => c.to_bytes(),
                Err(e) => {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        &serde_json::json!({"error": format!("read body failed: {e}")}),
                    )
                }
            };
            #[derive(serde::Deserialize)]
            struct PurgeReq {
                storage: Option<String>,
                key: Option<String>,
                prefix: Option<String>,
                #[serde(default)]
                all: bool,
            }
            match serde_json::from_slice::<PurgeReq>(&bytes) {
                Ok(pr) => {
                    let snap = engine.snapshot();
                    let mut purged = 0usize;
                    for (name, cache) in &snap.caches {
                        if let Some(target) = &pr.storage {
                            if name != target {
                                continue;
                            }
                        }
                        if pr.all {
                            purged += cache.purge_all();
                        } else if let Some(k) = &pr.key {
                            purged += cache.purge_exact(k);
                        } else if let Some(p) = &pr.prefix {
                            purged += cache.purge_prefix(p);
                        }
                    }
                    json_response(StatusCode::OK, &serde_json::json!({"purged": purged}))
                }
                Err(e) => json_response(
                    StatusCode::BAD_REQUEST,
                    &serde_json::json!({"error": format!("invalid purge json: {e}")}),
                ),
            }
        }
        (Method::POST, "/api/simulate") | (Method::POST, "/api/ingress/simulate") => {
            let bytes = match req.into_body().collect().await {
                Ok(c) => c.to_bytes(),
                Err(e) => {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        &serde_json::json!({"error": format!("read body failed: {e}")}),
                    )
                }
            };
            match serde_json::from_slice::<SimulateRequest>(&bytes) {
                Ok(sim_req) => {
                    let res = engine.snapshot().simulate(&sim_req);
                    json_response(StatusCode::OK, &res)
                }
                Err(e) => json_response(
                    StatusCode::BAD_REQUEST,
                    &serde_json::json!({"error": format!("invalid simulate json: {e}")}),
                ),
            }
        }
        (Method::POST, "/api/egress/simulate") => {
            let bytes = match req.into_body().collect().await {
                Ok(c) => c.to_bytes(),
                Err(e) => {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        &serde_json::json!({"error": format!("read body failed: {e}")}),
                    )
                }
            };
            match serde_json::from_slice::<EgressSimulateRequest>(&bytes) {
                Ok(sim_req) => {
                    let res = engine.egress_snapshot().simulate(&sim_req);
                    json_response(StatusCode::OK, &res)
                }
                Err(e) => json_response(
                    StatusCode::BAD_REQUEST,
                    &serde_json::json!({"error": format!("invalid egress simulate json: {e}")}),
                ),
            }
        }
        _ => json_response(
            StatusCode::NOT_FOUND,
            &serde_json::json!({"error": "not found"}),
        ),
    }
}

fn collect_ingress_routes(engine: &FerryEngine) -> Vec<RouteSummary> {
    let snap = engine.snapshot();
    let mut list = Vec::new();
    for routes in snap.routes_by_listener.values() {
        for r in routes {
            list.push(RouteSummary {
                name: r.name.clone(),
                listener: r.listener.clone(),
                tenant: r.tenant.clone(),
                hosts: r.hosts.clone(),
                path_prefix: r.path_prefix.clone(),
                path_exact: r.path_exact.clone(),
                priority: r.priority,
                buffering: format!("{:?}", r.buffering).to_ascii_lowercase(),
                countries: r.countries.clone(),
                regions: r.regions.clone(),
                users: r.users.clone(),
                groups: r.groups.clone(),
                condition: r.condition.as_ref().map(|c| c.source().to_string()),
                upstream: r.upstream_name.clone(),
                mirror_upstream: {
                    let targets = r.mirror_fanout.target_names();
                    if targets.is_empty() {
                        None
                    } else {
                        Some(targets.join(", "))
                    }
                },
                plugins: r.plugin_names.clone(),
            });
        }
    }
    list
}

fn collect_ingress_overview(engine: &FerryEngine) -> IngressOverview {
    let snap = engine.snapshot();
    let listeners = snap
        .config
        .listeners
        .iter()
        .map(|(name, l)| IngressListenerSummary {
            name: name.clone(),
            addr: l.addr.clone(),
            tls: l.tls,
            ssl_reject_handshake: l.ssl_reject_handshake,
            proxy_protocol: l.proxy_protocol,
        })
        .collect();

    let tenants = snap.tenants.keys().cloned().collect();
    let routes = collect_ingress_routes(engine);

    let mut upstreams = Vec::new();
    for (name, up) in &snap.upstreams {
        match up {
            Upstream::Pool(pool) => {
                let mut subclusters = BTreeMap::new();
                for (sc_name, sc) in &pool.subclusters {
                    let targets = sc
                        .instances
                        .iter()
                        .map(|inst| UpstreamTargetSummary {
                            addr: inst.addr.clone(),
                            weight: inst.base_weight,
                            healthy: inst.is_available(),
                            active_conns: inst.active_conns.load(Ordering::Relaxed),
                        })
                        .collect();
                    subclusters.insert(sc_name.clone(), targets);
                }
                upstreams.push(UpstreamSummary {
                    name: name.clone(),
                    kind: "upstream_pool".into(),
                    lb: Some(format!("{:?}", pool.algo).to_ascii_lowercase()),
                    gslb: pool.gslb.clone(),
                    subclusters,
                });
            }
            Upstream::StaticFs(_) => upstreams.push(UpstreamSummary {
                name: name.clone(),
                kind: "static_fs".into(),
                lb: None,
                gslb: BTreeMap::new(),
                subclusters: BTreeMap::new(),
            }),
            Upstream::DirectResponse { status, .. } => upstreams.push(UpstreamSummary {
                name: name.clone(),
                kind: format!("direct_response ({})", status.as_u16()),
                lb: None,
                gslb: BTreeMap::new(),
                subclusters: BTreeMap::new(),
            }),
        }
    }

    IngressOverview {
        listeners,
        tenants,
        routes,
        upstreams,
    }
}

fn collect_egress_overview(engine: &FerryEngine) -> EgressOverview {
    let esnap = engine.egress_snapshot();

    let listeners = esnap
        .listeners
        .values()
        .map(|l| EgressListenerSummary {
            name: l.name.clone(),
            addr: l.addr.clone(),
            protocol: l.protocol.clone(),
            require_auth: l.require_auth,
            users_count: l.users.len(),
        })
        .collect();

    let mut policies = Vec::new();
    for list in esnap.policies_by_listener.values() {
        for p in list {
            policies.push(EgressPolicySummary {
                name: p.name.clone(),
                listener: p.listener.clone(),
                priority: p.priority,
                allow_domains: p.allow_domains.clone(),
                deny_domains: p.deny_domains.clone(),
                allow_ports: p.allow_ports.clone(),
                block_private_ips: p.block_private_ips,
                countries: p.countries.clone(),
                regions: p.regions.clone(),
                users: p.users.clone(),
                groups: p.groups.clone(),
                condition: p.condition.as_ref().map(|c| c.source().to_string()),
                escaper: p.escaper_name.clone(),
                plugins: p.plugin_names.clone(),
            });
        }
    }

    let escapers = esnap
        .escapers
        .iter()
        .map(|(name, esc)| match esc.as_ref() {
            EgressEscaper::Direct {
                bind_ip,
                connect_timeout,
                ..
            } => EgressEscaperSummary {
                name: name.clone(),
                kind: "direct".into(),
                detail: format!(
                    "bind_ip={}, timeout={}s",
                    bind_ip
                        .map(|ip| ip.to_string())
                        .unwrap_or_else(|| "auto".into()),
                    connect_timeout.as_secs()
                ),
            },
            EgressEscaper::ProxyChain {
                proxy_addr,
                proxy_auth_header,
                connect_timeout,
            } => EgressEscaperSummary {
                name: name.clone(),
                kind: "proxy_chain".into(),
                detail: format!(
                    "parent={}, auth={}, timeout={}s",
                    proxy_addr,
                    proxy_auth_header.is_some(),
                    connect_timeout.as_secs()
                ),
            },
            EgressEscaper::Deny { status, message } => EgressEscaperSummary {
                name: name.clone(),
                kind: "deny".into(),
                detail: format!("status={}, msg={}", status.as_u16(), message),
            },
        })
        .collect();

    EgressOverview {
        listeners,
        policies,
        escapers,
    }
}

fn json_response(status: StatusCode, val: &impl Serialize) -> Response<BoxBody> {
    let body = serde_json::to_vec_pretty(val).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = Response::new(full_box(body));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    resp
}

fn parse_query_params(q: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            out.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    out
}

fn html_response(html: &'static str) -> Response<BoxBody> {
    let mut resp = Response::new(full_box(Bytes::from_static(html.as_bytes())));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    resp
}

const FAVICON_SVG: &str = include_str!("../../../assets/favicon.svg");

const DASHBOARD_HTML: &str = r##"<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <link rel="icon" type="image/svg+xml" href="/favicon.svg" />
  <title>Ferry Edge Gateway — Ingress &amp; Egress Dashboard</title>
  <style>
    :root { color-scheme: dark; --bg:#0d1117; --card:#161b22; --border:#30363d; --fg:#e6edf3; --muted:#8b949e; --accent:#58a6ff; --purple:#a371f7; --ok:#3fb950; --warn:#d29922; --err:#f85149; }
    * { box-sizing:border-box; }
    body { margin:0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background:var(--bg); color:var(--fg); }
    .topbar { display:flex; align-items:center; justify-content:space-between; padding:14px 24px; background:var(--card); border-bottom:1px solid var(--border); flex-wrap:wrap; gap:12px; }
    .brand { display:flex; align-items:center; gap:12px; }
    .brand h1 { margin:0; font-size:18px; }
    .tabs { display:flex; gap:8px; }
    .tab { padding:7px 16px; border-radius:8px; border:1px solid var(--border); background:var(--bg); color:var(--muted); cursor:pointer; font-size:13px; font-weight:600; text-decoration:none; }
    .tab.active-ingress { background:#1f6feb26; border-color:var(--accent); color:var(--accent); }
    .tab.active-egress { background:#a371f726; border-color:var(--purple); color:var(--purple); }
    .tab.active-traces { background:#d2992226; border-color:var(--warn); color:var(--warn); }
    .wf-row { display:grid; grid-template-columns:170px 1fr 75px; gap:10px; align-items:center; padding:5px 0; border-bottom:1px solid #21262d; font-size:12px; }
    .wf-track { position:relative; height:14px; background:#0d1117; border-radius:4px; overflow:hidden; border:1px solid #21262d; }
    .wf-bar { position:absolute; top:0; bottom:0; min-width:3px; border-radius:3px; background:var(--accent); }
    .wf-bar.err { background:var(--err); }
    .wf-bar.sc { background:var(--warn); }
    .meta { font-size:12px; color:var(--muted); display:flex; gap:14px; align-items:center; flex-wrap:wrap; }
    .meta a { color:var(--accent); text-decoration:none; }
    .posture-bar { display:flex; gap:4px; align-items:center; background:var(--bg); padding:3px; border-radius:8px; border:1px solid var(--border); }
    .posture-btn { padding:4px 9px; border-radius:6px; border:1px solid transparent; background:transparent; color:var(--muted); font-size:11px; font-weight:600; cursor:pointer; }
    .posture-btn:hover { color:var(--fg); }
    .posture-btn.p-normal { background:#3fb95026; border-color:var(--ok); color:var(--ok); }
    .posture-btn.p-alert { background:#d2992226; border-color:var(--warn); color:var(--warn); }
    .posture-btn.p-wartime { background:#f8514926; border-color:var(--err); color:var(--err); }
    .posture-btn.p-lockdown { background:#da3633; border-color:#ff7b72; color:#fff; }
    main { padding:22px 24px; max-width:1440px; margin:0 auto; }
    .page { display:none; }
    .page.visible { display:block; }
    .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(175px,1fr)); gap:12px; margin-bottom:20px; }
    .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:15px; }
    .card h3 { margin:0 0 12px; font-size:15px; display:flex; justify-content:space-between; align-items:center; }
    .label { font-size:12px; color:var(--muted); }
    .val { font-size:24px; font-weight:700; margin-top:4px; }
    .ok { color:var(--ok); } .warn { color:var(--warn); } .err { color:var(--err); } .accent { color:var(--accent); } .purple { color:var(--purple); }
    .badge { display:inline-block; padding:2px 7px; border-radius:999px; font-size:11px; font-weight:600; border:1px solid var(--border); }
    .badge.ok { background:#3fb9501f; border-color:#3fb95055; color:var(--ok); }
    .badge.err { background:#f851491f; border-color:#f8514955; color:var(--err); }
    .badge.info { background:#58a6ff1f; border-color:#58a6ff55; color:var(--accent); }
    .badge.purple { background:#a371f71f; border-color:#a371f755; color:var(--purple); }
    table { width:100%; border-collapse:collapse; font-size:13px; }
    th,td { text-align:left; padding:8px 10px; border-bottom:1px solid var(--border); vertical-align:top; }
    th { color:var(--muted); font-weight:600; }
    code { background:#21262d; padding:2px 6px; border-radius:4px; font-size:12px; }
    .row { display:grid; grid-template-columns:1.25fr 1fr; gap:16px; margin-bottom:16px; }
    @media (max-width: 960px) { .row { grid-template-columns:1fr; } }
    input,select,button { background:#0d1117; color:var(--fg); border:1px solid var(--border); border-radius:6px; padding:6px 10px; font-size:13px; }
    button.btn { background:var(--accent); color:#0d1117; font-weight:600; cursor:pointer; border:none; }
    button.btn-egress { background:var(--purple); color:#0d1117; font-weight:600; cursor:pointer; border:none; }
    pre { background:#0d1117; border:1px solid var(--border); border-radius:8px; padding:10px; overflow:auto; font-size:12px; margin:0; }
    .form-row { display:flex; gap:8px; flex-wrap:wrap; margin-bottom:10px; }
  </style>
</head>
<body>
  <header class="topbar">
    <div class="brand">
      <h1>Ferry Edge Gateway</h1>
      <nav class="tabs">
        <a id="tab-ingress" class="tab" href="/ingress" onclick="switchPage('ingress');return false;">Ingress 入站 (ferry-upstream)</a>
        <a id="tab-egress" class="tab" href="/egress" onclick="switchPage('egress');return false;">Egress 出站 (ferry-escaper)</a>
        <a id="tab-traces" class="tab" href="/traces" onclick="switchPage('traces');return false;">Traces 黑匣子 (FlightRecorder)</a>
      </nav>
    </div>
    <div class="meta">
      <div class="posture-bar" title="Red/Blue Security Posture (0ms atomic switch)">
        <span style="font-size:11px;padding:0 5px;color:var(--muted)">Posture:</span>
        <button id="p-normal" class="posture-btn" onclick="setPosture('normal')">Normal</button>
        <button id="p-alert" class="posture-btn" onclick="setPosture('alert')">Alert</button>
        <button id="p-wartime" class="posture-btn" onclick="setPosture('wartime')">Wartime</button>
        <button id="p-lockdown" class="posture-btn" onclick="setPosture('lockdown')">Lockdown</button>
      </div>
      <span id="nodeMeta">Loading...</span>
      <a href="/metrics" target="_blank">/metrics</a>
      <a href="/ping" target="_blank">/ping</a>
    </div>
  </header>

  <main>
    <!-- ==================== INGRESS PAGE ==================== -->
    <section id="page-ingress" class="page">
      <div class="grid" id="ingress-kpis"></div>

      <div class="row">
        <div class="card">
          <h3>Active Ingress Routes <span class="badge info">ferry-ingress</span></h3>
          <table>
            <thead><tr><th>Route</th><th>Tenant</th><th>Match</th><th>Upstream</th><th>Mode / Plugins</th></tr></thead>
            <tbody id="ingress-routes"></tbody>
          </table>
        </div>

        <div class="card">
          <h3>Ingress Route &amp; Condition Simulator</h3>
          <div class="form-row">
            <input id="simHost" value="api.example.com" placeholder="Host" />
            <input id="simPath" value="/v1/orders" placeholder="Path" />
            <input id="simIp" value="203.0.113.10" placeholder="Client IP" style="width:120px" />
            <input id="simCountry" value="" placeholder="Country (DE/CN/US)" style="width:130px" />
            <input id="simUser" value="" placeholder="User (alice)" style="width:105px" />
            <input id="simGroup" value="" placeholder="Group (engineering)" style="width:135px" />
            <input id="simCanary" value="true" placeholder="X-Canary" style="width:90px" />
            <button class="btn" onclick="runIngressSim()">Simulate</button>
          </div>
          <pre id="simOut">Click Simulate to test Tenant + Route + Condition DSL + Plugin matching...</pre>
        </div>
      </div>

      <div class="card" style="margin-bottom:16px">
        <h3>Ingress Upstreams &amp; GSLB Pools <span class="badge info">ferry-upstream</span></h3>
        <table>
          <thead><tr><th>Upstream</th><th>Type / LB</th><th>GSLB Weights</th><th>SubClusters &amp; Targets</th></tr></thead>
          <tbody id="ingress-upstreams"></tbody>
        </table>
      </div>

      <div class="card">
        <h3>Recent Ingress 5xx / Blocked Events</h3>
        <table>
          <thead><tr><th>Time</th><th>Tenant</th><th>Route</th><th>Client IP</th><th>Request</th><th>Status</th><th>Reason</th></tr></thead>
          <tbody id="ingress-events"></tbody>
        </table>
      </div>
    </section>

    <!-- ==================== EGRESS PAGE ==================== -->
    <section id="page-egress" class="page">
      <div class="grid" id="egress-kpis"></div>

      <div class="row">
        <div class="card">
          <h3>Egress Policies &amp; Target ACLs <span class="badge purple">ferry-egress</span></h3>
          <table>
            <thead><tr><th>Policy</th><th>Pri</th><th>Domains / Ports</th><th>Anti-SSRF</th><th>Escaper</th></tr></thead>
            <tbody id="egress-policies"></tbody>
          </table>
        </div>

        <div class="card">
          <h3>Egress Policy &amp; Anti-SSRF Simulator</h3>
          <div class="form-row">
            <input id="esimHost" value="api.openai.com" placeholder="Destination Host / IP" />
            <input id="esimPort" value="443" placeholder="Port" style="width:70px" />
            <input id="esimIp" value="10.0.1.5" placeholder="Client IP" style="width:110px" />
            <input id="esimCountry" value="CN" placeholder="Country" style="width:76px" />
            <input id="esimUser" value="alice" placeholder="User" style="width:90px" />
            <input id="esimGroup" value="engineering" placeholder="Group" style="width:110px" />
            <button class="btn-egress" onclick="runEgressSim()">Simulate</button>
          </div>
          <div class="form-row" style="font-size:12px;color:var(--muted)">
            Quick test:
            <a href="#" style="color:var(--purple)" onclick="quickEgress('api.openai.com',443);return false;">api.openai.com:443</a>
            <a href="#" style="color:var(--err)" onclick="quickEgress('169.254.169.254',80);return false;">169.254.169.254:80 (SSRF)</a>
            <a href="#" style="color:var(--warn)" onclick="quickEgress('evil.example.com',443);return false;">evil.example.com:443</a>
          </div>
          <pre id="esimOut">Click Simulate to test Target ACL + Condition DSL + Anti-SSRF + Escaper...</pre>
        </div>
      </div>

      <div class="row">
        <div class="card">
          <h3>Egress Listeners</h3>
          <table>
            <thead><tr><th>Name</th><th>Address</th><th>Protocol</th><th>Proxy Auth</th></tr></thead>
            <tbody id="egress-listeners"></tbody>
          </table>
        </div>
        <div class="card">
          <h3>Egress Escapers <span class="badge purple">ferry-escaper</span></h3>
          <table>
            <thead><tr><th>Escaper</th><th>Type</th><th>Configuration</th></tr></thead>
            <tbody id="egress-escapers"></tbody>
          </table>
        </div>
      </div>

      <div class="card">
        <h3>Recent Egress Blocked / SSRF / Error Events</h3>
        <table>
          <thead><tr><th>Time</th><th>Policy</th><th>Client IP</th><th>Method / Target</th><th>Status</th><th>Reason</th></tr></thead>
          <tbody id="egress-events"></tbody>
        </table>
      </div>
    </section>

    <!-- ==================== TRACES FLIGHT RECORDER PAGE ==================== -->
    <section id="page-traces" class="page">
      <div class="card" style="margin-bottom:16px">
        <h3>Flight Recorder Search &amp; Filters <span class="badge info" id="trace-count-badge">0 buffered</span></h3>
        <div class="form-row">
          <input id="trId" placeholder="Request-ID or Trace-ID (exact lookup)" style="width:270px" />
          <select id="trDir">
            <option value="">All Directions</option>
            <option value="ingress">Ingress</option>
            <option value="egress">Egress</option>
          </select>
          <select id="trStatus">
            <option value="">Any Status</option>
            <option value="400">4xx / 5xx (&gt;=400)</option>
            <option value="500">5xx Only (&gt;=500)</option>
          </select>
          <input id="trReason" placeholder="Reason code (e.g. SSRF, WAF)" style="width:190px" />
          <button class="btn" onclick="loadTraces()">Query Traces</button>
          <button onclick="clearTraces()">Clear Buffer</button>
        </div>
        <div style="font-size:12px;color:var(--muted)">
          Tip: Add header <code>X-Ferry-Trace: 1</code> to any curl request to force X-Ray waterfall capture (even on fast 200 OK) + receive <code>Server-Timing</code> &amp; <code>Proxy-Status</code> headers.
        </div>
      </div>

      <div class="row">
        <div class="card">
          <h3>Recorded Traces (click row to inspect waterfall)</h3>
          <table>
            <thead><tr><th>Time / Hop</th><th>Dir</th><th>Request / Target</th><th>Status / Code</th><th>Total</th></tr></thead>
            <tbody id="trace-list"></tbody>
          </table>
        </div>

        <div class="card">
          <h3>Stage Waterfall &amp; Decision Inspector</h3>
          <div id="trace-detail" style="font-size:13px;color:var(--muted)">Select a recorded trace on the left to inspect its stage waterfall, rule skips, DNS/SSRF IPs, upstream retries, and redacted headers.</div>
        </div>
      </div>
    </section>
  </main>

  <script>
    function detectPage() {
      const p = window.location.pathname;
      if (p === '/egress') return 'egress';
      if (p === '/traces') return 'traces';
      return 'ingress';
    }
    let currentPage = detectPage();
    let cachedTraces = [];

    function switchPage(page, push = true) {
      currentPage = page;
      document.getElementById('page-ingress').classList.toggle('visible', page === 'ingress');
      document.getElementById('page-egress').classList.toggle('visible', page === 'egress');
      document.getElementById('page-traces').classList.toggle('visible', page === 'traces');
      document.getElementById('tab-ingress').className = 'tab' + (page === 'ingress' ? ' active-ingress' : '');
      document.getElementById('tab-egress').className = 'tab' + (page === 'egress' ? ' active-egress' : '');
      document.getElementById('tab-traces').className = 'tab' + (page === 'traces' ? ' active-traces' : '');
      if (push) history.pushState({ page }, '', '/' + page);
      if (page === 'traces') loadTraces();
    }

    window.addEventListener('popstate', () => {
      switchPage(detectPage(), false);
    });

    async function refresh() {
      const [health, m, ing, egr] = await Promise.all([
        fetch('/api/health').then(r => r.json()),
        fetch('/api/metrics/realtime').then(r => r.json()),
        fetch('/api/ingress').then(r => r.json()),
        fetch('/api/egress').then(r => r.json()),
      ]);

      document.getElementById('nodeMeta').textContent =
        `${health.name} (${health.mode}) · Uptime ${m.uptime_secs}s`;
      renderPosture(health.security_posture || 'normal');

      // ---- Render Ingress KPIs ----
      document.getElementById('ingress-kpis').innerHTML = [
        ['Ingress Requests', m.ingress_requests, 'accent'],
        ['Active Conns', m.active_connections, ''],
        ['2xx (15m)', m.s2xx, 'ok'],
        ['4xx / 5xx (15m)', `${m.s4xx} / ${m.s5xx}`, 'warn'],
        ['Blocked (15m)', m.blocked, 'err'],
        ['Honeypot Hits', m.honeypot_hits || 0, 'purple'],
        ['P50 / P95 / P99', `${m.p50_ms} / ${m.p95_ms} / ${m.p99_ms} ms`, ''],
        ['Routes / Upstreams', `${ing.routes.length} / ${ing.upstreams.length}`, ''],
      ].map(([l,v,c]) => `<div class="card"><div class="label">${l}</div><div class="val ${c}">${v}</div></div>`).join('');

      document.getElementById('ingress-routes').innerHTML = ing.routes.map(r => `
        <tr>
          <td><strong>${r.name}</strong><div style="font-size:11px;color:var(--muted)">pri=${r.priority} · ${r.listener}</div></td>
          <td><code>${r.tenant}</code></td>
          <td>${(r.hosts.length ? r.hosts : ['*']).join(', ')} <code>${r.path_exact || r.path_prefix || '/'}</code>${r.condition ? `<div style="font-size:11px;color:var(--muted);margin-top:3px">if ${r.condition}</div>` : ''}</td>
          <td><code>${r.upstream}</code>${r.mirror_upstream ? `<div style="font-size:11px;color:var(--muted)">mirror → ${r.mirror_upstream}</div>` : ''}</td>
          <td><span class="badge info">${r.buffering}</span><div style="font-size:11px;color:var(--muted);margin-top:4px">${(r.plugins||[]).join(', ') || '-'}</div></td>
        </tr>`).join('') || '<tr><td colspan="5" style="color:var(--muted)">No ingress routes configured.</td></tr>';

      document.getElementById('ingress-upstreams').innerHTML = ing.upstreams.map(u => {
        const gslbStr = Object.entries(u.gslb || {}).map(([k,v]) =>
          `<span class="badge ${k==='BLACKHOLE' && v>0 ? 'err' : 'info'}">${k}: ${v}%</span>`).join(' ') || '-';
        const scStr = Object.entries(u.subclusters || {}).map(([sc, list]) =>
          `<div><strong>${sc}</strong>: ${list.map(t => `<span class="badge ${t.healthy?'ok':'err'}">${t.addr} (w=${t.weight})</span>`).join(' ')}</div>`
        ).join('') || '-';
        return `<tr><td><strong>${u.name}</strong></td><td><code>${u.kind}</code>${u.lb ? ` / <code>${u.lb}</code>` : ''}</td><td>${gslbStr}</td><td>${scStr}</td></tr>`;
      }).join('') || '<tr><td colspan="4" style="color:var(--muted)">No upstreams configured.</td></tr>';

      const ingEvents = (m.recent_events || []).filter(e => e.direction !== 'egress').slice(0, 20);
      document.getElementById('ingress-events').innerHTML = ingEvents.map(e =>
        `<tr><td>${e.timestamp}</td><td><code>${e.tenant}</code></td><td>${e.route}</td><td>${e.client_ip}</td><td>${e.method} ${e.path}</td><td>${e.status}</td><td>${e.reason}</td></tr>`
      ).join('') || '<tr><td colspan="7" style="color:var(--muted)">No ingress errors or blocks recorded yet.</td></tr>';

      // ---- Render Egress KPIs ----
      document.getElementById('egress-kpis').innerHTML = [
        ['Egress Requests', m.egress_requests, 'purple'],
        ['Anti-SSRF Blocked', m.egress_ssrf_blocked, 'err'],
        ['Listeners', egr.listeners.length, ''],
        ['Policies', egr.policies.length, ''],
        ['Escapers', egr.escapers.length, ''],
        ['Active Conns', m.active_connections, ''],
      ].map(([l,v,c]) => `<div class="card"><div class="label">${l}</div><div class="val ${c}">${v}</div></div>`).join('');

      document.getElementById('egress-policies').innerHTML = egr.policies.map(p => `
        <tr>
          <td><strong>${p.name}</strong><div style="font-size:11px;color:var(--muted)">${p.listener}</div></td>
          <td>${p.priority}</td>
          <td>
            <div>allow: ${(p.allow_domains||[]).map(d=>`<code>${d}</code>`).join(' ') || '<code>*</code>'}</div>
            ${p.deny_domains && p.deny_domains.length ? `<div style="margin-top:3px">deny: ${p.deny_domains.map(d=>`<code>${d}</code>`).join(' ')}</div>` : ''}
            <div style="font-size:11px;color:var(--muted);margin-top:3px">ports: ${(p.allow_ports||[]).join(', ')}</div>
          </td>
          <td><span class="badge ${p.block_private_ips ? 'ok' : 'err'}">${p.block_private_ips ? 'ON' : 'OFF'}</span></td>
          <td><code>${p.escaper}</code><div style="font-size:11px;color:var(--muted);margin-top:3px">${(p.plugins||[]).join(', ') || '-'}</div></td>
        </tr>`).join('') || '<tr><td colspan="5" style="color:var(--muted)">No egress policies configured.</td></tr>';

      document.getElementById('egress-listeners').innerHTML = egr.listeners.map(l => `
        <tr>
          <td><strong>${l.name}</strong></td>
          <td><code>${l.addr}</code></td>
          <td><span class="badge purple">${l.protocol}</span></td>
          <td><span class="badge ${l.require_auth ? 'ok' : 'info'}">${l.require_auth ? `Required (${l.users_count} users)` : 'Open'}</span></td>
        </tr>`).join('') || '<tr><td colspan="4" style="color:var(--muted)">No egress listeners configured.</td></tr>';

      document.getElementById('egress-escapers').innerHTML = egr.escapers.map(e => `
        <tr>
          <td><strong>${e.name}</strong></td>
          <td><span class="badge ${e.kind==='deny'?'err':'purple'}">${e.kind}</span></td>
          <td><code>${e.detail}</code></td>
        </tr>`).join('') || '<tr><td colspan="3" style="color:var(--muted)">No escapers configured.</td></tr>';

      const egrEvents = (m.recent_events || []).filter(e => e.direction === 'egress').slice(0, 20);
      document.getElementById('egress-events').innerHTML = egrEvents.map(e =>
        `<tr><td>${e.timestamp}</td><td>${e.route}</td><td>${e.client_ip}</td><td>${e.method} ${e.host}</td><td>${e.status}</td><td>${e.reason}</td></tr>`
      ).join('') || '<tr><td colspan="6" style="color:var(--muted)">No egress blocks or errors recorded yet.</td></tr>';

      if (currentPage === 'traces') loadTraces();
    }

    async function loadTraces() {
      const exactId = document.getElementById('trId').value.trim();
      let items = [];
      let total = 0;
      if (exactId) {
        const res = await fetch('/api/traces/' + encodeURIComponent(exactId));
        if (res.ok) {
          const data = await res.json();
          items = data.spans || [];
          total = items.length;
        }
      } else {
        const params = new URLSearchParams();
        const d = document.getElementById('trDir').value;
        const s = document.getElementById('trStatus').value;
        const r = document.getElementById('trReason').value.trim();
        if (d) params.set('direction', d);
        if (s) params.set('status_min', s);
        if (r) params.set('reason', r);
        params.set('limit', '50');
        const res = await fetch('/api/traces?' + params.toString());
        if (res.ok) {
          const data = await res.json();
          items = data.items || [];
          total = data.total_buffered || 0;
        }
      }
      cachedTraces = items;
      document.getElementById('trace-count-badge').textContent = `${total} buffered`;
      document.getElementById('trace-list').innerHTML = items.map((t, idx) => `
        <tr style="cursor:pointer" onclick="inspectTrace(${idx})">
          <td><div>${(t.timestamp||'').slice(11,23)}</div><div style="font-size:11px;color:var(--muted)">hop=${t.hop} · ${t.node_id}</div></td>
          <td><span class="badge ${t.direction==='egress'?'purple':'info'}">${t.direction}</span></td>
          <td><div><code>${t.method}</code> ${t.host}${(t.direction==='ingress'||(t.path&&t.path.startsWith('/')))?t.path:''}${t.domain_detail&&t.domain_detail.mitm_decrypted?' <span class="badge warn">MITM</span>':''}</div><div style="font-size:11px;color:var(--muted)">req=${t.request_id} · ip=${t.client_ip}</div></td>
          <td><span class="badge ${t.status>=400?'err':'ok'}">${t.status}</span><div style="font-size:11px;color:var(--muted);margin-top:2px">${t.reason_code}</div></td>
          <td><strong>${t.total_ms.toFixed(2)} ms</strong></td>
        </tr>`).join('') || '<tr><td colspan="5" style="color:var(--muted)">No matching traces recorded yet.</td></tr>';
    }

    function inspectTrace(idx) {
      const t = cachedTraces[idx];
      if (!t) return;
      const total = Math.max(t.total_ms || 0.001, 0.001);
      const wfHtml = (t.stages || []).map(s => {
        const left = Math.min(96, Math.max(0, (s.start_offset_ms / total) * 100));
        const width = Math.min(100 - left, Math.max(2, (s.duration_ms / total) * 100));
        const cls = s.outcome === 'error' ? 'err' : (s.outcome === 'short_circuit' ? 'sc' : '');
        return `<div class="wf-row">
          <div><code>${s.name}</code><div style="font-size:11px;color:var(--muted)">${s.detail || s.outcome}</div></div>
          <div class="wf-track"><div class="wf-bar ${cls}" style="left:${left}%;width:${width}%"></div></div>
          <div style="text-align:right;font-family:monospace">${s.duration_ms.toFixed(2)}ms</div>
        </div>`;
      }).join('') || '<div style="color:var(--muted)">No stages recorded.</div>';

      const matchHtml = (t.match_trace || []).length
        ? `<h4 style="margin:12px 0 6px">Rule Evaluation Trace</h4>` + t.match_trace.map(m =>
            `<div style="font-size:12px;padding:2px 0"><span class="badge ${m.outcome==='matched'?'ok':(m.outcome==='denied'?'err':'')}">${m.outcome}</span> <strong>${m.rule}</strong> (pri=${m.priority}) — ${m.reason}</div>`
          ).join('')
        : '';

      document.getElementById('trace-detail').innerHTML = `
        <div style="margin-bottom:10px">
          <div><strong>Request ID:</strong> <code>${t.request_id}</code> · <strong>Trace ID:</strong> <code>${t.trace_id}</code></div>
          <div style="margin-top:4px;font-size:12px;color:var(--muted)">Node: <code>${t.node_id}</code> · Hop: ${t.hop} ${t.via && t.via.length ? `(via: ${t.via.join(' → ')})` : ''} · Triggers: ${(t.trigger_reasons||[]).join(', ')}</div>
          <div style="margin-top:4px"><strong>Reason:</strong> <code>${t.reason_code}</code> ${t.reason_detail ? `— ${t.reason_detail}` : ''}</div>
        </div>
        <h4 style="margin:10px 0 6px">Stage Waterfall (${t.total_ms.toFixed(2)} ms)</h4>
        <div>${wfHtml}</div>
        ${matchHtml}
        <h4 style="margin:12px 0 6px">Domain &amp; Header Snapshot (Redacted)</h4>
        <pre>${JSON.stringify({ domain_detail: t.domain_detail, req_headers: t.redacted_req_headers, resp_headers: t.redacted_resp_headers }, null, 2)}</pre>
      `;
    }

    async function clearTraces() {
      await fetch('/api/traces', { method: 'DELETE' });
      document.getElementById('trace-detail').textContent = 'Buffer cleared.';
      loadTraces();
    }

    async function runIngressSim() {
      const headers = {};
      const canary = document.getElementById('simCanary').value.trim();
      if (canary) headers['X-Canary'] = canary;
      const country = document.getElementById('simCountry').value.trim() || null;
      const user = document.getElementById('simUser').value.trim() || null;
      const grp = document.getElementById('simGroup').value.trim();
      const groups = grp ? grp.split(',').map(s => s.trim()).filter(Boolean) : [];
      const res = await fetch('/api/ingress/simulate', {
        method: 'POST', headers: {'content-type':'application/json'},
        body: JSON.stringify({
          host: document.getElementById('simHost').value,
          path: document.getElementById('simPath').value,
          client_ip: document.getElementById('simIp').value,
          country, user, groups,
          method: 'GET',
          headers
        })
      });
      document.getElementById('simOut').textContent = JSON.stringify(await res.json(), null, 2);
    }

    async function runEgressSim() {
      const country = document.getElementById('esimCountry').value.trim() || null;
      const auth_user = document.getElementById('esimUser').value.trim() || null;
      const grp = document.getElementById('esimGroup').value.trim();
      const groups = grp ? grp.split(',').map(s => s.trim()).filter(Boolean) : [];
      const res = await fetch('/api/egress/simulate', {
        method: 'POST', headers: {'content-type':'application/json'},
        body: JSON.stringify({
          dst_host: document.getElementById('esimHost').value.trim(),
          dst_port: parseInt(document.getElementById('esimPort').value, 10) || 443,
          client_ip: document.getElementById('esimIp').value.trim(),
          country, auth_user, groups
        })
      });
      document.getElementById('esimOut').textContent = JSON.stringify(await res.json(), null, 2);
    }

    function renderPosture(active) {
      for (const p of ['normal', 'alert', 'wartime', 'lockdown']) {
        const el = document.getElementById('p-' + p);
        if (el) el.className = 'posture-btn' + (p === active ? (' p-' + p) : '');
      }
    }

    async function setPosture(next) {
      const res = await fetch('/api/security/posture', {
        method: 'POST',
        headers: {'content-type': 'application/json'},
        body: JSON.stringify({ posture: next })
      });
      if (res.ok) {
        const data = await res.json();
        renderPosture(data.posture);
      }
    }

    function quickEgress(host, port) {
      document.getElementById('esimHost').value = host;
      document.getElementById('esimPort').value = port;
      runEgressSim();
    }

    switchPage(currentPage, false);
    refresh();
    setInterval(refresh, 3000);
  </script>
</body>
</html>
"##;
