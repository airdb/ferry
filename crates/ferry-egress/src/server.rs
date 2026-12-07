use crate::policy::{CompiledEgressListener, CompiledEgressPolicy, CompiledEgressSnapshot};
use arc_swap::ArcSwap;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bytes::Bytes;
use ferry_audit::AuditEngine;
use ferry_core::{
    ClientInfo, MetricsStore, PluginAction, ProxyError, RequestContext, SimpleResponse,
    TrafficDirection,
};
use ferry_escaper::{is_private_or_metadata_ip, resolve_and_verify_target, EgressEscaper};
use http::{header, HeaderValue, Method, Request, Response, StatusCode, Uri};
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

type ProxyBody = BoxBody<Bytes, hyper::Error>;

pub struct EgressServer {
    snapshot: Arc<ArcSwap<CompiledEgressSnapshot>>,
    audit: Arc<ArcSwap<AuditEngine>>,
    metrics: Arc<MetricsStore>,
}

impl EgressServer {
    pub fn new(
        snapshot: Arc<ArcSwap<CompiledEgressSnapshot>>,
        audit: Arc<ArcSwap<AuditEngine>>,
        metrics: Arc<MetricsStore>,
    ) -> Arc<Self> {
        Arc::new(Self {
            snapshot,
            audit,
            metrics,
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
                            let local_addr = stream.local_addr().unwrap_or(addr);
                            let srv_c = Arc::clone(&srv);
                            let name_c = name.clone();
                            tokio::spawn(async move {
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
        client: ClientInfo,
        req: Request<Incoming>,
    ) -> Result<Response<ProxyBody>, std::convert::Infallible> {
        let snap = self.snapshot.load_full();
        let Some(listener) = snap.listeners.get(&listener_name) else {
            return Ok(text_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "Egress listener unavailable",
            ));
        };

        let method = req.method().clone();
        let (dst_host, dst_port) = match extract_destination(&req) {
            Some(pair) => pair,
            None => {
                return Ok(text_response(
                    StatusCode::BAD_REQUEST,
                    "Unable to determine egress destination host:port",
                ));
            }
        };

        let target_authority = format_host_port(&dst_host, dst_port);
        let path = if method == Method::CONNECT {
            target_authority.clone()
        } else {
            req.uri().path().to_string()
        };
        let query = req.uri().query().map(ToOwned::to_owned);
        let headers = req.headers().clone();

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
        ctx.direction = TrafficDirection::Egress;
        ctx.dst_host = Some(dst_host.clone());
        ctx.dst_port = Some(dst_port);
        ctx.geo = snap
            .geo_resolver
            .resolve(ctx.client.real_ip, &ctx.request_headers, false);

        // 1. Proxy-Authorization Basic Auth (if enabled on egress listener)
        if listener.require_auth {
            match verify_proxy_auth(&ctx, listener) {
                Some(user) => {
                    if let Some(gs) = listener.user_groups.get(&user) {
                        ctx.auth_groups = gs.clone();
                    }
                    ctx.auth_user = Some(user);
                }
                None => {
                    ctx.audit_verdict = "BLOCK_PROXY_AUTH".into();
                    self.record_egress(&ctx, "-", 407, Some("proxy_auth_required"));
                    let mut resp =
                        text_response(StatusCode::PROXY_AUTHENTICATION_REQUIRED, "Proxy Auth Required");
                    resp.headers_mut().insert(
                        header::PROXY_AUTHENTICATE,
                        HeaderValue::from_static("Basic realm=\"Ferry Egress\""),
                    );
                    return Ok(resp);
                }
            }
        }

        // 2. Match Egress Policy (domain allow/deny, port allowlist, Condition DSL)
        let policy = match snap.match_policy(&listener_name, &dst_host, dst_port, &ctx) {
            Ok(p) => p,
            Err(err) => {
                ctx.audit_verdict = "BLOCK_EGRESS_POLICY".into();
                self.record_egress(&ctx, "-", err.status_code().as_u16(), Some("egress_policy_denied"));
                return Ok(text_response(err.status_code(), &err.to_string()));
            }
        };
        ctx.route_name = Some(policy.name.clone());
        ctx.escaper_name = Some(policy.escaper_name.clone());

        // 3. Run shared plugin pipeline (e.g., ip_acl, rate_limit)
        for plugin in &policy.plugins {
            if !plugin.matches(&ctx) {
                continue;
            }
            match plugin.on_request_filter(&mut ctx).await {
                Ok(PluginAction::Continue) => {}
                Ok(PluginAction::ShortCircuit(sresp)) => {
                    ctx.response_status = Some(sresp.status);
                    self.finish_policy_logging(&policy, &ctx, Some(plugin.name()))
                        .await;
                    return Ok(simple_to_hyper(sresp));
                }
                Err(err) => {
                    ctx.response_status = Some(err.status_code());
                    self.finish_policy_logging(&policy, &ctx, Some("plugin_error"))
                        .await;
                    return Ok(text_response(err.status_code(), &err.to_string()));
                }
            }
        }

        // 4. Anti-SSRF DNS resolution & private-IP guard (via ferry-escaper)
        let verified_addr = match policy.escaper.as_ref() {
            EgressEscaper::Direct { .. } => {
                match resolve_and_verify_target(&dst_host, dst_port, policy.block_private_ips).await
                {
                    Ok(addr) => Some(addr),
                    Err(err) => {
                        if matches!(err, ProxyError::Forbidden(_)) {
                            self.metrics.inc_egress_ssrf_blocked();
                            ctx.audit_verdict = "BLOCK_SSRF".into();
                        }
                        ctx.response_status = Some(err.status_code());
                        self.finish_policy_logging(&policy, &ctx, Some("anti_ssrf"))
                            .await;
                        return Ok(text_response(err.status_code(), &err.to_string()));
                    }
                }
            }
            EgressEscaper::ProxyChain { .. } => {
                // Still block direct private IP literals before forwarding to parent proxy
                if policy.block_private_ips {
                    if let Ok(ip) = dst_host.parse::<std::net::IpAddr>() {
                        if is_private_or_metadata_ip(ip) {
                            self.metrics.inc_egress_ssrf_blocked();
                            ctx.audit_verdict = "BLOCK_SSRF".into();
                            ctx.response_status = Some(StatusCode::FORBIDDEN);
                            self.finish_policy_logging(&policy, &ctx, Some("anti_ssrf"))
                                .await;
                            return Ok(text_response(
                                StatusCode::FORBIDDEN,
                                "anti-SSRF blocked private/metadata IP",
                            ));
                        }
                    }
                }
                None
            }
            EgressEscaper::Deny { status, message } => {
                ctx.audit_verdict = "BLOCK_ESCAPER_DENY".into();
                ctx.response_status = Some(*status);
                self.finish_policy_logging(&policy, &ctx, Some("escaper_deny"))
                    .await;
                return Ok(text_response(*status, message));
            }
        };

        // 5. Dial via ferry-escaper
        let upstream_stream = match policy
            .escaper
            .connect(&dst_host, dst_port, verified_addr)
            .await
        {
            Ok(s) => s,
            Err(err) => {
                ctx.response_status = Some(err.status_code());
                self.finish_policy_logging(&policy, &ctx, Some("egress_dial_error"))
                    .await;
                return Ok(text_response(err.status_code(), &err.to_string()));
            }
        };
        ctx.upstream_addr = Some(
            verified_addr
                .map(|a| a.to_string())
                .unwrap_or_else(|| format!("{dst_host}:{dst_port}")),
        );

        // 6a. HTTPS CONNECT Tunnel
        if method == Method::CONNECT {
            let srv_c = Arc::clone(&self);
            let pol_c = Arc::clone(&policy);
            ctx.response_status = Some(StatusCode::OK);
            tokio::spawn(async move {
                match hyper::upgrade::on(req).await {
                    Ok(upgraded) => {
                        let mut client_io = TokioIo::new(upgraded);
                        let mut up_io = upstream_stream;
                        if let Ok((from_client, from_server)) =
                            tokio::io::copy_bidirectional(&mut client_io, &mut up_io).await
                        {
                            ctx.bytes_in = from_client;
                            ctx.bytes_out = from_server;
                        }
                        // Ferry Audit Hook: Egress traffic departed via ferry-escaper -> record stats
                        srv_c.audit.load_full().record_egress_departure(
                            &ctx,
                            &pol_c.escaper_name,
                            200,
                            ctx.bytes_in,
                            ctx.bytes_out,
                        );
                        srv_c.finish_policy_logging(&pol_c, &ctx, None).await;
                    }
                    Err(e) => {
                        tracing::debug!(error = %e, "CONNECT upgrade failed");
                    }
                }
            });
            return Ok(Response::builder()
                .status(StatusCode::OK)
                .body(full_body(Bytes::new()))
                .unwrap());
        }

        // 6b. Plain HTTP Forward Proxy
        let io = TokioIo::new(upstream_stream);
        let (mut sender, conn) = match hyper::client::conn::http1::handshake(io).await {
            Ok(pair) => pair,
            Err(e) => {
                ctx.response_status = Some(StatusCode::BAD_GATEWAY);
                self.finish_policy_logging(&policy, &ctx, Some("egress_http_handshake"))
                    .await;
                return Ok(text_response(StatusCode::BAD_GATEWAY, &e.to_string()));
            }
        };
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let body_bytes = match req.into_body().collect().await {
            Ok(c) => c.to_bytes(),
            Err(e) => {
                return Ok(text_response(StatusCode::BAD_REQUEST, &e.to_string()));
            }
        };
        ctx.bytes_in = body_bytes.len() as u64;

        let path_and_query = ctx.full_uri_path();
        let uri: Uri = path_and_query
            .parse()
            .unwrap_or_else(|_| Uri::from_static("/"));
        let mut out_req = Request::builder().method(method).uri(uri);
        for (k, v) in &ctx.request_headers {
            let lower = k.as_str().to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "proxy-authorization" | "proxy-connection" | "connection" | "keep-alive"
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
        let built_req = out_req.body(Full::new(body_bytes)).unwrap();

        match sender.send_request(built_req).await {
            Ok(resp) => {
                ctx.response_status = Some(resp.status());
                let (parts, body) = resp.into_parts();
                let bytes = body
                    .collect()
                    .await
                    .map(|c| c.to_bytes())
                    .unwrap_or_default();
                ctx.bytes_out = bytes.len() as u64;
                // Ferry Audit Hook: Egress HTTP traffic departed via ferry-escaper -> record stats
                self.audit.load_full().record_egress_departure(
                    &ctx,
                    &policy.escaper_name,
                    parts.status.as_u16(),
                    ctx.bytes_in,
                    ctx.bytes_out,
                );
                self.finish_policy_logging(&policy, &ctx, None).await;
                let mut rebuilt = Response::from_parts(parts, full_body(bytes));
                rebuilt.headers_mut().remove(header::TRANSFER_ENCODING);
                Ok(rebuilt)
            }
            Err(e) => {
                ctx.response_status = Some(StatusCode::BAD_GATEWAY);
                self.finish_policy_logging(&policy, &ctx, Some("egress_send_error"))
                    .await;
                Ok(text_response(StatusCode::BAD_GATEWAY, &e.to_string()))
            }
        }
    }

    fn record_egress(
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

    async fn finish_policy_logging(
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

fn format_host_port(host: &str, port: u16) -> String {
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
    // Bracketed IPv6: `[2606:4700:4700::1111]:8080` or `[2606:4700:4700::1111]`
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
    // Unbracketed IPv6 literal without port
    if trimmed.matches(':').count() > 1 {
        return (trimmed.to_string(), default_port);
    }
    // Domain or IPv4 with optional `:port`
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

fn full_body(b: Bytes) -> ProxyBody {
    Full::new(b).map_err(|never| match never {}).boxed()
}

fn text_response(status: StatusCode, msg: &str) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(full_body(Bytes::from(msg.to_string())))
        .unwrap()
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
    fn test_parse_host_header_ipv4_ipv6_and_domain() {
        assert_eq!(parse_host_header("ifconfig.io", 80), ("ifconfig.io".into(), 80));
        assert_eq!(parse_host_header("ifconfig.io:8080", 80), ("ifconfig.io".into(), 8080));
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
        assert_eq!(format_host_port("2606:4700:4700::1111", 443), "[2606:4700:4700::1111]:443");
        assert_eq!(format_host_port("1.1.1.1", 80), "1.1.1.1:80");
    }
}
