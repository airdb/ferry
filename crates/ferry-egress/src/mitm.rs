//! Egress Domain-Selective HTTPS MITM & AI Prompt DLP Engine (`crates/ferry-egress/src/mitm.rs`).
//!
//! Enforces **Three Guardrails** to protect macOS / workstation certificate-pinned services
//! while providing L7 Prompt DLP & observability for explicitly configured domains:
//! 1. **Default Ciphertext Pass-Through**: disabled by default (`[egress.mitm] enabled = false`);
//!    only domains matching `mitm_domains` (or `policy.mitm = Some(true)`) are eligible.
//! 2. **Hard Certificate-Pinning Bypass Rail (`bypass_domains` > `mitm_domains`)**:
//!    built-in Apple core services (`*.apple.com`, `*.icloud.com`, `*.mzstatic.com`, `*.cdn-apple.com`, etc.)
//!    and user-configured `bypass_domains` take absolute precedence — checked both on `CONNECT` authority
//!    and again on the raw `ClientHello` SNI (protecting IP-literal `CONNECT` tunnels to Apple IPs).
//! 3. **First-Byte `0x16` Non-TLS Seamless Fallback**:
//!    uses `PrefixedStream` to inspect the first tunnel packet; non-TLS protocols over port 443
//!    transparently fall back to L4 `ManagedRelay` without losing a single byte.

use crate::policy::{CompiledEgressPolicy, CompiledEgressSnapshot};
use crate::server::{
    classify_plugin_code, format_host_port, full_body, simple_to_hyper, text_response,
    EgressServer, EgressTraceState, ProxyBody,
};
use bytes::Bytes;
use ferry_audit::AuditDecision;
use ferry_config::{EgressMitmConfig, DEFAULT_MITM_BYPASS_DOMAINS};
use ferry_conn::{
    relay_bidirectional_managed, ConnProtocol, RegisterConnSpec, TrackedConn,
};
use ferry_core::{
    ClientInfo, GeoInfo, PluginAction, ProxyError, RequestContext, TrafficDirection,
};
use ferry_escaper::{ConnectTraceMeta, EgressEscaper};
use ferry_fingerprint::{evaluate_client_fingerprint, peek_tls_client_hello, TlsFingerprint};
use ferry_router::DomainMatcher;
use ferry_tls::{
    build_mitm_tls_acceptor_for_cert, CertAgent, UpstreamTlsConnector, UpstreamTlsSpec,
};
use ferry_trace::{MatchStepRecord, RequestTimeline, StageOutcome, TraceContext};
use http::{header, HeaderMap, HeaderName, Request, Response, StatusCode, Uri, Version};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper::client::conn::http1::SendRequest;
use hyper::service::service_fn;
use hyper::upgrade::Upgraded;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use parking_lot::Mutex;
use serde::Serialize;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MitmDecision {
    /// Guardrail 1: MITM disabled or target domain not in `mitm_domains` -> L4 ciphertext tunnel.
    Passthrough,
    /// Guardrail 2: Target domain matched `bypass_domains` (Apple / certificate-pinned service) -> forced L4 tunnel.
    BypassPinned,
    /// Target domain matched `mitm_domains` and passed `bypass_domains` -> selective TLS decryption & DLP.
    Decrypt,
}

impl MitmDecision {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Passthrough => "passthrough",
            Self::BypassPinned => "bypass_pinned",
            Self::Decrypt => "decrypt_dlp",
        }
    }
}

pub struct CompiledEgressMitm {
    pub enabled: bool,
    pub mitm_domains: Vec<String>,
    pub effective_bypass_domains: Vec<String>,
    mitm_matcher: DomainMatcher<()>,
    bypass_matcher: DomainMatcher<()>,
    pub handshake_timeout: Duration,
    pub upstream_tls: Option<UpstreamTlsConnector>,
}

impl CompiledEgressMitm {
    pub fn compile(cfg: &EgressMitmConfig) -> Result<Self, ProxyError> {
        let mut effective_bypass = Vec::new();
        let mut push_bypass = |raw: &str| {
            let norm = raw.trim().to_ascii_lowercase();
            if !norm.is_empty() && !effective_bypass.contains(&norm) {
                effective_bypass.push(norm);
            }
        };

        if cfg.protect_apple_services {
            for d in DEFAULT_MITM_BYPASS_DOMAINS {
                push_bypass(d);
            }
        }
        for d in &cfg.bypass_domains {
            push_bypass(d);
        }

        let mut bypass_matcher = DomainMatcher::with_wildcard_apex();
        for d in &effective_bypass {
            bypass_matcher.insert(d, ());
        }

        let mut mitm_domains = Vec::new();
        let mut mitm_matcher = DomainMatcher::with_wildcard_apex();
        for d in &cfg.mitm_domains {
            let norm = d.trim().to_ascii_lowercase();
            if !norm.is_empty() {
                mitm_matcher.insert(&norm, ());
                if !mitm_domains.contains(&norm) {
                    mitm_domains.push(norm);
                }
            }
        }

        let upstream_tls = if cfg.enabled {
            Some(UpstreamTlsConnector::build(&UpstreamTlsSpec {
                sni_override: None,
                ca_path: cfg.upstream_ca_path.clone(),
                insecure_skip_verify: cfg.upstream_insecure_skip_verify,
                client_cert_path: None,
                client_key_path: None,
            })?)
        } else {
            None
        };

        Ok(Self {
            enabled: cfg.enabled,
            mitm_domains,
            effective_bypass_domains: effective_bypass,
            mitm_matcher,
            bypass_matcher,
            handshake_timeout: Duration::from_secs(cfg.handshake_timeout_secs.max(1)),
            upstream_tls,
        })
    }

    pub fn is_bypassed(&self, host_or_sni: &str) -> bool {
        let clean = host_or_sni
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        !clean.is_empty() && !self.bypass_matcher.is_empty() && self.bypass_matcher.matches(clean)
    }

    /// Evaluate the 2 static domain guardrails (`bypass_domains` > `policy_override` / `mitm_domains`).
    pub fn decide(&self, dst_host: &str, policy_override: Option<bool>) -> MitmDecision {
        if !self.enabled || policy_override == Some(false) {
            return MitmDecision::Passthrough;
        }
        let clean = dst_host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        if self.is_bypassed(clean) {
            return MitmDecision::BypassPinned;
        }
        if policy_override == Some(true)
            || (!self.mitm_matcher.is_empty() && self.mitm_matcher.matches(clean))
        {
            return MitmDecision::Decrypt;
        }
        MitmDecision::Passthrough
    }
}

pub(crate) struct MitmTunnelContext {
    pub listener_name: String,
    pub base_client: ClientInfo,
    pub geo: GeoInfo,
    pub auth_user: Option<String>,
    pub auth_groups: Vec<String>,
    pub tenant_id: String,
    pub dst_host: String,
    pub dst_port: u16,
    pub verified_addr: Option<SocketAddr>,
    pub outer_ctx: RequestContext,
    pub outer_tstate: EgressTraceState,
    pub outer_resp_headers: HeaderMap,
    pub policy: Arc<CompiledEgressPolicy>,
    pub snap: Arc<CompiledEgressSnapshot>,
    pub cert_agent: Arc<CertAgent>,
    pub upstream_tls: UpstreamTlsConnector,
}

#[derive(Clone)]
struct MitmInnerSession {
    srv: Arc<EgressServer>,
    snap: Arc<CompiledEgressSnapshot>,
    policy: Arc<CompiledEgressPolicy>,
    listener_name: String,
    client_template: ClientInfo,
    tls_fp_opt: Option<Arc<TlsFingerprint>>,
    known_ja4_map: Arc<HashMap<String, String>>,
    geo: GeoInfo,
    auth_user: Option<String>,
    auth_groups: Vec<String>,
    dst_host: String,
    dst_port: u16,
    effective_sni: String,
    verified_addr: Option<SocketAddr>,
    dns_resolved_ips: Vec<String>,
    ssrf_checked: bool,
    outer_trace_ctx: TraceContext,
    upstream_tls: UpstreamTlsConnector,
    warm_sender: Arc<Mutex<Option<SendRequest<Full<Bytes>>>>>,
    warm_reused: Arc<AtomicBool>,
    tracked: Arc<TrackedConn>,
}

/// Entry point spawned after `HTTP/1.1 200 OK` on an `HTTP CONNECT` tunnel whose domain matched `MitmDecision::Decrypt`.
pub(crate) async fn serve_selective_mitm_tunnel(
    srv: Arc<EgressServer>,
    upgraded: Upgraded,
    up_io: TcpStream,
    mctx: MitmTunnelContext,
    relay_t0: Instant,
) {
    serve_selective_mitm_io(srv, TokioIo::new(upgraded), up_io, mctx, relay_t0).await;
}

pub(crate) async fn serve_selective_mitm_io<C, U>(
    srv: Arc<EgressServer>,
    client_io: C,
    mut up_io: U,
    mut mctx: MitmTunnelContext,
    relay_t0: Instant,
) where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let target_authority = format_host_port(&mctx.dst_host, mctx.dst_port);
    let tracked = Arc::new(srv.conn_mgr.registry().register(RegisterConnSpec {
        protocol: ConnProtocol::EgressConnect,
        direction: TrafficDirection::Egress,
        listener: mctx.listener_name.clone(),
        tenant: mctx.tenant_id.clone(),
        route_or_policy: Some(mctx.policy.name.clone()),
        client_ip: mctx.base_client.real_ip,
        auth_user: mctx.auth_user.clone(),
        target: target_authority.clone(),
        ja4: None,
    }));

    let hs_timeout = mctx.snap.mitm.handshake_timeout;
    let (mut prefixed_client, tls_fp_raw) = peek_tls_client_hello(client_io, hs_timeout).await;

    if let Some(ref tfp) = tls_fp_raw {
        tracked.set_ja4(tfp.ja4.clone());
        if mctx.snap.fingerprint_cfg.enabled && mctx.snap.fingerprint_cfg.egress_connect_sniff {
            srv.fp_hub
                .observe_egress_connect_ja4(&tfp.ja4, tfp.sni.is_some());
        }
        if let Some(label) = mctx.snap.fingerprint_cfg.known_ja4.get(&tfp.ja4) {
            mctx.outer_ctx.client.fingerprint.client_family = label.clone();
        }
        mctx.outer_ctx.client.tls_sni = tfp.sni.clone();
        mctx.outer_ctx.client.tls_alpn = tfp.alpn.clone();
        mctx.outer_ctx.client.tls_version = Some(tfp.tls_version_label.clone());
        mctx.outer_ctx.client.fingerprint.ja4 = Some(tfp.ja4.clone());
        mctx.outer_ctx.client.fingerprint.ja3 = Some(tfp.ja3.clone());
        mctx.outer_ctx.client.fingerprint.tls_has_grease = tfp.has_grease;
        mctx.outer_ctx.client.fingerprint.direct_ip_tls = tfp.sni.is_none();
    }

    // Guardrail 3: Empty or Non-TLS first packet (`first_byte != 0x16`) -> seamless L4 passthrough!
    let first_byte = prefixed_client.prefix().first().copied();
    if first_byte.is_none() {
        mctx.outer_tstate.close_reason = Some("eof_before_tls".into());
        mctx.outer_tstate.timeline.end_stage(
            "tunnel_relay",
            relay_t0,
            StageOutcome::Ok,
            Some("tx=0B rx=0B close=eof_before_tls".into()),
        );
        srv.record_trace_snapshot(
            &mctx.outer_ctx,
            &mctx.outer_tstate,
            200,
            "OK",
            None,
            &mctx.outer_resp_headers,
        );
        srv.finish_policy_logging(&mctx.policy, &mctx.outer_ctx, None)
            .await;
        return;
    }

    if first_byte != Some(0x16) {
        let rcfg = srv.conn_mgr.relay_config();
        let hard_stop = srv.conn_mgr.drain().subscribe_hard_stop();
        let outcome = relay_bidirectional_managed(
            &mut prefixed_client,
            &mut up_io,
            &tracked,
            &rcfg,
            hard_stop,
        )
        .await;
        mctx.outer_ctx.bytes_in = outcome.bytes_in;
        mctx.outer_ctx.bytes_out = outcome.bytes_out;
        let close_reason = format!("mitm_fallback_non_tls:{}", outcome.close_reason);
        mctx.outer_tstate.close_reason = Some(close_reason.clone());
        mctx.outer_tstate.timeline.end_stage(
            "tunnel_relay",
            relay_t0,
            StageOutcome::Ok,
            Some(format!(
                "tx={}B rx={}B close={close_reason}",
                outcome.bytes_in, outcome.bytes_out
            )),
        );
        srv.audit.load_full().record_egress_departure(
            &mctx.outer_ctx,
            &mctx.policy.escaper_name,
            200,
            outcome.bytes_in,
            outcome.bytes_out,
        );
        srv.record_trace_snapshot(
            &mctx.outer_ctx,
            &mctx.outer_tstate,
            200,
            "OK",
            None,
            &mctx.outer_resp_headers,
        );
        srv.finish_policy_logging(&mctx.policy, &mctx.outer_ctx, None)
            .await;
        return;
    }

    // Guardrail 2b: Inspect raw ClientHello SNI against `bypass_domains`
    // (protects Apple / certificate-pinned hosts even when CONNECT targeted a raw IP literal!)
    if let Some(sni) = tls_fp_raw.as_ref().and_then(|fp| fp.sni.as_deref()) {
        if mctx.snap.mitm.is_bypassed(sni) {
            let rcfg = srv.conn_mgr.relay_config();
            let hard_stop = srv.conn_mgr.drain().subscribe_hard_stop();
            let outcome = relay_bidirectional_managed(
                &mut prefixed_client,
                &mut up_io,
                &tracked,
                &rcfg,
                hard_stop,
            )
            .await;
            mctx.outer_ctx.bytes_in = outcome.bytes_in;
            mctx.outer_ctx.bytes_out = outcome.bytes_out;
            let close_reason = format!("mitm_bypass_pinned_sni({sni}):{}", outcome.close_reason);
            mctx.outer_tstate.close_reason = Some(close_reason.clone());
            mctx.outer_tstate.timeline.end_stage(
                "tunnel_relay",
                relay_t0,
                StageOutcome::Ok,
                Some(format!(
                    "tx={}B rx={}B close={close_reason}",
                    outcome.bytes_in, outcome.bytes_out
                )),
            );
            srv.audit.load_full().record_egress_departure(
                &mctx.outer_ctx,
                &mctx.policy.escaper_name,
                200,
                outcome.bytes_in,
                outcome.bytes_out,
            );
            srv.record_trace_snapshot(
                &mctx.outer_ctx,
                &mctx.outer_tstate,
                200,
                "OK",
                None,
                &mctx.outer_resp_headers,
            );
            srv.finish_policy_logging(&mctx.policy, &mctx.outer_ctx, None)
                .await;
            return;
        }
    }

    // Parallel Client TLS (LocalRootCa leaf) & Origin TLS (System CA / custom CA verified) handshakes
    let effective_sni = if mctx.dst_host.parse::<IpAddr>().is_err() {
        mctx.dst_host.clone()
    } else {
        tls_fp_raw
            .as_ref()
            .and_then(|fp| fp.sni.clone())
            .unwrap_or_else(|| mctx.dst_host.clone())
    };

    let hs_t0 = mctx.outer_tstate.timeline.begin();
    let leaf_cert = match mctx.cert_agent.fetch(&effective_sni).await {
        Ok(ck) => ck,
        Err(cert_err) => {
            if mctx.cert_agent.passthrough_on_error() {
                mctx.outer_ctx.add_tag("mitm:cert_err_passthrough");
                mctx.outer_tstate.mitm_decrypted = false;
                let rcfg = srv.conn_mgr.relay_config();
                let hard_stop = srv.conn_mgr.drain().subscribe_hard_stop();
                let outcome = relay_bidirectional_managed(
                    &mut prefixed_client,
                    &mut up_io,
                    &tracked,
                    &rcfg,
                    hard_stop,
                )
                .await;
                mctx.outer_tstate.close_reason = Some(outcome.close_reason.to_string());
                srv.record_trace_snapshot(
                    &mctx.outer_ctx,
                    &mctx.outer_tstate,
                    200,
                    "OK",
                    None,
                    &mctx.outer_resp_headers,
                );
                srv.finish_policy_logging(&mctx.policy, &mctx.outer_ctx, None)
                    .await;
                return;
            }
            let rcode = cert_err.reason_code();
            let err_msg = cert_err.to_string();
            mctx.outer_tstate.mitm_decrypted = true;
            mctx.outer_tstate.close_reason = Some(err_msg.clone());
            mctx.outer_tstate.timeline.end_stage(
                "mitm_cert_fetch",
                hs_t0,
                StageOutcome::Error,
                Some(err_msg.clone()),
            );
            mctx.outer_ctx.response_status = Some(StatusCode::BAD_GATEWAY);
            srv.record_trace_snapshot(
                &mctx.outer_ctx,
                &mctx.outer_tstate,
                502,
                rcode,
                Some(&err_msg),
                &mctx.outer_resp_headers,
            );
            srv.finish_policy_logging(&mctx.policy, &mctx.outer_ctx, Some(rcode))
                .await;
            return;
        }
    };

    let acceptor = build_mitm_tls_acceptor_for_cert(leaf_cert);
    let hs_pair = tokio::time::timeout(hs_timeout, async {
        let client_fut = async {
            acceptor
                .accept(prefixed_client)
                .await
                .map_err(|e| format!("client_tls_accept_failed: {e}"))
        };
        let upstream_fut = async {
            mctx.upstream_tls
                .connect_stream(up_io, Some(&effective_sni), &target_authority)
                .await
                .map_err(|e| format!("origin_tls_verify_failed: {e}"))
        };
        tokio::try_join!(client_fut, upstream_fut)
    })
    .await;

    let (client_tls, up_tls) = match hs_pair {
        Ok(Ok(pair)) => {
            mctx.outer_tstate.mitm_decrypted = true;
            mctx.outer_tstate.timeline.end_stage(
                "mitm_tls_handshake",
                hs_t0,
                StageOutcome::Ok,
                Some(format!("sni={effective_sni}")),
            );
            pair
        }
        Ok(Err(err_msg)) => {
            mctx.outer_tstate.mitm_decrypted = true;
            mctx.outer_tstate.close_reason = Some(err_msg.clone());
            mctx.outer_tstate.timeline.end_stage(
                "mitm_tls_handshake",
                hs_t0,
                StageOutcome::Error,
                Some(err_msg.clone()),
            );
            mctx.outer_ctx.response_status = Some(StatusCode::BAD_GATEWAY);
            srv.record_trace_snapshot(
                &mctx.outer_ctx,
                &mctx.outer_tstate,
                502,
                "EGR_MITM_TLS_ERR",
                Some(&err_msg),
                &mctx.outer_resp_headers,
            );
            srv.finish_policy_logging(&mctx.policy, &mctx.outer_ctx, Some("EGR_MITM_TLS_ERR"))
                .await;
            return;
        }
        Err(_) => {
            let msg = format!("mitm TLS handshake timed out after {}s", hs_timeout.as_secs());
            mctx.outer_tstate.mitm_decrypted = true;
            mctx.outer_tstate.close_reason = Some(msg.clone());
            mctx.outer_tstate.timeline.end_stage(
                "mitm_tls_handshake",
                hs_t0,
                StageOutcome::Error,
                Some(msg.clone()),
            );
            mctx.outer_ctx.response_status = Some(StatusCode::GATEWAY_TIMEOUT);
            srv.record_trace_snapshot(
                &mctx.outer_ctx,
                &mctx.outer_tstate,
                504,
                "EGR_MITM_TLS_TIMEOUT",
                Some(&msg),
                &mctx.outer_resp_headers,
            );
            srv.finish_policy_logging(&mctx.policy, &mctx.outer_ctx, Some("EGR_MITM_TLS_TIMEOUT"))
                .await;
            return;
        }
    };

    let warm_sender_opt = srv
        .conn_pool
        .handshake_io(up_tls, &target_authority, false)
        .await
        .ok();

    let mut client_template = mctx.base_client.clone();
    {
        let (_, tls_conn) = client_tls.get_ref();
        client_template.tls_sni = tls_conn
            .server_name()
            .map(ToOwned::to_owned)
            .or_else(|| tls_fp_raw.as_ref().and_then(|fp| fp.sni.clone()));
        client_template.tls_alpn = tls_conn
            .alpn_protocol()
            .and_then(|a| std::str::from_utf8(a).ok())
            .map(ToOwned::to_owned);
    }
    if let Some(ref tfp) = tls_fp_raw {
        client_template.tls_version = Some(tfp.tls_version_label.clone());
    }

    let known_ja4_map: HashMap<String, String> = mctx
        .snap
        .fingerprint_cfg
        .known_ja4
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    let warm_sender_arc = Arc::new(Mutex::new(warm_sender_opt));
    let return_pool_key = match (mctx.verified_addr, mctx.policy.escaper.as_ref()) {
        (Some(vaddr), EgressEscaper::Direct { .. }) => Some(format!(
            "egress-https://{}:{}:{vaddr}",
            mctx.policy.escaper_name, effective_sni
        )),
        _ => None,
    };

    let session = MitmInnerSession {
        srv: Arc::clone(&srv),
        snap: Arc::clone(&mctx.snap),
        policy: Arc::clone(&mctx.policy),
        listener_name: mctx.listener_name.clone(),
        client_template,
        tls_fp_opt: tls_fp_raw.map(Arc::new),
        known_ja4_map: Arc::new(known_ja4_map),
        geo: mctx.geo.clone(),
        auth_user: mctx.auth_user.clone(),
        auth_groups: mctx.auth_groups.clone(),
        dst_host: mctx.dst_host.clone(),
        dst_port: mctx.dst_port,
        effective_sni,
        verified_addr: mctx.verified_addr,
        dns_resolved_ips: mctx.outer_tstate.dns_resolved_ips.clone(),
        ssrf_checked: mctx.outer_tstate.ssrf_checked,
        outer_trace_ctx: mctx.outer_tstate.trace_ctx.clone(),
        upstream_tls: mctx.upstream_tls.clone(),
        warm_sender: Arc::clone(&warm_sender_arc),
        warm_reused: Arc::new(AtomicBool::new(false)),
        tracked: Arc::clone(&tracked),
    };

    let io = TokioIo::new(client_tls);
    let builder = AutoServerBuilder::new(TokioExecutor::new());
    let svc = service_fn(move |inner_req| {
        let sess = session.clone();
        async move { handle_mitm_inner_request(sess, inner_req).await }
    });

    let mut kill_rx = tracked.subscribe_kill();
    let mut hard_stop_rx = srv.conn_mgr.drain().subscribe_hard_stop();

    tokio::select! {
        _ = builder.serve_connection(io, svc) => {}
        _ = kill_rx.changed() => {}
        _ = hard_stop_rx.changed() => {}
    }

    if let Some(pkey) = return_pool_key {
        let leftover = warm_sender_arc.lock().take();
        if let Some(idle_sender) = leftover {
            srv.conn_pool
                .put_back(pkey, idle_sender, &HeaderMap::new());
        }
    }
}

async fn handle_mitm_inner_request(
    sess: MitmInnerSession,
    req: Request<Incoming>,
) -> Result<Response<ProxyBody>, std::convert::Infallible> {
    let parse_t0 = Instant::now();
    let method = req.method().clone();
    let req_version = req.version();
    let version_str = match req_version {
        Version::HTTP_2 => "HTTP/2.0",
        _ => "HTTP/1.1",
    };
    let path = if req.uri().path().is_empty() {
        "/".to_string()
    } else {
        req.uri().path().to_string()
    };
    let query = req.uri().query().map(ToOwned::to_owned);
    let headers = req.headers().clone();

    let default_authority = if sess.dst_port == 443 {
        sess.dst_host.clone()
    } else {
        format_host_port(&sess.dst_host, sess.dst_port)
    };
    let inner_host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| req.uri().authority().map(|a| a.as_str().to_string()))
        .unwrap_or(default_authority);

    let mut client = sess.client_template.clone();
    if sess.snap.fingerprint_cfg.enabled {
        client.fingerprint = evaluate_client_fingerprint(
            sess.tls_fp_opt.as_deref(),
            client.tls_sni.as_deref(),
            method.as_str(),
            req_version,
            &inner_host,
            true,
            &headers,
            &sess.known_ja4_map,
        );
        sess.srv
            .fp_hub
            .observe(TrafficDirection::Egress, &client.fingerprint);
    }

    let mut trace_ctx = TraceContext::from_headers_verified(
        &headers,
        Some(client.real_ip),
        Some(&sess.snap.xray_verifier),
    );
    if !trace_ctx.xray && sess.outer_trace_ctx.xray {
        trace_ctx.xray = true;
        trace_ctx.xray_level = sess.outer_trace_ctx.xray_level;
    }

    let mut ctx = RequestContext::new(
        &sess.listener_name,
        client,
        method.as_str(),
        "https",
        version_str,
        inner_host.clone(),
        path,
        query,
        headers,
    );
    ctx.start_time = parse_t0;
    ctx.direction = TrafficDirection::Egress;
    ctx.dst_host = Some(sess.dst_host.clone());
    ctx.dst_port = Some(sess.dst_port);
    ctx.geo = sess.geo.clone();
    ctx.auth_user = sess.auth_user.clone();
    ctx.auth_groups = sess.auth_groups.clone();
    ctx.route_name = Some(sess.policy.name.clone());
    ctx.escaper_name = Some(sess.policy.escaper_name.clone());
    ctx.add_tag("mitm:decrypted");

    let mut timeline = RequestTimeline::new(parse_t0);
    timeline.end_stage(
        "mitm_http_parse",
        parse_t0,
        StageOutcome::Ok,
        Some(format!("{} https://{}{}", method.as_str(), inner_host, ctx.path)),
    );

    let dialed_label = sess
        .verified_addr
        .map(|a| a.to_string())
        .unwrap_or_else(|| format!("chain->{}", format_host_port(&sess.dst_host, sess.dst_port)));

    let mut tstate = EgressTraceState {
        node_id: sess.snap.node_name.clone(),
        trace_ctx: trace_ctx.clone(),
        timeline,
        match_steps: Vec::<MatchStepRecord>::new(),
        policy_name: Some(sess.policy.name.clone()),
        escaper_name: Some(sess.policy.escaper_name.clone()),
        escaper_kind: Some(sess.policy.escaper.kind_str().to_string()),
        dst_host: sess.dst_host.clone(),
        dst_port: sess.dst_port,
        dns_resolved_ips: sess.dns_resolved_ips.clone(),
        ssrf_checked: sess.ssrf_checked,
        ssrf_blocked_ip: None,
        dialed_addr: Some(dialed_label.clone()),
        conn_reused: None,
        tunnel_mode: false,
        mitm_decrypted: true,
        close_reason: None,
        parent_proxy_status: None,
        parent_server_timing: None,
        dns_source: None,
        egress_bind: None,
        tls_mode: Some(
            sess.snap
                .cert_agent
                .as_ref()
                .map(|a| format!("mitm({})", a.mode()))
                .unwrap_or_else(|| "mitm".into()),
        ),
    };

    // 1. Header-stage plugins (`DlpPlugin` query guard, `LlmQuotaPlugin` RPM, `FingerprintPlugin`, `RateLimit`, `Waf`)
    for plugin in &sess.policy.plugins {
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
                    sess.srv.fp_hub.inc_blocked();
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
                sess.srv.finalize_and_record(
                    &ctx,
                    &mut tstate,
                    sc,
                    rcode,
                    Some(plugin.name()),
                    resp.headers_mut(),
                );
                sess.srv
                    .finish_policy_logging(&sess.policy, &ctx, Some(rcode))
                    .await;
                return Ok(resp);
            }
            Err(err) => {
                let sc = err.status_code();
                let msg = err.to_string();
                tstate
                    .timeline
                    .end_stage(stage_name, pt0, StageOutcome::Error, Some(msg.clone()));
                ctx.response_status = Some(sc);
                let mut resp = text_response(sc, &msg);
                sess.srv.finalize_and_record(
                    &ctx,
                    &mut tstate,
                    sc.as_u16(),
                    "EGR_PLUGIN_ERR",
                    Some(&msg),
                    resp.headers_mut(),
                );
                sess.srv
                    .finish_policy_logging(&sess.policy, &ctx, Some("EGR_PLUGIN_ERR"))
                    .await;
                return Ok(resp);
            }
        }
    }

    // 2. Collect decrypted request payload & run Prompt DLP (`mask` / `block` / `audit_only`) + LLM TPM Quota
    let mut body_bytes = match req.into_body().collect().await {
        Ok(c) => c.to_bytes(),
        Err(e) => {
            return Ok(text_response(StatusCode::BAD_REQUEST, &e.to_string()));
        }
    };
    ctx.bytes_in = body_bytes.len() as u64;
    sess.tracked.add_bytes_in(ctx.bytes_in);

    for plugin in &sess.policy.plugins {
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
                sess.srv.finalize_and_record(
                    &ctx,
                    &mut tstate,
                    sc,
                    rcode,
                    Some(&ctx.audit_verdict),
                    resp.headers_mut(),
                );
                sess.srv
                    .finish_policy_logging(&sess.policy, &ctx, Some(rcode))
                    .await;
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
                sess.srv.finalize_and_record(
                    &ctx,
                    &mut tstate,
                    sc.as_u16(),
                    "EGR_PLUGIN_ERR",
                    Some(&msg),
                    resp.headers_mut(),
                );
                sess.srv
                    .finish_policy_logging(&sess.policy, &ctx, Some("EGR_PLUGIN_ERR"))
                    .await;
                return Ok(resp);
            }
        }
    }

    // Global `[audit.dlp]` Outbound Payload Guard (SHA-256 WORM audit chain)
    if let AuditDecision::Block(sresp) = sess.srv.audit.load_full().audit_egress_payload(
        &mut ctx,
        &sess.policy.escaper_name,
        &mut body_bytes,
    ) {
        let sc = sresp.status.as_u16();
        ctx.response_status = Some(sresp.status);
        let mut resp = simple_to_hyper(sresp);
        sess.srv.finalize_and_record(
            &ctx,
            &mut tstate,
            sc,
            "EGR_DLP_BLOCK",
            Some(&ctx.audit_verdict),
            resp.headers_mut(),
        );
        sess.srv
            .finish_policy_logging(&sess.policy, &ctx, Some("EGR_DLP_BLOCK"))
            .await;
        return Ok(resp);
    }

    let mut mirror_handle = if !sess.policy.mirror_fanout.is_empty() {
        Some(sess.policy.mirror_fanout.dispatch(
            &sess.policy.name,
            &ctx,
            &body_bytes,
            &sess.srv.mirror_hub,
            Some(&sess.srv.metrics),
        ))
    } else {
        None
    };

    let build_https_origin_req = |b: Bytes| -> Request<Full<Bytes>> {
        let path_and_query = ctx.full_uri_path();
        let uri: Uri = path_and_query
            .parse()
            .unwrap_or_else(|_| Uri::from_static("/"));
        let mut out_req = Request::builder().method(method.clone()).uri(uri);
        let mut has_host = false;
        for (k, v) in &ctx.request_headers {
            let lower = k.as_str().to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "proxy-authorization"
                    | "proxy-connection"
                    | "connection"
                    | "keep-alive"
                    | "transfer-encoding"
                    | "upgrade"
                    | "x-ferry-hop"
                    | "x-ferry-via"
                    | "x-ferry-trace"
            ) {
                continue;
            }
            if lower == "host" {
                has_host = true;
            }
            out_req = out_req.header(k, v);
        }
        if !has_host {
            out_req = out_req.header(header::HOST, &inner_host);
        }
        out_req.body(Full::new(b)).unwrap()
    };

    let https_pool_key = match (sess.verified_addr, sess.policy.escaper.as_ref()) {
        (Some(vaddr), EgressEscaper::Direct { .. }) => Some(format!(
            "egress-https://{}:{}:{vaddr}",
            sess.policy.escaper_name, sess.effective_sni
        )),
        _ => None,
    };

    // 3. Dispatch over warm tunnel TLS sender, pooled HTTPS Keep-Alive sender, or newly dialed TLS stream
    let mut attempt_resp = None;

    let warm_opt = sess.warm_sender.lock().take();
    if let Some(mut warm) = warm_opt {
        let was_reused = sess.warm_reused.swap(true, Ordering::Relaxed);
        let fwd_t0 = tstate.timeline.begin();
        if let Ok(r) = warm
            .send_request(build_https_origin_req(body_bytes.clone()))
            .await
        {
            attempt_resp = Some((r, warm, fwd_t0, was_reused));
        }
    }

    if attempt_resp.is_none() {
        if let Some(ref pkey) = https_pool_key {
            if let Some(mut pooled) = sess.srv.conn_pool.checkout(pkey) {
                let reuse_t0 = tstate.timeline.begin();
                if let Ok(r) = pooled
                    .send_request(build_https_origin_req(body_bytes.clone()))
                    .await
                {
                    tstate.timeline.end_stage(
                        "escaper_dial",
                        reuse_t0,
                        StageOutcome::Ok,
                        Some(format!("{dialed_label} (https_reused=true)")),
                    );
                    attempt_resp = Some((r, pooled, reuse_t0, true));
                }
            }
        }
    }

    let (resp, sender, fwd_t0, reused) = if let Some(hit) = attempt_resp {
        hit
    } else {
        if https_pool_key.is_some() {
            sess.srv.conn_pool.record_miss();
        }
        let connect_meta = ConnectTraceMeta {
            request_id: ctx.request_id.clone(),
            traceparent: trace_ctx.format_traceparent(),
            hop: trace_ctx.hop,
            via: trace_ctx.next_via(&sess.snap.node_name),
            xray: trace_ctx.xray,
            xray_header: trace_ctx.downstream_xray_header(),
        };
        let dial_t0 = tstate.timeline.begin();
        let dial_out = match sess
            .policy
            .escaper
            .connect_with_trace(
                &sess.dst_host,
                sess.dst_port,
                sess.verified_addr,
                Some(&connect_meta),
            )
            .await
        {
            Ok(o) => {
                tstate.parent_proxy_status = o.parent_proxy_status.clone();
                tstate.parent_server_timing = o.parent_server_timing.clone();
                tstate.timeline.end_stage(
                    "escaper_dial",
                    dial_t0,
                    StageOutcome::Ok,
                    Some(dialed_label.clone()),
                );
                o
            }
            Err(dial_err) => {
                let msg = dial_err.error.to_string();
                let sc = dial_err.error.status_code();
                tstate.timeline.end_stage(
                    "escaper_dial",
                    dial_t0,
                    StageOutcome::Error,
                    Some(msg.clone()),
                );
                ctx.response_status = Some(sc);
                let mut resp = text_response(sc, &msg);
                sess.srv.finalize_and_record(
                    &ctx,
                    &mut tstate,
                    sc.as_u16(),
                    "EGR_DIAL_CONNECT_ERR",
                    Some(&msg),
                    resp.headers_mut(),
                );
                sess.srv
                    .finish_policy_logging(&sess.policy, &ctx, Some("EGR_DIAL_CONNECT_ERR"))
                    .await;
                return Ok(resp);
            }
        };
        sess.srv.conn_mgr.tune_tcp(&dial_out.stream);
        let target_authority = format_host_port(&sess.dst_host, sess.dst_port);
        let tls_t0 = tstate.timeline.begin();
        let up_tls = match sess
            .upstream_tls
            .connect_stream(dial_out.stream, Some(&sess.effective_sni), &target_authority)
            .await
        {
            Ok(ts) => {
                tstate.timeline.end_stage(
                    "origin_tls_handshake",
                    tls_t0,
                    StageOutcome::Ok,
                    Some(format!("sni={}", sess.effective_sni)),
                );
                ts
            }
            Err(e) => {
                let msg = e.to_string();
                tstate.timeline.end_stage(
                    "origin_tls_handshake",
                    tls_t0,
                    StageOutcome::Error,
                    Some(msg.clone()),
                );
                ctx.response_status = Some(StatusCode::BAD_GATEWAY);
                let mut resp = text_response(StatusCode::BAD_GATEWAY, &msg);
                sess.srv.finalize_and_record(
                    &ctx,
                    &mut tstate,
                    502,
                    "EGR_MITM_ORIGIN_TLS_ERR",
                    Some(&msg),
                    resp.headers_mut(),
                );
                sess.srv
                    .finish_policy_logging(&sess.policy, &ctx, Some("EGR_MITM_ORIGIN_TLS_ERR"))
                    .await;
                return Ok(resp);
            }
        };
        let fwd_t0 = tstate.timeline.begin();
        let mut s = match sess
            .srv
            .conn_pool
            .handshake_io(up_tls, &target_authority, false)
            .await
        {
            Ok(s) => s,
            Err(e) => {
                let msg = e.to_string();
                ctx.response_status = Some(StatusCode::BAD_GATEWAY);
                let mut resp = text_response(StatusCode::BAD_GATEWAY, &msg);
                sess.srv.finalize_and_record(
                    &ctx,
                    &mut tstate,
                    502,
                    "EGR_UPSTREAM_PROTOCOL",
                    Some(&msg),
                    resp.headers_mut(),
                );
                sess.srv
                    .finish_policy_logging(&sess.policy, &ctx, Some("EGR_UPSTREAM_PROTOCOL"))
                    .await;
                return Ok(resp);
            }
        };
        match s.send_request(build_https_origin_req(body_bytes)).await {
            Ok(r) => (r, s, fwd_t0, false),
            Err(e) => {
                let msg = e.to_string();
                ctx.response_status = Some(StatusCode::BAD_GATEWAY);
                let mut resp = text_response(StatusCode::BAD_GATEWAY, &msg);
                sess.srv.finalize_and_record(
                    &ctx,
                    &mut tstate,
                    502,
                    "EGR_UPSTREAM_PROTOCOL",
                    Some(&msg),
                    resp.headers_mut(),
                );
                sess.srv
                    .finish_policy_logging(&sess.policy, &ctx, Some("EGR_UPSTREAM_PROTOCOL"))
                    .await;
                return Ok(resp);
            }
        }
    };

    tstate.conn_reused = Some(reused);
    ctx.upstream_addr = Some(dialed_label);
    let sc = resp.status();
    ctx.response_status = Some(sc);
    let (mut parts, body) = resp.into_parts();
    ctx.response_headers = parts.headers.clone();

    for plugin in &sess.policy.plugins {
        if plugin.matches(&ctx) {
            let _ = plugin.on_response_filter(&mut ctx).await;
        }
    }
    parts.headers = ctx.response_headers.clone();

    // 4a. Zero-Buffering AI SSE / NDJSON Streaming Fast-Path (`text/event-stream`)
    if is_streaming_content_type(&parts.headers) {
        tstate.timeline.end_stage(
            "https_forward_stream",
            fwd_t0,
            StageOutcome::Ok,
            Some(format!("status={} stream=sse reused={reused}", sc.as_u16())),
        );
        parts.headers.remove(header::TRANSFER_ENCODING);
        sess.srv.finalize_and_record(
            &ctx,
            &mut tstate,
            sc.as_u16(),
            "OK",
            None,
            &mut parts.headers,
        );
        let stream_body = MitmStreamingBody {
            inner: body,
            tracked: Arc::clone(&sess.tracked),
            srv: Arc::clone(&sess.srv),
            policy: Arc::clone(&sess.policy),
            ctx,
            _keep_sender_alive: sender,
            bytes_streamed: 0,
            logged: false,
        };
        return Ok(Response::from_parts(parts, BodyExt::boxed(stream_body)));
    }

    // 4b. Standard Buffered Response Path (deterministic HTTPS Keep-Alive pool checkin & LLM token reconciliation)
    let mut bytes = body
        .collect()
        .await
        .map(|c| c.to_bytes())
        .unwrap_or_default();

    if !ferry_transport::has_connection_close(&parts.headers)
        && !sender.is_closed()
        && sender.is_ready()
    {
        let overflow = {
            let mut guard = sess.warm_sender.lock();
            if guard.is_none() {
                sess.warm_reused.store(true, Ordering::Relaxed);
                *guard = Some(sender);
                None
            } else {
                Some(sender)
            }
        };
        if let (Some(extra_sender), Some(pkey)) = (overflow, https_pool_key) {
            sess.srv
                .conn_pool
                .put_back(pkey, extra_sender, &parts.headers);
        }
    }

    for plugin in &sess.policy.plugins {
        if plugin.matches(&ctx) {
            let _ = plugin
                .on_response_body_chunk(&mut ctx, &mut bytes, true)
                .await;
        }
    }

    ctx.bytes_out = bytes.len() as u64;
    sess.tracked.add_bytes_out(ctx.bytes_out);
    if let Some(mh) = mirror_handle.take() {
        mh.notify_primary(sc.as_u16(), ctx.elapsed_ms(), &bytes);
    }

    tstate.timeline.end_stage(
        "https_forward",
        fwd_t0,
        StageOutcome::Ok,
        Some(format!(
            "status={} bytes={} reused={reused}",
            sc.as_u16(),
            ctx.bytes_out
        )),
    );

    sess.srv.audit.load_full().record_egress_departure(
        &ctx,
        &sess.policy.escaper_name,
        sc.as_u16(),
        ctx.bytes_in,
        ctx.bytes_out,
    );

    let mut rebuilt = Response::from_parts(parts, full_body(bytes));
    rebuilt.headers_mut().remove(header::TRANSFER_ENCODING);
    if ctx.tags.iter().any(|t| t.starts_with("dlp:masked")) {
        if let Ok(v) = http::HeaderValue::from_str("masked") {
            rebuilt
                .headers_mut()
                .insert(HeaderName::from_static("x-ferry-dlp"), v);
        }
    }
    sess.srv.finalize_and_record(
        &ctx,
        &mut tstate,
        sc.as_u16(),
        "OK",
        None,
        rebuilt.headers_mut(),
    );
    sess.srv
        .finish_policy_logging(&sess.policy, &ctx, None)
        .await;
    Ok(rebuilt)
}

fn is_streaming_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|ct| {
            let lower = ct.to_ascii_lowercase();
            lower.contains("text/event-stream") || lower.contains("application/x-ndjson")
        })
        .unwrap_or(false)
}

/// Zero-buffering frame passthrough body for AI SSE (`text/event-stream`) responses over Selective MITM.
struct MitmStreamingBody {
    inner: Incoming,
    tracked: Arc<TrackedConn>,
    srv: Arc<EgressServer>,
    policy: Arc<CompiledEgressPolicy>,
    ctx: RequestContext,
    _keep_sender_alive: SendRequest<Full<Bytes>>,
    bytes_streamed: u64,
    logged: bool,
}

impl MitmStreamingBody {
    fn finalize_once(&mut self) {
        if self.logged {
            return;
        }
        self.logged = true;
        self.ctx.bytes_out = self.bytes_streamed;
        let status = self.ctx.response_status.map(|s| s.as_u16()).unwrap_or(200);
        self.srv.audit.load_full().record_egress_departure(
            &self.ctx,
            &self.policy.escaper_name,
            status,
            self.ctx.bytes_in,
            self.bytes_streamed,
        );
        self.srv
            .record_egress(&self.ctx, &self.policy.name, status, None);
    }
}

impl Body for MitmStreamingBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    let n = data.len() as u64;
                    self.bytes_streamed += n;
                    self.tracked.add_bytes_out(n);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(e))) => {
                self.finalize_once();
                Poll::Ready(Some(Err(e)))
            }
            Poll::Ready(None) => {
                self.finalize_once();
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for MitmStreamingBody {
    fn drop(&mut self) {
        self.finalize_once();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_selective_mitm_three_guardrails_protect_apple_services() {
        // Default config: MITM is completely disabled -> 100% Passthrough
        let default_mitm = CompiledEgressMitm::compile(&EgressMitmConfig::default()).unwrap();
        assert_eq!(
            default_mitm.decide("api.openai.com", None),
            MitmDecision::Passthrough
        );
        assert_eq!(
            default_mitm.decide("p12-icloud.icloud.com", None),
            MitmDecision::Passthrough
        );

        // Selective MITM enabled for AI endpoints, plus even if wildcard `*` or policy override `Some(true)` is used,
        // Apple certificate-pinned domains (`*.apple.com`, `*.icloud.com`, `*.mzstatic.com`, `*.cdn-apple.com`)
        // and custom `bypass_domains` (`*.1password.com`) MUST return `BypassPinned`!
        let cfg = EgressMitmConfig {
            enabled: true,
            mitm_domains: vec![
                "api.openai.com".into(),
                "*.anthropic.com".into(),
            ],
            bypass_domains: vec!["*.1password.com".into()],
            protect_apple_services: true,
            upstream_ca_path: None,
            upstream_insecure_skip_verify: true,
            handshake_timeout_secs: 10,
            cert_agent: Default::default(),
        };
        let engine = CompiledEgressMitm::compile(&cfg).unwrap();

        // Explicitly matched AI domains -> Decrypt
        assert_eq!(engine.decide("api.openai.com", None), MitmDecision::Decrypt);
        assert_eq!(
            engine.decide("api.anthropic.com", None),
            MitmDecision::Decrypt
        );

        // Policy explicit disable (`mitm = Some(false)`) overrides `mitm_domains` -> Passthrough
        assert_eq!(
            engine.decide("api.openai.com", Some(false)),
            MitmDecision::Passthrough
        );

        // Unlisted regular HTTPS domain -> Passthrough (zero MITM)
        assert_eq!(engine.decide("github.com", None), MitmDecision::Passthrough);

        // Apple & custom pinned domains -> BypassPinned EVEN IF policy sets `mitm = Some(true)`!
        for pinned in [
            "icloud.com",
            "p12-contacts.icloud.com",
            "gsa.apple.com",
            "apps.apple.com",
            "is1-ssl.mzstatic.com",
            "updates.cdn-apple.com",
            "my.1password.com",
        ] {
            assert_eq!(
                engine.decide(pinned, None),
                MitmDecision::BypassPinned,
                "expected {pinned} to be BypassPinned"
            );
            assert_eq!(
                engine.decide(pinned, Some(true)),
                MitmDecision::BypassPinned,
                "expected {pinned} to stay BypassPinned even under policy mitm=true"
            );
            assert!(engine.is_bypassed(pinned));
        }
    }

    fn build_test_mctx(
        snap: &Arc<CompiledEgressSnapshot>,
        policy_name: &str,
        dst_host: &str,
        dst_port: u16,
    ) -> MitmTunnelContext {
        let client = ClientInfo::direct(
            "127.0.0.1:54321".parse().unwrap(),
            "127.0.0.1:3128".parse().unwrap(),
        );
        let policy = snap
            .policies_by_listener
            .values()
            .flat_map(|v| v.iter())
            .find(|p| p.name == policy_name)
            .cloned()
            .expect("policy found");
        let target_auth = format_host_port(dst_host, dst_port);
        let outer_ctx = RequestContext::new(
            "proxy_3128",
            client.clone(),
            "CONNECT",
            "https",
            "HTTP/1.1",
            target_auth.clone(),
            target_auth,
            None,
            HeaderMap::new(),
        );
        let outer_tstate = EgressTraceState {
            node_id: snap.node_name.clone(),
            trace_ctx: TraceContext::from_headers(&HeaderMap::new()),
            timeline: RequestTimeline::new(Instant::now()),
            match_steps: Vec::new(),
            policy_name: Some(policy.name.clone()),
            escaper_name: Some(policy.escaper_name.clone()),
            escaper_kind: Some("direct".into()),
            dst_host: dst_host.to_string(),
            dst_port,
            dns_resolved_ips: vec!["93.184.216.34".into()],
            ssrf_checked: true,
            ssrf_blocked_ip: None,
            dialed_addr: Some(format!("93.184.216.34:{dst_port}")),
            conn_reused: None,
            tunnel_mode: true,
            mitm_decrypted: true,
            close_reason: None,
            parent_proxy_status: None,
            parent_server_timing: None,
            dns_source: None,
            egress_bind: None,
            tls_mode: None,
        };
        MitmTunnelContext {
            listener_name: "proxy_3128".into(),
            base_client: client,
            geo: GeoInfo::default(),
            auth_user: Some("dean".into()),
            auth_groups: vec!["eng".into()],
            tenant_id: "default".into(),
            dst_host: dst_host.to_string(),
            dst_port,
            verified_addr: None,
            outer_ctx,
            outer_tstate,
            outer_resp_headers: HeaderMap::new(),
            policy,
            snap: Arc::clone(snap),
            cert_agent: snap.cert_agent.clone().expect("cert_agent active"),
            upstream_tls: snap
                .mitm
                .upstream_tls
                .clone()
                .expect("upstream_tls active"),
        }
    }

    fn build_tls_server_acceptor(ca: &ferry_tls::LocalRootCa, domain: &str) -> tokio_rustls::TlsAcceptor {
        let leaf = ca.issue_leaf(&[domain.to_string()]).unwrap();
        let cert_der = rustls::pki_types::CertificateDer::from(leaf.cert_der);
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(leaf.key_pkcs8_der),
        );
        let mut scfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        scfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        tokio_rustls::TlsAcceptor::from(Arc::new(scfg))
    }

    fn build_tls_client_connector_from_pem(ca_pem: &str) -> tokio_rustls::TlsConnector {
        let mut reader = std::io::BufReader::new(ca_pem.as_bytes());
        let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
            ferry_tls::inspect_pem_bytes("ca", "test", ca_pem.as_bytes())
                .ok()
                .into_iter()
                .flat_map(|_| {
                    let mut r = std::io::BufReader::new(ca_pem.as_bytes());
                    std::iter::from_fn(move || {
                        // parse PEM via base64 lines
                        let _ = &mut r;
                        None
                    })
                })
                .collect();
        let _ = (&mut reader, certs);
        // Strip PEM headers to DER directly
        let b64: String = ca_pem
            .lines()
            .filter(|l| !l.starts_with("-----") && !l.trim().is_empty())
            .collect();
        use base64::Engine;
        let der = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(der))
            .unwrap();
        let mut ccfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        ccfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        tokio_rustls::TlsConnector::from(Arc::new(ccfg))
    }

    #[tokio::test]
    async fn test_mitm_e2e_prompt_dlp_mask_sse_streaming_and_ja4_preservation() {
        use arc_swap::ArcSwap;
        use ferry_audit::{AuditEngine, AuditSpec};
        use ferry_config::FerryConfig;
        use ferry_core::{AtomicPosture, MetricsStore};
        use ferry_tls::LocalRootCa;
        use ferry_trace::{DomainTraceDetail, FlightRecorder};

        let dir = format!("/tmp/ferry-mitm-e2e-mask-{}", std::process::id());
        let _ = std::fs::create_dir_all(&dir);
        let origin_ca = LocalRootCa::generate("openai-real-origin-ca").unwrap();
        let origin_ca_path = format!("{dir}/origin-ca.crt");
        std::fs::write(&origin_ca_path, origin_ca.cert_pem()).unwrap();

        let raw_cfg = format!(
            r#"
[basic]
name = "ferry-mac-test"

[tls]
auto_mode = "local_ca"
on_demand_sni = true

[fingerprint]
enabled = true
egress_connect_sniff = true

[plugins.ai_prompt_dlp]
category = "dlp"
mode = "mask"
detectors = ["api_key", "cloud_credential", "private_key"]

[egress.mitm]
enabled = true
mitm_domains = ["api.openai.com"]
upstream_ca_path = "{origin_ca_path}"

[egress.listeners.proxy_3128]
addr = "127.0.0.1:3128"

[egress.escapers.direct_out]
type = "direct"

[egress.policies.ai_dlp]
listener = "*"
priority = 100
allow_domains = ["api.openai.com", "*.icloud.com"]
plugins = ["ai_prompt_dlp"]
escaper = "direct_out"
"#
        );
        let mut cfg: FerryConfig = toml::from_str(&raw_cfg).unwrap();
        cfg.normalize();

        let posture = Arc::new(AtomicPosture::default());
        let audit = Arc::new(ArcSwap::from_pointee(AuditEngine::new(AuditSpec::default())));
        let snap = Arc::new(
            CompiledEgressSnapshot::compile_with_runtime(
                &cfg,
                Arc::clone(&posture),
                Some(Arc::clone(&audit)),
            )
            .unwrap(),
        );
        let recorder = Arc::new(FlightRecorder::new(64, 500.0));
        let srv = EgressServer::with_recorder(
            Arc::new(ArcSwap::from(Arc::clone(&snap))),
            Arc::clone(&audit),
            Arc::new(MetricsStore::new()),
            Arc::clone(&recorder),
        );

        // Verify dry-run simulator reports `decrypt_dlp` for api.openai.com and `bypass_pinned` for icloud!
        let sim_ai = snap.simulate(&crate::policy::EgressSimulateRequest {
            listener: Some("proxy_3128".into()),
            dst_host: "api.openai.com".into(),
            dst_port: 443,
            client_ip: "127.0.0.1".into(),
            country: None,
            auth_user: None,
            groups: vec![],
        });
        assert_eq!(sim_ai.mitm_action, "decrypt_dlp");

        let sim_apple = snap.simulate(&crate::policy::EgressSimulateRequest {
            listener: Some("proxy_3128".into()),
            dst_host: "p12-contacts.icloud.com".into(),
            dst_port: 443,
            client_ip: "127.0.0.1".into(),
            country: None,
            auth_user: None,
            groups: vec![],
        });
        assert_eq!(sim_apple.mitm_action, "bypass_pinned");

        // Spawn Mock HTTPS `api.openai.com` Origin Server (signed by `origin_ca`)
        let (client_end, ferry_client_io) = tokio::io::duplex(65536);
        let (ferry_up_io, origin_end) = tokio::io::duplex(65536);

        let origin_acceptor = build_tls_server_acceptor(&origin_ca, "api.openai.com");
        let origin_task = tokio::spawn(async move {
            let tls_in = origin_acceptor.accept(origin_end).await.unwrap();
            let svc = service_fn(|req: Request<Incoming>| async move {
                let is_stream = req.uri().query() == Some("stream=1");
                let body = req.into_body().collect().await.unwrap().to_bytes();
                if is_stream {
                    let sse_payload = format!(
                        "data: {{\"seen\":{:?}}}\n\ndata: {{\"delta\":\"Going Well\"}}\n\ndata: [DONE]\n\n",
                        String::from_utf8_lossy(&body)
                    );
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, "text/event-stream")
                            .body(Full::new(Bytes::from(sse_payload)))
                            .unwrap(),
                    )
                } else {
                    Ok(Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Full::new(body))
                        .unwrap())
                }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(tls_in), svc)
                .await;
        });

        let mctx = build_test_mctx(&snap, "ai_dlp", "api.openai.com", 443);
        let mitm_task = tokio::spawn(serve_selective_mitm_io(
            Arc::clone(&srv),
            ferry_client_io,
            ferry_up_io,
            mctx,
            Instant::now(),
        ));

        // Client trusts ONLY Ferry's `LocalRootCa` (proving dynamic `api.openai.com` leaf cert issuance!)
        let ferry_ca_pem = snap.auto_tls.as_ref().unwrap().ca_cert_pem().unwrap();
        let client_tls_connector = build_tls_client_connector_from_pem(ferry_ca_pem);
        let sname = rustls::pki_types::ServerName::try_from("api.openai.com").unwrap();
        let client_tls = client_tls_connector.connect(sname, client_end).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
            .handshake(TokioIo::new(client_tls))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });

        // 1. Prompt containing leaked OpenAI API key + AWS AKIA key -> auto-masked in-place!
        let leaked_prompt = r#"{"model":"gpt-4o","prompt":"debug my key sk-abcdefghijklmnopqrstuvwxyz123456 and aws AKIAIOSFODNN7EXAMPLE"}"#;
        let req1 = Request::builder()
            .method("POST")
            .uri("/v1/chat/completions")
            .header(header::HOST, "api.openai.com")
            .header(header::USER_AGENT, "curl/8.7.1")
            .header("x-ferry-trace", "3")
            .body(Full::new(Bytes::from(leaked_prompt)))
            .unwrap();
        let resp1 = sender.send_request(req1).await.unwrap();
        assert_eq!(resp1.status(), StatusCode::OK);
        assert_eq!(
            resp1
                .headers()
                .get("x-ferry-dlp")
                .and_then(|v| v.to_str().ok()),
            Some("masked")
        );
        let diag = resp1
            .headers()
            .get("x-ferry-diag")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(diag.contains("conn=mitm_new"), "got diag: {diag}");
        let cli_diag = resp1
            .headers()
            .get("x-ferry-diag-client")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(
            cli_diag.contains("ja4=t13") && cli_diag.contains("ja4h=po11"),
            "expected preserved JA4 + inner JA4H, got: {cli_diag}"
        );

        let echoed_bytes = resp1.into_body().collect().await.unwrap().to_bytes();
        let echoed_str = String::from_utf8_lossy(&echoed_bytes);
        assert!(
            !echoed_str.contains("sk-abcdefghijklmnopqrstuvwxyz123456"),
            "raw OpenAI key leaked to origin: {echoed_str}"
        );
        assert!(
            !echoed_str.contains("AKIAIOSFODNN7EXAMPLE"),
            "raw AWS key leaked to origin: {echoed_str}"
        );
        assert!(
            echoed_str.contains("[REDACTED:"),
            "expected [REDACTED:...] placeholder, got: {echoed_str}"
        );

        // 2. AI SSE Streaming (`text/event-stream`) over the SAME decrypted TLS session!
        let req2 = Request::builder()
            .method("POST")
            .uri("/v1/chat/completions?stream=1")
            .header(header::HOST, "api.openai.com")
            .body(Full::new(Bytes::from(r#"{"stream":true,"key":"sk-1234567890abcdefghijklmnopqrstuv"}"#)))
            .unwrap();
        let resp2 = sender.send_request(req2).await.unwrap();
        assert_eq!(resp2.status(), StatusCode::OK);
        assert_eq!(
            resp2
                .headers()
                .get(header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap(),
            "text/event-stream"
        );
        let sse_body = resp2.into_body().collect().await.unwrap().to_bytes();
        let sse_str = String::from_utf8_lossy(&sse_body);
        assert!(sse_str.contains("Going Well") && sse_str.contains("[DONE]"));
        assert!(!sse_str.contains("sk-1234567890abcdefghijklmnopqrstuv"));

        // Verify FlightRecorder recorded `mitm_decrypted = true`
        let traces = recorder.query(None, None, None, None, None, 10);
        assert!(!traces.is_empty());
        assert!(traces.iter().any(|t| matches!(
            t.domain_detail,
            DomainTraceDetail::Egress {
                mitm_decrypted: true,
                ..
            }
        ) && t.path == "/v1/chat/completions"));

        drop(sender);
        let _ = mitm_task.await;
        origin_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_mitm_e2e_dlp_block_apple_sni_pinning_bypass_and_non_tls_fallback() {
        use arc_swap::ArcSwap;
        use ferry_audit::{AuditEngine, AuditSpec};
        use ferry_config::FerryConfig;
        use ferry_core::{AtomicPosture, MetricsStore};
        use ferry_tls::LocalRootCa;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = format!("/tmp/ferry-mitm-e2e-guardrails-{}", std::process::id());
        let _ = std::fs::create_dir_all(&dir);
        let origin_ca = LocalRootCa::generate("origin-ca-guard").unwrap();
        let origin_ca_path = format!("{dir}/origin-ca.crt");
        std::fs::write(&origin_ca_path, origin_ca.cert_pem()).unwrap();

        let raw_cfg = format!(
            r#"
[tls]
auto_mode = "local_ca"

[plugins.strict_dlp]
category = "dlp"
mode = "block"
detectors = ["private_key", "api_key"]

[egress.mitm]
enabled = true
mitm_domains = ["api.anthropic.com"]
upstream_ca_path = "{origin_ca_path}"

[egress.listeners.proxy_3128]
addr = "127.0.0.1:3128"

[egress.escapers.direct_out]
type = "direct"

[egress.policies.strict_ai]
listener = "proxy_3128"
allow_domains = ["*"]
plugins = ["strict_dlp"]
escaper = "direct_out"
"#
        );
        let mut cfg: FerryConfig = toml::from_str(&raw_cfg).unwrap();
        cfg.normalize();

        let posture = Arc::new(AtomicPosture::default());
        let audit = Arc::new(ArcSwap::from_pointee(AuditEngine::new(AuditSpec::default())));
        let snap = Arc::new(
            CompiledEgressSnapshot::compile_with_runtime(&cfg, posture, Some(Arc::clone(&audit)))
                .unwrap(),
        );
        let srv = EgressServer::new(
            Arc::new(ArcSwap::from(Arc::clone(&snap))),
            audit,
            Arc::new(MetricsStore::new()),
        );

        // --- Sub-test A: DLP `mode = "block"` returns 403 and sends 0 requests to origin ---
        {
            let origin_hits = Arc::new(AtomicUsize::new(0));
            let hits_c = Arc::clone(&origin_hits);
            let (client_end, ferry_client_io) = tokio::io::duplex(65536);
            let (ferry_up_io, origin_end) = tokio::io::duplex(65536);
            let origin_acc = build_tls_server_acceptor(&origin_ca, "api.anthropic.com");

            let origin_task = tokio::spawn(async move {
                if let Ok(tls_in) = origin_acc.accept(origin_end).await {
                    let svc = service_fn(move |_req: Request<Incoming>| {
                        hits_c.fetch_add(1, Ordering::SeqCst);
                        async move {
                            Ok::<_, std::convert::Infallible>(
                                Response::new(Full::new(Bytes::from_static(b"ok"))),
                            )
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls_in), svc)
                        .await;
                }
            });

            let mctx = build_test_mctx(&snap, "strict_ai", "api.anthropic.com", 443);
            let mitm_task = tokio::spawn(serve_selective_mitm_io(
                Arc::clone(&srv),
                ferry_client_io,
                ferry_up_io,
                mctx,
                Instant::now(),
            ));

            let ferry_ca_pem = snap.auto_tls.as_ref().unwrap().ca_cert_pem().unwrap();
            let cli_conn = build_tls_client_connector_from_pem(ferry_ca_pem);
            let sname = rustls::pki_types::ServerName::try_from("api.anthropic.com").unwrap();
            let cli_tls = cli_conn.connect(sname, client_end).await.unwrap();
            let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
                .handshake(TokioIo::new(cli_tls))
                .await
                .unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });

            let pem_leak = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n-----END OPENSSH PRIVATE KEY-----";
            let req = Request::builder()
                .method("POST")
                .uri("/v1/messages")
                .header(header::HOST, "api.anthropic.com")
                .body(Full::new(Bytes::from(pem_leak)))
                .unwrap();
            let resp = sender.send_request(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::FORBIDDEN);
            assert_eq!(
                origin_hits.load(Ordering::SeqCst),
                0,
                "blocked secret must never reach upstream origin!"
            );

            drop(sender);
            let _ = mitm_task.await;
            origin_task.abort();
        }

        // --- Sub-test B: Guardrail 2b — Apple `p12-contacts.icloud.com` SNI Certificate Pinning Bypass! ---
        // Client pins `apple_ca` directly (does NOT trust Ferry's LocalRootCa!) and connects via IP literal `17.253.144.10`.
        // Ferry peeks SNI `p12-contacts.icloud.com`, sees Apple bypass, and splices raw TLS untouched!
        {
            let apple_ca = LocalRootCa::generate("Apple Root CA").unwrap();
            let (client_end, ferry_client_io) = tokio::io::duplex(65536);
            let (ferry_up_io, apple_origin_end) = tokio::io::duplex(65536);

            let apple_acc = build_tls_server_acceptor(&apple_ca, "p12-contacts.icloud.com");
            let apple_srv = tokio::spawn(async move {
                let mut tls = apple_acc.accept(apple_origin_end).await.unwrap();
                let mut buf = [0u8; 64];
                let n = tls.read(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], b"PING_ICLOUD");
                tls.write_all(b"PONG_APPLE_PINNED").await.unwrap();
                tls.shutdown().await.unwrap();
            });

            let mctx = build_test_mctx(&snap, "strict_ai", "17.253.144.10", 443);
            let mitm_task = tokio::spawn(serve_selective_mitm_io(
                Arc::clone(&srv),
                ferry_client_io,
                ferry_up_io,
                mctx,
                Instant::now(),
            ));

            // Pinned Apple client ONLY trusts `apple_ca.cert_pem()`, NOT Ferry's LocalRootCa!
            let pinned_apple_client = build_tls_client_connector_from_pem(apple_ca.cert_pem());
            let sname =
                rustls::pki_types::ServerName::try_from("p12-contacts.icloud.com").unwrap();
            let mut cli_tls = pinned_apple_client
                .connect(sname, client_end)
                .await
                .expect("pinned Apple TLS handshake must succeed with original Apple cert!");
            cli_tls.write_all(b"PING_ICLOUD").await.unwrap();
            let mut reply = Vec::new();
            cli_tls.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"PONG_APPLE_PINNED");

            drop(cli_tls);
            let _ = apple_srv.await;
            let _ = mitm_task.await;
        }

        // --- Sub-test C: Guardrail 3 — Non-TLS First-Byte (`!= 0x16`) Seamless L4 Fallback! ---
        {
            let (mut client_end, ferry_client_io) = tokio::io::duplex(16384);
            let (ferry_up_io, mut ssh_origin_end) = tokio::io::duplex(16384);

            let ssh_srv = tokio::spawn(async move {
                let mut buf = [0u8; 64];
                let n = ssh_origin_end.read(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], b"SSH-2.0-OpenSSH_9.8\r\n");
                ssh_origin_end
                    .write_all(b"SSH-2.0-RemoteReady\r\n")
                    .await
                    .unwrap();
                ssh_origin_end.shutdown().await.unwrap();
            });

            let mctx = build_test_mctx(&snap, "strict_ai", "api.anthropic.com", 443);
            let mitm_task = tokio::spawn(serve_selective_mitm_io(
                Arc::clone(&srv),
                ferry_client_io,
                ferry_up_io,
                mctx,
                Instant::now(),
            ));

            client_end
                .write_all(b"SSH-2.0-OpenSSH_9.8\r\n")
                .await
                .unwrap();
            client_end.shutdown().await.unwrap();
            let mut out = Vec::new();
            client_end.read_to_end(&mut out).await.unwrap();
            assert_eq!(out, b"SSH-2.0-RemoteReady\r\n");

            let _ = ssh_srv.await;
            let _ = mitm_task.await;
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
