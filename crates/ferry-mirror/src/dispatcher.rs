use crate::sanitize::{prepare_mirror_request, MirrorSanitizeSpec, PreparedMirrorRequest};
use crate::stats::{MirrorStatsHub, ResponseSnapshot};
use bytes::Bytes;
use ferry_core::{MetricsStore, ProxyError, RequestContext};
use ferry_expr::Condition;
use ferry_upstream::UpstreamPool;
use http::{Request, Uri};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use rand::Rng;
use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

#[derive(Clone)]
pub enum MirrorTarget {
    Pool {
        name: String,
        pool: Arc<UpstreamPool>,
    },
    Endpoint {
        addr: String,
    },
}

impl MirrorTarget {
    pub fn label(&self) -> &str {
        match self {
            MirrorTarget::Pool { name, .. } => name.as_str(),
            MirrorTarget::Endpoint { addr } => addr.as_str(),
        }
    }
}

pub struct MirrorRuleSpec {
    pub target: MirrorTarget,
    pub condition: Option<String>,
    pub sample_rate: f64,
    pub max_in_flight: usize,
    pub timeout_ms: u64,
    pub mirror_request_body: bool,
    pub max_body_bytes: usize,
    pub inject_mirror_headers: bool,
    pub host_rewrite: Option<String>,
    pub shadow_host_suffix: bool,
    pub strip_headers: Vec<String>,
    pub compare_response: bool,
}

pub struct CompiledMirrorRule {
    target: MirrorTarget,
    condition: Option<Condition>,
    sample_rate: f64,
    max_in_flight: usize,
    in_flight: Arc<AtomicUsize>,
    timeout: Duration,
    sanitize: MirrorSanitizeSpec,
    compare_response: bool,
}

impl CompiledMirrorRule {
    pub fn compile(spec: MirrorRuleSpec) -> Result<Self, ProxyError> {
        let condition = spec
            .condition
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(Condition::compile)
            .transpose()?;
        let strip_set: HashSet<String> = spec
            .strip_headers
            .into_iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        Ok(Self {
            target: spec.target,
            condition,
            sample_rate: spec.sample_rate.clamp(0.0, 1.0),
            max_in_flight: spec.max_in_flight.max(1),
            in_flight: Arc::new(AtomicUsize::new(0)),
            timeout: Duration::from_millis(spec.timeout_ms.max(50)),
            sanitize: MirrorSanitizeSpec {
                mirror_request_body: spec.mirror_request_body,
                max_body_bytes: spec.max_body_bytes,
                inject_mirror_headers: spec.inject_mirror_headers,
                host_rewrite: spec.host_rewrite,
                shadow_host_suffix: spec.shadow_host_suffix,
                strip_headers: strip_set,
            },
            compare_response: spec.compare_response,
        })
    }

    pub fn target_label(&self) -> &str {
        self.target.label()
    }
}

/// Zero-blocking handle returned to the primary request path so primary can report its final
/// `(status, latency_ms, body)` to any background Shadow Diff tasks via `oneshot`.
#[derive(Default)]
pub struct MirrorDiffHandle {
    waiters: Vec<oneshot::Sender<ResponseSnapshot>>,
    dispatched_targets: Vec<String>,
}

impl MirrorDiffHandle {
    pub fn dispatched_targets(&self) -> &[String] {
        &self.dispatched_targets
    }

    pub fn first_target(&self) -> Option<String> {
        self.dispatched_targets.first().cloned()
    }

    pub fn has_diff_waiters(&self) -> bool {
        !self.waiters.is_empty()
    }

    /// Non-blocking O(1) notification once primary finishes buffering its response.
    pub fn notify_primary(self, status: u16, latency_ms: u64, body: &Bytes) {
        if self.waiters.is_empty() {
            return;
        }
        let snap = ResponseSnapshot::from_parts(status, latency_ms, body);
        for tx in self.waiters {
            let _ = tx.send(snap.clone());
        }
    }
}

/// Multi-target fire-and-forget traffic mirror fanout attached to a route or egress policy.
#[derive(Clone, Default)]
pub struct MirrorFanout {
    rules: Vec<Arc<CompiledMirrorRule>>,
}

impl MirrorFanout {
    pub fn new(rules: Vec<CompiledMirrorRule>) -> Self {
        Self {
            rules: rules.into_iter().map(Arc::new).collect(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn target_names(&self) -> Vec<String> {
        self.rules
            .iter()
            .map(|r| r.target_label().to_string())
            .collect()
    }

    /// Evaluates each mirror rule (Condition DSL -> Sample Rate -> Backpressure Cap) and
    /// spawns async shadow delivery tasks without blocking the primary request for 1 microsecond.
    pub fn dispatch(
        &self,
        route_label: &str,
        ctx: &RequestContext,
        req_body: &Bytes,
        hub: &Arc<MirrorStatsHub>,
        core_metrics: Option<&Arc<MetricsStore>>,
    ) -> MirrorDiffHandle {
        let mut handle = MirrorDiffHandle::default();
        if self.rules.is_empty() {
            return handle;
        }

        for rule in &self.rules {
            if let Some(cond) = &rule.condition {
                if !cond.eval(ctx) {
                    hub.inc_skipped_condition();
                    continue;
                }
            }

            let sampled = rule.sample_rate >= 1.0
                || (rule.sample_rate > 0.0 && rand::thread_rng().gen::<f64>() < rule.sample_rate);
            if !sampled {
                hub.inc_skipped_sample();
                continue;
            }

            let tlabel = rule.target_label();
            if !try_acquire_slot(&rule.in_flight, rule.max_in_flight) {
                hub.inc_dropped(tlabel);
                if let Some(m) = core_metrics {
                    m.inc_mirror_dropped();
                }
                continue;
            }

            hub.inc_dispatched(tlabel);
            if let Some(m) = core_metrics {
                m.inc_mirrored();
            }
            handle.dispatched_targets.push(tlabel.to_string());

            let prepared = prepare_mirror_request(ctx, req_body, &rule.sanitize);
            let primary_rx = if rule.compare_response {
                let (tx, rx) = oneshot::channel();
                handle.waiters.push(tx);
                Some(rx)
            } else {
                None
            };

            let rule_c = Arc::clone(rule);
            let hub_c = Arc::clone(hub);
            let ctx_for_peer = ctx.clone();
            let req_id = ctx.request_id.clone();
            let rname = route_label.to_string();
            let method = ctx.method.clone();
            let orig_host = ctx.host.clone();
            let path = ctx.path.clone();

            tokio::spawn(async move {
                let _guard = InFlightGuard(Arc::clone(&rule_c.in_flight));
                let shadow_res = send_shadow_http(
                    &rule_c.target,
                    &ctx_for_peer,
                    prepared,
                    rule_c.timeout,
                    rule_c.compare_response,
                )
                .await;

                match (shadow_res, primary_rx) {
                    (Ok(Some(shadow_snap)), Some(rx)) => {
                        if let Ok(Ok(primary_snap)) =
                            tokio::time::timeout(Duration::from_secs(10), rx).await
                        {
                            hub_c.compare_and_record(
                                &req_id,
                                &rname,
                                rule_c.target_label(),
                                &method,
                                &orig_host,
                                &path,
                                &primary_snap,
                                &shadow_snap,
                            );
                        }
                    }
                    (Ok(_), _) => {}
                    (Err(e), _) => {
                        hub_c.inc_shadow_error(rule_c.target_label());
                        tracing::debug!(
                            request_id = %req_id,
                            shadow_target = rule_c.target_label(),
                            error = %e,
                            "shadow mirror delivery failed"
                        );
                    }
                }
            });
        }

        handle
    }
}

struct InFlightGuard(Arc<AtomicUsize>);

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

fn try_acquire_slot(counter: &AtomicUsize, limit: usize) -> bool {
    let mut cur = counter.load(Ordering::Relaxed);
    loop {
        if cur >= limit {
            return false;
        }
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
}

async fn send_shadow_http(
    target: &MirrorTarget,
    ctx: &RequestContext,
    prepared: PreparedMirrorRequest,
    timeout: Duration,
    collect_for_diff: bool,
) -> Result<Option<ResponseSnapshot>, String> {
    let t0 = Instant::now();
    let (addr, peer_guard) = match target {
        MirrorTarget::Pool { pool, .. } => {
            let peer = pool.select_peer(ctx, &[]).map_err(|e| e.to_string())?;
            let a = peer.addr().to_string();
            (a, Some(peer))
        }
        MirrorTarget::Endpoint { addr } => (addr.clone(), None),
    };

    let fut = async {
        let stream = TcpStream::connect(&addr)
            .await
            .map_err(|e| format!("connect {addr}: {e}"))?;
        let io = TokioIo::new(stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| format!("handshake {addr}: {e}"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let uri: Uri = prepared
            .uri_path_and_query
            .parse()
            .unwrap_or_else(|_| Uri::from_static("/"));
        let mut builder = Request::builder().method(prepared.method.as_str()).uri(uri);
        for (k, v) in &prepared.headers {
            builder = builder.header(k, v);
        }
        let req = builder
            .body(Full::new(prepared.body))
            .map_err(|e| format!("build shadow request: {e}"))?;

        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| format!("send shadow request: {e}"))?;

        if collect_for_diff {
            let status = resp.status().as_u16();
            let body = resp
                .into_body()
                .collect()
                .await
                .map(|c| c.to_bytes())
                .unwrap_or_default();
            let lat_ms = t0.elapsed().as_millis() as u64;
            Ok(Some(ResponseSnapshot::from_parts(status, lat_ms, &body)))
        } else {
            Ok(None)
        }
    };

    let res = match tokio::time::timeout(timeout, fut).await {
        Ok(inner) => inner,
        Err(_) => Err(format!("shadow request timeout after {}ms", timeout.as_millis())),
    };

    if let Some(peer) = peer_guard {
        peer.release_conn();
    }
    res
}
