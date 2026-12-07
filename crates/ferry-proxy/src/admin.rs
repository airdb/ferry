use crate::engine::FerryEngine;
use crate::snapshot::SimulateRequest;
use bytes::Bytes;
use http::{header, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use serde::Serialize;
use std::sync::Arc;

type BoxBody = Full<Bytes>;

#[derive(Serialize)]
struct RouteSummary {
    name: String,
    listener: String,
    tenant: String,
    hosts: Vec<String>,
    path_prefix: Option<String>,
    path_exact: Option<String>,
    condition: Option<String>,
    escaper: String,
    plugins: Vec<String>,
}

pub async fn handle_admin_request(
    engine: Arc<FerryEngine>,
    req: Request<Incoming>,
) -> Response<BoxBody> {
    let path = req.uri().path().to_string();
    let method = req.method().clone();

    match (method, path.as_str()) {
        (Method::GET, "/") => html_response(DASHBOARD_HTML),
        (Method::GET, "/ping") | (Method::GET, "/api/health") => {
            let snap = engine.snapshot();
            json_response(
                StatusCode::OK,
                &serde_json::json!({
                    "status": "ok",
                    "name": snap.config.basic.name,
                    "mode": snap.config.basic.mode,
                    "listeners": snap.config.listeners.len(),
                    "routes": snap.config.routes.len(),
                    "escapers": snap.config.escapers.len(),
                }),
            )
        }
        (Method::GET, "/api/metrics/realtime") => {
            let m = engine.metrics().snapshot();
            json_response(StatusCode::OK, &m)
        }
        (Method::GET, "/metrics") => {
            let prom = engine.metrics().render_prometheus();
            let mut resp = Response::new(Full::new(Bytes::from(prom)));
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
            );
            resp
        }
        (Method::GET, "/api/routes") => {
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
                        condition: r.condition.as_ref().map(|c| c.source().to_string()),
                        escaper: r.escaper_name.clone(),
                        plugins: r.plugin_names.clone(),
                    });
                }
            }
            json_response(StatusCode::OK, &list)
        }
        (Method::POST, "/api/simulate") => {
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
        _ => json_response(
            StatusCode::NOT_FOUND,
            &serde_json::json!({"error": "not found"}),
        ),
    }
}

fn json_response(status: StatusCode, val: &impl Serialize) -> Response<BoxBody> {
    let body = serde_json::to_vec_pretty(val).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = Response::new(Full::new(Bytes::from(body)));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    resp
}

fn html_response(html: &'static str) -> Response<BoxBody> {
    let mut resp = Response::new(Full::new(Bytes::from_static(html.as_bytes())));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    resp
}

const DASHBOARD_HTML: &str = r#"<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Ferry Edge Gateway — Realtime Dashboard</title>
  <style>
    :root { color-scheme: dark; --bg:#0d1117; --card:#161b22; --border:#30363d; --fg:#e6edf3; --muted:#8b949e; --accent:#58a6ff; --ok:#3fb950; --warn:#d29922; --err:#f85149; }
    body { margin:0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background:var(--bg); color:var(--fg); padding:24px; }
    h1 { margin:0 0 6px; font-size:22px; }
    .sub { color:var(--muted); margin-bottom:20px; font-size:13px; }
    .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:12px; margin-bottom:20px; }
    .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:14px; }
    .label { font-size:12px; color:var(--muted); }
    .val { font-size:26px; font-weight:700; margin-top:4px; }
    .ok { color:var(--ok); } .warn { color:var(--warn); } .err { color:var(--err); }
    table { width:100%; border-collapse:collapse; font-size:13px; }
    th,td { text-align:left; padding:8px 10px; border-bottom:1px solid var(--border); }
    th { color:var(--muted); font-weight:600; }
    code { background:#21262d; padding:2px 6px; border-radius:4px; font-size:12px; }
    .row { display:grid; grid-template-columns:1fr 1fr; gap:16px; }
    @media (max-width: 900px) { .row { grid-template-columns:1fr; } }
    input,button { background:#0d1117; color:var(--fg); border:1px solid var(--border); border-radius:6px; padding:6px 10px; font-size:13px; }
    button { background:var(--accent); color:#0d1117; font-weight:600; cursor:pointer; border:none; }
    pre { background:#0d1117; border:1px solid var(--border); border-radius:8px; padding:10px; overflow:auto; font-size:12px; }
  </style>
</head>
<body>
  <h1>Ferry — Embedded Edge Dashboard</h1>
  <div class="sub">Zero-dependency 15-minute realtime metrics &amp; route simulator · <a href="/metrics" style="color:var(--accent)">/metrics (Prometheus)</a></div>
  <div class="grid" id="kpis"></div>
  <div class="row">
    <div class="card">
      <h3 style="margin-top:0">Active Routes</h3>
      <table><thead><tr><th>Route</th><th>Tenant</th><th>Match</th><th>Escaper</th><th>Plugins</th></tr></thead><tbody id="routes"></tbody></table>
    </div>
    <div class="card">
      <h3 style="margin-top:0">Route &amp; Condition Simulator</h3>
      <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px">
        <input id="simHost" value="api.example.com" placeholder="Host" />
        <input id="simPath" value="/v1/hello" placeholder="Path" />
        <input id="simIp" value="203.0.113.10" placeholder="Client IP" />
        <button onclick="runSim()">Simulate</button>
      </div>
      <pre id="simOut">Click Simulate to test Tenant + Condition DSL + Plugin matching...</pre>
    </div>
  </div>
  <div class="card" style="margin-top:16px">
    <h3 style="margin-top:0">Recent 5xx / Blocked Events</h3>
    <table><thead><tr><th>Time</th><th>Tenant</th><th>Route</th><th>Client IP</th><th>Request</th><th>Status</th><th>Reason</th></tr></thead><tbody id="events"></tbody></table>
  </div>
  <script>
    async function refresh() {
      const m = await (await fetch('/api/metrics/realtime')).json();
      document.getElementById('kpis').innerHTML = [
        ['Total Requests', m.total_requests, ''],
        ['Active Conns', m.active_connections, ''],
        ['2xx (15m)', m.s2xx, 'ok'],
        ['4xx (15m)', m.s4xx, 'warn'],
        ['5xx (15m)', m.s5xx, 'err'],
        ['Blocked (15m)', m.blocked, 'err'],
        ['P50 / P95 / P99', `${m.p50_ms} / ${m.p95_ms} / ${m.p99_ms} ms`, ''],
        ['Uptime', `${m.uptime_secs}s`, '']
      ].map(([l,v,c]) => `<div class="card"><div class="label">${l}</div><div class="val ${c}">${v}</div></div>`).join('');

      document.getElementById('events').innerHTML = (m.recent_events || []).slice(0,20).map(e =>
        `<tr><td>${e.timestamp}</td><td><code>${e.tenant}</code></td><td>${e.route}</td><td>${e.client_ip}</td><td>${e.method} ${e.path}</td><td>${e.status}</td><td>${e.reason}</td></tr>`
      ).join('') || '<tr><td colspan="7" style="color:var(--muted)">No errors or blocks recorded yet.</td></tr>';

      const routes = await (await fetch('/api/routes')).json();
      document.getElementById('routes').innerHTML = routes.map(r =>
        `<tr><td><strong>${r.name}</strong></td><td><code>${r.tenant}</code></td><td>${(r.hosts||['*']).join(',')} ${r.path_exact||r.path_prefix||'/'}</td><td><code>${r.escaper}</code></td><td>${(r.plugins||[]).join(', ')}</td></tr>`
      ).join('');
    }
    async function runSim() {
      const res = await fetch('/api/simulate', {
        method: 'POST', headers: {'content-type':'application/json'},
        body: JSON.stringify({
          host: document.getElementById('simHost').value,
          path: document.getElementById('simPath').value,
          client_ip: document.getElementById('simIp').value,
          method: 'GET'
        })
      });
      document.getElementById('simOut').textContent = JSON.stringify(await res.json(), null, 2);
    }
    refresh(); setInterval(refresh, 3000);
  </script>
</body>
</html>
"#;
