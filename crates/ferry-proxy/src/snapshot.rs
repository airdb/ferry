use ferry_config::validate::parse_cidr_or_ip;
use ferry_config::{
    validate_config, FallbackConfig, FerryConfig, MirrorConfig, TimeoutConfig,
};
use ferry_core::{BufferingMode, ClientInfo, ProxyError, RequestContext};
use ferry_escaper::Escaper;
use ferry_expr::Condition;
use ferry_plugin::{build_plugin, HttpPlugin};
use ferry_transport::build_tls_acceptor;
use http::{HeaderMap, HeaderName, HeaderValue};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;
use tokio_rustls::TlsAcceptor;

pub struct CompiledTenant {
    pub id: String,
    pub hosts: Vec<String>,
    pub vips: Vec<String>,
    pub trusted_proxies: Vec<IpNet>,
    pub trusted_ip_header: Option<String>,
    pub max_conns: Option<u64>,
    pub default_escaper: Option<String>,
}

pub struct CompiledRoute {
    pub name: String,
    pub listener: String,
    pub tenant: String,
    pub hosts: Vec<String>,
    pub path_exact: Option<String>,
    pub path_prefix: Option<String>,
    pub priority: i32,
    pub condition: Option<Condition>,
    pub buffering: BufferingMode,
    pub plugin_names: Vec<String>,
    pub plugins: Vec<Arc<dyn HttpPlugin>>,
    pub escaper_name: String,
    pub escaper: Escaper,
    pub mirror: Option<(MirrorConfig, Escaper)>,
    pub fallback: Option<FallbackConfig>,
}

pub struct CompiledSnapshot {
    pub config: FerryConfig,
    pub timeouts: TimeoutConfig,
    pub tenants: BTreeMap<String, Arc<CompiledTenant>>,
    pub routes_by_listener: BTreeMap<String, Vec<Arc<CompiledRoute>>>,
    pub escapers: BTreeMap<String, Escaper>,
    pub tls_acceptors: BTreeMap<String, TlsAcceptor>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SimulateRequest {
    pub listener: Option<String>,
    pub host: String,
    pub path: String,
    #[serde(default = "default_get")]
    pub method: String,
    #[serde(default = "default_ip")]
    pub client_ip: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SimulateResult {
    pub matched: bool,
    pub listener: String,
    pub tenant: String,
    pub route: Option<String>,
    pub escaper: Option<String>,
    pub buffering: Option<BufferingMode>,
    pub plugins: Vec<String>,
    pub tags: Vec<String>,
    pub condition: Option<String>,
    pub mirror_escaper: Option<String>,
}

fn default_get() -> String {
    "GET".into()
}
fn default_ip() -> String {
    "127.0.0.1".into()
}

impl CompiledSnapshot {
    pub fn compile(cfg: FerryConfig) -> Result<Self, ProxyError> {
        validate_config(&cfg)?;

        let mut tenants = BTreeMap::new();
        for (id, t) in &cfg.tenants {
            let trusted_proxies = t
                .trusted_proxies
                .iter()
                .map(|c| parse_cidr_or_ip(c).map_err(ProxyError::Config))
                .collect::<Result<Vec<_>, _>>()?;
            tenants.insert(
                id.clone(),
                Arc::new(CompiledTenant {
                    id: id.clone(),
                    hosts: t.hosts.iter().map(|h| h.to_ascii_lowercase()).collect(),
                    vips: t.vips.clone(),
                    trusted_proxies,
                    trusted_ip_header: t.trusted_ip_header.clone(),
                    max_conns: t.max_conns,
                    default_escaper: t.default_escaper.clone(),
                }),
            );
        }
        tenants.entry("default".into()).or_insert_with(|| {
            Arc::new(CompiledTenant {
                id: "default".into(),
                hosts: vec![],
                vips: vec![],
                trusted_proxies: vec![],
                trusted_ip_header: None,
                max_conns: None,
                default_escaper: None,
            })
        });

        let mut plugins_map = BTreeMap::new();
        for (name, pcfg) in &cfg.plugins {
            plugins_map.insert(name.clone(), build_plugin(name, pcfg)?);
        }

        let mut escapers = BTreeMap::new();
        for (name, ecfg) in &cfg.escapers {
            escapers.insert(name.clone(), Escaper::from_config(name, ecfg)?);
        }

        let mut tls_acceptors = BTreeMap::new();
        for (lname, lcfg) in &cfg.listeners {
            if lcfg.tls {
                tls_acceptors.insert(lname.clone(), build_tls_acceptor(lcfg, &cfg.certificates)?);
            }
        }

        let mut routes_by_listener: BTreeMap<String, Vec<Arc<CompiledRoute>>> = BTreeMap::new();
        for (rname, rcfg) in &cfg.routes {
            let condition = rcfg
                .condition
                .as_deref()
                .map(Condition::compile)
                .transpose()?;
            let mut plugins = Vec::with_capacity(rcfg.plugins.len());
            for pname in &rcfg.plugins {
                if let Some(p) = plugins_map.get(pname) {
                    plugins.push(Arc::clone(p));
                }
            }
            let escaper = escapers
                .get(&rcfg.escaper)
                .ok_or_else(|| ProxyError::Config(format!("missing escaper '{}'", rcfg.escaper)))?
                .clone();
            let mirror = rcfg.mirror.as_ref().and_then(|m| {
                escapers.get(&m.escaper).map(|e| (m.clone(), e.clone()))
            });

            routes_by_listener
                .entry(rcfg.listener.clone())
                .or_default()
                .push(Arc::new(CompiledRoute {
                    name: rname.clone(),
                    listener: rcfg.listener.clone(),
                    tenant: rcfg.tenant.clone(),
                    hosts: rcfg.hosts.iter().map(|h| h.to_ascii_lowercase()).collect(),
                    path_exact: rcfg.path_exact.clone(),
                    path_prefix: rcfg.path_prefix.clone(),
                    priority: rcfg.priority,
                    condition,
                    buffering: rcfg.buffering,
                    plugin_names: rcfg.plugins.clone(),
                    plugins,
                    escaper_name: rcfg.escaper.clone(),
                    escaper,
                    mirror,
                    fallback: rcfg.fallback.clone(),
                }));
        }

        // Sort routes deterministically: priority desc -> exact path -> longer prefix -> has condition -> name
        for list in routes_by_listener.values_mut() {
            list.sort_by(|a, b| {
                b.priority
                    .cmp(&a.priority)
                    .then_with(|| b.path_exact.is_some().cmp(&a.path_exact.is_some()))
                    .then_with(|| {
                        b.path_prefix
                            .as_deref()
                            .map(str::len)
                            .unwrap_or(0)
                            .cmp(&a.path_prefix.as_deref().map(str::len).unwrap_or(0))
                    })
                    .then_with(|| b.condition.is_some().cmp(&a.condition.is_some()))
                    .then_with(|| a.name.cmp(&b.name))
            });
        }

        Ok(Self {
            timeouts: cfg.basic.timeouts.clone(),
            config: cfg,
            tenants,
            routes_by_listener,
            escapers,
            tls_acceptors,
        })
    }

    /// Stage 1: Resolve Tenant by Host (Exact/Wildcard) or VIP, falling back to "default"
    pub fn resolve_tenant(&self, host: &str, vip: &str) -> Arc<CompiledTenant> {
        let host_no_port = strip_port(host).to_ascii_lowercase();
        for (id, t) in &self.tenants {
            if id == "default" {
                continue;
            }
            if t.hosts.iter().any(|pat| host_matches(pat, &host_no_port)) {
                return Arc::clone(t);
            }
            if t.vips.iter().any(|v| v == vip) {
                return Arc::clone(t);
            }
        }
        Arc::clone(self.tenants.get("default").expect("default tenant exists"))
    }

    /// Stage 2 & 3: Fast path (Host + Exact/Prefix Path) + Advanced Condition DSL
    pub fn match_route(&self, listener: &str, ctx: &RequestContext) -> Option<Arc<CompiledRoute>> {
        let routes = self.routes_by_listener.get(listener)?;
        let host_no_port = strip_port(&ctx.host).to_ascii_lowercase();

        for route in routes {
            // Tenant boundary enforcement
            if route.tenant != "default" && route.tenant != ctx.tenant_id {
                continue;
            }
            if !route.hosts.is_empty()
                && !route.hosts.iter().any(|pat| host_matches(pat, &host_no_port))
            {
                continue;
            }
            if let Some(exact) = &route.path_exact {
                if &ctx.path != exact {
                    continue;
                }
            }
            if let Some(prefix) = &route.path_prefix {
                if !ctx.path.starts_with(prefix.as_str()) {
                    continue;
                }
            }
            if let Some(cond) = &route.condition {
                if !cond.eval(ctx) {
                    continue;
                }
            }
            return Some(Arc::clone(route));
        }
        None
    }

    pub fn simulate(&self, req: &SimulateRequest) -> SimulateResult {
        let listener = req
            .listener
            .clone()
            .or_else(|| self.config.listeners.keys().next().cloned())
            .unwrap_or_else(|| "default".into());

        let mut headers = HeaderMap::new();
        for (k, v) in &req.headers {
            if let (Ok(hn), Ok(hv)) = (HeaderName::from_str(k), HeaderValue::from_str(v)) {
                headers.insert(hn, hv);
            }
        }

        let remote_ip: std::net::IpAddr = req
            .client_ip
            .parse()
            .unwrap_or_else(|_| "127.0.0.1".parse().unwrap());
        let local_addr: SocketAddr = self
            .config
            .listeners
            .get(&listener)
            .and_then(|l| l.addr.parse().ok())
            .unwrap_or_else(|| "127.0.0.1:8080".parse().unwrap());
        let client = ClientInfo::direct(SocketAddr::new(remote_ip, 50000), local_addr);

        let (path, query) = match req.path.split_once('?') {
            Some((p, q)) => (p.to_string(), Some(q.to_string())),
            None => (req.path.clone(), None),
        };

        let mut ctx = RequestContext::new(
            &listener,
            client,
            req.method.to_ascii_uppercase(),
            "http",
            "HTTP/1.1",
            &req.host,
            path,
            query,
            headers,
        );

        let tenant = self.resolve_tenant(&ctx.host, &local_addr.ip().to_string());
        ctx.tenant_id = tenant.id.clone();

        if let Some(route) = self.match_route(&listener, &ctx) {
            let mut active_plugins = Vec::new();
            for p in &route.plugins {
                if p.matches(&ctx) {
                    active_plugins.push(format!("{} ({})", p.name(), p.category()));
                }
            }
            SimulateResult {
                matched: true,
                listener,
                tenant: ctx.tenant_id,
                route: Some(route.name.clone()),
                escaper: Some(route.escaper_name.clone()),
                buffering: Some(route.buffering),
                plugins: active_plugins,
                tags: ctx.tags,
                condition: route.condition.as_ref().map(|c| c.source().to_string()),
                mirror_escaper: route.mirror.as_ref().map(|(m, _)| m.escaper.clone()),
            }
        } else {
            SimulateResult {
                matched: false,
                listener,
                tenant: ctx.tenant_id,
                route: None,
                escaper: None,
                buffering: None,
                plugins: vec![],
                tags: vec![],
                condition: None,
                mirror_escaper: None,
            }
        }
    }
}

pub fn strip_port(host: &str) -> &str {
    if host.starts_with('[') {
        host
    } else {
        host.split(':').next().unwrap_or(host)
    }
}

pub fn host_matches(pattern: &str, host: &str) -> bool {
    if pattern == "*" || pattern == host {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix('*') {
        return host.ends_with(suffix) && host.len() > suffix.len();
    }
    false
}
