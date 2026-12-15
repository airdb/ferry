use arc_swap::ArcSwap;
use ferry_audit::AuditEngine;
use ferry_cache::{CacheSpec, Singleflight, TieredCache};
use ferry_config::validate::parse_cidr_or_ip;
use ferry_config::{
    resolve_secret, validate_config, FallbackConfig, FerryConfig, RouteCacheConfig, TimeoutConfig,
    UpstreamConfig,
};
use ferry_core::{AtomicPosture, BufferingMode, ClientInfo, GeoInfo, ProxyError, RequestContext};
use ferry_escaper::EgressDnsResolver;
use ferry_expr::Condition;
use ferry_mirror::{CompiledMirrorRule, MirrorFanout, MirrorRuleSpec, MirrorTarget};
use ferry_plugin::{build_plugin_with_runtime, HttpPlugin};
use ferry_router::{
    country_to_region, CidrMatcher, DomainMatcher, GeoResolver, MatchOutcome, PathRouter, TraceStep,
};
use ferry_tls::{build_tls_acceptor_with_keyless, AutoTlsRuntime, TlsInventory};
use ferry_trace::{XRayVerifier, DEFAULT_XRAY_CLOCK_SKEW_SECS};
use ferry_upstream::Upstream;
use http::{HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;
use tokio_rustls::TlsAcceptor;

pub struct CompiledTenant {
    pub id: String,
    pub hosts: Vec<String>,
    pub vips: Vec<String>,
    pub trusted_proxies: CidrMatcher<()>,
    pub trusted_ip_header: Option<String>,
    pub trusted_user_header: Option<String>,
    pub trusted_groups_header: Option<String>,
    pub max_conns: Option<u64>,
    pub default_upstream: Option<String>,
}

pub struct CompiledRoute {
    pub name: String,
    pub listener: String,
    pub tenant: String,
    pub hosts: Vec<String>,
    host_matcher: DomainMatcher<()>,
    pub path_exact: Option<String>,
    pub path_prefix: Option<String>,
    pub priority: i32,
    pub countries: Vec<String>,
    pub exclude_countries: Vec<String>,
    pub regions: Vec<String>,
    pub users: Vec<String>,
    pub groups: Vec<String>,
    pub condition: Option<Condition>,
    pub buffering: BufferingMode,
    pub plugin_names: Vec<String>,
    pub plugins: Vec<Arc<dyn HttpPlugin>>,
    pub upstream_name: String,
    pub upstream: Upstream,
    pub cache: Option<(RouteCacheConfig, Arc<TieredCache>)>,
    pub mirror_fanout: MirrorFanout,
    pub fallback: Option<FallbackConfig>,
}

pub struct CompiledIngressSnapshot {
    pub config: FerryConfig,
    pub timeouts: TimeoutConfig,
    pub geo_resolver: GeoResolver,
    pub tenants: BTreeMap<String, Arc<CompiledTenant>>,
    tenant_host_index: DomainMatcher<Arc<CompiledTenant>>,
    tenant_vip_index: HashMap<String, Arc<CompiledTenant>>,
    pub routes_by_listener: BTreeMap<String, Vec<Arc<CompiledRoute>>>,
    path_index_by_listener: BTreeMap<String, PathRouter<usize>>,
    pub upstreams: BTreeMap<String, Upstream>,
    pub dns_resolvers: BTreeMap<String, Arc<EgressDnsResolver>>,
    pub caches: BTreeMap<String, Arc<TieredCache>>,
    pub singleflight: Arc<Singleflight>,
    pub tls_acceptors: BTreeMap<String, TlsAcceptor>,
    pub auto_tls: Option<Arc<AutoTlsRuntime>>,
    pub tls_inventory: TlsInventory,
    pub xray_verifier: XRayVerifier,
    pub max_hops: u32,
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
    pub country: Option<String>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SimulateResult {
    pub matched: bool,
    pub listener: String,
    pub tenant: String,
    pub geo: GeoInfo,
    pub auth_user: Option<String>,
    pub route: Option<String>,
    pub upstream: Option<String>,
    pub buffering: Option<BufferingMode>,
    pub plugins: Vec<String>,
    pub tags: Vec<String>,
    pub condition: Option<String>,
    pub mirror_upstream: Option<String>,
    pub trace: Vec<TraceStep>,
}

fn default_get() -> String {
    "GET".into()
}
fn default_ip() -> String {
    "127.0.0.1".into()
}

impl CompiledIngressSnapshot {
    /// Resolve the configured `[ingress.dns.*]` resolver for a given upstream pool
    /// (falls back to `[ingress.dns.resolver]` when present, else `None` -> system DNS).
    pub fn resolve_upstream_dns(&self, upstream_name: &str) -> Option<Arc<EgressDnsResolver>> {
        if let Some(UpstreamConfig::UpstreamPool(pool)) = self.config.upstreams.get(upstream_name) {
            if let Some(rname) = &pool.resolver {
                return self.dns_resolvers.get(rname).cloned();
            }
        }
        self.dns_resolvers.get("resolver").cloned()
    }

    pub fn compile(cfg: FerryConfig) -> Result<Self, ProxyError> {
        Self::compile_with_posture(cfg, Arc::new(AtomicPosture::default()))
    }

    pub fn compile_with_posture(
        cfg: FerryConfig,
        posture: Arc<AtomicPosture>,
    ) -> Result<Self, ProxyError> {
        Self::compile_with_runtime(cfg, posture, None)
    }

    pub fn compile_with_runtime(
        mut cfg: FerryConfig,
        posture: Arc<AtomicPosture>,
        audit: Option<Arc<ArcSwap<AuditEngine>>>,
    ) -> Result<Self, ProxyError> {
        cfg.normalize();
        validate_config(&cfg)?;

        let resolved_hmac = match &cfg.trace.hmac_secret {
            Some(raw) => Some(resolve_secret(raw)?.into_bytes()),
            None => None,
        };
        let xray_verifier = XRayVerifier::new(
            resolved_hmac,
            DEFAULT_XRAY_CLOCK_SKEW_SECS,
            &cfg.trace.trusted_cidrs,
        );
        let max_hops = cfg.trace.max_hops;

        let mut geo_resolver = GeoResolver::new(cfg.geo.trusted_country_header.clone());
        for entry in &cfg.geo.cidrs {
            let net = parse_cidr_or_ip(&entry.cidr).map_err(ProxyError::Config)?;
            geo_resolver.insert_cidr(net, &entry.country, entry.region.as_deref(), entry.asn);
        }

        let mut tenants = BTreeMap::new();
        let mut tenant_host_index = DomainMatcher::new();
        let mut tenant_vip_index = HashMap::new();

        for (id, t) in &cfg.tenants {
            let mut trusted_proxies = CidrMatcher::new();
            for c in &t.trusted_proxies {
                trusted_proxies.insert(parse_cidr_or_ip(c).map_err(ProxyError::Config)?, ());
            }
            let compiled_t = Arc::new(CompiledTenant {
                id: id.clone(),
                hosts: t.hosts.iter().map(|h| h.to_ascii_lowercase()).collect(),
                vips: t.vips.clone(),
                trusted_proxies,
                trusted_ip_header: t.trusted_ip_header.clone(),
                trusted_user_header: t.trusted_user_header.clone(),
                trusted_groups_header: t.trusted_groups_header.clone(),
                max_conns: t.max_conns,
                default_upstream: t.default_upstream.clone(),
            });
            for h in &compiled_t.hosts {
                tenant_host_index.insert(h, Arc::clone(&compiled_t));
            }
            for v in &compiled_t.vips {
                tenant_vip_index.insert(v.clone(), Arc::clone(&compiled_t));
            }
            tenants.insert(id.clone(), compiled_t);
        }

        tenants.entry("default".into()).or_insert_with(|| {
            Arc::new(CompiledTenant {
                id: "default".into(),
                hosts: vec![],
                vips: vec![],
                trusted_proxies: CidrMatcher::new(),
                trusted_ip_header: None,
                trusted_user_header: None,
                trusted_groups_header: None,
                max_conns: None,
                default_upstream: None,
            })
        });

        let mut plugins_map = BTreeMap::new();
        for (name, pcfg) in &cfg.plugins {
            plugins_map.insert(
                name.clone(),
                build_plugin_with_runtime(name, pcfg, Arc::clone(&posture), audit.clone())?,
            );
        }

        let mut dns_resolvers = BTreeMap::new();
        for (name, rcfg) in &cfg.ingress_dns {
            dns_resolvers.insert(
                name.clone(),
                Arc::new(EgressDnsResolver::from_config(name, rcfg)?),
            );
        }

        let mut upstreams = BTreeMap::new();
        for (name, ucfg) in &cfg.upstreams {
            upstreams.insert(name.clone(), Upstream::from_config(name, ucfg)?);
        }

        let mut caches = BTreeMap::new();
        for (name, scfg) in &cfg.storages {
            caches.insert(
                name.clone(),
                Arc::new(TieredCache::new(CacheSpec {
                    memory_max_bytes: scfg.memory_max_mb * 1024 * 1024,
                    max_object_bytes: scfg.max_object_kb * 1024,
                    disk_dir: scfg.disk_dir.as_ref().map(std::path::PathBuf::from),
                    default_ttl_secs: scfg.default_ttl_secs,
                    stale_while_revalidate_secs: scfg.stale_while_revalidate_secs,
                })),
            );
        }
        let singleflight = Singleflight::new();

        let has_static_certs = !cfg.certificates.is_empty();
        let mut auto_tls_listeners: Vec<String> = cfg
            .listeners
            .iter()
            .filter(|(_, lcfg)| {
                lcfg.effective_auto_tls(has_static_certs, &cfg.tls.auto_mode)
            })
            .map(|(lname, _)| lname.clone())
            .collect();
        if cfg.egress.mitm.enabled {
            auto_tls_listeners.push("egress:mitm".to_string());
        }

        let auto_tls = if !auto_tls_listeners.is_empty() {
            let mut collected_sans = cfg.tls.extra_sans.clone();
            for t in cfg.tenants.values() {
                collected_sans.extend(t.hosts.iter().cloned());
                collected_sans.extend(t.vips.iter().cloned());
            }
            for r in cfg.routes.values() {
                collected_sans.extend(r.hosts.iter().cloned());
            }
            let rt = AutoTlsRuntime::build(
                &cfg.basic.name,
                &cfg.tls,
                &collected_sans,
                auto_tls_listeners,
            )?;
            tracing::info!(
                auto_mode = %cfg.tls.auto_mode,
                ca_fp = ?rt.status().ca_fingerprint_sha256,
                sans = ?rt.status().default_sans,
                listeners = ?rt.status().https_listeners,
                "zero-config Auto-TLS / LocalRootCa initialized"
            );
            Some(rt)
        } else {
            None
        };

        let mut tls_acceptors = BTreeMap::new();
        for (lname, lcfg) in &cfg.listeners {
            if lcfg.tls {
                let listener_auto = if lcfg.effective_auto_tls(has_static_certs, &cfg.tls.auto_mode)
                {
                    auto_tls.clone()
                } else {
                    None
                };
                tls_acceptors.insert(
                    lname.clone(),
                    build_tls_acceptor_with_keyless(
                        lcfg,
                        &cfg.certificates,
                        listener_auto,
                        cfg.keyless.as_ref(),
                    )?,
                );
            }
        }

        let tls_inventory = TlsInventory::build(&cfg.certificates, auto_tls.as_deref());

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
            let upstream = upstreams
                .get(&rcfg.upstream)
                .ok_or_else(|| {
                    ProxyError::Config(format!("missing upstream '{}'", rcfg.upstream))
                })?
                .clone();
            let mut mirror_rules = Vec::new();
            for mcfg in rcfg.all_mirrors() {
                let mtarget = if let Some(ep) =
                    mcfg.endpoint.as_deref().filter(|s| !s.trim().is_empty())
                {
                    Some(MirrorTarget::Endpoint {
                        addr: ep.trim().to_string(),
                    })
                } else if let Some(Upstream::Pool(mpool)) = upstreams.get(&mcfg.upstream) {
                    Some(MirrorTarget::Pool {
                        name: mcfg.upstream.clone(),
                        pool: Arc::clone(mpool),
                    })
                } else {
                    None
                };
                if let Some(target) = mtarget {
                    mirror_rules.push(CompiledMirrorRule::compile(MirrorRuleSpec {
                        target,
                        condition: mcfg.condition.clone(),
                        sample_rate: mcfg.sample_rate,
                        max_in_flight: mcfg.max_in_flight,
                        timeout_ms: mcfg.timeout_ms,
                        mirror_request_body: mcfg.mirror_request_body,
                        max_body_bytes: mcfg.max_body_bytes,
                        inject_mirror_headers: mcfg.inject_mirror_headers,
                        host_rewrite: mcfg.host_rewrite.clone(),
                        shadow_host_suffix: mcfg.shadow_host_suffix,
                        strip_headers: mcfg.strip_headers.clone(),
                        compare_response: mcfg.compare_response,
                    })?);
                }
            }
            let mirror_fanout = MirrorFanout::new(mirror_rules);
            let cache = rcfg
                .cache
                .as_ref()
                .and_then(|c| caches.get(&c.storage).map(|store| (c.clone(), Arc::clone(store))));

            for target_ln in rcfg.target_listeners(&cfg.listeners) {
                let mut host_matcher = DomainMatcher::new();
                for h in &rcfg.hosts {
                    host_matcher.insert(h, ());
                }
                routes_by_listener
                    .entry(target_ln.clone())
                    .or_default()
                    .push(Arc::new(CompiledRoute {
                        name: rname.clone(),
                        listener: target_ln,
                        tenant: rcfg.tenant.clone(),
                        hosts: rcfg.hosts.iter().map(|h| h.to_ascii_lowercase()).collect(),
                        host_matcher,
                        path_exact: rcfg.path_exact.clone(),
                        path_prefix: rcfg.path_prefix.clone(),
                        priority: rcfg.priority,
                        countries: rcfg
                            .countries
                            .iter()
                            .map(|c| c.to_ascii_uppercase())
                            .collect(),
                        exclude_countries: rcfg
                            .exclude_countries
                            .iter()
                            .map(|c| c.to_ascii_uppercase())
                            .collect(),
                        regions: rcfg
                            .regions
                            .iter()
                            .map(|r| r.to_ascii_uppercase())
                            .collect(),
                        users: rcfg.users.clone(),
                        groups: rcfg.groups.clone(),
                        condition: condition.clone(),
                        buffering: rcfg.buffering,
                        plugin_names: rcfg.plugins.clone(),
                        plugins: plugins.clone(),
                        upstream_name: rcfg.upstream.clone(),
                        upstream: upstream.clone(),
                        cache: cache.clone(),
                        mirror_fanout: mirror_fanout.clone(),
                        fallback: rcfg.fallback.clone(),
                    }));
            }
        }

        // Deterministic sort + build per-listener PathRouter fast index
        let mut path_index_by_listener = BTreeMap::new();
        for (lname, list) in &mut routes_by_listener {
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

            let mut router = PathRouter::new();
            for (idx, route) in list.iter().enumerate() {
                if let Some(exact) = &route.path_exact {
                    router.insert_exact(exact, idx);
                } else if let Some(prefix) = &route.path_prefix {
                    router.insert_prefix(prefix, idx);
                } else {
                    router.insert_prefix("/", idx);
                }
            }
            path_index_by_listener.insert(lname.clone(), router);
        }

        Ok(Self {
            timeouts: cfg.basic.timeouts.clone(),
            config: cfg,
            geo_resolver,
            tenants,
            tenant_host_index,
            tenant_vip_index,
            routes_by_listener,
            path_index_by_listener,
            upstreams,
            dns_resolvers,
            caches,
            singleflight,
            tls_acceptors,
            auto_tls,
            tls_inventory,
            xray_verifier,
            max_hops,
        })
    }

    /// Stage 1: O(labels) Tenant resolution via DomainMatcher + VIP HashMap
    pub fn resolve_tenant(&self, host: &str, vip: &str) -> Arc<CompiledTenant> {
        if let Some(t) = self.tenant_host_index.lookup(host) {
            return Arc::clone(t);
        }
        if let Some(t) = self.tenant_vip_index.get(vip) {
            return Arc::clone(t);
        }
        Arc::clone(self.tenants.get("default").expect("default tenant exists"))
    }

    /// Stage 2 & 3: PathRouter fast candidate recall + priority evaluation + Condition DSL
    pub fn match_route(&self, listener: &str, ctx: &RequestContext) -> Option<Arc<CompiledRoute>> {
        let routes = self.routes_by_listener.get(listener)?;
        let path_router = self.path_index_by_listener.get(listener)?;

        let mut candidate_indices: Vec<usize> = path_router
            .lookup_candidates(&ctx.path)
            .into_iter()
            .copied()
            .collect();
        // Preserve deterministic priority order (routes vec is already sorted by priority)
        candidate_indices.sort_unstable();
        candidate_indices.dedup();

        for idx in candidate_indices {
            let route = &routes[idx];
            if route.tenant != "default" && route.tenant != ctx.tenant_id {
                continue;
            }
            if !route.host_matcher.is_empty() && !route.host_matcher.matches(&ctx.host) {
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
            if check_geo_and_identity(
                &route.countries,
                &route.exclude_countries,
                &route.regions,
                &route.users,
                &route.groups,
                ctx,
            )
            .is_some()
            {
                continue;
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

    /// Explainable match producing a step-by-step `TraceStep` list for simulators & diagnostics.
    pub fn match_route_with_trace(
        &self,
        listener: &str,
        ctx: &RequestContext,
    ) -> (Option<Arc<CompiledRoute>>, Vec<TraceStep>) {
        let mut trace = Vec::new();
        let Some(routes) = self.routes_by_listener.get(listener) else {
            return (None, trace);
        };

        for route in routes {
            if route.tenant != "default" && route.tenant != ctx.tenant_id {
                trace.push(TraceStep {
                    rule: route.name.clone(),
                    priority: route.priority,
                    outcome: MatchOutcome::Skipped,
                    reason: format!("tenant_mismatch (need '{}', got '{}')", route.tenant, ctx.tenant_id),
                });
                continue;
            }
            if !route.host_matcher.is_empty() && !route.host_matcher.matches(&ctx.host) {
                trace.push(TraceStep {
                    rule: route.name.clone(),
                    priority: route.priority,
                    outcome: MatchOutcome::Skipped,
                    reason: format!("host_mismatch ('{}')", ctx.host),
                });
                continue;
            }
            if let Some(exact) = &route.path_exact {
                if &ctx.path != exact {
                    trace.push(TraceStep {
                        rule: route.name.clone(),
                        priority: route.priority,
                        outcome: MatchOutcome::Skipped,
                        reason: format!("path_exact_mismatch (need '{}')", exact),
                    });
                    continue;
                }
            }
            if let Some(prefix) = &route.path_prefix {
                if !ctx.path.starts_with(prefix.as_str()) {
                    trace.push(TraceStep {
                        rule: route.name.clone(),
                        priority: route.priority,
                        outcome: MatchOutcome::Skipped,
                        reason: format!("path_prefix_mismatch (need '{}')", prefix),
                    });
                    continue;
                }
            }
            if let Some(reason) = check_geo_and_identity(
                &route.countries,
                &route.exclude_countries,
                &route.regions,
                &route.users,
                &route.groups,
                ctx,
            ) {
                trace.push(TraceStep {
                    rule: route.name.clone(),
                    priority: route.priority,
                    outcome: MatchOutcome::Skipped,
                    reason,
                });
                continue;
            }
            if let Some(cond) = &route.condition {
                if !cond.eval(ctx) {
                    trace.push(TraceStep {
                        rule: route.name.clone(),
                        priority: route.priority,
                        outcome: MatchOutcome::Skipped,
                        reason: format!("condition_false ({})", cond.source()),
                    });
                    continue;
                }
            }

            trace.push(TraceStep {
                rule: route.name.clone(),
                priority: route.priority,
                outcome: MatchOutcome::Matched,
                reason: format!("matched -> upstream '{}'", route.upstream_name),
            });
            return (Some(Arc::clone(route)), trace);
        }

        (None, trace)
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

        let (raw_path, query) = match req.path.split_once('?') {
            Some((p, q)) => (p.to_string(), Some(q.to_string())),
            None => (req.path.clone(), None),
        };
        let slash_mode = self
            .config
            .listeners
            .get(&listener)
            .map(|l| l.effective_slash_mode())
            .unwrap_or("merge");
        let path = if slash_mode == "merge" {
            ferry_core::merge_consecutive_slashes(&raw_path)
                .0
                .into_owned()
        } else {
            raw_path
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

        // Populate Geo & User/Group context for simulation
        if let Some(cc) = &req.country {
            let upper = cc.trim().to_ascii_uppercase();
            if !upper.is_empty() {
                ctx.geo = GeoInfo {
                    region: country_to_region(&upper).map(ToOwned::to_owned),
                    country: Some(upper),
                    asn: None,
                };
            }
        } else {
            ctx.geo = self
                .geo_resolver
                .resolve(ctx.client.real_ip, &ctx.request_headers, true);
        }
        ctx.auth_user = req.user.clone();
        ctx.auth_groups = req.groups.clone();

        let (matched_route, trace) = self.match_route_with_trace(&listener, &ctx);
        if let Some(route) = matched_route {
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
                geo: ctx.geo,
                auth_user: ctx.auth_user,
                route: Some(route.name.clone()),
                upstream: Some(route.upstream_name.clone()),
                buffering: Some(route.buffering),
                plugins: active_plugins,
                tags: ctx.tags,
                condition: route.condition.as_ref().map(|c| c.source().to_string()),
                mirror_upstream: {
                    let targets = route.mirror_fanout.target_names();
                    if targets.is_empty() {
                        None
                    } else {
                        Some(targets.join(", "))
                    }
                },
                trace,
            }
        } else {
            SimulateResult {
                matched: false,
                listener,
                tenant: ctx.tenant_id,
                geo: ctx.geo,
                auth_user: ctx.auth_user,
                route: None,
                upstream: None,
                buffering: None,
                plugins: vec![],
                tags: vec![],
                condition: None,
                mirror_upstream: None,
                trace,
            }
        }
    }
}

pub fn check_geo_and_identity(
    countries: &[String],
    exclude_countries: &[String],
    regions: &[String],
    users: &[String],
    groups: &[String],
    ctx: &RequestContext,
) -> Option<String> {
    if !exclude_countries.is_empty() {
        if let Some(cc) = &ctx.geo.country {
            if exclude_countries.iter().any(|c| c == cc) {
                return Some(format!("country_excluded ('{cc}')"));
            }
        }
    }
    if !countries.is_empty() {
        match &ctx.geo.country {
            Some(cc) if countries.iter().any(|c| c == cc) => {}
            other => {
                return Some(format!(
                    "country_mismatch (need {:?}, got {:?})",
                    countries, other
                ));
            }
        }
    }
    if !regions.is_empty() {
        match &ctx.geo.region {
            Some(reg) if regions.iter().any(|r| r == reg) => {}
            other => {
                return Some(format!(
                    "region_mismatch (need {:?}, got {:?})",
                    regions, other
                ));
            }
        }
    }
    if !users.is_empty() {
        match &ctx.auth_user {
            Some(u) if users.iter().any(|allowed| allowed == u) => {}
            other => {
                return Some(format!("user_mismatch (need {:?}, got {:?})", users, other));
            }
        }
    }
    if !groups.is_empty() {
        if !groups.iter().any(|g| ctx.has_group(g)) {
            return Some(format!(
                "group_mismatch (need any of {:?}, got {:?})",
                groups, ctx.auth_groups
            ));
        }
    }
    None
}
