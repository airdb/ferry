use crate::mitm::{CompiledEgressMitm, MitmDecision};
use arc_swap::ArcSwap;
use ferry_audit::AuditEngine;
use ferry_config::validate::parse_cidr_or_ip;
use ferry_config::{resolve_secret, FerryConfig};
use ferry_core::{AtomicPosture, ClientInfo, GeoInfo, ProxyError, RequestContext, TrafficDirection};
use ferry_escaper::{is_private_or_metadata_ip, EgressDnsResolver, EgressEscaper};
use ferry_expr::Condition;
use ferry_mirror::{CompiledMirrorRule, MirrorFanout, MirrorRuleSpec, MirrorTarget};
use ferry_plugin::{build_plugin_with_runtime, HttpPlugin};
use ferry_router::{country_to_region, DomainMatcher, GeoResolver, MatchOutcome, TraceStep};
use ferry_tls::{AutoTlsRuntime, CertAgent};
use ferry_trace::{XRayVerifier, DEFAULT_XRAY_CLOCK_SKEW_SECS};
use http::HeaderMap;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

#[derive(Debug, Clone, Deserialize)]
pub struct EgressSimulateRequest {
    pub listener: Option<String>,
    pub dst_host: String,
    #[serde(default = "default_443")]
    pub dst_port: u16,
    #[serde(default = "default_client_ip")]
    pub client_ip: String,
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub auth_user: Option<String>,
    #[serde(default)]
    pub groups: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EgressSimulateResult {
    pub allowed: bool,
    pub listener: String,
    pub dst_host: String,
    pub dst_port: u16,
    pub geo: GeoInfo,
    pub auth_user: Option<String>,
    pub policy: Option<String>,
    pub escaper: Option<String>,
    pub block_private_ips: bool,
    pub ssrf_blocked: bool,
    pub mitm_action: String,
    pub plugins: Vec<String>,
    pub reason: String,
    pub trace: Vec<TraceStep>,
}

fn default_443() -> u16 {
    443
}
fn default_client_ip() -> String {
    "127.0.0.1".into()
}

pub struct CompiledEgressListener {
    pub name: String,
    pub addr: String,
    pub protocol: String,
    pub require_auth: bool,
    pub users: BTreeMap<String, String>,
    pub user_groups: BTreeMap<String, Vec<String>>,
    pub idle_timeout_secs: u64,
}

pub struct CompiledEgressPolicy {
    pub name: String,
    pub listener: String,
    pub priority: i32,
    pub mitm: Option<bool>,
    pub allow_domains: Vec<String>,
    pub deny_domains: Vec<String>,
    allow_matcher: DomainMatcher<()>,
    deny_matcher: DomainMatcher<()>,
    pub allow_ports: Vec<u16>,
    pub block_private_ips: bool,
    pub countries: Vec<String>,
    pub exclude_countries: Vec<String>,
    pub regions: Vec<String>,
    pub users: Vec<String>,
    pub groups: Vec<String>,
    pub condition: Option<Condition>,
    pub plugins: Vec<Arc<dyn HttpPlugin>>,
    pub plugin_names: Vec<String>,
    pub escaper_name: String,
    pub escaper: Arc<EgressEscaper>,
    pub mirror_fanout: MirrorFanout,
}

pub struct CompiledEgressSnapshot {
    pub node_name: String,
    pub fingerprint_cfg: ferry_config::FingerprintConfig,
    pub mitm: Arc<CompiledEgressMitm>,
    pub auto_tls: Option<Arc<AutoTlsRuntime>>,
    pub cert_agent: Option<Arc<CertAgent>>,
    pub geo_resolver: GeoResolver,
    pub listeners: BTreeMap<String, Arc<CompiledEgressListener>>,
    pub policies_by_listener: BTreeMap<String, Vec<Arc<CompiledEgressPolicy>>>,
    pub resolvers: BTreeMap<String, Arc<EgressDnsResolver>>,
    pub escapers: BTreeMap<String, Arc<EgressEscaper>>,
    pub xray_verifier: XRayVerifier,
    pub max_hops: u32,
}

impl CompiledEgressSnapshot {
    pub fn compile(cfg: &FerryConfig) -> Result<Self, ProxyError> {
        Self::compile_with_runtime(cfg, Arc::new(AtomicPosture::default()), None)
    }

    pub fn compile_with_runtime(
        cfg: &FerryConfig,
        posture: Arc<AtomicPosture>,
        audit: Option<Arc<ArcSwap<AuditEngine>>>,
    ) -> Result<Self, ProxyError> {
        Self::compile_with_full_runtime(cfg, posture, audit, None)
    }

    pub fn compile_with_full_runtime(
        cfg: &FerryConfig,
        posture: Arc<AtomicPosture>,
        audit: Option<Arc<ArcSwap<AuditEngine>>>,
        shared_auto_tls: Option<Arc<AutoTlsRuntime>>,
    ) -> Result<Self, ProxyError> {
        let mitm = Arc::new(CompiledEgressMitm::compile(&cfg.egress.mitm)?);
        let is_remote_fcgen = cfg
            .egress
            .mitm
            .cert_agent
            .mode
            .trim()
            .eq_ignore_ascii_case("remote");
        let auto_tls = match shared_auto_tls {
            Some(rt) => Some(rt),
            None if cfg.egress.mitm.enabled && !is_remote_fcgen => {
                let mut sans = cfg.tls.extra_sans.clone();
                sans.extend(cfg.egress.mitm.mitm_domains.iter().cloned());
                Some(AutoTlsRuntime::build(
                    &cfg.basic.name,
                    &cfg.tls,
                    &sans,
                    vec!["egress:mitm".to_string()],
                )?)
            }
            None => None,
        };
        let cert_agent = if cfg.egress.mitm.enabled {
            Some(CertAgent::from_config(
                &cfg.egress.mitm.cert_agent,
                auto_tls.clone(),
            )?)
        } else {
            None
        };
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

        let mut listeners = BTreeMap::new();
        for (name, l) in &cfg.egress.listeners {
            let mut users = BTreeMap::new();
            for (u, p) in &l.users {
                users.insert(u.clone(), resolve_secret(p)?);
            }
            listeners.insert(
                name.clone(),
                Arc::new(CompiledEgressListener {
                    name: name.clone(),
                    addr: l.addr.clone(),
                    protocol: l.protocol.clone(),
                    require_auth: l.require_auth,
                    users,
                    user_groups: l.user_groups.clone(),
                    idle_timeout_secs: l.idle_timeout_secs,
                }),
            );
        }

        let mut resolvers = BTreeMap::new();
        for (name, rcfg) in &cfg.egress.dns {
            resolvers.insert(
                name.clone(),
                Arc::new(EgressDnsResolver::from_config(name, rcfg)?),
            );
        }

        let mut escapers = BTreeMap::new();
        for (name, esc) in &cfg.egress.escapers {
            escapers.insert(
                name.clone(),
                Arc::new(EgressEscaper::from_config_with_resolvers(esc, &resolvers)?),
            );
        }

        let mut plugins_map = BTreeMap::new();
        for (name, pcfg) in &cfg.plugins {
            plugins_map.insert(
                name.clone(),
                build_plugin_with_runtime(name, pcfg, Arc::clone(&posture), audit.clone())?,
            );
        }

        let mut policies_by_listener: BTreeMap<String, Vec<Arc<CompiledEgressPolicy>>> =
            BTreeMap::new();
        for (name, pol) in &cfg.egress.policies {
            let condition = pol
                .condition
                .as_deref()
                .map(Condition::compile)
                .transpose()?;
            let escaper = escapers.get(&pol.escaper).ok_or_else(|| {
                ProxyError::Config(format!(
                    "egress policy '{name}' references unknown escaper '{}'",
                    pol.escaper
                ))
            })?;
            let mut plugins = Vec::with_capacity(pol.plugins.len());
            for pname in &pol.plugins {
                if let Some(p) = plugins_map.get(pname) {
                    plugins.push(Arc::clone(p));
                }
            }

            let mut mirror_rules = Vec::new();
            for mcfg in pol.all_mirrors() {
                if let Some(ep) = mcfg.endpoint.as_deref().filter(|s| !s.trim().is_empty()) {
                    mirror_rules.push(CompiledMirrorRule::compile(MirrorRuleSpec {
                        target: MirrorTarget::Endpoint {
                            addr: ep.trim().to_string(),
                        },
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

            let target_listeners = pol.target_listeners(&cfg.egress.listeners);
            let allow_domains_norm: Vec<String> = pol
                .allow_domains
                .iter()
                .map(|d| d.to_ascii_lowercase())
                .collect();
            let deny_domains_norm: Vec<String> = pol
                .deny_domains
                .iter()
                .map(|d| d.to_ascii_lowercase())
                .collect();
            let countries_norm: Vec<String> = pol
                .countries
                .iter()
                .map(|c| c.to_ascii_uppercase())
                .collect();
            let exclude_countries_norm: Vec<String> = pol
                .exclude_countries
                .iter()
                .map(|c| c.to_ascii_uppercase())
                .collect();
            let regions_norm: Vec<String> = pol
                .regions
                .iter()
                .map(|r| r.to_ascii_uppercase())
                .collect();

            for tl in target_listeners {
                let mut a_m = DomainMatcher::with_wildcard_apex();
                for d in &pol.allow_domains {
                    a_m.insert(d, ());
                }
                let mut d_m = DomainMatcher::with_wildcard_apex();
                for d in &pol.deny_domains {
                    d_m.insert(d, ());
                }
                policies_by_listener
                    .entry(tl.clone())
                    .or_default()
                    .push(Arc::new(CompiledEgressPolicy {
                        name: name.clone(),
                        listener: tl,
                        priority: pol.priority,
                        mitm: pol.mitm,
                        allow_domains: allow_domains_norm.clone(),
                        deny_domains: deny_domains_norm.clone(),
                        allow_matcher: a_m,
                        deny_matcher: d_m,
                        allow_ports: pol.allow_ports.clone(),
                        block_private_ips: pol.block_private_ips,
                        countries: countries_norm.clone(),
                        exclude_countries: exclude_countries_norm.clone(),
                        regions: regions_norm.clone(),
                        users: pol.users.clone(),
                        groups: pol.groups.clone(),
                        condition: condition.clone(),
                        plugins: plugins.clone(),
                        plugin_names: pol.plugins.clone(),
                        escaper_name: pol.escaper.clone(),
                        escaper: Arc::clone(escaper),
                        mirror_fanout: mirror_fanout.clone(),
                    }));
            }
        }

        for list in policies_by_listener.values_mut() {
            list.sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.name.cmp(&b.name)));
        }

        // Default rule: if an egress listener has no explicit policies, auto-register a catch-all
        // policy allowing any IPv4, IPv6, and domain over direct internet (with Anti-SSRF enabled).
        for lname in listeners.keys() {
            let entry = policies_by_listener.entry(lname.clone()).or_default();
            if entry.is_empty() {
                let (esc_name, esc_arc) = escapers
                    .iter()
                    .find(|(_, e)| matches!(e.as_ref(), EgressEscaper::Direct { .. }))
                    .map(|(k, v)| (k.clone(), Arc::clone(v)))
                    .unwrap_or_else(|| {
                        let default_esc = Arc::new(EgressEscaper::Direct {
                            bind_ip: None,
                            interface: None,
                            resolver: resolvers.get("resolver").cloned(),
                            connect_timeout: std::time::Duration::from_secs(10),
                        });
                        ("direct_default".to_string(), default_esc)
                    });
                let mut allow_matcher = DomainMatcher::with_wildcard_apex();
                allow_matcher.insert("*", ());
                entry.push(Arc::new(CompiledEgressPolicy {
                    name: "default_allow_all".into(),
                    listener: lname.clone(),
                    priority: 0,
                    mitm: None,
                    allow_domains: vec!["*".into()],
                    deny_domains: vec![],
                    allow_matcher,
                    deny_matcher: DomainMatcher::with_wildcard_apex(),
                    allow_ports: vec![],
                    block_private_ips: true,
                    countries: vec![],
                    exclude_countries: vec![],
                    regions: vec![],
                    users: vec![],
                    groups: vec![],
                    condition: None,
                    plugins: vec![],
                    plugin_names: vec![],
                    escaper_name: esc_name,
                    escaper: esc_arc,
                    mirror_fanout: MirrorFanout::default(),
                }));
            }
        }

        Ok(Self {
            node_name: cfg.basic.name.clone(),
            fingerprint_cfg: cfg.fingerprint.clone(),
            mitm,
            auto_tls,
            cert_agent,
            geo_resolver,
            listeners,
            policies_by_listener,
            resolvers,
            escapers,
            xray_verifier,
            max_hops,
        })
    }

    pub fn match_policy(
        &self,
        listener: &str,
        dst_host: &str,
        dst_port: u16,
        ctx: &RequestContext,
    ) -> Result<Arc<CompiledEgressPolicy>, ProxyError> {
        let (res, _) = self.match_policy_with_trace(listener, dst_host, dst_port, ctx);
        res
    }

    pub fn match_policy_with_trace(
        &self,
        listener: &str,
        dst_host: &str,
        dst_port: u16,
        ctx: &RequestContext,
    ) -> (Result<Arc<CompiledEgressPolicy>, ProxyError>, Vec<TraceStep>) {
        let mut trace = Vec::new();
        let Some(policies) = self.policies_by_listener.get(listener) else {
            return (
                Err(ProxyError::Forbidden("no egress policies configured".into())),
                trace,
            );
        };

        for pol in policies {
            if let Some(reason) = check_egress_geo_and_identity(pol, ctx) {
                trace.push(TraceStep {
                    rule: pol.name.clone(),
                    priority: pol.priority,
                    outcome: MatchOutcome::Skipped,
                    reason,
                });
                continue;
            }
            if let Some(cond) = &pol.condition {
                if !cond.eval(ctx) {
                    trace.push(TraceStep {
                        rule: pol.name.clone(),
                        priority: pol.priority,
                        outcome: MatchOutcome::Skipped,
                        reason: format!("condition_false ({})", cond.source()),
                    });
                    continue;
                }
            }
            if !pol.deny_matcher.is_empty() && pol.deny_matcher.matches(dst_host) {
                let msg = format!(
                    "target host '{dst_host}' denied by egress policy '{}'",
                    pol.name
                );
                trace.push(TraceStep {
                    rule: pol.name.clone(),
                    priority: pol.priority,
                    outcome: MatchOutcome::Denied,
                    reason: msg.clone(),
                });
                return (Err(ProxyError::Forbidden(msg)), trace);
            }
            if !pol.allow_ports.is_empty() && !pol.allow_ports.contains(&dst_port) {
                trace.push(TraceStep {
                    rule: pol.name.clone(),
                    priority: pol.priority,
                    outcome: MatchOutcome::Skipped,
                    reason: format!("port_not_allowed ({dst_port})"),
                });
                continue;
            }
            if !pol.allow_matcher.is_empty() && !pol.allow_matcher.matches(dst_host) {
                trace.push(TraceStep {
                    rule: pol.name.clone(),
                    priority: pol.priority,
                    outcome: MatchOutcome::Skipped,
                    reason: format!("domain_not_in_allowlist ('{dst_host}')"),
                });
                continue;
            }
            trace.push(TraceStep {
                rule: pol.name.clone(),
                priority: pol.priority,
                outcome: MatchOutcome::Matched,
                reason: format!("matched -> escaper '{}'", pol.escaper_name),
            });
            return (Ok(Arc::clone(pol)), trace);
        }

        (
            Err(ProxyError::Forbidden(format!(
                "egress target '{dst_host}:{dst_port}' is not allowed by any policy"
            ))),
            trace,
        )
    }

    pub fn simulate(&self, req: &EgressSimulateRequest) -> EgressSimulateResult {
        let listener = req
            .listener
            .clone()
            .or_else(|| self.listeners.keys().next().cloned())
            .unwrap_or_else(|| "-".into());

        let remote_ip: IpAddr = req
            .client_ip
            .parse()
            .unwrap_or_else(|_| "127.0.0.1".parse().unwrap());
        let local_addr: SocketAddr = self
            .listeners
            .get(&listener)
            .and_then(|l| l.addr.parse().ok())
            .unwrap_or_else(|| "127.0.0.1:3128".parse().unwrap());

        let client = ClientInfo::direct(SocketAddr::new(remote_ip, 50000), local_addr);
        let mut ctx = RequestContext::new(
            &listener,
            client,
            "CONNECT",
            "https",
            "HTTP/1.1",
            format!("{}:{}", req.dst_host, req.dst_port),
            format!("{}:{}", req.dst_host, req.dst_port),
            None,
            HeaderMap::new(),
        );
        ctx.direction = TrafficDirection::Egress;
        ctx.dst_host = Some(req.dst_host.clone());
        ctx.dst_port = Some(req.dst_port);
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
        ctx.auth_user = req.auth_user.clone();
        if !req.groups.is_empty() {
            ctx.auth_groups = req.groups.clone();
        } else if let (Some(u), Some(l)) = (&ctx.auth_user, self.listeners.get(&listener)) {
            if let Some(gs) = l.user_groups.get(u) {
                ctx.auth_groups = gs.clone();
            }
        }

        let clean_dst_host = req
            .dst_host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        let (result, trace) =
            self.match_policy_with_trace(&listener, clean_dst_host, req.dst_port, &ctx);
        match result {
            Ok(pol) => {
                let ssrf_blocked = pol.block_private_ips
                    && clean_dst_host
                        .parse::<IpAddr>()
                        .map(is_private_or_metadata_ip)
                        .unwrap_or(false);
                let escaper_denied = matches!(pol.escaper.as_ref(), EgressEscaper::Deny { .. });
                let allowed = !ssrf_blocked && !escaper_denied;
                let mitm_decision = if allowed {
                    self.mitm.decide(clean_dst_host, pol.mitm)
                } else {
                    MitmDecision::Passthrough
                };
                let reason = if ssrf_blocked {
                    format!(
                        "Blocked by anti-SSRF: '{}' is a private/loopback/metadata IP",
                        req.dst_host
                    )
                } else if escaper_denied {
                    format!("Denied by escaper '{}'", pol.escaper_name)
                } else {
                    format!(
                        "Allowed by policy '{}' -> escaper '{}' (mitm={})",
                        pol.name,
                        pol.escaper_name,
                        mitm_decision.as_str()
                    )
                };
                EgressSimulateResult {
                    allowed,
                    listener,
                    dst_host: req.dst_host.clone(),
                    dst_port: req.dst_port,
                    geo: ctx.geo,
                    auth_user: ctx.auth_user,
                    policy: Some(pol.name.clone()),
                    escaper: Some(pol.escaper_name.clone()),
                    block_private_ips: pol.block_private_ips,
                    ssrf_blocked,
                    mitm_action: mitm_decision.as_str().to_string(),
                    plugins: pol.plugin_names.clone(),
                    reason,
                    trace,
                }
            }
            Err(err) => EgressSimulateResult {
                allowed: false,
                listener,
                dst_host: req.dst_host.clone(),
                dst_port: req.dst_port,
                geo: ctx.geo,
                auth_user: ctx.auth_user,
                policy: None,
                escaper: None,
                block_private_ips: true,
                ssrf_blocked: false,
                mitm_action: MitmDecision::Passthrough.as_str().to_string(),
                plugins: vec![],
                reason: err.to_string(),
                trace,
            },
        }
    }
}

fn check_egress_geo_and_identity(
    pol: &CompiledEgressPolicy,
    ctx: &RequestContext,
) -> Option<String> {
    if !pol.exclude_countries.is_empty() {
        if let Some(cc) = &ctx.geo.country {
            if pol.exclude_countries.iter().any(|c| c == cc) {
                return Some(format!("country_excluded ('{cc}')"));
            }
        }
    }
    if !pol.countries.is_empty() {
        match &ctx.geo.country {
            Some(cc) if pol.countries.iter().any(|c| c == cc) => {}
            other => {
                return Some(format!(
                    "country_mismatch (need {:?}, got {:?})",
                    pol.countries, other
                ));
            }
        }
    }
    if !pol.regions.is_empty() {
        match &ctx.geo.region {
            Some(reg) if pol.regions.iter().any(|r| r == reg) => {}
            other => {
                return Some(format!(
                    "region_mismatch (need {:?}, got {:?})",
                    pol.regions, other
                ));
            }
        }
    }
    if !pol.users.is_empty() {
        match &ctx.auth_user {
            Some(u) if pol.users.iter().any(|a| a == u) => {}
            other => {
                return Some(format!(
                    "user_mismatch (need {:?}, got {:?})",
                    pol.users, other
                ));
            }
        }
    }
    if !pol.groups.is_empty() {
        if !pol.groups.iter().any(|g| ctx.has_group(g)) {
            return Some(format!(
                "group_mismatch (need any of {:?}, got {:?})",
                pol.groups, ctx.auth_groups
            ));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_egress_allows_any_ipv4_ipv6_and_domain() {
        let raw = r#"
[egress.listeners.proxy]
addr = "127.0.0.1:3128"
"#;
        let cfg: FerryConfig = toml::from_str(raw).unwrap();
        let snap = CompiledEgressSnapshot::compile(&cfg).unwrap();

        for (host, port) in [
            ("ifconfig.io", 80),
            ("example.org", 8443),
            ("1.1.1.1", 80),
            ("2606:4700:4700::1111", 443),
            ("[2606:4700:4700::1111]", 80),
        ] {
            let res = snap.simulate(&EgressSimulateRequest {
                listener: None,
                dst_host: host.into(),
                dst_port: port,
                client_ip: "127.0.0.1".into(),
                country: None,
                auth_user: None,
                groups: vec![],
            });
            assert!(res.allowed, "expected {host}:{port} allowed, got: {}", res.reason);
        }

        // Anti-SSRF still blocks cloud metadata & loopback IPv6
        for (host, port) in [("169.254.169.254", 80), ("[::1]", 80)] {
            let res = snap.simulate(&EgressSimulateRequest {
                listener: None,
                dst_host: host.into(),
                dst_port: port,
                client_ip: "127.0.0.1".into(),
                country: None,
                auth_user: None,
                groups: vec![],
            });
            assert!(!res.allowed);
            assert!(res.ssrf_blocked);
        }
    }
}
