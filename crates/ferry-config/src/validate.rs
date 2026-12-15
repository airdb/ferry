use crate::schema::{EgressEscaperConfig, FerryConfig, PluginConfig, UpstreamConfig};
use ferry_core::ProxyError;
use ferry_expr::Condition;
use ipnet::IpNet;
use regex::Regex;
use std::net::SocketAddr;
use std::str::FromStr;

pub fn resolve_secret(raw: &str) -> Result<String, ProxyError> {
    if let Some(var) = raw.strip_prefix("env://") {
        std::env::var(var).map_err(|_| {
            ProxyError::Config(format!("secret env var '{var}' is not set"))
        })
    } else if let Some(path) = raw.strip_prefix("file://") {
        std::fs::read_to_string(path)
            .map(|s| s.trim_end_matches(&['\r', '\n'][..]).to_string())
            .map_err(|e| ProxyError::Config(format!("failed reading secret file '{path}': {e}")))
    } else {
        Ok(raw.to_string())
    }
}

pub fn validate_config(cfg: &FerryConfig) -> Result<(), ProxyError> {
    if cfg.listeners.is_empty() && cfg.egress.listeners.is_empty() && cfg.streams.is_empty() {
        return Err(ProxyError::Config(
            "at least one ingress listener ([listeners.*]), egress listener ([egress.listeners.*]), or L4 stream ([streams.*]) must be defined".into(),
        ));
    }

    if let Some(admin) = &cfg.basic.admin_addr {
        admin.parse::<SocketAddr>().map_err(|e| {
            ProxyError::Config(format!("invalid basic.admin_addr '{admin}': {e}"))
        })?;
    }

    if cfg.admin.require_auth && cfg.admin.tokens.is_empty() && cfg.admin.users.is_empty() {
        return Err(ProxyError::Config(
            "admin.require_auth is true, but neither [admin.tokens] nor [admin.users] has any credentials configured".into(),
        ));
    }
    for role in cfg.admin.tokens.values() {
        validate_admin_role(role)?;
    }
    for (uname, ucfg) in &cfg.admin.users {
        if uname.trim().is_empty() || ucfg.password.trim().is_empty() {
            return Err(ProxyError::Config(format!(
                "admin.users '{uname}' must have non-empty username and password"
            )));
        }
        validate_admin_role(&ucfg.role)?;
    }

    for entry in &cfg.geo.cidrs {
        parse_cidr_or_ip(&entry.cidr).map_err(|e| {
            ProxyError::Config(format!("geo.cidrs invalid cidr '{}': {e}", entry.cidr))
        })?;
    }

    // Validate [tls]
    if !matches!(
        cfg.tls.auto_mode.trim().to_ascii_lowercase().as_str(),
        "local_ca" | "self_signed" | "off"
    ) {
        return Err(ProxyError::Config(format!(
            "tls.auto_mode invalid value '{}'; expected 'local_ca' | 'self_signed' | 'off'",
            cfg.tls.auto_mode
        )));
    }

    // Validate [trace]
    for cidr in &cfg.trace.trusted_cidrs {
        parse_cidr_or_ip(cidr).map_err(|e| {
            ProxyError::Config(format!("trace.trusted_cidrs invalid cidr '{cidr}': {e}"))
        })?;
    }
    if cfg.trace.max_hops == 0 {
        return Err(ProxyError::Config("trace.max_hops must be >= 1".into()));
    }

    // Validate [connections]
    if !(0.1..=1.0).contains(&cfg.connections.soft_watermark_ratio) {
        return Err(ProxyError::Config(
            "connections.soft_watermark_ratio must be in [0.1, 1.0]".into(),
        ));
    }
    if !(512..=65536).contains(&cfg.connections.relay_buffer_size_bytes) {
        return Err(ProxyError::Config(
            "connections.relay_buffer_size_bytes must be in [512, 65536]".into(),
        ));
    }

    // Validate [audit.dlp]
    validate_dlp_params(
        "audit.dlp",
        &cfg.audit.dlp.mode,
        &cfg.audit.dlp.detectors,
        &cfg.audit.dlp.custom_patterns,
    )?;

    // Validate [streams.*] L4 TCP/UDP proxies
    for (sname, st) in &cfg.streams {
        if !matches!(st.protocol.to_ascii_lowercase().as_str(), "tcp" | "udp") {
            return Err(ProxyError::Config(format!(
                "stream '{sname}' unsupported protocol '{}'; expected 'tcp' | 'udp'",
                st.protocol
            )));
        }
        st.listen.parse::<SocketAddr>().map_err(|e| {
            ProxyError::Config(format!(
                "stream '{sname}' invalid listen addr '{}': {e}",
                st.listen
            ))
        })?;
        if st.proxy_protocol_v1 && st.protocol.eq_ignore_ascii_case("udp") {
            return Err(ProxyError::Config(format!(
                "stream '{sname}' proxy_protocol_v1 is only supported for TCP streams"
            )));
        }
        if st.upstream.is_none() && st.targets.is_empty() {
            return Err(ProxyError::Config(format!(
                "stream '{sname}' must specify either 'upstream' or 'targets'"
            )));
        }
        if let Some(up_name) = &st.upstream {
            match cfg.upstreams.get(up_name) {
                Some(UpstreamConfig::UpstreamPool(_)) => {}
                Some(_) => {
                    return Err(ProxyError::Config(format!(
                        "stream '{sname}' upstream '{up_name}' must be of type 'upstream_pool'"
                    )));
                }
                None => {
                    return Err(ProxyError::Config(format!(
                        "stream '{sname}' references unknown upstream '{up_name}'"
                    )));
                }
            }
        }
        for c in st.allow_cidrs.iter().chain(st.deny_cidrs.iter()) {
            parse_cidr_or_ip(c).map_err(|e| {
                ProxyError::Config(format!("stream '{sname}' invalid CIDR '{c}': {e}"))
            })?;
        }
    }

    for (name, l) in &cfg.listeners {
        l.addr.parse::<SocketAddr>().map_err(|e| {
            ProxyError::Config(format!("listener '{name}' invalid addr '{}': {e}", l.addr))
        })?;
        if let Some(cert) = &l.default_cert {
            if !cfg.certificates.contains_key(cert) {
                return Err(ProxyError::Config(format!(
                    "listener '{name}' references unknown default_cert '{cert}'"
                )));
            }
        }
        if let Some(sm) = &l.slash_mode {
            if !matches!(
                sm.trim().to_ascii_lowercase().as_str(),
                "merge" | "redirect" | "reject" | "preserve"
            ) {
                return Err(ProxyError::Config(format!(
                    "listener '{name}' invalid slash_mode '{sm}'; expected 'merge' | 'redirect' | 'reject' | 'preserve'"
                )));
            }
        }
        if let Some(mv) = &l.tls_min_version {
            if !matches!(
                mv.trim().to_ascii_lowercase().as_str(),
                "1.2" | "1.3" | "tls1.2" | "tls1.3"
            ) {
                return Err(ProxyError::Config(format!(
                    "listener '{name}' invalid tls_min_version '{mv}'; expected '1.2' | '1.3'"
                )));
            }
        }
        if let Some(ca_mode) = &l.client_auth {
            let norm = ca_mode.trim().to_ascii_lowercase();
            if !matches!(norm.as_str(), "none" | "optional" | "require") {
                return Err(ProxyError::Config(format!(
                    "listener '{name}' invalid client_auth '{ca_mode}'; expected 'none' | 'optional' | 'require'"
                )));
            }
            if matches!(norm.as_str(), "optional" | "require")
                && l.client_ca_path
                    .as_deref()
                    .map(|s| s.trim().is_empty())
                    .unwrap_or(true)
            {
                return Err(ProxyError::Config(format!(
                    "listener '{name}' client_auth='{ca_mode}' requires a non-empty client_ca_path"
                )));
            }
        }
    }

    for (tname, tenant) in &cfg.tenants {
        for cidr in &tenant.trusted_proxies {
            parse_cidr_or_ip(cidr).map_err(|e| {
                ProxyError::Config(format!(
                    "tenant '{tname}' invalid trusted_proxies '{cidr}': {e}"
                ))
            })?;
        }
        if let Some(up) = &tenant.default_upstream {
            if !cfg.upstreams.contains_key(up) {
                return Err(ProxyError::Config(format!(
                    "tenant '{tname}' references unknown default_upstream '{up}'"
                )));
            }
        }
    }

    for (pname, plugin) in &cfg.plugins {
        validate_plugin(pname, plugin)?;
    }

    for (uname, upstream) in &cfg.upstreams {
        validate_upstream(uname, upstream)?;
        if let UpstreamConfig::UpstreamPool(pool) = upstream {
            if let Some(rname) = &pool.resolver {
                if !cfg.ingress_dns.contains_key(rname) {
                    return Err(ProxyError::Config(format!(
                        "upstream '{uname}' references unknown ingress dns resolver '{rname}'"
                    )));
                }
            }
        }
    }

    for (rname, route) in &cfg.routes {
        let targets = route.target_listeners(&cfg.listeners);
        if targets.is_empty() {
            return Err(ProxyError::Config(format!(
                "route '{rname}' does not match any configured ingress listener"
            )));
        }
        for ltarget in &targets {
            if !cfg.listeners.contains_key(ltarget) {
                return Err(ProxyError::Config(format!(
                    "route '{rname}' references unknown listener '{ltarget}'"
                )));
            }
        }
        if route.tenant != "default" && !cfg.tenants.contains_key(&route.tenant) {
            return Err(ProxyError::Config(format!(
                "route '{rname}' references unknown tenant '{}'",
                route.tenant
            )));
        }
        if !cfg.upstreams.contains_key(&route.upstream) {
            return Err(ProxyError::Config(format!(
                "route '{rname}' references unknown upstream '{}'",
                route.upstream
            )));
        }
        for pname in &route.plugins {
            if !cfg.plugins.contains_key(pname) {
                return Err(ProxyError::Config(format!(
                    "route '{rname}' references unknown plugin '{pname}'"
                )));
            }
        }
        if let Some(cond) = &route.condition {
            Condition::compile(cond).map_err(|e| {
                ProxyError::Config(format!("route '{rname}' invalid condition: {e}"))
            })?;
        }
        if let Some(cache) = &route.cache {
            if !cfg.storages.contains_key(&cache.storage) {
                return Err(ProxyError::Config(format!(
                    "route '{rname}' cache references unknown storage '{}'",
                    cache.storage
                )));
            }
        }
        for mirror in route.all_mirrors() {
            let has_endpoint = mirror
                .endpoint
                .as_deref()
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
            if mirror.upstream.is_empty() && !has_endpoint {
                return Err(ProxyError::Config(format!(
                    "route '{rname}' mirror must specify either 'upstream' or 'endpoint'"
                )));
            }
            if !mirror.upstream.is_empty() && !cfg.upstreams.contains_key(&mirror.upstream) {
                return Err(ProxyError::Config(format!(
                    "route '{rname}' mirror references unknown upstream '{}'",
                    mirror.upstream
                )));
            }
            if let Some(ep) = &mirror.endpoint {
                if !ep.contains(':') {
                    return Err(ProxyError::Config(format!(
                        "route '{rname}' mirror endpoint '{ep}' must be host:port"
                    )));
                }
            }
            if !(0.0..=1.0).contains(&mirror.sample_rate) {
                return Err(ProxyError::Config(format!(
                    "route '{rname}' mirror sample_rate must be in [0.0, 1.0]"
                )));
            }
            if let Some(mcond) = &mirror.condition {
                Condition::compile(mcond).map_err(|e| {
                    ProxyError::Config(format!("route '{rname}' mirror invalid condition: {e}"))
                })?;
            }
        }
    }

    // Validate Ingress DNS resolvers (`[ingress.dns.*]`)
    for (rname, rcfg) in &cfg.ingress_dns {
        if rcfg.servers.is_empty() {
            return Err(ProxyError::Config(format!(
                "ingress dns resolver '{rname}' requires at least one DNS server in `servers`"
            )));
        }
        if rcfg.timeout_ms == 0 {
            return Err(ProxyError::Config(format!(
                "ingress dns resolver '{rname}' timeout_ms must be >= 1"
            )));
        }
        validate_dns_strategy(&format!("ingress dns resolver '{rname}'"), &rcfg.strategy)?;
        for srv in &rcfg.servers {
            let trimmed = srv.trim();
            let valid = trimmed.parse::<SocketAddr>().is_ok()
                || trimmed
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<std::net::IpAddr>()
                    .is_ok();
            if !valid {
                return Err(ProxyError::Config(format!(
                    "ingress dns resolver '{rname}' invalid DNS server '{srv}' (expected ip or ip:port)"
                )));
            }
        }
    }

    // Validate Ingress certificates & Keyless SSL configuration (RFC 22)
    if let Some(kcfg) = &cfg.keyless {
        if kcfg.endpoints.is_empty() {
            return Err(ProxyError::Config(
                "ingress.keyless.endpoints cannot be empty".into(),
            ));
        }
        if kcfg.client_cert_path.is_some() != kcfg.client_key_path.is_some() {
            return Err(ProxyError::Config(
                "ingress.keyless mTLS requires both client_cert_path and client_key_path".into(),
            ));
        }
        if kcfg.timeout_ms == 0 {
            return Err(ProxyError::Config(
                "ingress.keyless.timeout_ms must be >= 1".into(),
            ));
        }
        if kcfg.max_concurrent_handshakes == 0 {
            return Err(ProxyError::Config(
                "ingress.keyless.max_concurrent_handshakes must be >= 1".into(),
            ));
        }
    }
    for (cname, ccfg) in &cfg.certificates {
        if ccfg.cert_path.trim().is_empty() {
            return Err(ProxyError::Config(format!(
                "certificate '{cname}' cert_path cannot be empty"
            )));
        }
        if ccfg.keyless {
            if cfg.keyless.is_none() {
                return Err(ProxyError::Config(format!(
                    "certificate '{cname}' has keyless = true but [ingress.keyless] is not configured"
                )));
            }
            if !ccfg.key_path.trim().is_empty() {
                return Err(ProxyError::Config(format!(
                    "certificate '{cname}' has keyless = true and must not set key_path (zero private key on edge)"
                )));
            }
        } else if ccfg.key_path.trim().is_empty() {
            return Err(ProxyError::Config(format!(
                "certificate '{cname}' requires key_path unless keyless = true"
            )));
        }
    }

    // Validate Egress domain
    if cfg.egress.mitm.enabled {
        let ca_cfg = &cfg.egress.mitm.cert_agent;
        let agent_mode = ca_cfg.mode.trim().to_ascii_lowercase();
        match agent_mode.as_str() {
            "in_process" => {
                if !cfg.tls.auto_mode.trim().eq_ignore_ascii_case("local_ca") {
                    return Err(ProxyError::Config(format!(
                        "egress.mitm.enabled = true with cert_agent.mode = \"in_process\" requires [tls] auto_mode = \"local_ca\" (found '{}')",
                        cfg.tls.auto_mode
                    )));
                }
            }
            "remote" => {
                if ca_cfg.endpoints.is_empty() {
                    return Err(ProxyError::Config(
                        "egress.mitm.cert_agent.mode = \"remote\" requires non-empty endpoints"
                            .into(),
                    ));
                }
                let transport = ca_cfg.transport.trim().to_ascii_lowercase();
                if !matches!(transport.as_str(), "uds" | "mtls" | "tcp") {
                    return Err(ProxyError::Config(format!(
                        "egress.mitm.cert_agent.transport unsupported value '{transport}' (expected uds|mtls|tcp)"
                    )));
                }
                if transport == "mtls"
                    && (ca_cfg.ca_cert_path.is_none()
                        || ca_cfg.client_cert_path.is_none()
                        || ca_cfg.client_key_path.is_none())
                {
                    return Err(ProxyError::Config(
                        "egress.mitm.cert_agent transport = \"mtls\" requires ca_cert_path, client_cert_path, and client_key_path".into(),
                    ));
                }
            }
            other => {
                return Err(ProxyError::Config(format!(
                    "egress.mitm.cert_agent.mode unsupported value '{other}' (expected in_process|remote)"
                )));
            }
        }
        if !matches!(
            ca_cfg.on_error.trim().to_ascii_lowercase().as_str(),
            "fail_closed" | "passthrough"
        ) {
            return Err(ProxyError::Config(format!(
                "egress.mitm.cert_agent.on_error unsupported value '{}' (expected fail_closed|passthrough)",
                ca_cfg.on_error
            )));
        }
        if cfg.egress.mitm.handshake_timeout_secs == 0 {
            return Err(ProxyError::Config(
                "egress.mitm.handshake_timeout_secs must be >= 1".into(),
            ));
        }
    }

    for (lname, l) in &cfg.egress.listeners {
        l.addr.parse::<SocketAddr>().map_err(|e| {
            ProxyError::Config(format!(
                "egress listener '{lname}' invalid addr '{}': {e}",
                l.addr
            ))
        })?;
        if !matches!(l.protocol.as_str(), "http_connect") {
            return Err(ProxyError::Config(format!(
                "egress listener '{lname}' unsupported protocol '{}'",
                l.protocol
            )));
        }
    }

    for (rname, rcfg) in &cfg.egress.dns {
        if rcfg.servers.is_empty() {
            return Err(ProxyError::Config(format!(
                "egress dns resolver '{rname}' requires at least one DNS server in `servers`"
            )));
        }
        if rcfg.timeout_ms == 0 {
            return Err(ProxyError::Config(format!(
                "egress dns resolver '{rname}' timeout_ms must be >= 1"
            )));
        }
        validate_dns_strategy(&format!("egress dns resolver '{rname}'"), &rcfg.strategy)?;
        for srv in &rcfg.servers {
            let trimmed = srv.trim();
            let valid = trimmed.parse::<SocketAddr>().is_ok()
                || trimmed
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<std::net::IpAddr>()
                    .is_ok();
            if !valid {
                return Err(ProxyError::Config(format!(
                    "egress dns resolver '{rname}' invalid DNS server '{srv}' (expected ip or ip:port)"
                )));
            }
        }
    }

    for (ename, esc) in &cfg.egress.escapers {
        match esc {
            EgressEscaperConfig::Direct {
                bind_ip,
                interface,
                resolver,
                ..
            } => {
                if let Some(ip) = bind_ip {
                    ip.parse::<std::net::IpAddr>().map_err(|e| {
                        ProxyError::Config(format!(
                            "egress escaper '{ename}' invalid bind_ip '{ip}': {e}"
                        ))
                    })?;
                }
                if let Some(iface) = interface {
                    if iface.trim().is_empty() {
                        return Err(ProxyError::Config(format!(
                            "egress escaper '{ename}' interface cannot be empty"
                        )));
                    }
                }
                if let Some(rname) = resolver {
                    if !cfg.egress.dns.contains_key(rname) {
                        return Err(ProxyError::Config(format!(
                            "egress escaper '{ename}' references unknown egress dns resolver '{rname}'"
                        )));
                    }
                }
            }
            EgressEscaperConfig::Interface {
                name,
                bind_ip,
                resolver,
                ..
            } => {
                if name.trim().is_empty() {
                    return Err(ProxyError::Config(format!(
                        "egress escaper '{ename}' interface name cannot be empty"
                    )));
                }
                if let Some(ip) = bind_ip {
                    ip.parse::<std::net::IpAddr>().map_err(|e| {
                        ProxyError::Config(format!(
                            "egress escaper '{ename}' invalid bind_ip '{ip}': {e}"
                        ))
                    })?;
                }
                if let Some(rname) = resolver {
                    if !cfg.egress.dns.contains_key(rname) {
                        return Err(ProxyError::Config(format!(
                            "egress escaper '{ename}' references unknown egress dns resolver '{rname}'"
                        )));
                    }
                }
            }
            EgressEscaperConfig::ProxyChain { proxy_addr, .. } => {
                if !proxy_addr.contains(':') {
                    return Err(ProxyError::Config(format!(
                        "egress escaper '{ename}' proxy_addr must be host:port"
                    )));
                }
            }
            EgressEscaperConfig::Deny { .. } => {}
        }
    }

    for (pname, pol) in &cfg.egress.policies {
        let target_listeners = pol.target_listeners(&cfg.egress.listeners);
        if target_listeners.is_empty() {
            return Err(ProxyError::Config(format!(
                "egress policy '{pname}' matches no egress listeners"
            )));
        }
        for tl in &target_listeners {
            if !cfg.egress.listeners.contains_key(tl) {
                return Err(ProxyError::Config(format!(
                    "egress policy '{pname}' references unknown egress listener '{tl}'"
                )));
            }
        }
        if !cfg.egress.escapers.contains_key(&pol.escaper) {
            return Err(ProxyError::Config(format!(
                "egress policy '{pname}' references unknown egress escaper '{}'",
                pol.escaper
            )));
        }
        for pl in &pol.plugins {
            if !cfg.plugins.contains_key(pl) {
                return Err(ProxyError::Config(format!(
                    "egress policy '{pname}' references unknown plugin '{pl}'"
                )));
            }
        }
        if let Some(cond) = &pol.condition {
            Condition::compile(cond).map_err(|e| {
                ProxyError::Config(format!("egress policy '{pname}' invalid condition: {e}"))
            })?;
        }
        for mirror in pol.all_mirrors() {
            let Some(ep) = mirror.endpoint.as_deref().filter(|s| !s.trim().is_empty()) else {
                return Err(ProxyError::Config(format!(
                    "egress policy '{pname}' mirror requires 'endpoint = \"host:port\"'"
                )));
            };
            if !ep.contains(':') {
                return Err(ProxyError::Config(format!(
                    "egress policy '{pname}' mirror endpoint '{ep}' must be host:port"
                )));
            }
            if !(0.0..=1.0).contains(&mirror.sample_rate) {
                return Err(ProxyError::Config(format!(
                    "egress policy '{pname}' mirror sample_rate must be in [0.0, 1.0]"
                )));
            }
            if let Some(mcond) = &mirror.condition {
                Condition::compile(mcond).map_err(|e| {
                    ProxyError::Config(format!(
                        "egress policy '{pname}' mirror invalid condition: {e}"
                    ))
                })?;
            }
        }
    }

    Ok(())
}

fn validate_plugin(name: &str, plugin: &PluginConfig) -> Result<(), ProxyError> {
    let cond_opt = match plugin {
        PluginConfig::IpAcl {
            condition,
            allow,
            deny,
            ..
        } => {
            for cidr in allow.iter().chain(deny.iter()) {
                parse_cidr_or_ip(cidr).map_err(|e| {
                    ProxyError::Config(format!("plugin '{name}' invalid CIDR '{cidr}': {e}"))
                })?;
            }
            condition
        }
        PluginConfig::RateLimit {
            condition,
            algorithm,
            rps,
            ..
        } => {
            if !matches!(algorithm.as_str(), "token_bucket" | "gcra" | "sliding_window") {
                return Err(ProxyError::Config(format!(
                    "plugin '{name}' unsupported rate_limit algorithm '{algorithm}'"
                )));
            }
            if *rps < 0.0 {
                return Err(ProxyError::Config(format!(
                    "plugin '{name}' rps cannot be negative"
                )));
            }
            condition
        }
        PluginConfig::Headers { condition, .. } => condition,
        PluginConfig::Rewrite {
            condition, regex, ..
        } => {
            if let Some(pat) = regex {
                Regex::new(pat).map_err(|e| {
                    ProxyError::Config(format!("plugin '{name}' invalid regex '{pat}': {e}"))
                })?;
            }
            condition
        }
        PluginConfig::Redirect {
            condition, status, ..
        } => {
            if !(300..=399).contains(status) {
                return Err(ProxyError::Config(format!(
                    "plugin '{name}' redirect status must be 3xx"
                )));
            }
            condition
        }
        PluginConfig::Auth {
            condition,
            mode,
            jwt_secret,
            ..
        } => {
            match mode.as_str() {
                "basic" | "bearer" => {}
                "jwt_hs256" => {
                    if jwt_secret.is_none() {
                        return Err(ProxyError::Config(format!(
                            "plugin '{name}' jwt_hs256 mode requires jwt_secret"
                        )));
                    }
                }
                other => {
                    return Err(ProxyError::Config(format!(
                        "plugin '{name}' unsupported auth mode '{other}'"
                    )));
                }
            }
            condition
        }
        PluginConfig::Tag { condition, .. } => condition,
        PluginConfig::AuditLog { condition, .. } => condition,
        PluginConfig::Waf {
            condition, mode, ..
        } => {
            if !matches!(mode.as_str(), "block" | "log_only" | "challenge") {
                return Err(ProxyError::Config(format!(
                    "plugin '{name}' unsupported waf mode '{mode}'"
                )));
            }
            condition
        }
        PluginConfig::Honeypot {
            condition,
            trap_paths,
            status_code,
            ..
        } => {
            if trap_paths.is_empty() {
                return Err(ProxyError::Config(format!(
                    "plugin '{name}' honeypot trap_paths cannot be empty"
                )));
            }
            if !(100..=599).contains(status_code) {
                return Err(ProxyError::Config(format!(
                    "plugin '{name}' honeypot invalid status_code {status_code}"
                )));
            }
            condition
        }
        PluginConfig::Dlp {
            condition,
            mode,
            detectors,
            custom_patterns,
            ..
        } => {
            validate_dlp_params(&format!("plugin '{name}'"), mode, detectors, custom_patterns)?;
            condition
        }
        PluginConfig::LlmQuota {
            condition,
            rpm,
            tpm,
            ..
        } => {
            if *rpm == 0 && *tpm == 0 {
                return Err(ProxyError::Config(format!(
                    "plugin '{name}' llm_quota must set at least one of rpm > 0 or tpm > 0"
                )));
            }
            condition
        }
        PluginConfig::Compress {
            condition,
            algorithms,
            ..
        } => {
            if algorithms.is_empty() {
                return Err(ProxyError::Config(format!(
                    "plugin '{name}' compress algorithms cannot be empty"
                )));
            }
            for algo in algorithms {
                if !matches!(
                    algo.trim().to_ascii_lowercase().as_str(),
                    "gzip" | "br" | "brotli" | "zstd"
                ) {
                    return Err(ProxyError::Config(format!(
                        "plugin '{name}' unsupported compression algorithm '{algo}'; expected 'zstd' | 'br' | 'gzip'"
                    )));
                }
            }
            condition
        }
        PluginConfig::Fingerprint {
            condition, mode, ..
        } => {
            if !matches!(
                mode.trim().to_ascii_lowercase().as_str(),
                "block" | "audit_only"
            ) {
                return Err(ProxyError::Config(format!(
                    "plugin '{name}' invalid fingerprint mode '{mode}'; expected 'block' | 'audit_only'"
                )));
            }
            condition
        }
    };

    if let Some(cond) = cond_opt {
        Condition::compile(cond)
            .map_err(|e| ProxyError::Config(format!("plugin '{name}' invalid condition: {e}")))?;
    }
    Ok(())
}

fn validate_dns_strategy(owner: &str, raw: &str) -> Result<(), ProxyError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "prefer_ipv4" | "prefer_ipv6" | "dualstack" | "ipv4_only" | "ipv6_only" => Ok(()),
        other => Err(ProxyError::Config(format!(
            "{owner} unsupported DNS strategy '{other}' (expected prefer_ipv4|prefer_ipv6|dualstack|ipv4_only|ipv6_only)"
        ))),
    }
}

fn validate_upstream(name: &str, upstream: &UpstreamConfig) -> Result<(), ProxyError> {
    match upstream {
        UpstreamConfig::UpstreamPool(pool) => {
            if !matches!(
                pool.lb.as_str(),
                "swrr" | "wlc" | "consistent_hash" | "priority_failover"
            ) {
                return Err(ProxyError::Config(format!(
                    "upstream '{name}' unsupported lb '{}'",
                    pool.lb
                )));
            }
            if !matches!(
                pool.scheme.trim().to_ascii_lowercase().as_str(),
                "http" | "https"
            ) {
                return Err(ProxyError::Config(format!(
                    "upstream '{name}' unsupported scheme '{}'; expected 'http' | 'https'",
                    pool.scheme
                )));
            }
            if pool.tls_client_cert_path.is_some() != pool.tls_client_key_path.is_some() {
                return Err(ProxyError::Config(format!(
                    "upstream '{name}' outbound mTLS requires both tls_client_cert_path and tls_client_key_path"
                )));
            }
            if pool.targets.is_empty() && pool.subclusters.is_empty() {
                return Err(ProxyError::Config(format!(
                    "upstream '{name}' must specify either targets or subclusters"
                )));
            }
            for sc in pool.gslb.keys() {
                if sc != "BLACKHOLE" && !pool.subclusters.contains_key(sc) {
                    return Err(ProxyError::Config(format!(
                        "upstream '{name}' gslb references unknown subcluster '{sc}'"
                    )));
                }
            }
            for fo in &pool.failover_order {
                if !pool.subclusters.contains_key(fo) {
                    return Err(ProxyError::Config(format!(
                        "upstream '{name}' failover_order references unknown subcluster '{fo}'"
                    )));
                }
            }
            if !(0.0..=1.0).contains(&pool.retry.budget_ratio) {
                return Err(ProxyError::Config(format!(
                    "upstream '{name}' retry.budget_ratio must be in [0.0, 1.0]"
                )));
            }
            Ok(())
        }
        UpstreamConfig::StaticFs(fs) => {
            if fs.root.is_empty() {
                return Err(ProxyError::Config(format!(
                    "upstream '{name}' static_fs.root cannot be empty"
                )));
            }
            Ok(())
        }
        UpstreamConfig::DirectResponse(_) => Ok(()),
    }
}

pub fn parse_cidr_or_ip(s: &str) -> Result<IpNet, String> {
    if let Ok(net) = IpNet::from_str(s) {
        return Ok(net);
    }
    if let Ok(ip) = std::net::IpAddr::from_str(s) {
        return Ok(IpNet::from(ip));
    }
    Err(format!("not a valid IP or CIDR: {s}"))
}

fn validate_admin_role(role: &str) -> Result<(), ProxyError> {
    if matches!(
        role.trim().to_ascii_lowercase().as_str(),
        "admin" | "ops" | "sec" | "auditor"
    ) {
        Ok(())
    } else {
        Err(ProxyError::Config(format!(
            "invalid admin role '{role}'; expected 'admin' | 'ops' | 'sec' | 'auditor'"
        )))
    }
}

fn validate_dlp_params(
    scope: &str,
    mode: &str,
    detectors: &[String],
    custom_patterns: &std::collections::BTreeMap<String, String>,
) -> Result<(), ProxyError> {
    if !matches!(
        mode.trim().to_ascii_lowercase().as_str(),
        "block" | "mask" | "audit_only"
    ) {
        return Err(ProxyError::Config(format!(
            "{scope} invalid dlp mode '{mode}'; expected 'block' | 'mask' | 'audit_only'"
        )));
    }
    for det in detectors {
        if !matches!(
            det.trim().to_ascii_lowercase().as_str(),
            "api_key"
                | "cloud_credential"
                | "private_key"
                | "credit_card"
                | "cn_id"
                | "email"
                | "phone_cn"
                | "ssn_us"
                | "prompt_injection"
        ) {
            return Err(ProxyError::Config(format!(
                "{scope} unknown dlp detector '{det}'"
            )));
        }
    }
    for (rname, pat) in custom_patterns {
        Regex::new(pat).map_err(|e| {
            ProxyError::Config(format!(
                "{scope} invalid dlp custom_pattern '{rname}' regex '{pat}': {e}"
            ))
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_config_passes() {
        let raw = r#"
[listeners.http]
addr = "127.0.0.1:8080"

[escapers.api]
type = "upstream_pool"
lb = "swrr"
[escapers.api.gslb]
bj = 90
BLACKHOLE = 10
[escapers.api.subclusters.bj]
targets = [{ addr = "127.0.0.1:9000", weight = 10 }]

[routes.main]
listener = "http"
hosts = ["example.com"]
path_prefix = "/v1/"
condition = 'req.method in ["GET", "POST"]'
escaper = "api"
"#;
        let cfg: FerryConfig = toml::from_str(raw).unwrap();
        validate_config(&cfg).unwrap();
    }

    #[test]
    fn test_unknown_plugin_fails_validation() {
        let raw = r#"
[listeners.http]
addr = "127.0.0.1:8080"
[escapers.api]
type = "direct_response"
status = 200
body = "ok"
[routes.main]
listener = "http"
plugins = ["missing_plugin"]
escaper = "api"
"#;
        let cfg: FerryConfig = toml::from_str(raw).unwrap();
        assert!(validate_config(&cfg).is_err());
    }

    #[test]
    fn test_egress_selective_mitm_and_wildcard_listener_validation() {
        let valid_mitm = r#"
[tls]
auto_mode = "local_ca"

[plugins.prompt_dlp]
category = "dlp"
mode = "mask"
detectors = ["api_key", "cloud_credential", "private_key"]

[egress.mitm]
enabled = true
mitm_domains = ["api.openai.com", "api.anthropic.com"]

[egress.listeners.proxy_3128]
addr = "127.0.0.1:3128"

[egress.escapers.direct]
type = "direct"

[egress.policies.ai_guard]
listener = "*"
allow_domains = ["*"]
plugins = ["prompt_dlp"]
escaper = "direct"
"#;
        let cfg: FerryConfig = toml::from_str(valid_mitm).unwrap();
        validate_config(&cfg).unwrap();

        let bad_mitm_no_ca = valid_mitm.replace("auto_mode = \"local_ca\"", "auto_mode = \"off\"");
        let bad_cfg: FerryConfig = toml::from_str(&bad_mitm_no_ca).unwrap();
        assert!(validate_config(&bad_cfg).is_err());
    }

    #[test]
    fn test_admin_rbac_validation() {
        let missing_creds = r#"
[admin]
require_auth = true
[listeners.http]
addr = "127.0.0.1:8080"
"#;
        let cfg_empty: FerryConfig = toml::from_str(missing_creds).unwrap();
        assert!(validate_config(&cfg_empty).is_err());

        let invalid_role = r#"
[admin]
require_auth = true
[admin.tokens]
"tok-1" = "root"
[listeners.http]
addr = "127.0.0.1:8080"
"#;
        let cfg_bad_role: FerryConfig = toml::from_str(invalid_role).unwrap();
        assert!(validate_config(&cfg_bad_role).is_err());

        let valid_rbac = r#"
[admin]
require_auth = true
[admin.tokens]
"tok-admin" = "admin"
"tok-ops" = "ops"
"tok-sec" = "sec"
"tok-audit" = "auditor"
[listeners.http]
addr = "127.0.0.1:8080"
"#;
        let cfg_ok: FerryConfig = toml::from_str(valid_rbac).unwrap();
        validate_config(&cfg_ok).unwrap();
    }

    #[test]
    fn test_fcgen_and_keyless_config_validation() {
        // 1. Remote fcgen over UDS works even with auto_mode = "off"
        let valid_remote_fcgen = r#"
[tls]
auto_mode = "off"

[egress.mitm]
enabled = true
mitm_domains = ["api.openai.com"]

[egress.mitm.cert_agent]
mode = "remote"
transport = "uds"
endpoints = ["unix:///run/ferry/fcgen.sock"]

[egress.listeners.proxy_3128]
addr = "127.0.0.1:3128"

[egress.escapers.direct]
type = "direct"
"#;
        let cfg: FerryConfig = toml::from_str(valid_remote_fcgen).unwrap();
        validate_config(&cfg).unwrap();

        // 2. Remote fcgen with transport = "mtls" missing certs must fail
        let bad_mtls_fcgen = valid_remote_fcgen.replace("transport = \"uds\"", "transport = \"mtls\"");
        let bad_cfg: FerryConfig = toml::from_str(&bad_mtls_fcgen).unwrap();
        assert!(validate_config(&bad_cfg).is_err());

        // 3. Keyless certificate without [ingress.keyless] must fail
        let bad_keyless_missing = r#"
[listeners.https]
addr = "127.0.0.1:8443"
tls = true

[certificates.bank]
domains = ["api.bank.local"]
cert_path = "/etc/ferry/bank.crt"
keyless = true
"#;
        let cfg_missing: FerryConfig = toml::from_str(bad_keyless_missing).unwrap();
        assert!(validate_config(&cfg_missing).is_err());

        // 4. Keyless certificate with non-empty key_path must fail (zero private key on edge)
        let bad_keyless_with_key = r#"
[ingress.listeners.https]
addr = "127.0.0.1:8443"
tls = true

[ingress.keyless]
endpoints = ["127.0.0.1:9445"]

[ingress.certificates.bank]
domains = ["api.bank.local"]
cert_path = "/etc/ferry/bank.crt"
key_path = "/etc/ferry/bank.key"
keyless = true
"#;
        let mut cfg_key: FerryConfig = toml::from_str(bad_keyless_with_key).unwrap();
        cfg_key.normalize();
        assert!(validate_config(&cfg_key).is_err());

        // 5. Valid Keyless configuration passes
        let valid_keyless = bad_keyless_with_key.replace("key_path = \"/etc/ferry/bank.key\"\n", "");
        let mut cfg_ok: FerryConfig = toml::from_str(&valid_keyless).unwrap();
        cfg_ok.normalize();
        validate_config(&cfg_ok).unwrap();

        // 6. Named [egress.dns.resolver] + [egress.escapers.interface] name = "eth0"
        let valid_resolver = r#"
[egress.listeners.proxy_3128]
addr = "127.0.0.1:3128"

[egress.dns.resolver]
servers = ["1.1.1.1:53", "8.8.8.8"]
timeout_ms = 1500

[egress.escapers.interface]
name = "eth0"
resolver = "resolver"
"#;
        let cfg_res: FerryConfig = toml::from_str(valid_resolver).unwrap();
        validate_config(&cfg_res).unwrap();

        let bad_resolver_ref = valid_resolver.replace("resolver = \"resolver\"", "resolver = \"missing_dns\"");
        let cfg_bad_ref: FerryConfig = toml::from_str(&bad_resolver_ref).unwrap();
        assert!(validate_config(&cfg_bad_ref).is_err());

        // 7. Named [ingress.dns.resolver] referenced by [ingress.upstreams.*]
        let valid_ingress_dns = r#"
[ingress.listeners.http]
addr = "127.0.0.1:8080"

[ingress.dns.resolver]
servers = ["10.0.0.53:53", "1.1.1.1"]
timeout_ms = 1000

[ingress.upstreams.api_pool]
type = "upstream_pool"
resolver = "resolver"
targets = [{ addr = "api.internal:8080" }]

[ingress.routes.r1]
listener = "http"
upstream = "api_pool"
"#;
        let mut cfg_ing_dns: FerryConfig = toml::from_str(valid_ingress_dns).unwrap();
        cfg_ing_dns.normalize();
        validate_config(&cfg_ing_dns).unwrap();

        let bad_ing_dns = valid_ingress_dns.replace("resolver = \"resolver\"", "resolver = \"unknown_dns\"");
        let mut cfg_bad_ing: FerryConfig = toml::from_str(&bad_ing_dns).unwrap();
        cfg_bad_ing.normalize();
        assert!(validate_config(&cfg_bad_ing).is_err());
    }
}
