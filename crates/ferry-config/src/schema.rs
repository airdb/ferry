use ferry_core::BufferingMode;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FerryConfig {
    #[serde(default)]
    pub basic: BasicConfig,
    /// Admin Control Plane (`:9090`) authentication & role-based access control (`admin` | `ops` | `sec` | `auditor`)
    #[serde(default)]
    pub admin: AdminAuthConfig,
    /// Long-lived connection governance (`ferry-conn` · 50,000 single-node baseline)
    #[serde(default)]
    pub connections: ConnectionsConfig,
    /// Multi-layer passive traffic & device fingerprinting (`ferry-fingerprint`: JA3 / JA4 / JA4H / Spoof Detection)
    #[serde(default)]
    pub fingerprint: FingerprintConfig,
    /// Built-in Zero-Config TLS & Local Root CA settings (`ferry-transport::keygen`)
    #[serde(default)]
    pub tls: TlsAutoConfig,
    /// GeoIP / Country / Macro-region mapping for multinational routing (by country / region)
    #[serde(default)]
    pub geo: GeoConfig,
    /// Dedicated compliance audit & egress departure accounting (`ferry-audit`)
    #[serde(default)]
    pub audit: AuditConfig,
    /// Unified FlightRecorder, Live Tap & X-Ray Trace security (`ferry-trace`)
    #[serde(default)]
    pub trace: TraceConfig,
    /// L4 TCP / UDP transparent stream proxies (`ferry-transport::l4`)
    #[serde(default)]
    pub streams: BTreeMap<String, StreamProxyConfig>,
    /// Explicit Ingress section (optional; merged into top-level fields by `normalize()`)
    #[serde(default)]
    pub ingress: Option<IngressSection>,
    /// Explicit Egress section (HTTP CONNECT / outbound ACL / anti-SSRF / ferry-escaper)
    #[serde(default)]
    pub egress: EgressSection,
    #[serde(default)]
    pub listeners: BTreeMap<String, ListenerConfig>,
    #[serde(default)]
    pub tenants: BTreeMap<String, TenantConfig>,
    #[serde(default)]
    pub routes: BTreeMap<String, RouteConfig>,
    /// Ingress upstreams (accepts legacy `escapers` alias for backwards compatibility)
    #[serde(default, alias = "escapers")]
    pub upstreams: BTreeMap<String, UpstreamConfig>,
    #[serde(default)]
    pub plugins: BTreeMap<String, PluginConfig>,
    #[serde(default)]
    pub storages: BTreeMap<String, CacheStorageConfig>,
    #[serde(default)]
    pub certificates: BTreeMap<String, CertificateConfig>,
    /// Ingress Keyless SSL remote signing cluster (`bin/ferry-keyless` · RFC 22)
    #[serde(default)]
    pub keyless: Option<IngressKeylessConfig>,
    /// Named Ingress upstream DNS resolvers (`[ingress.dns.<name>]`, e.g. `[ingress.dns.resolver]`)
    #[serde(default)]
    pub ingress_dns: BTreeMap<String, EgressResolverConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AdminAuthConfig {
    /// Enforce authentication & RBAC on Admin `:9090` (`GET /ping` and `/favicon.*` always stay open for healthchecks)
    #[serde(default)]
    pub require_auth: bool,
    /// Allow unauthenticated Prometheus scraping of `GET /metrics` even when `require_auth = true`
    #[serde(default)]
    pub public_metrics: bool,
    /// Map of `<token_or_env://VAR_or_file://PATH> -> <role>` (`"admin" | "ops" | "sec" | "auditor"`)
    #[serde(default)]
    pub tokens: BTreeMap<String, String>,
    /// Map of `<username> -> { password = "<secret_or_env://VAR>", role = "<role>" }` for HTTP Basic Auth
    #[serde(default)]
    pub users: BTreeMap<String, AdminUserConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminUserConfig {
    pub password: String,
    pub role: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsAutoConfig {
    /// `"local_ca"` (default: built-in Local Root CA + leaf issuer) | `"self_signed"` | `"off"`
    #[serde(default = "default_tls_auto_mode")]
    pub auto_mode: String,
    /// Optional directory to persist `ferry-local-ca.crt` & `ferry-local-ca.key` across restarts
    #[serde(default)]
    pub storage_dir: Option<String>,
    /// Dynamically sign leaf certificates on-demand for unseen valid SNI hostnames (bounded to 256 cached entries)
    #[serde(default = "default_true")]
    pub on_demand_sni: bool,
    /// Additional SAN hostnames or IPs included on the pre-issued default leaf certificate
    #[serde(default)]
    pub extra_sans: Vec<String>,
}

fn default_tls_auto_mode() -> String {
    "local_ca".into()
}

impl Default for TlsAutoConfig {
    fn default() -> Self {
        Self {
            auto_mode: default_tls_auto_mode(),
            storage_dir: None,
            on_demand_sni: true,
            extra_sans: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FingerprintConfig {
    /// Enable passive TLS (`JA3` / `JA4`) & HTTP (`JA4H`) fingerprinting and cross-layer spoof detection
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Strip untrusted `X-Ferry-Fp-*` headers and inject gateway-verified `X-Ferry-Fp-*` upstream headers
    #[serde(default = "default_true")]
    pub inject_upstream_headers: bool,
    /// Passively extract `JA3` / `JA4` from cleartext `ClientHello` at the start of Egress `HTTPS CONNECT` tunnels (zero MITM decryption)
    #[serde(default = "default_true")]
    pub egress_connect_sniff: bool,
    /// Custom `JA4 -> client_family` dictionary overrides (e.g. verified internal SDKs or known C2 beacons)
    #[serde(default)]
    pub known_ja4: BTreeMap<String, String>,
}

impl Default for FingerprintConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            inject_upstream_headers: true,
            egress_connect_sniff: true,
            known_ja4: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionsConfig {
    /// Node-wide max concurrent connections (default `50_000`, fits standard `ulimit -n 65535`; `0` = unlimited)
    #[serde(default = "default_50000_u64")]
    pub max_global_conns: u64,
    /// Soft watermark ratio (`0.1`..=`1.0`, default `0.85`): halves idle timeout when crossed
    #[serde(default = "default_soft_watermark")]
    pub soft_watermark_ratio: f64,
    /// Per-client-IP concurrent connection cap (`0` = unlimited, default `512`)
    #[serde(default = "default_512_u64")]
    pub max_conns_per_ip: u64,
    #[serde(default = "default_true")]
    pub tcp_nodelay: bool,
    #[serde(default = "default_60")]
    pub tcp_keepalive_idle_secs: u64,
    #[serde(default = "default_15")]
    pub tcp_keepalive_interval_secs: u64,
    #[serde(default = "default_3_u32")]
    pub tcp_keepalive_retries: u32,
    /// Per-direction relay buffer size in bytes (default `4096` = 4KB; 8KB total per tunnel)
    #[serde(default = "default_4096")]
    pub relay_buffer_size_bytes: usize,
    /// Application-level bidirectional idle timeout for long-lived connections (`0` = unlimited, default `300s`)
    #[serde(default = "default_300")]
    pub idle_timeout_secs: u64,
    /// Maximum connection lifetime in seconds (`0` = unlimited)
    #[serde(default)]
    pub max_lifetime_secs: u64,
    /// Return HTTP `503` on `/ping` while node is in `Draining` state for graceful SLB/K8s detachment
    #[serde(default = "default_true")]
    pub drain_healthcheck_503: bool,
    /// Automatically terminate existing long-lived connections when SecurityPosture enters `lockdown`
    #[serde(default)]
    pub kill_on_lockdown: bool,
}

impl Default for ConnectionsConfig {
    fn default() -> Self {
        Self {
            max_global_conns: default_50000_u64(),
            soft_watermark_ratio: default_soft_watermark(),
            max_conns_per_ip: default_512_u64(),
            tcp_nodelay: true,
            tcp_keepalive_idle_secs: 60,
            tcp_keepalive_interval_secs: 15,
            tcp_keepalive_retries: 3,
            relay_buffer_size_bytes: 4096,
            idle_timeout_secs: 300,
            max_lifetime_secs: 0,
            drain_healthcheck_503: true,
            kill_on_lockdown: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheStorageConfig {
    #[serde(default = "default_64")]
    pub memory_max_mb: usize,
    #[serde(default = "default_4096")]
    pub max_object_kb: usize,
    #[serde(default)]
    pub disk_dir: Option<String>,
    #[serde(default = "default_60")]
    pub default_ttl_secs: u64,
    #[serde(default = "default_30")]
    pub stale_while_revalidate_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteCacheConfig {
    pub storage: String,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub stale_while_revalidate_secs: Option<u64>,
    #[serde(default = "default_true")]
    pub coalesce: bool,
}

impl FerryConfig {
    /// Merge explicit `[ingress.*]` section into normalized ingress maps so both flat
    /// standalone syntax and explicit `[ingress.*]` + `[egress.*]` dual-domain syntax work identically.
    pub fn normalize(&mut self) {
        if let Some(ing) = self.ingress.take() {
            for (k, v) in ing.listeners {
                self.listeners.entry(k).or_insert(v);
            }
            for (k, v) in ing.tenants {
                self.tenants.entry(k).or_insert(v);
            }
            for (k, v) in ing.routes {
                self.routes.entry(k).or_insert(v);
            }
            for (k, v) in ing.upstreams {
                self.upstreams.entry(k).or_insert(v);
            }
            for (k, v) in ing.certificates {
                self.certificates.entry(k).or_insert(v);
            }
            if self.keyless.is_none() {
                self.keyless = ing.keyless;
            }
            for (k, v) in ing.dns {
                self.ingress_dns.entry(k).or_insert(v);
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Audit Ingress traffic as soon as it enters an Upstream pool
    #[serde(default = "default_true")]
    pub ingress_upstream_audit: bool,
    /// Count & log Egress traffic whenever it departs through ferry-escaper
    #[serde(default = "default_true")]
    pub egress_departure_stats: bool,
    #[serde(default)]
    pub output_file: Option<String>,
    #[serde(default = "default_redact_headers")]
    pub redact_headers: Vec<String>,
    #[serde(default = "default_true")]
    pub hash_chain: bool,
    #[serde(default)]
    pub icap: Option<AuditIcapConfig>,
    /// Failure policy when external ICAP server is unreachable: "open" | "closed"
    #[serde(default = "default_fail_open")]
    pub icap_fail_mode: String,
    /// Prompt / Sensitive Data Loss Prevention (DLP) scanner linked with `ferry-audit`
    #[serde(default)]
    pub dlp: AuditDlpConfig,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            ingress_upstream_audit: true,
            egress_departure_stats: true,
            output_file: None,
            redact_headers: default_redact_headers(),
            hash_chain: true,
            icap: None,
            icap_fail_mode: default_fail_open(),
            dlp: AuditDlpConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditDlpConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Action mode: `"block"` | `"mask"` | `"audit_only"` (`audit_only` auto-escalates to `block` in Wartime/Lockdown)
    #[serde(default = "default_dlp_mode")]
    pub mode: String,
    #[serde(default = "default_true")]
    pub inspect_ingress: bool,
    #[serde(default = "default_true")]
    pub inspect_egress: bool,
    #[serde(default = "default_256kb")]
    pub max_scan_bytes: usize,
    #[serde(default = "default_dlp_detectors")]
    pub detectors: Vec<String>,
    #[serde(default)]
    pub custom_patterns: BTreeMap<String, String>,
}

impl Default for AuditDlpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: default_dlp_mode(),
            inspect_ingress: true,
            inspect_egress: true,
            max_scan_bytes: default_256kb(),
            detectors: default_dlp_detectors(),
            custom_patterns: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceConfig {
    #[serde(default = "default_trace_max_entries")]
    pub max_entries: usize,
    #[serde(default = "default_trace_slow_ms")]
    pub slow_threshold_ms: f64,
    #[serde(default = "default_trace_max_hops")]
    pub max_hops: u32,
    #[serde(default = "default_trace_trusted_cidrs")]
    pub trusted_cidrs: Vec<String>,
    /// Optional HMAC-SHA256 secret (supports `env://` / `file://`) for public `X-Ferry-Trace: ts=...,sig=...`
    #[serde(default)]
    pub hmac_secret: Option<String>,
}

impl Default for TraceConfig {
    fn default() -> Self {
        Self {
            max_entries: default_trace_max_entries(),
            slow_threshold_ms: default_trace_slow_ms(),
            max_hops: default_trace_max_hops(),
            trusted_cidrs: default_trace_trusted_cidrs(),
            hmac_secret: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StreamProxyConfig {
    /// `"tcp"` | `"udp"`
    #[serde(default = "default_tcp_proto")]
    pub protocol: String,
    /// Local listen `ip:port`
    pub listen: String,
    /// Optional reference to an `[upstreams.<name>]` (`type = "upstream_pool"`)
    #[serde(default)]
    pub upstream: Option<String>,
    /// Inline L4 backend targets (`[{ addr = "10.0.0.10:5432", weight = 10 }]`)
    #[serde(default)]
    pub targets: Vec<TargetConfig>,
    /// Prepend HAProxy `PROXY TCP4/TCP6 ...` v1 header on outbound TCP connections
    #[serde(default)]
    pub proxy_protocol_v1: bool,
    #[serde(default)]
    pub allow_cidrs: Vec<String>,
    #[serde(default)]
    pub deny_cidrs: Vec<String>,
    #[serde(default = "default_3")]
    pub connect_timeout_secs: u64,
    #[serde(default = "default_60")]
    pub idle_timeout_secs: u64,
    #[serde(default)]
    pub max_conns: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditIcapConfig {
    pub addr: String,
    pub service_uri: String,
    #[serde(default = "default_4096")]
    pub preview_bytes: usize,
    #[serde(default = "default_2000")]
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GeoConfig {
    /// Optional trusted edge header carrying ISO-3166 alpha-2 country code (e.g. "cf-ipcountry", "x-geo-country")
    #[serde(default)]
    pub trusted_country_header: Option<String>,
    /// Static CIDR -> Country/Region/ASN rules loaded into O(32/128) CidrMatcher
    #[serde(default)]
    pub cidrs: Vec<GeoCidrConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoCidrConfig {
    pub cidr: String,
    pub country: String,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub asn: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IngressSection {
    #[serde(default)]
    pub listeners: BTreeMap<String, ListenerConfig>,
    #[serde(default)]
    pub tenants: BTreeMap<String, TenantConfig>,
    #[serde(default)]
    pub routes: BTreeMap<String, RouteConfig>,
    #[serde(default, alias = "escapers")]
    pub upstreams: BTreeMap<String, UpstreamConfig>,
    #[serde(default)]
    pub certificates: BTreeMap<String, CertificateConfig>,
    #[serde(default)]
    pub keyless: Option<IngressKeylessConfig>,
    /// Named Ingress upstream DNS resolvers (`[ingress.dns.<name>]`, e.g. `[ingress.dns.resolver]`)
    #[serde(default, alias = "resolver", alias = "resolvers")]
    pub dns: BTreeMap<String, EgressResolverConfig>,
}

/// Ingress Keyless SSL remote signing cluster configuration (`[ingress.keyless]` · RFC 22).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngressKeylessConfig {
    /// Remote `ferry-keyless` endpoints (e.g. `["127.0.0.1:9445"]` or `["unix:///run/ferry/keyless.sock"]`)
    #[serde(default)]
    pub endpoints: Vec<String>,
    /// Optional mTLS client certificate PEM path for authenticating this edge node to `ferry-keyless`
    #[serde(default)]
    pub client_cert_path: Option<String>,
    /// Optional mTLS client private key PEM path
    #[serde(default)]
    pub client_key_path: Option<String>,
    /// Optional CA PEM path to verify `ferry-keyless` server certificate
    #[serde(default)]
    pub ca_cert_path: Option<String>,
    /// Per-signature remote timeout in milliseconds (default `300`)
    #[serde(default = "default_keyless_timeout_ms")]
    pub timeout_ms: u64,
    /// Maximum concurrent blocking Keyless handshakes allowed on this edge node (default `512`)
    #[serde(default = "default_keyless_max_handshakes")]
    pub max_concurrent_handshakes: usize,
}

impl Default for IngressKeylessConfig {
    fn default() -> Self {
        Self {
            endpoints: Vec::new(),
            client_cert_path: None,
            client_key_path: None,
            ca_cert_path: None,
            timeout_ms: default_keyless_timeout_ms(),
            max_concurrent_handshakes: default_keyless_max_handshakes(),
        }
    }
}

fn default_keyless_timeout_ms() -> u64 {
    300
}

fn default_keyless_max_handshakes() -> usize {
    512
}

pub const DEFAULT_MITM_BYPASS_DOMAINS: &[&str] = &[
    "apple.com",
    "*.apple.com",
    "icloud.com",
    "*.icloud.com",
    "mzstatic.com",
    "*.mzstatic.com",
    "cdn-apple.com",
    "*.cdn-apple.com",
    "aaplimg.com",
    "*.aaplimg.com",
    "apple-cloudkit.com",
    "*.apple-cloudkit.com",
];

fn default_mitm_bypass_domains() -> Vec<String> {
    DEFAULT_MITM_BYPASS_DOMAINS
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressMitmConfig {
    /// Master switch for domain-selective HTTPS MITM decryption & Prompt DLP (default `false` -> 100% L4 ciphertext pass-through)
    #[serde(default)]
    pub enabled: bool,
    /// Explicit domain allowlist for HTTPS decryption (e.g. `["api.openai.com", "api.anthropic.com"]`)
    #[serde(default)]
    pub mitm_domains: Vec<String>,
    /// Hard certificate-pinning bypass list evaluated BEFORE `mitm_domains`
    #[serde(default = "default_mitm_bypass_domains")]
    pub bypass_domains: Vec<String>,
    /// Always keep Apple core certificate-pinning domains protected even when custom `bypass_domains` is configured (default `true`)
    #[serde(default = "default_true")]
    pub protect_apple_services: bool,
    /// Optional custom CA PEM bundle path for verifying upstream origin certificates during MITM re-encryption
    #[serde(default)]
    pub upstream_ca_path: Option<String>,
    /// Development/test escape hatch to skip upstream origin certificate verification (default `false` — production strictly verifies!)
    #[serde(default)]
    pub upstream_insecure_skip_verify: bool,
    /// Client/upstream TLS handshake timeout in seconds for MITM tunnels (default `10`)
    #[serde(default = "default_10")]
    pub handshake_timeout_secs: u64,
    /// Fake certificate issuer / `ferry-fcgen` agent configuration (default `in_process` · RFC 21)
    #[serde(default)]
    pub cert_agent: EgressCertAgentConfig,
}

impl Default for EgressMitmConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mitm_domains: Vec::new(),
            bypass_domains: default_mitm_bypass_domains(),
            protect_apple_services: true,
            upstream_ca_path: None,
            upstream_insecure_skip_verify: false,
            handshake_timeout_secs: 10,
            cert_agent: EgressCertAgentConfig::default(),
        }
    }
}

/// Egress MITM fake certificate agent configuration (`[egress.mitm.cert_agent]` · RFC 21).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressCertAgentConfig {
    /// `"in_process"` (default: zero-config embedded issuer) | `"remote"` (standalone `bin/ferry-fcgen`)
    #[serde(default = "default_cert_agent_mode")]
    pub mode: String,
    /// `"uds"` (default) | `"mtls"` | `"tcp"`
    #[serde(default = "default_cert_agent_transport")]
    pub transport: String,
    /// Remote `ferry-fcgen` endpoints (e.g. `["unix:///run/ferry/fcgen.sock"]` or `["127.0.0.1:9443"]`)
    #[serde(default)]
    pub endpoints: Vec<String>,
    /// Optional mTLS client certificate PEM path
    #[serde(default)]
    pub client_cert_path: Option<String>,
    /// Optional mTLS client private key PEM path
    #[serde(default)]
    pub client_key_path: Option<String>,
    /// Optional CA PEM path to verify `ferry-fcgen` server certificate
    #[serde(default)]
    pub ca_cert_path: Option<String>,
    /// Remote signing request timeout in milliseconds (default `500`)
    #[serde(default = "default_cert_agent_timeout_ms")]
    pub timeout_ms: u64,
    /// Bounded leaf certificate cache capacity in proxy (default `4096`)
    #[serde(default = "default_cert_agent_cache_capacity")]
    pub cache_capacity: usize,
    /// Negative cache TTL in seconds for denied hosts (default `10`)
    #[serde(default = "default_10")]
    pub negative_cache_secs: u64,
    /// `"fail_closed"` (default: abort MITM on error) | `"passthrough"` (fallback to L4 ciphertext tunnel)
    #[serde(default = "default_cert_agent_on_error")]
    pub on_error: String,
}

impl Default for EgressCertAgentConfig {
    fn default() -> Self {
        Self {
            mode: default_cert_agent_mode(),
            transport: default_cert_agent_transport(),
            endpoints: Vec::new(),
            client_cert_path: None,
            client_key_path: None,
            ca_cert_path: None,
            timeout_ms: default_cert_agent_timeout_ms(),
            cache_capacity: default_cert_agent_cache_capacity(),
            negative_cache_secs: 10,
            on_error: default_cert_agent_on_error(),
        }
    }
}

fn default_cert_agent_mode() -> String {
    "in_process".into()
}

fn default_cert_agent_transport() -> String {
    "uds".into()
}

fn default_cert_agent_timeout_ms() -> u64 {
    500
}

fn default_cert_agent_cache_capacity() -> usize {
    4096
}

fn default_cert_agent_on_error() -> String {
    "fail_closed".into()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EgressSection {
    #[serde(default)]
    pub mitm: EgressMitmConfig,
    #[serde(default)]
    pub listeners: BTreeMap<String, EgressListenerConfig>,
    #[serde(default)]
    pub policies: BTreeMap<String, EgressPolicyConfig>,
    /// Named outbound DNS resolvers (`[egress.dns.<name>]`, e.g. `[egress.dns.resolver]`;
    /// also accepts legacy `[egress.resolver.*]` / `[egress.resolvers.*]` aliases)
    #[serde(default, alias = "resolver", alias = "resolvers")]
    pub dns: BTreeMap<String, EgressResolverConfig>,
    /// Outbound escapers (`ferry-escaper`: direct / interface / proxy_chain / deny; accepts legacy `outbounds` alias)
    #[serde(default, alias = "outbounds")]
    pub escapers: BTreeMap<String, EgressEscaperConfig>,
}

/// Named outbound DNS resolver configuration (`[egress.resolver.<name>]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressResolverConfig {
    /// Upstream DNS servers (`ip` or `ip:port`, default port `53`, e.g. `["1.1.1.1:53", "8.8.8.8:53"]`)
    #[serde(default)]
    pub servers: Vec<String>,
    /// Per-query timeout in milliseconds (default `2000`)
    #[serde(default = "default_resolver_timeout_ms")]
    pub timeout_ms: u64,
    /// Fallback / minimum cache TTL in seconds (default `60`)
    #[serde(default = "default_resolver_cache_ttl_secs")]
    pub cache_ttl_secs: u64,
    /// IP resolution strategy: `"prefer_ipv4"` (default) | `"prefer_ipv6"` | `"dualstack"` | `"ipv4_only"` | `"ipv6_only"`
    #[serde(default = "default_resolver_strategy")]
    pub strategy: String,
}

impl Default for EgressResolverConfig {
    fn default() -> Self {
        Self {
            servers: Vec::new(),
            timeout_ms: default_resolver_timeout_ms(),
            cache_ttl_secs: default_resolver_cache_ttl_secs(),
            strategy: default_resolver_strategy(),
        }
    }
}

fn default_resolver_timeout_ms() -> u64 {
    2000
}

fn default_resolver_cache_ttl_secs() -> u64 {
    60
}

fn default_resolver_strategy() -> String {
    "prefer_ipv4".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressListenerConfig {
    pub addr: String,
    /// Protocol: "http_connect" (supports both HTTPS CONNECT tunnel and plain HTTP forward proxy)
    #[serde(default = "default_egress_protocol")]
    pub protocol: String,
    /// Optional Basic Proxy-Authorization credentials (`user = "password"` or `env://...`)
    #[serde(default)]
    pub users: BTreeMap<String, String>,
    /// Optional user -> groups mapping for by-group multinational egress policies
    #[serde(default)]
    pub user_groups: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub require_auth: bool,
    #[serde(default = "default_30")]
    pub idle_timeout_secs: u64,
    #[serde(default)]
    pub max_conns: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressPolicyConfig {
    #[serde(default)]
    pub listener: String,
    #[serde(default)]
    pub listeners: Vec<String>,
    #[serde(default)]
    pub priority: i32,
    /// Optional per-policy MITM override (`Some(false)` forces L4 passthrough; `Some(true)` opts matched domains into MITM subject to `bypass_domains`)
    #[serde(default)]
    pub mitm: Option<bool>,
    /// Target domain/IP allowlist (exact, `*.domain.com`, or `*` for any IPv4/IPv6/domain; default `["*"]`)
    #[serde(default = "default_egress_allow_domains")]
    pub allow_domains: Vec<String>,
    /// Target domain/IP denylist (evaluated before allow_domains)
    #[serde(default)]
    pub deny_domains: Vec<String>,
    /// Allowed destination ports (empty = allow all ports)
    #[serde(default)]
    pub allow_ports: Vec<u16>,
    /// Anti-SSRF guard: block connections whose resolved IP is loopback/RFC1918/link-local/metadata
    #[serde(default = "default_true")]
    pub block_private_ips: bool,
    /// Multinational routing filters (ISO country codes e.g. ["CN", "SG"], macro-regions e.g. ["EU", "APAC"], users, groups)
    #[serde(default)]
    pub countries: Vec<String>,
    #[serde(default)]
    pub exclude_countries: Vec<String>,
    #[serde(default)]
    pub regions: Vec<String>,
    #[serde(default)]
    pub users: Vec<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    /// Optional Condition DSL (supports `dst.host`, `dst.port`, `geo.country`, `geo.region`, `auth.user`, `in_group(...)`)
    #[serde(default)]
    pub condition: Option<String>,
    /// Shared plugins (e.g., `ip_acl`, `rate_limit`, `audit_log`)
    #[serde(default)]
    pub plugins: Vec<String>,
    #[serde(alias = "outbound")]
    pub escaper: String,
    /// Optional single or multi-target HTTP shadow mirroring (`ferry-mirror`)
    #[serde(default)]
    pub mirror: Option<MirrorConfig>,
    #[serde(default)]
    pub mirrors: Vec<MirrorConfig>,
}

impl EgressPolicyConfig {
    pub fn target_listeners(
        &self,
        all_egress_listeners: &BTreeMap<String, EgressListenerConfig>,
    ) -> Vec<String> {
        if !self.listeners.is_empty() {
            if self.listeners.iter().any(|l| l.trim() == "*") {
                return all_egress_listeners.keys().cloned().collect();
            }
            let mut dedup = Vec::with_capacity(self.listeners.len());
            for l in &self.listeners {
                let t = l.trim();
                if !t.is_empty() && !dedup.iter().any(|x| x == t) {
                    dedup.push(t.to_string());
                }
            }
            return dedup;
        }
        let single = self.listener.trim();
        if single.is_empty() || single == "*" {
            return all_egress_listeners.keys().cloned().collect();
        }
        vec![single.to_string()]
    }

    pub fn all_mirrors(&self) -> Vec<&MirrorConfig> {
        let mut out: Vec<&MirrorConfig> = self.mirror.iter().collect();
        out.extend(self.mirrors.iter());
        out
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EgressEscaperConfig {
    Direct {
        /// Optional local source IP on the NIC to bind outbound sockets to
        #[serde(default)]
        bind_ip: Option<String>,
        /// Optional network interface name (e.g. `"eth0"`)
        #[serde(default)]
        interface: Option<String>,
        /// Optional named resolver from `[egress.dns.*]` (defaults to `[egress.dns.resolver]` if present, else system DNS)
        #[serde(default)]
        resolver: Option<String>,
        #[serde(default = "default_10")]
        connect_timeout_secs: u64,
    },
    /// Bind outbound traffic to a named network interface (`[egress.escapers.interface] name = "eth0"`).
    Interface {
        /// Network interface name (e.g. `"eth0"`, `"en0"`)
        name: String,
        /// Optional source IP on that interface
        #[serde(default)]
        bind_ip: Option<String>,
        /// Optional named resolver from `[egress.dns.*]`
        #[serde(default)]
        resolver: Option<String>,
        #[serde(default = "default_10")]
        connect_timeout_secs: u64,
    },
    ProxyChain {
        /// Parent HTTP CONNECT proxy address (`host:port`)
        proxy_addr: String,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
        #[serde(default = "default_10")]
        connect_timeout_secs: u64,
    },
    Deny {
        #[serde(default = "default_403")]
        status: u16,
        #[serde(default = "default_egress_deny_msg")]
        message: String,
    },
}

impl<'de> Deserialize<'de> for EgressEscaperConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(tag = "type", rename_all = "snake_case")]
        enum TaggedEscaper {
            Direct {
                #[serde(default)]
                bind_ip: Option<String>,
                #[serde(default)]
                interface: Option<String>,
                #[serde(default)]
                resolver: Option<String>,
                #[serde(default = "default_10")]
                connect_timeout_secs: u64,
            },
            Interface {
                name: String,
                #[serde(default)]
                bind_ip: Option<String>,
                #[serde(default)]
                resolver: Option<String>,
                #[serde(default = "default_10")]
                connect_timeout_secs: u64,
            },
            ProxyChain {
                proxy_addr: String,
                #[serde(default)]
                username: Option<String>,
                #[serde(default)]
                password: Option<String>,
                #[serde(default = "default_10")]
                connect_timeout_secs: u64,
            },
            Deny {
                #[serde(default = "default_403")]
                status: u16,
                #[serde(default = "default_egress_deny_msg")]
                message: String,
            },
        }

        #[derive(Deserialize)]
        struct InterfaceShorthand {
            name: String,
            #[serde(default)]
            bind_ip: Option<String>,
            #[serde(default)]
            resolver: Option<String>,
            #[serde(default = "default_10")]
            connect_timeout_secs: u64,
        }

        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Helper {
            Tagged(TaggedEscaper),
            InterfaceOnly(InterfaceShorthand),
        }

        match Helper::deserialize(deserializer)? {
            Helper::Tagged(TaggedEscaper::Direct {
                bind_ip,
                interface,
                resolver,
                connect_timeout_secs,
            }) => Ok(Self::Direct {
                bind_ip,
                interface,
                resolver,
                connect_timeout_secs,
            }),
            Helper::Tagged(TaggedEscaper::Interface {
                name,
                bind_ip,
                resolver,
                connect_timeout_secs,
            })
            | Helper::InterfaceOnly(InterfaceShorthand {
                name,
                bind_ip,
                resolver,
                connect_timeout_secs,
            }) => Ok(Self::Interface {
                name,
                bind_ip,
                resolver,
                connect_timeout_secs,
            }),
            Helper::Tagged(TaggedEscaper::ProxyChain {
                proxy_addr,
                username,
                password,
                connect_timeout_secs,
            }) => Ok(Self::ProxyChain {
                proxy_addr,
                username,
                password,
                connect_timeout_secs,
            }),
            Helper::Tagged(TaggedEscaper::Deny { status, message }) => {
                Ok(Self::Deny { status, message })
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BasicConfig {
    #[serde(default = "default_name")]
    pub name: String,
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default)]
    pub threads: usize,
    #[serde(default = "default_graceful_secs")]
    pub graceful_shutdown_secs: u64,
    #[serde(default)]
    pub admin_addr: Option<String>,
    #[serde(default)]
    pub timeouts: TimeoutConfig,
}

impl Default for BasicConfig {
    fn default() -> Self {
        Self {
            name: default_name(),
            mode: default_mode(),
            threads: 0,
            graceful_shutdown_secs: default_graceful_secs(),
            admin_addr: None,
            timeouts: TimeoutConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeoutConfig {
    #[serde(default = "default_10")]
    pub tls_handshake_secs: u64,
    #[serde(default = "default_15")]
    pub client_header_secs: u64,
    #[serde(default = "default_30")]
    pub client_body_secs: u64,
    #[serde(default = "default_65")]
    pub client_keepalive_secs: u64,
    #[serde(default = "default_3")]
    pub upstream_connect_secs: u64,
    #[serde(default = "default_30")]
    pub upstream_first_byte_secs: u64,
    #[serde(default = "default_60")]
    pub upstream_read_secs: u64,
}

impl Default for TimeoutConfig {
    fn default() -> Self {
        Self {
            tls_handshake_secs: 10,
            client_header_secs: 15,
            client_body_secs: 30,
            client_keepalive_secs: 65,
            upstream_connect_secs: 3,
            upstream_first_byte_secs: 30,
            upstream_read_secs: 60,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListenerConfig {
    pub addr: String,
    #[serde(default = "default_protocols")]
    pub protocols: Vec<String>,
    #[serde(default)]
    pub tls: bool,
    /// Enable zero-config Local Root CA / self-signed certificate issuance when external PEM files are absent.
    /// Defaults to `true` automatically when `[certificates]` is empty and `[tls] auto_mode != "off"`.
    #[serde(default)]
    pub auto_tls: Option<bool>,
    /// Reject TLS handshakes with unknown SNI instead of serving a default certificate (Nginx parity)
    #[serde(default = "default_true")]
    pub ssl_reject_handshake: bool,
    #[serde(default)]
    pub default_cert: Option<String>,
    /// Minimum accepted TLS version (`"1.2"` default | `"1.3"`)
    #[serde(default)]
    pub tls_min_version: Option<String>,
    /// Optional client CA PEM path for inbound mutual TLS (mTLS) verification
    #[serde(default)]
    pub client_ca_path: Option<String>,
    /// Inbound client certificate auth mode: `"none"` (default) | `"optional"` | `"require"`
    #[serde(default)]
    pub client_auth: Option<String>,
    #[serde(default)]
    pub proxy_protocol: bool,
    #[serde(default)]
    pub max_conns: Option<u64>,
    /// Collapse consecutive `'/'` in URI paths (e.g. `///ping` -> `/ping`; Nginx `merge_slashes on` parity)
    #[serde(default = "default_true")]
    pub merge_slashes: bool,
    /// Optional explicit consecutive-slash policy overriding `merge_slashes`:
    /// `"merge"` (default) | `"redirect"` (`308`) | `"reject"` (`400`) | `"preserve"`
    #[serde(default)]
    pub slash_mode: Option<String>,
}

impl ListenerConfig {
    pub fn effective_auto_tls(&self, has_static_certs: bool, global_auto_mode: &str) -> bool {
        if !self.tls || global_auto_mode.trim().eq_ignore_ascii_case("off") {
            return false;
        }
        match self.auto_tls {
            Some(explicit) => explicit,
            None => !has_static_certs,
        }
    }

    pub fn effective_slash_mode(&self) -> &'static str {
        if let Some(raw) = &self.slash_mode {
            match raw.trim().to_ascii_lowercase().as_str() {
                "redirect" => "redirect",
                "reject" => "reject",
                "preserve" => "preserve",
                _ => "merge",
            }
        } else if self.merge_slashes {
            "merge"
        } else {
            "preserve"
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TenantConfig {
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub vips: Vec<String>,
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    #[serde(default)]
    pub trusted_ip_header: Option<String>,
    /// Optional trusted identity headers from upstream SSO / ForwardAuth / Edge (e.g. "x-auth-user", "x-auth-groups")
    #[serde(default)]
    pub trusted_user_header: Option<String>,
    #[serde(default)]
    pub trusted_groups_header: Option<String>,
    #[serde(default)]
    pub max_conns: Option<u64>,
    #[serde(default, alias = "default_escaper")]
    pub default_upstream: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteConfig {
    /// Single listener name (or `"*"` for all ingress listeners). Optional when `listeners` is set.
    #[serde(default)]
    pub listener: String,
    /// Optional list of listener names (e.g. `["http_8080", "https_8443"]`) so one route serves both HTTP and HTTPS!
    #[serde(default)]
    pub listeners: Vec<String>,
    #[serde(default = "default_tenant")]
    pub tenant: String,
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub path_prefix: Option<String>,
    #[serde(default)]
    pub path_exact: Option<String>,
    #[serde(default)]
    pub priority: i32,
    /// Multinational routing filters (ISO country codes e.g. ["DE", "FR"], macro-regions e.g. ["EU", "APAC"], users, groups)
    #[serde(default)]
    pub countries: Vec<String>,
    #[serde(default)]
    pub exclude_countries: Vec<String>,
    #[serde(default)]
    pub regions: Vec<String>,
    #[serde(default)]
    pub users: Vec<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub condition: Option<String>,
    #[serde(default)]
    pub buffering: BufferingMode,
    #[serde(default)]
    pub plugins: Vec<String>,
    #[serde(alias = "escaper")]
    pub upstream: String,
    #[serde(default)]
    pub cache: Option<RouteCacheConfig>,
    #[serde(default)]
    pub mirror: Option<MirrorConfig>,
    #[serde(default)]
    pub mirrors: Vec<MirrorConfig>,
    #[serde(default)]
    pub fallback: Option<FallbackConfig>,
}

impl RouteConfig {
    pub fn target_listeners(
        &self,
        all_ingress_listeners: &BTreeMap<String, ListenerConfig>,
    ) -> Vec<String> {
        if !self.listeners.is_empty() {
            if self.listeners.iter().any(|l| l.trim() == "*") {
                return all_ingress_listeners.keys().cloned().collect();
            }
            let mut dedup = Vec::with_capacity(self.listeners.len());
            for l in &self.listeners {
                let t = l.trim();
                if !t.is_empty() && !dedup.iter().any(|x| x == t) {
                    dedup.push(t.to_string());
                }
            }
            return dedup;
        }
        let single = self.listener.trim();
        if single.is_empty() || single == "*" {
            return all_ingress_listeners.keys().cloned().collect();
        }
        vec![single.to_string()]
    }

    pub fn all_mirrors(&self) -> Vec<&MirrorConfig> {
        let mut out: Vec<&MirrorConfig> = self.mirror.iter().collect();
        out.extend(self.mirrors.iter());
        out
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MirrorConfig {
    /// Ingress UpstreamPool name (accepts legacy `escaper` alias)
    #[serde(default, alias = "escaper")]
    pub upstream: String,
    /// Direct `host:port` shadow HTTP endpoint (usable in both Ingress and Egress)
    #[serde(default)]
    pub endpoint: Option<String>,
    /// Optional Condition DSL filter (e.g. `req.method == "GET"`)
    #[serde(default)]
    pub condition: Option<String>,
    #[serde(default = "default_sample_rate")]
    pub sample_rate: f64,
    #[serde(default = "default_mirror_max_in_flight")]
    pub max_in_flight: usize,
    #[serde(default = "default_3000")]
    pub timeout_ms: u64,
    /// Nginx `mirror_request_body on|off` parity
    #[serde(default = "default_true")]
    pub mirror_request_body: bool,
    #[serde(default = "default_1mb")]
    pub max_body_bytes: usize,
    /// Inject `X-Ferry-Mirror: true` and `X-Ferry-Original-Host` safety headers
    #[serde(default = "default_true")]
    pub inject_mirror_headers: bool,
    #[serde(default)]
    pub host_rewrite: Option<String>,
    /// Append Envoy-style `-shadow` suffix to Host header
    #[serde(default)]
    pub shadow_host_suffix: bool,
    /// Sensitive headers to strip before sending to shadow cluster (e.g. `["authorization", "cookie"]`)
    #[serde(default)]
    pub strip_headers: Vec<String>,
    /// Enable zero-latency async primary vs shadow response diffing
    #[serde(default)]
    pub compare_response: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FallbackConfig {
    #[serde(default = "default_503")]
    pub status: u16,
    #[serde(default = "default_fallback_body")]
    pub body: String,
    #[serde(default)]
    pub content_type: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UpstreamConfig {
    UpstreamPool(UpstreamPoolConfig),
    StaticFs(StaticFsConfig),
    DirectResponse(DirectResponseConfig),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamPoolConfig {
    /// Optional named DNS resolver from `[ingress.dns.*]` (defaults to `[ingress.dns.resolver]` if present)
    #[serde(default)]
    pub resolver: Option<String>,
    #[serde(default = "default_lb")]
    pub lb: String, // swrr | wlc | consistent_hash | priority_failover
    #[serde(default)]
    pub consistent_hash_key: Option<String>, // client_ip | path | header:<name>
    /// Deterministic multi-model / multi-provider failover priority order of subcluster names
    #[serde(default)]
    pub failover_order: Vec<String>,
    #[serde(default = "default_scheme")]
    pub scheme: String, // http | https
    /// Optional explicit TLS SNI hostname override when `scheme = "https"`
    #[serde(default)]
    pub tls_sni: Option<String>,
    /// Optional custom CA PEM bundle path for verifying HTTPS upstream certificates
    #[serde(default)]
    pub tls_ca_path: Option<String>,
    /// Skip upstream TLS certificate verification (development / self-signed backends only)
    #[serde(default)]
    pub tls_insecure_skip_verify: bool,
    /// Optional outbound mTLS client certificate PEM path
    #[serde(default)]
    pub tls_client_cert_path: Option<String>,
    /// Optional outbound mTLS client private key PEM path
    #[serde(default)]
    pub tls_client_key_path: Option<String>,
    #[serde(default)]
    pub slow_start_secs: u64,
    #[serde(default)]
    pub retry: RetryConfig,
    #[serde(default)]
    pub health_check: Option<HealthCheckConfig>,
    /// Flat standalone targets (auto-wrapped into default subcluster)
    #[serde(default)]
    pub targets: Vec<TargetConfig>,
    /// Two-tier BFE-style GSLB weights: subcluster_name (or "BLACKHOLE") -> weight
    #[serde(default)]
    pub gslb: BTreeMap<String, u32>,
    #[serde(default)]
    pub subclusters: BTreeMap<String, SubClusterConfig>,
}

impl Default for UpstreamPoolConfig {
    fn default() -> Self {
        Self {
            resolver: None,
            lb: default_lb(),
            consistent_hash_key: None,
            failover_order: Vec::new(),
            scheme: default_scheme(),
            tls_sni: None,
            tls_ca_path: None,
            tls_insecure_skip_verify: false,
            tls_client_cert_path: None,
            tls_client_key_path: None,
            slow_start_secs: 0,
            retry: RetryConfig::default(),
            health_check: None,
            targets: Vec::new(),
            gslb: BTreeMap::new(),
            subclusters: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SubClusterConfig {
    #[serde(default)]
    pub targets: Vec<TargetConfig>,
    /// Optional LLM model name rewrite when failing over to this provider subcluster (e.g. `"gpt-4o-mini"` / `"qwen2.5-72b"`)
    #[serde(default)]
    pub model_override: Option<String>,
    /// Optional upstream HTTP `Host` header override for virtual-hosted LLM providers
    #[serde(default)]
    pub host_override: Option<String>,
    /// Optional upstream provider API Key (`env://...` / `file://...`) injected as `Authorization: Bearer <key>`
    #[serde(default)]
    pub api_key: Option<String>,
    /// Optional URI path rewrite when failing over to a provider with a different endpoint path
    #[serde(default)]
    pub path_override: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetConfig {
    pub addr: String,
    #[serde(default = "default_weight")]
    pub weight: u32,
    #[serde(default)]
    pub model_override: Option<String>,
    #[serde(default)]
    pub host_override: Option<String>,
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default)]
    pub path_override: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetryConfig {
    #[serde(default = "default_1")]
    pub max_tries: u32,
    #[serde(default = "default_retry_budget")]
    pub budget_ratio: f64,
    #[serde(default = "default_retry_on")]
    pub on: Vec<String>,
    #[serde(default)]
    pub allow_non_idempotent: bool,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            max_tries: 1,
            budget_ratio: default_retry_budget(),
            on: default_retry_on(),
            allow_non_idempotent: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthCheckConfig {
    #[serde(default = "default_hc_path")]
    pub path: String,
    #[serde(default = "default_5")]
    pub interval_secs: u64,
    #[serde(default = "default_2")]
    pub timeout_secs: u64,
    #[serde(default = "default_2_u32")]
    pub unhealthy_threshold: u32,
    #[serde(default = "default_2_u32")]
    pub healthy_threshold: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaticFsConfig {
    pub root: String,
    #[serde(default = "default_index")]
    pub index: String,
    #[serde(default)]
    pub spa_fallback: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectResponseConfig {
    #[serde(default = "default_200")]
    pub status: u16,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub content_type: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "category", rename_all = "snake_case")]
pub enum PluginConfig {
    IpAcl {
        #[serde(default)]
        condition: Option<String>,
        #[serde(default)]
        allow: Vec<String>,
        #[serde(default)]
        deny: Vec<String>,
        #[serde(default = "default_403")]
        deny_status: u16,
    },
    RateLimit {
        #[serde(default)]
        condition: Option<String>,
        /// Key dimension(s), supports composite '+' e.g. "client_ip", "tenant+path", "header:X-Api-Key"
        #[serde(default = "default_rate_key")]
        key: String,
        /// Algorithm: token_bucket | gcra | sliding_window
        #[serde(default = "default_rate_algo")]
        algorithm: String,
        #[serde(default)]
        rps: f64,
        #[serde(default)]
        burst: u64,
        #[serde(default = "default_1_u64")]
        window_secs: u64,
        /// For GCRA: true = instant burst, false = Nginx-style pacing delay
        #[serde(default = "default_true")]
        nodelay: bool,
        #[serde(default)]
        max_conns: u64,
        #[serde(default = "default_max_entries")]
        max_entries: usize,
        #[serde(default = "default_300")]
        entry_ttl_secs: u64,
        /// Emit X-RateLimit-Limit / Remaining / Reset headers
        #[serde(default = "default_true")]
        emit_headers: bool,
        /// Per-connection downlink bandwidth limit in bytes/sec (Nginx limit_rate)
        #[serde(default)]
        limit_rate_bytes: u64,
        /// Free byte allowance before throttling kicks in (Nginx limit_rate_after)
        #[serde(default)]
        limit_rate_after_bytes: u64,
    },
    Headers {
        #[serde(default)]
        condition: Option<String>,
        #[serde(default)]
        request_set: BTreeMap<String, String>,
        #[serde(default)]
        request_remove: Vec<String>,
        #[serde(default)]
        response_set: BTreeMap<String, String>,
        #[serde(default)]
        response_remove: Vec<String>,
    },
    Rewrite {
        #[serde(default)]
        condition: Option<String>,
        #[serde(default)]
        strip_prefix: Option<String>,
        #[serde(default)]
        regex: Option<String>,
        #[serde(default)]
        replacement: Option<String>,
    },
    Redirect {
        #[serde(default)]
        condition: Option<String>,
        location: String,
        #[serde(default = "default_302")]
        status: u16,
    },
    Auth {
        #[serde(default)]
        condition: Option<String>,
        mode: String, // basic | bearer | jwt_hs256
        #[serde(default)]
        users: BTreeMap<String, String>, // user -> password (supports env:// / file://)
        #[serde(default)]
        tokens: Vec<String>,
        #[serde(default)]
        jwt_secret: Option<String>,
        #[serde(default = "default_realm")]
        realm: String,
    },
    Tag {
        #[serde(default)]
        condition: Option<String>,
        tag: String,
        #[serde(default = "default_true")]
        inject_header: bool,
    },
    AuditLog {
        #[serde(default)]
        condition: Option<String>,
        #[serde(default)]
        output_file: Option<String>,
        #[serde(default = "default_redact_headers")]
        redact_headers: Vec<String>,
        #[serde(default = "default_true")]
        hash_chain: bool,
    },
    Waf {
        #[serde(default)]
        condition: Option<String>,
        /// Mode: block | log_only | challenge
        #[serde(default = "default_waf_mode")]
        mode: String,
        #[serde(default = "default_5_u32")]
        anomaly_threshold: u32,
        #[serde(default = "default_3_u32")]
        auto_ban_hits: u32,
        #[serde(default = "default_600")]
        auto_ban_ttl_secs: u64,
        #[serde(default)]
        firewall_socket: Option<String>,
        #[serde(default = "default_1mb")]
        max_inspect_body_bytes: usize,
    },
    Honeypot {
        #[serde(default)]
        condition: Option<String>,
        /// Decoy probe paths (e.g. ["/.env", "/.git/config", "/actuator/env", "/wp-config.php"])
        #[serde(default = "default_honeypot_paths")]
        trap_paths: Vec<String>,
        /// Canary token embedded in decoy credentials for Blue Team attribution
        #[serde(default = "default_canary_token")]
        canary_token: String,
        /// Artificial Tarpit delay in milliseconds (automatically doubled in Wartime/Lockdown)
        #[serde(default = "default_tarpit_ms")]
        tarpit_delay_ms: u64,
        #[serde(default = "default_200")]
        status_code: u16,
    },
    /// Prompt / Sensitive Data Loss Prevention (DLP: `"block"` | `"mask"` | `"audit_only"`)
    Dlp {
        #[serde(default)]
        condition: Option<String>,
        #[serde(default = "default_dlp_mode")]
        mode: String,
        #[serde(default = "default_256kb")]
        max_scan_bytes: usize,
        #[serde(default = "default_dlp_detectors")]
        detectors: Vec<String>,
        #[serde(default)]
        custom_patterns: BTreeMap<String, String>,
    },
    /// AI / LLM Token-Level Quota Rate Limiting (RPM + TPM with post-response usage reconciliation)
    LlmQuota {
        #[serde(default)]
        condition: Option<String>,
        /// Key dimension(s), e.g. `"tenant"`, `"user"`, `"api_key"`, `"model"`, `"tenant+model"`
        #[serde(default = "default_llm_quota_key")]
        key: String,
        /// Requests Per Minute limit (`0` = unlimited)
        #[serde(default)]
        rpm: u64,
        /// Tokens Per Minute limit (`0` = unlimited)
        #[serde(default)]
        tpm: u64,
        /// Optional token burst capacity (defaults to `tpm`)
        #[serde(default)]
        burst_tokens: Option<u64>,
        #[serde(default = "default_max_entries")]
        max_entries: usize,
        #[serde(default = "default_true")]
        emit_headers: bool,
    },
    /// Dynamic HTTP Response Compression (`zstd`, `br`, `gzip` with `Accept-Encoding` negotiation)
    Compress {
        #[serde(default)]
        condition: Option<String>,
        #[serde(default = "default_compress_algos")]
        algorithms: Vec<String>,
        #[serde(default = "default_256_usize")]
        min_bytes: usize,
        #[serde(default)]
        level: Option<u32>,
        #[serde(default = "default_compress_mimes")]
        mime_types: Vec<String>,
    },
    /// Multi-Layer Traffic & Device Fingerprint Guard (`JA3` / `JA4` / `JA4H` / `ua_mismatch` / `domain_fronting`)
    Fingerprint {
        #[serde(default)]
        condition: Option<String>,
        /// `"block"` | `"audit_only"` (`audit_only` automatically escalates to `"block"` in `Wartime` / `Lockdown`)
        #[serde(default = "default_waf_mode")]
        mode: String,
        #[serde(default)]
        deny_ja4: Vec<String>,
        #[serde(default)]
        deny_ja3: Vec<String>,
        #[serde(default)]
        deny_families: Vec<String>,
        #[serde(default)]
        block_ua_mismatch: bool,
        #[serde(default = "default_true")]
        block_domain_fronting: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertificateConfig {
    pub domains: Vec<String>,
    pub cert_path: String,
    #[serde(default)]
    pub key_path: String,
    /// When `true`, edge node holds NO private key and delegates TLS handshake signing to `ferry-keyless` (RFC 22)
    #[serde(default)]
    pub keyless: bool,
    /// Remote key identifier registered on `ferry-keyless` (defaults to certificate map key when omitted)
    #[serde(default)]
    pub key_id: Option<String>,
}

fn default_name() -> String {
    "ferry-node".into()
}
fn default_mode() -> String {
    "standalone".into()
}
fn default_graceful_secs() -> u64 {
    30
}
fn default_protocols() -> Vec<String> {
    vec!["http1".into(), "http2".into()]
}
fn default_tenant() -> String {
    "default".into()
}
fn default_lb() -> String {
    "swrr".into()
}
fn default_scheme() -> String {
    "http".into()
}
fn default_weight() -> u32 {
    10
}
fn default_retry_budget() -> f64 {
    0.2
}
fn default_retry_on() -> Vec<String> {
    vec![
        "connect_error".into(),
        "timeout".into(),
        "http_502".into(),
        "http_503".into(),
        "http_504".into(),
    ]
}
fn default_hc_path() -> String {
    "/ping".into()
}
fn default_index() -> String {
    "index.html".into()
}
fn default_sample_rate() -> f64 {
    1.0
}
fn default_mirror_max_in_flight() -> usize {
    256
}
fn default_fallback_body() -> String {
    "Service temporarily unavailable".into()
}
fn default_rate_key() -> String {
    "client_ip".into()
}
fn default_rate_algo() -> String {
    "token_bucket".into()
}
fn default_1_u64() -> u64 {
    1
}
fn default_300() -> u64 {
    300
}
fn default_max_entries() -> usize {
    100_000
}
fn default_egress_protocol() -> String {
    "http_connect".into()
}
fn default_egress_allow_domains() -> Vec<String> {
    vec!["*".into()]
}
fn default_egress_deny_msg() -> String {
    "Egress target blocked by policy".into()
}
fn default_waf_mode() -> String {
    "block".into()
}
fn default_3_u32() -> u32 {
    3
}
fn default_5_u32() -> u32 {
    5
}
fn default_64() -> usize {
    64
}
fn default_4096() -> usize {
    4096
}
fn default_600() -> u64 {
    600
}
fn default_1mb() -> usize {
    1024 * 1024
}
fn default_256kb() -> usize {
    256 * 1024
}
fn default_256_usize() -> usize {
    256
}
fn default_dlp_mode() -> String {
    "block".into()
}
fn default_dlp_detectors() -> Vec<String> {
    vec![
        "api_key".into(),
        "cloud_credential".into(),
        "private_key".into(),
        "credit_card".into(),
        "cn_id".into(),
    ]
}
fn default_llm_quota_key() -> String {
    "tenant".into()
}
fn default_compress_algos() -> Vec<String> {
    vec!["zstd".into(), "br".into(), "gzip".into()]
}
fn default_compress_mimes() -> Vec<String> {
    vec![
        "text/".into(),
        "application/json".into(),
        "application/javascript".into(),
        "application/xml".into(),
        "application/xhtml+xml".into(),
        "image/svg+xml".into(),
        "application/wasm".into(),
    ]
}
fn default_trace_max_entries() -> usize {
    500
}
fn default_trace_slow_ms() -> f64 {
    500.0
}
fn default_trace_max_hops() -> u32 {
    8
}
fn default_trace_trusted_cidrs() -> Vec<String> {
    vec![
        "127.0.0.1/32".into(),
        "::1/128".into(),
        "10.0.0.0/8".into(),
        "172.16.0.0/12".into(),
        "192.168.0.0/16".into(),
    ]
}
fn default_tcp_proto() -> String {
    "tcp".into()
}
fn default_50000_u64() -> u64 {
    50_000
}
fn default_512_u64() -> u64 {
    512
}
fn default_soft_watermark() -> f64 {
    0.85
}
fn default_fail_open() -> String {
    "open".into()
}
fn default_2000() -> u64 {
    2000
}
fn default_3000() -> u64 {
    3000
}
fn default_realm() -> String {
    "Ferry".into()
}
fn default_redact_headers() -> Vec<String> {
    vec![
        "authorization".into(),
        "cookie".into(),
        "set-cookie".into(),
        "x-api-key".into(),
    ]
}
fn default_true() -> bool {
    true
}
fn default_1() -> u32 {
    1
}
fn default_2_u32() -> u32 {
    2
}
fn default_2() -> u64 {
    2
}
fn default_3() -> u64 {
    3
}
fn default_5() -> u64 {
    5
}
fn default_10() -> u64 {
    10
}
fn default_15() -> u64 {
    15
}
fn default_30() -> u64 {
    30
}
fn default_60() -> u64 {
    60
}
fn default_65() -> u64 {
    65
}
fn default_200() -> u16 {
    200
}
fn default_302() -> u16 {
    302
}
fn default_403() -> u16 {
    403
}
fn default_503() -> u16 {
    503
}
fn default_honeypot_paths() -> Vec<String> {
    vec![
        "/.env".into(),
        "/.git/config".into(),
        "/actuator/env".into(),
        "/wp-config.php".into(),
        "/phpinfo.php".into(),
    ]
}
fn default_canary_token() -> String {
    "FERRY-CANARY-DECOY-TOKEN".into()
}
fn default_tarpit_ms() -> u64 {
    800
}
