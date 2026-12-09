use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ferry_config::{resolve_secret, AdminAuthConfig};
use ferry_core::ProxyError;
use http::{header, HeaderMap, Method};
use serde::Serialize;
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AdminRole {
    /// Superuser: full read/write control across Security Posture, Cache Purge, Traces, and Simulators.
    Admin,
    /// Operations / SRE: full read + Cache Purge + Simulators + Trace/Mirror diff clear; forbidden from switching Security Posture.
    Ops,
    /// Security / SOC / Blue Team: full read + Security Posture switch (`normal`/`alert`/`wartime`/`lockdown`) + Simulators + Trace clear; forbidden from Cache Purge / Mirror diff clear.
    Sec,
    /// Compliance Auditor: strictly read-only (`GET` / `HEAD` only); forbidden from all `POST`/`DELETE` endpoints.
    Auditor,
}

impl AdminRole {
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "admin" => Some(Self::Admin),
            "ops" => Some(Self::Ops),
            "sec" => Some(Self::Sec),
            "auditor" => Some(Self::Auditor),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Ops => "ops",
            Self::Sec => "sec",
            Self::Auditor => "auditor",
        }
    }

    /// Evaluate whether this role is permitted to access `(method, path)` on the Admin Control Plane.
    pub fn can_access(&self, method: &Method, path: &str) -> bool {
        match self {
            Self::Admin => true,
            Self::Auditor => matches!(*method, Method::GET | Method::HEAD),
            Self::Ops => {
                if matches!(*method, Method::GET | Method::HEAD) {
                    return true;
                }
                matches!(
                    (method.as_str(), path),
                    ("POST", "/api/cache/purge")
                        | ("POST", "/api/conns/kill")
                        | ("POST", "/api/conns/drain")
                        | ("POST", "/api/simulate")
                        | ("POST", "/api/ingress/simulate")
                        | ("POST", "/api/egress/simulate")
                        | ("DELETE", "/api/traces")
                        | ("DELETE", "/api/mirror/diffs")
                )
            }
            Self::Sec => {
                if matches!(*method, Method::GET | Method::HEAD) {
                    return true;
                }
                matches!(
                    (method.as_str(), path),
                    ("POST", "/api/security/posture")
                        | ("POST", "/api/conns/kill")
                        | ("POST", "/api/simulate")
                        | ("POST", "/api/ingress/simulate")
                        | ("POST", "/api/egress/simulate")
                        | ("DELETE", "/api/traces")
                )
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminPrincipal {
    pub subject: String,
    pub role: AdminRole,
    pub authenticated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthVerdict {
    Allow(AdminPrincipal),
    Unauthorized(&'static str),
    Forbidden {
        principal: AdminPrincipal,
        required_hint: &'static str,
    },
}

#[derive(Debug, Clone, Default)]
pub struct AdminRbac {
    require_auth: bool,
    public_metrics: bool,
    /// Resolved secret token -> role
    tokens: HashMap<String, AdminRole>,
    /// Username -> (resolved password, role)
    users: HashMap<String, (String, AdminRole)>,
}

impl AdminRbac {
    pub fn compile(cfg: &AdminAuthConfig) -> Result<Self, ProxyError> {
        let mut tokens = HashMap::new();
        for (raw_tok, role_str) in &cfg.tokens {
            let role = AdminRole::parse_str(role_str).ok_or_else(|| {
                ProxyError::Config(format!(
                    "invalid admin token role '{role_str}'; expected admin | ops | sec | auditor"
                ))
            })?;
            let resolved = resolve_secret(raw_tok)?;
            if resolved.trim().is_empty() {
                return Err(ProxyError::Config(
                    "resolved admin token cannot be empty".into(),
                ));
            }
            tokens.insert(resolved, role);
        }

        let mut users = HashMap::new();
        for (uname, ucfg) in &cfg.users {
            let role = AdminRole::parse_str(&ucfg.role).ok_or_else(|| {
                ProxyError::Config(format!(
                    "invalid admin.users '{uname}' role '{}'; expected admin | ops | sec | auditor",
                    ucfg.role
                ))
            })?;
            let resolved_pw = resolve_secret(&ucfg.password)?;
            if uname.trim().is_empty() || resolved_pw.trim().is_empty() {
                return Err(ProxyError::Config(format!(
                    "admin.users '{uname}' username and resolved password cannot be empty"
                )));
            }
            users.insert(uname.clone(), (resolved_pw, role));
        }

        if cfg.require_auth && tokens.is_empty() && users.is_empty() {
            return Err(ProxyError::Config(
                "admin.require_auth is true, but no valid tokens or users are configured".into(),
            ));
        }

        Ok(Self {
            require_auth: cfg.require_auth,
            public_metrics: cfg.public_metrics,
            tokens,
            users,
        })
    }

    pub fn require_auth(&self) -> bool {
        self.require_auth
    }

    /// Check whether `(method, path)` is always open without credentials (liveness probes & browser icon).
    pub fn is_public_endpoint(&self, method: &Method, path: &str) -> bool {
        if *method == Method::GET {
            if matches!(path, "/ping" | "/favicon.svg" | "/favicon.ico") {
                return true;
            }
            if self.public_metrics && path == "/metrics" {
                return true;
            }
        }
        false
    }

    pub fn authenticate_headers(&self, headers: &HeaderMap) -> Option<AdminPrincipal> {
        // 1. `X-Admin-Token: <token>`
        if let Some(tok) = headers
            .get("x-admin-token")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if let Some(&role) = self.tokens.get(tok) {
                return Some(AdminPrincipal {
                    subject: format!("token:{}", mask_token(tok)),
                    role,
                    authenticated: true,
                });
            }
        }

        // 2. `Authorization: Bearer <token>` or `Authorization: Basic <base64>`
        if let Some(auth_val) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
            let trimmed = auth_val.trim();
            if let Some(rest) = strip_scheme_ci(trimmed, "Bearer ") {
                let tok = rest.trim();
                if let Some(&role) = self.tokens.get(tok) {
                    return Some(AdminPrincipal {
                        subject: format!("token:{}", mask_token(tok)),
                        role,
                        authenticated: true,
                    });
                }
            } else if let Some(rest) = strip_scheme_ci(trimmed, "Basic ") {
                if let Ok(decoded) = STANDARD.decode(rest.trim()) {
                    if let Ok(pair) = String::from_utf8(decoded) {
                        if let Some((user, pass)) = pair.split_once(':') {
                            if let Some((expected_pw, role)) = self.users.get(user) {
                                if expected_pw == pass {
                                    return Some(AdminPrincipal {
                                        subject: format!("user:{user}"),
                                        role: *role,
                                        authenticated: true,
                                    });
                                }
                            }
                            // Allow entering an API token as the Basic password in browser login prompts (`curl -u :tok` or `admin:tok`)
                            if let Some(&role) = self.tokens.get(pass) {
                                let label = if user.is_empty() {
                                    format!("token:{}", mask_token(pass))
                                } else {
                                    format!("user:{user}")
                                };
                                return Some(AdminPrincipal {
                                    subject: label,
                                    role,
                                    authenticated: true,
                                });
                            }
                        }
                    }
                }
            }
        }

        None
    }

    pub fn verify(&self, method: &Method, path: &str, headers: &HeaderMap) -> AuthVerdict {
        if self.is_public_endpoint(method, path) {
            let p = self.authenticate_headers(headers).unwrap_or(AdminPrincipal {
                subject: "public-probe".into(),
                role: AdminRole::Auditor,
                authenticated: false,
            });
            return AuthVerdict::Allow(p);
        }

        if let Some(principal) = self.authenticate_headers(headers) {
            if principal.role.can_access(method, path) {
                return AuthVerdict::Allow(principal);
            }
            return AuthVerdict::Forbidden {
                principal,
                required_hint: required_role_hint(method, path),
            };
        }

        if !self.require_auth {
            return AuthVerdict::Allow(AdminPrincipal {
                subject: "anonymous".into(),
                role: AdminRole::Admin,
                authenticated: false,
            });
        }

        AuthVerdict::Unauthorized(
            "authentication required (supply 'Authorization: Bearer <token>', 'X-Admin-Token: <token>', or HTTP Basic credentials)",
        )
    }
}

fn strip_scheme_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn mask_token(tok: &str) -> String {
    if tok.len() <= 6 {
        "***".into()
    } else {
        format!("{}***", &tok[..4])
    }
}

fn required_role_hint(method: &Method, path: &str) -> &'static str {
    match (method.as_str(), path) {
        ("POST", "/api/security/posture") => "requires role 'sec' or 'admin'",
        ("POST", "/api/cache/purge")
        | ("POST", "/api/conns/drain")
        | ("DELETE", "/api/mirror/diffs") => "requires role 'ops' or 'admin'",
        ("POST", "/api/conns/kill")
        | ("POST", "/api/simulate")
        | ("POST", "/api/ingress/simulate")
        | ("POST", "/api/egress/simulate")
        | ("DELETE", "/api/traces") => "requires role 'ops', 'sec', or 'admin'",
        _ => "requires role 'admin'",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferry_config::AdminUserConfig;
    use http::HeaderValue;
    use std::collections::BTreeMap;

    fn sample_rbac() -> AdminRbac {
        let mut tokens = BTreeMap::new();
        tokens.insert("tok-admin-secret".into(), "admin".into());
        tokens.insert("tok-ops-secret".into(), "ops".into());
        tokens.insert("tok-sec-secret".into(), "sec".into());
        tokens.insert("tok-audit-secret".into(), "auditor".into());

        let mut users = BTreeMap::new();
        users.insert(
            "soc_lead".into(),
            AdminUserConfig {
                password: "blue-team-pw".into(),
                role: "sec".into(),
            },
        );

        AdminRbac::compile(&AdminAuthConfig {
            require_auth: true,
            public_metrics: false,
            tokens,
            users,
        })
        .unwrap()
    }

    #[test]
    fn test_public_probes_and_401_missing_credentials() {
        let rbac = sample_rbac();
        let empty = HeaderMap::new();

        // /ping and /favicon.svg stay open for container liveness probes
        assert!(matches!(
            rbac.verify(&Method::GET, "/ping", &empty),
            AuthVerdict::Allow(_)
        ));
        assert!(matches!(
            rbac.verify(&Method::GET, "/favicon.svg", &empty),
            AuthVerdict::Allow(_)
        ));

        // Protected endpoints return 401 when missing or wrong token
        assert!(matches!(
            rbac.verify(&Method::GET, "/api/traces", &empty),
            AuthVerdict::Unauthorized(_)
        ));
        assert!(matches!(
            rbac.verify(&Method::GET, "/metrics", &empty),
            AuthVerdict::Unauthorized(_)
        ));

        let mut bad = HeaderMap::new();
        bad.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer wrong-token"),
        );
        assert!(matches!(
            rbac.verify(&Method::GET, "/api/health", &bad),
            AuthVerdict::Unauthorized(_)
        ));
    }

    #[test]
    fn test_four_role_separation_matrix_and_auth_schemes() {
        let rbac = sample_rbac();

        // 1. Auditor via X-Admin-Token: read-only GET allowed, all POST/DELETE forbidden
        let mut audit_hdr = HeaderMap::new();
        audit_hdr.insert("x-admin-token", HeaderValue::from_static("tok-audit-secret"));
        assert!(matches!(
            rbac.verify(&Method::GET, "/api/traces", &audit_hdr),
            AuthVerdict::Allow(ref p) if p.role == AdminRole::Auditor
        ));
        assert!(matches!(
            rbac.verify(&Method::POST, "/api/simulate", &audit_hdr),
            AuthVerdict::Forbidden { .. }
        ));
        assert!(matches!(
            rbac.verify(&Method::DELETE, "/api/traces", &audit_hdr),
            AuthVerdict::Forbidden { .. }
        ));

        // 2. Ops via Bearer token: Cache Purge & Simulate allowed, Security Posture forbidden!
        let mut ops_hdr = HeaderMap::new();
        ops_hdr.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer tok-ops-secret"),
        );
        assert!(matches!(
            rbac.verify(&Method::POST, "/api/cache/purge", &ops_hdr),
            AuthVerdict::Allow(ref p) if p.role == AdminRole::Ops
        ));
        assert!(matches!(
            rbac.verify(&Method::POST, "/api/security/posture", &ops_hdr),
            AuthVerdict::Forbidden { .. }
        ));

        // 3. Sec via HTTP Basic user:pass: Security Posture allowed, Cache Purge forbidden!
        let basic_sec = STANDARD.encode("soc_lead:blue-team-pw");
        let mut sec_hdr = HeaderMap::new();
        sec_hdr.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Basic {basic_sec}")).unwrap(),
        );
        assert!(matches!(
            rbac.verify(&Method::POST, "/api/security/posture", &sec_hdr),
            AuthVerdict::Allow(ref p) if p.role == AdminRole::Sec && p.subject == "user:soc_lead"
        ));
        assert!(matches!(
            rbac.verify(&Method::POST, "/api/conns/kill", &sec_hdr),
            AuthVerdict::Allow(ref p) if p.role == AdminRole::Sec
        ));
        assert!(matches!(
            rbac.verify(&Method::POST, "/api/conns/drain", &sec_hdr),
            AuthVerdict::Forbidden { .. }
        ));
        assert!(matches!(
            rbac.verify(&Method::POST, "/api/conns/drain", &ops_hdr),
            AuthVerdict::Allow(ref p) if p.role == AdminRole::Ops
        ));
        assert!(matches!(
            rbac.verify(&Method::POST, "/api/cache/purge", &sec_hdr),
            AuthVerdict::Forbidden { .. }
        ));

        // 4. Admin via Basic `:token` browser prompt: full access to both Posture & Cache Purge
        let basic_admin_tok = STANDARD.encode(":tok-admin-secret");
        let mut admin_hdr = HeaderMap::new();
        admin_hdr.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Basic {basic_admin_tok}")).unwrap(),
        );
        assert!(matches!(
            rbac.verify(&Method::POST, "/api/security/posture", &admin_hdr),
            AuthVerdict::Allow(ref p) if p.role == AdminRole::Admin
        ));
        assert!(matches!(
            rbac.verify(&Method::POST, "/api/cache/purge", &admin_hdr),
            AuthVerdict::Allow(ref p) if p.role == AdminRole::Admin
        ));
    }
}
