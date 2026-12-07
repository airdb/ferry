use crate::{HttpPlugin, PluginResult};
use async_trait::async_trait;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ferry_config::resolve_secret;
use ferry_core::{PluginAction, ProxyError, RequestContext, SimpleResponse};
use ferry_expr::Condition;
use hmac::{Hmac, Mac};
use http::{header, HeaderValue, StatusCode};
use serde_json::Value;
use sha2::Sha256;
use std::collections::{BTreeMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

enum AuthMode {
    Basic { users: BTreeMap<String, String>, realm: String },
    Bearer { tokens: HashSet<String> },
    JwtHs256 { secret: Vec<u8> },
}

pub struct AuthPlugin {
    name: String,
    condition: Option<Condition>,
    mode: AuthMode,
}

impl AuthPlugin {
    pub fn new(
        name: &str,
        cond: Option<&str>,
        mode_str: &str,
        users_raw: &BTreeMap<String, String>,
        tokens_raw: &[String],
        jwt_secret: Option<&str>,
        realm: &str,
    ) -> Result<Self, ProxyError> {
        let condition = cond.map(Condition::compile).transpose()?;
        let mode = match mode_str {
            "basic" => {
                let mut users = BTreeMap::new();
                for (u, p) in users_raw {
                    users.insert(u.clone(), resolve_secret(p)?);
                }
                AuthMode::Basic {
                    users,
                    realm: realm.to_string(),
                }
            }
            "bearer" => {
                let mut tokens = HashSet::new();
                for t in tokens_raw {
                    tokens.insert(resolve_secret(t)?);
                }
                AuthMode::Bearer { tokens }
            }
            "jwt_hs256" => {
                let raw = jwt_secret.ok_or_else(|| {
                    ProxyError::Config(format!("plugin '{name}' missing jwt_secret"))
                })?;
                let secret = resolve_secret(raw)?.into_bytes();
                AuthMode::JwtHs256 { secret }
            }
            other => {
                return Err(ProxyError::Config(format!(
                    "unsupported auth mode '{other}'"
                )));
            }
        };

        Ok(Self {
            name: name.to_string(),
            condition,
            mode,
        })
    }
}

#[async_trait]
impl HttpPlugin for AuthPlugin {
    fn name(&self) -> &str {
        &self.name
    }

    fn category(&self) -> &str {
        "auth"
    }

    fn condition(&self) -> Option<&Condition> {
        self.condition.as_ref()
    }

    async fn on_request_filter(&self, ctx: &mut RequestContext) -> PluginResult {
        let auth_hdr = ctx.header_str("authorization").unwrap_or("");
        match &self.mode {
            AuthMode::Basic { users, realm } => {
                if let Some(encoded) = auth_hdr.strip_prefix("Basic ") {
                    if let Ok(decoded) = STANDARD.decode(encoded.trim()) {
                        if let Ok(pair) = String::from_utf8(decoded) {
                            if let Some((u, p)) = pair.split_once(':') {
                                if users.get(u).map(|s| s == p).unwrap_or(false) {
                                    ctx.auth_user = Some(u.to_string());
                                    return Ok(PluginAction::Continue);
                                }
                            }
                        }
                    }
                }
                ctx.audit_verdict = "BLOCK_AUTH".into();
                let mut resp = SimpleResponse::new(StatusCode::UNAUTHORIZED, "Unauthorized");
                if let Ok(v) = HeaderValue::from_str(&format!("Basic realm=\"{realm}\"")) {
                    resp.headers.insert(header::WWW_AUTHENTICATE, v);
                }
                Ok(PluginAction::ShortCircuit(resp))
            }
            AuthMode::Bearer { tokens } => {
                if let Some(tok) = auth_hdr.strip_prefix("Bearer ") {
                    if tokens.contains(tok.trim()) {
                        ctx.auth_user = Some("bearer_client".into());
                        return Ok(PluginAction::Continue);
                    }
                }
                ctx.audit_verdict = "BLOCK_AUTH".into();
                Ok(PluginAction::ShortCircuit(SimpleResponse::new(
                    StatusCode::UNAUTHORIZED,
                    "Invalid or missing bearer token",
                )))
            }
            AuthMode::JwtHs256 { secret } => {
                if let Some(tok) = auth_hdr.strip_prefix("Bearer ") {
                    if let Ok((sub, groups)) = verify_jwt_hs256(tok.trim(), secret) {
                        ctx.auth_user = Some(sub);
                        ctx.auth_groups = groups;
                        return Ok(PluginAction::Continue);
                    }
                }
                ctx.audit_verdict = "BLOCK_JWT".into();
                Ok(PluginAction::ShortCircuit(SimpleResponse::new(
                    StatusCode::UNAUTHORIZED,
                    "Invalid or expired JWT",
                )))
            }
        }
    }
}

fn verify_jwt_hs256(token: &str, secret: &[u8]) -> Result<(String, Vec<String>), ()> {
    let mut parts = token.split('.');
    let h_b64 = parts.next().ok_or(())?;
    let p_b64 = parts.next().ok_or(())?;
    let s_b64 = parts.next().ok_or(())?;
    if parts.next().is_some() {
        return Err(());
    }

    let signing_input = format!("{h_b64}.{p_b64}");
    let mut mac = HmacSha256::new_from_slice(secret).map_err(|_| ())?;
    mac.update(signing_input.as_bytes());
    let sig = URL_SAFE_NO_PAD.decode(s_b64).map_err(|_| ())?;
    mac.verify_slice(&sig).map_err(|_| ())?;

    let payload_bytes = URL_SAFE_NO_PAD.decode(p_b64).map_err(|_| ())?;
    let payload: Value = serde_json::from_slice(&payload_bytes).map_err(|_| ())?;

    if let Some(exp) = payload.get("exp").and_then(|v| v.as_u64()) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if now >= exp {
            return Err(());
        }
    }

    let sub = payload
        .get("sub")
        .and_then(|v| v.as_str())
        .unwrap_or("jwt_user")
        .to_string();
    let groups = payload
        .get("groups")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(ToOwned::to_owned))
                .collect()
        })
        .unwrap_or_default();
    Ok((sub, groups))
}
