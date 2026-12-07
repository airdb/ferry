use crate::{HttpPlugin, PluginResult};
use async_trait::async_trait;
use bytes::Bytes;
use ferry_core::{PluginAction, ProxyError, RequestContext, SimpleResponse};
use ferry_expr::Condition;
use http::{header, HeaderValue, StatusCode};
use regex::Regex;

pub struct RewritePlugin {
    name: String,
    condition: Option<Condition>,
    strip_prefix: Option<String>,
    regex: Option<Regex>,
    replacement: String,
}

impl RewritePlugin {
    pub fn new(
        name: &str,
        cond: Option<&str>,
        strip_prefix: Option<String>,
        regex_pat: Option<&str>,
        replacement: Option<String>,
    ) -> Result<Self, ProxyError> {
        let condition = cond.map(Condition::compile).transpose()?;
        let regex = regex_pat
            .map(|p| Regex::new(p).map_err(|e| ProxyError::Config(format!("invalid rewrite regex: {e}"))))
            .transpose()?;
        Ok(Self {
            name: name.to_string(),
            condition,
            strip_prefix,
            regex,
            replacement: replacement.unwrap_or_default(),
        })
    }
}

#[async_trait]
impl HttpPlugin for RewritePlugin {
    fn name(&self) -> &str {
        &self.name
    }

    fn category(&self) -> &str {
        "rewrite"
    }

    fn condition(&self) -> Option<&Condition> {
        self.condition.as_ref()
    }

    async fn on_request_filter(&self, ctx: &mut RequestContext) -> PluginResult {
        if let Some(prefix) = &self.strip_prefix {
            if let Some(stripped) = ctx.path.strip_prefix(prefix.as_str()) {
                ctx.path = if stripped.starts_with('/') {
                    stripped.to_string()
                } else {
                    format!("/{stripped}")
                };
            }
        }
        if let Some(re) = &self.regex {
            ctx.path = re.replace_all(&ctx.path, self.replacement.as_str()).into_owned();
        }
        Ok(PluginAction::Continue)
    }
}

pub struct RedirectPlugin {
    name: String,
    condition: Option<Condition>,
    location: String,
    status: StatusCode,
}

impl RedirectPlugin {
    pub fn new(
        name: &str,
        cond: Option<&str>,
        location: String,
        status: u16,
    ) -> Result<Self, ProxyError> {
        Ok(Self {
            name: name.to_string(),
            condition: cond.map(Condition::compile).transpose()?,
            location,
            status: StatusCode::from_u16(status).unwrap_or(StatusCode::FOUND),
        })
    }
}

#[async_trait]
impl HttpPlugin for RedirectPlugin {
    fn name(&self) -> &str {
        &self.name
    }

    fn category(&self) -> &str {
        "redirect"
    }

    fn condition(&self) -> Option<&Condition> {
        self.condition.as_ref()
    }

    async fn on_request_filter(&self, ctx: &mut RequestContext) -> PluginResult {
        let loc = ctx.interpolate(&self.location);
        let mut resp = SimpleResponse::new(self.status, Bytes::new());
        if let Ok(v) = HeaderValue::from_str(&loc) {
            resp.headers.insert(header::LOCATION, v);
        }
        Ok(PluginAction::ShortCircuit(resp))
    }
}
