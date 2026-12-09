use crate::{HttpPlugin, PluginResult};
use async_trait::async_trait;
use ferry_core::{PluginAction, ProxyError, RequestContext};
use ferry_expr::Condition;
use http::{HeaderName, HeaderValue};
use std::collections::BTreeMap;
use std::str::FromStr;

pub struct HeadersPlugin {
    name: String,
    condition: Option<Condition>,
    request_set: BTreeMap<String, String>,
    request_remove: Vec<String>,
    response_set: BTreeMap<String, String>,
    response_remove: Vec<String>,
}

impl HeadersPlugin {
    pub fn new(
        name: &str,
        cond: Option<&str>,
        request_set: BTreeMap<String, String>,
        request_remove: Vec<String>,
        response_set: BTreeMap<String, String>,
        response_remove: Vec<String>,
    ) -> Result<Self, ProxyError> {
        Ok(Self {
            name: name.to_string(),
            condition: cond.map(Condition::compile).transpose()?,
            request_set,
            request_remove,
            response_set,
            response_remove,
        })
    }
}

#[async_trait]
impl HttpPlugin for HeadersPlugin {
    fn name(&self) -> &str {
        &self.name
    }

    fn category(&self) -> &str {
        "headers"
    }

    fn condition(&self) -> Option<&Condition> {
        self.condition.as_ref()
    }

    async fn on_upstream_request(&self, ctx: &mut RequestContext) -> PluginResult {
        for r in &self.request_remove {
            if let Ok(hn) = HeaderName::from_str(r) {
                ctx.request_headers.remove(&hn);
            }
        }
        for (k, v) in &self.request_set {
            let expanded = ctx.interpolate(v);
            if v.contains('$') && expanded.is_empty() {
                continue;
            }
            if let (Ok(hn), Ok(hv)) = (HeaderName::from_str(k), HeaderValue::from_str(&expanded)) {
                ctx.request_headers.insert(hn, hv);
            }
        }
        Ok(PluginAction::Continue)
    }

    async fn on_response_filter(&self, ctx: &mut RequestContext) -> PluginResult {
        for r in &self.response_remove {
            if let Ok(hn) = HeaderName::from_str(r) {
                ctx.response_headers.remove(&hn);
            }
        }
        for (k, v) in &self.response_set {
            let expanded = ctx.interpolate(v);
            if v.contains('$') && expanded.is_empty() {
                continue;
            }
            if let (Ok(hn), Ok(hv)) = (HeaderName::from_str(k), HeaderValue::from_str(&expanded)) {
                ctx.response_headers.insert(hn, hv);
            }
        }
        Ok(PluginAction::Continue)
    }
}
