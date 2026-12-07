use crate::{HttpPlugin, PluginResult};
use async_trait::async_trait;
use ferry_core::{PluginAction, ProxyError, RequestContext};
use ferry_expr::Condition;
use http::{HeaderName, HeaderValue};

pub struct TagPlugin {
    name: String,
    condition: Option<Condition>,
    tag: String,
    inject_header: bool,
}

impl TagPlugin {
    pub fn new(
        name: &str,
        cond: Option<&str>,
        tag: String,
        inject_header: bool,
    ) -> Result<Self, ProxyError> {
        Ok(Self {
            name: name.to_string(),
            condition: cond.map(Condition::compile).transpose()?,
            tag,
            inject_header,
        })
    }
}

#[async_trait]
impl HttpPlugin for TagPlugin {
    fn name(&self) -> &str {
        &self.name
    }

    fn category(&self) -> &str {
        "tag"
    }

    fn condition(&self) -> Option<&Condition> {
        self.condition.as_ref()
    }

    async fn on_request_filter(&self, ctx: &mut RequestContext) -> PluginResult {
        ctx.add_tag(self.tag.clone());
        Ok(PluginAction::Continue)
    }

    async fn on_upstream_request(&self, ctx: &mut RequestContext) -> PluginResult {
        if self.inject_header && !ctx.tags.is_empty() {
            if let Ok(v) = HeaderValue::from_str(&ctx.tags.join(",")) {
                ctx.request_headers
                    .insert(HeaderName::from_static("x-ferry-tag"), v);
            }
        }
        Ok(PluginAction::Continue)
    }
}
