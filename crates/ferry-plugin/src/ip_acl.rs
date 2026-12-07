use crate::{HttpPlugin, PluginResult};
use async_trait::async_trait;
use ferry_config::validate::parse_cidr_or_ip;
use ferry_core::{PluginAction, ProxyError, RequestContext, SimpleResponse};
use ferry_expr::Condition;
use http::StatusCode;
use ipnet::IpNet;

pub struct IpAclPlugin {
    name: String,
    condition: Option<Condition>,
    allow: Vec<IpNet>,
    deny: Vec<IpNet>,
    deny_status: StatusCode,
}

impl IpAclPlugin {
    pub fn new(
        name: &str,
        cond: Option<&str>,
        allow_raw: &[String],
        deny_raw: &[String],
        deny_status: u16,
    ) -> Result<Self, ProxyError> {
        let condition = cond.map(Condition::compile).transpose()?;
        let allow = allow_raw
            .iter()
            .map(|s| parse_cidr_or_ip(s).map_err(ProxyError::Config))
            .collect::<Result<Vec<_>, _>>()?;
        let deny = deny_raw
            .iter()
            .map(|s| parse_cidr_or_ip(s).map_err(ProxyError::Config))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            name: name.to_string(),
            condition,
            allow,
            deny,
            deny_status: StatusCode::from_u16(deny_status).unwrap_or(StatusCode::FORBIDDEN),
        })
    }
}

#[async_trait]
impl HttpPlugin for IpAclPlugin {
    fn name(&self) -> &str {
        &self.name
    }

    fn category(&self) -> &str {
        "ip_acl"
    }

    fn condition(&self) -> Option<&Condition> {
        self.condition.as_ref()
    }

    async fn on_request_filter(&self, ctx: &mut RequestContext) -> PluginResult {
        let ip = ctx.client.real_ip;
        if self.deny.iter().any(|n| n.contains(&ip)) {
            ctx.audit_verdict = "BLOCK_IP_ACL".into();
            return Ok(PluginAction::ShortCircuit(SimpleResponse::new(
                self.deny_status,
                "Forbidden by IP ACL",
            )));
        }
        if !self.allow.is_empty() && !self.allow.iter().any(|n| n.contains(&ip)) {
            ctx.audit_verdict = "BLOCK_IP_ACL".into();
            return Ok(PluginAction::ShortCircuit(SimpleResponse::new(
                self.deny_status,
                "Forbidden: IP not in allowlist",
            )));
        }
        Ok(PluginAction::Continue)
    }
}
