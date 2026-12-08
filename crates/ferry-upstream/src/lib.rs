//! Ferry Ingress Upstream domain:
//! - Two-tier `UpstreamPool` (Cluster -> SubCluster GSLB + BLACKHOLE -> Instance SWRR/WLC/ConsistentHash)
//! - Active HTTP health checking, passive outlier ejection, slow start, retry budget
//! - `StaticFsUpstream` (ETag, Range 206, SPA fallback, path traversal guard)
//! - `DirectResponse`

pub mod pool;
pub mod static_fs;

use ferry_config::UpstreamConfig;
use ferry_core::{ProxyError, SimpleResponse};
use http::{HeaderValue, StatusCode};
use std::sync::Arc;

pub use pool::{rewrite_json_model_field, LbAlgorithm, SelectedPeer, UpstreamPool};
pub use static_fs::StaticFsEscaper as StaticFsUpstream;

#[derive(Clone)]
pub enum Upstream {
    Pool(Arc<UpstreamPool>),
    StaticFs(Arc<StaticFsUpstream>),
    DirectResponse {
        status: StatusCode,
        body: bytes::Bytes,
        content_type: String,
    },
}

impl Upstream {
    pub fn from_config(name: &str, cfg: &UpstreamConfig) -> Result<Self, ProxyError> {
        match cfg {
            UpstreamConfig::UpstreamPool(u) => {
                Ok(Upstream::Pool(Arc::new(UpstreamPool::new(name, u)?)))
            }
            UpstreamConfig::StaticFs(fs) => {
                Ok(Upstream::StaticFs(Arc::new(StaticFsUpstream::new(fs.clone()))))
            }
            UpstreamConfig::DirectResponse(d) => {
                let status = StatusCode::from_u16(d.status).unwrap_or(StatusCode::OK);
                Ok(Upstream::DirectResponse {
                    status,
                    body: bytes::Bytes::from(d.body.clone()),
                    content_type: d
                        .content_type
                        .clone()
                        .unwrap_or_else(|| "text/plain; charset=utf-8".into()),
                })
            }
        }
    }

    pub fn direct_response_value(
        status: StatusCode,
        body: bytes::Bytes,
        content_type: &str,
    ) -> SimpleResponse {
        let mut resp = SimpleResponse::new(status, body);
        if let Ok(v) = HeaderValue::from_str(content_type) {
            resp.headers.insert(http::header::CONTENT_TYPE, v);
        }
        resp
    }
}
