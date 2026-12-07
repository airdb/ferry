pub mod static_fs;
pub mod upstream;

use ferry_config::EscaperConfig;
use ferry_core::{ProxyError, SimpleResponse};
use http::{HeaderValue, StatusCode};
use std::sync::Arc;

pub use static_fs::StaticFsEscaper;
pub use upstream::{SelectedPeer, UpstreamPool};

#[derive(Clone)]
pub enum Escaper {
    UpstreamPool(Arc<UpstreamPool>),
    StaticFs(Arc<StaticFsEscaper>),
    DirectResponse {
        status: StatusCode,
        body: bytes::Bytes,
        content_type: String,
    },
}

impl Escaper {
    pub fn from_config(name: &str, cfg: &EscaperConfig) -> Result<Self, ProxyError> {
        match cfg {
            EscaperConfig::UpstreamPool(u) => {
                Ok(Escaper::UpstreamPool(Arc::new(UpstreamPool::new(name, u)?)))
            }
            EscaperConfig::StaticFs(fs) => Ok(Escaper::StaticFs(Arc::new(
                StaticFsEscaper::new(fs.clone()),
            ))),
            EscaperConfig::DirectResponse(d) => {
                let status = StatusCode::from_u16(d.status).unwrap_or(StatusCode::OK);
                Ok(Escaper::DirectResponse {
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
