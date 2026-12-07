use http::StatusCode;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("expression error: {0}")]
    Expression(String),

    #[error("no route matched for host={host} path={path}")]
    NoRoute { host: String, path: String },

    #[error("request shed by BLACKHOLE subcluster in escaper '{0}'")]
    Blackhole(String),

    #[error("no healthy upstream available in escaper '{0}'")]
    NoHealthyUpstream(String),

    #[error("upstream connect failed ({target}): {detail}")]
    UpstreamConnect { target: String, detail: String },

    #[error("upstream timeout ({target}): {detail}")]
    UpstreamTimeout { target: String, detail: String },

    #[error("upstream protocol error ({target}): {detail}")]
    UpstreamProtocol { target: String, detail: String },

    #[error("rate limit exceeded: {0}")]
    RateLimited(String),

    #[error("access forbidden: {0}")]
    Forbidden(String),

    #[error("unauthorized: {0}")]
    Unauthorized(String),

    #[error("bad request: {0}")]
    BadRequest(String),

    #[error("internal error: {0}")]
    Internal(String),
}

impl ProxyError {
    pub fn status_code(&self) -> StatusCode {
        match self {
            ProxyError::NoRoute { .. } => StatusCode::NOT_FOUND,
            ProxyError::Blackhole(_) | ProxyError::NoHealthyUpstream(_) => {
                StatusCode::SERVICE_UNAVAILABLE
            }
            ProxyError::UpstreamConnect { .. } | ProxyError::UpstreamProtocol { .. } => {
                StatusCode::BAD_GATEWAY
            }
            ProxyError::UpstreamTimeout { .. } => StatusCode::GATEWAY_TIMEOUT,
            ProxyError::RateLimited(_) => StatusCode::TOO_MANY_REQUESTS,
            ProxyError::Forbidden(_) => StatusCode::FORBIDDEN,
            ProxyError::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            ProxyError::BadRequest(_) => StatusCode::BAD_REQUEST,
            ProxyError::Config(_) | ProxyError::Expression(_) | ProxyError::Internal(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        }
    }

    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            ProxyError::UpstreamConnect { .. }
                | ProxyError::UpstreamTimeout { .. }
                | ProxyError::UpstreamProtocol { .. }
        )
    }
}
