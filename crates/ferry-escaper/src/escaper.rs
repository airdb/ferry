use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ferry_config::{resolve_secret, EgressEscaperConfig};
use ferry_core::ProxyError;
use http::StatusCode;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};

#[derive(Debug, Clone)]
pub enum EgressEscaper {
    Direct {
        bind_ip: Option<IpAddr>,
        connect_timeout: Duration,
    },
    ProxyChain {
        proxy_addr: String,
        proxy_auth_header: Option<String>,
        connect_timeout: Duration,
    },
    Deny {
        status: StatusCode,
        message: String,
    },
}

impl EgressEscaper {
    pub fn from_config(cfg: &EgressEscaperConfig) -> Result<Self, ProxyError> {
        match cfg {
            EgressEscaperConfig::Direct {
                bind_ip,
                connect_timeout_secs,
            } => {
                let parsed_bind = match bind_ip {
                    Some(ip) => Some(ip.parse::<IpAddr>().map_err(|e| {
                        ProxyError::Config(format!("invalid egress bind_ip '{ip}': {e}"))
                    })?),
                    None => None,
                };
                Ok(EgressEscaper::Direct {
                    bind_ip: parsed_bind,
                    connect_timeout: Duration::from_secs((*connect_timeout_secs).max(1)),
                })
            }
            EgressEscaperConfig::ProxyChain {
                proxy_addr,
                username,
                password,
                connect_timeout_secs,
            } => {
                let proxy_auth_header = match (username, password) {
                    (Some(u), Some(p)) => {
                        let resolved_p = resolve_secret(p)?;
                        let encoded = STANDARD.encode(format!("{u}:{resolved_p}"));
                        Some(format!("Basic {encoded}"))
                    }
                    _ => None,
                };
                Ok(EgressEscaper::ProxyChain {
                    proxy_addr: proxy_addr.clone(),
                    proxy_auth_header,
                    connect_timeout: Duration::from_secs((*connect_timeout_secs).max(1)),
                })
            }
            EgressEscaperConfig::Deny { status, message } => Ok(EgressEscaper::Deny {
                status: StatusCode::from_u16(*status).unwrap_or(StatusCode::FORBIDDEN),
                message: message.clone(),
            }),
        }
    }

    /// Dial destination through Direct (using pre-verified SocketAddr) or ProxyChain (HTTP CONNECT)
    pub async fn connect(
        &self,
        dst_host: &str,
        dst_port: u16,
        verified_addr: Option<SocketAddr>,
    ) -> Result<TcpStream, ProxyError> {
        match self {
            EgressEscaper::Deny { message, .. } => Err(ProxyError::Forbidden(message.clone())),
            EgressEscaper::Direct {
                bind_ip,
                connect_timeout,
            } => {
                let target = verified_addr.ok_or_else(|| ProxyError::UpstreamConnect {
                    target: format!("{dst_host}:{dst_port}"),
                    detail: "missing resolved target address".into(),
                })?;

                let fut = async {
                    if let Some(src_ip) = bind_ip {
                        let sock = match target {
                            SocketAddr::V4(_) => TcpSocket::new_v4()?,
                            SocketAddr::V6(_) => TcpSocket::new_v6()?,
                        };
                        sock.bind(SocketAddr::new(*src_ip, 0))?;
                        sock.connect(target).await
                    } else {
                        TcpStream::connect(target).await
                    }
                };

                tokio::time::timeout(*connect_timeout, fut)
                    .await
                    .map_err(|_| ProxyError::UpstreamTimeout {
                        target: format!("{dst_host}:{dst_port}"),
                        detail: "egress direct connect timeout".into(),
                    })?
                    .map_err(|e| ProxyError::UpstreamConnect {
                        target: format!("{dst_host}:{dst_port}"),
                        detail: e.to_string(),
                    })
            }
            EgressEscaper::ProxyChain {
                proxy_addr,
                proxy_auth_header,
                connect_timeout,
            } => {
                let fut = async {
                    let mut stream = TcpStream::connect(proxy_addr).await.map_err(|e| {
                        ProxyError::UpstreamConnect {
                            target: proxy_addr.clone(),
                            detail: format!("parent proxy connect failed: {e}"),
                        }
                    })?;

                    let connect_target = if dst_host.contains(':') && !dst_host.starts_with('[') {
                        format!("[{dst_host}]:{dst_port}")
                    } else {
                        format!("{dst_host}:{dst_port}")
                    };
                    let mut req = format!(
                        "CONNECT {connect_target} HTTP/1.1\r\nHost: {connect_target}\r\n"
                    );
                    if let Some(auth) = proxy_auth_header {
                        req.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
                    }
                    req.push_str("\r\n");

                    stream.write_all(req.as_bytes()).await.map_err(|e| {
                        ProxyError::UpstreamProtocol {
                            target: proxy_addr.clone(),
                            detail: format!("write CONNECT to parent failed: {e}"),
                        }
                    })?;

                    // Read parent HTTP response headers until \r\n\r\n
                    let mut buf = Vec::with_capacity(256);
                    let mut byte = [0u8; 1];
                    while buf.len() < 8192 {
                        let n = stream.read(&mut byte).await.map_err(|e| {
                            ProxyError::UpstreamProtocol {
                                target: proxy_addr.clone(),
                                detail: format!("read CONNECT reply failed: {e}"),
                            }
                        })?;
                        if n == 0 {
                            break;
                        }
                        buf.push(byte[0]);
                        if buf.ends_with(b"\r\n\r\n") {
                            break;
                        }
                    }

                    let status_line = std::str::from_utf8(&buf)
                        .ok()
                        .and_then(|s| s.lines().next())
                        .unwrap_or("");
                    let code = status_line
                        .split_whitespace()
                        .nth(1)
                        .and_then(|c| c.parse::<u16>().ok())
                        .unwrap_or(0);
                    if code != 200 {
                        return Err(ProxyError::UpstreamProtocol {
                            target: proxy_addr.clone(),
                            detail: format!("parent proxy rejected CONNECT with HTTP {code}"),
                        });
                    }
                    Ok(stream)
                };

                tokio::time::timeout(*connect_timeout, fut)
                    .await
                    .map_err(|_| ProxyError::UpstreamTimeout {
                        target: proxy_addr.clone(),
                        detail: "parent proxy CONNECT timeout".into(),
                    })?
            }
        }
    }
}
