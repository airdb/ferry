use crate::resolver::EgressDnsResolver;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ferry_config::{resolve_secret, EgressEscaperConfig};
use ferry_core::ProxyError;
use http::StatusCode;
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};

#[derive(Debug, Clone)]
pub struct ConnectTraceMeta {
    pub request_id: String,
    pub traceparent: String,
    pub hop: u32,
    pub via: String,
    pub xray: bool,
    pub xray_header: Option<String>,
}

pub struct EscaperDialOutcome {
    pub stream: TcpStream,
    pub parent_proxy_status: Option<String>,
    pub parent_server_timing: Option<String>,
}

#[derive(Debug)]
pub struct EscaperDialError {
    pub error: ProxyError,
    pub parent_status: Option<u16>,
    pub parent_proxy_status: Option<String>,
    pub parent_server_timing: Option<String>,
}

#[derive(Debug, Clone)]
pub enum EgressEscaper {
    Direct {
        bind_ip: Option<IpAddr>,
        interface: Option<String>,
        resolver: Option<Arc<EgressDnsResolver>>,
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
        Self::from_config_with_resolvers(cfg, &BTreeMap::new())
    }

    pub fn from_config_with_resolvers(
        cfg: &EgressEscaperConfig,
        resolvers: &BTreeMap<String, Arc<EgressDnsResolver>>,
    ) -> Result<Self, ProxyError> {
        match cfg {
            EgressEscaperConfig::Direct {
                bind_ip,
                interface,
                resolver,
                connect_timeout_secs,
            } => {
                let parsed_bind = match bind_ip {
                    Some(ip) => Some(ip.parse::<IpAddr>().map_err(|e| {
                        ProxyError::Config(format!("invalid egress bind_ip '{ip}': {e}"))
                    })?),
                    None => None,
                };
                let resolved_dns = match resolver {
                    Some(rname) => Some(resolvers.get(rname).cloned().ok_or_else(|| {
                        ProxyError::Config(format!(
                            "egress escaper references unknown resolver '{rname}'"
                        ))
                    })?),
                    None => resolvers.get("resolver").cloned(),
                };
                Ok(EgressEscaper::Direct {
                    bind_ip: parsed_bind,
                    interface: interface.clone(),
                    resolver: resolved_dns,
                    connect_timeout: Duration::from_secs((*connect_timeout_secs).max(1)),
                })
            }
            EgressEscaperConfig::Interface {
                name,
                bind_ip,
                resolver,
                connect_timeout_secs,
            } => {
                let parsed_bind = match bind_ip {
                    Some(ip) => Some(ip.parse::<IpAddr>().map_err(|e| {
                        ProxyError::Config(format!("invalid egress bind_ip '{ip}': {e}"))
                    })?),
                    None => None,
                };
                let resolved_dns = match resolver {
                    Some(rname) => Some(resolvers.get(rname).cloned().ok_or_else(|| {
                        ProxyError::Config(format!(
                            "egress escaper references unknown resolver '{rname}'"
                        ))
                    })?),
                    None => resolvers.get("resolver").cloned(),
                };
                Ok(EgressEscaper::Direct {
                    bind_ip: parsed_bind,
                    interface: Some(name.clone()),
                    resolver: resolved_dns,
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

    pub fn kind_str(&self) -> &'static str {
        match self {
            EgressEscaper::Direct { .. } => "direct",
            EgressEscaper::ProxyChain { .. } => "proxy_chain",
            EgressEscaper::Deny { .. } => "deny",
        }
    }

    /// Dial destination through Direct (using pre-verified SocketAddr) or ProxyChain (HTTP CONNECT)
    pub async fn connect(
        &self,
        dst_host: &str,
        dst_port: u16,
        verified_addr: Option<SocketAddr>,
    ) -> Result<TcpStream, ProxyError> {
        self.connect_with_trace(dst_host, dst_port, verified_addr, None)
            .await
            .map(|o| o.stream)
            .map_err(|e| e.error)
    }

    /// Dial destination with multi-hop trace propagation (`CONNECT` headers) and parent `Proxy-Status` / `Server-Timing` capture.
    pub async fn connect_with_trace(
        &self,
        dst_host: &str,
        dst_port: u16,
        verified_addr: Option<SocketAddr>,
        trace_meta: Option<&ConnectTraceMeta>,
    ) -> Result<EscaperDialOutcome, EscaperDialError> {
        match self {
            EgressEscaper::Deny { message, .. } => Err(EscaperDialError {
                error: ProxyError::Forbidden(message.clone()),
                parent_status: None,
                parent_proxy_status: None,
                parent_server_timing: None,
            }),
            EgressEscaper::Direct {
                bind_ip,
                interface,
                connect_timeout,
                ..
            } => {
                let target = verified_addr.ok_or_else(|| EscaperDialError {
                    error: ProxyError::UpstreamConnect {
                        target: format!("{dst_host}:{dst_port}"),
                        detail: "missing resolved target address".into(),
                    },
                    parent_status: None,
                    parent_proxy_status: None,
                    parent_server_timing: None,
                })?;

                let fut = async {
                    if bind_ip.is_some() || interface.is_some() {
                        let sock = match target {
                            SocketAddr::V4(_) => TcpSocket::new_v4()?,
                            SocketAddr::V6(_) => TcpSocket::new_v6()?,
                        };
                        if let Some(iface) = interface {
                            #[cfg(any(
                                target_os = "android",
                                target_os = "fuchsia",
                                target_os = "linux"
                            ))]
                            {
                                sock.bind_device(Some(iface.as_bytes()))?;
                            }
                            #[cfg(not(any(
                                target_os = "android",
                                target_os = "fuchsia",
                                target_os = "linux"
                            )))]
                            {
                                if bind_ip.is_none() {
                                    return Err(std::io::Error::new(
                                        std::io::ErrorKind::Unsupported,
                                        format!(
                                            "binding outbound socket to interface '{iface}' requires Linux SO_BINDTODEVICE (or specify bind_ip on this OS)"
                                        ),
                                    ));
                                }
                            }
                        }
                        if let Some(src_ip) = bind_ip {
                            sock.bind(SocketAddr::new(*src_ip, 0))?;
                        }
                        sock.connect(target).await
                    } else {
                        TcpStream::connect(target).await
                    }
                };

                let stream = tokio::time::timeout(*connect_timeout, fut)
                    .await
                    .map_err(|_| EscaperDialError {
                        error: ProxyError::UpstreamTimeout {
                            target: format!("{dst_host}:{dst_port}"),
                            detail: "egress direct connect timeout".into(),
                        },
                        parent_status: None,
                        parent_proxy_status: None,
                        parent_server_timing: None,
                    })?
                    .map_err(|e| EscaperDialError {
                        error: ProxyError::UpstreamConnect {
                            target: format!("{dst_host}:{dst_port}"),
                            detail: e.to_string(),
                        },
                        parent_status: None,
                        parent_proxy_status: None,
                        parent_server_timing: None,
                    })?;

                Ok(EscaperDialOutcome {
                    stream,
                    parent_proxy_status: None,
                    parent_server_timing: None,
                })
            }
            EgressEscaper::ProxyChain {
                proxy_addr,
                proxy_auth_header,
                connect_timeout,
            } => {
                let fut = async {
                    let mut stream =
                        TcpStream::connect(proxy_addr).await.map_err(|e| EscaperDialError {
                            error: ProxyError::UpstreamConnect {
                                target: proxy_addr.clone(),
                                detail: format!("parent proxy connect failed: {e}"),
                            },
                            parent_status: None,
                            parent_proxy_status: None,
                            parent_server_timing: None,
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
                    if let Some(meta) = trace_meta {
                        req.push_str(&format!("X-Request-Id: {}\r\n", meta.request_id));
                        req.push_str(&format!("traceparent: {}\r\n", meta.traceparent));
                        req.push_str(&format!("X-Ferry-Hop: {}\r\n", meta.hop));
                        req.push_str(&format!("X-Ferry-Via: {}\r\n", meta.via));
                        if let Some(xh) = &meta.xray_header {
                            let clean: String =
                                xh.chars().filter(|c| *c != '\r' && *c != '\n').collect();
                            if !clean.is_empty() {
                                req.push_str(&format!("X-Ferry-Trace: {clean}\r\n"));
                            }
                        } else if meta.xray {
                            req.push_str("X-Ferry-Trace: 1\r\n");
                        }
                    }
                    req.push_str("\r\n");

                    stream.write_all(req.as_bytes()).await.map_err(|e| EscaperDialError {
                        error: ProxyError::UpstreamProtocol {
                            target: proxy_addr.clone(),
                            detail: format!("write CONNECT to parent failed: {e}"),
                        },
                        parent_status: None,
                        parent_proxy_status: None,
                        parent_server_timing: None,
                    })?;

                    // Read parent HTTP response headers until \r\n\r\n
                    let mut buf = Vec::with_capacity(256);
                    let mut byte = [0u8; 1];
                    while buf.len() < 8192 {
                        let n = stream.read(&mut byte).await.map_err(|e| EscaperDialError {
                            error: ProxyError::UpstreamProtocol {
                                target: proxy_addr.clone(),
                                detail: format!("read CONNECT reply failed: {e}"),
                            },
                            parent_status: None,
                            parent_proxy_status: None,
                            parent_server_timing: None,
                        })?;
                        if n == 0 {
                            break;
                        }
                        buf.push(byte[0]);
                        if buf.ends_with(b"\r\n\r\n") {
                            break;
                        }
                    }

                    let raw_headers = String::from_utf8_lossy(&buf);
                    let mut lines = raw_headers.lines();
                    let status_line = lines.next().unwrap_or("");
                    let code = status_line
                        .split_whitespace()
                        .nth(1)
                        .and_then(|c| c.parse::<u16>().ok())
                        .unwrap_or(0);

                    let mut parent_proxy_status = None;
                    let mut parent_server_timing = None;
                    for hdr_line in lines {
                        if let Some((k, v)) = hdr_line.split_once(':') {
                            if k.trim().eq_ignore_ascii_case("proxy-status") {
                                parent_proxy_status = Some(v.trim().to_string());
                            } else if k.trim().eq_ignore_ascii_case("server-timing") {
                                parent_server_timing = Some(v.trim().to_string());
                            }
                        }
                    }

                    if code != 200 {
                        return Err(EscaperDialError {
                            error: ProxyError::UpstreamProtocol {
                                target: proxy_addr.clone(),
                                detail: format!("parent proxy rejected CONNECT with HTTP {code}"),
                            },
                            parent_status: Some(code),
                            parent_proxy_status,
                            parent_server_timing,
                        });
                    }
                    Ok(EscaperDialOutcome {
                        stream,
                        parent_proxy_status,
                        parent_server_timing,
                    })
                };

                tokio::time::timeout(*connect_timeout, fut)
                    .await
                    .map_err(|_| EscaperDialError {
                        error: ProxyError::UpstreamTimeout {
                            target: proxy_addr.clone(),
                            detail: "parent proxy CONNECT timeout".into(),
                        },
                        parent_status: None,
                        parent_proxy_status: None,
                        parent_server_timing: None,
                    })?
            }
        }
    }
}
