use ferry_core::RequestContext;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug, Clone)]
pub struct IcapConfig {
    /// ICAP server `host:port` (e.g. `127.0.0.1:1344`)
    pub addr: String,
    /// ICAP service URI (e.g. `icap://dlp.internal/reqmod`)
    pub service_uri: String,
    pub preview_bytes: usize,
    pub timeout: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IcapVerdict {
    Allow,
    Block { status: u16, reason: String },
    Error(String),
}

/// Lightweight RFC 3507 ICAP `REQMOD` client supporting `Allow: 204` fast-allow and Preview.
#[derive(Debug, Clone)]
pub struct IcapClient {
    cfg: IcapConfig,
}

impl IcapClient {
    pub fn new(cfg: IcapConfig) -> Self {
        Self { cfg }
    }

    pub async fn inspect_request(&self, ctx: &RequestContext, body: Option<&[u8]>) -> IcapVerdict {
        let fut = self.send_reqmod(ctx, body);
        match tokio::time::timeout(self.cfg.timeout, fut).await {
            Ok(v) => v,
            Err(_) => IcapVerdict::Error("ICAP REQMOD timeout".into()),
        }
    }

    async fn send_reqmod(&self, ctx: &RequestContext, body: Option<&[u8]>) -> IcapVerdict {
        let mut stream = match TcpStream::connect(&self.cfg.addr).await {
            Ok(s) => s,
            Err(e) => return IcapVerdict::Error(format!("ICAP connect failed: {e}")),
        };

        // Build encapsulated HTTP request header
        let mut http_hdr = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\n",
            ctx.method,
            ctx.full_uri_path(),
            ctx.host
        );
        for (k, v) in &ctx.request_headers {
            if let Ok(vs) = v.to_str() {
                http_hdr.push_str(&format!("{}: {}\r\n", k.as_str(), vs));
            }
        }
        http_hdr.push_str("\r\n");

        let body_slice = body.unwrap_or(&[]);
        let preview_len = body_slice.len().min(self.cfg.preview_bytes);
        let encap = if body_slice.is_empty() {
            format!("req-hdr=0, null-body={}", http_hdr.len())
        } else {
            format!("req-hdr=0, req-body={}", http_hdr.len())
        };

        let mut icap_req = format!(
            "REQMOD {} ICAP/1.0\r\nHost: {}\r\nAllow: 204\r\nX-Client-IP: {}\r\nX-Ferry-Tenant: {}\r\nEncapsulated: {}\r\n",
            self.cfg.service_uri,
            self.cfg.addr,
            ctx.client.real_ip,
            ctx.tenant_id,
            encap
        );
        if let Some(u) = &ctx.auth_user {
            icap_req.push_str(&format!("X-Authenticated-User: {u}\r\n"));
        }
        if !body_slice.is_empty() && preview_len < body_slice.len() {
            icap_req.push_str(&format!("Preview: {preview_len}\r\n"));
        }
        icap_req.push_str("\r\n");

        let mut payload = Vec::with_capacity(icap_req.len() + http_hdr.len() + preview_len + 32);
        payload.extend_from_slice(icap_req.as_bytes());
        payload.extend_from_slice(http_hdr.as_bytes());

        if !body_slice.is_empty() {
            let chunk = &body_slice[..preview_len];
            payload.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            payload.extend_from_slice(chunk);
            payload.extend_from_slice(b"\r\n0\r\n\r\n");
        }

        if let Err(e) = stream.write_all(&payload).await {
            return IcapVerdict::Error(format!("ICAP write failed: {e}"));
        }

        let mut resp = vec![0u8; 4096];
        let n = match stream.read(&mut resp).await {
            Ok(0) => return IcapVerdict::Error("ICAP server closed connection".into()),
            Ok(n) => n,
            Err(e) => return IcapVerdict::Error(format!("ICAP read failed: {e}")),
        };

        let text = String::from_utf8_lossy(&resp[..n]);
        let status_line = text.lines().next().unwrap_or("");
        let icap_code = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);

        match icap_code {
            204 => IcapVerdict::Allow,
            200 => {
                // If encapsulated response contains an HTTP 403/4xx block, enforce block
                if text.contains("res-hdr=") && (text.contains("HTTP/1.1 403") || text.contains("HTTP/1.0 403")) {
                    IcapVerdict::Block {
                        status: 403,
                        reason: "Blocked by external ICAP compliance service".into(),
                    }
                } else {
                    IcapVerdict::Allow
                }
            }
            403 => IcapVerdict::Block {
                status: 403,
                reason: "Blocked by external ICAP compliance service".into(),
            },
            other => IcapVerdict::Error(format!("unexpected ICAP status {other}")),
        }
    }
}
