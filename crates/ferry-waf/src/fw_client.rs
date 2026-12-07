use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BanEntry {
    pub cidr: String,
    pub ttl_sec: u64,
    pub action: String, // "drop" | "reject"
}

#[derive(Debug, Serialize)]
struct BanRequest {
    op: &'static str,
    entries: Vec<BanEntry>,
}

/// Non-blocking async client communicating with the privilege-separated `ferry-fw` daemon
/// over a local Unix Domain Socket (e.g. `/run/ferry/fw.sock`).
#[derive(Debug, Clone)]
pub struct FirewallClient {
    socket_path: PathBuf,
    timeout: Duration,
}

impl FirewallClient {
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            timeout: Duration::from_secs(2),
        }
    }

    pub fn socket_path(&self) -> &PathBuf {
        &self.socket_path
    }

    /// Fire-and-forget ban notification so `ferry-fw` outages never stall the data plane.
    pub fn ban_ip_async(&self, ip: std::net::IpAddr, ttl_sec: u64) {
        let client = self.clone();
        let cidr = match ip {
            std::net::IpAddr::V4(v4) => format!("{v4}/32"),
            std::net::IpAddr::V6(v6) => format!("{v6}/128"),
        };
        tokio::spawn(async move {
            if let Err(e) = client
                .ban_entries(vec![BanEntry {
                    cidr: cidr.clone(),
                    ttl_sec,
                    action: "drop".into(),
                }])
                .await
            {
                tracing::debug!(cidr = %cidr, error = %e, "ferry-fw ban notification skipped");
            }
        });
    }

    #[cfg(unix)]
    pub async fn ban_entries(&self, entries: Vec<BanEntry>) -> Result<String, String> {
        let req = BanRequest {
            op: "ban_ips",
            entries,
        };
        let payload = serde_json::to_string(&req).map_err(|e| e.to_string())?;
        self.send_line(&payload).await
    }

    #[cfg(unix)]
    pub async fn ping(&self) -> Result<String, String> {
        self.send_line(r#"{"op":"ping"}"#).await
    }

    #[cfg(unix)]
    async fn send_line(&self, line: &str) -> Result<String, String> {
        let fut = async {
            let stream = tokio::net::UnixStream::connect(&self.socket_path)
                .await
                .map_err(|e| format!("connect {}: {e}", self.socket_path.display()))?;
            let (read_half, mut write_half) = stream.into_split();
            write_half
                .write_all(format!("{line}\n").as_bytes())
                .await
                .map_err(|e| format!("write: {e}"))?;
            write_half.flush().await.map_err(|e| format!("flush: {e}"))?;

            let mut reader = BufReader::new(read_half);
            let mut reply = String::new();
            reader
                .read_line(&mut reply)
                .await
                .map_err(|e| format!("read: {e}"))?;
            Ok(reply.trim().to_string())
        };
        tokio::time::timeout(self.timeout, fut)
            .await
            .map_err(|_| "ferry-fw unix socket timeout".to_string())?
    }
}
