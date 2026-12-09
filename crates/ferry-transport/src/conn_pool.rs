use bytes::Bytes;
use dashmap::DashMap;
use ferry_core::ProxyError;
use http::{header, HeaderMap};
use http_body_util::Full;
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use parking_lot::Mutex;
use serde::Serialize;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

pub const DEFAULT_MAX_IDLE_PER_HOST: usize = 64;
pub const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 60;

struct IdleConn {
    sender: SendRequest<Full<Bytes>>,
    parked_at: Instant,
}

pub struct PooledSender {
    pub sender: SendRequest<Full<Bytes>>,
    pub reused: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnPoolStats {
    pub hits: u64,
    pub misses: u64,
    pub returned: u64,
    pub evicted_expired_or_closed: u64,
    pub idle_connections: usize,
    pub tracked_hosts: usize,
}

/// High-concurrency LIFO HTTP/1.1 Keep-Alive connection pool shared across
/// `ferry-ingress` (`Upstream::Pool`) and `ferry-egress` (Plain HTTP forward proxy).
///
/// - LIFO checkout keeps hot connections active and lets cold sockets expire naturally.
/// - Automatically sets `TCP_NODELAY` on newly dialed sockets to eliminate 40ms Nagle+Delayed-ACK latency.
/// - Skips closed or idle-expired senders in O(1) without blocking other hosts.
pub struct HttpKeepAlivePool {
    max_idle_per_host: usize,
    idle_timeout: Duration,
    buckets: DashMap<String, Mutex<VecDeque<IdleConn>>>,
    hits: AtomicU64,
    misses: AtomicU64,
    returned: AtomicU64,
    evicted: AtomicU64,
}

impl Default for HttpKeepAlivePool {
    fn default() -> Self {
        Self::new(
            DEFAULT_MAX_IDLE_PER_HOST,
            Duration::from_secs(DEFAULT_IDLE_TIMEOUT_SECS),
        )
    }
}

impl HttpKeepAlivePool {
    pub fn new(max_idle_per_host: usize, idle_timeout: Duration) -> Self {
        Self {
            max_idle_per_host: max_idle_per_host.max(1),
            idle_timeout,
            buckets: DashMap::new(),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            returned: AtomicU64::new(0),
            evicted: AtomicU64::new(0),
        }
    }

    /// Attempt to pop a warm, ready Keep-Alive connection for `host_key` (LIFO).
    pub fn checkout(&self, host_key: &str) -> Option<SendRequest<Full<Bytes>>> {
        let bucket_ref = self.buckets.get(host_key)?;
        let mut q = bucket_ref.lock();
        let now = Instant::now();
        while let Some(idle) = q.pop_back() {
            if now.saturating_duration_since(idle.parked_at) > self.idle_timeout
                || idle.sender.is_closed()
                || !idle.sender.is_ready()
            {
                self.evicted.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            self.hits.fetch_add(1, Ordering::Relaxed);
            return Some(idle.sender);
        }
        None
    }

    pub fn record_miss(&self) {
        self.misses.fetch_add(1, Ordering::Relaxed);
    }

    /// Perform HTTP/1.1 handshake over an established `TcpStream` (enabling `TCP_NODELAY` and upgrades).
    pub async fn handshake_stream(
        &self,
        stream: TcpStream,
        target_label: &str,
        with_upgrades: bool,
    ) -> Result<SendRequest<Full<Bytes>>, ProxyError> {
        let _ = stream.set_nodelay(true);
        self.handshake_io(stream, target_label, with_upgrades).await
    }

    /// Perform HTTP/1.1 handshake over any async duplex stream (e.g. `TcpStream` or `TlsStream<TcpStream>`),
    /// enabling LIFO Keep-Alive connection pooling for both HTTP and HTTPS upstreams!
    pub async fn handshake_io<S>(
        &self,
        io_stream: S,
        target_label: &str,
        with_upgrades: bool,
    ) -> Result<SendRequest<Full<Bytes>>, ProxyError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let io = TokioIo::new(io_stream);
        let (sender, conn) = hyper::client::conn::http1::Builder::new()
            .preserve_header_case(true)
            .handshake(io)
            .await
            .map_err(|e| ProxyError::UpstreamProtocol {
                target: target_label.to_string(),
                detail: e.to_string(),
            })?;

        if with_upgrades {
            tokio::spawn(async move {
                let _ = conn.with_upgrades().await;
            });
        } else {
            tokio::spawn(async move {
                let _ = conn.await;
            });
        }
        Ok(sender)
    }

    /// Return a healthy, ready `SendRequest` back to the per-host LIFO idle pool
    /// (skipped automatically if the upstream response carried `Connection: close`).
    pub fn put_back(
        &self,
        host_key: impl Into<String>,
        sender: SendRequest<Full<Bytes>>,
        resp_headers: &HeaderMap,
    ) {
        if has_connection_close(resp_headers) || sender.is_closed() || !sender.is_ready() {
            return;
        }
        let key = host_key.into();
        let entry = self
            .buckets
            .entry(key)
            .or_insert_with(|| Mutex::new(VecDeque::with_capacity(8)));
        let mut q = entry.lock();
        while q.len() >= self.max_idle_per_host {
            q.pop_front();
            self.evicted.fetch_add(1, Ordering::Relaxed);
        }
        q.push_back(IdleConn {
            sender,
            parked_at: Instant::now(),
        });
        self.returned.fetch_add(1, Ordering::Relaxed);
    }

    pub fn stats(&self) -> ConnPoolStats {
        let mut idle_connections = 0usize;
        for item in self.buckets.iter() {
            idle_connections += item.value().lock().len();
        }
        ConnPoolStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            returned: self.returned.load(Ordering::Relaxed),
            evicted_expired_or_closed: self.evicted.load(Ordering::Relaxed),
            idle_connections,
            tracked_hosts: self.buckets.len(),
        }
    }

    pub fn render_prometheus(&self) -> String {
        let st = self.stats();
        let mut out = String::with_capacity(384);
        out.push_str("# HELP ferry_conn_pool_hits_total Reused upstream keep-alive connections\n");
        out.push_str("# TYPE ferry_conn_pool_hits_total counter\n");
        out.push_str(&format!("ferry_conn_pool_hits_total {}\n", st.hits));
        out.push_str("# HELP ferry_conn_pool_misses_total Newly dialed upstream connections\n");
        out.push_str("# TYPE ferry_conn_pool_misses_total counter\n");
        out.push_str(&format!("ferry_conn_pool_misses_total {}\n", st.misses));
        out.push_str("# HELP ferry_conn_pool_idle_connections Currently parked idle keep-alive connections\n");
        out.push_str("# TYPE ferry_conn_pool_idle_connections gauge\n");
        out.push_str(&format!(
            "ferry_conn_pool_idle_connections {}\n",
            st.idle_connections
        ));
        out
    }
}

pub fn has_connection_close(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|s| {
            s.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("close"))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn test_connection_close_detection_and_pool_metrics() {
        let mut hdrs = HeaderMap::new();
        assert!(!has_connection_close(&hdrs));

        hdrs.insert(header::CONNECTION, HeaderValue::from_static("keep-alive"));
        assert!(!has_connection_close(&hdrs));

        hdrs.insert(
            header::CONNECTION,
            HeaderValue::from_static("keep-alive, Close"),
        );
        assert!(has_connection_close(&hdrs));

        let pool = HttpKeepAlivePool::default();
        assert!(pool.checkout("127.0.0.1:8080").is_none());
        pool.record_miss();
        let st = pool.stats();
        assert_eq!(st.hits, 0);
        assert_eq!(st.misses, 1);
        assert_eq!(st.idle_connections, 0);
        assert!(pool
            .render_prometheus()
            .contains("ferry_conn_pool_misses_total 1"));
    }
}
