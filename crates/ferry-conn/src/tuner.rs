use socket2::{SockRef, TcpKeepalive};
use std::time::Duration;
use tokio::net::TcpStream;

#[derive(Debug, Clone)]
pub struct SocketTuneConfig {
    pub tcp_nodelay: bool,
    pub keepalive_idle_secs: u64,
    pub keepalive_interval_secs: u64,
    pub keepalive_retries: u32,
}

impl Default for SocketTuneConfig {
    fn default() -> Self {
        Self {
            tcp_nodelay: true,
            keepalive_idle_secs: 60,
            keepalive_interval_secs: 15,
            keepalive_retries: 3,
        }
    }
}

/// Applies cross-platform OS-level TCP parameters (`TCP_NODELAY` & `SO_KEEPALIVE` dead-peer detection)
/// without shrinking kernel `SO_RCVBUF`/`SO_SNDBUF` auto-tuning windows.
#[derive(Debug, Clone, Default)]
pub struct SocketTuner {
    cfg: SocketTuneConfig,
}

impl SocketTuner {
    pub fn new(cfg: SocketTuneConfig) -> Self {
        Self { cfg }
    }

    pub fn config(&self) -> &SocketTuneConfig {
        &self.cfg
    }

    pub fn tune_tcp(&self, stream: &TcpStream) {
        let _ = stream.set_nodelay(self.cfg.tcp_nodelay);
        if self.cfg.keepalive_idle_secs > 0 {
            let sock = SockRef::from(stream);
            let ka = TcpKeepalive::new()
                .with_time(Duration::from_secs(self.cfg.keepalive_idle_secs))
                .with_interval(Duration::from_secs(
                    self.cfg.keepalive_interval_secs.max(1),
                ));
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
            let ka = if self.cfg.keepalive_retries > 0 {
                ka.with_retries(self.cfg.keepalive_retries)
            } else {
                ka
            };
            let _ = sock.set_tcp_keepalive(&ka);
        }
    }
}
