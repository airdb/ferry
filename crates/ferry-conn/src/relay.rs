use crate::admission::TenantPermit;
use crate::registry::{KillReason, TrackedConn};
use bytes::Bytes;
use hyper::body::{Body, Frame};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::watch;

#[derive(Debug, Clone)]
pub struct RelayConfig {
    /// Per-direction buffer size in bytes (default `4096` = 4KB; 8KB total per active bidirectional tunnel)
    pub buffer_size_bytes: usize,
    pub idle_timeout_secs: u64,
    pub max_lifetime_secs: u64,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            buffer_size_bytes: 4096,
            idle_timeout_secs: 300,
            max_lifetime_secs: 0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RelayOutcome {
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub close_reason: String,
}

struct HalfPipe {
    buf: Box<[u8]>,
    pos: usize,
    cap: usize,
    read_done: bool,
    shutdown_done: bool,
}

impl HalfPipe {
    fn new(buf_size: usize) -> Self {
        Self {
            buf: vec![0u8; buf_size.clamp(512, 65536)].into_boxed_slice(),
            pos: 0,
            cap: 0,
            read_done: false,
            shutdown_done: false,
        }
    }

    fn poll_pump<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        mut reader: Pin<&mut R>,
        mut writer: Pin<&mut W>,
        mut on_chunk: impl FnMut(&[u8]),
    ) -> Poll<io::Result<()>>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        loop {
            // 1. Drain any buffered bytes to writer
            while self.pos < self.cap {
                match writer.as_mut().poll_write(cx, &self.buf[self.pos..self.cap]) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "write zero byte into peer",
                        )));
                    }
                    Poll::Ready(Ok(n)) => {
                        self.pos += n;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }

            // 2. If all buffered bytes flushed, flush writer or read next chunk
            if self.read_done {
                if !self.shutdown_done {
                    match writer.as_mut().poll_shutdown(cx) {
                        Poll::Ready(Ok(())) => {
                            self.shutdown_done = true;
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                return Poll::Ready(Ok(()));
            }

            self.pos = 0;
            self.cap = 0;
            let mut rbuf = ReadBuf::new(&mut self.buf);
            match reader.as_mut().poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let n = rbuf.filled().len();
                    if n == 0 {
                        self.read_done = true;
                    } else {
                        self.cap = n;
                        on_chunk(&self.buf[..n]);
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    // Flush pending data before sleeping on read
                    let _ = writer.as_mut().poll_flush(cx);
                    return Poll::Pending;
                }
            }
        }
    }
}

/// Bidirectional stream relay compatible with `TcpStream`, `TlsStream`, and `hyper::upgrade::Upgraded`:
/// - Uses compact configurable buffers (`4KB` per direction by default -> ~400MB at 50,000 concurrent tunnels).
/// - Flushes `bytes_in` / `bytes_out` and `last_active_epoch_sec` into `ConnRegistry` **in real time** while open.
/// - Reacts immediately to `kill_rx` (`ferry-ctl conn kill`, `IdleReaper`, `SecurityLockdown`) and `hard_stop_rx`.
pub async fn relay_bidirectional_managed<A, B>(
    client_io: &mut A,
    upstream_io: &mut B,
    tracked: &TrackedConn,
    cfg: &RelayConfig,
    hard_stop_rx: watch::Receiver<bool>,
) -> RelayOutcome
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    relay_bidirectional_managed_with_sniff(
        client_io,
        upstream_io,
        tracked,
        cfg,
        hard_stop_rx,
        |_| {},
    )
    .await
}

/// Bidirectional stream relay with a zero-blocking `on_first_client_chunk` callback
/// (used by Egress `HTTPS CONNECT` and L4 TCP to passively extract TLS `ClientHello` `JA3`/`JA4`
/// without delaying server-first protocols or performing MITM decryption).
pub async fn relay_bidirectional_managed_with_sniff<A, B, F>(
    client_io: &mut A,
    upstream_io: &mut B,
    tracked: &TrackedConn,
    cfg: &RelayConfig,
    mut hard_stop_rx: watch::Receiver<bool>,
    mut on_first_client_chunk: F,
) -> RelayOutcome
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
    F: FnMut(&[u8]),
{
    let mut c_to_u = HalfPipe::new(cfg.buffer_size_bytes);
    let mut u_to_c = HalfPipe::new(cfg.buffer_size_bytes);
    let mut kill_rx = tracked.subscribe_kill();
    let mut first_client_seen = false;

    let pre_killed = *kill_rx.borrow();
    if let Some(reason) = pre_killed {
        let _ = client_io.shutdown().await;
        let _ = upstream_io.shutdown().await;
        return RelayOutcome {
            bytes_in: tracked.bytes_in(),
            bytes_out: tracked.bytes_out(),
            close_reason: format!("killed:{}", reason.as_str()),
        };
    }

    enum ExitKind {
        Io(io::Result<()>),
        Killed(KillReason),
        HardStop,
    }

    let exit = {
        let pump_fut = std::future::poll_fn(|cx| {
            let a_done = c_to_u.poll_pump(
                cx,
                Pin::new(&mut *client_io),
                Pin::new(&mut *upstream_io),
                |chunk| {
                    if !first_client_seen {
                        first_client_seen = true;
                        on_first_client_chunk(chunk);
                    }
                    tracked.add_bytes_in(chunk.len() as u64);
                },
            );
            let b_done = u_to_c.poll_pump(
                cx,
                Pin::new(&mut *upstream_io),
                Pin::new(&mut *client_io),
                |chunk| tracked.add_bytes_out(chunk.len() as u64),
            );
            match (a_done, b_done) {
                (Poll::Ready(Err(e)), _) | (_, Poll::Ready(Err(e))) => Poll::Ready(Err(e)),
                (Poll::Ready(Ok(())), Poll::Ready(Ok(()))) => Poll::Ready(Ok(())),
                _ => Poll::Pending,
            }
        });

        tokio::select! {
            res = pump_fut => ExitKind::Io(res),
            _ = kill_rx.changed() => {
                let reason = (*kill_rx.borrow()).unwrap_or(KillReason::AdminKill);
                ExitKind::Killed(reason)
            }
            _ = hard_stop_rx.changed() => {
                ExitKind::HardStop
            }
        }
    };

    let close_reason = match exit {
        ExitKind::Io(Ok(())) => "eof_clean".to_string(),
        ExitKind::Io(Err(e)) => format!("io_error:{}", e.kind()),
        ExitKind::Killed(reason) => {
            let _ = client_io.shutdown().await;
            let _ = upstream_io.shutdown().await;
            format!("killed:{}", reason.as_str())
        }
        ExitKind::HardStop => {
            let _ = client_io.shutdown().await;
            let _ = upstream_io.shutdown().await;
            "killed:drain_timeout".to_string()
        }
    };

    RelayOutcome {
        bytes_in: tracked.bytes_in(),
        bytes_out: tracked.bytes_out(),
        close_reason,
    }
}

/// Wraps an HTTP streaming response `Body` (e.g. AI LLM SSE / MCP `BufferingMode::Streaming`)
/// so long-running SSE streams appear live in `ConnRegistry`, report real-time `bytes_out`,
/// hold their `ConnPermit` until stream end, and terminate immediately on `ferry-ctl conn kill`!
pub struct TrackedStreamBody<B> {
    inner: B,
    tracked: TrackedConn,
    _tenant_permit: Option<TenantPermit>,
    kill_waiter: Pin<Box<dyn Future<Output = ()> + Send + Sync>>,
}

impl<B> TrackedStreamBody<B> {
    pub fn new(inner: B, tracked: TrackedConn, tenant_permit: Option<TenantPermit>) -> Self {
        let mut rx = tracked.subscribe_kill();
        let kill_waiter = Box::pin(async move {
            while rx.borrow().is_none() {
                if rx.changed().await.is_err() {
                    std::future::pending::<()>().await;
                }
            }
        });
        Self {
            inner,
            tracked,
            _tenant_permit: tenant_permit,
            kill_waiter,
        }
    }
}

impl<B> Body for TrackedStreamBody<B>
where
    B: Body<Data = Bytes> + Unpin,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        // Immediate wakeup & stream termination if killed by admin / reaper / lockdown!
        if self.kill_waiter.as_mut().poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        let this = self.as_mut().get_mut();
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    this.tracked.add_bytes_out(data.len() as u64);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            other => other,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::{ConnProtocol, ConnRegistry, KillFilter, RegisterConnSpec};
    use ferry_core::TrafficDirection;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn test_managed_relay_live_byte_accounting_and_instant_admin_kill() {
        let reg = Arc::new(ConnRegistry::new());
        let tracked = reg.register(RegisterConnSpec {
            protocol: ConnProtocol::WebSocket,
            direction: TrafficDirection::Ingress,
            listener: "http_8080".into(),
            tenant: "acme".into(),
            route_or_policy: Some("ws".into()),
            client_ip: "203.0.113.5".parse().unwrap(),
            auth_user: None,
            target: "10.0.0.2:8080".into(),
            ja4: None,
        });
        let cid = tracked.conn_id;

        let (mut client_ext, mut client_proxy) = tokio::io::duplex(8192);
        let (mut upstream_proxy, mut upstream_ext) = tokio::io::duplex(8192);
        let (_stop_tx, stop_rx) = watch::channel(false);

        let relay_handle = tokio::spawn(async move {
            relay_bidirectional_managed(
                &mut client_proxy,
                &mut upstream_proxy,
                &tracked,
                &RelayConfig::default(),
                stop_rx,
            )
            .await
        });

        // Send bytes while connection stays OPEN -> verify live byte visibility in ConnRegistry!
        client_ext.write_all(b"hello-ws-frame").await.unwrap();
        let mut rbuf = [0u8; 64];
        let n = upstream_ext.read(&mut rbuf).await.unwrap();
        assert_eq!(&rbuf[..n], b"hello-ws-frame");

        upstream_ext.write_all(b"server-push-event").await.unwrap();
        let n2 = client_ext.read(&mut rbuf).await.unwrap();
        assert_eq!(&rbuf[..n2], b"server-push-event");

        // While connection is STILL open, query ConnRegistry!
        let live = reg.list(None, None, None, None, None, 10);
        assert_eq!(live.len(), 1);
        assert_eq!(live[0].conn_id, cid);
        assert_eq!(live[0].bytes_in, 14);
        assert_eq!(live[0].bytes_out, 17);

        // Now kill connection in-flight via ConnRegistry!
        let killed = reg.kill_matching(
            &KillFilter {
                conn_id: Some(cid),
                ..Default::default()
            },
            KillReason::AdminKill,
        );
        assert_eq!(killed, 1);

        let outcome = relay_handle.await.unwrap();
        assert_eq!(outcome.close_reason, "killed:admin_kill");
        assert_eq!(outcome.bytes_in, 14);
        assert_eq!(outcome.bytes_out, 17);
        assert_eq!(reg.len(), 0);
    }

    struct MockSseBody {
        rx: tokio::sync::mpsc::Receiver<Bytes>,
    }

    impl Body for MockSseBody {
        type Data = Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            self.rx
                .poll_recv(cx)
                .map(|opt| opt.map(|b| Ok(Frame::data(b))))
        }
    }

    #[tokio::test]
    async fn test_tracked_stream_body_sse_bytes_tenant_permit_and_instant_kill() {
        use crate::admission::{ConnAdmission, ConnLimits, ConnRejectLevel};
        use std::collections::HashMap;
        use std::future::poll_fn;

        let mut tenant_limits = HashMap::new();
        tenant_limits.insert("ai_tenant".into(), 1);
        let adm = Arc::new(ConnAdmission::new(ConnLimits {
            tenant_limits,
            ..ConnLimits::default()
        }));
        let tp = adm.try_acquire_tenant("ai_tenant").unwrap();
        // While SSE stream holds TenantPermit, 2nd concurrent tenant slot is blocked!
        assert_eq!(
            adm.try_acquire_tenant("ai_tenant").err(),
            Some(ConnRejectLevel::Tenant)
        );

        let reg = Arc::new(ConnRegistry::new());
        let tracked = reg.register(RegisterConnSpec {
            protocol: ConnProtocol::SseStream,
            direction: TrafficDirection::Ingress,
            listener: "http_8080".into(),
            tenant: "ai_tenant".into(),
            route_or_policy: Some("llm_sse".into()),
            client_ip: "203.0.113.8".parse().unwrap(),
            auth_user: None,
            target: "10.0.0.9:8000".into(),
            ja4: None,
        });
        let cid = tracked.conn_id;

        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let mut sse_body = TrackedStreamBody::new(MockSseBody { rx }, tracked, tp);

        tx.send(Bytes::from_static(b"data: token-1\n\n"))
            .await
            .unwrap();
        let frame1 = poll_fn(|cx| Pin::new(&mut sse_body).poll_frame(cx))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(frame1.data_ref().unwrap().len(), 15);
        assert_eq!(reg.list(Some("sse"), None, None, None, None, 5)[0].bytes_out, 15);

        // Kill SSE stream in-flight while `tx` is still open!
        assert_eq!(
            reg.kill_matching(
                &KillFilter {
                    conn_id: Some(cid),
                    ..Default::default()
                },
                KillReason::AdminKill
            ),
            1
        );
        let terminated = poll_fn(|cx| Pin::new(&mut sse_body).poll_frame(cx)).await;
        assert!(terminated.is_none());

        drop(sse_body);
        assert_eq!(reg.len(), 0);
        // TenantPermit released automatically upon stream drop!
        assert!(adm.try_acquire_tenant("ai_tenant").is_ok());
    }
}
