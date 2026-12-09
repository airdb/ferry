use crate::tls::{parse_tls_client_hello, TlsFingerprint};
use bytes::{Bytes, BytesMut};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

/// Zero-copy replay stream wrapper: yields `prefix` bytes first on `AsyncRead`,
/// then delegates all subsequent reads and all writes directly to `inner`.
pub struct PrefixedStream<S> {
    prefix: Bytes,
    pos: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: Bytes, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }

    pub fn prefix(&self) -> &[u8] {
        &self.prefix
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let rem = &self.prefix[self.pos..];
            let to_copy = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..to_copy]);
            self.pos += to_copy;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Pre-read the initial TLS `ClientHello` record (capped at `16KB`) from `stream`,
/// compute `JA3` & `JA4` in pure memory, and return a `PrefixedStream` that replays
/// the exact bytes seamlessly into `tokio_rustls::TlsAcceptor` or an upstream tunnel!
pub async fn peek_tls_client_hello<S>(
    mut stream: S,
    timeout: Duration,
) -> (PrefixedStream<S>, Option<TlsFingerprint>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf = BytesMut::with_capacity(2048);
    let _ = tokio::time::timeout(timeout, async {
        // Read initial chunk (at least 5-byte TLS record header)
        while buf.len() < 5 {
            match stream.read_buf(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {
                    // Non-TLS traffic -> stop immediately and replay untouched
                    if buf[0] != 0x16 {
                        return;
                    }
                }
            }
        }
        if buf[0] != 0x16 {
            return;
        }
        let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
        let target_len = (5 + rec_len).min(16384);
        while buf.len() < target_len {
            match stream.read_buf(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    })
    .await;

    let fp = parse_tls_client_hello(&buf);
    (PrefixedStream::new(buf.freeze(), stream), fp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::build_synthetic_client_hello;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn test_prefixed_stream_peeks_ja4_and_replays_identical_bytes() {
        let hello = build_synthetic_client_hello(
            Some("secure.acme.test"),
            Some("h2"),
            true,
            &[0x1301, 0x1302],
            &[0x000a, 0x0033],
        );
        let mut expected = hello.clone();
        expected.extend_from_slice(b"application-bytes-after-hello");

        let (mut client, server) = tokio::io::duplex(8192);
        let to_send = expected.clone();
        tokio::spawn(async move {
            client.write_all(&to_send).await.unwrap();
            client.shutdown().await.unwrap();
        });

        let (mut replayed, fp_opt) = peek_tls_client_hello(server, Duration::from_secs(1)).await;
        let fp = fp_opt.expect("should parse ClientHello");
        assert_eq!(fp.sni.as_deref(), Some("secure.acme.test"));
        assert!(fp.ja4.starts_with("t13d0206h2_"));

        // Verify downstream consumer (e.g. Rustls or Egress CONNECT upstream) receives 100% identical byte stream!
        let mut received = Vec::new();
        replayed.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, expected);
    }
}
