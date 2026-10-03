//! Live counters and the status endpoint behind `minitunnel status`.
//!
//! Byte counts are taken as the bytes flow rather than when a connection ends,
//! so a long-lived tunnel still reports useful numbers.

use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

#[derive(Debug)]
pub struct Stats {
    /// This instance's own id.
    pub id: String,
    /// Client only: the id of the server it is attached to.
    pub server_id: std::sync::Mutex<Option<String>>,
    /// Client: the control channel is up. Server: at least one client is bound.
    pub up: AtomicBool,
    /// Clients currently attached (server side).
    pub clients: AtomicU64,
    /// Public ports currently bound (server side).
    pub ports: AtomicU64,
    /// Proxied connections in flight.
    pub active: AtomicU64,
    /// Proxied connections since start.
    pub total: AtomicU64,
    /// Bytes travelling from the outside world into the tunnel.
    pub bytes_in: AtomicU64,
    /// Bytes travelling from the tunnel back out.
    pub bytes_out: AtomicU64,
    started: Instant,
}

impl Default for Stats {
    fn default() -> Self {
        Stats {
            id: String::new(),
            server_id: std::sync::Mutex::new(None),
            up: AtomicBool::new(false),
            clients: AtomicU64::new(0),
            ports: AtomicU64::new(0),
            active: AtomicU64::new(0),
            total: AtomicU64::new(0),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            started: Instant::now(),
        }
    }
}

impl Stats {
    pub fn new(id: String) -> Arc<Stats> {
        Arc::new(Stats { id, ..Default::default() })
    }

    /// Renders a JSON snapshot. Hand-rolled to avoid a serde round trip for
    /// eight numbers.
    pub fn snapshot_json(&self, role: &str) -> String {
        format!(
            concat!(
                "{{\"role\":\"{}\",\"id\":\"{}\",\"server_id\":\"{}\",",
                "\"up\":{},\"uptime_secs\":{},\"clients\":{},",
                "\"ports\":{},\"active\":{},\"total\":{},\"bytes_in\":{},\"bytes_out\":{}}}"
            ),
            role,
            self.id,
            self.server_id.lock().unwrap().clone().unwrap_or_default(),
            self.up.load(Ordering::Relaxed),
            self.started.elapsed().as_secs(),
            self.clients.load(Ordering::Relaxed),
            self.ports.load(Ordering::Relaxed),
            self.active.load(Ordering::Relaxed),
            self.total.load(Ordering::Relaxed),
            self.bytes_in.load(Ordering::Relaxed),
            self.bytes_out.load(Ordering::Relaxed),
        )
    }

    /// One-line summary for periodic logging.
    pub fn summary(&self, role: &str) -> String {
        format!(
            "{role}: {} | clients {} | ports {} | conns {} active, {} total | in {} | out {}",
            if self.up.load(Ordering::Relaxed) { "up" } else { "down" },
            self.clients.load(Ordering::Relaxed),
            self.ports.load(Ordering::Relaxed),
            self.active.load(Ordering::Relaxed),
            self.total.load(Ordering::Relaxed),
            human_bytes(self.bytes_in.load(Ordering::Relaxed)),
            human_bytes(self.bytes_out.load(Ordering::Relaxed)),
        )
    }
}

/// Pulls one value out of our own fixed-shape snapshot JSON.
pub fn json_field(body: &str, name: &str) -> String {
    body.split(&format!("\"{name}\":"))
        .nth(1)
        .map(|rest| {
            rest.trim_start_matches('"')
                .chars()
                .take_while(|c| *c != ',' && *c != '}' && *c != '"')
                .collect::<String>()
        })
        .unwrap_or_default()
}

pub fn json_num(body: &str, name: &str) -> u64 {
    json_field(body, name).parse().unwrap_or(0)
}

pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

/// Wraps a stream so every byte read and written lands in the counters.
/// Reads count as inbound, writes as outbound.
pub struct Counted<S> {
    inner: S,
    stats: Arc<Stats>,
}

impl<S> Counted<S> {
    pub fn new(inner: S, stats: Arc<Stats>) -> Self {
        Counted { inner, stats }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &r {
            let n = buf.filled().len().saturating_sub(before);
            self.stats.bytes_in.fetch_add(n as u64, Ordering::Relaxed);
        }
        r
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &r {
            self.stats.bytes_out.fetch_add(*n as u64, Ordering::Relaxed);
        }
        r
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Binds the status listener, returning it with the address actually assigned
/// (which matters when port 0 was requested).
pub async fn bind_status(addr: &str) -> Option<(TcpListener, String)> {
    match TcpListener::bind(addr).await {
        Ok(l) => {
            let actual = l
                .local_addr()
                .map(|a| a.to_string())
                .unwrap_or_else(|_| addr.to_string());
            Some((l, actual))
        }
        Err(e) => {
            crate::log!("status endpoint disabled: cannot bind {addr}: {e}");
            None
        }
    }
}

/// Serves the snapshot over HTTP. Bind to loopback unless you really want the
/// numbers to be public: the endpoint has no authentication.
pub async fn serve_status(ln: TcpListener, stats: Arc<Stats>, role: &'static str) {
    loop {
        let Ok((mut sock, _)) = ln.accept().await else { return };
        let body = stats.snapshot_json(role);
        tokio::spawn(async move {
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
            let _ = sock.shutdown().await;
        });
    }
}

/// Fetches a snapshot from a running instance's status endpoint.
pub async fn fetch_status(addr: &str) -> anyhow::Result<String> {
    use tokio::io::AsyncReadExt;
    let mut s = TcpStream::connect(addr).await?;
    s.write_all(format!("GET / HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n").as_bytes())
        .await?;
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await?;
    let text = String::from_utf8_lossy(&buf);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_else(|| text.to_string());
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_byte_sizes() {
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(2048), "2.0 KiB");
        assert_eq!(human_bytes(5 * 1024 * 1024), "5.0 MiB");
    }

    #[test]
    fn snapshot_is_valid_json_shape() {
        let s = Stats::default();
        s.clients.store(2, Ordering::Relaxed);
        s.bytes_in.store(4096, Ordering::Relaxed);
        let j = s.snapshot_json("server");
        assert!(j.starts_with('{') && j.ends_with('}'));
        assert!(j.contains("\"role\":\"server\""));
        assert!(j.contains("\"clients\":2"));
        assert!(j.contains("\"bytes_in\":4096"));
    }
}
