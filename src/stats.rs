//! Live counters and the status endpoint behind `minitunnel status`.
//!
//! Byte counts are taken as the bytes flow rather than when a connection ends,
//! so a long-lived tunnel still reports useful numbers.

use serde::{Deserialize, Serialize};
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

    pub fn snapshot(&self, role: &str) -> Snapshot {
        Snapshot {
            role: role.to_string(),
            id: self.id.clone(),
            server_id: self.server_id.lock().unwrap().clone().unwrap_or_default(),
            up: self.up.load(Ordering::Relaxed),
            uptime_secs: self.started.elapsed().as_secs(),
            clients: self.clients.load(Ordering::Relaxed),
            ports: self.ports.load(Ordering::Relaxed),
            active: self.active.load(Ordering::Relaxed),
            total: self.total.load(Ordering::Relaxed),
            bytes_in: self.bytes_in.load(Ordering::Relaxed),
            bytes_out: self.bytes_out.load(Ordering::Relaxed),
        }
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

/// What the status endpoint serves: one JSON object, keys in this order.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Snapshot {
    pub role: String,
    pub id: String,
    /// Empty on a server, and on a client that has not connected yet.
    pub server_id: String,
    pub up: bool,
    pub uptime_secs: u64,
    pub clients: u64,
    pub ports: u64,
    pub active: u64,
    pub total: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

impl Snapshot {
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("a snapshot is plain strings and numbers")
    }

    /// Reads a fetched body. The endpoint may belong to another build or not
    /// be minitunnel at all, so whatever does not parse reads as "down, zero".
    pub fn parse(body: &str) -> Snapshot {
        serde_json::from_str(body).unwrap_or_default()
    }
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

/// Serves the snapshot over HTTP on `addr` and returns the address actually
/// bound, which matters when it was left to an ephemeral loopback port. Bind
/// to loopback unless you really want the numbers to be public: the endpoint
/// has no authentication.
pub async fn serve_status(
    addr: Option<&str>,
    stats: Arc<Stats>,
    role: &'static str,
) -> Option<String> {
    let addr = addr.unwrap_or("127.0.0.1:0");
    let ln = match TcpListener::bind(addr).await {
        Ok(ln) => ln,
        Err(e) => {
            crate::log!("status endpoint disabled: cannot bind {addr}: {e}");
            return None;
        }
    };
    let actual = ln.local_addr().map(|a| a.to_string()).unwrap_or_else(|_| addr.to_string());
    tokio::spawn(async move {
        loop {
            // A failed accept (a connection that died in the backlog, a
            // moment without file descriptors) must not end the endpoint for
            // the rest of the process's life.
            let mut sock = match ln.accept().await {
                Ok((sock, _)) => sock,
                Err(_) => {
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                }
            };
            let stats = stats.clone();
            tokio::spawn(async move {
                // Take the request in before answering. Closing a socket that
                // still holds unread bytes sends a reset instead of a clean
                // close, and a reset can destroy the reply before the caller
                // has read it.
                if !read_request_head(&mut sock).await {
                    return;
                }
                let body = stats.snapshot(role).to_json();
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
    });
    Some(actual)
}

/// Reads up to the blank line that ends an HTTP request head. False when the
/// peer sent nothing usable in time, or far more than a request needs.
async fn read_request_head(sock: &mut TcpStream) -> bool {
    use tokio::io::AsyncReadExt;
    const MAX_HEAD: usize = 8 * 1024;
    let read = async {
        let mut head = Vec::new();
        let mut buf = [0u8; 1024];
        loop {
            let n = sock.read(&mut buf).await.ok()?;
            if n == 0 {
                return None;
            }
            head.extend_from_slice(&buf[..n]);
            if head.windows(4).any(|w| w == b"\r\n\r\n") || head.windows(2).any(|w| w == b"\n\n") {
                return Some(());
            }
            if head.len() > MAX_HEAD {
                return None;
            }
        }
    };
    matches!(tokio::time::timeout(std::time::Duration::from_secs(5), read).await, Ok(Some(())))
}

/// Logs a one-line summary every `secs` seconds; 0 is off.
pub fn log_every(secs: u64, stats: Arc<Stats>, role: &'static str) {
    if secs == 0 {
        return;
    }
    tokio::spawn(async move {
        let mut t = tokio::time::interval(std::time::Duration::from_secs(secs));
        t.tick().await; // the first tick fires immediately
        loop {
            t.tick().await;
            crate::log!("{}", stats.summary(role));
        }
    });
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
        let j = s.snapshot("server").to_json();
        assert!(j.starts_with("{\"role\":\"server\",\"id\":\"\",\"server_id\":\"\",\"up\":false,"));
        assert!(j.ends_with('}'));
        assert!(j.contains("\"role\":\"server\""));
        assert!(j.contains("\"clients\":2"));
        assert!(j.contains("\"bytes_in\":4096"));

        let back = Snapshot::parse(&j);
        assert_eq!((back.role.as_str(), back.clients, back.bytes_in), ("server", 2, 4096));
    }

    /// Every fetch gets the whole snapshot. The endpoint used to close the
    /// socket with the request still unread, which makes the kernel answer
    /// with a reset that can throw away the reply before it is read.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn every_fetch_gets_the_whole_snapshot() {
        let addr = serve_status(None, Stats::new("ab".repeat(32)), "server").await.unwrap();
        let mut tasks = Vec::new();
        for _ in 0..64 {
            let addr = addr.clone();
            tasks.push(tokio::spawn(async move {
                let mut failures = 0;
                for _ in 0..25 {
                    match fetch_status(&addr).await {
                        Ok(body) if Snapshot::parse(&body).role == "server" => {}
                        _ => failures += 1,
                    }
                }
                failures
            }));
        }
        let mut failures = 0;
        for t in tasks {
            failures += t.await.unwrap();
        }
        assert_eq!(failures, 0, "{failures} of 1600 fetches came back without a snapshot");
    }

    /// `status host:port` can be pointed at anything.
    #[test]
    fn a_body_that_is_not_a_snapshot_reads_as_down() {
        for body in ["", "<html>", "{\"up\":\"yes\"}"] {
            let s = Snapshot::parse(body);
            assert!(!s.up && s.total == 0 && s.id.is_empty(), "{body:?}");
        }
        assert!(Snapshot::parse("{\"up\":true,\"later_field\":1}").up);
    }
}
