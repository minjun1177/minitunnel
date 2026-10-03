//! A single connection type that covers both plaintext TCP and TLS.

use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

/// Anything we can tunnel over. `Unpin` is a supertrait so that `dyn AsyncStream`
/// itself is `Unpin`, which lets `Box<dyn AsyncStream>` be used directly with
/// `copy_bidirectional` and `tokio::io::split`.
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

/// A tunnel connection, TLS or plaintext.
pub type Conn = Box<dyn AsyncStream>;

/// Probe an idle tunnel socket after this long, then every `KEEPALIVE_INTERVAL`.
/// Well under the idle timeout of a typical NAT or stateful firewall, so the
/// flow stays mapped and a peer that vanished is noticed in about a minute.
const KEEPALIVE_IDLE: Duration = Duration::from_secs(30);
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// Prepares a tunnel socket: no Nagle delay, and keepalive so that a worker
/// parked for hours either stays reachable or fails loudly.
///
/// Without this a router silently dropping the idle flow leaves both sides
/// believing the connection is fine: the server writes `start` into a black
/// hole and the external request never reaches the client.
pub fn tune(tcp: &TcpStream) {
    let _ = tcp.set_nodelay(true);
    let ka = socket2::TcpKeepalive::new().with_time(KEEPALIVE_IDLE).with_interval(KEEPALIVE_INTERVAL);
    // Windows takes the time and interval but has no per-socket retry count.
    #[cfg(not(windows))]
    let ka = ka.with_retries(3);
    let _ = socket2::SockRef::from(tcp).set_tcp_keepalive(&ka);
}
