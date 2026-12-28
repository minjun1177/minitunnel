//! QUIC transport between client and server (`--quic`).
//!
//! One QUIC connection carries a whole client session: the control channel
//! and every worker are bidirectional streams on it, so a worker costs no
//! handshake. Each stream is handed out as an ordinary `Conn`, which keeps
//! the wire protocol and everything above it unaware of the transport.

use crate::stream::Conn;
use anyhow::{anyhow, Context, Result};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{IdleTimeout, TransportConfig, VarInt};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

/// Announced in the handshake: on the wire the tunnel looks like HTTP/3.
pub const ALPN: &[u8] = b"h3";

/// Ping a quiet connection this often. It keeps NAT mappings alive and stands
/// in for the TCP keepalive `stream::tune` sets on the TCP transport.
const KEEPALIVE: Duration = Duration::from_secs(10);
/// A peer silent this long (in ms) is gone, and so is every stream on it.
const IDLE_TIMEOUT_MS: u32 = 30_000;
/// Each visitor holds one stream, so this sits far above any per-port cap.
const MAX_STREAMS: u32 = 4096;

fn transport() -> Arc<TransportConfig> {
    let mut t = TransportConfig::default();
    t.keep_alive_interval(Some(KEEPALIVE))
        .max_idle_timeout(Some(IdleTimeout::from(VarInt::from_u32(IDLE_TIMEOUT_MS))))
        .max_concurrent_bidi_streams(VarInt::from_u32(MAX_STREAMS));
    Arc::new(t)
}

/// Opens the server's QUIC endpoint on `addr`.
pub fn server_endpoint(addr: SocketAddr, mut tls: rustls::ServerConfig) -> Result<quinn::Endpoint> {
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let crypto = QuicServerConfig::try_from(tls).context("TLS config unusable for QUIC")?;
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    cfg.transport_config(transport());
    quinn::Endpoint::server(cfg, addr).with_context(|| format!("listen on udp {addr}"))
}

/// Head start each resolved address gets over the next (RFC 8305 suggests it).
const DIAL_STAGGER: Duration = Duration::from_millis(250);

/// Dials `server` over QUIC. The endpoint is returned with the connection and
/// must be kept alive as long as the connection is in use.
pub async fn connect(
    server: &str,
    sni: &str,
    mut tls: rustls::ClientConfig,
    wait: Duration,
) -> Result<(quinn::Endpoint, quinn::Connection)> {
    let attempt = async {
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host(server).await?.collect();
        if addrs.is_empty() {
            return Err(anyhow!("{server} resolves to no address"));
        }
        tls.alpn_protocols = vec![ALPN.to_vec()];
        let mut cfg = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
        cfg.transport_config(transport());
        dial_any(&addrs, sni, cfg, wait).await
    };
    attempt.await.map_err(|e| {
        anyhow!(
            "QUIC connection to {server} failed: {e:#} \
             (UDP may be blocked on this network; drop --quic to use TCP)"
        )
    })
}

/// Dials every address, each a little after the one before, and keeps the
/// first to answer. A name can resolve to IPv6 while the server listens on
/// IPv4 only, and over UDP nothing reports that, so waiting out one address
/// before trying the next would cost the whole timeout.
async fn dial_any(
    addrs: &[SocketAddr],
    sni: &str,
    cfg: quinn::ClientConfig,
    wait: Duration,
) -> Result<(quinn::Endpoint, quinn::Connection)> {
    let mut dials = tokio::task::JoinSet::new();
    for (i, &addr) in addrs.iter().enumerate() {
        let (sni, cfg) = (sni.to_string(), cfg.clone());
        dials.spawn(async move {
            tokio::time::sleep(DIAL_STAGGER * i as u32).await;
            dial(addr, &sni, cfg, wait).await
        });
    }
    // The first error is the one reported: a refusal, such as a wrong server id,
    // arrives before the silence of another address times out.
    let mut first = None;
    // Returning drops the set, which cancels the dials still in flight.
    while let Some(done) = dials.join_next().await {
        match done.context("dialing task")? {
            Ok(up) => return Ok(up),
            Err(e) => _ = first.get_or_insert(e),
        }
    }
    Err(first.unwrap_or_else(|| anyhow!("no address to dial")))
}

async fn dial(
    addr: SocketAddr,
    sni: &str,
    cfg: quinn::ClientConfig,
    wait: Duration,
) -> Result<(quinn::Endpoint, quinn::Connection)> {
    // The local socket has to be of the same address family as the server.
    let local: SocketAddr = if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }.parse()?;
    let mut endpoint = quinn::Endpoint::client(local)?;
    endpoint.set_default_client_config(cfg);
    let conn = tokio::time::timeout(wait, endpoint.connect(addr, sni)?)
        .await
        .map_err(|_| anyhow!("no answer within {wait:?}"))??;
    Ok((endpoint, conn))
}

/// Opens a new stream on `conn` as a tunnel connection.
pub async fn open(conn: &quinn::Connection) -> Result<Conn> {
    let (send, recv) = conn.open_bi().await.context("opening a QUIC stream")?;
    Ok(Box::new(tokio::io::join(recv, send)))
}

/// Waits for the peer's next stream. `None` once the connection is gone.
pub async fn accept(conn: &quinn::Connection) -> Option<Conn> {
    let (send, recv) = conn.accept_bi().await.ok()?;
    Some(Box::new(tokio::io::join(recv, send)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{read_msg, write_msg, Msg};
    use crate::tlsutil;
    use std::collections::BTreeSet;
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    enum Pin {
        None,
        Right,
        Wrong,
    }

    /// Both ends of one QUIC connection over loopback. The endpoints are
    /// returned too: dropping one would tear its connection down.
    struct Pair {
        _server_ep: quinn::Endpoint,
        _client_ep: quinn::Endpoint,
        client: quinn::Connection,
        server: quinn::Connection,
    }

    async fn pair_on(bind: &str, pin: Pin) -> anyhow::Result<Pair> {
        tlsutil::init_crypto();
        let (tls, id) = tlsutil::server_config(None, None, None)?;
        let server_ep = server_endpoint(bind.parse::<SocketAddr>()?, tls)?;
        let addr = server_ep.local_addr()?;
        let pin_id = match pin {
            Pin::None => None,
            Pin::Right => Some(id),
            Pin::Wrong => Some("00000000".into()),
        };
        let cfg = tlsutil::client_config(None, pin_id, Arc::new(Mutex::new(None)))?;
        let target = addr.to_string();
        let (c, s) = tokio::join!(
            connect(&target, "localhost", cfg, Duration::from_secs(2)),
            tokio::time::timeout(Duration::from_secs(2), async {
                server_ep.accept().await.expect("endpoint open").await
            })
        );
        let (client_ep, client) = c?;
        let server = s??;
        Ok(Pair { _server_ep: server_ep, _client_ep: client_ep, client, server })
    }

    async fn pair(pin: Pin) -> anyhow::Result<Pair> {
        pair_on("127.0.0.1:0", pin).await
    }

    async fn control_then_ack(p: &Pair) {
        let mut up = open(&p.client).await.unwrap();
        write_msg(&mut up, &Msg::control("tok", vec![])).await.unwrap();
        let mut down = accept(&p.server).await.expect("the server sees the stream");
        let got = read_msg(&mut down).await.unwrap();
        assert_eq!(got.kind, "control");
        assert_eq!(got.auth, "tok");

        write_msg(&mut down, &Msg::ack_ok("s1", vec![8080])).await.unwrap();
        let ack = read_msg(&mut up).await.unwrap();
        assert!(ack.ok);
        assert_eq!(ack.sid, "s1");
        assert_eq!(ack.bound, vec![8080]);
    }

    #[tokio::test]
    async fn quic_stream_carries_protocol_frames_both_ways() {
        let p = pair(Pin::Right).await.expect("pinning the right id connects");
        control_then_ack(&p).await;
    }

    /// Each worker is its own stream on the one connection; none may be lost
    /// or mixed up with another.
    #[tokio::test]
    async fn many_streams_share_one_connection() {
        let p = pair(Pin::None).await.unwrap();
        let mut ups = Vec::new();
        for i in 0..20 {
            let mut c = open(&p.client).await.unwrap();
            write_msg(&mut c, &Msg::worker("tok", &format!("w{i}"))).await.unwrap();
            ups.push(c); // held open: dropping it would finish the stream
        }
        let mut seen = BTreeSet::new();
        for _ in 0..20 {
            let mut s = accept(&p.server).await.expect("a stream per worker");
            seen.insert(read_msg(&mut s).await.unwrap().sid);
        }
        let want: BTreeSet<String> = (0..20).map(|i| format!("w{i}")).collect();
        assert_eq!(seen, want);
    }

    #[tokio::test]
    async fn quic_refuses_a_server_with_the_wrong_id() {
        let err = pair(Pin::Wrong).await.err().expect("a wrong server id must not connect");
        let msg = format!("{err:#}");
        assert!(msg.contains("drop --quic"), "{msg}");
    }

    #[tokio::test]
    async fn connect_failure_suggests_dropping_quic() {
        // Bound but never read: datagrams go in and nothing ever answers.
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = silent.local_addr().unwrap().to_string();
        tlsutil::init_crypto();
        let cfg = tlsutil::client_config(None, None, Arc::new(Mutex::new(None))).unwrap();
        let res = tokio::time::timeout(
            Duration::from_secs(2),
            connect(&addr, "localhost", cfg, Duration::from_millis(300)),
        )
        .await
        .expect("the dial gives up on its own wait, well before 2 s");
        let msg = format!("{:#}", res.err().expect("nobody answered"));
        assert!(msg.contains("UDP may be blocked") && msg.contains("drop --quic"), "{msg}");
    }

    /// What a hostname with an unreachable first address comes down to.
    #[tokio::test]
    async fn a_silent_first_address_does_not_block_the_second() {
        tlsutil::init_crypto();
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let (tls, _) = tlsutil::server_config(None, None, None).unwrap();
        let server = server_endpoint("127.0.0.1:0".parse().unwrap(), tls).unwrap();
        let live = server.local_addr().unwrap();
        tokio::spawn(async move { server.accept().await.expect("endpoint open").await });

        let mut tls = tlsutil::client_config(None, None, Arc::new(Mutex::new(None))).unwrap();
        tls.alpn_protocols = vec![ALPN.to_vec()];
        let cfg = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
        let addrs = [silent.local_addr().unwrap(), live];
        let started = std::time::Instant::now();
        let (_ep, conn) = dial_any(&addrs, "localhost", cfg, Duration::from_secs(5))
            .await
            .expect("the second address answers");
        assert_eq!(conn.remote_address(), live);
        assert!(started.elapsed() < Duration::from_secs(3), "waited out the first address");
    }

    #[tokio::test]
    async fn quic_roundtrip_over_ipv6_loopback() {
        if std::net::UdpSocket::bind("[::1]:0").is_err() {
            eprintln!("no IPv6 loopback on this host; skipped");
            return;
        }
        let p = pair_on("[::1]:0", Pin::None).await.expect("an IPv6 server is reachable");
        control_then_ack(&p).await;
    }
}
