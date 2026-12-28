//! Client side: sits behind the firewall next to the real service, makes only
//! outbound connections, and keeps a pool of idle workers parked at the server.

use crate::protocol::{read_msg, version_label, write_msg, Msg, Tunnel, PROTO_UDP, VERSION};
use crate::stream::Conn;
use crate::tlsutil;
use crate::identity;
use crate::proxy::Proxy;
use crate::stats::{Counted, Stats};
use crate::udp::{read_dgram, write_dgram, MAX_DATAGRAM, MAX_FLOWS};
use anyhow::{anyhow, bail, Context, Result};
use rustls::pki_types::ServerName;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::copy_bidirectional;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{watch, Mutex as AsyncMutex};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsConnector;

const DIAL_TIMEOUT: Duration = Duration::from_secs(15);
const LOCAL_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const PING_INTERVAL: Duration = Duration::from_secs(15);
const CONTROL_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// How long a stopping QUIC client waits for its goodbye to go out.
const QUIC_CLOSE_WAIT: Duration = Duration::from_secs(1);

pub struct ClientCfg {
    pub server: String,
    pub token: String,
    pub tunnels: Vec<Tunnel>,
    pub pool: usize,
    pub sni: String,
    pub pin_cert: Option<String>,
    pub no_tls: bool,
    /// Reach the server through this proxy instead of dialling it directly.
    pub proxy: Option<Proxy>,
    pub status_addr: Option<String>,
    pub no_status: bool,
    pub stats_interval: u64,
    /// Require the server's certificate to hash to this id (MITM protection
    /// without shipping a certificate file).
    pub server_id: Option<String>,
    /// Keep going when the server's version differs from ours.
    pub pass_version: bool,
    /// Reach the server over QUIC: one handshake per session, and every
    /// worker is a stream on that one connection.
    pub quic: bool,
}

/// A version disagreement will not fix itself by reconnecting, so it ends the
/// client instead of entering the retry loop.
#[derive(Debug)]
struct VersionMismatch(String);

impl std::fmt::Display for VersionMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for VersionMismatch {}

/// Everything a worker task needs, shared behind an `Arc`.
struct State {
    server: String,
    proxy: Option<Proxy>,
    token: String,
    pool: usize,
    /// remote TCP port -> local address
    tcp_routes: HashMap<u16, String>,
    /// remote UDP port -> local address
    udp_routes: HashMap<u16, String>,
    tls: Option<(TlsConnector, ServerName<'static>)>,
    /// The session's QUIC connection; workers open their streams on it.
    quic: Option<quinn::Connection>,
    sid: String,
    counts: Mutex<Counts>,
    stats: Arc<Stats>,
    /// Flipped to `true` when the control channel drops, so idle workers bail out.
    shutdown: watch::Sender<bool>,
}

#[derive(Default)]
struct Counts {
    ready: usize,   // idle and registered at the server
    pending: usize, // dialing or handshaking
    stopped: bool,
}

pub async fn run(cfg: ClientCfg) -> Result<()> {
    if cfg.quic {
        run_until(cfg, stop_requested()).await
    } else {
        serve(cfg, Arc::default()).await
    }
}

/// Runs the client until `stop` resolves, then tells the server over QUIC
/// that the session is over. On TCP the kernel does that when the process
/// dies; on UDP nothing does, and the server would hold this client's ports
/// until the idle timeout, locking out its own restart.
pub async fn run_until(cfg: ClientCfg, stop: impl std::future::Future<Output = ()>) -> Result<()> {
    let live: Arc<Mutex<Option<quinn::Endpoint>>> = Arc::default();
    tokio::select! {
        r = serve(cfg, live.clone()) => r,
        _ = stop => {
            let endpoint = live.lock().unwrap().take();
            if let Some(ep) = endpoint {
                ep.close(0u32.into(), b"client stopping");
                let _ = timeout(QUIC_CLOSE_WAIT, ep.wait_idle()).await;
            }
            Ok(())
        }
    }
}

/// Resolves on Ctrl+C, or on SIGTERM (`kill`, `systemctl stop`) on Unix.
async fn stop_requested() {
    async fn ctrl_c() {
        // Without a handler there is nothing to wait for; never resolve.
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
    #[cfg(unix)]
    if let Ok(mut term) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        tokio::select! {
            _ = term.recv() => {}
            _ = ctrl_c() => {}
        }
        return;
    }
    ctrl_c().await
}

/// The client proper: connects, serves, and reconnects for as long as it runs.
/// The QUIC endpoint in use, if any, is kept in `live` for `run_until`.
async fn serve(cfg: ClientCfg, live: Arc<Mutex<Option<quinn::Endpoint>>>) -> Result<()> {
    let id = identity::random_hex(32);
    let stats = Stats::new(id.clone());

    let status_bound = if cfg.no_status {
        None
    } else {
        crate::stats::serve_status(cfg.status_addr.as_deref(), stats.clone(), "client").await
    };
    let base_entry = identity::Entry {
        id: id.clone(),
        role: "client".into(),
        status_addr: status_bound.clone(),
        pid: std::process::id(),
        endpoint: cfg.server.clone(),
        server_id: None,
    };
    let _registration = identity::register(&base_entry);
    if let Some(a) = &status_bound {
        log!("status: minitunnel status {}   (endpoint http://{a})", identity::short(&id));
    }
    crate::stats::log_every(cfg.stats_interval, stats.clone(), "client");
    if let Some(p) = &cfg.proxy {
        log!("reaching {} through proxy {}", cfg.server, p.addr());
    }

    // Filled in by the TLS verifier with the id the server actually presented.
    let seen_id: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    if cfg.quic && cfg.no_tls {
        bail!("--quic needs TLS (QUIC always encrypts); drop --no-tls or --quic");
    }
    if cfg.quic && cfg.proxy.is_some() {
        bail!("--quic cannot go through --proxy: proxies carry TCP only; drop one of them");
    }
    let tls_cfg = if cfg.no_tls {
        None
    } else {
        Some(tlsutil::client_config(cfg.pin_cert.as_deref(), cfg.server_id.clone(), seen_id.clone())?)
    };
    // QUIC takes the rustls config as it is; TCP wraps it in a connector.
    let (tls, quic_tls) = match tls_cfg {
        Some(c) if cfg.quic => (None, Some(c)),
        Some(c) => (Some((TlsConnector::from(Arc::new(c)), tlsutil::server_name(&cfg.sni)?)), None),
        None => (None, None),
    };
    if cfg.quic {
        log!("reaching {} over QUIC (UDP)", cfg.server);
    }
    if let Some(want) = &cfg.server_id {
        log!("pinning server id {want}");
    }

    let mut backoff = Duration::from_secs(1);
    loop {
        match run_once(&cfg, &tls, &quic_tls, &stats, &seen_id, &base_entry, &live).await {
            Ok(()) => backoff = Duration::from_secs(1),
            Err(e) if e.is::<VersionMismatch>() => {
                stats.up.store(false, Ordering::Relaxed);
                return Err(e);
            }
            Err(e) => {
                stats.up.store(false, Ordering::Relaxed);
                log!("connection lost: {e:#}; reconnecting in {:?}", backoff);
                sleep(backoff).await;
                backoff = (backoff * 2).min(MAX_BACKOFF);
            }
        }
    }
}

/// Opens one connection to the server, wrapping it in TLS when enabled.
async fn dial(
    server: &str,
    proxy: &Option<Proxy>,
    tls: &Option<(TlsConnector, ServerName<'static>)>,
) -> Result<Conn> {
    let tcp = match proxy {
        Some(p) => {
            let (host, port) = split_hostport(server)?;
            timeout(DIAL_TIMEOUT, p.connect(host, port))
                .await
                .map_err(|_| anyhow!("timed out connecting through proxy {}", p.addr()))??
        }
        None => timeout(DIAL_TIMEOUT, TcpStream::connect(server))
            .await
            .map_err(|_| anyhow!("timed out connecting to {server}"))?
            .with_context(|| format!("connecting to {server}"))?,
    };
    crate::stream::tune(&tcp);
    match tls {
        None => Ok(Box::new(tcp)),
        Some((connector, name)) => {
            let s = timeout(DIAL_TIMEOUT, connector.connect(name.clone(), tcp))
                .await
                .map_err(|_| anyhow!("TLS handshake timed out"))?
                .context("TLS handshake")?;
            Ok(Box::new(s))
        }
    }
}

/// Remote port -> local address, for the tunnels of one transport.
fn routes(tunnels: &[Tunnel], udp: bool) -> HashMap<u16, String> {
    tunnels.iter().filter(|t| t.is_udp() == udp).map(|t| (t.rport, t.local.clone())).collect()
}

/// Splits "host:port", tolerating bracketed IPv6 literals.
pub fn split_hostport(addr: &str) -> Result<(&str, u16)> {
    let (host, port) = addr
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("server address {addr:?} needs a port"))?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let port: u16 = port
        .parse()
        .map_err(|_| anyhow!("invalid port in server address {addr:?}"))?;
    Ok((host, port))
}

/// Brings up the control channel and the worker pool, then blocks until the
/// control channel drops.
async fn run_once(
    cfg: &ClientCfg,
    tls: &Option<(TlsConnector, ServerName<'static>)>,
    quic_tls: &Option<rustls::ClientConfig>,
    stats: &Arc<Stats>,
    seen_id: &Arc<Mutex<Option<String>>>,
    base_entry: &identity::Entry,
    live: &Mutex<Option<quinn::Endpoint>>,
) -> Result<()> {
    // The endpoint is held for the whole session: its connection lives on it.
    let (_endpoint, quic, mut conn) = match quic_tls {
        Some(t) => {
            let (ep, q) = crate::quic::connect(&cfg.server, &cfg.sni, t.clone(), DIAL_TIMEOUT).await?;
            *live.lock().unwrap() = Some(ep.clone());
            let control = crate::quic::open(&q).await?;
            (Some(ep), Some(q), control)
        }
        None => (None, None, dial(&cfg.server, &cfg.proxy, tls).await?),
    };

    write_msg(&mut conn, &Msg::control(&cfg.token, cfg.tunnels.clone()))
        .await
        .context("sending control hello")?;
    let ack = read_msg(&mut conn).await.context("reading ack")?;
    // The server may have rejected us over the version; its message is the
    // more useful one then, so it is looked at before our own comparison.
    if !ack.ok && ack.error.starts_with("version mismatch") {
        return Err(VersionMismatch(format!("server rejected connection: {}", ack.error)).into());
    }
    if ack.version != VERSION {
        let theirs = version_label(&ack.version);
        if !cfg.pass_version {
            return Err(VersionMismatch(format!(
                "version mismatch: client {VERSION}, server {theirs} (use --pass-version to ignore)"
            ))
            .into());
        }
        if ack.ok {
            log!("server version {theirs} differs from client {VERSION}; continuing (--pass-version)");
        }
    }
    if !ack.ok {
        bail!("server rejected connection: {}", ack.error);
    }
    if !ack.error.is_empty() {
        log!("WARNING: {}", ack.error);
    }
    stats.up.store(true, Ordering::Relaxed);
    stats.clients.store(1, Ordering::Relaxed);
    stats.ports.store(ack.bound.len() as u64, Ordering::Relaxed);
    // Record which server we are attached to, so another tunnel on this machine
    // can be started with `--server <that id>` instead of an address.
    if let Some(sid) = seen_id.lock().unwrap().as_deref() {
        let mut e = base_entry.clone();
        e.server_id = Some(sid.to_string());
        identity::update(&e);
        *stats.server_id.lock().unwrap() = Some(sid.to_string());
    }
    match seen_id.lock().unwrap().as_deref() {
        Some(sid) => {
            log!(
                "connected to {} (server id {}); bound ports {:?}",
                cfg.server,
                identity::short(sid),
                ack.bound
            );
            // Said once: an unpinned client hands its token to whoever
            // answers, and the fix is a flag the log can spell out.
            static TOLD: AtomicBool = AtomicBool::new(false);
            if cfg.server_id.is_none() && !TOLD.swap(true, Ordering::Relaxed) {
                log!(
                    "server certificate is not verified; add --server-id {} to refuse any other server",
                    identity::short(sid)
                );
            }
        }
        None => log!("connected to {}; server bound ports {:?}", cfg.server, ack.bound),
    }
    for p in &ack.bound {
        for t in cfg.tunnels.iter().filter(|t| t.rport == *p) {
            log!("  tunnel: {} server:{p} -> {}", t.proto, t.local);
        }
    }

    let (shutdown, _) = watch::channel(false);
    let state = Arc::new(State {
        server: cfg.server.clone(),
        proxy: cfg.proxy.clone(),
        token: cfg.token.clone(),
        pool: cfg.pool,
        tcp_routes: routes(&cfg.tunnels, false),
        udp_routes: routes(&cfg.tunnels, true),
        tls: tls.clone(),
        quic: quic.clone(),
        sid: ack.sid,
        counts: Mutex::new(Counts::default()),
        stats: stats.clone(),
        shutdown,
    });
    refill(&state);

    let result = control_loop(conn, &state).await;
    if let Some(q) = &quic {
        // Ends every parked worker stream with the session, at once.
        q.close(0u32.into(), b"session over");
    }

    // Tear the pool down so stale workers do not linger against a dead session.
    state.counts.lock().unwrap().stopped = true;
    let _ = state.shutdown.send(true);
    stats.up.store(false, Ordering::Relaxed);
    stats.clients.store(0, Ordering::Relaxed);
    stats.ports.store(0, Ordering::Relaxed);
    result
}

/// Keeps the control channel alive with pings and returns when it drops.
async fn control_loop(conn: Conn, state: &Arc<State>) -> Result<()> {
    let (mut rh, mut wh) = tokio::io::split(conn);

    let pinger = async {
        loop {
            sleep(PING_INTERVAL).await;
            write_msg(&mut wh, &Msg::ping()).await?;
        }
    };

    let reader = async {
        loop {
            match timeout(CONTROL_IDLE_TIMEOUT, read_msg(&mut rh)).await {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => return Err(e),
                Err(_) => bail!("control channel idle for too long"),
            }
        }
    };

    // Top the pool up periodically in case dials were failing.
    let topper = async {
        loop {
            sleep(Duration::from_secs(2)).await;
            refill(state);
        }
    };

    tokio::select! {
        r = pinger => r,
        r = reader => r,
        r = topper => r,
    }
}

/// Spawns workers until `ready + pending` reaches the target pool size.
fn refill(state: &Arc<State>) {
    let mut c = state.counts.lock().unwrap();
    if c.stopped {
        return;
    }
    let have = c.ready + c.pending;
    for _ in have..state.pool {
        c.pending += 1;
        let s = state.clone();
        tokio::spawn(worker(s));
    }
}

/// Connects, registers as idle, answers probes until the server sends a start
/// signal, then services exactly one external connection. `refill` spawns its
/// replacement.
async fn worker(state: Arc<State>) {
    let mut shutdown = state.shutdown.subscribe();

    let dialed = match &state.quic {
        Some(q) => crate::quic::open(q).await,
        None => dial(&state.server, &state.proxy, &state.tls).await,
    };
    let mut conn = match dialed {
        Ok(mut c) => match write_msg(&mut c, &Msg::worker(&state.token, &state.sid)).await {
            Ok(()) => c,
            Err(_) => return fail_pending(&state).await,
        },
        Err(_) => return fail_pending(&state).await,
    };

    {
        let mut c = state.counts.lock().unwrap();
        c.pending -= 1;
        if c.stopped {
            return;
        }
        c.ready += 1;
    }

    // Wait for the server to assign work, answering its liveness probes in the
    // meantime. A worker that never says anything while parked is exactly the
    // one that turns out to be dead when a visitor finally needs it, so the
    // server pings and we answer; staying silent gets us dropped.
    // Checking the current value first closes the race against an early shutdown.
    let assigned = loop {
        if *shutdown.borrow_and_update() {
            break None;
        }
        let msg = tokio::select! {
            biased;
            _ = shutdown.changed() => break None,
            m = read_msg(&mut conn) => match m {
                Ok(m) => m,
                Err(_) => break None,
            },
        };
        match msg.kind.as_str() {
            "ping" => {
                if write_msg(&mut conn, &Msg::pong()).await.is_err() {
                    break None;
                }
            }
            "start" => break Some(msg),
            _ => break None,
        }
    };

    state.counts.lock().unwrap().ready -= 1;
    refill(&state); // we are leaving the idle pool; top it back up

    let Some(msg) = assigned else { return };

    if msg.proto == PROTO_UDP {
        let Some(local) = state.udp_routes.get(&msg.rport).cloned() else { return };
        serve_udp(conn, local, state.stats.clone()).await;
        return;
    }

    let Some(local) = state.tcp_routes.get(&msg.rport) else { return };
    let local_conn = match timeout(LOCAL_DIAL_TIMEOUT, TcpStream::connect(local)).await {
        Ok(Ok(s)) => s,
        _ => {
            log!("cannot reach local target {local}");
            return;
        }
    };
    let _ = local_conn.set_nodelay(true);
    state.stats.active.fetch_add(1, Ordering::Relaxed);
    state.stats.total.fetch_add(1, Ordering::Relaxed);
    // Counting the tunnel side keeps the direction labels identical to the
    // server's: reads carry outside traffic in, writes carry replies back out.
    let mut counted = Counted::new(conn, state.stats.clone());
    let mut local_conn = local_conn;
    let _ = copy_bidirectional(&mut counted, &mut local_conn).await;
    state.stats.active.fetch_sub(1, Ordering::Relaxed);
}

/// Services every UDP flow for one public port over a single tunnel connection.
/// Each flow id gets its own local socket, so the local service sees one
/// distinct source per remote peer.
async fn serve_udp(conn: Conn, local: String, stats: Arc<Stats>) {
    let (mut rh, wh) = tokio::io::split(conn);
    // Every flow's reader task writes back over the one tunnel connection, so
    // the write half is shared under a mutex to keep frames intact.
    let wh = Arc::new(AsyncMutex::new(wh));
    let mut flows: HashMap<u32, (Arc<UdpSocket>, JoinHandle<()>, Instant)> = HashMap::new();

    loop {
        let Ok((id, data)) = read_dgram(&mut rh).await else { break };
        stats.bytes_in.fetch_add(data.len() as u64, Ordering::Relaxed);

        if let Some(entry) = flows.get_mut(&id) {
            entry.2 = Instant::now();
            let _ = entry.0.send(&data).await;
            continue;
        }

        // New peer: bind an ephemeral local socket pointed at the target.
        if flows.len() >= MAX_FLOWS {
            let oldest = flows.iter().min_by_key(|(_, v)| v.2).map(|(k, _)| *k);
            if let Some(k) = oldest {
                if let Some((_, h, _)) = flows.remove(&k) {
                    h.abort();
                }
            }
        }
        let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else { continue };
        if sock.connect(&local).await.is_err() {
            log!("cannot reach local UDP target {local}");
            continue;
        }
        let sock = Arc::new(sock);

        let reader = {
            let sock = sock.clone();
            let wh = wh.clone();
            let stats = stats.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; MAX_DATAGRAM];
                loop {
                    let Ok(n) = sock.recv(&mut buf).await else { return };
                    stats.bytes_out.fetch_add(n as u64, Ordering::Relaxed);
                    let mut w = wh.lock().await;
                    if write_dgram(&mut *w, id, &buf[..n]).await.is_err() {
                        return;
                    }
                }
            })
        };

        let _ = sock.send(&data).await;
        flows.insert(id, (sock, reader, Instant::now()));
    }

    for (_, (_, h, _)) in flows {
        h.abort();
    }
}

/// Accounts for a worker that never made it into the idle pool, then retries.
async fn fail_pending(state: &Arc<State>) {
    state.counts.lock().unwrap().pending -= 1;
    sleep(Duration::from_millis(500)).await;
    refill(state);
}
