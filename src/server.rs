//! Server side: owns the public IP, opens the public tunnel ports, and hands
//! each external connection to one of the client's pre-connected workers.

use crate::protocol::{auth_ok, read_msg, version_label, write_msg, Msg, VERSION};
use crate::stream::Conn;
use crate::tlsutil;
use crate::http;
use crate::identity;
use crate::limits::{BanList, BanRule, ConnCap, ConnGuard, Rate, Throttled, Verdict};
use crate::netacl::Acl;
use crate::stats::{Counted, Stats};
use crate::udp::{read_dgram, write_dgram, MAX_DATAGRAM, MAX_FLOWS};
use anyhow::{Context, Result};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{copy_bidirectional, AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio::time::{timeout, Instant};
use tokio_rustls::TlsAcceptor;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const CONTROL_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const WORKER_WAIT: Duration = Duration::from_secs(10);

/// How often the pool keeper wakes up. Each tick checks a slice of the pool, so
/// every worker comes round about once per `WORKER_PROBE` however big it is.
const POOL_TICK: Duration = Duration::from_secs(2);
/// A worker that has gone this long without proving itself gets a ping.
///
/// Writing `start` into a socket that quietly died hours ago *succeeds* — the
/// bytes just land in the send buffer — so the visitor who was paired with it
/// waits for a reply that never comes. Only a round trip proves a worker is
/// still there, and the probe doubles as a keepalive that holds the NAT mapping
/// open along the way.
const WORKER_PROBE: Duration = Duration::from_secs(20);
/// How long a probed worker has to answer before it counts as dead.
const WORKER_PROBE_WAIT: Duration = Duration::from_secs(5);
/// Retire an idle worker at this age and let the client dial a fresh one, so no
/// visitor is ever served by a connection that has been sitting around for hours.
const WORKER_MAX_AGE: Duration = Duration::from_secs(300);
/// Shortest gap between two refusal log lines of the same kind.
const LOG_THROTTLE: Duration = Duration::from_secs(10);

pub struct ServerCfg {
    pub listen: String,
    pub bind: String,
    pub token: String,
    pub cert: Option<String>,
    pub key: Option<String>,
    pub no_tls: bool,
    /// Serve JSON counters here (bind to loopback; there is no auth).
    /// `None` picks an ephemeral loopback port so `minitunnel status <id>` works.
    pub status_addr: Option<String>,
    /// Do not serve counters at all.
    pub no_status: bool,
    /// Persist the self-signed certificate here so the instance id is stable.
    pub identity_file: Option<String>,
    /// Log a one-line summary every N seconds; 0 disables.
    pub stats_interval: u64,
    /// Accept clients whose version differs from ours (logged, not rejected).
    pub pass_version: bool,
    /// Addresses allowed to reach the tunnel port. Empty allows everyone.
    pub allow: Vec<String>,
    /// Named clients, each with its own token and limits.
    pub clients: Vec<crate::config::ClientAuthSection>,
    /// Also accept clients over QUIC, on UDP at the same address as `listen`.
    pub quic: bool,
}

/// One named client the server accepts, with its token already parsed into the
/// form the hot path wants.
struct ClientPolicy {
    name: String,
    token: String,
    ports: Vec<u16>,
    allow: Acl,
    /// Bytes per second across every port this client holds.
    rate: Option<u64>,
    /// Connections at once across every port it holds.
    max_conns: Option<u32>,
}

/// The limits one client's whole session shares, made once when it connects so
/// that all of its ports draw on the same bucket and the same slot count.
#[derive(Default, Clone)]
struct SharedLimits {
    rate: Option<Arc<Rate>>,
    conns: Option<Arc<ConnCap>>,
}

impl SharedLimits {
    fn of(policy: &ClientPolicy) -> SharedLimits {
        SharedLimits {
            rate: policy.rate.map(Rate::new),
            conns: policy.max_conns.map(ConnCap::new),
        }
    }
}

impl ClientPolicy {
    /// Says why this client may not ask for `rport`, or `None` when it may.
    fn port_refusal(&self, rport: u16) -> Option<String> {
        if self.ports.is_empty() || self.ports.contains(&rport) {
            return None;
        }
        Some(format!(
            "port {rport} is not allowed for client {} (allowed: {})",
            self.name,
            self.ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ")
        ))
    }
}

/// Who a presented token turned out to belong to.
enum Caller<'a> {
    /// A `[[server.client]]` entry.
    Named(&'a ClientPolicy),
    /// The server-wide `--token`, or a server with no token at all.
    Shared,
}

impl Caller<'_> {
    fn name(&self) -> &str {
        match self {
            Caller::Named(c) => &c.name,
            Caller::Shared => "-",
        }
    }
    fn allows_from(&self, ip: IpAddr) -> bool {
        match self {
            Caller::Named(c) => c.allow.allows(ip),
            Caller::Shared => true,
        }
    }
    fn port_refusal(&self, rport: u16) -> Option<String> {
        match self {
            Caller::Named(c) => c.port_refusal(rport),
            Caller::Shared => None,
        }
    }
}

/// Everything the server enforces on one public port.
struct PortPolicy {
    rport: u16,
    /// Inject forwarding headers and understand requests as HTTP.
    http: bool,
    /// Who may connect to this port at all.
    allow: Acl,
    /// Hex SHA-256 of the `user:pass` an HTTP visitor must present.
    auth: Option<String>,
    /// Bytes per second for this port alone.
    rate: Option<Arc<Rate>>,
    /// Connections at once on this port alone.
    conns: Option<Arc<ConnCap>>,
    /// Sources that connect too often.
    ban: Option<Arc<BanList>>,
    /// What this port's session may use across all its ports.
    shared: SharedLimits,
    /// Keeps a port scan from filling the log with refusals.
    refused: Throttle,
    /// Separate throttle for "too busy", which is a different story from
    /// "not allowed" and should not hide behind it.
    full: Throttle,
}

impl PortPolicy {
    /// Buckets a connection on this port is charged to: the port's own and its
    /// client's.
    fn rates(&self) -> Vec<Arc<Rate>> {
        [self.rate.clone(), self.shared.rate.clone()].into_iter().flatten().collect()
    }

    /// Takes one slot from every cap that applies, or gives back the ones it
    /// already took. Holding the guards keeps the slots until the connection
    /// ends, however it ends.
    fn take_slots(&self) -> Option<Vec<ConnGuard>> {
        let mut guards = Vec::new();
        for cap in [&self.conns, &self.shared.conns].into_iter().flatten() {
            guards.push(cap.take()?); // dropping `guards` returns the rest
        }
        Some(guards)
    }

    /// Why a connection was turned away, for the log.
    fn full_because(&self) -> String {
        match (&self.conns, &self.shared.conns) {
            (Some(c), _) if c.live() >= c.max() => format!("port limit {} reached", c.max()),
            (_, Some(c)) => format!("client limit {} reached", c.max()),
            _ => "connection limit reached".to_string(),
        }
    }
}

/// Logs at most one line per window and counts what it swallowed, so a flood
/// leaves a trace without burying everything else.
struct Throttle {
    state: Mutex<(Option<Instant>, u64)>,
}

impl Throttle {
    fn new() -> Throttle {
        Throttle { state: Mutex::new((None, 0)) }
    }

    /// `Some(n)` when it is time to log again, where `n` is how many lines
    /// were suppressed since the last one.
    fn ready(&self) -> Option<u64> {
        let mut st = self.state.lock().unwrap();
        let due = st.0.is_none_or(|t| t.elapsed() >= LOG_THROTTLE);
        if due {
            let suppressed = st.1;
            *st = (Some(Instant::now()), 0);
            Some(suppressed)
        } else {
            st.1 += 1;
            None
        }
    }
}

/// A rate as both the readable form and the exact number, since "10MB" lands
/// in the log as "9.5 MiB" and that reads like a parsing slip.
fn rate_label(bytes_per_sec: u64) -> String {
    format!("{}/s ({bytes_per_sec} bytes/s)", crate::stats::human_bytes(bytes_per_sec))
}

/// Appends ", N more in the last window" when a throttled log line stands in
/// for several.
fn and_more(n: u64) -> String {
    if n == 0 {
        String::new()
    } else {
        format!(" ({n} more since the last such line)")
    }
}

/// A worker parked in the pool, with the two ages the keeper judges it by.
struct Idle {
    conn: Conn,
    /// When the client registered it.
    born: Instant,
    /// When it last answered a probe (or arrived, which is as good).
    seen: Instant,
}

/// One connected client: its idle worker pool and its public listeners.
struct Session {
    id: String,
    /// Name of the `[[server.client]]` entry that opened it, for the log and
    /// so a worker cannot be parked into someone else's session.
    owner: String,
    /// Idle workers, guarded by a short non-async critical section.
    /// Freshest at the back: visitors are served from there, the keeper checks
    /// the stale end at the front.
    pool: Mutex<VecDeque<Idle>>,
    /// Counts available workers so takers can wait without holding the lock.
    sem: Semaphore,
    /// Accept loops for this session's public ports; aborting them frees the ports.
    tasks: Mutex<Vec<JoinHandle<()>>>,
    /// Public ports this session holds, so a later client that collides can be
    /// told who has the port instead of just "address already in use".
    ports: Mutex<Vec<u16>>,
}

impl Session {
    fn new(id: String, owner: String) -> Self {
        Session {
            id,
            owner,
            pool: Mutex::new(VecDeque::new()),
            sem: Semaphore::new(0),
            tasks: Mutex::new(Vec::new()),
            ports: Mutex::new(Vec::new()),
        }
    }

    fn put_worker(&self, c: Conn) {
        let now = Instant::now();
        self.park(Idle { conn: c, born: now, seen: now });
    }

    /// Returns a worker to the idle pool as the freshest one there.
    fn park(&self, w: Idle) {
        self.pool.lock().unwrap().push_back(w);
        self.sem.add_permits(1);
    }

    /// Waits up to `dur` for an idle worker, newest first. The newest is the
    /// one most recently proven alive, and the one least likely to have been
    /// dropped by something in the middle while nobody was looking.
    async fn take_worker(&self, dur: Duration) -> Option<Conn> {
        match timeout(dur, self.sem.acquire()).await {
            Ok(Ok(permit)) => {
                permit.forget(); // the worker is consumed, not returned
                self.pool.lock().unwrap().pop_back().map(|w| w.conn)
            }
            _ => None, // timed out, or the semaphore was closed on shutdown
        }
    }

    /// Takes the worker that has gone unchecked the longest, if one is free
    /// this instant. Taking it the same way a visitor would keeps the permit
    /// count honest, so a worker under inspection is never handed out twice.
    fn take_stalest(&self) -> Option<Idle> {
        let permit = self.sem.try_acquire().ok()?;
        permit.forget();
        self.pool.lock().unwrap().pop_front()
    }

    fn idle_count(&self) -> usize {
        self.pool.lock().unwrap().len()
    }

    /// True once the session has been torn down.
    fn is_closed(&self) -> bool {
        self.sem.is_closed()
    }

    fn shutdown(&self) {
        self.sem.close(); // wake anyone waiting for a worker
        for h in self.tasks.lock().unwrap().drain(..) {
            h.abort(); // dropping the listener releases the public port
        }
        self.pool.lock().unwrap().clear();
    }
}

struct Server {
    cfg: ServerCfg,
    tls: Option<TlsAcceptor>,
    sessions: Mutex<HashMap<String, Arc<Session>>>,
    stats: Arc<Stats>,
    /// Who may reach the tunnel port at all.
    allow: Acl,
    clients: Vec<ClientPolicy>,
    /// Refusals at the tunnel port, throttled.
    refused: Throttle,
}

impl Server {
    /// Resolves a presented token. Every candidate is compared even after a
    /// match, so the time taken says nothing about which token was close.
    fn authenticate(&self, presented: &str) -> Option<Caller<'_>> {
        let mut found: Option<&ClientPolicy> = None;
        for c in &self.clients {
            if auth_ok(&c.token, presented) {
                found = Some(c);
            }
        }
        if let Some(c) = found {
            return Some(Caller::Named(c));
        }
        // The shared token keeps working next to named clients, but only when
        // it is actually set: an empty one must not become a skeleton key for
        // a deployment that went to the trouble of listing its clients.
        if self.cfg.token.is_empty() {
            return self.clients.is_empty().then_some(Caller::Shared);
        }
        auth_ok(&self.cfg.token, presented).then_some(Caller::Shared)
    }
}

pub async fn run(cfg: ServerCfg) -> Result<()> {
    let (tls_cfg, id) = if cfg.no_tls {
        (None, identity::random_hex(32))
    } else {
        let (tls, id) =
            tlsutil::server_config(cfg.cert.as_deref(), cfg.key.as_deref(), cfg.identity_file.as_deref())?;
        (Some(tls), id)
    };
    if cfg.quic && tls_cfg.is_none() {
        anyhow::bail!("--quic needs TLS (QUIC always encrypts); drop --no-tls or --quic");
    }
    let tls = tls_cfg.clone().map(|c| TlsAcceptor::from(Arc::new(c)));
    let listen = crate::normalize_addr(&cfg.listen);
    let stats = Stats::new(id.clone());

    // Bind the status endpoint before announcing the instance, so the registry
    // records the port that was actually granted.
    let status_bound = if cfg.no_status {
        None
    } else {
        crate::stats::serve_status(cfg.status_addr.as_deref(), stats.clone(), "server").await
    };
    let _registration = identity::register(&identity::Entry {
        id: id.clone(),
        role: "server".into(),
        status_addr: status_bound.clone(),
        pid: std::process::id(),
        endpoint: listen.clone(),
        server_id: None,
    });
    crate::stats::log_every(cfg.stats_interval, stats.clone(), "server");

    // Bad rules should stop the server here, not surface later as a client
    // that mysteriously cannot connect.
    let allow = Acl::parse(&cfg.allow).context("--allow")?;
    let mut clients = Vec::new();
    for c in &cfg.clients {
        if c.name.is_empty() {
            anyhow::bail!("every [[server.client]] needs a name");
        }
        if c.token.is_empty() {
            anyhow::bail!("client {:?} has an empty token, which would let anyone in", c.name);
        }
        if clients.iter().any(|o: &ClientPolicy| o.token == c.token) {
            anyhow::bail!("client {:?} reuses another client's token", c.name);
        }
        let rate = match &c.rate {
            None => None,
            Some(r) => Some(
                crate::limits::parse_size(r)
                    .with_context(|| format!("client {:?} rate", c.name))?,
            ),
        };
        clients.push(ClientPolicy {
            name: c.name.clone(),
            token: c.token.clone(),
            ports: c.ports.clone(),
            allow: Acl::parse(&c.allow)
                .with_context(|| format!("client {:?} allow list", c.name))?,
            rate,
            max_conns: c.max_conns,
        });
    }

    let srv = Arc::new(Server {
        cfg,
        tls,
        sessions: Mutex::new(HashMap::new()),
        stats,
        allow,
        clients,
        refused: Throttle::new(),
    });

    let ln = TcpListener::bind(&listen).await.with_context(|| format!("listen on {listen}"))?;
    let mode = if srv.tls.is_some() { "TLS" } else { "plaintext" };
    log!("server listening on {listen} ({mode}) for control + worker connections");
    if let Some(tls) = tls_cfg.filter(|_| srv.cfg.quic) {
        // The TCP listener's real address, so a `:0` listen gets one port
        // number for both transports.
        let at = ln.local_addr()?;
        let endpoint = crate::quic::server_endpoint(at, tls)?;
        log!("also listening on udp {at} (QUIC)");
        tokio::spawn(serve_quic(srv.clone(), endpoint));
    }
    log!("server id {}  (full: {id})", identity::short(&id));
    if let Some(a) = &status_bound {
        log!("status: minitunnel status {}   (endpoint http://{a})", identity::short(&id));
    }
    if !srv.allow.is_open() {
        log!("tunnel port restricted to {}", srv.allow.describe());
    }
    for c in &srv.clients {
        let ports = if c.ports.is_empty() {
            "any port".to_string()
        } else {
            format!("ports {:?}", c.ports)
        };
        let mut limits = String::new();
        if let Some(r) = c.rate {
            limits.push_str(&format!(", up to {}", rate_label(r)));
        }
        if let Some(n) = c.max_conns {
            limits.push_str(&format!(", {n} connections at once"));
        }
        log!("client {:?}: {ports}, from {}{limits}", c.name, c.allow.describe());
    }
    if srv.cfg.token.is_empty() && srv.clients.is_empty() {
        log!("WARNING: no token set; any client can connect. Use --token to restrict access.");
    }

    loop {
        let (tcp, from) = match ln.accept().await {
            Ok(v) => v,
            Err(e) => {
                // The listener survives a failed accept, so dropping out of the
                // loop here would take the whole server down over one refused
                // connection or a momentary lack of file descriptors.
                log!("accept on {listen} failed: {e}");
                accept_pause(&e).await;
                continue;
            }
        };
        // Checked before the TLS handshake: an address that is not welcome
        // costs us one accept and nothing else.
        if !srv.allow.allows(from.ip()) {
            if let Some(more) = srv.refused.ready() {
                log!("refused tunnel connection from {}{}", from.ip(), and_more(more));
            }
            continue;
        }
        let srv = srv.clone();
        tokio::spawn(async move {
            crate::stream::tune(&tcp);
            handle_conn(srv, tcp, from.ip()).await;
        });
    }
}

/// Completes the TLS handshake and hands the connection to `dispatch`.
async fn handle_conn(srv: Arc<Server>, tcp: TcpStream, from: IpAddr) {
    let conn: Conn = match &srv.tls {
        Some(acceptor) => match timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
            Ok(Ok(s)) => Box::new(s),
            _ => return,
        },
        None => Box::new(tcp),
    };
    dispatch(srv, conn, from).await
}

/// Accepts QUIC clients. Each stream on a connection is a control or worker
/// connection of its own and goes through `dispatch`, like a TLS connection.
async fn serve_quic(srv: Arc<Server>, endpoint: quinn::Endpoint) {
    while let Some(incoming) = endpoint.accept().await {
        let from = incoming.remote_address().ip();
        // Checked before the handshake, as on TCP: an address that is not
        // welcome costs one datagram and gets no answer.
        if !srv.allow.allows(from) {
            if let Some(more) = srv.refused.ready() {
                log!("refused tunnel connection from {from}{}", and_more(more));
            }
            incoming.ignore();
            continue;
        }
        let srv = srv.clone();
        tokio::spawn(async move {
            let Ok(connecting) = incoming.accept() else { return };
            let conn = match timeout(HANDSHAKE_TIMEOUT, connecting).await {
                Ok(Ok(c)) => c,
                _ => return,
            };
            while let Some(stream) = crate::quic::accept(&conn).await {
                tokio::spawn(dispatch(srv.clone(), stream, from));
            }
        });
    }
}

/// Reads a connection's opening frame, checks who is calling, and hands the
/// connection to the control or worker path.
async fn dispatch(srv: Arc<Server>, mut conn: Conn, from: IpAddr) {
    // Bound how long a peer may take to identify itself, so port scanners and
    // stalled connections do not accumulate.
    let msg = match timeout(HANDSHAKE_TIMEOUT, read_msg(&mut conn)).await {
        Ok(Ok(m)) => m,
        _ => return,
    };

    let Some(caller) = srv.authenticate(&msg.auth) else {
        let _ = write_msg(&mut conn, &Msg::ack_err("authentication failed")).await;
        return;
    };

    // A named client may be pinned to the addresses it is expected to dial
    // from. The message says which client was refused, since knowing the token
    // is what got us this far anyway.
    if !caller.allows_from(from) {
        log!("client {:?} refused: {from} is not in its allow list", caller.name());
        let err = format!("client {:?} may not connect from {from}", caller.name());
        let _ = write_msg(&mut conn, &Msg::ack_err(&err)).await;
        return;
    }

    // Versions are checked once, on the control hello; workers belong to a
    // session that already passed.
    if msg.kind == "control" && msg.version != VERSION {
        let theirs = version_label(&msg.version);
        if srv.cfg.pass_version {
            log!("client version {theirs} differs from server {VERSION}; continuing (--pass-version)");
        } else {
            log!("rejecting client: version {theirs} does not match server {VERSION}");
            let err = format!(
                "version mismatch: client {theirs}, server {VERSION} (use --pass-version to ignore)"
            );
            let _ = write_msg(&mut conn, &Msg::ack_err(&err)).await;
            return;
        }
    }

    let owner = caller.name().to_string();
    match msg.kind.as_str() {
        "control" => {
            // Everything the session needs from the caller is taken here,
            // since the caller borrows `srv` and `srv` moves on.
            let refusals: Vec<Option<String>> =
                msg.tunnels.iter().map(|t| caller.port_refusal(t.rport)).collect();
            let shared = match &caller {
                Caller::Named(c) => SharedLimits::of(c),
                Caller::Shared => SharedLimits::default(),
            };
            handle_control(srv, conn, msg, owner, refusals, shared).await
        }
        "worker" => handle_worker(srv, conn, msg, owner),
        _ => {}
    }
}

/// Explains one failed bind. A port held by another client is the common case
/// and the OS message ("address already in use") does not say so, so name the
/// session that has it: one public port belongs to exactly one client.
fn bind_failure(srv: &Arc<Server>, rport: u16, proto: &str, e: &std::io::Error) -> String {
    let holder = srv
        .sessions
        .lock()
        .unwrap()
        .values()
        .find(|s| s.ports.lock().unwrap().contains(&rport))
        .map(|s| s.id[..8].to_string());
    match holder {
        Some(id) => format!(
            "{proto} port {rport} is already taken by client {id} (one public port serves one client; give this client a different remote port)"
        ),
        None => format!("{proto} port {rport}: {e}"),
    }
}

/// Opens the requested public ports, then serves the control channel until the
/// client disconnects.
async fn handle_control(
    srv: Arc<Server>,
    mut conn: Conn,
    msg: Msg,
    owner: String,
    refusals: Vec<Option<String>>,
    shared: SharedLimits,
) {
    let sid = identity::random_hex(16);
    let short = sid[..8].to_string();
    let sess = Arc::new(Session::new(sid.clone(), owner.clone()));

    let mut bound = Vec::new();
    let mut failed: Vec<String> = Vec::new();
    for (t, refusal) in msg.tunnels.iter().zip(refusals) {
        // A port this client is not entitled to is refused the same way a port
        // that would not bind is: named in the ack, with the rest going ahead.
        if let Some(reason) = refusal {
            log!("[{short}] {reason}");
            failed.push(reason);
            continue;
        }
        let allow = match Acl::parse(&t.allow) {
            Ok(a) => a,
            Err(e) => {
                let reason = format!("port {}: bad allow list ({e})", t.rport);
                log!("[{short}] {reason}");
                failed.push(reason);
                continue;
            }
        };
        if !t.auth.is_empty() && !t.is_http() {
            let reason = format!("port {}: credentials need an http tunnel", t.rport);
            log!("[{short}] {reason}");
            failed.push(reason);
            continue;
        }
        let addr = format!("{}:{}", srv.cfg.bind, t.rport);
        let rport = t.rport;
        let s = sess.clone();
        let handle = if t.is_udp() {
            if !allow.is_open() || t.rate > 0 || t.max_conns > 0 || t.ban.is_some() {
                log!("[{short}] WARNING: limits on UDP port {rport} are not enforced");
            }
            match UdpSocket::bind(&addr).await {
                Ok(sock) => {
                    let sock = Arc::new(sock);
                    let st = srv.stats.clone();
                    tokio::spawn(async move { serve_udp_port(s, sock, rport, st).await })
                }
                Err(e) => {
                    log!("[{short}] cannot bind public UDP port {rport}: {e}");
                    failed.push(bind_failure(&srv, rport, "UDP", &e));
                    continue;
                }
            }
        } else {
            let policy = Arc::new(PortPolicy {
                rport,
                http: t.is_http(),
                allow,
                auth: (!t.auth.is_empty()).then(|| t.auth.clone()),
                rate: (t.rate > 0).then(|| Rate::new(t.rate)),
                conns: (t.max_conns > 0).then(|| ConnCap::new(t.max_conns)),
                ban: t.ban.map(|b| {
                    BanList::new(BanRule {
                        count: b.count,
                        window: Duration::from_secs(b.window_secs.max(1)),
                        ban: Duration::from_secs(b.ban_secs.max(1)),
                    })
                }),
                shared: shared.clone(),
                refused: Throttle::new(),
                full: Throttle::new(),
            });
            match TcpListener::bind(&addr).await {
                Ok(ln) => {
                    let st = srv.stats.clone();
                    if !policy.allow.is_open() {
                        log!("[{short}] port {rport} restricted to {}", policy.allow.describe());
                    }
                    if policy.auth.is_some() {
                        log!("[{short}] port {rport} demands HTTP Basic credentials");
                    }
                    if policy.rate.is_some() {
                        log!("[{short}] port {rport} limited to {}", rate_label(t.rate));
                    }
                    if let Some(c) = &policy.conns {
                        log!("[{short}] port {rport} limited to {} connections at once", c.max());
                    }
                    if let Some(b) = &policy.ban {
                        let r = b.rule();
                        log!(
                            "[{short}] port {rport} bans a source for {:?} after {} connections in {:?}",
                            r.ban, r.count, r.window
                        );
                    }
                    tokio::spawn(async move { accept_public(s, ln, policy, st).await })
                }
                Err(e) => {
                    log!("[{short}] cannot bind public TCP port {rport}: {e}");
                    failed.push(bind_failure(&srv, rport, "TCP", &e));
                    continue;
                }
            }
        };
        sess.tasks.lock().unwrap().push(handle);
        sess.ports.lock().unwrap().push(rport);
        bound.push(rport);
    }

    if bound.is_empty() {
        let detail = format!("no ports could be bound: {}", failed.join("; "));
        let _ = write_msg(&mut conn, &Msg::ack_err(&detail)).await;
        sess.shutdown();
        return;
    }

    // The keeper lives in `tasks`, so the session teardown stops it with the
    // accept loops.
    let keeper = tokio::spawn(tend_pool(sess.clone()));
    sess.tasks.lock().unwrap().push(keeper);

    srv.sessions.lock().unwrap().insert(sid.clone(), sess.clone());
    srv.stats.clients.fetch_add(1, Ordering::Relaxed);
    srv.stats.ports.fetch_add(bound.len() as u64, Ordering::Relaxed);
    srv.stats.up.store(true, Ordering::Relaxed);

    let mut ack = Msg::ack_ok(&sid, bound.clone());
    if !failed.is_empty() {
        ack.error = format!("some ports could not be bound: {}", failed.join("; "));
        log!("[{short}] {}", ack.error);
    }
    if write_msg(&mut conn, &ack).await.is_err() {
        srv.sessions.lock().unwrap().remove(&sid);
        sess.shutdown();
        return;
    }
    log!("[{short}] client {owner:?} connected; public ports: {bound:?}");

    serve_control(&mut conn).await;

    let left = {
        let mut map = srv.sessions.lock().unwrap();
        map.remove(&sid);
        map.len()
    };
    srv.stats.clients.fetch_sub(1, Ordering::Relaxed);
    srv.stats.ports.fetch_sub(bound.len() as u64, Ordering::Relaxed);
    srv.stats.up.store(left > 0, Ordering::Relaxed);
    sess.shutdown();
    log!("[{short}] client disconnected; released ports {bound:?}");
}

/// Answers keepalives and returns as soon as the peer goes quiet or drops.
async fn serve_control(conn: &mut Conn) {
    loop {
        let msg = match timeout(CONTROL_IDLE_TIMEOUT, read_msg(conn)).await {
            Ok(Ok(m)) => m,
            _ => return,
        };
        if msg.kind == "ping" && write_msg(conn, &Msg::pong()).await.is_err() {
            return;
        }
    }
}

/// Parks a freshly registered worker in its session's idle pool.
fn handle_worker(srv: Arc<Server>, conn: Conn, msg: Msg, owner: String) {
    let sess = srv.sessions.lock().unwrap().get(&msg.sid).cloned();
    if let Some(sess) = sess {
        // The session id is a secret, but a token that belongs to a different
        // client has no business feeding this pool even if it learns one.
        if sess.owner != owner {
            log!("[{}] refusing a worker offered by client {owner:?}", &sess.id[..8]);
            return;
        }
        sess.put_worker(conn);
    }
}

/// Keeps the idle pool honest.
///
/// A parked worker is a socket nobody is reading, so the server learns nothing
/// about it until it hands it to a visitor — and by then it is too late: a
/// connection that died quietly (the client's host slept, a NAT forgot the
/// flow) still accepts the `start` frame and swallows it. This walks the pool
/// in the background, pings whatever has been silent too long, drops what does
/// not answer, and retires what has simply been around too long. The client's
/// own `refill` notices the gap and dials a replacement.
async fn tend_pool(sess: Arc<Session>) {
    let short = sess.id[..8].to_string();
    loop {
        tokio::time::sleep(POOL_TICK).await;
        if sess.is_closed() {
            return;
        }
        // Spread one full sweep over `WORKER_PROBE`, so a big pool costs the
        // same per tick as a small one and checking never empties it.
        let ticks = (WORKER_PROBE.as_secs() / POOL_TICK.as_secs()).max(1) as usize;
        let mut budget = sess.idle_count().div_ceil(ticks).max(1);

        while budget > 0 {
            budget -= 1;
            let Some(w) = sess.take_stalest() else { break };

            if w.born.elapsed() >= WORKER_MAX_AGE {
                log!("[{short}] retiring an idle worker after {:?}", w.born.elapsed());
                drop(w); // the client sees the close and dials a fresh one
                continue;
            }
            if w.seen.elapsed() < WORKER_PROBE {
                // The pool is ordered oldest-check-first, so if this one is
                // still fresh the rest are too.
                sess.park(w);
                break;
            }

            // A dead worker costs the full `WORKER_PROBE_WAIT` to establish,
            // and they usually die in groups, so let each check run on its own
            // rather than holding up the sweep behind a timeout.
            let s = sess.clone();
            let short = short.clone();
            tokio::spawn(async move {
                let mut w = w;
                if probe(&mut w.conn).await && !s.is_closed() {
                    w.seen = Instant::now();
                    s.park(w);
                } else {
                    log!("[{short}] dropping an idle worker that stopped answering");
                }
            });
        }
    }
}

/// Pings one parked worker and waits for its pong. Anything else — a write
/// error, silence, a frame we did not ask for — means the worker is no use.
async fn probe(conn: &mut Conn) -> bool {
    if write_msg(conn, &Msg::ping()).await.is_err() {
        return false;
    }
    matches!(
        timeout(WORKER_PROBE_WAIT, read_msg(conn)).await,
        Ok(Ok(m)) if m.kind == "pong"
    )
}

/// Waits out a failed `accept`. Nothing about the listener is broken, but a
/// process that is out of file descriptors would otherwise spin at full speed
/// failing over and over.
async fn accept_pause(e: &std::io::Error) {
    use std::io::ErrorKind::{ConnectionAborted, ConnectionReset, Interrupted};
    if !matches!(e.kind(), ConnectionAborted | ConnectionReset | Interrupted) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Accepts external connections on one public port.
async fn accept_public(
    sess: Arc<Session>,
    ln: TcpListener,
    policy: Arc<PortPolicy>,
    stats: Arc<Stats>,
) {
    let rport = policy.rport;
    loop {
        match ln.accept().await {
            Ok((ext, from)) => {
                if !policy.allow.allows(from.ip()) {
                    if let Some(more) = policy.refused.ready() {
                        log!(
                            "[{}] refused {} on port {rport}{}",
                            &sess.id[..8],
                            from.ip(),
                            and_more(more)
                        );
                    }
                    continue; // dropping `ext` closes it
                }

                // Counting the connection is the point of the ban list, so it
                // happens before anything can turn the connection away for
                // another reason.
                if let Some(ban) = &policy.ban {
                    match ban.admit(from.ip()) {
                        Verdict::Admit => {}
                        Verdict::JustBanned => {
                            let r = ban.rule();
                            log!(
                                "[{}] banning {} from port {rport} for {:?}: more than {} connections in {:?} ({} banned there now)",
                                &sess.id[..8],
                                from.ip(),
                                r.ban,
                                r.count,
                                r.window,
                                ban.banned_now()
                            );
                            continue;
                        }
                        Verdict::Banned => continue, // already said our piece
                    }
                }

                // The slots are held by the connection task and come back
                // whichever way it ends.
                let Some(slots) = policy.take_slots() else {
                    if let Some(more) = policy.full.ready() {
                        log!(
                            "[{}] turning away {} on port {rport}: {}{}",
                            &sess.id[..8],
                            from.ip(),
                            policy.full_because(),
                            and_more(more)
                        );
                    }
                    continue;
                };

                let _ = ext.set_nodelay(true);
                let s = sess.clone();
                let st = stats.clone();
                let p = policy.clone();
                tokio::spawn(async move {
                    serve_external(s, ext, from.ip(), p, st).await;
                    drop(slots);
                });
            }
            Err(e) => {
                // One connection that died in the backlog, or a transient
                // shortage of descriptors, must not close the public port for
                // everyone else. The task is aborted on session shutdown.
                log!("[{}] accept on public port {rport} failed: {e}", &sess.id[..8]);
                accept_pause(&e).await;
            }
        }
    }
}

/// Takes an idle worker and tells it which tunnel to serve. Workers that died
/// while idle are skipped; `None` means the pool stayed empty long enough that
/// the visitor is better off being let go.
async fn claim_worker(sess: &Session, rport: u16) -> Option<Conn> {
    let deadline = Instant::now() + WORKER_WAIT;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        let mut w = sess.take_worker(remaining).await?;
        if write_msg(&mut w, &Msg::start(rport)).await.is_ok() {
            return Some(w);
        }
        // Stale worker: it is already out of the pool, so try the next one.
    }
}

/// Pairs one external connection with an idle worker and pipes bytes between
/// them.
async fn serve_external(
    sess: Arc<Session>,
    ext: TcpStream,
    peer: IpAddr,
    policy: Arc<PortPolicy>,
    stats: Arc<Stats>,
) {
    // Counted first, so the numbers are of real traffic; throttling on the
    // outside, so waiting for the bucket holds up the socket, not the counter.
    let ext = Throttled::new(Counted::new(ext, stats.clone()), policy.rates());
    let rport = policy.rport;

    if policy.http {
        let (ext_r, mut ext_w) = tokio::io::split(ext);
        let mut src = http::source(ext_r);

        // Credentials are checked before a worker is committed, so a flood of
        // wrong passwords costs nothing but the connections it arrives on.
        let first = match &policy.auth {
            None => None,
            Some(hash) => match http::authorize(&mut src, hash).await {
                http::Gate::Pass(head) => Some(head),
                http::Gate::Denied => {
                    let _ = ext_w.write_all(http::UNAUTHORIZED).await;
                    let _ = ext_w.shutdown().await;
                    return;
                }
                http::Gate::NotHttp | http::Gate::Closed => {
                    let _ = ext_w.shutdown().await;
                    return;
                }
            },
        };

        let Some(worker) = claim_worker(&sess, rport).await else {
            return no_worker(&sess, rport);
        };
        stats.active.fetch_add(1, Ordering::Relaxed);
        stats.total.fetch_add(1, Ordering::Relaxed);
        pipe_http(src, ext_w, worker, peer, first, policy.auth.clone()).await;
        stats.active.fetch_sub(1, Ordering::Relaxed);
    } else {
        let mut ext = ext;
        let Some(mut worker) = claim_worker(&sess, rport).await else {
            return no_worker(&sess, rport);
        };
        stats.active.fetch_add(1, Ordering::Relaxed);
        stats.total.fetch_add(1, Ordering::Relaxed);
        let _ = copy_bidirectional(&mut ext, &mut worker).await;
        stats.active.fetch_sub(1, Ordering::Relaxed);
    }
}

fn no_worker(sess: &Session, rport: u16) {
    log!("[{}] no worker available for port {rport}, dropping connection", &sess.id[..8]);
}

/// Tracks the remote peers talking to one public UDP port. Each peer gets a
/// flow id so the client can keep a separate local socket per peer.
struct FlowTable {
    to_id: HashMap<SocketAddr, u32>,
    to_addr: HashMap<u32, SocketAddr>,
    seen: HashMap<u32, Instant>,
    next: u32,
}

impl FlowTable {
    fn new() -> Self {
        FlowTable {
            to_id: HashMap::new(),
            to_addr: HashMap::new(),
            seen: HashMap::new(),
            next: 1,
        }
    }

    /// Returns the flow id for `addr`, allocating one when the peer is new.
    /// A full table evicts its least recently used flow.
    fn id_for(&mut self, addr: SocketAddr) -> u32 {
        if let Some(&id) = self.to_id.get(&addr) {
            self.seen.insert(id, Instant::now());
            return id;
        }
        if self.to_id.len() >= MAX_FLOWS {
            let oldest = self.seen.iter().min_by_key(|(_, t)| **t).map(|(id, _)| *id);
            if let Some(id) = oldest {
                if let Some(a) = self.to_addr.remove(&id) {
                    self.to_id.remove(&a);
                }
                self.seen.remove(&id);
            }
        }
        let id = self.next;
        self.next = self.next.wrapping_add(1).max(1);
        self.to_id.insert(addr, id);
        self.to_addr.insert(id, addr);
        self.seen.insert(id, Instant::now());
        id
    }

    fn addr_of(&self, id: u32) -> Option<SocketAddr> {
        self.to_addr.get(&id).copied()
    }
}

/// Carries every flow for one public UDP port over a single worker connection.
/// If that worker dies, another is taken and the flow table is preserved, so
/// peers keep their identity across a reconnect.
async fn serve_udp_port(
    sess: Arc<Session>,
    sock: Arc<UdpSocket>,
    rport: u16,
    stats: Arc<Stats>,
) {
    let flows = Arc::new(Mutex::new(FlowTable::new()));
    loop {
        if sess.is_closed() {
            return;
        }
        let Some(mut worker) = sess.take_worker(WORKER_WAIT).await else { continue };
        if write_msg(&mut worker, &Msg::start_udp(rport)).await.is_err() {
            continue; // stale worker, take another
        }
        let (rh, wh) = tokio::io::split(worker);
        let down = tokio::spawn(udp_down(rh, sock.clone(), flows.clone(), stats.clone()));
        udp_up(wh, sock.clone(), flows.clone(), stats.clone()).await;
        down.abort();
    }
}

/// external peer -> tunnel
async fn udp_up<W: AsyncWrite + Unpin>(
    mut wh: W,
    sock: Arc<UdpSocket>,
    flows: Arc<Mutex<FlowTable>>,
    stats: Arc<Stats>,
) {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        let Ok((n, addr)) = sock.recv_from(&mut buf).await else { return };
        stats.bytes_in.fetch_add(n as u64, Ordering::Relaxed);
        let id = flows.lock().unwrap().id_for(addr);
        if write_dgram(&mut wh, id, &buf[..n]).await.is_err() {
            return;
        }
    }
}

/// tunnel -> external peer
async fn udp_down<R: AsyncRead + Unpin + Send + 'static>(
    mut rh: R,
    sock: Arc<UdpSocket>,
    flows: Arc<Mutex<FlowTable>>,
    stats: Arc<Stats>,
) {
    loop {
        let Ok((id, data)) = read_dgram(&mut rh).await else { return };
        let addr = flows.lock().unwrap().addr_of(id);
        if let Some(addr) = addr {
            stats.bytes_out.fetch_add(data.len() as u64, Ordering::Relaxed);
            let _ = sock.send_to(&data, addr).await;
        }
    }
}

/// Pipes an HTTP tunnel: requests get forwarding headers (and, where asked
/// for, a credential check) on the way in, responses are relayed untouched.
async fn pipe_http<R, W>(
    mut src: http::Source<R>,
    mut ext_w: W,
    worker: Conn,
    peer: IpAddr,
    first: Option<Vec<u8>>,
    auth: Option<String>,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let (mut work_r, mut work_w) = tokio::io::split(worker);

    let up = async move {
        let _ = http::forward_with_headers(&mut src, &mut work_w, peer, first, auth.as_deref())
            .await;
        let _ = work_w.shutdown().await;
    };
    let down = async move {
        let _ = tokio::io::copy(&mut work_r, &mut ext_w).await;
        let _ = ext_w.shutdown().await;
    };
    tokio::join!(up, down);
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn server(token: &str, clients: Vec<ClientPolicy>) -> Server {
        Server {
            cfg: ServerCfg {
                listen: ":0".into(),
                bind: "127.0.0.1".into(),
                token: token.into(),
                cert: None,
                key: None,
                no_tls: true,
                status_addr: None,
                no_status: true,
                identity_file: None,
                stats_interval: 0,
                pass_version: false,
                allow: Vec::new(),
                clients: Vec::new(),
                quic: false,
            },
            tls: None,
            sessions: Mutex::new(HashMap::new()),
            stats: Stats::new("test".into()),
            allow: Acl::default(),
            clients,
            refused: Throttle::new(),
        }
    }

    fn policy(name: &str, token: &str, ports: Vec<u16>, allow: &[&str]) -> ClientPolicy {
        ClientPolicy {
            name: name.into(),
            token: token.into(),
            ports,
            allow: Acl::parse(allow).unwrap(),
            rate: None,
            max_conns: None,
        }
    }

    #[test]
    fn a_named_token_identifies_its_client() {
        let srv = server("", vec![policy("web", "tok-web", vec![], &[]), policy("ssh", "tok-ssh", vec![], &[])]);
        assert_eq!(srv.authenticate("tok-ssh").map(|c| c.name().to_string()), Some("ssh".into()));
        assert_eq!(srv.authenticate("tok-web").map(|c| c.name().to_string()), Some("web".into()));
        assert!(srv.authenticate("tok-nope").is_none());
        // The shared token is empty here, and that must not become a way in
        // for a server that went to the trouble of listing its clients.
        assert!(srv.authenticate("").is_none());
    }

    #[test]
    fn the_shared_token_still_works_beside_named_clients() {
        let srv = server("shared", vec![policy("web", "tok-web", vec![], &[])]);
        assert_eq!(srv.authenticate("tok-web").map(|c| c.name().to_string()), Some("web".into()));
        assert_eq!(srv.authenticate("shared").map(|c| c.name().to_string()), Some("-".into()));
        assert!(srv.authenticate("something-else").is_none());
    }

    /// A server with no token and no client list is open, exactly as before.
    #[test]
    fn no_token_at_all_stays_open() {
        let srv = server("", Vec::new());
        assert!(srv.authenticate("").is_some());
        assert!(srv.authenticate("anything").is_some());
    }

    #[test]
    fn a_client_is_held_to_its_ports_and_addresses() {
        let srv = server("", vec![policy("web", "tok", vec![8080, 8443], &["203.0.113.0/24"])]);
        let caller = srv.authenticate("tok").unwrap();

        assert!(caller.port_refusal(8080).is_none());
        let refused = caller.port_refusal(22).expect("port 22 is not on the list");
        assert!(refused.contains("port 22"), "{refused}");
        assert!(refused.contains("8080"), "the message should say what is allowed: {refused}");

        assert!(caller.allows_from("203.0.113.7".parse().unwrap()));
        assert!(!caller.allows_from("198.51.100.7".parse().unwrap()));
    }

    /// With no list, a client may ask for anything from anywhere.
    #[test]
    fn an_unrestricted_client_is_unrestricted() {
        let srv = server("", vec![policy("any", "tok", vec![], &[])]);
        let caller = srv.authenticate("tok").unwrap();
        assert!(caller.port_refusal(1234).is_none());
        assert!(caller.allows_from("198.51.100.7".parse().unwrap()));
    }

    fn port_policy(port_max: Option<u32>, shared: SharedLimits) -> PortPolicy {
        PortPolicy {
            rport: 8080,
            http: false,
            allow: Acl::default(),
            auth: None,
            rate: None,
            conns: port_max.map(ConnCap::new),
            ban: None,
            shared,
            refused: Throttle::new(),
            full: Throttle::new(),
        }
    }

    /// Both ceilings apply, and the stricter one is what a visitor meets.
    #[test]
    fn a_connection_needs_a_slot_from_every_cap() {
        let shared = SharedLimits { rate: None, conns: Some(ConnCap::new(3)) };
        let policy = port_policy(Some(2), shared.clone());

        let a = policy.take_slots().expect("first");
        let _b = policy.take_slots().expect("second");
        assert!(policy.take_slots().is_none(), "the port's own cap is two");
        assert_eq!(shared.conns.as_ref().unwrap().live(), 2, "the client's count follows along");

        drop(a);
        let _c = policy.take_slots().expect("a slot came back");
        assert_eq!(shared.conns.as_ref().unwrap().live(), 2);
    }

    /// A cap that cannot be fully satisfied gives back what it already took,
    /// or a busy port would slowly eat its client's whole allowance.
    #[test]
    fn a_refused_connection_leaves_no_slot_behind() {
        let shared = SharedLimits { rate: None, conns: Some(ConnCap::new(1)) };
        let policy = port_policy(Some(5), shared.clone());

        let held = policy.take_slots().expect("first");
        assert!(policy.take_slots().is_none(), "the client's cap is one");
        assert_eq!(policy.conns.as_ref().unwrap().live(), 1, "the port slot was handed back");
        drop(held);
        assert_eq!(policy.conns.as_ref().unwrap().live(), 0);
        assert_eq!(shared.conns.as_ref().unwrap().live(), 0);
    }

    /// A connection is charged to its port's bucket and its client's.
    #[test]
    fn traffic_is_charged_to_both_buckets() {
        let shared = SharedLimits { rate: Some(Rate::new(1000)), conns: None };
        let mut policy = port_policy(None, shared);
        policy.rate = Some(Rate::new(1000));
        assert_eq!(policy.rates().len(), 2);

        let none = port_policy(None, SharedLimits::default());
        assert!(none.rates().is_empty(), "no limits means nothing to charge");
    }

    /// A server answering QUIC on loopback, with `--allow` set to `allow`.
    async fn quic_server(token: &str, allow: &[&str]) -> (Arc<Server>, SocketAddr) {
        crate::tlsutil::init_crypto();
        let mut s = server(token, Vec::new());
        s.allow = Acl::parse(allow).unwrap();
        let srv = Arc::new(s);
        let (tls, _) = crate::tlsutil::server_config(None, None, None).unwrap();
        let ep = crate::quic::server_endpoint("127.0.0.1:0".parse().unwrap(), tls).unwrap();
        let addr = ep.local_addr().unwrap();
        tokio::spawn(serve_quic(srv.clone(), ep));
        (srv, addr)
    }

    async fn quic_dial(
        addr: SocketAddr,
        wait: Duration,
    ) -> Result<(quinn::Endpoint, quinn::Connection)> {
        let tls = crate::tlsutil::client_config(None, None, Arc::new(Mutex::new(None)))?;
        crate::quic::connect(&addr.to_string(), "www.bing.com", tls, wait).await
    }

    fn free_tcp_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    #[tokio::test]
    async fn quic_stream_with_a_bad_token_is_refused() {
        let (_srv, addr) = quic_server("right", &[]).await;
        let (_ep, conn) = quic_dial(addr, Duration::from_secs(2)).await.unwrap();
        let mut c = crate::quic::open(&conn).await.unwrap();
        write_msg(&mut c, &Msg::control("wrong", vec![])).await.unwrap();
        let ack = read_msg(&mut c).await.unwrap();
        assert!(!ack.ok);
        assert_eq!(ack.error, "authentication failed");
    }

    /// The control stream opens a session and binds its port; a worker stream
    /// on the same connection then parks in that session's pool.
    #[tokio::test]
    async fn quic_control_stream_opens_a_session() {
        let (srv, addr) = quic_server("tok", &[]).await;
        let (_ep, conn) = quic_dial(addr, Duration::from_secs(2)).await.unwrap();
        let rport = free_tcp_port();

        let mut control = crate::quic::open(&conn).await.unwrap();
        let tunnel = crate::protocol::Tunnel::new(rport, "9", "tcp");
        write_msg(&mut control, &Msg::control("tok", vec![tunnel])).await.unwrap();
        let ack = read_msg(&mut control).await.unwrap();
        assert!(ack.ok, "{}", ack.error);
        assert_eq!(ack.bound, vec![rport]);
        let sess = srv.sessions.lock().unwrap().get(&ack.sid).cloned().expect("a session");

        let mut worker = crate::quic::open(&conn).await.unwrap();
        write_msg(&mut worker, &Msg::worker("tok", &ack.sid)).await.unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while sess.idle_count() == 0 {
            assert!(Instant::now() < deadline, "the worker never reached the pool");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(sess.idle_count(), 1);
    }

    /// Refused before the handshake, as on TCP: the peer hears nothing.
    #[tokio::test]
    async fn quic_drops_a_peer_outside_the_allow_list() {
        let (_srv, addr) = quic_server("tok", &["203.0.113.0/24"]).await;
        assert!(quic_dial(addr, Duration::from_millis(500)).await.is_err());
        // The same server with loopback allowed answers, so the refusal above
        // came from the list.
        let (_srv, addr) = quic_server("tok", &["127.0.0.0/8"]).await;
        assert!(quic_dial(addr, Duration::from_secs(2)).await.is_ok());
    }

    /// A visitor's bytes make the whole trip through a client that dials over
    /// QUIC. The server here has no TCP listener at all, so the trip cannot
    /// have taken the TCP transport.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_visitor_reaches_the_local_service_through_a_quic_tunnel() {
        // client::run registers itself; keep that out of the real registry.
        let reg = std::env::temp_dir().join(format!("mt-quic-test-{}", std::process::id()));
        std::env::set_var("XDG_RUNTIME_DIR", &reg);

        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = echo.accept().await.unwrap();
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });

        let (_srv, addr) = quic_server("tok", &[]).await;
        let rport = free_tcp_port();
        let client = tokio::spawn(crate::client::run(crate::client::ClientCfg {
            server: addr.to_string(),
            token: "tok".into(),
            tunnels: vec![crate::protocol::Tunnel::new(rport, &echo_port.to_string(), "tcp")],
            pool: 2,
            sni: "www.bing.com".into(),
            pin_cert: None,
            no_tls: false,
            proxy: None,
            status_addr: None,
            no_status: true,
            stats_interval: 0,
            server_id: None,
            pass_version: false,
            quic: true,
        }));

        let deadline = Instant::now() + Duration::from_secs(5);
        let reply = loop {
            assert!(Instant::now() < deadline, "no echo through the tunnel within 5 s");
            if let Ok(mut v) = TcpStream::connect(("127.0.0.1", rport)).await {
                let mut buf = [0u8; 5];
                if v.write_all(b"hello").await.is_ok() && v.read_exact(&mut buf).await.is_ok() {
                    break buf;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        assert_eq!(&reply, b"hello");
        client.abort();
        let _ = std::fs::remove_dir_all(&reg);
    }

    /// A QUIC client told to stop says so on the wire, so the server lets go
    /// of its session and ports at once. Nothing else would tell it: a dead
    /// process leaves no FIN on UDP, and the session would hold the client's
    /// ports for the whole idle timeout, locking out its own restart.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_stopping_quic_client_frees_its_session_at_once() {
        let reg = std::env::temp_dir().join(format!("mt-quic-test-{}", std::process::id()));
        std::env::set_var("XDG_RUNTIME_DIR", &reg);

        let (srv, addr) = quic_server("tok", &[]).await;
        let rport = free_tcp_port();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let client = tokio::spawn(crate::client::run_until(
            crate::client::ClientCfg {
                server: addr.to_string(),
                token: "tok".into(),
                tunnels: vec![crate::protocol::Tunnel::new(rport, "9", "tcp")],
                pool: 2,
                sni: "www.bing.com".into(),
                pin_cert: None,
                no_tls: false,
                proxy: None,
                status_addr: None,
                no_status: true,
                stats_interval: 0,
                server_id: None,
                pass_version: false,
                quic: true,
            },
            async {
                let _ = stop_rx.await;
            },
        ));

        let deadline = Instant::now() + Duration::from_secs(5);
        while srv.sessions.lock().unwrap().is_empty() {
            assert!(Instant::now() < deadline, "the client never opened a session");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        stop_tx.send(()).unwrap();
        let ended = tokio::time::timeout(Duration::from_secs(3), client).await;
        assert!(matches!(ended, Ok(Ok(Ok(())))), "the client stops cleanly when asked");

        let deadline = Instant::now() + Duration::from_secs(2);
        while !srv.sessions.lock().unwrap().is_empty() {
            assert!(Instant::now() < deadline, "the session outlived its client");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let _ = std::fs::remove_dir_all(&reg);
    }

    /// A session with three parked workers, each tagged with a byte its peer
    /// sent before it was parked, so we can tell which one comes back.
    async fn parked_trio() -> (Arc<Session>, Vec<tokio::io::DuplexStream>) {
        let sess = Arc::new(Session::new("0123456789abcdef".repeat(4), "test".into()));
        let mut peers = Vec::new();
        for tag in [b'A', b'B', b'C'] {
            let (mut peer, parked) = tokio::io::duplex(64);
            peer.write_all(&[tag]).await.unwrap();
            sess.put_worker(Box::new(parked));
            peers.push(peer); // held open: dropping a peer would close the worker
        }
        (sess, peers)
    }

    async fn tag_of(mut c: Conn) -> u8 {
        let mut b = [0u8; 1];
        c.read_exact(&mut b).await.unwrap();
        b[0]
    }

    /// Visitors are served from the fresh end of the pool. The newest worker is
    /// the one most recently proven alive, so it is the least likely to have
    /// been dropped by something in the middle while nobody was watching.
    #[tokio::test]
    async fn serves_the_freshest_worker_first() {
        let (sess, _peers) = parked_trio().await;
        let first = sess.take_worker(Duration::from_secs(1)).await.unwrap();
        assert_eq!(tag_of(first).await, b'C');
        let second = sess.take_worker(Duration::from_secs(1)).await.unwrap();
        assert_eq!(tag_of(second).await, b'B');
    }

    /// The keeper works from the other end, so probing and serving stay out of
    /// each other's way, and a returned worker counts as the freshest.
    #[tokio::test]
    async fn probes_the_stalest_worker_first() {
        let (sess, _peers) = parked_trio().await;
        let stale = sess.take_stalest().expect("a worker is free");
        assert_eq!(sess.idle_count(), 2, "a worker under inspection is out of the pool");
        assert_eq!(tag_of(stale.conn).await, b'A');

        let (_peer, parked) = tokio::io::duplex(64);
        let now = Instant::now();
        sess.park(Idle { conn: Box::new(parked), born: now, seen: now });
        assert_eq!(sess.idle_count(), 3);
    }
}
