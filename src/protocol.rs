//! Wire protocol: one length-prefixed JSON frame per control/handshake message.
//! After the handshake a connection carries raw tunnelled bytes with no framing,
//! so the data path has zero protocol overhead.

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Caps the size of a single control frame. Only signalling is framed.
pub const MAX_MSG: usize = 1 << 20; // 1 MiB

/// Version each peer announces during the handshake. Client and server must
/// match unless `--pass-version` is given on the checking side.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub const PROTO_TCP: &str = "tcp";
pub const PROTO_UDP: &str = "udp";
/// TCP plus HTTP forwarding-header injection on the server side.
pub const PROTO_HTTP: &str = "http";

fn default_proto() -> String {
    PROTO_TCP.to_string()
}

/// Maps a public port on the server to a local address on the client.
///
/// The policy fields travel with the tunnel because the client declares the
/// tunnel, but they are enforced on the server: it is the only side that sees
/// the visitor's address and their request headers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tunnel {
    pub rport: u16,
    pub local: String,
    /// "tcp", "udp" or "http". Defaults to TCP so older peers stay compatible.
    #[serde(default = "default_proto")]
    pub proto: String,
    /// Addresses and networks allowed to reach this public port. Empty means
    /// everyone, which is what every tunnel did before this field existed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
    /// HTTP tunnels only: hex SHA-256 of `user:pass` that a visitor must
    /// present in `Authorization: Basic`. The password itself never leaves the
    /// client, and the server has no use for it beyond this comparison.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub auth: String,
    /// Bytes per second this port may move in both directions together.
    /// 0 is no limit.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub rate: u64,
    /// Most connections allowed at once on this port. 0 is no limit.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub max_conns: u32,
    /// Shut out a source that opens connections faster than this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ban: Option<BanSpec>,
}

/// How often one source address may connect before it is turned away.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct BanSpec {
    pub count: u32,
    pub window_secs: u64,
    pub ban_secs: u64,
}

impl Tunnel {
    /// A tunnel with no policy attached. A bare port on the local side means
    /// loopback.
    pub fn new(rport: u16, local: &str, proto: &str) -> Tunnel {
        Tunnel {
            rport,
            local: if local.contains(':') { local.to_string() } else { format!("127.0.0.1:{local}") },
            proto: proto.to_string(),
            allow: Vec::new(),
            auth: String::new(),
            rate: 0,
            max_conns: 0,
            ban: None,
        }
    }

    pub fn is_udp(&self) -> bool {
        self.proto == PROTO_UDP
    }
    pub fn is_http(&self) -> bool {
        self.proto == PROTO_HTTP
    }
}

/// Puts a parsed ban rule into the shape that travels on the wire.
pub fn ban_spec(rule: &crate::limits::BanRule) -> BanSpec {
    BanSpec {
        count: rule.count,
        window_secs: rule.window.as_secs(),
        ban_secs: rule.ban.as_secs(),
    }
}

/// Hex SHA-256 of `user:pass`, as carried in `Tunnel::auth`.
pub fn credential_hash(user_pass: &str) -> String {
    crate::identity::fingerprint(user_pass.as_bytes())
}

/// Checks presented `user:pass` against a stored hash. An empty hash means no
/// credentials were configured, which can never be satisfied — the caller is
/// expected not to ask in that case.
pub fn credential_matches(hash_hex: &str, presented: &str) -> bool {
    !hash_hex.is_empty() && auth_ok(hash_hex, &credential_hash(presented))
}

/// The single control/handshake message type.
///
/// Kinds:
///   control -> ack   client opens the control channel, declares tunnels
///   worker           client registers an idle worker connection
///   start            server tells a worker which tunnel to service
///   ping / pong      control-channel keepalive
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Msg {
    pub kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub auth: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sid: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tunnels: Vec<Tunnel>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub ok: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bound: Vec<u16>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub rport: u16,
    /// Transport for a `start` message: "tcp" (default) or "udp".
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub proto: String,
    /// Sender's version: the client's in `control`, the server's in `ack`.
    /// Empty when the peer predates version checking.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub version: String,
}

fn is_false(b: &bool) -> bool {
    !*b
}
fn is_zero(n: &u16) -> bool {
    *n == 0
}
fn is_zero_u32(n: &u32) -> bool {
    *n == 0
}
fn is_zero_u64(n: &u64) -> bool {
    *n == 0
}

impl Msg {
    fn of(kind: &str) -> Self {
        Msg { kind: kind.to_string(), ..Default::default() }
    }
    pub fn control(auth: &str, tunnels: Vec<Tunnel>) -> Self {
        Msg { auth: auth.to_string(), tunnels, version: VERSION.to_string(), ..Msg::of("control") }
    }
    pub fn worker(auth: &str, sid: &str) -> Self {
        Msg { auth: auth.to_string(), sid: sid.to_string(), ..Msg::of("worker") }
    }
    pub fn ack_ok(sid: &str, bound: Vec<u16>) -> Self {
        Msg { ok: true, sid: sid.to_string(), bound, version: VERSION.to_string(), ..Msg::of("ack") }
    }
    pub fn ack_err(err: &str) -> Self {
        Msg { ok: false, error: err.to_string(), version: VERSION.to_string(), ..Msg::of("ack") }
    }
    pub fn start(rport: u16) -> Self {
        Msg { rport, ..Msg::of("start") }
    }
    pub fn start_udp(rport: u16) -> Self {
        Msg { rport, proto: PROTO_UDP.to_string(), ..Msg::of("start") }
    }
    pub fn ping() -> Self {
        Msg::of("ping")
    }
    pub fn pong() -> Self {
        Msg::of("pong")
    }
}

/// Serializes `m` and writes it as one length-prefixed frame in a single write,
/// so the frame lands in as few TLS records as possible.
pub async fn write_msg<W: AsyncWrite + Unpin>(w: &mut W, m: &Msg) -> Result<()> {
    let data = serde_json::to_vec(m)?;
    if data.len() > MAX_MSG {
        bail!("message too large: {} bytes", data.len());
    }
    let mut buf = Vec::with_capacity(4 + data.len());
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(&data);
    w.write_all(&buf).await?;
    w.flush().await?;
    Ok(())
}

/// Reads exactly one length-prefixed frame.
pub async fn read_msg<R: AsyncRead + Unpin>(r: &mut R) -> Result<Msg> {
    let mut hdr = [0u8; 4];
    r.read_exact(&mut hdr).await?;
    let n = u32::from_be_bytes(hdr) as usize;
    if n == 0 || n > MAX_MSG {
        bail!("invalid frame length: {}", n);
    }
    let mut data = vec![0u8; n];
    r.read_exact(&mut data).await?;
    Ok(serde_json::from_slice(&data)?)
}

/// Shows a peer's version for logs; old peers do not send one.
pub fn version_label(v: &str) -> &str {
    if v.is_empty() {
        "unknown (older than version checking)"
    } else {
        v
    }
}

/// Compares a presented token against the expected one without leaking where
/// they differ. An empty expected token disables authentication.
pub fn auth_ok(expected: &str, presented: &str) -> bool {
    if expected.is_empty() {
        return true;
    }
    let (a, b) = (expected.as_bytes(), presented.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}
