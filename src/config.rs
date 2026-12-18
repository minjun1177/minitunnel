//! Optional TOML configuration.
//!
//! Every value has a command-line equivalent; the file just saves typing and
//! keeps tokens out of shell history. Command-line flags take precedence over
//! the file so a config can be overridden ad hoc.

use crate::protocol::{Tunnel, PROTO_HTTP, PROTO_TCP, PROTO_UDP};
use anyhow::{bail, Context, Result};
use serde::Deserialize;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct File {
    #[serde(default)]
    pub server: Option<ServerSection>,
    #[serde(default)]
    pub client: Option<ClientSection>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerSection {
    pub listen: Option<String>,
    pub bind: Option<String>,
    pub token: Option<String>,
    pub cert: Option<String>,
    pub key: Option<String>,
    pub no_tls: Option<bool>,
    /// Also accept clients over QUIC (UDP) on the listen port.
    pub quic: Option<bool>,
    pub status_addr: Option<String>,
    pub stats_interval: Option<u64>,
    pub no_status: Option<bool>,
    /// Persist the self-signed certificate so the server id is stable.
    pub identity: Option<String>,
    /// Accept clients running a different version.
    pub pass_version: Option<bool>,
    /// Addresses allowed to reach the tunnel port at all.
    #[serde(default)]
    pub allow: Option<Vec<String>>,
    /// Repeated `[[server.client]]` tables: one token per client, each with
    /// its own limits. When at least one is present, `token` still works as a
    /// catch-all only if it is set.
    #[serde(default)]
    pub client: Vec<ClientAuthSection>,
}

/// One named client the server will accept, and what it may do.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientAuthSection {
    /// Shown in logs instead of the bare session id.
    pub name: String,
    /// This client's own shared secret.
    pub token: String,
    /// Public ports it may ask for. Empty means any free port.
    #[serde(default)]
    pub ports: Vec<u16>,
    /// Addresses it may connect from. Empty means anywhere.
    #[serde(default)]
    pub allow: Vec<String>,
    /// Bytes per second across every port this client holds, e.g. "10MB".
    pub rate: Option<String>,
    /// Most connections at once across every port it holds.
    pub max_conns: Option<u32>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientSection {
    pub server: Option<String>,
    pub token: Option<String>,
    pub pool: Option<usize>,
    pub sni: Option<String>,
    pub server_cert: Option<String>,
    pub no_tls: Option<bool>,
    /// Reach the server over QUIC instead of TCP+TLS.
    pub quic: Option<bool>,
    pub proxy: Option<String>,
    pub status_addr: Option<String>,
    pub stats_interval: Option<u64>,
    pub no_status: Option<bool>,
    /// Pin the server by its id (certificate fingerprint).
    pub server_id: Option<String>,
    /// Connect even if the server runs a different version.
    pub pass_version: Option<bool>,
    /// Repeated `[[client.tunnel]]` tables.
    #[serde(default)]
    pub tunnel: Vec<TunnelSection>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelSection {
    /// Public port opened on the server.
    pub remote: u16,
    /// Local address the client forwards to; a bare port means loopback.
    pub local: String,
    /// "tcp" (default), "udp" or "http".
    #[serde(default)]
    pub proto: Option<String>,
    /// Addresses allowed to reach this public port. Empty means everyone.
    #[serde(default)]
    pub allow: Vec<String>,
    /// `user:pass` a visitor must present (HTTP tunnels only). Only its hash
    /// is sent to the server.
    #[serde(default)]
    pub auth: Option<String>,
    /// Bytes per second for this port, both directions together, e.g. "1MB".
    pub rate: Option<String>,
    /// Most connections allowed at once on this port.
    pub max_conns: Option<u32>,
    /// Ban a source that connects too often: "COUNT/WINDOW[:BANTIME]".
    pub ban: Option<String>,
}

/// Credentials are `user:pass`; an empty half is a configuration slip that
/// would otherwise turn into an unusable login.
pub fn check_credentials(cred: &str) -> Result<&str> {
    match cred.split_once(':') {
        Some((u, p)) if !u.is_empty() && !p.is_empty() => Ok(cred),
        _ => bail!("credentials must look like USER:PASS, got {cred:?}"),
    }
}

impl File {
    pub fn load(path: &str) -> Result<File> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading config file {path}"))?;
        toml::from_str(&text).with_context(|| format!("parsing config file {path}"))
    }
}

impl TunnelSection {
    pub fn to_tunnel(&self) -> Result<Tunnel> {
        let proto = match self.proto.as_deref().unwrap_or(PROTO_TCP) {
            PROTO_TCP => PROTO_TCP,
            PROTO_UDP => PROTO_UDP,
            PROTO_HTTP => PROTO_HTTP,
            other => bail!("unknown tunnel proto {other:?} (use tcp, udp or http)"),
        };
        if self.remote == 0 {
            bail!("tunnel remote port must not be 0");
        }
        let local = self.local.trim();
        if local.is_empty() {
            bail!("tunnel {} has an empty local address", self.remote);
        }
        let mut t = Tunnel::new(self.remote, local, proto);
        if let Some(cred) = self.auth.as_deref() {
            if !t.is_http() {
                bail!("tunnel {} sets auth, which only applies to http tunnels", self.remote);
            }
            t.auth = crate::protocol::credential_hash(check_credentials(cred)?);
        }
        // Fail on a bad rule here rather than at connect time, where the error
        // would arrive as a rejected handshake.
        crate::netacl::Acl::parse(&self.allow)
            .with_context(|| format!("tunnel {} allow list", self.remote))?;
        t.allow = self.allow.clone();
        if let Some(r) = &self.rate {
            t.rate = crate::limits::parse_size(r)
                .with_context(|| format!("tunnel {} rate", self.remote))?;
        }
        t.max_conns = self.max_conns.unwrap_or(0);
        if let Some(b) = &self.ban {
            let rule = crate::limits::parse_ban(b)
                .with_context(|| format!("tunnel {} ban rule", self.remote))?;
            t.ban = Some(crate::protocol::ban_spec(&rule));
        }
        Ok(t)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section(local: &str) -> TunnelSection {
        TunnelSection {
            remote: 8080,
            local: local.into(),
            proto: None,
            allow: Vec::new(),
            auth: None,
            rate: None,
            max_conns: None,
            ban: None,
        }
    }

    /// The file takes the same shorthand as `-t`, and refuses the same slip:
    /// an empty address would otherwise only fail once a visitor arrives.
    #[test]
    fn a_local_address_is_a_port_an_address_or_an_error() {
        assert_eq!(section("22").to_tunnel().unwrap().local, "127.0.0.1:22");
        assert_eq!(section(" 10.0.0.5:80 ").to_tunnel().unwrap().local, "10.0.0.5:80");
        assert!(section("").to_tunnel().is_err());
        assert!(section("  ").to_tunnel().is_err());
    }
}
