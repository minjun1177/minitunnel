//! Instance identity and the local instance registry.
//!
//! A server's id is the SHA-256 of its TLS certificate, so it is both a name
//! ("which instance is this?") and a verifiable fingerprint ("is this really
//! that instance?"). A client can pin it with `--server-id` instead of copying
//! a certificate file around.
//!
//! Running instances also drop a small file in a per-user runtime directory so
//! `minitunnel status` can find them by id without being told a host and port.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// A short, human-typable prefix of the full id.
pub const SHORT_LEN: usize = 16;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// SHA-256 as lowercase hex: of a certificate for an id, of `user:pass` for
/// HTTP credentials.
pub fn fingerprint(data: &[u8]) -> String {
    hex(ring::digest::digest(&ring::digest::SHA256, data).as_ref())
}

/// `bytes` random bytes as hex: an identity when there is no certificate to
/// fingerprint (a client, or `--no-tls`), and a session id.
pub fn random_hex(bytes: usize) -> String {
    use ring::rand::SecureRandom;
    let mut b = vec![0u8; bytes];
    ring::rand::SystemRandom::new().fill(&mut b).expect("system randomness unavailable");
    hex(&b)
}

pub fn short(id: &str) -> &str {
    &id[..SHORT_LEN.min(id.len())]
}

/// What a running instance advertises to other processes on this machine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    pub id: String,
    pub role: String,
    /// Where this instance serves its counters, if anywhere.
    pub status_addr: Option<String>,
    pub pid: u32,
    /// Server: the listen address. Client: the server it dials.
    pub endpoint: String,
    /// Client only: the id of the server it is connected to. This is what lets
    /// another tunnel on this machine be started by id instead of address.
    #[serde(default)]
    pub server_id: Option<String>,
}

/// Per-user directory holding one file per running instance.
fn registry_dir() -> PathBuf {
    if let Ok(d) = std::env::var("XDG_RUNTIME_DIR") {
        if !d.is_empty() {
            return PathBuf::from(d).join("minitunnel");
        }
    }
    let user = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "shared".into());
    std::env::temp_dir().join(format!("minitunnel-{user}"))
}

/// Creates the registry directory, private to this user where the OS allows it.
fn ensure_dir() -> Result<PathBuf> {
    let dir = registry_dir();
    if !dir.exists() {
        let mut b = std::fs::DirBuilder::new();
        b.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            // Keep other users out of a world-writable /tmp fallback.
            b.mode(0o700);
        }
        b.create(&dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    Ok(dir)
}

fn write(entry: &Entry) -> Result<PathBuf> {
    let dir = ensure_dir()?;
    let path = dir.join(format!("{}.json", entry.id));
    std::fs::write(&path, serde_json::to_vec_pretty(entry)?)
        .with_context(|| format!("writing {}", path.display()))?;
    Ok(path)
}

/// This instance's registry file, removed when the process unwinds. A process
/// that is killed outright leaves it behind for `prune_dead` to collect.
pub struct Registration(Option<PathBuf>);

impl Drop for Registration {
    fn drop(&mut self) {
        if let Some(p) = &self.0 {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Announces this instance to `minitunnel status`. The registry is a
/// convenience, so failing to write it is not a reason to refuse to run.
pub fn register(entry: &Entry) -> Registration {
    prune_dead();
    Registration(write(entry).ok())
}

/// Rewrites an entry that `register` already announced.
pub fn update(entry: &Entry) {
    let _ = write(entry);
}

/// Lists every instance file currently present. Entries may be stale if a
/// process was killed outright; callers confirm liveness by querying them.
pub fn list() -> Vec<Entry> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(registry_dir()) else { return out };
    for e in rd.flatten() {
        if e.path().extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        if let Ok(text) = std::fs::read_to_string(e.path()) {
            if let Ok(entry) = serde_json::from_str::<Entry>(&text) {
                out.push(entry);
            }
        }
    }
    out.sort_by(|a, b| a.role.cmp(&b.role).then(a.id.cmp(&b.id)));
    out
}

/// Finds the one instance whose id starts with `prefix`.
pub fn resolve(prefix: &str) -> Result<Entry> {
    let prefix = prefix.to_ascii_lowercase();
    let all = list();
    let hits: Vec<_> = all.into_iter().filter(|e| e.id.starts_with(&prefix)).collect();
    match hits.len() {
        1 => Ok(hits.into_iter().next().unwrap()),
        0 => anyhow::bail!(
            "no running instance with id starting {prefix:?} (try `minitunnel status` to list them)"
        ),
        n => anyhow::bail!("{n} instances match id prefix {prefix:?}; use more characters"),
    }
}

/// Removes registry files whose process is gone.
pub fn prune_dead() {
    for e in list() {
        if !pid_alive(e.pid) {
            let path = registry_dir().join(format!("{}.json", e.id));
            let _ = std::fs::remove_file(path);
        }
    }
}

#[cfg(unix)]
fn pid_alive(pid: u32) -> bool {
    // Signal 0 performs the permission/existence check without delivering.
    unsafe { libc_kill(pid as i32, 0) == 0 }
}

#[cfg(unix)]
extern "C" {
    #[link_name = "kill"]
    fn libc_kill(pid: i32, sig: i32) -> i32;
}

#[cfg(windows)]
fn pid_alive(pid: u32) -> bool {
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;
    const ERROR_ACCESS_DENIED: u32 = 5;

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
        fn GetExitCodeProcess(handle: isize, code: *mut u32) -> i32;
        fn CloseHandle(handle: isize) -> i32;
        fn GetLastError() -> u32;
    }

    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle == 0 {
            // A process we may not open still exists; only treat a genuine
            // "no such process" as dead.
            return GetLastError() == ERROR_ACCESS_DENIED;
        }
        let mut code = 0u32;
        let ok = GetExitCodeProcess(handle, &mut code) != 0;
        CloseHandle(handle);
        ok && code == STILL_ACTIVE
    }
}

/// Resolves a server id (or prefix) to an address, using what is already
/// running on this machine: the server itself, or any client already connected
/// to it. Returns the address to dial and the full server id, so the caller can
/// pin it.
///
/// This is a local lookup, not network discovery — it only knows about servers
/// this machine is already talking to.
pub fn resolve_server(prefix: &str) -> Result<(String, String)> {
    let prefix = prefix.to_ascii_lowercase();
    let mut hits: Vec<(String, String)> = Vec::new();

    for e in list() {
        let found = match e.role.as_str() {
            "server" if e.id.starts_with(&prefix) => Some((dialable(&e.endpoint), e.id.clone())),
            // A client matches on the server it is attached to, and also on its
            // own id - "the server this tunnel uses" is what the user means
            // either way.
            "client" => match &e.server_id {
                Some(sid) if sid.starts_with(&prefix) || e.id.starts_with(&prefix) => {
                    Some((e.endpoint.clone(), sid.clone()))
                }
                _ => None,
            },
            _ => None,
        };
        if let Some(hit) = found {
            if !hits.contains(&hit) {
                hits.push(hit);
            }
        }
    }

    match hits.len() {
        1 => Ok(hits.into_iter().next().unwrap()),
        0 => anyhow::bail!(
            "no server with id starting {prefix:?} is known on this machine \
             (run `minitunnel status` to see what is running; ids are only \
             resolvable where the server runs or a client is already connected)"
        ),
        n => anyhow::bail!("{n} different servers match id prefix {prefix:?}; use more characters"),
    }
}

/// A wildcard listen address is not dialable; talk to the loopback instead.
fn dialable(listen: &str) -> String {
    if let Some(port) = listen.strip_prefix("0.0.0.0:") {
        return format!("127.0.0.1:{port}");
    }
    if let Some(port) = listen.strip_prefix("[::]:") {
        return format!("127.0.0.1:{port}");
    }
    listen.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_stable_sha256_hex() {
        let f = fingerprint(b"hello");
        assert_eq!(f.len(), 64);
        assert_eq!(
            f,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn wildcard_listen_addresses_become_loopback() {
        assert_eq!(dialable("0.0.0.0:443"), "127.0.0.1:443");
        assert_eq!(dialable("[::]:8443"), "127.0.0.1:8443");
        assert_eq!(dialable("10.0.0.5:443"), "10.0.0.5:443");
    }

    #[test]
    fn short_ids_are_prefixes() {
        let id = fingerprint(b"x");
        assert_eq!(short(&id), &id[..16]);
        assert!(id.starts_with(short(&id)));
    }
}
