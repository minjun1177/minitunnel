//! Outbound proxy support for the client.
//!
//! Some networks allow no direct outbound connections at all and only offer a
//! proxy. Dialling the tunnel server through one keeps minitunnel usable there.
//! Both HTTP CONNECT and SOCKS5 are supported; TLS is layered on top of
//! whatever the proxy hands back, so the proxy sees only an opaque CONNECT to
//! the server's port.

use anyhow::{bail, Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Largest proxy handshake response we will buffer.
const MAX_RESPONSE: usize = 8 * 1024;

#[derive(Debug, Clone)]
pub enum Proxy {
    /// HTTP CONNECT proxy.
    Http { addr: String, auth: Option<(String, String)> },
    /// SOCKS5 proxy. Host names are resolved by the proxy.
    Socks5 { addr: String, auth: Option<(String, String)> },
}

impl Proxy {
    /// Parses `[scheme://][user:pass@]host:port`. The scheme defaults to
    /// `http`; `socks5` and `socks5h` select SOCKS5.
    pub fn parse(url: &str) -> Result<Proxy> {
        let (scheme, rest) = match url.split_once("://") {
            Some((s, r)) => (s.to_ascii_lowercase(), r),
            None => ("http".to_string(), url),
        };
        let (auth_part, hostport) = match rest.rsplit_once('@') {
            Some((a, h)) => (Some(a), h),
            None => (None, rest),
        };
        if hostport.is_empty() {
            bail!("proxy address is missing in {url:?}");
        }
        if !hostport.contains(':') {
            bail!("proxy needs an explicit port, e.g. http://proxy.example:8080");
        }
        let auth = auth_part.map(|a| match a.split_once(':') {
            Some((u, p)) => (u.to_string(), p.to_string()),
            None => (a.to_string(), String::new()),
        });
        let addr = hostport.to_string();
        match scheme.as_str() {
            "http" => Ok(Proxy::Http { addr, auth }),
            "socks5" | "socks5h" => Ok(Proxy::Socks5 { addr, auth }),
            other => bail!("unsupported proxy scheme {other:?} (use http, socks5)"),
        }
    }

    pub fn addr(&self) -> &str {
        match self {
            Proxy::Http { addr, .. } | Proxy::Socks5 { addr, .. } => addr,
        }
    }

    /// Opens a tunnelled TCP connection to `host:port` through the proxy.
    pub async fn connect(&self, host: &str, port: u16) -> Result<TcpStream> {
        let mut s = TcpStream::connect(self.addr())
            .await
            .with_context(|| format!("connecting to proxy {}", self.addr()))?;
        let _ = s.set_nodelay(true);
        match self {
            Proxy::Http { auth, .. } => http_connect(&mut s, host, port, auth).await?,
            Proxy::Socks5 { auth, .. } => socks5_connect(&mut s, host, port, auth).await?,
        }
        Ok(s)
    }
}

async fn http_connect(
    s: &mut TcpStream,
    host: &str,
    port: u16,
    auth: &Option<(String, String)>,
) -> Result<()> {
    let target = format!("{host}:{port}");
    let mut req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let Some((user, pass)) = auth {
        req.push_str(&format!(
            "Proxy-Authorization: Basic {}\r\n",
            crate::b64::encode(format!("{user}:{pass}").as_bytes())
        ));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await.context("sending CONNECT")?;

    // Read just the response head.
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = s.read(&mut byte).await.context("reading CONNECT response")?;
        if n == 0 {
            bail!("proxy closed the connection during CONNECT");
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") || buf.ends_with(b"\n\n") {
            break;
        }
        if buf.len() > MAX_RESPONSE {
            bail!("proxy sent an oversized CONNECT response");
        }
    }

    let head = String::from_utf8_lossy(&buf);
    let status = head.lines().next().unwrap_or_default();
    // "HTTP/1.1 200 Connection established"
    let code = status.split_whitespace().nth(1).unwrap_or("");
    if code != "200" {
        bail!("proxy refused CONNECT: {}", status.trim());
    }
    Ok(())
}

async fn socks5_connect(
    s: &mut TcpStream,
    host: &str,
    port: u16,
    auth: &Option<(String, String)>,
) -> Result<()> {
    // Greeting: offer no-auth, plus username/password when we have credentials.
    let methods: &[u8] = if auth.is_some() { &[0x00, 0x02] } else { &[0x00] };
    let mut greet = vec![0x05, methods.len() as u8];
    greet.extend_from_slice(methods);
    s.write_all(&greet).await.context("SOCKS5 greeting")?;

    let mut sel = [0u8; 2];
    s.read_exact(&mut sel).await.context("SOCKS5 method selection")?;
    if sel[0] != 0x05 {
        bail!("not a SOCKS5 proxy");
    }
    match sel[1] {
        0x00 => {}
        0x02 => {
            let Some((user, pass)) = auth else {
                bail!("proxy demands credentials but none were given");
            };
            if user.len() > 255 || pass.len() > 255 {
                bail!("proxy credentials are too long");
            }
            let mut m = vec![0x01, user.len() as u8];
            m.extend_from_slice(user.as_bytes());
            m.push(pass.len() as u8);
            m.extend_from_slice(pass.as_bytes());
            s.write_all(&m).await.context("SOCKS5 authentication")?;
            let mut r = [0u8; 2];
            s.read_exact(&mut r).await.context("SOCKS5 auth reply")?;
            if r[1] != 0x00 {
                bail!("proxy rejected the credentials");
            }
        }
        0xFF => bail!("proxy offered no acceptable authentication method"),
        other => bail!("proxy selected unsupported SOCKS5 auth method {other:#04x}"),
    }

    // CONNECT request, addressed by name so the proxy resolves it.
    if host.len() > 255 {
        bail!("host name too long for SOCKS5");
    }
    let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await.context("SOCKS5 connect request")?;

    let mut head = [0u8; 4];
    s.read_exact(&mut head).await.context("SOCKS5 reply")?;
    if head[1] != 0x00 {
        bail!("proxy refused the connection: {}", socks5_error(head[1]));
    }
    // Consume the bound address so the stream starts at the payload.
    match head[3] {
        0x01 => {
            let mut skip = [0u8; 4];
            s.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            s.read_exact(&mut len).await?;
            let mut skip = vec![0u8; len[0] as usize];
            s.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 16];
            s.read_exact(&mut skip).await?;
        }
        other => bail!("proxy returned unknown address type {other:#04x}"),
    }
    let mut port_buf = [0u8; 2];
    s.read_exact(&mut port_buf).await?;
    Ok(())
}

fn socks5_error(code: u8) -> &'static str {
    match code {
        0x01 => "general SOCKS server failure",
        0x02 => "connection not allowed by ruleset",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unknown error",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proxy_urls() {
        assert!(matches!(Proxy::parse("proxy:8080").unwrap(), Proxy::Http { .. }));
        assert!(matches!(Proxy::parse("http://p:3128").unwrap(), Proxy::Http { .. }));
        assert!(matches!(Proxy::parse("socks5://p:1080").unwrap(), Proxy::Socks5 { .. }));

        let p = Proxy::parse("http://bob:s3cret@p.example:8080").unwrap();
        match p {
            Proxy::Http { addr, auth } => {
                assert_eq!(addr, "p.example:8080");
                assert_eq!(auth, Some(("bob".into(), "s3cret".into())));
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn rejects_bad_proxy_urls() {
        assert!(Proxy::parse("http://noport").is_err());
        assert!(Proxy::parse("ftp://p:21").is_err());
    }
}
