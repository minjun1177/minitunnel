//! HTTP request rewriting and access control for `--http` tunnels.
//!
//! The server is the only party that sees the real client address, so it
//! injects the forwarding headers on the way into the tunnel. Responses are
//! never touched.
//!
//! Requests are tracked across a keep-alive connection, which means the body
//! framing (Content-Length / chunked) has to be understood well enough to find
//! where the next request begins. Anything that does not parse as HTTP is
//! passed through untouched rather than corrupted.

use std::io;
use std::net::IpAddr;
use std::time::Duration;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::time::timeout;

/// Refuse to buffer a request head larger than this; fall back to passthrough.
const MAX_HEAD: usize = 64 * 1024;

/// How long a half-written head may be held back before we give up on rewriting
/// and let the bytes through. Nothing that has already arrived may sit here
/// longer than this, or a peer whose first bytes merely *look* like HTTP could
/// wedge its own connection.
const HEAD_STALL: Duration = Duration::from_secs(5);

/// Longest method name we will believe in while peeking at the first bytes.
const MAX_METHOD: usize = 24;

/// Sent to a visitor who did not present the credentials the tunnel asks for.
/// It goes out on the public connection alone: no worker is spent on it.
pub const UNAUTHORIZED: &[u8] = b"HTTP/1.1 401 Unauthorized\r\n\
    WWW-Authenticate: Basic realm=\"minitunnel\", charset=\"UTF-8\"\r\n\
    Content-Length: 0\r\n\
    Connection: close\r\n\r\n";

/// The read side of a public HTTP connection. Buffered, because finding where
/// one request ends means reading the head a line at a time, and because the
/// buffer has to survive the hand-off from the auth gate to the forwarder.
pub type Source<R> = BufReader<R>;

pub fn source<R: AsyncRead>(r: R) -> Source<R> {
    BufReader::new(r)
}

/// What the credential check made of the first request.
pub enum Gate {
    /// Authorized. The head it read comes back, to be forwarded as usual.
    Pass(Vec<u8>),
    /// Credentials missing or wrong.
    Denied,
    /// Not an HTTP request, so there is nothing to check. A tunnel that asks
    /// for credentials cannot let these bytes past.
    NotHttp,
    /// Nothing arrived, or the connection ended.
    Closed,
}

/// What came next on the connection.
enum Incoming {
    /// A complete request head, blank line included.
    Head(Vec<u8>),
    /// Not an HTTP request head after all. Whatever was read comes with it, so
    /// the caller can put it back on the wire before going transparent.
    Raw(Vec<u8>),
    /// Clean end of the connection.
    Closed,
}

/// Reads the first request and checks it against `hash` (hex SHA-256 of
/// `user:pass`). Called before a worker is claimed, so a flood of wrong
/// passwords cannot drain the pool.
pub async fn authorize<R: AsyncRead + Unpin>(src: &mut Source<R>, hash: &str) -> Gate {
    match next_head(src).await {
        Ok(Incoming::Head(head)) => {
            if authorized(&head, hash) {
                Gate::Pass(head)
            } else {
                Gate::Denied
            }
        }
        Ok(Incoming::Raw(_)) => Gate::NotHttp,
        Ok(Incoming::Closed) | Err(_) => Gate::Closed,
    }
}

enum Body {
    None,
    Length(u64),
    Chunked,
}

struct Head {
    bytes: Vec<u8>,
    body: Body,
    /// Protocol switch (WebSocket etc.): stop parsing after this request.
    upgrade: bool,
}

/// Copies the request direction, adding `X-Forwarded-For` and
/// `mt-connection-ip` to every request. `peer` is the address the connection
/// actually came from.
///
/// `first` is a head the auth gate already read, and `auth` keeps credentials
/// enforced on the later requests of a kept-alive connection.
pub async fn forward_with_headers<R, W>(
    src: &mut Source<R>,
    dst: &mut W,
    peer: Option<IpAddr>,
    mut first: Option<Vec<u8>>,
    auth: Option<&str>,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    if peer.is_none() && auth.is_none() {
        tokio::io::copy(src, dst).await?;
        return Ok(());
    }

    loop {
        let raw = match first.take() {
            Some(head) => head, // read and already authorized by the gate
            None => match next_head(src).await? {
                Incoming::Head(head) => head,
                Incoming::Closed => return Ok(()),
                Incoming::Raw(held) => {
                    if auth.is_some() {
                        // Credentials cannot be checked on bytes that are not
                        // HTTP, and passing them through unchecked would be a
                        // hole in the very thing the tunnel was asked to do.
                        return Ok(());
                    }
                    dst.write_all(&held).await?;
                    tokio::io::copy(src, dst).await?;
                    return Ok(());
                }
            },
        };

        if let Some(hash) = auth {
            if !authorized(&raw, hash) {
                // A 401 cannot be written from here: on a kept-alive
                // connection the reply side belongs to the copy running
                // alongside. Ending the connection sends the visitor back to
                // a fresh one, which is answered properly by the gate.
                return Ok(());
            }
        }

        let Some(head) = rewrite(&raw, peer) else {
            dst.write_all(&raw).await?;
            tokio::io::copy(src, dst).await?;
            return Ok(());
        };

        dst.write_all(&head.bytes).await?;
        dst.flush().await?;

        match head.body {
            Body::None => {}
            Body::Length(n) => copy_exact(src, dst, n).await?,
            Body::Chunked => copy_chunked(src, dst).await?,
        }

        if head.upgrade {
            tokio::io::copy(src, dst).await?;
            return Ok(());
        }
    }
}

/// Reads the next request head, deciding as early as possible whether these
/// bytes are HTTP at all.
async fn next_head<R: AsyncRead + Unpin>(src: &mut Source<R>) -> io::Result<Incoming> {
    // Judge before holding anything back. A TLS record (wss://), a WebSocket
    // frame or any other binary protocol has no blank line to wait for, so
    // buffering it here would stall the connection instead of being
    // transparent. Nothing is consumed, so a copy still sees every byte.
    match src.fill_buf().await {
        Ok(peek) if peek.is_empty() => return Ok(Incoming::Closed),
        Ok(peek) if !starts_like_request(peek) => return Ok(Incoming::Raw(Vec::new())),
        Ok(_) => {}
        Err(e) => return Err(e),
    }

    let mut raw = Vec::new();
    match read_head(src, &mut raw).await {
        Ok(true) => Ok(Incoming::Head(raw)),
        // Clean end, or a head that stopped half-way: hand back what we hold.
        Ok(false) if raw.is_empty() => Ok(Incoming::Closed),
        Ok(false) | Err(_) => Ok(Incoming::Raw(raw)),
    }
}

/// Does this head carry `Authorization: Basic` credentials matching `hash`?
fn authorized(head: &[u8], hash: &str) -> bool {
    // skip(1): the request line, which carries no headers.
    for line in head.split_inclusive(|&b| b == b'\n').skip(1) {
        let line = trim_eol(line);
        if line.is_empty() {
            break;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else { continue };
        if !line[..colon].eq_ignore_ascii_case(b"authorization") {
            continue;
        }
        let value = trim_ws(&line[colon + 1..]);
        let Some(encoded) = strip_prefix_ci(value, b"basic ") else { continue };
        let Some(raw) = crate::b64::decode(trim_ws(encoded)) else { continue };
        let Ok(text) = std::str::from_utf8(&raw) else { continue };
        return crate::protocol::credential_matches(hash, text);
    }
    false
}

/// `Basic ` and `basic ` are the same scheme name.
fn strip_prefix_ci<'a>(value: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    let (head, rest) = value.split_at_checked(prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then_some(rest)
}

/// Reads up to and including the blank line that ends a request head.
/// Returns `false` on a clean EOF; an error means "give up rewriting", and the
/// caller then flushes what was read and turns transparent.
async fn read_head<R: AsyncBufRead + Unpin>(src: &mut R, buf: &mut Vec<u8>) -> io::Result<bool> {
    loop {
        let start = buf.len();
        let n = if buf.is_empty() {
            // Nothing is held back yet, so waiting costs the peer nothing.
            src.read_until(b'\n', buf).await?
        } else {
            // Part of the head is already in hand. Cancelling `read_until`
            // keeps what it appended, so the timeout only ends the wait.
            match timeout(HEAD_STALL, src.read_until(b'\n', buf)).await {
                Ok(r) => r?,
                Err(_) => {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "HTTP head stalled"))
                }
            }
        };
        if n == 0 {
            return Ok(false);
        }
        let line = &buf[start..];
        if line == b"\r\n" || line == b"\n" {
            return Ok(true);
        }
        // Judge the request line as soon as it is complete rather than holding
        // the rest of a non-HTTP stream hostage to a blank line.
        if start == 0 && !is_request_line(trim_eol(line)) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "not an HTTP request line"));
        }
        if buf.len() > MAX_HEAD {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "HTTP head too large"));
        }
    }
}

/// Could these first bytes begin a request line? A method is an uppercase
/// token followed by a space, so one byte is usually enough to tell a TLS
/// ClientHello (`0x16`) or a WebSocket frame (`0x81`) from `GET `.
fn starts_like_request(peek: &[u8]) -> bool {
    for (i, &b) in peek.iter().enumerate() {
        if b == b' ' {
            return i > 0;
        }
        if !b.is_ascii_uppercase() && b != b'-' {
            return false;
        }
        if i >= MAX_METHOD {
            return false;
        }
    }
    true // too few bytes to judge yet; the full line is checked later
}

/// A complete first line that we are willing to rewrite: HTTP/1.x, and not the
/// HTTP/2 prior-knowledge preface.
fn is_request_line(line: &[u8]) -> bool {
    !line.is_empty()
        && !line.starts_with(b"PRI ")
        && line.windows(5).any(|w| w == b"HTTP/")
}

/// Rebuilds the head with forwarding headers. Returns `None` when the bytes do
/// not look like an HTTP/1.x request, so the caller can fall back to a raw copy.
/// A forged `mt-connection-ip` is dropped whether or not we have an address of
/// our own to put there.
fn rewrite(raw: &[u8], peer: Option<IpAddr>) -> Option<Head> {
    let mut lines = raw.split_inclusive(|&b| b == b'\n');
    let request_line = trim_eol(lines.next()?);
    // Not HTTP/1.x (or the HTTP/2 prior-knowledge preface): nothing to rewrite.
    if !is_request_line(request_line) {
        return None;
    }

    let mut out = Vec::with_capacity(raw.len() + 96);
    out.extend_from_slice(request_line);
    out.extend_from_slice(b"\r\n");

    let mut xff: Vec<u8> = Vec::new();
    let mut body = Body::None;
    let mut chunked = false;
    let mut upgrade = false;

    for line in lines {
        let line = trim_eol(line);
        if line.is_empty() {
            break;
        }
        let colon = line.iter().position(|&b| b == b':')?;
        let name = &line[..colon];
        let value = trim_ws(&line[colon + 1..]);

        match name.to_ascii_lowercase().as_slice() {
            b"x-forwarded-for" => {
                // Preserve the existing chain; our address is appended below.
                if !xff.is_empty() {
                    xff.extend_from_slice(b", ");
                }
                xff.extend_from_slice(value);
                continue;
            }
            // Never trust an inbound value: a client could forge its own IP.
            b"mt-connection-ip" => continue,
            b"content-length" => {
                if let Ok(s) = std::str::from_utf8(value) {
                    if let Ok(n) = s.trim().parse::<u64>() {
                        body = Body::Length(n);
                    }
                }
            }
            b"transfer-encoding" => {
                if contains_ci(value, b"chunked") {
                    chunked = true;
                }
            }
            b"upgrade" => upgrade = true,
            _ => {}
        }
        out.extend_from_slice(line);
        out.extend_from_slice(b"\r\n");
    }

    // Transfer-Encoding wins over Content-Length when both are present.
    if chunked {
        body = Body::Chunked;
    }

    match peer {
        Some(peer) => {
            let peer = peer.to_string();
            if !xff.is_empty() {
                xff.extend_from_slice(b", ");
            }
            xff.extend_from_slice(peer.as_bytes());

            out.extend_from_slice(b"X-Forwarded-For: ");
            out.extend_from_slice(&xff);
            out.extend_from_slice(b"\r\nmt-connection-ip: ");
            out.extend_from_slice(peer.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        // No address to attribute the request to (the socket had no peer, which
        // should not happen): put the chain back as it came and inject nothing.
        None if !xff.is_empty() => {
            out.extend_from_slice(b"X-Forwarded-For: ");
            out.extend_from_slice(&xff);
            out.extend_from_slice(b"\r\n");
        }
        None => {}
    }
    out.extend_from_slice(b"\r\n");

    Some(Head { bytes: out, body, upgrade })
}

async fn copy_exact<R, W>(src: &mut R, dst: &mut W, mut n: u64) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = [0u8; 16 * 1024];
    while n > 0 {
        let want = n.min(buf.len() as u64) as usize;
        let read = src.read(&mut buf[..want]).await?;
        if read == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "request body truncated"));
        }
        dst.write_all(&buf[..read]).await?;
        n -= read as u64;
    }
    dst.flush().await?;
    Ok(())
}

/// Relays a chunked body verbatim, stopping after the terminal chunk and its
/// trailers so the next request can be parsed.
async fn copy_chunked<R, W>(src: &mut R, dst: &mut W) -> io::Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        let mut line = Vec::new();
        if src.read_until(b'\n', &mut line).await? == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "chunk header truncated"));
        }
        dst.write_all(&line).await?;

        let header = trim_eol(&line);
        let size_field = match header.iter().position(|&b| b == b';') {
            Some(i) => &header[..i],
            None => header,
        };
        let size = std::str::from_utf8(trim_ws(size_field))
            .ok()
            .and_then(|s| u64::from_str_radix(s, 16).ok())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad chunk size"))?;

        if size == 0 {
            // Trailer section, ended by a blank line.
            loop {
                let mut t = Vec::new();
                if src.read_until(b'\n', &mut t).await? == 0 {
                    return Ok(());
                }
                dst.write_all(&t).await?;
                if t == b"\r\n" || t == b"\n" {
                    dst.flush().await?;
                    return Ok(());
                }
            }
        }

        copy_exact(src, dst, size).await?;

        // The CRLF that terminates the chunk data.
        let mut crlf = Vec::new();
        src.read_until(b'\n', &mut crlf).await?;
        dst.write_all(&crlf).await?;
    }
}

fn trim_eol(mut s: &[u8]) -> &[u8] {
    if s.ends_with(b"\n") {
        s = &s[..s.len() - 1];
    }
    if s.ends_with(b"\r") {
        s = &s[..s.len() - 1];
    }
    s
}

fn trim_ws(mut s: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = s {
        if *first == b' ' || *first == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    while let [rest @ .., last] = s {
        if *last == b' ' || *last == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    s
}

fn contains_ci(haystack: &[u8], needle: &[u8]) -> bool {
    let h = haystack.to_ascii_lowercase();
    h.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn run(input: &[u8], peer: &str) -> String {
        let mut out = Vec::new();
        let mut src = source(input);
        forward_with_headers(&mut src, &mut out, Some(peer.parse().unwrap()), None, None)
            .await
            .unwrap();
        String::from_utf8(out).unwrap()
    }

    /// Same, with a credential hash in force.
    async fn run_guarded(input: &[u8], cred: &str) -> String {
        let hash = crate::protocol::credential_hash(cred);
        let mut out = Vec::new();
        let mut src = source(input);
        forward_with_headers(
            &mut src,
            &mut out,
            Some("203.0.113.9".parse().unwrap()),
            None,
            Some(&hash),
        )
        .await
        .unwrap();
        String::from_utf8_lossy(&out).into_owned()
    }

    #[tokio::test]
    async fn injects_headers_into_a_plain_request() {
        let out = run(b"GET /x HTTP/1.1\r\nHost: a\r\n\r\n", "203.0.113.9").await;
        assert!(out.starts_with("GET /x HTTP/1.1\r\n"));
        assert!(out.contains("Host: a\r\n"));
        assert!(out.contains("X-Forwarded-For: 203.0.113.9\r\n"));
        assert!(out.contains("mt-connection-ip: 203.0.113.9\r\n"));
        assert!(out.ends_with("\r\n\r\n"));
    }

    #[tokio::test]
    async fn appends_to_an_existing_forwarded_chain() {
        let out = run(
            b"GET / HTTP/1.1\r\nX-Forwarded-For: 198.51.100.7, 10.0.0.1\r\n\r\n",
            "203.0.113.9",
        )
        .await;
        assert!(out.contains("X-Forwarded-For: 198.51.100.7, 10.0.0.1, 203.0.113.9\r\n"));
        // the original header must not survive twice
        assert_eq!(out.matches("X-Forwarded-For:").count(), 1);
    }

    /// A client must not be able to forge its own reported address.
    #[tokio::test]
    async fn overwrites_a_spoofed_connection_ip() {
        let out = run(
            b"GET / HTTP/1.1\r\nmt-connection-ip: 1.2.3.4\r\n\r\n",
            "203.0.113.9",
        )
        .await;
        assert!(!out.contains("1.2.3.4"));
        assert_eq!(out.matches("mt-connection-ip:").count(), 1);
        assert!(out.contains("mt-connection-ip: 203.0.113.9\r\n"));
    }

    /// Keep-alive: every request on the connection gets the headers, which
    /// means the body of the first one must be measured correctly.
    #[tokio::test]
    async fn rewrites_second_request_after_a_body() {
        let input = b"POST /a HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello\
                      GET /b HTTP/1.1\r\nHost: h\r\n\r\n";
        let out = run(input, "203.0.113.9").await;
        assert_eq!(out.matches("mt-connection-ip: 203.0.113.9").count(), 2);
        assert!(out.contains("hello"));
        assert!(out.contains("GET /b HTTP/1.1"));
    }

    #[tokio::test]
    async fn rewrites_after_a_chunked_body() {
        let input = b"POST /a HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n\
                      5\r\nhello\r\n0\r\n\r\n\
                      GET /b HTTP/1.1\r\n\r\n";
        let out = run(input, "203.0.113.9").await;
        assert_eq!(out.matches("mt-connection-ip: 203.0.113.9").count(), 2);
        assert!(out.contains("5\r\nhello\r\n0\r\n\r\n"));
    }

    /// Non-HTTP bytes must pass through byte-for-byte rather than be mangled.
    #[tokio::test]
    async fn passes_through_non_http() {
        let raw: &[u8] = b"\x16\x03\x01\x02\x00binary-tls-ish-bytes";
        let mut out = Vec::new();
        let mut src = source(raw);
        forward_with_headers(&mut src, &mut out, Some("203.0.113.9".parse().unwrap()), None, None)
            .await
            .unwrap();
        assert_eq!(out, raw);
    }

    /// The bytes of a `wss://` handshake (or any other non-HTTP protocol) must
    /// reach the local service while the peer is still connected. Waiting for a
    /// blank line that never comes used to hold them until EOF, which wedged the
    /// connection and pinned the worker serving it.
    #[tokio::test]
    async fn forwards_non_http_bytes_without_waiting_for_eof() {
        let (mut client, src) = tokio::io::duplex(4096);
        let (mut dst, mut out) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let mut src = source(src);
            let peer = Some("203.0.113.9".parse().unwrap());
            let _ = forward_with_headers(&mut src, &mut dst, peer, None, None).await;
        });

        let hello: &[u8] = b"\x16\x03\x01\x00\x05hello"; // TLS ClientHello shape
        client.write_all(hello).await.unwrap();

        let mut buf = [0u8; 32];
        let n = timeout(Duration::from_secs(2), out.read(&mut buf))
            .await
            .expect("non-HTTP bytes must be relayed before EOF")
            .unwrap();
        assert_eq!(&buf[..n], hello);
    }

    /// A peer that starts a head and then stops must not have its bytes held
    /// back for ever either.
    #[tokio::test(start_paused = true)]
    async fn flushes_a_head_that_stops_half_way() {
        let (mut client, src) = tokio::io::duplex(4096);
        let (mut dst, mut out) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let mut src = source(src);
            let peer = Some("203.0.113.9".parse().unwrap());
            let _ = forward_with_headers(&mut src, &mut dst, peer, None, None).await;
        });

        client.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n").await.unwrap();

        let mut buf = [0u8; 64];
        let n = timeout(HEAD_STALL * 3, out.read(&mut buf))
            .await
            .expect("a stalled head must be let through")
            .unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("GET / HTTP/1.1\r\n"));
    }

    /// The right credentials get through and are still rewritten as usual.
    #[tokio::test]
    async fn lets_a_request_with_the_right_credentials_through() {
        let creds = crate::b64::encode(b"alice:s3cret");
        let input = format!("GET /x HTTP/1.1\r\nAuthorization: Basic {creds}\r\n\r\n");
        let out = run_guarded(input.as_bytes(), "alice:s3cret").await;
        assert!(out.starts_with("GET /x HTTP/1.1\r\n"));
        assert!(out.contains("mt-connection-ip: 203.0.113.9\r\n"));
    }

    /// Anything else reaches the local service not at all.
    #[tokio::test]
    async fn holds_back_requests_without_the_password() {
        let wrong = crate::b64::encode(b"alice:guess");
        for head in [
            "GET /x HTTP/1.1\r\n\r\n".to_string(),
            format!("GET /x HTTP/1.1\r\nAuthorization: Basic {wrong}\r\n\r\n"),
            "GET /x HTTP/1.1\r\nAuthorization: Bearer token\r\n\r\n".to_string(),
            "GET /x HTTP/1.1\r\nAuthorization: Basic !!not-base64!!\r\n\r\n".to_string(),
        ] {
            let out = run_guarded(head.as_bytes(), "alice:s3cret").await;
            assert_eq!(out, "", "forwarded a request that should have been refused: {head:?}");
        }
    }

    /// Credentials are per request, so the second one on a kept-alive
    /// connection cannot skip the check by riding along with the first.
    #[tokio::test]
    async fn checks_every_request_on_one_connection() {
        let creds = crate::b64::encode(b"alice:s3cret");
        let input = format!(
            "GET /a HTTP/1.1\r\nAuthorization: Basic {creds}\r\n\r\n\
             GET /b HTTP/1.1\r\nHost: h\r\n\r\n"
        );
        let out = run_guarded(input.as_bytes(), "alice:s3cret").await;
        assert!(out.contains("GET /a HTTP/1.1"));
        assert!(!out.contains("GET /b HTTP/1.1"), "second request went through unchecked");
    }

    /// Bytes that are not HTTP have nowhere to carry credentials, so a guarded
    /// tunnel must not pass them instead of checking them.
    #[tokio::test]
    async fn a_guarded_tunnel_does_not_pass_non_http() {
        let out = run_guarded(b"\x16\x03\x01\x02\x00tls-bytes", "alice:s3cret").await;
        assert_eq!(out, "");
    }

    /// What the gate tells the server before it spends a worker.
    #[tokio::test]
    async fn the_gate_sorts_visitors_before_a_worker_is_spent() {
        let hash = crate::protocol::credential_hash("alice:s3cret");
        let creds = crate::b64::encode(b"alice:s3cret");

        let good = format!("GET / HTTP/1.1\r\nauthorization: basic {creds}\r\n\r\n");
        let mut src = source(good.as_bytes());
        assert!(matches!(authorize(&mut src, &hash).await, Gate::Pass(_)));

        let mut src = source(&b"GET / HTTP/1.1\r\n\r\n"[..]);
        assert!(matches!(authorize(&mut src, &hash).await, Gate::Denied));

        let mut src = source(&b"\x16\x03\x01binary"[..]);
        assert!(matches!(authorize(&mut src, &hash).await, Gate::NotHttp));

        let mut src = source(&b""[..]);
        assert!(matches!(authorize(&mut src, &hash).await, Gate::Closed));
    }

    #[test]
    fn tells_a_request_line_from_binary() {
        assert!(starts_like_request(b"G"));
        assert!(starts_like_request(b"GET /x HTTP/1.1"));
        assert!(starts_like_request(b"M-SEARCH * HTTP/1.1"));
        assert!(!starts_like_request(b"\x16\x03\x01")); // TLS record
        assert!(!starts_like_request(b"\x81\x84")); // WebSocket frame
        assert!(!starts_like_request(b"get / HTTP/1.1")); // not a method
        assert!(!is_request_line(b"PRI * HTTP/2.0")); // h2c preface
        assert!(!is_request_line(b"hello world"));
    }

    /// After an upgrade the stream is no longer HTTP and must not be parsed.
    /// The trailing frame bytes are binary, so this one works on raw bytes.
    #[tokio::test]
    async fn stops_parsing_after_upgrade() {
        let input: &[u8] = b"GET /ws HTTP/1.1\r\nUpgrade: websocket\r\n\r\n\xde\xad\xbe\xef";
        let mut out = Vec::new();
        let mut src = source(input);
        forward_with_headers(&mut src, &mut out, Some("203.0.113.9".parse().unwrap()), None, None)
            .await
            .unwrap();
        let head_end = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let head = std::str::from_utf8(&out[..head_end]).unwrap();
        assert_eq!(head.matches("mt-connection-ip:").count(), 1);
        assert!(head.contains("Upgrade: websocket"));
        // everything after the upgrade request is relayed untouched
        assert_eq!(&out[head_end..], b"\xde\xad\xbe\xef");
    }
}
