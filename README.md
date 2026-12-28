# minitunnel

A cloudflared-style **self-hosted reverse tunnel**. Instead of going through an intermediary service like Cloudflare, it tunnels directly to your own server with a public IP. It does **one thing only**: expose TCP, UDP and HTTP services that sit behind a firewall or NAT.

> **Status: 0.x, not independently security-audited.** Pin the server with `--server-id` before sending anything over an untrusted network (see [Security](#security)).

- **Lightweight and fast**: Rust + Tokio. No GC, 2.4MB release binary (3.5MB static), ~6MB client resident memory.
- **Zero runtime dependencies**: A native executable that needs neither Rust nor any runtime. The `static` build has zero shared library dependencies, so you can simply copy it to any Linux machine of the same architecture and run it.
- **Linux · Windows**: Pure Rust stack (tokio + rustls), so it works on both. No OpenSSL or cmake required.
- **Multi-port · TCP/UDP/HTTP**: Expose multiple services simultaneously by passing `-t` (TCP), `-u` (UDP), and `-H` (HTTP + visitor IP header) multiple times.
- **One outbound port**: The client only makes **TLS connections to a single server port (default 443)**, so nothing has to be opened on its side. Where direct outbound connections are blocked, it can go through an HTTP CONNECT or SOCKS5 **proxy** (`--proxy`).
- **Config file · Monitoring**: TOML configuration (`--config`), instance hash IDs, real-time counters (`minitunnel status`).

---

## Architecture

```
                Public IP server (server)               Behind firewall/NAT (client)    Local services
  External user ──▶ :8080 (public port) ┐
  External user ──▶ :2222 (public port) ┼── Single TLS port (:443) ◀──(outbound only)── client ──▶ 127.0.0.1:80
                                        ┘        ▲                                            ──▶ 127.0.0.1:22
                                          control + pre-connected worker pool
```

- **server**: The side with a public IP. Opens **multiple public ports** for external users to connect to and forwards received traffic through the tunnel.
- **client**: The side behind a firewall. Makes **outbound-only connections** to the server (no inbound ports need to be opened) and relays received traffic to local services.
- **worker pool**: The client pre-establishes N idle connections to the server. When an external connection arrives, it relays immediately without a TLS handshake → **low latency**.
- **Pool management**: Idle workers are sockets nobody is reading from, so if they die silently it goes unnoticed (peer host sleep, NAT dropping idle flows, etc.). Left alone, the first visitor hours later would be assigned a dead worker and hang without a response — because writing a `start` frame succeeds as long as it fits in the send buffer. So the server actively manages the pool:
  - **Liveness check (ping/pong)**: Sends a ping every 20 seconds per idle worker and drops it from the pool if no pong arrives within 5 seconds. Only a completed round-trip counts as alive, which also refreshes NAT mappings as a bonus.
  - **Assign freshest first**: Visitors are given the **most recently verified-alive** worker. Checks happen from the opposite end (the one unchecked the longest), so assignment and health checks do not interfere with each other.
  - **Lifetime limit**: Workers that remain idle for more than 5 minutes are retired so the client creates fresh ones. A visitor will never be greeted by a hours-old connection.

> Terminology: **client = the side sending packets** (next to the service), **server = the side receiving and exposing them to the public network** (public IP).

---

## Build

```bash
cargo build --release          # -> target/release/minitunnel
```

Required packages for building (Ubuntu):

```bash
sudo apt install -y build-essential cargo
```

`build-essential` is required (Rust delegates linking to `cc`, and the TLS backend `ring` also uses a C compiler).
No `cmake` or OpenSSL headers are needed — `rustls`/`rcgen` are **pinned to the `ring` backend** instead of the default (`aws-lc-rs`).

### Build a single portable binary

```bash
./build.sh static      # -> target/<this machine's target>/release/minitunnel
```

It produces a static binary with zero `ldd` dependencies, so the target deployment machine needs **neither Rust nor any runtime**. Hostname resolution (DNS, `/etc/hosts`) has been verified to work properly. (If your environment uses special NSS such as LDAP/SSSD/mDNS, use the regular `cargo build --release` build instead.)

The target follows the **architecture of the build machine** (`x86_64-unknown-linux-gnu` on x86_64, `aarch64-unknown-linux-gnu` on arm64). To build for another architecture, pass the target explicitly — this requires std for that target and **cross gcc + `libc.a` for that architecture**. `build.sh` automatically sets the cross gcc as the linker:

```bash
# Build x86_64 binary on an arm64 machine
rustup target add x86_64-unknown-linux-gnu
sudo apt install -y gcc-x86-64-linux-gnu libc6-dev-amd64-cross
./build.sh static x86_64-unknown-linux-gnu

# Build arm64 binary on an x86_64 machine
rustup target add aarch64-unknown-linux-gnu
sudo apt install -y gcc-aarch64-linux-gnu libc6-dev-arm64-cross
./build.sh static aarch64-unknown-linux-gnu
```

> Static glibc caveat: A static binary using `getaddrinfo` requires the **same version of glibc shared libraries at runtime as the one it was linked against**. Within the same distro it works fine; when moving to a machine with a different glibc, DNS resolution may break.

### Windows binary

```bash
./build.sh windows     # -> target/x86_64-pc-windows-gnu/release/minitunnel.exe
./build.sh all         # Linux static (amd64+arm64) + Windows → dist/minitunnel-linux-{amd64,arm64}, dist/minitunnel-windows-amd64.exe
```

Cross-compilation requires `rustup`. The `rustc` installed via `apt` only includes the **host target std** and cannot add other targets:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"          # If you skip this line, apt's rustc will still be picked up
rustup target add x86_64-pc-windows-gnu
sudo apt install -y mingw-w64
```

Because `all` builds **both** Linux amd64 and arm64, you must also have the target and cross gcc installed for the non-host architecture (see the section above).

`build.sh` automatically locates and uses the rustup toolchain even if `~/.cargo/bin` is not in `PATH`.
Linker settings are stored in `.cargo/config.toml`.

The generated `.exe` references **only standard Windows system DLLs** (`KERNEL32`, `ws2_32`, `bcrypt`, `ntdll`, `msvcrt`, etc.).
There are no mingw runtime DLL dependencies like `libgcc_s_seh-1.dll` or `libwinpthread-1.dll`, so **copying the single `.exe` file is all you need to run it.** (2.3MB)

---

## Usage

### 1) Server (public IP host)

```bash
# All tunnel traffic comes into this single port (443)
minitunnel server --listen :443 --token s3cret
```

Port 443 is a privileged port and requires root. For non-root, use a high port like `--listen :8443` or grant capabilities with
`sudo setcap 'cap_net_bind_service=+ep' minitunnel`.

### 2) Client (behind firewall, next to the service)

```bash
# Expose local web (80) on server:8080 and SSH (22) on server:2222 (multi-port)
minitunnel client --server pub.example.com:443 --token s3cret \
    -t 8080=127.0.0.1:80 \
    -t 2222=127.0.0.1:22
```

Now connecting from outside to `http://pub.example.com:8080` or `ssh -p 2222 pub.example.com`
reaches the local services behind the firewall.

`-t` format: `remote_port=local_addr`. If `local_addr` is just a port number, `127.0.0.1` is assumed (`-t 8080=80`).

### HTTP Visitor IP Forwarding (`-H`)

A plain `-t` tunnel forwards bytes as-is, so the local service always sees the visitor as `127.0.0.1`. If you need the actual visitor IP, use `-H`.

```bash
minitunnel client --server pub.example.com:443 --token s3cret \
    -H 8000=127.0.0.1:3000
```

The server injects the following two headers into each request:

| Header | Value |
|---|---|
| `X-Forwarded-For` | Appends the visitor IP to any existing chain as standard (`198.51.100.7, 203.0.113.9`) |
| `mt-connection-ip` | Visitor IP alone (`203.0.113.9`) |

**Injection happens on the server**, because only the server knows the real visitor IP. The client operates as usual.

Behavior details:

- **Keep-alive support**: Even when multiple requests arrive on a single connection, headers are injected on every request. To do this, it parses `Content-Length`/`chunked` to track request boundaries.
- **Anti-spoofing**: Any incoming `mt-connection-ip` header is **discarded and rewritten**. Otherwise, an external client could spoof its IP. (`X-Forwarded-For` preserves the chain per standard convention, though earlier entries remain untrusted.)
- **WebSocket safe**: After an `Upgrade` request, the stream is no longer HTTP, so parsing stops and traffic passes through untouched.
- **Non-breaking**: If bytes that do not parse as HTTP arrive, rewriting is abandoned and the original stream passes through as-is. The decision is made **immediately on the first byte**. Bytes that cannot begin a request line (TLS record `0x16`, WebSocket frame `0x81`, etc.) are forwarded immediately without buffering, so `wss://` or other binary protocols arriving on an `-H` port will not stall.
- **Stalled request head**: If 5 seconds pass with an incomplete request head, rewriting is abandoned and buffered bytes are flushed as-is. Incoming bytes are never held indefinitely.

**Note**: This is for plaintext HTTP only. Tunnels carrying HTTPS (TLS) end-to-end are encrypted and cannot have headers injected; use `-t` for those, and terminate TLS at the local service or a front-end reverse proxy. Cleartext HTTP/2 (`h2c`) is also passed through untouched without rewriting.

### UDP

Use `-u`. You can mix it with TCP at the same time.

```bash
minitunnel client --server pub.example.com:443 --token s3cret \
    -t 8080=127.0.0.1:80 \
    -u 5353=127.0.0.1:53 \
    -u 51820=127.0.0.1:51820
```

Exposes UDP services such as DNS, game servers, WireGuard, or syslog directly.

**How it works**: Because UDP is connectionless, mapping "1 connection = 1 worker" would cause worker explosion for traffic with changing source ports (like DNS). Instead, **one worker connection is held per UDP port**, and **datagrams are multiplexed over it by flow ID**. Since the tunnel itself is TCP/TLS (reliable and ordered), datagram boundaries are preserved with length prefixes.

- The server assigns a flow ID per external peer source address, and the client creates a **separate local socket** per flow → the local service sees distinct peers (required for stateful UDP services).
- Up to 512 flows are tracked per port; when full, the least-recently-used flow is evicted (bounded memory).
- Even if the worker disconnects, the flow table is preserved so peer identity continues across reconnects.

**Limitation**: Because the tunnel runs over TCP, datagram loss turns into retransmissions (head-of-line blocking). It is better suited for UDP services where reliability matters than for loss-tolerant real-time traffic. Datagram sizes up to 65535 bytes are supported.

If the server goes down or the network drops, the client **automatically reconnects** with exponential backoff (up to 30 seconds).

---

## Access Control and Rate Limiting

There are four independent layers. If none are configured, everything behaves as before.

### 1) IP Whitelist

**Tunnel port** — who can attach a tunnel to the server. Evaluated **before** the TLS handshake, so disallowed addresses receive no response at all (hiding the server's presence from scanners).

```bash
minitunnel server --listen :443 --token s3cret \
    --allow 203.0.113.0/24 --allow 198.51.100.7
```

**Public port** — who can connect to an exposed service. Since the client declares the tunnels, it is specified on the client and enforced by the server.

```bash
minitunnel client --server pub.example.com:443 --token s3cret \
    -H 8080=127.0.0.1:3000 --allow-from 8080=203.0.113.0/24,198.51.100.7
```

Accepts `10.0.0.0/8`, `2001:db8::/32`, and `1.2.3.4` (single address = `/32`). Even when a dual-stack listener reports an IPv4 visitor as `::ffff:1.2.3.4`, it still matches IPv4 rules like `10.0.0.0/8`. Rejection logs are rate-limited to one line per 10 seconds (along with how many more occurred in between) so scans cannot flood the logs.

> Not yet applied to UDP public ports. If configured on one, the server logs a warning.

### 2) Simple HTTP Authentication

Enforces HTTP Basic authentication in front of the tunnel when the local service has no login feature. Only applies to `-H` tunnels.

```bash
minitunnel client --server pub.example.com:443 --token s3cret \
    -H 8080=127.0.0.1:3000 --http-auth 8080=alice:s3cret
```

- **The password never leaves the client.** Only the SHA-256 hash of `user:pass` is sent to the server, and the server hashes incoming credentials the same way and compares them in constant time.
- **Rejected without using a worker.** Credential verification finishes **before** a worker is assigned, so brute-force attempts touch neither the worker pool nor the local service (invalid requests do not even open a connection to the local service).
- **Checked on every request.** A second request on a keep-alive connection cannot piggyback on the first.
- On failure, the server directly returns `401` + `WWW-Authenticate: Basic`.

**Two caveats**: ⓐ If exposed over plaintext HTTP, credentials travel in plaintext; without TLS in front, passwords are not protected. ⓑ A port with auth enabled **rejects non-HTTP bytes** — because there is no way to verify credentials. You cannot share that port with `wss://` passthrough (and browser WebSockets cannot attach headers, so `ws://` only works if credentials are embedded in the URL).

### 3) Per-Client Tokens and Permissions

Instead of sharing a single `--token` among everyone, assign each client its own token and restrict **which ports it may use** and **which addresses it may connect from**. Defined only in the server config file.

```toml
[[server.client]]
name  = "web"                    # This name is printed in logs
token = "tok-web"
ports = [8080, 8443]             # Omit to allow any port

[[server.client]]
name  = "office"
token = "tok-office"
allow = ["203.0.113.0/24"]       # May only connect from this range
```

- Requesting a port not in the list rejects only that tunnel and sends the reason straight to the client:
  `port 9999 is not allowed for client web (allowed: 8080, 8443)`
- A wrong token returns `authentication failed`, and connecting from a disallowed address returns `client "office" may not connect from 198.51.100.9`.
- Once at least one `[[server.client]]` is defined, **an empty `token` is no longer a master key.** The legacy shared token only continues to work if `--token` is also configured.
- Worker connections authenticate with the same token, and if a worker's client name differs from the session opener's, it is not added to the pool.

### 4) Bandwidth · Connection Limits · Auto-Banning Flooding IPs

All three can be set per port (declared by client, enforced by server) or per client (in server config).

```bash
minitunnel client --server pub.example.com:443 --token s3cret \
    -H 8080=127.0.0.1:3000 \
    --rate 8080=1MB \                 # 1 MB/s (combined bidirectional)
    --max-conns 8080=200 \            # 200 concurrent connections
    --ban 8080=100/1m:10m              # Ban for 10m if >100 connections in 1m
```

- **Bandwidth** (`--rate PORT=SIZE`) — Token bucket. Accepts `1MB` (=10^6), `2MiB` (=2^20), `512k`, and `4096`. **Combined bidirectional**, and all connections on the same port **share one bucket** (2 concurrent downloads each get half). The bucket is pre-filled with 1 second of capacity, so short requests are not throttled and only sustained large transfers converge to the limit.
- **Concurrent connections** (`--max-conns PORT=N`) — Excess connections are closed immediately. Slots are released **regardless of how a connection ends** (clean close, error, or panic).
- **Auto-ban** (`--ban PORT=COUNT/WINDOW[:BANTIME]`) — If a single **source address** makes more than `COUNT` connections within `WINDOW`, it is blocked for `BANTIME`. If `BANTIME` is omitted, it defaults to 10x `WINDOW`. Bans are checked right after `accept`, touching neither workers nor local services. The counter table is capped at 10,000 addresses; when full, entries that are neither currently banned nor within an active window are evicted first (preventing memory growth even under spoofed-source floods).

Per-client limits are set in the server config. **All ports of that client share one bucket and one connection count**:

```toml
[[server.client]]
name      = "tenant-a"
token     = "tok-a"
rate      = "10MB"
max_conns = 500
```

If both port limits and client limits are present, **both apply**, so the stricter one effectively wins.

**Three caveats**: ⓐ Limits apply **only to TCP and HTTP tunnels**. Setting them on a UDP tunnel logs a warning on the server and is ignored. ⓑ Bans count **connections** (not HTTP requests). Request floods over a single keep-alive connection must be mitigated with `--rate` and on the local service. ⓒ Multiple users behind NAT appear as a **single source address**, so set ban thresholds generously.

---

## Service Registration (systemd · Linux)

Auto-starts on boot and restarts on crash. Simply put your usual command after `--`.

```bash
# System-wide (requires root)
sudo minitunnel service install -- server --config /etc/minitunnel.toml

# For the logged-in user (no root needed)
minitunnel service install --user -- client --config ~/minitunnel.toml

minitunnel service status    [--user] [--name minitunnel]
minitunnel service uninstall [--user] [--name minitunnel]
```

- The unit uses `Restart=always` (2-second interval), so the process recovers even if it dies.
- System units include `AmbientCapabilities=CAP_NET_BIND_SERVICE`, so even when running as a regular user via `--run-as tunnel`, it can bind `:443`.
- The unit embeds the **absolute path of the current executable**. If you install from a build directory, keep that path intact, or reinstall after moving the binary.
- View logs with `journalctl -u minitunnel -f` (add `--user` for user units).
- Not supported on Windows. For boot-time execution on Windows, use Task Scheduler:
  `schtasks /create /tn minitunnel /sc onstart /ru SYSTEM /tr "\"C:\path\minitunnel.exe\" server --config C:\path\server.toml"`

---

## Configuration File (TOML)

Manage options in a file instead of typing long commands every time. See `server.example.toml` and `client.example.toml` in the repository.

```bash
minitunnel server --config server.toml
minitunnel client --config client.toml
```

**Command-line flags take precedence over the config file.** Keep defaults in the file and override on the fly:

```bash
minitunnel client --config client.toml --proxy socks5://other:1080
```

Tunnels are defined by repeating `[[client.tunnel]]` tables:

```toml
[[client.tunnel]]
remote = 8080
local  = "127.0.0.1:80"
proto  = "http"                    # tcp (default) | udp | http
allow  = ["203.0.113.0/24"]        # Addresses allowed to connect to this port (omit = all)
auth   = "alice:s3cret"            # Enforce Basic auth on http tunnel (only hash is sent to server)
rate      = "1MB"                  # Bytes per second, combined bidirectional
max_conns = 200                    # Concurrent connections
ban       = "100/1m:10m"           # Ban addresses exceeding 100 connections/min for 10 min
```

On the server side, configure the tunnel-port whitelist and per-client tokens:

```toml
[server]
allow = ["203.0.113.0/24"]         # Addresses allowed to connect to the tunnel port

[[server.client]]
name  = "web"
token = "tok-web"
ports = [8080, 8443]
allow = ["203.0.113.0/24"]
rate      = "10MB"                 # Shared across all ports of this client
max_conns = 500
```

---

## Proxy Support (`--proxy`)

Use this in networks (campus/corporate) where direct outbound traffic is completely blocked and only a proxy is open. Supports **HTTP CONNECT** and **SOCKS5**.

```bash
minitunnel client --server pub.example.com:443 --token s3cret \
    --proxy http://user:pass@proxy.example:8080 -t 8080=80

minitunnel client ... --proxy socks5://proxy.example:1080
```

Format: `[http://|socks5://][user:pass@]host:port` (defaults to `http` if scheme is omitted).

To the proxy, it looks like a plain CONNECT to the server port, and **TLS is layered on top of it**, so the proxy cannot inspect tunnel contents. With SOCKS5, the proxy resolves hostnames, so it works even in environments where DNS is blocked.

---

## QUIC Mode (`--quic`)

An optional mode that connects client and server over **QUIC (UDP)** instead of TCP+TLS. The goal is **faster initial connection**. The default remains TCP+TLS, and a server with `--quic` still accepts TCP as well.

```bash
# Server: opens UDP on the same port number as --listen (TCP stays open too)
minitunnel server --listen :443 --token s3cret --quic

# Client: connect over QUIC
minitunnel client --server pub.example.com:443 --token s3cret -t 8080=80 --quic
```

| | TCP+TLS (default) | QUIC |
|---|---|---|
| Time to ready (control + 8 workers) | ~5 RTT, 9 TLS handshakes | ~2.5 RTT, 1 handshake |
| Adding 1 worker | TCP + TLS handshake | 1 stream (no handshake) |
| Appearance | HTTPS over TCP 443 | HTTP/3 over UDP 443 (ALPN `h3`) |
| Measured: start → first visitor response (50ms loopback RTT, 5 runs) | 455–458ms | 330–337ms (**~−125ms ≈ 2.5 RTT**) |

- **One session = one QUIC connection.** Control and all workers are streams inside it, so refilling the pool during visitor spikes requires no handshake.
- **Firewall**: You must also open **UDP** on that port on the server.
- **No automatic fallback to TCP.** On networks where UDP is blocked, after 15 seconds it retries with the error `UDP may be blocked ...; drop --quic to use TCP` — remove `--quic` in that case.
- **Incompatible options**: `--no-tls` (QUIC is always encrypted) and `--proxy` (proxies only carry TCP). Rejected at startup.
- Certificates, `--server-id`/`--server-cert` pinning, and `--allow` (checked before handshake) work identically to TCP.
- 0-RTT reconnection is not used (the first packet carries the token, and 0-RTT data is vulnerable to replay attacks).
- **Shutdown**: On Ctrl+C or SIGTERM (`kill`, `systemctl stop`), the QUIC client notifies the server of session termination before exiting, so public ports are released immediately on restart. However, if terminated without a chance to notify (`kill -9`, crash, power loss), the server holds the session and ports for the QUIC idle timeout (30 seconds), since UDP has no TCP FIN/RST.

---

## Instance ID

Whenever the server starts, it derives its ID from the **SHA-256 hash of its TLS certificate**, printed in the startup log:

```
server id db59d6c7b0bf612d  (full: db59d6c7b0bf612d474f4b45...)
status: minitunnel status db59d6c7b0bf612d   (endpoint http://127.0.0.1:46111)
```

This ID serves two purposes.

**1) Check status without IP or port**

```bash
minitunnel status                    # List all instances on this machine
minitunnel status db59d6c7           # Query by ID prefix (just enough to be unique)
```

```
ID                 ROLE    SERVER ID          ENDPOINT         STATE  TRAFFIC (in / out)
5cc4956af3090b58   client  ce6a4efce4ebc5d3   127.0.0.1:7800   up     1.2 MiB / 40.1 MiB
f521e0cb16a00a0b   client  ce6a4efce4ebc5d3   127.0.0.1:7800   up     0 B / 0 B
ce6a4efce4ebc5d3   server  ce6a4efce4ebc5d3   127.0.0.1:7800   up     1.2 MiB / 40.1 MiB

SERVER ID is what --server <id> and --server-id take.
```

**Server IDs and client IDs are intentionally different.**

- **Server ID** = certificate fingerprint. A verifiable identity that clients can pin with `--server-id`.
- **Client ID** = random. Clients have no certificate to fingerprint, and as shown above, **multiple clients must be able to run against the same server**, so each needs its own unique handle.

To avoid confusion, there is a separate `SERVER ID` column — client rows show **the ID of the server they are connected to**, which is the value to pass to `--server <id>` / `--server-id`. (For convenience, passing a client's own ID to `--server` also resolves to "the server that tunnel uses".)

Running instances record their info in a user-private runtime directory (`$XDG_RUNTIME_DIR/minitunnel/`) and remove it on exit. Stale entries left by `kill -9` are automatically cleaned up via PID checks. When no status port is specified, an ephemeral loopback port is bound automatically, so **ID-based lookup works with zero configuration** (disable with `--no-status`).

**2) MITM protection without certificate files — `--server-id`**

Since the ID is the certificate fingerprint, you can pin the server by **pasting a single hash line** instead of copying PEM files:

```bash
minitunnel client --server pub.example.com:443 --token s3cret \
    --server-id db59d6c7b0bf612d -t 8080=80
```

A server presenting any other certificate is rejected at the handshake stage:
```
server id mismatch: expected deadbeef…, got db59d6c7b0bf612d…
```

With the default (self-signed), **the ID changes on every restart.** To keep it fixed, persist the certificate to a file:

```bash
minitunnel server --identity minitunnel-id.pem ...
```

**3) Start a tunnel by ID instead of address — `--server <id>`**

If a client is already running against that server on this machine, the address is already known. So from the second tunnel onward, you don't need to type the IP and port again:

```bash
# First time, use the address
minitunnel client --server 127.0.0.1:7700 --token s3cret -t 8800=9600

# Thereafter, use just the server ID
minitunnel client --server e4aacfa3883d --token s3cret -t 8801=9600
#   resolved server id e4aacfa3883d787b -> 127.0.0.1:7700
```

The address is looked up in the local registry. It resolves **if the server is running on this machine or a client is already connected to that server**. When resolved, it also **automatically pins** that ID, giving you MITM protection for free.

> **An ID is a name, not a location.** This resolution only works for **servers this machine already knows about**. Finding an arbitrary server on the internet from a hash alone would require a rendezvous point (such as DNS TXT) that maps hash → IP:port. You still need the address or a **DNS name** (`--server tunnel.example.com:443`) the first time.

---

## Monitoring

There are two ways to see whether connections are alive, how many are attached, and how much traffic is flowing.

**1) Status endpoint + `status` command**

```bash
# When starting server/client
minitunnel server --status-addr 127.0.0.1:9494 ...

# Query (use --watch N to refresh every N seconds)
minitunnel status 127.0.0.1:9494
minitunnel status 127.0.0.1:9494 --watch 2
minitunnel status 127.0.0.1:9494 --json     # For scripting
```

```
  role        server
  state       UP
  uptime      0h 12m 4s
  clients     1
  ports       3
  connections 2 active, 57 total
  traffic in  1.4 MiB
  traffic out 38.2 MiB
```

**2) Live dashboard**

```bash
minitunnel dashboard                 # All instances on this machine, 1s refresh
minitunnel dashboard --interval 2
minitunnel dashboard ce6a4efc        # Single instance only
```

```
 minitunnel  dashboard                                            01:46:35 UTC
 ──────────────────────────────────────────────────────────────────────────────

  ●  client  a939b9bc4df5bf88 → b82a14f156004438          0h 00m 09s  up
     endpoint 127.0.0.1:7900          clients 1  ports 1  conns 2 / 57
     in       1.4 MiB       ▁▂▃▅▇▅▃▂▁▂▃    12.3 KiB/s
     out     38.2 MiB       ▂▃▅█▇▅▃▁▂▄▆     1.1 MiB/s

  ●  server  b82a14f156004438                             0h 15m 17s  up
     endpoint 0.0.0.0:8496            clients 2  ports 2  conns 2 / 57
     in       1.4 MiB       ▁▂▃▅▇▅▃▂▁▂▃    12.3 KiB/s
     out     38.2 MiB       ▂▃▅█▇▅▃▁▂▄▆     1.1 MiB/s

 ──────────────────────────────────────────────────────────────────────────────
 2 instance(s) · refresh 1s · Ctrl-C to quit
```

Unlike `status`, which shows a single snapshot of cumulative totals, the dashboard computes **real-time throughput from deltas** between refreshes and draws a sparkline of the last 24 samples. It uses the alternate screen buffer, so exiting with Ctrl-C leaves your original terminal contents intact.

**On Windows**: Consoles do not handle ANSI and UTF-8 by default. At startup, `ENABLE_VIRTUAL_TERMINAL_PROCESSING` and the UTF-8 code page are enabled automatically, so it works out of the box in both Windows Terminal and `cmd.exe`. On older consoles where characters still break, render in ASCII:

```cmd
minitunnel dashboard --ascii
set MINITUNNEL_ASCII=1     ::  Always use ASCII via environment variable
```

**Viewing across machines / WSL boundaries**: Instance IDs are **per-machine** — a server started in WSL will not appear in the Windows dashboard and vice versa (their registry files live on different filesystems). To view across the boundary, pass the status endpoint address directly:

```bash
# When the WSL server is running with --status-addr 0.0.0.0:9496
minitunnel dashboard 127.0.0.1:9496
```

> Binding the status endpoint outside loopback (`0.0.0.0`) exposes counters **without authentication**. Use only on trusted networks.

**3) Periodic one-line log**

```bash
minitunnel server --stats-interval 60 ...
# 2026-09-12 11:36:25 server: up | clients 1 | ports 3 | conns 0 active, 1 total | in 84 B | out 2.0 MiB
```

`in` = traffic sent by external users, `out` = traffic returned by the service. **Both server and client count in the same direction**, so you can compare numbers directly.

> The status endpoint has **no authentication.** Always bind it to loopback (`127.0.0.1:...`), and if you need remote access, reach it over an SSH tunnel or through minitunnel itself.

---

## Restrictive Firewalls

The client makes outbound TLS connections to **one port on the server** and needs no inbound port.

- **Only 443/80 allowed outbound**: Run the server with `--listen :443`.
- **Only some other port allowed**: Start the server on that port (`--listen :that_port`).
- **Only a proxy allowed**: Use [`--proxy`](#proxy-support---proxy).
- **UDP blocked**: Leave `--quic` off; the default TCP+TLS mode needs no UDP.

> **Important:** Follow the rules of the network you are on. Public ports (8080, 2222, etc.) are opened on the **server**, not on the client's network.

---

## Security

- **Token authentication**: Set `--token` identically on server and client. Verified using constant-time comparison. Without it, anyone can connect, so always set one.
- **TLS**: Enabled by default. If no certificate is provided, the server generates a self-signed P-256 certificate.
- **Pin the server (strongly recommended)**: By default the client accepts **any** server certificate. **Important:** without pinning, anyone on the network path can pose as your server, **capture the token**, and read or change the tunneled traffic. The token does not protect against this, because the client sends it to whoever answers. Pin with `--server-id` (below) or with a certificate file:
  ```bash
  minitunnel server --cert cert.pem --key key.pem --token s3cret
  minitunnel client ... --server-cert cert.pem --sni tunnel.example.com
  ```
  **Important:** `--server-cert` verifies the certificate against the `--sni` name, so **`--sni` must be specified alongside it** (otherwise it errors at startup). The value must be a name present in the certificate; for the server's auto-generated self-signed certificate, that name is `minitunnel`. To pin without a certificate file, use `--server-id` (no name required). If neither is set, the client logs the ID to pin on first connection:
  ```bash
  minitunnel client ... --server-id db59d6c7b0bf612d
  ```
- **Version check**: On connect, server and client exchange versions. If they differ, the server rejects the connection and the client exits without reconnecting. To ignore version mismatches, pass `--pass-version` (`pass_version = true` in config). Both sides check independently, so **both server and client** must set it to connect.
- **Plaintext mode**: `--no-tls` (must be set on both server and client). For LAN testing only; never use over the internet.

---

## Options Summary

Full arguments from `minitunnel <command> --help`. Every command accepts `-h`, `--help` (print help), and the top-level command also accepts `-V`, `--version` (print version). `-h` prints a concise summary; `--help` prints full help including value syntax and caveats.

**`--i-am-an-ai`** — Prints **help designed for agents and scripts** rather than humans. Can be passed to any command to print only that command's section.

```bash
minitunnel --i-am-an-ai            # Full guide (model · value syntax · all options · config · caveats · recipes · logs)
minitunnel client --i-am-an-ai     # Client section only
minitunnel service --i-am-an-ai    # Service registration section only
```

It differs from normal help in **content, not just formatting**: exact syntax for composite values (`PORT=COUNT/WINDOW[:BANTIME]`, etc.), real defaults that clap doesn't know (`--pool 8`, `--sni` = the host in `--server`), **which side enforces what**, combinations that silently do nothing (such as rate/ban options on UDP tunnels), and log strings to grep for status checks—all in one document. Pure ASCII with no colors or box-drawing characters.

> Any newly added option must also appear in this guide — if missing, `cargo test` fails (`the_guide_names_every_flag`).

**Server** — `minitunnel server [OPTIONS]`

| Option | Default | Description |
|---|---|---|
| `--config <CONFIG>` | (none) | TOML config file (CLI flags take precedence) |
| `--listen <LISTEN>` | `:443` | Listen address for control + workers (single port) |
| `--bind <BIND>` | `0.0.0.0` | Interface on which to open public tunnel ports |
| `--token <TOKEN>` | (none) | Shared secret token (must match client) |
| `--cert <CERT>` | (none) | TLS certificate (PEM); auto-generates self-signed if omitted |
| `--key <KEY>` | (none) | TLS private key (PEM) |
| `--no-tls` | off | Disable TLS (LAN/testing only) |
| `--quic` | off | Also accept QUIC (UDP) on the same port as `--listen`; TCP stays enabled |
| `--allow <CIDR>` | (unrestricted) | Addresses/CIDRs allowed on the tunnel port; checked before TLS handshake (repeatable) |
| `--status-addr <STATUS_ADDR>` | random loopback port | JSON counter endpoint, e.g. `127.0.0.1:9495` (no auth) |
| `--stats-interval <STATS_INTERVAL>` | `0` | Print one-line summary log every N seconds (0=off) |
| `--no-status` | off | Do not open the counter endpoint at all |
| `--identity <IDENTITY>` | (none) | Persist self-signed certificate to keep server ID across restarts |
| `--pass-version` | off | Warn instead of rejecting on client version mismatch |
| `--i-am-an-ai` | off | Print agent-oriented help |
| `-h`, `--help` | — | Print help (`--help` includes value syntax and caveats) |

**Client** — `minitunnel client [OPTIONS]`

| Option | Default | Description |
|---|---|---|
| `--config <CONFIG>` | (none) | TOML config file (CLI flags take precedence) |
| `--server <SERVER>` | (required) | Server address `host:port`, or a **server ID** known to this machine (see `minitunnel status`) |
| `--token <TOKEN>` | (none) | Shared secret token (must match server) |
| `-t`, `--tunnel <TUNNELS>` | — | TCP tunnel `remote_port=local_addr`, e.g. `8080=127.0.0.1:80` (repeatable) |
| `-u`, `--udp <UDP>` | — | UDP tunnel `remote_port=local_addr`, e.g. `5353=127.0.0.1:53` (repeatable) |
| `-H`, `--http <HTTP>` | — | HTTP tunnel — like `-t`, but injects real visitor IP via `X-Forwarded-For` and `mt-connection-ip`. Plaintext HTTP only (repeatable) |
| `--allow-from <PORT=CIDRS>` | (unrestricted) | Addresses allowed to connect to public port, e.g. `8080=203.0.113.0/24,198.51.100.7` (repeatable) |
| `--http-auth <PORT=USER:PASS>` | (none) | Enforce HTTP Basic auth on `-H` port, e.g. `8080=alice:s3cret`; only hash is sent to server (repeatable) |
| `--rate <PORT=SIZE>` | (unlimited) | Bandwidth per second on public port (bidirectional total), e.g. `8080=1MB` (repeatable) |
| `--max-conns <PORT=N>` | (unlimited) | Concurrent connections on public port, e.g. `8080=200` (repeatable) |
| `--ban <PORT=COUNT/WINDOW[:BANTIME]>` | (none) | Ban source IPs exceeding COUNT connections within WINDOW, e.g. `8080=100/1m:10m` (repeatable) |
| `--proxy <PROXY>` | (none) | Connect via proxy `[http://\|socks5://][user:pass@]host:port` |
| `--pool <POOL>` | `8` | Pre-connected idle worker count (server checks one every 20s, retires after 5m) |
| `--sni <SNI>` | host in `--server` | TLS SNI to present (none is sent for an IP address) |
| `--server-cert <SERVER_CERT>` | (none) | Pin server certificate (PEM) to prevent MITM; **`--sni` required** |
| `--no-tls` | off | Disable TLS (must match server) |
| `--quic` | off | Connect via QUIC (UDP); requires `--quic` on server, incompatible with `--no-tls` and `--proxy` |
| `--status-addr <STATUS_ADDR>` | random loopback port | JSON counter endpoint, e.g. `127.0.0.1:9495` (no auth) |
| `--stats-interval <STATS_INTERVAL>` | `0` | Print one-line summary log every N seconds (0=off) |
| `--no-status` | off | Do not open the counter endpoint at all |
| `--server-id <SERVER_ID>` | (none) | Require server certificate hash to match this ID (MITM protection without cert file) |
| `--pass-version` | off | Warn instead of exiting on server version mismatch |
| `--i-am-an-ai` | off | Print agent-oriented help |
| `-h`, `--help` | — | Print help (`--help` includes value syntax and caveats) |

At least one of `-t`/`-u`/`-H` (or `[[client.tunnel]]` in the config file) is required.

**Status** — `minitunnel status [OPTIONS] [TARGET]`

| Argument / Option | Default | Description |
|---|---|---|
| `[TARGET]` | (lists all if omitted) | Instance ID (or prefix), or `host:port` status endpoint |
| `-w`, `--watch <WATCH>` | (print once) | Refresh every N seconds |
| `--json` | off | Print raw JSON |
| `-h`, `--help` | — | Print help |

**Dashboard** — `minitunnel dashboard [OPTIONS] [TARGET]`

| Argument / Option | Default | Description |
|---|---|---|
| `[TARGET]` | (all on this machine if omitted) | Instance ID (or prefix), or `host:port` status endpoint — use to view across machines or WSL boundaries |
| `-i`, `--interval <INTERVAL>` | `1` | Refresh interval in seconds |
| `--ascii` | off | Draw with pure ASCII instead of box-drawing characters |
| `-h`, `--help` | — | Print help |

**Service Registration (Linux)** — `minitunnel service <install|uninstall|status> [OPTIONS]`

| Argument / Option | Default | Description |
|---|---|---|
| `-- <COMMAND>` | (required for install) | minitunnel command to run after `--`, e.g. `-- server --config /etc/minitunnel.toml` |
| `--name <NAME>` | `minitunnel` | Unit name (without `.service`) |
| `--user` | off | Install as a user unit instead of system-wide (no root needed) |
| `--run-as <USER>` | (none) | `User=` in unit (system unit only) |
| `-h`, `--help` | — | Print help |

---

## Verified Behavior

| Item | Result |
|---|---|
| Multi-port (8080/8081) over TLS | HTTP 200 / 200 |
| 30 concurrent requests | 30/30 succeeded |
| 10MB binary transfer | sha256 match (byte-exact) |
| Invalid token | Rejected |
| Auto-reconnect after server restart | HTTP 200 after recovery |
| Static binary + hostname / real DNS | HTTP 200 |
| Client resident memory | RSS ~6MB |
| **Windows client ↔ Linux server** | HTTP 200 |
| **5MB transfer across OS boundary** | sha256 match |
| Windows `.exe` external DLL dependencies | None (system DLLs only) |
| UDP round-trip · datagram boundary preservation | Passed |
| 50 concurrent UDP flows | 50/50 |
| UDP 200 × 1200B binary integrity | sha256 match |
| UDP framing unit tests (up to 65535B) | 3/3 passed |
| Simultaneous TCP + UDP operation | Passed |
| HTTP header injection (`XFF` · `mt-connection-ip`) | Passed |
| Appending to existing `XFF` chain | Passed |
| Overwriting spoofed `mt-connection-ip` | Passed |
| Per-request injection on keep-alive connection | 3/3 |
| Follow-up request injection after POST body | Passed |
| HTTP rewriting unit tests | Passed |
| TOML config loading (mixed tcp/udp/http) | Passed |
| CLI flags override config file | Passed |
| 2MB transfer over HTTP CONNECT proxy | sha256 match |
| Server/client counter consistency | Passed |
| Server ID persistence across restarts (`--identity`) | Passed |
| Status lookup by ID prefix (no IP/port needed) | Passed |
| `--server-id` connect on match / reject on mismatch | Passed |
| Starting tunnel without address via `--server <id>` | Passed (auto-pinned) |
| Distinguishing multiple clients on same server by ID | Passed |
| Auto-cleanup of killed instance registry entries | Passed |
| Dashboard real-time throughput & sparklines | Passed |
| Windows console auto-enables ANSI/UTF-8 | Passed |
| `--ascii` mode outputs zero non-ASCII bytes | Passed |
| Dead instance registry cleanup on Windows | Passed |
| Windows dashboard → observing WSL instance | Passed |
| Terminal restoration on Ctrl-C (cursor & alt screen) | Passed |
| All unit tests (`cargo test`) | Passed |

---

## Limitations / Scope

- Supports TCP and UDP. UDP runs over the TCP tunnel, so it is subject to head-of-line blocking (see the UDP section above). In QUIC mode, UDP tunnels also run over a single QUIC stream (QUIC datagrams are not used).
- QUIC mode does not automatically fall back to TCP if UDP is blocked. The QUIC stream receive window uses quinn's default (~1.25MB), so single large transfers over high-RTT links may be slower than TCP.
- `--proxy` carries TCP only, so it cannot be combined with `--quic`.
- Automatic certificate issuance (Let's Encrypt) and Host/SNI-based L7 routing are not yet implemented. One public port still maps to one client.
- IP whitelists, bandwidth limits, connection limits, and auto-banning apply only to TCP/HTTP public ports and the tunnel port, not to UDP public ports (configuring them on UDP logs a warning).
- Auto-banning counts connections, not requests inside a single keep-alive connection.
- Simple HTTP auth is for `-H` tunnels only, and ports with it enabled cannot accept non-HTTP traffic (such as `wss://` passthrough).
- Service registration supports systemd (Linux) only; use Task Scheduler on Windows.

---

## Project Structure

```text
minitunnel/
├── src/
│   ├── main.rs            # CLI and option merging
│   ├── server.rs          # Tunnel port, public ports, worker pool
│   ├── client.rs          # Control channel, workers, reconnects
│   ├── protocol.rs        # Handshake frames and token check
│   ├── tlsutil.rs         # TLS configs and server pinning
│   ├── quic.rs            # QUIC transport (--quic)
│   ├── http.rs            # HTTP header injection and Basic auth
│   ├── udp.rs             # Datagram framing
│   ├── limits.rs          # Rate, connection and ban limits
│   ├── netacl.rs          # CIDR allow lists
│   ├── proxy.rs           # HTTP CONNECT / SOCKS5
│   └── ...                # Config, status, dashboard, service, help
├── build.sh               # Static Linux and Windows builds
├── server.example.toml
└── client.example.toml
```

---

## License

MIT License. See [LICENSE](LICENSE) for details.
