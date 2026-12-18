# QUIC mode for the client–server link

## Intent

Make the client's initial connection faster. Today a client needs about
5 RTT before it can serve a visitor: 3 RTT for the control connection
(TCP, TLS, control/ack) and 2 more for its 8 pooled workers (TCP and TLS
each, in parallel). It also pays for 9 TLS handshakes. QUIC needs one
handshake per session, and each worker after that is just a stream.

## Goals

- An opt-in QUIC transport between client and server, added next to the
  existing TCP+TLS transport. TCP+TLS stays the default and is unchanged.
- About 2.5 RTT from start to a ready pool, with one handshake per session.
- Refilling the pool after a burst of visitors costs no handshake.

## Non-goals

- Replacing TCP+TLS, or changing the wire protocol (`control`, `worker`,
  `start`, `ping`/`pong` frames stay byte-identical).
- Carrying UDP tunnels as QUIC datagrams. They keep riding a stream.
- 0-RTT resumption. 0-RTT data can be replayed, and the first frame
  carries the token.
- Server-initiated streams per visitor (dropping the worker pool).

## Anti-goals

- A QUIC mode that is slower to connect than TCP. That is why there is no
  automatic TCP fallback: a fallback means waiting for the QUIC attempt to
  time out.
- Any weakening of authentication or of server-id pinning in QUIC mode.

## Approaches

| | Approach | Trade-off |
|---|---|---|
| **A (picked)** | One QUIC connection per session. Control and every worker are bidirectional streams on it, used as the existing `Conn` | Smallest change. The protocol, policies and stats are untouched |
| B | A plus 0-RTT on reconnect | Saves 1 RTT more, but the replayable first flight carries the token and needs anti-replay work |
| C | No pool: the server opens a stream per visitor | Cleanest and fastest per visitor, but it rewrites both sides; rejected because the user asked not to change everything |

The user picked A.

## Design (as agreed)

- **Server:** `--quic` (and `quic = true` in the server config) also opens
  a QUIC endpoint on UDP with the same address as `--listen`. The TCP
  listener keeps running. Each incoming stream goes through the same
  handshake/dispatch path as a TLS connection today, including the
  `--allow` check on the peer address and the handshake timeout.
- **Client:** `--quic` (and `quic = true` in the client config) dials the
  server over QUIC. Each client session holds one QUIC connection; the
  control channel and each worker open a new bidirectional stream on it.
  A dropped QUIC connection ends the session, and the existing reconnect
  and backoff loop takes over.
- **TLS:** the same certificate, identity file, `--pin-cert` and
  `--server-id` checks apply in QUIC mode. QUIC requires TLS 1.3 and ALPN.
- **No fallback:** if QUIC fails to connect, the error message says UDP
  may be blocked and suggests dropping `--quic`.
- **Rejected combinations:** `--quic` together with `--proxy` or
  `--no-tls` is a startup error on the side where it is given.
- **Dependency:** `quinn` 0.11 (rustls 0.23, `ring` provider), so that the
  build still needs no cmake or OpenSSL.

## Left to the builder

- The ALPN string and the QUIC idle timeout/keepalive values. They must
  keep idle workers alive at least as well as the TCP keepalive does now.
- How a QUIC stream pair is wrapped into a `Conn`.
- Where the stream-opening code lives (client `dial` vs. a small helper).
- Whether the TCP keepalive tuning (`stream::tune`) has a QUIC equivalent
  worth setting.
