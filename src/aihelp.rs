//! `--i-am-an-ai`: the same information `--help` carries, written for a reader
//! that will act on it without asking a follow-up question.
//!
//! What that changes: every value grammar is spelled out, the defaults that
//! live in the merge code rather than in clap are stated, the things a caller
//! cannot see from the flag list (which side enforces a limit, what silently
//! does nothing) are called out, and the whole thing is plain ASCII with
//! stable headings and no colour.

use crate::protocol::VERSION;

/// Prints the guide. `cmd` narrows it to one subcommand; `None` prints all of
/// it, which is what a caller with no particular plan wants.
pub fn print(cmd: Option<&str>) {
    print!("{}", render(cmd));
}

fn render(cmd: Option<&str>) -> String {
    let mut out = String::new();
    out.push_str(&header());
    match cmd {
        Some("server") => {
            out.push_str(MODEL);
            out.push_str(GRAMMAR);
            out.push_str(SERVER);
            out.push_str(CONFIG_SERVER);
            out.push_str(ENFORCEMENT);
            out.push_str(GOTCHAS);
        }
        Some("client") => {
            out.push_str(MODEL);
            out.push_str(GRAMMAR);
            out.push_str(CLIENT);
            out.push_str(CONFIG_CLIENT);
            out.push_str(ENFORCEMENT);
            out.push_str(GOTCHAS);
        }
        Some("status") | Some("dashboard") => {
            out.push_str(MODEL);
            out.push_str(OBSERVE);
        }
        Some("service") => {
            out.push_str(SERVICE);
        }
        _ => {
            out.push_str(MODEL);
            out.push_str(COMMANDS);
            out.push_str(GRAMMAR);
            out.push_str(SERVER);
            out.push_str(CLIENT);
            out.push_str(CONFIG_SERVER);
            out.push_str(CONFIG_CLIENT);
            out.push_str(ENFORCEMENT);
            out.push_str(OBSERVE);
            out.push_str(SERVICE);
            out.push_str(GOTCHAS);
            out.push_str(RECIPES);
            out.push_str(TROUBLE);
        }
    }
    out
}

fn header() -> String {
    format!(
        "\
MINITUNNEL AGENT GUIDE  (version {VERSION})
Written for a program. Plain ASCII, stable headings, no colour, no prompts.
Human-facing help: `minitunnel --help`, `minitunnel <command> --help`.
Narrow this guide with `minitunnel <command> --i-am-an-ai`.

"
    )
}

const MODEL: &str = "\
## MODEL
Reverse tunnel, self-hosted, two processes.
  server  runs on the host with the public IP. Opens one PUBLIC PORT per
          tunnel, plus one TUNNEL PORT (default 443) that carries everything
          else, wrapped in TLS.
  client  runs next to the real service, behind NAT. Makes OUTBOUND
          connections only; needs no inbound port.
The client parks a pool of idle worker connections at the server. A visitor
arriving on a public port is handed one of them, so no handshake happens in
the visitor's path.
Terms used below: VISITOR = someone connecting to a public port. CLIENT = the
minitunnel client process. Both are called \"client\" in casual prose; this
guide does not.

";

const COMMANDS: &str = "\
## COMMANDS
  minitunnel server [OPTIONS]                 run the public side
  minitunnel client [OPTIONS]                 run the private side
  minitunnel status [TARGET] [--watch N] [--json]
  minitunnel dashboard [TARGET] [-i|--interval N] [--ascii]
  minitunnel service install|uninstall|status [OPTIONS]   (Linux/systemd only)
  minitunnel help [COMMAND]
-h/--help works on every command, -V/--version at the top level, and
--i-am-an-ai anywhere: alone it prints all of this, after
a command it prints that command's part.
A command that needs a subcommand or an argument still answers --i-am-an-ai;
the guide replaces the run, it does not precede it.

";

const GRAMMAR: &str = "\
## VALUE GRAMMARS
Every composite flag value, exactly.
  ADDRESS        host:port | :port (\":port\" means 0.0.0.0:port) | [v6]:port
  TUNNEL         REMOTE_PORT=LOCAL_ADDR        e.g. 8080=127.0.0.1:80
                 LOCAL_ADDR may be a bare port, which means 127.0.0.1:PORT
  CIDRS          CIDR[,CIDR...]                e.g. 203.0.113.0/24,198.51.100.7
                 a bare address is /32 (IPv4) or /128 (IPv6)
  PORT=CIDRS     8080=203.0.113.0/24,10.0.0.0/8
  PORT=USER:PASS 8080=alice:s3cret             both halves must be non-empty
  SIZE           bytes per second: 4096 | 512k | 1MB | 2MiB | 1Gi
                 k/M/G are powers of 1000, Ki/Mi/Gi powers of 1024
  DURATION       30s | 5m | 2h | 30 (bare = seconds)
  BAN            COUNT/WINDOW[:BANTIME]        e.g. 100/1m:10m
                 BANTIME defaults to ten windows
  PROXY          [http://|socks5://][user:pass@]host:port  (port required)
  SERVER_ID      hex certificate fingerprint, or a unique prefix of one
Flags marked REPEATABLE may be given more than once; each one names a port.

";

const SERVER: &str = "\
## SERVER FLAGS  (minitunnel server)
  --config PATH            TOML file; command-line flags win over it
  --listen ADDRESS         tunnel port           [default :443]
  --bind ADDRESS_HOST      interface for public ports  [default 0.0.0.0]
  --token STRING           shared secret         [default none = OPEN, warns]
  --cert PATH --key PATH   TLS material  [default: self-signed, generated]
  --identity PATH          persist the self-signed cert so the server id
                           survives a restart
  --no-tls                 plaintext tunnel; the client needs it too
  --quic                   ALSO accept clients over QUIC on UDP at the
                           --listen port; TCP keeps working. Needs TLS, and
                           that UDP port open in the firewall.
  --allow CIDR             REPEATABLE. Who may reach the TUNNEL port at all.
                           Checked BEFORE the TLS handshake: a refused address
                           gets no reply, not an error.
  --status-addr ADDRESS    JSON counters, NO AUTHENTICATION, bind loopback
                           [default 127.0.0.1:<ephemeral>]
  --no-status              serve no counters at all
  --stats-interval N       summary log line every N seconds [default 0 = off]
  --pass-version           accept a client built from another version
Per-client tokens and per-client limits are config-file only: see
CONFIG (SERVER).

";

const CLIENT: &str = "\
## CLIENT FLAGS  (minitunnel client)
  --config PATH            TOML file; command-line flags win over it
  --server ADDRESS|ID      required. An address, or the id of a server this
                           machine already talks to (resolves and pins it)
  --token STRING           must match the server
  -t, --tunnel TUNNEL      REPEATABLE. TCP tunnel.
  -u, --udp TUNNEL         REPEATABLE. UDP tunnel.
  -H, --http TUNNEL        REPEATABLE. TCP plus request-header injection:
                           X-Forwarded-For and mt-connection-ip. PLAINTEXT
                           HTTP ONLY; see GOTCHAS.
  --allow-from PORT=CIDRS  REPEATABLE. Who may reach that public port.
  --http-auth PORT=USER:PASS
                           REPEATABLE. HTTP Basic in front of an -H port. Only
                           the SHA-256 of USER:PASS travels to the server.
  --rate PORT=SIZE         REPEATABLE. Bytes per second for that port, BOTH
                           DIRECTIONS TOGETHER, shared by all its connections.
  --max-conns PORT=N       REPEATABLE. Connections at once on that port.
  --ban PORT=BAN           REPEATABLE. Ban a source address that opens
                           connections faster than the rule allows.
  --proxy PROXY            reach the server through HTTP CONNECT or SOCKS5
  --pool N                 idle workers to keep parked      [default 8, min 1]
  --sni NAME               TLS SNI to present      [default: host in --server]
  --server-id ID           require this certificate fingerprint (MITM guard)
  --server-cert PATH       same, with a pinned PEM file. REQUIRES --sni: the
                           certificate is verified against that name, so it
                           must be one the certificate carries (\"minitunnel\"
                           for the server's self-signed one). No default.
  --no-tls                 plaintext tunnel; the server needs it too
  --quic                   reach the server over QUIC (UDP) instead of TCP:
                           one handshake per session, so a faster start. The
                           server needs --quic too. Not with --no-tls or
                           --proxy. No fallback to TCP if UDP is blocked.
  --status-addr / --no-status / --stats-interval / --pass-version
                           as on the server
At least one tunnel is required, from flags or from the config file.

";

const CONFIG_SERVER: &str = "\
## CONFIG (SERVER)
TOML. Keys mirror the flags; underscores, not dashes.
  [server]
  listen = \":443\"            # string
  bind = \"0.0.0.0\"           # string
  token = \"...\"              # string
  cert/key/identity = \"...\"  # paths
  no_tls = false             # bool
  quic = false               # bool
  allow = [\"203.0.113.0/24\"] # array of CIDR
  status_addr = \"127.0.0.1:9494\"
  no_status = false
  stats_interval = 60        # integer seconds
  pass_version = false
  # Repeated tables. EVERY [server] key must appear BEFORE these, as TOML
  # requires, or the file will not parse.
  [[server.client]]
  name = \"web\"               # string, appears in the log
  token = \"tok-web\"          # string, must be non-empty and unique
  ports = [8080, 8443]       # array of port; empty = any free port
  allow = [\"203.0.113.0/24\"] # array of CIDR; empty = anywhere
  rate = \"10MB\"              # SIZE, shared by ALL of this client's ports
  max_conns = 500            # integer, shared by ALL of its ports
With at least one [[server.client]], an empty [server] token stops being a
skeleton key; a non-empty one still works as a catch-all.

";

const CONFIG_CLIENT: &str = "\
## CONFIG (CLIENT)
  [client]
  server = \"pub.example.com:443\"
  token = \"...\"
  pool = 8
  sni = \"pub.example.com\"   # default: the host in server
  server_id = \"...\" | server_cert = \"cert.pem\"   # server_cert needs sni
  no_tls = false
  quic = false
  proxy = \"socks5://proxy:1080\"
  status_addr = \"127.0.0.1:9495\" | no_status = false
  stats_interval = 60
  pass_version = false
  [[client.tunnel]]          # repeated table, one per tunnel
  remote = 8080              # integer port on the server
  local = \"127.0.0.1:80\"     # address, or a bare port = loopback
  proto = \"http\"             # \"tcp\" (default) | \"udp\" | \"http\"
  allow = [\"203.0.113.0/24\"] # array of CIDR
  auth = \"alice:s3cret\"      # http tunnels only
  rate = \"1MB\"               # SIZE
  max_conns = 200            # integer
  ban = \"100/1m:10m\"         # BAN

";

const ENFORCEMENT: &str = "\
## ENFORCEMENT: WHO CHECKS WHAT
Everything about visitors is enforced ON THE SERVER, because the server is the
only process that sees a visitor's address and request. The CLIENT only
DECLARES per-tunnel policy; it travels inside the control handshake.
  declared on the client, enforced on the server:
    --allow-from, --http-auth, --rate, --max-conns, --ban
  declared and enforced on the server:
    --allow, [[server.client]] token / ports / allow / rate / max_conns
  checked before the TLS handshake:        --allow
  checked before a worker is committed:    --allow-from, --ban, --max-conns,
                                           --http-auth
So a wrong password or a banned address costs one accepted socket and nothing
else: no worker, no connection to the local service.
Port limits and client limits both apply when both exist; the stricter one is
what a visitor meets.

";

const OBSERVE: &str = "\
## OBSERVING A RUNNING INSTANCE
  minitunnel status                 list instances on THIS machine
  minitunnel status <id-prefix>     one instance, human format
  minitunnel status <id> --json     one JSON object, stable keys:
      role id server_id up uptime_secs clients ports active total
      bytes_in bytes_out
  minitunnel status <id> --watch N  reprint every N seconds
  minitunnel status host:port       an instance on another machine, by its
                                    status endpoint
  minitunnel dashboard [target]     full-screen live view (needs a TTY)
      -i/--interval N                 seconds between refreshes [default 1]
      --ascii                         draw with ASCII instead of box characters
The registry is per machine and per filesystem: a server inside WSL is not
listed by a Windows dashboard. Reach across with the status endpoint address.
The endpoint has NO AUTHENTICATION. Keep it on loopback unless you mean
otherwise.

";

const SERVICE: &str = "\
## SERVICE REGISTRATION (Linux/systemd only)
  minitunnel service install [--name N] [--user] [--run-as USER] -- <command>
  minitunnel service uninstall [--name N] [--user]
  minitunnel service status    [--name N] [--user]
<command> is the minitunnel command line to run, starting with `server` or
`client`. Everything after `--` is taken verbatim.
  --name      unit name without .service              [default minitunnel]
  --user      write ~/.config/systemd/user/... instead of /etc/systemd/system
              and skip root
  --run-as    User= in the unit (system units only)
The unit is Type=simple, Restart=always, RestartSec=2, and system units carry
AmbientCapabilities=CAP_NET_BIND_SERVICE so a non-root user can bind :443.
The unit records the ABSOLUTE PATH of the running binary: move the binary and
you must install again.
On a non-Linux host these subcommands exit with an error that names the
Task Scheduler equivalent.

";

const GOTCHAS: &str = "\
## INVARIANTS AND GOTCHAS
Things that are true, cost nothing to know, and are expensive to discover.
  * Versions must match. A client and server built from different versions
    refuse each other unless BOTH are given --pass-version.
  * One public port serves one client. A second client asking for a port that
    is taken is told which client holds it, and that tunnel alone fails.
  * -H is for plaintext HTTP. It never rewrites TLS. Bytes that cannot begin
    an HTTP request line (a TLS record, a WebSocket frame) are relayed
    untouched, so wss:// through -H works but gets no injected headers. To
    carry HTTPS with no rewriting at all, use -t.
  * A port with --http-auth REFUSES non-HTTP bytes, because credentials cannot
    be checked on them. Do not put wss:// passthrough on a guarded port.
  * Browsers cannot set headers on a WebSocket handshake, so HTTP Basic on a
    ws:// endpoint only works where the client puts credentials in the URL.
  * mt-connection-ip arriving from outside is always dropped and rewritten; it
    cannot be forged. X-Forwarded-For is appended to, as the standard says, so
    everything left of our entry is still untrusted.
  * --allow-from, --rate, --max-conns and --ban do NOTHING on a UDP tunnel.
    The server logs a warning when one is set there.
  * --ban counts CONNECTIONS per source address, not HTTP requests. A flood
    inside one kept-alive connection is a job for --rate.
  * Sources behind one NAT share an address. Set ban thresholds accordingly.
  * --rate is a total for both directions and is shared by every connection on
    the port. A full bucket holds one second of traffic, so short requests are
    never delayed and only sustained transfers converge on the limit.
  * Without --server-id or --server-cert the client accepts ANY server
    certificate, so whoever sits in the path can read the token. The client
    logs the id to pin on its first connection.
  * --server-cert without --sni is an error, not a retry loop.
  * No token means anyone can attach a tunnel. The server warns at startup.
  * --no-tls is for a LAN or a test. It sends everything,
    the token included, in the clear.
  * Tokens on a command line are visible in the process list. Prefer a config
    file for anything shared.
  * UDP rides the TCP tunnel, so it inherits head-of-line blocking. Up to 512
    flows per port, datagrams up to 65535 bytes.

";

const RECIPES: &str = "\
## RECIPES
Minimal pair:
  minitunnel server --listen :443 --token s3cret
  minitunnel client --server pub.example.com:443 --token s3cret \\
      -t 2222=127.0.0.1:22
Web app with the visitor's IP, credentials and limits:
  minitunnel client --server pub.example.com:443 --token s3cret \\
      -H 8080=127.0.0.1:3000 \\
      --http-auth 8080=alice:s3cret \\
      --allow-from 8080=203.0.113.0/24 \\
      --rate 8080=1MB --max-conns 8080=200 --ban 8080=100/1m:10m
Locked-down server, one token per tenant (server.toml):
  minitunnel server --config server.toml --allow 203.0.113.0/24
Network that only allows a proxy:
  minitunnel client --config client.toml --proxy socks5://proxy.example:1080
Pin the server without copying a certificate:
  minitunnel client --server pub.example.com:443 --server-id <id> --token s3cret
Run it at boot:
  sudo minitunnel service install -- server --config /etc/minitunnel.toml

";

const TROUBLE: &str = "\
## VERIFYING AND TROUBLESHOOTING
Success looks like this, in the client's log:
  connected to <addr> (server id <id>); bound ports [8080]
and in the server's:
  [<sid>] client \"<name>\" connected; public ports: [8080]
Then `minitunnel status <id> --json` reports up=true and, once traffic flows,
total>0.
Server log lines worth matching:
  refused tunnel connection from IP         --allow turned a client away
  client \"X\" refused: IP is not in its...   per-client allow list
  refused IP on port P                      --allow-from turned a visitor away
  banning IP from port P for D              --ban tripped
  turning away IP on port P: ... limit ...  --max-conns full
  no worker available for port P            the pool ran dry for 10s
  dropping an idle worker that stopped...   a parked worker had died quietly
  cannot bind public TCP port P             port taken; the message names who
Repeated log lines of the refusal kinds are collapsed to one per 10 seconds,
with a count of what was suppressed.
Exit behaviour:
  client   version mismatch, a bad config value or an unusable argument exits
           non-zero. Anything else (server down, network gone, rejected
           handshake) is retried for ever, 1s doubling to 30s.
  server   exits non-zero only if it cannot bind the tunnel port or the config
           is bad. A failed accept is logged and the loop continues.
Timings that explain slow behaviour, all fixed:
  tunnel handshake 15s, control ping 15s, control idle timeout 60s,
  wait for a free worker 10s, idle worker probed every 20s (pong within 5s),
  idle worker retired at 300s, local dial 10s, partial HTTP head held 5s.
";

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    /// Every flag the parser accepts has to turn up in the guide. An agent
    /// reading it takes it for the whole truth, so a flag added without a line
    /// here is a flag that, as far as the guide is concerned, does not exist.
    #[test]
    fn the_guide_names_every_flag() {
        let guide = render(None);
        let cli = crate::Cli::command();
        let mut missing = Vec::new();

        let mut check = |cmd: &clap::Command, path: &str| {
            for arg in cmd.get_arguments() {
                let Some(long) = arg.get_long() else { continue };
                if matches!(long, "help" | "version") {
                    continue;
                }
                if !guide.contains(&format!("--{long}")) {
                    missing.push(format!("{path} --{long}"));
                }
            }
        };

        check(&cli, "minitunnel");
        for sub in cli.get_subcommands() {
            check(sub, sub.get_name());
            for deep in sub.get_subcommands() {
                check(deep, &format!("{} {}", sub.get_name(), deep.get_name()));
            }
        }
        assert!(missing.is_empty(), "flags missing from the agent guide: {missing:?}");
    }

    /// Narrowing it must not drop the part the caller asked about.
    #[test]
    fn a_narrowed_guide_keeps_its_own_section() {
        assert!(render(Some("client")).contains("## CLIENT FLAGS"));
        assert!(render(Some("client")).contains("--http-auth"));
        assert!(render(Some("server")).contains("## SERVER FLAGS"));
        assert!(render(Some("server")).contains("[[server.client]]"));
        assert!(render(Some("service")).contains("## SERVICE REGISTRATION"));
        assert!(render(Some("status")).contains("## OBSERVING"));
        // Every version of it says what it is.
        for scope in [None, Some("client"), Some("server"), Some("service")] {
            assert!(render(scope).starts_with("MINITUNNEL AGENT GUIDE"));
        }
    }

    /// Terminals are not the audience: no colour, no box drawing, no tabs.
    #[test]
    fn the_guide_is_plain_ascii() {
        let guide = render(None);
        assert!(guide.is_ascii(), "the guide should be plain ASCII");
        assert!(!guide.contains('\u{1b}'), "no escape sequences");
        assert!(!guide.contains('\t'), "no tabs");
    }
}
