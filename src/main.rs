//! minitunnel - a tiny private reverse tunnel (self-hosted, tunnel-only).
//!
//! The client only ever makes outbound connections, all to a single server port
//! (443 by default) wrapped in real TLS, so a restrictive network sees nothing
//! but ordinary HTTPS. The server holds the public IP and opens one public port
//! per tunnel.

#[macro_use]
mod logging;
mod aihelp;
mod b64;
mod client;
mod config;
mod console;
mod dashboard;
mod http;
mod identity;
mod limits;
mod netacl;
mod protocol;
mod service;
mod proxy;
mod quic;
mod server;
mod stats;
mod stream;
mod tlsutil;
mod udp;

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};
use protocol::{Tunnel, PROTO_HTTP, PROTO_TCP, PROTO_UDP};
use proxy::Proxy;

#[derive(Parser)]
#[command(
    name = "minitunnel",
    version,
    about = "A tiny private reverse tunnel (self-hosted, tunnel-only)",
    after_help = "EXAMPLES:\n  \
        # Server (public host). Everything rides one port (443 by default).\n  \
        minitunnel server --listen :443 --token s3cret\n\n  \
        # Client: TCP, UDP and HTTP (adds the caller's IP as a header).\n  \
        minitunnel client --server pub.example.com:443 --token s3cret \\\n    \
            -t 2222=127.0.0.1:22 -u 5353=127.0.0.1:53 -H 8080=127.0.0.1:80\n\n  \
        # Who may connect: to the tunnel port (server), to a public port (client).\n  \
        minitunnel server --listen :443 --token s3cret --allow 203.0.113.0/24\n  \
        minitunnel client ... -H 8080=127.0.0.1:3000 --allow-from 8080=203.0.113.0/24\n\n  \
        # Credentials in front of a service that has none, and usage limits.\n  \
        minitunnel client ... -H 8080=127.0.0.1:3000 --http-auth 8080=alice:s3cret \\\n    \
            --rate 8080=1MB --max-conns 8080=200 --ban 8080=100/1m:10m\n\n  \
        # One token per client, each with its own ports and limits: server config\n  \
        # file, [[server.client]] tables. See `minitunnel server --help`.\n  \
        minitunnel server --config server.toml\n\n  \
        # Faster start over QUIC (UDP on the same port); both sides opt in.\n  \
        minitunnel server --listen :443 --token s3cret --quic\n  \
        minitunnel client --server pub.example.com:443 --token s3cret -t 8080=80 --quic\n\n  \
        # Through a proxy, with a config file, and watch the counters.\n  \
        minitunnel client --config client.toml --proxy http://proxy:8080\n  \
        minitunnel status                 # list instances on this machine\n  \
        minitunnel status a1b2c3 --watch 2\n  \
        minitunnel dashboard              # live view of every instance\n\n  \
        # Start it at boot (Linux/systemd).\n  \
        sudo minitunnel service install -- server --config /etc/minitunnel.toml\n\n  \
        # Client and server must run the same version. To pair mismatched\n  \
        # builds anyway, pass --pass-version on BOTH sides.\n  \
        minitunnel server --listen :443 --token s3cret --pass-version\n  \
        minitunnel client --server pub.example.com:443 --token s3cret \\\n    \
            -t 2222=22 --pass-version\n\n\
        Writing a script or driving this from an agent? `--i-am-an-ai` prints the\n\
        same ground truth without the prose: value grammars, defaults, which side\n\
        enforces what, and the log lines to match on."
)]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
    /// Print the help an agent needs instead of the help a person reads:
    /// every value grammar, the defaults, which side enforces what, and the
    /// log lines worth matching. Works after a subcommand too
    #[arg(long = "i-am-an-ai", global = true)]
    i_am_an_ai: bool,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run on a host with a public IP
    Server(ServerArgs),
    /// Run behind NAT/firewall, next to your service
    Client(ClientArgs),
    /// Show the counters of a running server or client
    Status(StatusArgs),
    /// Live dashboard of every instance running on this machine
    Dashboard(DashboardArgs),
    /// Run a tunnel as a systemd service (Linux)
    Service(ServiceArgs),
}

impl Cmd {
    fn name(&self) -> &'static str {
        match self {
            Cmd::Server(_) => "server",
            Cmd::Client(_) => "client",
            Cmd::Status(_) => "status",
            Cmd::Dashboard(_) => "dashboard",
            Cmd::Service(_) => "service",
        }
    }
}

#[derive(Args)]
struct ServiceArgs {
    // Optional so that `minitunnel service --i-am-an-ai` is answered rather
    // than refused for want of a subcommand.
    #[command(subcommand)]
    what: Option<ServiceCmd>,
}

#[derive(Subcommand)]
enum ServiceCmd {
    /// Write a systemd unit for the command after `--`, then enable and start it
    Install(ServiceInstallArgs),
    /// Stop, disable and delete the unit
    Uninstall(ServiceUnitArgs),
    /// Show `systemctl status` for the unit
    Status(ServiceUnitArgs),
}

#[derive(Args)]
struct ServiceUnitArgs {
    /// Unit name, without the .service suffix
    #[arg(long, default_value = "minitunnel")]
    name: String,
    /// Install for the current login (~/.config/systemd/user) instead of the
    /// whole machine, which needs no root
    #[arg(long = "user")]
    user_unit: bool,
}

#[derive(Args)]
struct ServiceInstallArgs {
    #[command(flatten)]
    unit: ServiceUnitArgs,
    /// Run the service as this user (system units only)
    #[arg(long = "run-as", value_name = "USER")]
    run_as: Option<String>,
    /// The minitunnel command to run, after `--`:
    /// `minitunnel service install -- server --config /etc/minitunnel.toml`
    #[arg(trailing_var_arg = true, allow_hyphen_values = true, value_name = "COMMAND")]
    command: Vec<String>,
}

#[derive(Args)]
struct DashboardArgs {
    /// Instance id (or prefix), or a host:port status endpoint to watch
    /// directly — use that to reach an instance on another machine or across
    /// the WSL boundary. Omit to show everything running here.
    target: Option<String>,
    /// Seconds between refreshes
    #[arg(long, short, default_value_t = 1)]
    interval: u64,
    /// Draw with plain ASCII instead of box-drawing characters
    #[arg(long)]
    ascii: bool,
}

#[derive(Args)]
#[command(
    after_help = "Per-client tokens and per-client limits live in the config file.\n\
        Run with --help for the details, or --i-am-an-ai for the machine-readable form.",
    after_long_help = "\
ADDRESSES\n  \
  --listen and --status-addr take host:port. A bare \":port\" means 0.0.0.0:port.\n\
  --bind takes the interface the public tunnel ports open on.\n\
\n\
--allow\n  \
  CIDR or bare address (10.0.0.0/8, 203.0.113.9, 2001:db8::/32), repeatable,\n  \
  and a comma-separated list counts as several. It governs the TUNNEL port,\n  \
  i.e. which machines may attach a client, and is checked BEFORE the TLS\n  \
  handshake, so a refused address gets no reply at all. Who may reach a\n  \
  PUBLIC port is set on the client with --allow-from.\n\
\n\
ONE TOKEN PER CLIENT\n  \
  Config file only. Each [[server.client]] table takes name, token, and\n  \
  optionally ports (which public ports it may ask for), allow (where it may\n  \
  connect from), rate and max_conns (shared by all of its ports):\n\
\n    \
      [[server.client]]\n    \
      name = \"web\"\n    \
      token = \"tok-web\"\n    \
      ports = [8080, 8443]\n    \
      allow = [\"203.0.113.0/24\"]\n    \
      rate = \"10MB\"\n    \
      max_conns = 500\n\
\n  \
  With at least one of these, an empty --token stops letting everyone in; a\n  \
  non-empty one still works as a catch-all. See server.example.toml.\n\
\n\
IDLE WORKERS\n  \
  The server pings each parked worker every 20s, drops one that does not\n  \
  answer within 5s, and retires one that has been idle for 5 minutes so the\n  \
  client replaces it. Nothing to configure; it is why a tunnel left alone\n  \
  overnight still answers the first visitor in the morning."
)]
struct ServerArgs {
    /// TOML config file; command-line flags win over it
    #[arg(long)]
    config: Option<String>,
    /// Control + worker listen address (a single port carries everything)
    /// [default: :443]
    #[arg(long)]
    listen: Option<String>,
    /// Interface on which to open the public tunnel ports [default: 0.0.0.0]
    #[arg(long)]
    bind: Option<String>,
    /// Shared secret; clients must present the same token
    #[arg(long)]
    token: Option<String>,
    /// TLS certificate (PEM); a self-signed one is generated if omitted
    #[arg(long)]
    cert: Option<String>,
    /// TLS private key (PEM)
    #[arg(long)]
    key: Option<String>,
    /// Disable TLS (LAN/testing only)
    #[arg(long = "no-tls")]
    no_tls: bool,
    /// Also accept clients over QUIC (UDP) on the same port as --listen
    #[arg(long)]
    quic: bool,
    /// Only let these addresses reach the tunnel port at all: CIDR or address,
    /// e.g. --allow 203.0.113.0/24 (repeatable). Checked before the TLS
    /// handshake, so anyone else is dropped without a word
    #[arg(long = "allow", value_name = "CIDR")]
    allow: Vec<String>,
    /// Serve JSON counters here, e.g. 127.0.0.1:9495 (no authentication)
    #[arg(long = "status-addr")]
    status_addr: Option<String>,
    /// Log a one-line summary every N seconds (0 = off) [default: 0]
    #[arg(long = "stats-interval")]
    stats_interval: Option<u64>,
    /// Do not serve counters at all
    #[arg(long = "no-status")]
    no_status: bool,
    /// Persist the self-signed certificate here so the server id survives restarts
    #[arg(long)]
    identity: Option<String>,
    /// Accept clients whose version differs from this build instead of
    /// rejecting them. The client needs --pass-version too, since it checks
    /// the server in turn. The OS does not matter, only the version number
    #[arg(long = "pass-version")]
    pass_version: bool,
}

#[derive(Args)]
#[command(
    after_help = "Every --allow-from/--http-auth/--rate/--max-conns/--ban value starts with the\n\
        remote port it applies to. Run with --help for the grammars, or\n\
        --i-am-an-ai for the machine-readable form.",
    after_long_help = "\
TUNNELS\n  \
  -t/-u/-H take REMOTE_PORT=LOCAL_ADDR. A bare local port means loopback, so\n  \
  -t 2222=22 is -t 2222=127.0.0.1:22. At least one tunnel is required, from\n  \
  the flags or from [[client.tunnel]] in the config file.\n\
\n\
PER-PORT POLICY\n  \
  These are declared here and enforced on the server, which is the only side\n  \
  that sees the visitor. Each is repeatable and each names a remote port:\n\
\n    \
      --allow-from 8080=203.0.113.0/24,198.51.100.7   who may connect\n    \
      --http-auth  8080=alice:s3cret                  HTTP Basic (-H only)\n    \
      --rate       8080=1MB                           bytes/second\n    \
      --max-conns  8080=200                           connections at once\n    \
      --ban        8080=100/1m:10m                    COUNT/WINDOW[:BANTIME]\n\
\n  \
  SIZE takes 4096, 512k, 1MB, 2MiB, 1Gi (k/M/G are 1000s, Ki/Mi/Gi are 1024s).\n  \
  WINDOW and BANTIME take 30s, 5m, 2h, or a bare number of seconds; leaving\n  \
  BANTIME out means ten windows.\n\
\n  \
  --rate is a total for both directions, shared by every connection on the\n  \
  port. --ban counts connections per source address, not HTTP requests, and\n  \
  everyone behind one NAT shares an address. None of these apply to a UDP\n  \
  tunnel; the server logs a warning if you set them there.\n\
\n  \
  --http-auth sends only the SHA-256 of USER:PASS to the server, and a wrong\n  \
  password is turned away before a worker is spent. A port with credentials\n  \
  refuses traffic that is not HTTP, since there is nothing there to check.\n\
\n\
IDENTIFYING THE SERVER\n  \
  --server takes an address, or the id of a server this machine already talks\n  \
  to (`minitunnel status`), which also pins it. --server-id pins by\n  \
  fingerprint without a certificate file; --server-cert pins with one and\n  \
  checks it against --sni, which then has to be given: a name the\n  \
  certificate carries (\"minitunnel\" for the server's self-signed one)."
)]
struct ClientArgs {
    /// TOML config file; command-line flags win over it
    #[arg(long)]
    config: Option<String>,
    /// Server address ("example.com:443"), or the id of a server this machine
    /// already talks to — see `minitunnel status`
    #[arg(long)]
    server: Option<String>,
    /// Shared secret; must match the server
    #[arg(long)]
    token: Option<String>,
    /// TCP tunnel: REMOTE_PORT=LOCAL_ADDR, e.g. 8080=127.0.0.1:80 (repeatable)
    #[arg(long = "tunnel", short = 't', value_parser = parse_tcp_tunnel)]
    tunnels: Vec<Tunnel>,
    /// UDP tunnel: REMOTE_PORT=LOCAL_ADDR, e.g. 5353=127.0.0.1:53 (repeatable)
    #[arg(long = "udp", short = 'u', value_parser = parse_udp_tunnel)]
    udp: Vec<Tunnel>,
    /// HTTP tunnel: like -t, but adds X-Forwarded-For and mt-connection-ip
    /// headers carrying the real client IP. Plaintext HTTP only (repeatable)
    #[arg(long = "http", short = 'H', value_parser = parse_http_tunnel)]
    http: Vec<Tunnel>,
    /// Restrict who may reach a public port: REMOTE_PORT=CIDR[,CIDR...],
    /// e.g. --allow-from 8080=203.0.113.0/24,198.51.100.7 (repeatable)
    #[arg(long = "allow-from", value_name = "PORT=CIDRS")]
    allow_from: Vec<String>,
    /// Demand HTTP Basic credentials on an -H port: REMOTE_PORT=USER:PASS,
    /// e.g. --http-auth 8080=alice:s3cret (repeatable). Only the hash of the
    /// credentials reaches the server
    #[arg(long = "http-auth", value_name = "PORT=USER:PASS")]
    http_auth: Vec<String>,
    /// Cap what a public port may move, both directions together:
    /// REMOTE_PORT=SIZE per second, e.g. --rate 8080=1MB (repeatable)
    #[arg(long = "rate", value_name = "PORT=SIZE")]
    rate: Vec<String>,
    /// Cap how many connections a public port may hold at once:
    /// REMOTE_PORT=N, e.g. --max-conns 8080=200 (repeatable)
    #[arg(long = "max-conns", value_name = "PORT=N")]
    max_conns: Vec<String>,
    /// Shut out a source that connects too often:
    /// REMOTE_PORT=COUNT/WINDOW[:BANTIME], e.g. --ban 8080=100/1m:10m
    /// (repeatable)
    #[arg(long = "ban", value_name = "PORT=COUNT/WINDOW[:BANTIME]")]
    ban: Vec<String>,
    /// Reach the server through a proxy: [http://|socks5://][user:pass@]host:port
    #[arg(long)]
    proxy: Option<String>,
    /// Idle worker connections to keep ready [default: 8]
    #[arg(long)]
    pool: Option<usize>,
    /// TLS SNI to present [default: the host in --server]
    #[arg(long)]
    sni: Option<String>,
    /// Pin the server certificate (PEM); defeats MITM. Needs --sni set to a
    /// name the certificate carries, since that is the name it is checked
    /// against ("minitunnel" for the server's self-signed one)
    #[arg(long = "server-cert")]
    server_cert: Option<String>,
    /// Disable TLS (must match the server)
    #[arg(long = "no-tls")]
    no_tls: bool,
    /// Connect over QUIC (UDP) instead of TCP+TLS: faster start, but some
    /// networks block UDP. The server needs --quic too
    #[arg(long)]
    quic: bool,
    /// Serve JSON counters here, e.g. 127.0.0.1:9495 (no authentication)
    #[arg(long = "status-addr")]
    status_addr: Option<String>,
    /// Log a one-line summary every N seconds (0 = off) [default: 0]
    #[arg(long = "stats-interval")]
    stats_interval: Option<u64>,
    /// Do not serve counters at all
    #[arg(long = "no-status")]
    no_status: bool,
    /// Require the server's certificate to hash to this id (MITM protection
    /// without copying a certificate file)
    #[arg(long = "server-id")]
    server_id: Option<String>,
    /// Connect even if the server's version differs from this build, instead
    /// of exiting. The server needs --pass-version too, since it checks the
    /// client in turn. The OS does not matter, only the version number
    #[arg(long = "pass-version")]
    pass_version: bool,
}

#[derive(Args)]
struct StatusArgs {
    /// Instance id (or a prefix of it), or a host:port status endpoint.
    /// Omit to list every instance running on this machine.
    target: Option<String>,
    /// Refresh every N seconds instead of printing once
    #[arg(long, short)]
    watch: Option<u64>,
    /// Print the raw JSON
    #[arg(long)]
    json: bool,
}

fn parse_tcp_tunnel(s: &str) -> Result<Tunnel, String> {
    parse_tunnel(s, PROTO_TCP)
}

fn parse_udp_tunnel(s: &str) -> Result<Tunnel, String> {
    parse_tunnel(s, PROTO_UDP)
}

fn parse_http_tunnel(s: &str) -> Result<Tunnel, String> {
    parse_tunnel(s, PROTO_HTTP)
}

/// Parses `REMOTE_PORT=LOCAL_ADDR`.
fn parse_tunnel(s: &str, proto: &str) -> Result<Tunnel, String> {
    let (rp, local) = s
        .split_once('=')
        .ok_or_else(|| format!("expected REMOTE_PORT=LOCAL_ADDR, got {s:?}"))?;
    let rport: u16 = rp
        .trim()
        .parse()
        .map_err(|_| format!("invalid remote port in {s:?}"))?;
    if rport == 0 {
        return Err(format!("invalid remote port in {s:?}"));
    }
    let local = local.trim();
    if local.is_empty() {
        return Err(format!("missing local address in {s:?}"));
    }
    Ok(Tunnel::new(rport, local, proto))
}

/// Folds the per-port policy flags into the tunnels they name. Each is written
/// as `REMOTE_PORT=VALUE` so a policy can be attached to one tunnel out of
/// several without repeating the whole tunnel definition.
fn apply_tunnel_policy(
    tunnels: &mut [Tunnel],
    allow_from: &[String],
    http_auth: &[String],
    rate: &[String],
    max_conns: &[String],
    ban: &[String],
) -> Result<()> {
    for entry in allow_from {
        let (port, cidrs) = split_port_value(entry, "--allow-from")?;
        netacl::Acl::parse([cidrs]).with_context(|| format!("--allow-from {entry:?}"))?;
        let allow: Vec<String> =
            cidrs.split(',').map(|c| c.trim().to_string()).filter(|c| !c.is_empty()).collect();
        apply_to_port(tunnels, port, "--allow-from", entry, |t| t.allow = allow.clone())?;
    }

    for entry in http_auth {
        let (port, cred) = split_port_value(entry, "--http-auth")?;
        config::check_credentials(cred).with_context(|| format!("--http-auth {entry:?}"))?;
        if let Some(t) = tunnels.iter().find(|t| t.rport == port && !t.is_http()) {
            anyhow::bail!(
                "--http-auth {entry:?} names port {port}, which is a {} tunnel; \
                 Basic auth needs an -H (http) tunnel",
                t.proto
            );
        }
        let hash = protocol::credential_hash(cred);
        apply_to_port(tunnels, port, "--http-auth", entry, |t| t.auth = hash.clone())?;
    }

    for entry in rate {
        let (port, size) = split_port_value(entry, "--rate")?;
        let bytes = limits::parse_size(size).with_context(|| format!("--rate {entry:?}"))?;
        apply_to_port(tunnels, port, "--rate", entry, |t| t.rate = bytes)?;
    }

    for entry in max_conns {
        let (port, n) = split_port_value(entry, "--max-conns")?;
        let n: u32 = n
            .parse()
            .map_err(|_| anyhow::anyhow!("--max-conns {entry:?}: {n:?} is not a number"))?;
        if n == 0 {
            anyhow::bail!("--max-conns {entry:?} would allow no connections at all");
        }
        apply_to_port(tunnels, port, "--max-conns", entry, |t| t.max_conns = n)?;
    }

    for entry in ban {
        let (port, rule) = split_port_value(entry, "--ban")?;
        let rule = limits::parse_ban(rule).with_context(|| format!("--ban {entry:?}"))?;
        let spec = protocol::ban_spec(&rule);
        apply_to_port(tunnels, port, "--ban", entry, |t| t.ban = Some(spec))?;
    }
    Ok(())
}

/// Applies one `PORT=VALUE` flag to every tunnel on that port, complaining
/// when it names a port nothing is listening on — a silent no-op there would
/// look exactly like a limit that is in force.
fn apply_to_port(
    tunnels: &mut [Tunnel],
    port: u16,
    flag: &str,
    entry: &str,
    mut set: impl FnMut(&mut Tunnel),
) -> Result<()> {
    let mut hit = false;
    for t in tunnels.iter_mut().filter(|t| t.rport == port) {
        set(t);
        hit = true;
    }
    if !hit {
        anyhow::bail!("{flag} {entry:?} names port {port}, which no tunnel uses");
    }
    Ok(())
}

/// Splits `PORT=VALUE`, naming the flag in the error so it is obvious which
/// argument was wrong.
fn split_port_value<'a>(entry: &'a str, flag: &str) -> Result<(u16, &'a str)> {
    let (port, value) = entry
        .split_once('=')
        .with_context(|| format!("{flag} expects PORT=VALUE, got {entry:?}"))?;
    let port: u16 = port
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("{flag}: {port:?} is not a port number"))?;
    let value = value.trim();
    if value.is_empty() {
        anyhow::bail!("{flag} {entry:?} has an empty value");
    }
    Ok((port, value))
}

/// Accepts Go-style ":443" as shorthand for all interfaces.
pub fn normalize_addr(addr: &str) -> String {
    match addr.strip_prefix(':') {
        Some(port) => format!("0.0.0.0:{port}"),
        None => addr.to_string(),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    console::prepare();
    tlsutil::init_crypto();

    // The agent guide replaces whatever the command would have done, and is
    // scoped to it when one was named.
    if cli.i_am_an_ai {
        aihelp::print(cli.cmd.as_ref().map(Cmd::name));
        return Ok(());
    }

    let Some(cmd) = cli.cmd else {
        // clap only prints usage for itself; with an optional subcommand this
        // is where a bare `minitunnel` lands.
        use clap::CommandFactory;
        Cli::command().print_help()?;
        println!();
        std::process::exit(2);
    };

    match cmd {
        Cmd::Server(a) => run_server(a).await,
        Cmd::Client(a) => run_client(a).await,
        Cmd::Status(a) => run_status(a).await,
        Cmd::Dashboard(a) => dashboard::run(a.target, a.interval, a.ascii).await,
        Cmd::Service(a) => match a.what {
            Some(ServiceCmd::Install(a)) => service::install(&service::Spec {
                name: a.unit.name,
                user_unit: a.unit.user_unit,
                run_as: a.run_as,
                command: a.command,
            }),
            Some(ServiceCmd::Uninstall(a)) => service::uninstall(&a.name, a.user_unit),
            Some(ServiceCmd::Status(a)) => service::status(&a.name, a.user_unit),
            None => {
                use clap::CommandFactory;
                if let Some(c) = Cli::command().find_subcommand_mut("service") {
                    // The subcommand alone does not know what invoked it, so
                    // the usage line would otherwise read "Usage: service".
                    c.clone().bin_name("minitunnel service").print_help()?;
                    println!();
                }
                std::process::exit(2);
            }
        },
    }
}

async fn run_server(a: ServerArgs) -> Result<()> {
    let file = match &a.config {
        Some(p) => config::File::load(p)?.server.unwrap_or_default(),
        None => Default::default(),
    };
    let quic = a.quic || file.quic.unwrap_or(false);
    let no_tls = a.no_tls || file.no_tls.unwrap_or(false);
    check_quic(quic, no_tls, false)?;
    server::run(server::ServerCfg {
        listen: a.listen.or(file.listen).unwrap_or_else(|| ":443".into()),
        bind: a.bind.or(file.bind).unwrap_or_else(|| "0.0.0.0".into()),
        token: a.token.or(file.token).unwrap_or_default(),
        cert: a.cert.or(file.cert),
        key: a.key.or(file.key),
        no_tls,
        status_addr: a.status_addr.or(file.status_addr),
        no_status: a.no_status || file.no_status.unwrap_or(false),
        stats_interval: a.stats_interval.or(file.stats_interval).unwrap_or(0),
        identity_file: a.identity.or(file.identity),
        pass_version: a.pass_version || file.pass_version.unwrap_or(false),
        allow: if a.allow.is_empty() { file.allow.unwrap_or_default() } else { a.allow },
        clients: file.client,
        quic,
    })
    .await
}

async fn run_client(a: ClientArgs) -> Result<()> {
    let file = match &a.config {
        Some(p) => config::File::load(p)?.client.unwrap_or_default(),
        None => Default::default(),
    };

    // Tunnels from the file first, then any given on the command line.
    let mut tunnels = Vec::new();
    for t in &file.tunnel {
        tunnels.push(t.to_tunnel()?);
    }
    tunnels.extend(a.tunnels);
    tunnels.extend(a.udp);
    tunnels.extend(a.http);
    if tunnels.is_empty() {
        anyhow::bail!("no tunnels configured (use -t/-u/-H or a [[client.tunnel]] table)");
    }

    apply_tunnel_policy(
        &mut tunnels,
        &a.allow_from,
        &a.http_auth,
        &a.rate,
        &a.max_conns,
        &a.ban,
    )?;

    let server = a
        .server
        .or(file.server)
        .context("no server address (use --server or set it in the config)")?;
    let mut server_id = a.server_id.or(file.server_id);

    // `--server` also accepts a server id: look up the address from instances
    // already running here, and pin the id we resolved while we are at it.
    let server = if looks_like_address(&server) {
        server
    } else {
        let (addr, full_id) = identity::resolve_server(&server)?;
        println!("resolved server id {} -> {addr}", identity::short(&full_id));
        if server_id.is_none() {
            server_id = Some(full_id);
        }
        addr
    };

    let pin_cert = a.server_cert.or(file.server_cert);
    let sni = sni_for(a.sni.or(file.sni), pin_cert.is_some(), &server)?;

    let proxy = match a.proxy.or(file.proxy) {
        Some(p) => Some(Proxy::parse(&p)?),
        None => None,
    };
    let quic = a.quic || file.quic.unwrap_or(false);
    let no_tls = a.no_tls || file.no_tls.unwrap_or(false);
    check_quic(quic, no_tls, proxy.is_some())?;

    client::run(client::ClientCfg {
        server,
        token: a.token.or(file.token).unwrap_or_default(),
        tunnels,
        pool: a.pool.or(file.pool).unwrap_or(8).max(1),
        sni,
        pin_cert,
        no_tls,
        proxy,
        status_addr: a.status_addr.or(file.status_addr),
        no_status: a.no_status || file.no_status.unwrap_or(false),
        stats_interval: a.stats_interval.or(file.stats_interval).unwrap_or(0),
        server_id,
        pass_version: a.pass_version || file.pass_version.unwrap_or(false),
        quic,
    })
    .await
}

/// QUIC is TLS 1.3 over UDP, so it cannot run in plaintext or through a proxy
/// that only relays TCP. Said at startup rather than at the first dial.
fn check_quic(quic: bool, no_tls: bool, proxy: bool) -> Result<()> {
    if quic && no_tls {
        anyhow::bail!("--quic needs TLS (QUIC always encrypts); drop --no-tls or --quic");
    }
    if quic && proxy {
        anyhow::bail!("--quic cannot go through --proxy: proxies carry TCP only; drop one of them");
    }
    Ok(())
}

/// The TLS name to present. Left alone it is the host being dialed, as in any
/// TLS client (an IP address sends no SNI at all). A pinned certificate file is
/// verified against this name, and the self-signed one does not carry the host,
/// so with a pinned file the name has to be chosen rather than inherited.
fn sni_for(sni: Option<String>, pinned_cert: bool, server: &str) -> Result<String> {
    match sni {
        Some(name) => Ok(name),
        None if pinned_cert => anyhow::bail!(
            "--server-cert needs --sni: the pinned certificate is checked against the TLS \
             name, so set --sni to a name it carries (\"minitunnel\" for the server's \
             self-signed certificate), or pin with --server-id instead, which needs no name"
        ),
        None => Ok(client::split_hostport(server)?.0.into()),
    }
}

async fn run_status(a: StatusArgs) -> Result<()> {
    loop {
        match &a.target {
            None => list_instances(a.json).await,
            Some(target) => {
                let addr = resolve_target(target)?;
                let body = stats::fetch_status(&addr)
                    .await
                    .with_context(|| format!("querying status endpoint {addr}"))?;
                if a.json {
                    println!("{body}");
                } else {
                    print_status(&body);
                }
            }
        }
        match a.watch {
            Some(secs) if secs > 0 => {
                tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
                // Redraw in place: clear screen and home the cursor.
                print!("\x1b[2J\x1b[H");
            }
            _ => return Ok(()),
        }
    }
}

/// True for "host:port" / ":port"; false for a bare id.
pub fn looks_like_address(s: &str) -> bool {
    s.rsplit_once(':').is_some_and(|(_, p)| p.parse::<u16>().is_ok())
}

/// A target is either a literal status endpoint or an instance id to look up
/// in the local registry.
fn resolve_target(target: &str) -> Result<String> {
    if looks_like_address(target) {
        return Ok(target.to_string());
    }
    let entry = identity::resolve(target)?;
    entry.status_addr.ok_or_else(|| {
        anyhow::anyhow!("instance {} serves no status endpoint", identity::short(&entry.id))
    })
}

/// Prints every instance running on this machine, with live counters where the
/// instance answers.
async fn list_instances(json: bool) {
    identity::prune_dead();
    let entries = identity::list();
    if entries.is_empty() {
        println!("no minitunnel instances running on this machine");
        return;
    }
    if json {
        for e in &entries {
            println!("{}", serde_json::to_string(e).unwrap_or_default());
        }
        return;
    }
    println!(
        "{:<18} {:<7} {:<18} {:<24} {:<6} {}",
        "ID", "ROLE", "SERVER ID", "ENDPOINT", "STATE", "TRAFFIC (in / out)"
    );
    for e in &entries {
        let (state, traffic) = match &e.status_addr {
            Some(addr) => match stats::fetch_status(addr).await {
                Ok(body) => {
                    let s = stats::Snapshot::parse(&body);
                    (
                        if s.up { "up" } else { "down" }.to_string(),
                        format!(
                            "{} / {}",
                            stats::human_bytes(s.bytes_in),
                            stats::human_bytes(s.bytes_out)
                        ),
                    )
                }
                Err(_) => ("stale".into(), "-".into()),
            },
            None => ("?".into(), "-".into()),
        };
        // A server is its own server id; a client shows the one it is attached
        // to. That column is what `--server <id>` and `--server-id` take.
        let server_id = match e.role.as_str() {
            "server" => identity::short(&e.id).to_string(),
            _ => e
                .server_id
                .as_deref()
                .map(|s| identity::short(s).to_string())
                .unwrap_or_else(|| "-".into()),
        };
        println!(
            "{:<18} {:<7} {:<18} {:<24} {:<6} {}",
            identity::short(&e.id),
            e.role,
            server_id,
            e.endpoint,
            state,
            traffic
        );
    }
    println!();
    println!("SERVER ID is what --server <id> and --server-id take.");
}

/// Formats the JSON snapshot as a small table.
fn print_status(body: &str) {
    let s = stats::Snapshot::parse(body);
    let secs = s.uptime_secs;
    println!("  role        {}", s.role);
    println!("  id          {}", identity::short(&s.id));
    // The server is its own identity; a client reports the one it verified.
    if s.role == "server" {
        println!("  server id   {}  <- clients pin this", identity::short(&s.id));
    } else if !s.server_id.is_empty() {
        println!("  server id   {}", identity::short(&s.server_id));
    }
    println!("  state       {}", if s.up { "UP" } else { "DOWN" });
    println!("  uptime      {}h {}m {}s", secs / 3600, (secs % 3600) / 60, secs % 60);
    println!("  clients     {}", s.clients);
    println!("  ports       {}", s.ports);
    println!("  connections {} active, {} total", s.active, s.total);
    println!("  traffic in  {}", stats::human_bytes(s.bytes_in));
    println!("  traffic out {}", stats::human_bytes(s.bytes_out));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Unpinned, nothing checks the name and it has a default. With a pinned
    /// certificate file it decides whether the handshake can succeed at all,
    /// so the default must not be used silently.
    #[test]
    fn a_pinned_certificate_needs_an_explicit_sni() {
        let addr = "pub.example.com:443";
        assert_eq!(sni_for(Some("cdn.example".into()), false, addr).unwrap(), "cdn.example");
        assert_eq!(sni_for(Some("minitunnel".into()), true, addr).unwrap(), "minitunnel");
        let err = sni_for(None, true, addr).unwrap_err().to_string();
        assert!(err.contains("--sni") && err.contains("--server-id"), "{err}");
    }

    /// Every default has to be a name the TLS stack takes, IP literals too.
    #[test]
    fn the_default_sni_is_the_server_host() {
        for (addr, host) in [
            ("pub.example.com:443", "pub.example.com"),
            ("203.0.113.9:443", "203.0.113.9"),
            ("[2001:db8::1]:443", "2001:db8::1"),
        ] {
            let sni = sni_for(None, false, addr).unwrap();
            assert_eq!(sni, host);
            assert!(tlsutil::server_name(&sni).is_ok(), "{sni}");
        }
    }

    #[test]
    fn quic_refuses_no_tls_and_proxy() {
        assert!(check_quic(false, true, true).is_ok(), "off means no opinion");
        assert!(check_quic(true, false, false).is_ok());
        assert!(check_quic(true, true, false).unwrap_err().to_string().contains("--no-tls"));
        assert!(check_quic(true, false, true).unwrap_err().to_string().contains("--proxy"));
    }

    #[test]
    fn the_quic_flag_parses_on_both_sides() {
        assert!(Cli::try_parse_from(["minitunnel", "server", "--quic"]).is_ok());
        let client = Cli::try_parse_from(["minitunnel", "client", "--quic"]).unwrap();
        assert!(matches!(client.cmd, Some(Cmd::Client(ClientArgs { quic: true, .. }))));
    }

    /// One spelling only, so scripts and the guide agree on it.
    #[test]
    fn the_agent_flag_has_one_spelling() {
        assert!(Cli::try_parse_from(["minitunnel", "--i-am-an-ai"]).is_ok());
        assert!(Cli::try_parse_from(["minitunnel", "client", "--i-am-an-ai"]).is_ok());
        assert!(Cli::try_parse_from(["minitunnel", "--i-am-a-ai"]).is_err());
    }
}
