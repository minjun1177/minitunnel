//! A live terminal dashboard over the status endpoints.
//!
//! Drawn with plain ANSI escapes rather than a TUI library, which keeps the
//! dependency list unchanged. Counters are absolute totals, so rates are
//! derived from the delta between refreshes.

use crate::identity;
use crate::stats::{fetch_status, human_bytes, Snapshot};
use anyhow::Result;
use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::time::{Duration, Instant};

/// How many rate samples the sparkline keeps.
const HISTORY: usize = 24;
const SPARK: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
/// Fallback for consoles that cannot render box drawing.
const SPARK_ASCII: [char; 8] = ['.', '.', ':', ':', '-', '=', '+', '#'];
const WIDTH: usize = 78;

/// Characters the dashboard draws with, so a limited console can still be read.
#[derive(Clone, Copy)]
pub struct Glyphs {
    spark: [char; 8],
    rule: char,
    dot: char,
    arrow: &'static str,
    sep: &'static str,
}

impl Glyphs {
    fn unicode() -> Glyphs {
        Glyphs { spark: SPARK, rule: '─', dot: '●', arrow: "→", sep: "·" }
    }
    fn ascii() -> Glyphs {
        Glyphs { spark: SPARK_ASCII, rule: '-', dot: '*', arrow: "->", sep: "|" }
    }
}

/// Per-instance sampling state, used to turn totals into rates.
#[derive(Default)]
struct Trace {
    last_in: u64,
    last_out: u64,
    last_at: Option<Instant>,
    rate_in: VecDeque<f64>,
    rate_out: VecDeque<f64>,
    seen: bool,
}

impl Trace {
    fn update(&mut self, bytes_in: u64, bytes_out: u64) -> (f64, f64) {
        let now = Instant::now();
        let (ri, ro) = match self.last_at {
            Some(prev) if self.seen => {
                let secs = now.duration_since(prev).as_secs_f64().max(0.001);
                (
                    bytes_in.saturating_sub(self.last_in) as f64 / secs,
                    bytes_out.saturating_sub(self.last_out) as f64 / secs,
                )
            }
            _ => (0.0, 0.0),
        };
        self.last_in = bytes_in;
        self.last_out = bytes_out;
        self.last_at = Some(now);
        self.seen = true;
        push(&mut self.rate_in, ri);
        push(&mut self.rate_out, ro);
        (ri, ro)
    }
}

fn push(q: &mut VecDeque<f64>, v: f64) {
    if q.len() == HISTORY {
        q.pop_front();
    }
    q.push_back(v);
}

/// Renders a series as block characters, scaled to its own peak.
fn sparkline(samples: &VecDeque<f64>, g: &Glyphs) -> String {
    if samples.is_empty() {
        return " ".repeat(HISTORY);
    }
    let peak = samples.iter().cloned().fold(0.0_f64, f64::max);
    let mut out: String = samples
        .iter()
        .map(|v| {
            if peak <= 0.0 {
                g.spark[0]
            } else {
                let idx = ((v / peak) * (g.spark.len() - 1) as f64).round() as usize;
                g.spark[idx.min(g.spark.len() - 1)]
            }
        })
        .collect();
    // Keep the column width steady while history fills up.
    for _ in samples.len()..HISTORY {
        out.insert(0, ' ');
    }
    out
}

/// Restores the terminal however the dashboard exits.
struct Screen;

impl Screen {
    fn enter() -> Screen {
        // Alternate buffer + hidden cursor, so the user's scrollback survives.
        print!("\x1b[?1049h\x1b[?25l");
        let _ = std::io::stdout().flush();
        Screen
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        print!("\x1b[?25h\x1b[?1049l");
        let _ = std::io::stdout().flush();
    }
}

pub async fn run(target: Option<String>, interval: u64, ascii: bool) -> Result<()> {
    let interval = Duration::from_secs(interval.max(1));
    let glyphs = if ascii || !crate::console::unicode_ok() {
        Glyphs::ascii()
    } else {
        Glyphs::unicode()
    };

    // A host:port target watches an instance directly, including one on another
    // machine; ids only resolve against this machine's registry.
    let remote = target.as_ref().filter(|t| crate::looks_like_address(t)).map(|t| {
        vec![identity::Entry {
            id: t.clone(),
            role: "remote".into(),
            status_addr: Some(t.clone()),
            pid: 0,
            endpoint: t.clone(),
            server_id: None,
        }]
    });

    let _screen = Screen::enter();
    let mut traces: HashMap<String, Trace> = HashMap::new();

    loop {
        let entries = match &remote {
            Some(list) => list.clone(),
            None => {
                identity::prune_dead();
                let mut entries = identity::list();
                if let Some(t) = &target {
                    let t = t.to_ascii_lowercase();
                    entries.retain(|e| {
                        e.id.starts_with(&t)
                            || e.server_id.as_deref().is_some_and(|s| s.starts_with(&t))
                    });
                }
                entries
            }
        };

        let frame = render(&entries, &mut traces, interval, &glyphs).await;
        // Home the cursor and clear forward: redrawing in place avoids flicker.
        print!("\x1b[H\x1b[J{frame}");
        let _ = std::io::stdout().flush();

        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            _ = tokio::signal::ctrl_c() => return Ok(()),
        }
    }
}

async fn render(
    entries: &[identity::Entry],
    traces: &mut HashMap<String, Trace>,
    interval: Duration,
    g: &Glyphs,
) -> String {
    let mut out = String::new();
    let bar: String = std::iter::repeat(g.rule).take(WIDTH).collect();

    out.push_str(&format!(
        " \x1b[1mminitunnel\x1b[0m  dashboard{:>width$}\n",
        now_hms(),
        width = WIDTH - 22
    ));
    out.push_str(&format!(" {bar}\n"));

    if entries.is_empty() {
        out.push_str("\n   no minitunnel instances running on this machine\n");
        out.push_str("\n   Instance ids are per-machine: a server running under WSL is not\n");
        out.push_str("   visible to a Windows dashboard, and vice versa. To watch one\n");
        out.push_str("   across that boundary, give its status endpoint directly:\n");
        out.push_str("\n       minitunnel dashboard 127.0.0.1:9494\n");
    }

    let mut live = 0usize;
    for e in entries {
        let body = match &e.status_addr {
            Some(addr) => tokio::time::timeout(Duration::from_secs(2), fetch_status(addr))
                .await
                .ok()
                .and_then(|r| r.ok()),
            None => None,
        };

        let Some(body) = body else {
            out.push_str(&format!(
                "\n  \x1b[31m{}\x1b[0m  {:<7} {}   \x1b[31munreachable\x1b[0m\n",
                g.dot,
                e.role,
                identity::short(&e.id)
            ));
            continue;
        };
        live += 1;
        let snap = Snapshot::parse(&body);

        let up = snap.up;
        let dot = if up {
            format!("\x1b[32m{}\x1b[0m", g.dot)
        } else {
            format!("\x1b[33m{}\x1b[0m", g.dot)
        };
        let state = if up { "\x1b[32mup\x1b[0m" } else { "\x1b[33mdown\x1b[0m" };
        let secs = snap.uptime_secs;

        // The snapshot carries the authoritative ids; the registry entry is
        // only a hint (and is synthetic for a host:port target).
        let role = if snap.role.is_empty() { e.role.clone() } else { snap.role };
        let self_id = if snap.id.is_empty() { e.id.clone() } else { snap.id };
        let srv_id = if snap.server_id.is_empty() {
            e.server_id.clone().unwrap_or_default()
        } else {
            snap.server_id
        };
        let head = if role == "server" || srv_id.is_empty() {
            format!("{:<7} {}", role, identity::short(&self_id))
        } else {
            format!(
                "{:<7} {} {} {}",
                role,
                identity::short(&self_id),
                g.arrow,
                identity::short(&srv_id)
            )
        };
        // Insert the gap explicitly. A format width is only a minimum, so a
        // long uptime would otherwise end up glued to the header text.
        let up_str = uptime(secs);
        let gap = gap_before(&head, &up_str);
        out.push_str(&format!(
            "\n  {dot}  \x1b[1m{head}\x1b[0m{}{up_str}  {state}\n",
            " ".repeat(gap)
        ));

        out.push_str(&format!(
            "     endpoint {:<22}  clients {}  ports {}  conns {} / {}\n",
            e.endpoint,
            snap.clients,
            snap.ports,
            snap.active,
            snap.total,
        ));

        let (bin, bout) = (snap.bytes_in, snap.bytes_out);
        // Keyed like the cleanup below, by the entry rather than by the id the
        // snapshot reports: for a host:port target the two differ.
        let trace = traces.entry(e.id.clone()).or_default();
        let (ri, ro) = trace.update(bin, bout);

        out.push_str(&format!(
            "     in   {:>10}  \x1b[36m{}\x1b[0m  {:>12}\n",
            human_bytes(bin),
            sparkline(&trace.rate_in, g),
            format!("{}/s", human_bytes(ri as u64)),
        ));
        out.push_str(&format!(
            "     out  {:>10}  \x1b[35m{}\x1b[0m  {:>12}\n",
            human_bytes(bout),
            sparkline(&trace.rate_out, g),
            format!("{}/s", human_bytes(ro as u64)),
        ));
    }

    // Drop traces for instances that went away, so memory follows what is live.
    let alive: Vec<String> = entries.iter().map(|e| e.id.clone()).collect();
    traces.retain(|k, _| alive.contains(k));

    out.push_str(&format!("\n {bar}\n"));
    out.push_str(&format!(
        " {live} instance(s) {sep} refresh {}s {sep} Ctrl-C to quit\n",
        interval.as_secs(),
        sep = g.sep
    ));
    out
}

/// Spaces between the header and the right-aligned uptime, never fewer than
/// two so the two fields cannot run together.
fn gap_before(head: &str, uptime: &str) -> usize {
    const LEAD: usize = 6; // "  *  " plus a trailing margin
    WIDTH
        .saturating_sub(LEAD + head.chars().count() + uptime.chars().count() + 6)
        .max(2)
}

fn uptime(secs: u64) -> String {
    format!("{}h {:02}m {:02}s", secs / 3600, (secs % 3600) / 60, secs % 60)
}

/// Wall-clock HH:MM:SS in UTC, matching the log timestamps.
fn now_hms() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64;
    let rem = secs.rem_euclid(86_400);
    format!("{:02}:{:02}:{:02} UTC", rem / 3600, (rem % 3600) / 60, rem % 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparkline_keeps_a_fixed_width() {
        let mut q = VecDeque::new();
        let g = Glyphs::unicode();
        assert_eq!(sparkline(&q, &g).chars().count(), HISTORY);
        push(&mut q, 5.0);
        push(&mut q, 10.0);
        assert_eq!(sparkline(&q, &g).chars().count(), HISTORY);
        assert_eq!(sparkline(&q, &Glyphs::ascii()).chars().count(), HISTORY);
    }

    #[test]
    fn sparkline_scales_to_its_peak() {
        let mut q = VecDeque::new();
        for v in [0.0, 50.0, 100.0] {
            push(&mut q, v);
        }
        let s: Vec<char> = sparkline(&q, &Glyphs::unicode()).chars().filter(|c| *c != ' ').collect();
        assert_eq!(s.first(), Some(&SPARK[0]));
        assert_eq!(s.last(), Some(&SPARK[7]));
        let a: Vec<char> = sparkline(&q, &Glyphs::ascii()).chars().filter(|c| *c != ' ').collect();
        assert_eq!(a.last(), Some(&SPARK_ASCII[7]));
    }

    #[test]
    fn rates_come_from_deltas_not_totals() {
        let mut t = Trace::default();
        // First sample only establishes a baseline.
        assert_eq!(t.update(1000, 2000), (0.0, 0.0));
        let (ri, _) = t.update(2000, 2000);
        assert!(ri > 0.0, "a growing counter must show a positive rate");
    }

    /// The header and the uptime must never run together, whichever glyph set
    /// is in use (the ASCII arrow is a character wider than the Unicode one).
    #[test]
    fn header_never_collides_with_uptime() {
        let cases = [
            "server  265abb947a4b3ee8",
            "client  c97cba3982b0274d → 265abb947a4b3ee8",
            "client  c97cba3982b0274d -> 265abb947a4b3ee8",
            "client  aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa -> bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        ];
        for head in cases {
            assert!(gap_before(head, "0h 00m 04s") >= 2, "no gap for {head:?}");
        }
    }

    /// ASCII mode must emit nothing outside 7-bit ASCII.
    #[test]
    fn ascii_glyphs_are_ascii() {
        let g = Glyphs::ascii();
        assert!(g.rule.is_ascii() && g.dot.is_ascii());
        assert!(g.arrow.is_ascii() && g.sep.is_ascii());
        assert!(g.spark.iter().all(|c| c.is_ascii()));
    }

    /// A host:port target is listed under its address, not under the id its
    /// snapshot reports, and its history has to survive from one frame to the
    /// next or the rates stay at zero for ever.
    #[tokio::test]
    async fn a_remote_target_keeps_its_history_between_frames() {
        let stats = crate::stats::Stats::new("0123abcd".repeat(8));
        let addr = crate::stats::serve_status(None, stats, "server").await.expect("loopback bind");
        let entries = [identity::Entry {
            id: addr.clone(),
            role: "remote".into(),
            status_addr: Some(addr.clone()),
            pid: 0,
            endpoint: addr.clone(),
            server_id: None,
        }];
        let mut traces = HashMap::new();
        for _ in 0..2 {
            let frame = render(&entries, &mut traces, Duration::from_secs(1), &Glyphs::ascii()).await;
            assert!(frame.contains("1 instance(s)"), "{frame}");
        }
        assert_eq!(traces[&addr].rate_in.len(), 2, "the second frame started over");
    }

    #[test]
    fn history_is_bounded() {
        let mut q = VecDeque::new();
        for i in 0..HISTORY * 3 {
            push(&mut q, i as f64);
        }
        assert_eq!(q.len(), HISTORY);
    }
}
