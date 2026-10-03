//! Rate, connection and abuse limits.
//!
//! All three are opt-in and all three are enforced on the server, which is the
//! only side that sees the visitor. A limit that is not configured costs a
//! branch on a value that is `None`.

use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{ready, Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{sleep_until, Instant, Sleep};

/// Most source addresses one port keeps counters for. Reaching it drops the
/// ones that are neither banned nor currently active, so a spray of forged
/// sources cannot grow the table without bound.
const MAX_TRACKED: usize = 10_000;

/// A token bucket, in bytes per second.
///
/// Bytes are charged after they move and the wait is applied to whatever comes
/// next, so a transfer overshoots by at most one read before it is reined in.
/// That keeps the accounting off the fast path: no allocation, no await, one
/// short lock.
pub struct Rate {
    per_sec: f64,
    /// How much may travel in one go after an idle spell: one second's worth.
    burst: f64,
    state: Mutex<Bucket>,
}

struct Bucket {
    tokens: f64,
    last: Instant,
}

impl Rate {
    pub fn new(bytes_per_sec: u64) -> Arc<Rate> {
        let per_sec = bytes_per_sec.max(1) as f64;
        Arc::new(Rate {
            per_sec,
            burst: per_sec,
            state: Mutex::new(Bucket { tokens: per_sec, last: Instant::now() }),
        })
    }

    /// Charges `n` bytes. `Some(when)` means nothing more should move until
    /// then; the debt is remembered, so an oversized charge simply waits longer.
    pub fn charge(&self, n: u64) -> Option<Instant> {
        let mut b = self.state.lock().unwrap();
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(b.last).as_secs_f64();
        b.tokens = (b.tokens + elapsed * self.per_sec).min(self.burst);
        b.last = now;
        b.tokens -= n as f64;
        if b.tokens >= 0.0 {
            return None;
        }
        Some(now + Duration::from_secs_f64(-b.tokens / self.per_sec))
    }
}

/// Wraps a stream so that everything crossing it is charged to a set of
/// buckets — one for the public port, one for the client it belongs to, or
/// none at all.
///
/// Both directions share the buckets: a limit is what the tunnel may use of
/// the line, not what it may use in each direction.
pub struct Throttled<S> {
    inner: S,
    rates: Vec<Arc<Rate>>,
    delay: Option<Pin<Box<Sleep>>>,
}

impl<S> Throttled<S> {
    pub fn new(inner: S, rates: Vec<Arc<Rate>>) -> Throttled<S> {
        Throttled { inner, rates, delay: None }
    }

    /// Charges every bucket and arms the delay for the longest wait.
    fn charge(&mut self, n: usize) {
        if n == 0 || self.rates.is_empty() {
            return;
        }
        let mut until: Option<Instant> = None;
        for r in &self.rates {
            if let Some(t) = r.charge(n as u64) {
                until = Some(match until {
                    Some(u) if u >= t => u,
                    _ => t,
                });
            }
        }
        if let Some(t) = until {
            self.delay = Some(Box::pin(sleep_until(t)));
        }
    }

    fn poll_clear(&mut self, cx: &mut TaskContext<'_>) -> Poll<()> {
        if let Some(d) = self.delay.as_mut() {
            ready!(d.as_mut().poll(cx));
            self.delay = None;
        }
        Poll::Ready(())
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Throttled<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        ready!(self.poll_clear(cx));
        let before = buf.filled().len();
        let r = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &r {
            let n = buf.filled().len().saturating_sub(before);
            self.charge(n);
        }
        r
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Throttled<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        ready!(self.poll_clear(cx));
        let r = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &r {
            self.charge(*n);
        }
        r
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A ceiling on how many connections may be in flight at once.
pub struct ConnCap {
    max: u32,
    live: AtomicU32,
}

impl ConnCap {
    pub fn new(max: u32) -> Arc<ConnCap> {
        Arc::new(ConnCap { max, live: AtomicU32::new(0) })
    }

    /// Takes a slot, or `None` when the cap is reached. The slot is returned
    /// when the guard is dropped, so a connection cannot leak one however it
    /// ends.
    pub fn take(self: &Arc<Self>) -> Option<ConnGuard> {
        let mut live = self.live.load(Ordering::Relaxed);
        loop {
            if live >= self.max {
                return None;
            }
            match self.live.compare_exchange_weak(
                live,
                live + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(ConnGuard(self.clone())),
                Err(seen) => live = seen,
            }
        }
    }

    pub fn max(&self) -> u32 {
        self.max
    }

    pub fn live(&self) -> u32 {
        self.live.load(Ordering::Relaxed)
    }
}

pub struct ConnGuard(Arc<ConnCap>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.live.fetch_sub(1, Ordering::AcqRel);
    }
}

/// How often a source may open a connection before it is shown the door.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BanRule {
    /// Connections allowed within one window.
    pub count: u32,
    pub window: Duration,
    /// How long a source stays banned once it goes over.
    pub ban: Duration,
}

/// What to do with a connection that just arrived.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Let it through.
    Admit,
    /// Over the limit as of now: worth a log line.
    JustBanned,
    /// Already banned; stay quiet about it.
    Banned,
}

/// Per-source connection counters and the bans they lead to.
pub struct BanList {
    rule: BanRule,
    seen: Mutex<HashMap<IpAddr, Source>>,
}

struct Source {
    /// Start of the window the hits are counted in.
    start: Instant,
    hits: u32,
    until: Option<Instant>,
}

impl BanList {
    pub fn new(rule: BanRule) -> Arc<BanList> {
        Arc::new(BanList { rule, seen: Mutex::new(HashMap::new()) })
    }

    pub fn rule(&self) -> BanRule {
        self.rule
    }

    /// Counts one connection from `ip` and says what to do with it.
    pub fn admit(&self, ip: IpAddr) -> Verdict {
        let now = Instant::now();
        let mut seen = self.seen.lock().unwrap();
        if seen.len() >= MAX_TRACKED && !seen.contains_key(&ip) {
            prune(&mut seen, now, self.rule.window);
        }
        let s = seen
            .entry(ip)
            .or_insert(Source { start: now, hits: 0, until: None });

        if let Some(until) = s.until {
            if now < until {
                return Verdict::Banned;
            }
            // The ban has run out: start the source over rather than letting
            // the old count ban it again on its first connection back.
            s.until = None;
            s.start = now;
            s.hits = 0;
        }
        if now.saturating_duration_since(s.start) >= self.rule.window {
            s.start = now;
            s.hits = 0;
        }
        s.hits += 1;
        if s.hits > self.rule.count {
            s.until = Some(now + self.rule.ban);
            return Verdict::JustBanned;
        }
        Verdict::Admit
    }

    /// How many sources are banned right now, for the log line.
    pub fn banned_now(&self) -> usize {
        let now = Instant::now();
        self.seen
            .lock()
            .unwrap()
            .values()
            .filter(|s| s.until.is_some_and(|u| u > now))
            .count()
    }
}

/// Drops sources that are neither banned nor inside their window; if that is
/// not enough, keeps only the banned ones.
fn prune(seen: &mut HashMap<IpAddr, Source>, now: Instant, window: Duration) {
    seen.retain(|_, s| {
        s.until.is_some_and(|u| u > now) || now.saturating_duration_since(s.start) < window
    });
    if seen.len() >= MAX_TRACKED {
        seen.retain(|_, s| s.until.is_some_and(|u| u > now));
    }
}

/// Parses a byte count: `4096`, `512k`, `1MB`, `2MiB`. `k`/`M`/`G` are powers
/// of 1000, `Ki`/`Mi`/`Gi` powers of 1024, and a bare number is bytes.
pub fn parse_size(s: &str) -> Result<u64> {
    let t = s.trim();
    let digits = t.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    let unit = t[digits.len()..].trim().to_ascii_lowercase();
    let n: f64 = digits
        .trim()
        .parse()
        .with_context(|| format!("{s:?} is not a byte count (try 1MB, 512k or 4096)"))?;
    if !(n.is_finite() && n >= 0.0) {
        bail!("{s:?} is not a byte count");
    }
    let mult: f64 = match unit.as_str() {
        "" | "b" => 1.0,
        "k" | "kb" => 1e3,
        "m" | "mb" => 1e6,
        "g" | "gb" => 1e9,
        "ki" | "kib" => 1024.0,
        "mi" | "mib" => 1024.0 * 1024.0,
        "gi" | "gib" => 1024.0 * 1024.0 * 1024.0,
        other => bail!("unknown size unit {other:?} in {s:?} (use k, M, G, Ki, Mi, Gi)"),
    };
    let bytes = n * mult;
    if bytes < 1.0 {
        bail!("{s:?} is too small to be a rate (at least 1 byte per second)");
    }
    Ok(bytes as u64)
}

/// Parses `30s`, `5m`, `2h`, or a bare number of seconds.
pub fn parse_duration(s: &str) -> Result<Duration> {
    let t = s.trim();
    let digits = t.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    let unit = t[digits.len()..].trim().to_ascii_lowercase();
    let n: u64 = digits
        .trim()
        .parse()
        .with_context(|| format!("{s:?} is not a duration (try 30s, 5m or 2h)"))?;
    let secs = match unit.as_str() {
        "" | "s" | "sec" | "secs" => n,
        "m" | "min" | "mins" => n * 60,
        "h" | "hr" | "hrs" => n * 3600,
        other => bail!("unknown time unit {other:?} in {s:?} (use s, m or h)"),
    };
    if secs == 0 {
        bail!("{s:?} is not long enough to be a window");
    }
    Ok(Duration::from_secs(secs))
}

/// Parses a ban rule: `COUNT/WINDOW` or `COUNT/WINDOW:BANTIME`, as in
/// `100/1m:10m`. Without a ban time, a source sits out ten windows.
pub fn parse_ban(s: &str) -> Result<BanRule> {
    let (rate, ban) = match s.split_once(':') {
        Some((r, b)) => (r, Some(parse_duration(b)?)),
        None => (s, None),
    };
    let (count, window) = rate
        .split_once('/')
        .with_context(|| format!("{s:?} should read COUNT/WINDOW[:BANTIME], as in 100/1m:10m"))?;
    let count: u32 = count
        .trim()
        .parse()
        .with_context(|| format!("{count:?} is not a connection count in {s:?}"))?;
    if count == 0 {
        bail!("a ban rule of 0 connections would ban everyone ({s:?})");
    }
    let window = parse_duration(window)?;
    Ok(BanRule { count, window, ban: ban.unwrap_or(window * 10) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn parses_sizes() {
        assert_eq!(parse_size("4096").unwrap(), 4096);
        assert_eq!(parse_size("512k").unwrap(), 512_000);
        assert_eq!(parse_size("1MB").unwrap(), 1_000_000);
        assert_eq!(parse_size(" 2 MiB ").unwrap(), 2 * 1024 * 1024);
        assert_eq!(parse_size("1Gi").unwrap(), 1024 * 1024 * 1024);
        assert!(parse_size("1mbit").is_err());
        assert!(parse_size("many").is_err());
        assert!(parse_size("0").is_err());
    }

    #[test]
    fn parses_durations() {
        assert_eq!(parse_duration("30").unwrap(), Duration::from_secs(30));
        assert_eq!(parse_duration("30s").unwrap(), Duration::from_secs(30));
        assert_eq!(parse_duration("5m").unwrap(), Duration::from_secs(300));
        assert_eq!(parse_duration("2h").unwrap(), Duration::from_secs(7200));
        assert!(parse_duration("0s").is_err());
        assert!(parse_duration("soon").is_err());
    }

    #[test]
    fn parses_ban_rules() {
        let r = parse_ban("100/1m:10m").unwrap();
        assert_eq!(r, BanRule { count: 100, window: Duration::from_secs(60), ban: Duration::from_secs(600) });
        // Without a ban time, ten windows.
        let r = parse_ban("20/30s").unwrap();
        assert_eq!(r.ban, Duration::from_secs(300));
        assert!(parse_ban("100").is_err());
        assert!(parse_ban("0/1m").is_err());
        assert!(parse_ban("abc/1m").is_err());
    }

    #[test]
    fn a_bucket_lets_a_burst_through_then_holds_back() {
        let rate = Rate::new(1000); // bytes per second, one second of burst
        assert!(rate.charge(1000).is_none(), "the first second's worth is free");
        let until = rate.charge(500).expect("the next 500 bytes have to wait");
        let wait = until.saturating_duration_since(Instant::now());
        // 500 bytes of debt at 1000 B/s is about half a second.
        assert!(wait.as_millis() >= 400 && wait.as_millis() <= 600, "waited {wait:?}");
    }

    /// Time is the only thing that refills a bucket.
    #[tokio::test(start_paused = true)]
    async fn a_bucket_refills_as_time_passes() {
        let rate = Rate::new(1000);
        assert!(rate.charge(1000).is_none());
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(rate.charge(1000).is_none(), "a second later there is another second's worth");
    }

    #[test]
    fn a_cap_hands_out_slots_and_takes_them_back() {
        let cap = ConnCap::new(2);
        let a = cap.take().expect("first slot");
        let b = cap.take().expect("second slot");
        assert!(cap.take().is_none(), "the cap is two");
        assert_eq!(cap.live(), 2);
        drop(a);
        let c = cap.take().expect("a slot came back");
        assert_eq!(cap.live(), 2);
        drop((b, c));
        assert_eq!(cap.live(), 0);
    }

    #[test]
    fn a_source_over_the_limit_is_banned_and_others_are_not() {
        let list = BanList::new(BanRule {
            count: 3,
            window: Duration::from_secs(60),
            ban: Duration::from_secs(600),
        });
        let noisy = ip("203.0.113.9");
        for _ in 0..3 {
            assert_eq!(list.admit(noisy), Verdict::Admit);
        }
        assert_eq!(list.admit(noisy), Verdict::JustBanned);
        assert_eq!(list.admit(noisy), Verdict::Banned);
        assert_eq!(list.banned_now(), 1);

        // The neighbours are untouched.
        assert_eq!(list.admit(ip("198.51.100.7")), Verdict::Admit);
        assert_eq!(list.banned_now(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn counts_fall_away_with_the_window_and_bans_run_out() {
        let list = BanList::new(BanRule {
            count: 2,
            window: Duration::from_secs(60),
            ban: Duration::from_secs(300),
        });
        let who = ip("203.0.113.9");
        assert_eq!(list.admit(who), Verdict::Admit);
        assert_eq!(list.admit(who), Verdict::Admit);

        // A minute later the window has rolled over, so this is not the third
        // connection of a window any more.
        tokio::time::sleep(Duration::from_secs(61)).await;
        assert_eq!(list.admit(who), Verdict::Admit);
        assert_eq!(list.admit(who), Verdict::Admit);
        assert_eq!(list.admit(who), Verdict::JustBanned);

        tokio::time::sleep(Duration::from_secs(301)).await;
        assert_eq!(list.admit(who), Verdict::Admit, "the ban should have run out");
        assert_eq!(list.banned_now(), 0);
    }

    /// A spray of forged sources must not grow the table without bound.
    #[test]
    fn the_table_stays_bounded() {
        let list = BanList::new(BanRule {
            count: 1,
            window: Duration::from_millis(1),
            ban: Duration::from_secs(600),
        });
        for i in 0..(MAX_TRACKED + 500) {
            let ip = IpAddr::V4(std::net::Ipv4Addr::from(i as u32));
            list.admit(ip);
        }
        assert!(list.seen.lock().unwrap().len() <= MAX_TRACKED, "table grew past its bound");
    }
}
