//! Minimal timestamped logging. Avoids pulling in a logging framework for what
//! amounts to a handful of lines per session.

use std::fmt::Arguments;
use std::time::{SystemTime, UNIX_EPOCH};

/// Converts a count of days since the Unix epoch into (year, month, day).
/// Howard Hinnant's `civil_from_days`.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as i64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Writes one timestamped (UTC) line to stderr.
pub fn emit(args: Arguments<'_>) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (y, mo, d) = civil_from_days(days);
    eprintln!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} {}",
        y,
        mo,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60,
        args
    );
}

#[macro_export]
macro_rules! log {
    ($($arg:tt)*) => { $crate::logging::emit(format_args!($($arg)*)) };
}
