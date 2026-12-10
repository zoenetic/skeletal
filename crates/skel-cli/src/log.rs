//! `skel log`: the audit log (SPEC-004 section 2, KH-8). Who asked for
//! what, and whether they got it. Never values.

#![allow(clippy::print_stdout)] // listings go to stdout by design

use skel_proto::methods::*;

use crate::commands::printable;
use crate::exit;
use crate::service::{Fail, Result, call, connect};

/// Entries shown when `--since` isn't given.
const DEFAULT_LIMIT: u32 = 50;

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Days since 1970-01-01 of a calendar day (Howard Hinnant's
/// days_from_civil).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `30m`, `1h`, `2d`, `1w` back from `now`, or a UTC day `YYYY-MM-DD`.
pub fn parse_since(s: &str, now: i64) -> Option<i64> {
    if let Some(d) = skel_store::backups::Day::parse(s) {
        let days = days_from_civil(i64::from(d.year), i64::from(d.month), i64::from(d.day));
        return Some(days * 86_400);
    }
    let (n, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit())?);
    let n: i64 = n.parse().ok()?;
    let secs = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        "w" => 7 * 86_400,
        _ => return None,
    };
    Some(now - n.checked_mul(secs)?)
}

pub fn when(t: i64) -> String {
    let d = skel_store::backups::Day::from_unix(t);
    let secs = t.rem_euclid(86_400);
    format!("{d} {:02}:{:02}", secs / 3600, secs / 60 % 60)
}

fn outcome(o: &str) -> &str {
    match o {
        "ok" => "ok",
        "SKEL-E320" => "refused",
        "SKEL-E321" => "needs approval",
        "SKEL-E310" => "locked",
        "SKEL-E311" => "wrong password",
        "SKEL-E330" => "not found",
        "SKEL-E360" => "tampered",
        other => other,
    }
}

/// What the entry was about, in one short column.
fn detail(e: &AuditEntry) -> String {
    let mut parts = Vec::new();
    if let Some(a) = &e.agent {
        parts.push(format!("[{a}]"));
    }
    if let Some(c) = &e.command {
        parts.push(c.clone());
    }
    if !e.names.is_empty() {
        parts.push(e.names.join(" "));
    }
    if parts.is_empty()
        && let Some(t) = &e.target
    {
        parts.push(t.clone());
    }
    printable(&parts.join("  ")).into_owned()
}

pub fn log(since: Option<&str>, target: Option<&str>, json: bool) -> Result<()> {
    let since = match since {
        None => None,
        Some(s) => Some(parse_since(s, now()).ok_or_else(|| {
            Fail::usage(format!("`{s}` isn't a time"))
                .fix("use 30m, 2h, 3d, 1w or a day like 2026-12-08")
        })?),
    };
    let mut c = connect()?;
    let p = AuditListParams {
        since,
        target: target.map(str::to_owned),
        limit: since.is_none().then_some(DEFAULT_LIMIT),
    };
    let (r, _) = call::<AuditList>(&mut c, &p, &[])?;
    if json {
        println!("{}", serde_json::to_string(&r).unwrap_or_default());
    } else {
        for e in &r.entries {
            println!(
                "{}  {:<9} {:<13} {:<44} {}",
                when(e.time),
                printable(&e.class),
                printable(&e.method),
                detail(e),
                outcome(&e.outcome)
            );
        }
    }
    if let Some(seq) = r.broken_at {
        return Err(Fail::new(
            "SKEL-E360",
            exit::CHECK_FAILED,
            format!("the audit log was changed outside Skeletal, at entry {seq}"),
        )
        .fix("entries from there on may not be what happened"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn since_parses() {
        let now = 1_765_238_400; // 2025-12-09 00:00 UTC
        assert_eq!(parse_since("30m", now), Some(now - 1800));
        assert_eq!(parse_since("2h", now), Some(now - 7200));
        assert_eq!(parse_since("1w", now), Some(now - 604_800));
        assert_eq!(parse_since("2025-12-09", now), Some(now));
        assert_eq!(parse_since("1970-01-01", now), Some(0));
        for bad in [
            "",
            "h",
            "5",
            "5y",
            "-1h",
            "2025-13-01",
            "99999999999999999999d",
        ] {
            assert_eq!(parse_since(bad, now), None, "{bad}");
        }
    }

    #[test]
    fn days_round_trip() {
        for t in [0i64, 951_782_400, 1_765_238_400, 4_102_444_800] {
            let d = skel_store::backups::Day::from_unix(t);
            assert_eq!(
                days_from_civil(i64::from(d.year), i64::from(d.month), i64::from(d.day)) * 86_400,
                t - t.rem_euclid(86_400)
            );
        }
    }
}
