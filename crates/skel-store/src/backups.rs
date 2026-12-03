//! Daily sealed backups (STORE-5): `<root>/<vault id>/<YYYY-MM-DD>`, the
//! newest 30 kept. The bytes are a sealed backup object; restoring needs the
//! vault key, and purge rewrites them (SPEC-002 section 8).

use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;

use crate::StoreError;
use crate::folder::{make_dir, read_limited, sweep_temps, write_atomic};

pub const KEEP: usize = 30;
const MAX_BACKUP: usize = 64 * 1024 * 1024;

/// A calendar day (UTC).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Day {
    pub year: i32,
    pub month: u8,
    pub day: u8,
}

impl Day {
    /// The UTC day of a Unix time in seconds.
    pub fn from_unix(secs: i64) -> Day {
        // Howard Hinnant's civil_from_days.
        let z = secs.div_euclid(86_400) + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let y = yoe + era * 400 + i64::from(m <= 2);
        Day {
            year: y as i32,
            month: m as u8,
            day: d as u8,
        }
    }

    pub fn parse(s: &str) -> Option<Day> {
        let b = s.as_bytes();
        if b.len() != 10
            || b[4] != b'-'
            || b[7] != b'-'
            || !s
                .bytes()
                .enumerate()
                .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
        {
            return None;
        }
        let d = Day {
            year: s[..4].parse().ok()?,
            month: s[5..7].parse().ok()?,
            day: s[8..].parse().ok()?,
        };
        (1..=12).contains(&d.month).then_some(())?;
        (1..=31).contains(&d.day).then_some(d)
    }
}

impl std::fmt::Display for Day {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

/// Vault ids reach file paths, so only the id alphabet is allowed.
fn safe_vault(id: &str) -> bool {
    id.len() == 30
        && id.starts_with("vlt_")
        && id[4..]
            .bytes()
            .all(|c| c.is_ascii_lowercase() || (b'2'..=b'7').contains(&c))
}

#[derive(Debug, Clone)]
pub struct Backups {
    root: PathBuf,
}

impl Backups {
    pub fn open(root: impl Into<PathBuf>) -> Result<Backups, StoreError> {
        let root = root.into();
        make_dir(&root)?;
        Ok(Backups { root })
    }

    fn dir(&self, vault: &str) -> Result<PathBuf, StoreError> {
        if !safe_vault(vault) {
            return Err(StoreError::Unsupported);
        }
        Ok(self.root.join(vault))
    }

    /// Backup days for a vault, oldest first.
    pub fn list(&self, vault: &str) -> Result<Vec<Day>, StoreError> {
        let rd = match fs::read_dir(self.dir(vault)?) {
            Ok(rd) => rd,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        let mut out = Vec::new();
        for f in rd {
            if let Some(d) = Day::parse(&f?.file_name().to_string_lossy()) {
                out.push(d);
            }
        }
        out.sort_unstable();
        Ok(out)
    }

    /// True when today has no backup yet.
    pub fn due(&self, vault: &str, today: Day) -> Result<bool, StoreError> {
        Ok(!self.list(vault)?.contains(&today))
    }

    /// Writes (or replaces) the backup for `day`, then keeps the newest 30
    /// plus `day` itself. Never pruning the day just written means a clock
    /// that runs behind can't make every new backup vanish at once.
    pub fn write(&self, vault: &str, day: Day, sealed: &[u8]) -> Result<(), StoreError> {
        if sealed.len() > MAX_BACKUP {
            return Err(StoreError::TooLarge);
        }
        let dir = self.dir(vault)?;
        // A crash mid-backup leaves a temp holding sealed bytes; clear old
        // ones so purge reaches them too.
        sweep_temps(&dir);
        write_atomic(&dir.join(day.to_string()), sealed)?;
        let others: Vec<Day> = self
            .list(vault)?
            .into_iter()
            .filter(|d| *d != day)
            .collect();
        for d in &others[..others.len().saturating_sub(KEEP - 1)] {
            self.remove(vault, *d)?;
        }
        Ok(())
    }

    pub fn read(&self, vault: &str, day: Day) -> Result<Option<Vec<u8>>, StoreError> {
        read_limited(&self.dir(vault)?.join(day.to_string()), MAX_BACKUP)
    }

    pub fn remove(&self, vault: &str, day: Day) -> Result<(), StoreError> {
        match fs::remove_file(self.dir(vault)?.join(day.to_string())) {
            Err(e) if e.kind() != ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
    }

    pub fn prune(&self, vault: &str, keep: usize) -> Result<(), StoreError> {
        let days = self.list(vault)?;
        for d in &days[..days.len().saturating_sub(keep)] {
            self.remove(vault, *d)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::folder::tests::TempDir;

    const V: &str = "vlt_4q7k2m3x3w6r5t7v6y2z2a4b6c";

    #[test]
    fn days() {
        assert_eq!(Day::from_unix(0).to_string(), "1970-01-01");
        assert_eq!(Day::from_unix(1_795_824_000).to_string(), "2026-11-28");
        assert_eq!(Day::from_unix(951_782_400).to_string(), "2000-02-29");
        assert_eq!(Day::from_unix(-1).to_string(), "1969-12-31");
        assert_eq!(
            Day::parse("2026-11-28"),
            Some(Day {
                year: 2026,
                month: 11,
                day: 28
            })
        );
        for bad in [
            "2026-13-01",
            "2026-1-01",
            "x026-11-28",
            "2026-11-00",
            "../../etc",
        ] {
            assert_eq!(Day::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn keeps_newest_thirty() {
        let t = TempDir::new("bk");
        let b = Backups::open(&t.0).unwrap();
        assert!(b.list("../x").is_err());
        let start = 1_795_824_000;
        for i in 0..35 {
            b.write(V, Day::from_unix(start + i * 86_400), &[i as u8])
                .unwrap();
        }
        let days = b.list(V).unwrap();
        assert_eq!(days.len(), KEEP);
        assert_eq!(days[0], Day::from_unix(start + 5 * 86_400));
        let last = Day::from_unix(start + 34 * 86_400);
        assert!(!b.due(V, last).unwrap());
        assert_eq!(b.read(V, last).unwrap().unwrap(), [34]);
        assert_eq!(b.read(V, Day::from_unix(start)).unwrap(), None);
    }

    #[test]
    fn clock_behind_keeps_the_new_backup() {
        let t = TempDir::new("bk-clock");
        let b = Backups::open(&t.0).unwrap();
        let start = 1_795_824_000;
        for i in 0..KEEP as i64 {
            b.write(V, Day::from_unix(start + i * 86_400), &[1])
                .unwrap();
        }
        // The clock jumps back a year: the new backup is the oldest.
        let past = Day::from_unix(start - 365 * 86_400);
        b.write(V, past, &[2]).unwrap();
        assert!(!b.due(V, past).unwrap());
        assert_eq!(b.read(V, past).unwrap().unwrap(), [2]);
        assert_eq!(b.list(V).unwrap().len(), KEEP);
    }

    #[test]
    fn write_sweeps_stale_temps() {
        let t = TempDir::new("bk-temps");
        let b = Backups::open(&t.0).unwrap();
        let day = Day::from_unix(1_795_824_000);
        b.write(V, day, &[1]).unwrap();
        let dir = t.0.join(V);
        let stale = dir.join(".tmp-1-1");
        let fresh = dir.join(".tmp-1-2");
        fs::write(&stale, b"old sealed bytes").unwrap();
        fs::write(&fresh, b"a live writer").unwrap();
        let two_hours_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(7200);
        fs::File::options()
            .write(true)
            .open(&stale)
            .unwrap()
            .set_modified(two_hours_ago)
            .unwrap();
        b.write(V, day, &[2]).unwrap();
        assert!(!stale.exists());
        assert!(fresh.exists());
    }

    #[test]
    fn oversize_and_odd_files() {
        let t = TempDir::new("bk-odd");
        let b = Backups::open(&t.0).unwrap();
        let day = Day::from_unix(1_795_824_000);
        let big = vec![0u8; MAX_BACKUP + 1];
        assert!(matches!(b.write(V, day, &big), Err(StoreError::TooLarge)));
        assert_eq!(b.list(V).unwrap(), []);
        // A folder named like a day can't be read as a backup.
        fs::create_dir_all(t.0.join(V).join(day.to_string())).unwrap();
        assert!(b.read(V, day).is_err());
    }
}
