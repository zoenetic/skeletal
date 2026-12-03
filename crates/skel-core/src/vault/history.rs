//! Item history (SPEC-002 section 8): old sealed values per field, so
//! `skel history` and `skel restore` work. Kept: the last 10 versions of each
//! field plus any version under 90 days old (SY-Q1). `purge` drops an item's
//! old versions outright (I8).
//!
//! Values stay sealed in here: each carries the version it was sealed under,
//! and restoring re-seals it forward as a new version.

use std::collections::BTreeMap;

use crate::wire::{Reader, Writer};

pub const KEEP_VERSIONS: usize = 10;
pub const KEEP_SECS: i64 = 90 * 86_400;
const MAGIC: &[u8; 4] = b"SKHI";
const FORMAT: u8 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    pub version: u32,
    /// Unix seconds when this value was replaced or written.
    pub time: i64,
    pub device: String,
    /// The `skeletal:v1:` text as it was in the file.
    pub sealed: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct History {
    /// (item, field) -> versions, oldest first.
    fields: BTreeMap<(String, String), Vec<Version>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;

impl History {
    pub fn new() -> History {
        History::default()
    }

    /// Records a replaced value. Versions must go up per field.
    pub fn record(&mut self, item: &str, field: &str, v: Version) {
        let list = self
            .fields
            .entry((item.to_owned(), field.to_owned()))
            .or_default();
        if list.last().is_none_or(|last| last.version < v.version) {
            list.push(v);
        }
    }

    pub fn versions(&self, item: &str, field: &str) -> &[Version] {
        self.fields
            .get(&(item.to_owned(), field.to_owned()))
            .map_or(&[], Vec::as_slice)
    }

    /// Fields of `item` that have history.
    pub fn fields_of<'a>(&'a self, item: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.fields
            .keys()
            .filter(move |(i, _)| i == item)
            .map(|(_, f)| f.as_str())
    }

    /// Drops versions beyond the last 10 that are also older than 90 days.
    /// A time in the future counts as expired, so a bad clock or a
    /// tampered time can't keep an old value forever.
    pub fn prune(&mut self, now: i64) {
        for list in self.fields.values_mut() {
            let cut = list.len().saturating_sub(KEEP_VERSIONS);
            let mut i = 0;
            list.retain(|v| {
                i += 1;
                i > cut || (v.time <= now && now.saturating_sub(v.time) < KEEP_SECS)
            });
        }
        self.fields.retain(|_, l| !l.is_empty());
    }

    /// Removes every old version of `item`. Returns how many were removed.
    pub fn purge(&mut self, item: &str) -> usize {
        let mut n = 0;
        self.fields.retain(|(i, _), l| {
            if i == item {
                n += l.len();
                false
            } else {
                true
            }
        });
        n
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.raw(MAGIC).u8(FORMAT).u32(self.fields.len() as u32);
        for ((item, field), list) in &self.fields {
            w.str(item).str(field).u32(list.len() as u32);
            for v in list {
                w.u32(v.version).i64(v.time).str(&v.device).str(&v.sealed);
            }
        }
        w.finish()
    }

    pub fn parse(b: &[u8]) -> Result<History, Malformed> {
        let mut r = Reader::new(b);
        let m = |_| Malformed;
        if r.raw(4).map_err(m)? != MAGIC || r.u8().map_err(m)? != FORMAT {
            return Err(Malformed);
        }
        let mut h = History::new();
        let mut prev_key: Option<(String, String)> = None;
        for _ in 0..r.u32().map_err(m)? {
            let key = (
                r.str().map_err(m)?.to_owned(),
                r.str().map_err(m)?.to_owned(),
            );
            // Sorted, no duplicates: one encoding per history.
            if prev_key.as_ref().is_some_and(|p| *p >= key) {
                return Err(Malformed);
            }
            let mut list: Vec<Version> = Vec::new();
            for _ in 0..r.u32().map_err(m)? {
                let v = Version {
                    version: r.u32().map_err(m)?,
                    time: r.i64().map_err(m)?,
                    device: r.str().map_err(m)?.to_owned(),
                    sealed: r.str().map_err(m)?.to_owned(),
                };
                if list.last().is_some_and(|l| l.version >= v.version) {
                    return Err(Malformed);
                }
                list.push(v);
            }
            if list.is_empty() {
                return Err(Malformed);
            }
            h.fields.insert(key.clone(), list);
            prev_key = Some(key);
        }
        r.end().map_err(m)?;
        Ok(h)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 86_400;

    fn v(version: u32, time: i64) -> Version {
        Version {
            version,
            time,
            device: "dev_a".into(),
            sealed: format!("skeletal:v1:{version}"),
        }
    }

    #[test]
    fn keeps_ten_plus_ninety_days() {
        let now = 1000 * DAY;
        let mut h = History::new();
        // 20 old versions, then 5 recent ones.
        for i in 0..20 {
            h.record("github", "password", v(i, 100 * DAY + i64::from(i)));
        }
        for i in 20..25 {
            h.record("github", "password", v(i, now - DAY));
        }
        h.record("github", "password", v(3, now)); // going backwards is ignored
        h.prune(now);
        let kept: Vec<u32> = h
            .versions("github", "password")
            .iter()
            .map(|x| x.version)
            .collect();
        assert_eq!(kept, (15..25).collect::<Vec<_>>());

        // All recent: more than 10 are kept.
        let mut h = History::new();
        for i in 0..15 {
            h.record("a", "value", v(i, now - DAY));
        }
        h.prune(now);
        assert_eq!(h.versions("a", "value").len(), 15);
    }

    #[test]
    fn extreme_and_future_times_are_pruned() {
        let now = 1000 * DAY;
        let mut h = History::new();
        h.record("a", "value", v(1, i64::MIN));
        h.record("a", "value", v(2, i64::MAX));
        h.record("a", "value", v(3, now + DAY));
        for i in 4..14 {
            h.record("a", "value", v(i, now - DAY));
        }
        h.prune(now);
        h.prune(i64::MIN);
        h.prune(i64::MAX);
        let kept: Vec<u32> = h.versions("a", "value").iter().map(|x| x.version).collect();
        assert_eq!(kept, (4..14).collect::<Vec<_>>());
    }

    #[test]
    fn purge_and_round_trip() {
        let mut h = History::new();
        h.record("github", "password", v(1, 5));
        h.record("github", "totp", v(1, 5));
        h.record("openai", "value", v(2, 5));
        let parsed = History::parse(&h.to_bytes()).unwrap();
        assert_eq!(parsed, h);
        assert_eq!(
            h.fields_of("github").collect::<Vec<_>>(),
            ["password", "totp"]
        );
        assert_eq!(h.purge("github"), 2);
        assert!(h.versions("github", "password").is_empty());
        assert_eq!(h.versions("openai", "value").len(), 1);
        let mut b = parsed.to_bytes();
        b.push(0);
        assert_eq!(History::parse(&b), Err(Malformed));
    }
}
