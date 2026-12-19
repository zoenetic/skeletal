//! Fuzzy search over item metadata.
//!
//! A query is split on spaces; every term must match somewhere in the item
//! (its name, `vault/name` path, type, env var, tags, or plain url and
//! username). Each term scores where it matched best:
//!
//! - a whole-name match beats a prefix, which beats a substring at a word
//!   start, which beats any other substring, which beats a scattered match
//!   (`gh` finding `github`);
//! - the name counts most, the other places half.
//!
//! Ties go to the shorter name, then by vault and name, so the order never
//! flickers between keystrokes.
//!
//! Hand-written rather than a matcher crate: it is small, has no
//! dependencies, and 10k items take a few milliseconds even unoptimised.

use skel_proto::methods::ItemInfo;

/// Fields whose plain values are worth searching (never sealed ones; the
/// list holds no values for those anyway).
const PLAIN_FIELDS: &[&str] = &["url", "username", "issuer", "account", "holder", "filename"];

/// Where a term matched. Only `Name` matches are highlighted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    Name,
    Path,
    Other,
}

#[derive(Debug)]
struct Key {
    source: Source,
    /// Lowercased, one char per char of the original.
    chars: Vec<char>,
}

#[derive(Debug)]
struct Entry {
    keys: Vec<Key>,
    name_len: usize,
    /// Every char in any key, as [`mask`] bits: a term with a char the
    /// item lacks is skipped without scoring.
    chars: u64,
}

/// One result: the item's position in the list the index was built from,
/// its score, and which chars of its name matched (for highlighting).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub item: usize,
    pub score: i32,
    /// Char positions in the item's name, ascending.
    pub name_matches: Vec<usize>,
}

/// The items and what search looks at, built once per `item.list`.
#[derive(Debug)]
pub struct Index {
    items: Vec<ItemInfo>,
    entries: Vec<Entry>,
    /// Item positions sorted by vault then name: the empty query's order
    /// and the final tie-break.
    sorted: Vec<usize>,
    rank: Vec<usize>,
}

/// One bit per letter and digit, one for everything else.
fn mask(chars: &[char]) -> u64 {
    chars.iter().fold(0, |m, &c| {
        m | 1
            << match c {
                'a'..='z' => c as u32 - 'a' as u32,
                '0'..='9' => 26 + c as u32 - '0' as u32,
                _ => 63,
            }
    })
}

fn lower(s: &str) -> Vec<char> {
    // One char out per char in, so positions map back to the original.
    s.chars()
        .map(|c| c.to_lowercase().next().unwrap_or(c))
        .collect()
}

impl Index {
    pub fn new(items: Vec<ItemInfo>) -> Index {
        let entries = items
            .iter()
            .map(|it| {
                let mut keys = vec![
                    Key {
                        source: Source::Name,
                        chars: lower(&it.name),
                    },
                    Key {
                        source: Source::Path,
                        chars: lower(&format!("{}/{}", it.vault, it.name)),
                    },
                    Key {
                        source: Source::Other,
                        chars: lower(&it.item_type),
                    },
                ];
                let others = it
                    .env
                    .iter()
                    .chain(&it.tags)
                    .chain(it.fields.iter().filter_map(|f| {
                        if f.sealed || !PLAIN_FIELDS.contains(&f.name.as_str()) {
                            None
                        } else {
                            f.plain.as_ref()
                        }
                    }));
                keys.extend(others.map(|s| Key {
                    source: Source::Other,
                    chars: lower(s),
                }));
                let chars = keys.iter().fold(0, |m, k| m | mask(&k.chars));
                Entry {
                    keys,
                    name_len: it.name.chars().count(),
                    chars,
                }
            })
            .collect();
        let mut sorted: Vec<usize> = (0..items.len()).collect();
        sorted.sort_by(|&a, &b| {
            let (a, b) = (&items[a], &items[b]);
            (&a.vault, &a.name).cmp(&(&b.vault, &b.name))
        });
        let mut rank = vec![0; items.len()];
        for (r, &i) in sorted.iter().enumerate() {
            rank[i] = r;
        }
        Index {
            items,
            entries,
            sorted,
            rank,
        }
    }

    pub fn items(&self) -> &[ItemInfo] {
        &self.items
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Items matching `query`, best first. An empty query lists everything
    /// by vault and name.
    pub fn search(&self, query: &str) -> Vec<Hit> {
        let terms: Vec<Vec<char>> = query.split_whitespace().map(lower).collect();
        let need = terms.iter().fold(0, |m, t| m | mask(t));
        if terms.is_empty() {
            return self
                .sorted
                .iter()
                .map(|&item| Hit {
                    item,
                    score: 0,
                    name_matches: vec![],
                })
                .collect();
        }
        let mut hits: Vec<Hit> = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| need & !e.chars == 0)
            .filter_map(|(item, e)| score_entry(e, &terms).map(|(score, m)| (item, score, m)))
            .map(|(item, score, name_matches)| Hit {
                item,
                score,
                name_matches,
            })
            .collect();
        hits.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| {
                    self.entries[a.item]
                        .name_len
                        .cmp(&self.entries[b.item].name_len)
                })
                .then_with(|| self.rank[a.item].cmp(&self.rank[b.item]))
        });
        hits
    }
}

fn score_entry(e: &Entry, terms: &[Vec<char>]) -> Option<(i32, Vec<usize>)> {
    let mut total = 0;
    let mut marks = Vec::new();
    for t in terms {
        let mut best: Option<(i32, Source, Vec<usize>)> = None;
        for k in &e.keys {
            let Some((s, pos)) = score(&k.chars, t) else {
                continue;
            };
            let s = match k.source {
                Source::Name => s,
                Source::Path => s * 9 / 10,
                Source::Other => s / 2,
            };
            if best.as_ref().is_none_or(|(b, _, _)| s > *b) {
                best = Some((s, k.source, pos));
            }
        }
        let (s, source, pos) = best?;
        total += s;
        if source == Source::Name {
            marks.extend(pos);
        }
    }
    marks.sort_unstable();
    marks.dedup();
    Some((total, marks))
}

fn boundary(hay: &[char], i: usize) -> bool {
    i == 0 || !hay[i - 1].is_alphanumeric() || (hay[i].is_numeric() && !hay[i - 1].is_numeric())
}

/// Scores `needle` in `hay` (both lowercased), with the matched positions.
fn score(hay: &[char], needle: &[char]) -> Option<(i32, Vec<usize>)> {
    let n = needle.len();
    if n == 0 || n > hay.len() {
        return None;
    }
    let per = n as i32;
    if hay == needle {
        return Some((1000 + per * 10, (0..n).collect()));
    }
    // Contiguous: prefer one at a word start.
    let mut found: Option<usize> = None;
    for start in 0..=hay.len() - n {
        if hay[start..start + n] == *needle {
            if boundary(hay, start) {
                found = Some(start);
                break;
            }
            found.get_or_insert(start);
        }
    }
    if let Some(start) = found {
        let s = match start {
            0 => 700,
            _ if boundary(hay, start) => 500,
            _ => 300,
        };
        return Some((s + per * 10, (start..start + n).collect()));
    }
    scattered(hay, needle)
}

/// A subsequence match: each needle char in order. Greedy forward, then a
/// backward pass that pulls the match as tight as it goes (like fzf v1).
fn scattered(hay: &[char], needle: &[char]) -> Option<(i32, Vec<usize>)> {
    let mut end = None;
    let mut j = 0;
    for (i, c) in hay.iter().enumerate() {
        if *c == needle[j] {
            j += 1;
            if j == needle.len() {
                end = Some(i);
                break;
            }
        }
    }
    let end = end?;
    let mut pos = vec![0; needle.len()];
    let mut j = needle.len();
    let mut i = end + 1;
    while j > 0 {
        i -= 1;
        if hay[i] == needle[j - 1] {
            j -= 1;
            pos[j] = i;
        }
    }
    // Prefer each char at a word start when one is still free after the
    // previous match and before the next (keeps order).
    for k in 0..pos.len() {
        let lo = if k == 0 { 0 } else { pos[k - 1] + 1 };
        let hi = if k + 1 < pos.len() {
            pos[k + 1]
        } else {
            hay.len()
        };
        if boundary(hay, pos[k]) {
            continue;
        }
        if let Some(b) = (lo..hi).find(|&i| hay[i] == needle[k] && boundary(hay, i)) {
            pos[k] = b;
        }
    }
    let mut s = 0;
    for (k, &p) in pos.iter().enumerate() {
        s += 10;
        if boundary(hay, p) {
            s += 15;
        }
        if k > 0 {
            match p - pos[k - 1] {
                1 => s += 8,
                gap => s -= (gap as i32 - 1).min(5),
            }
        }
    }
    Some((s, pos))
}

#[cfg(test)]
mod tests {
    use super::*;
    use skel_proto::methods::FieldInfo;

    fn item(vault: &str, name: &str, ty: &str) -> ItemInfo {
        ItemInfo {
            vault: vault.into(),
            name: name.into(),
            item_type: ty.into(),
            env: None,
            tags: vec![],
            fields: vec![],
            flagged: false,
        }
    }

    fn names(ix: &Index, q: &str) -> Vec<String> {
        ix.search(q)
            .iter()
            .map(|h| ix.items()[h.item].name.clone())
            .collect()
    }

    fn ix() -> Index {
        Index::new(vec![
            item("personal", "strava", "login"),
            item("work", "stripe", "api-key"),
            item("personal", "github", "login"),
            item("work", "github-ci", "ssh-key"),
            item("personal", "gitea.home", "login"),
            item("work", "gitlab", "login"),
            item("personal", "the-strip-club", "note"),
        ])
    }

    #[test]
    fn empty_query_lists_by_vault_then_name() {
        assert_eq!(
            names(&ix(), "  "),
            [
                "gitea.home",
                "github",
                "strava",
                "the-strip-club",
                "github-ci",
                "gitlab",
                "stripe"
            ]
        );
    }

    #[test]
    fn exact_then_prefix_then_word_start_then_inside() {
        let ix = Index::new(vec![
            item("v", "mystripe", "login"),
            item("v", "old-stripe", "login"),
            item("v", "stripe-live", "login"),
            item("v", "stripe", "login"),
        ]);
        assert_eq!(
            names(&ix, "stripe"),
            ["stripe", "stripe-live", "old-stripe", "mystripe"]
        );
    }

    #[test]
    fn scattered_matches_prefer_word_starts() {
        let ix = ix();
        let hits = ix.search("gc");
        let top = &ix.items()[hits[0].item];
        assert_eq!(top.name, "github-ci");
        assert_eq!(hits[0].name_matches, vec![0, 7]);
    }

    #[test]
    fn every_term_must_match() {
        assert_eq!(names(&ix(), "git work"), ["gitlab", "github-ci"]);
        assert!(names(&ix(), "git nothing").is_empty());
    }

    #[test]
    fn path_type_and_plain_fields_are_searched() {
        let mut gh = item("personal", "gh", "login");
        gh.fields.push(FieldInfo {
            name: "url".into(),
            sealed: false,
            plain: Some("https://github.com".into()),
            version: None,
            generate: false,
        });
        gh.fields.push(FieldInfo {
            name: "notes".into(),
            sealed: false,
            plain: Some("needle".into()),
            version: None,
            generate: false,
        });
        let ix = Index::new(vec![gh, item("work", "aws", "api-key")]);
        assert_eq!(names(&ix, "github.com"), ["gh"]);
        assert_eq!(names(&ix, "work/aws"), ["aws"]);
        assert_eq!(names(&ix, "api"), ["aws"]);
        // Only the listed plain fields: notes aren't searched.
        assert!(names(&ix, "needle").is_empty());
    }

    #[test]
    fn name_beats_other_places() {
        let mut a = item("v", "aaa", "login");
        a.tags.push("stripe".into());
        let ix = Index::new(vec![a, item("v", "stripe-old", "login")]);
        assert_eq!(names(&ix, "stripe"), ["stripe-old", "aaa"]);
    }

    #[test]
    fn case_and_unicode_fold() {
        let ix = Index::new(vec![
            item("v", "Ölbank", "login"),
            item("v", "GitHub", "login"),
        ]);
        assert_eq!(names(&ix, "ölb"), ["Ölbank"]);
        assert_eq!(names(&ix, "GITHUB"), ["GitHub"]);
        let h = &ix.search("ÖL")[0];
        assert_eq!(h.name_matches, vec![0, 1]);
    }

    #[test]
    fn highlights_only_the_name() {
        let ix = ix();
        let h = ix.search("work")[0].clone();
        assert!(h.name_matches.is_empty());
    }
}
