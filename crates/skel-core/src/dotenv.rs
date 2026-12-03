//! Reading `.env` files for `skel import` (SPEC-004).
//!
//! Handles `KEY=value`, `export KEY=value`, `#` comments, and single,
//! double or no quotes. Double quotes understand `\n`, `\"` and `\\`.
//! Variable expansion (`${OTHER}`) is left as written: it's a reference,
//! not a value, and guessing would import the wrong thing.

use zeroize::Zeroizing;

use crate::format::is_env_name;

pub struct Entry {
    pub key: String,
    pub value: Zeroizing<String>,
    pub line: usize,
}

/// Never prints the value, so an `{:?}` or a failed `unwrap` can't leak it.
impl std::fmt::Debug for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Entry")
            .field("key", &self.key)
            .field("line", &self.line)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DotenvError {
    pub line: usize,
    pub message: &'static str,
}

pub fn parse(text: &str) -> Result<Vec<Entry>, DotenvError> {
    let mut out: Vec<Entry> = Vec::new();
    let mut lines = text.lines().enumerate().peekable();
    while let Some((i, raw)) = lines.next() {
        let line = raw.trim_start();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line).trim_start();
        let err = |message| DotenvError {
            line: i + 1,
            message,
        };
        let (key, rest) = line.split_once('=').ok_or(err("expected KEY=value"))?;
        let key = key.trim();
        if !is_env_name(key) {
            return Err(err("not a variable name"));
        }
        let rest = rest.trim_start();
        let value = if let Some(body) = rest.strip_prefix('"') {
            // May run over several lines.
            // Sized for the whole file up front so growing never leaves a
            // partial copy of the value behind in freed memory.
            let mut acc = Zeroizing::new(String::with_capacity(text.len()));
            let mut cur = Zeroizing::new(body.to_owned());
            loop {
                let mut done = None;
                let mut chars = cur.chars();
                let mut esc = false;
                let mut consumed = 0;
                for c in chars.by_ref() {
                    consumed += c.len_utf8();
                    if esc {
                        acc.push(match c {
                            'n' => '\n',
                            't' => '\t',
                            other => other,
                        });
                        esc = false;
                    } else if c == '\\' {
                        esc = true;
                    } else if c == '"' {
                        done = Some(consumed);
                        break;
                    } else {
                        acc.push(c);
                    }
                }
                if let Some(end) = done {
                    let tail = cur[end..].trim();
                    if !tail.is_empty() && !tail.starts_with('#') {
                        return Err(err("text after the closing quote"));
                    }
                    break acc;
                }
                acc.push('\n');
                match lines.next() {
                    Some((_, next)) => cur = Zeroizing::new(next.to_owned()),
                    None => return Err(err("unclosed double quote")),
                }
            }
        } else if let Some(body) = rest.strip_prefix('\'') {
            let end = body.find('\'').ok_or(err("unclosed single quote"))?;
            let tail = body[end + 1..].trim();
            if !tail.is_empty() && !tail.starts_with('#') {
                return Err(err("text after the closing quote"));
            }
            Zeroizing::new(body[..end].to_owned())
        } else {
            // Unquoted: a ` #` starts a comment.
            let v = match rest.find(" #") {
                Some(p) => &rest[..p],
                None => rest,
            };
            Zeroizing::new(v.trim_end().to_owned())
        };
        out.retain(|e| e.key != key); // last one wins, as shells do
        out.push(Entry {
            key: key.to_owned(),
            value,
            line: i + 1,
        });
    }
    Ok(out)
}

/// `OPENAI_API_KEY` -> `openai-api-key`: an item name for an imported key.
pub fn item_name(key: &str) -> String {
    key.to_ascii_lowercase().replace('_', "-")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_common_shapes() {
        let text = "# comment\nexport A=1\nB = \"two words\" # c\nC='it''s'\nD=\"line1\\nline2\"\nE=plain # note\nF=\"multi\nline\"\nA=override\nG=\n";
        let e = parse(text);
        assert!(e.is_err(), "C has text after the quote");
        let text = text.replace("C='it''s'\n", "C='single $NOT'\n");
        let e = parse(&text).unwrap();
        let get = |k: &str| e.iter().find(|x| x.key == k).map(|x| x.value.to_string());
        assert_eq!(get("A").as_deref(), Some("override"));
        assert_eq!(get("B").as_deref(), Some("two words"));
        assert_eq!(get("C").as_deref(), Some("single $NOT"));
        assert_eq!(get("D").as_deref(), Some("line1\nline2"));
        assert_eq!(get("E").as_deref(), Some("plain"));
        assert_eq!(get("F").as_deref(), Some("multi\nline"));
        assert_eq!(get("G").as_deref(), Some(""));
        assert_eq!(parse("1BAD=x").unwrap_err().line, 1);
        assert_eq!(
            parse("A=\"open").unwrap_err().message,
            "unclosed double quote"
        );
        assert_eq!(item_name("OPENAI_API_KEY"), "openai-api-key");
    }

    #[test]
    fn debug_hides_values() {
        let e = parse("TOKEN=sk-live-123456\n").unwrap();
        let d = format!("{e:?}");
        assert!(d.contains("TOKEN"));
        assert!(!d.contains("sk-live"));
    }
}
