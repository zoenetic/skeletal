//! Names, vault ids, references and rule patterns (SPEC-001 section 3).

use std::fmt;

pub const MAX_VAULT_NAME: usize = 64;
pub const MAX_ITEM_NAME: usize = 128;
pub const MAX_FIELD_NAME: usize = 64;
pub const MAX_ENV_NAME: usize = 128;

/// Vault names: `[a-z0-9_-]`, 1 to 64 bytes.
pub fn is_vault_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_VAULT_NAME
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Item names: printable ASCII except `/`, `#` and space, 1 to 128 bytes.
/// Plain ASCII also rules out bidi and invisible characters (P5).
pub fn is_item_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_ITEM_NAME
        && s.bytes()
            .all(|b| b.is_ascii_graphic() && b != b'/' && b != b'#')
}

/// Words KDL v2 won't take as a bare name (they're `#inf`, `#true`…
/// written without the `#`). A field is written bare, so it can't be one.
const KDL_KEYWORDS: &[&str] = &["inf", "nan", "true", "false", "null"];

/// Field names: `[a-z][a-z0-9-]*`, 1 to 64 bytes, not a KDL keyword.
pub fn is_field_name(s: &str) -> bool {
    let mut bytes = s.bytes();
    !KDL_KEYWORDS.contains(&s)
        && matches!(bytes.next(), Some(b) if b.is_ascii_lowercase())
        && s.len() <= MAX_FIELD_NAME
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Environment variable names: `[A-Za-z_][A-Za-z0-9_]*`.
pub fn is_env_name(s: &str) -> bool {
    let mut bytes = s.bytes();
    matches!(bytes.next(), Some(b) if b.is_ascii_alphabetic() || b == b'_')
        && s.len() <= MAX_ENV_NAME
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Variables that change what a program runs, loads or trusts rather than
/// carrying data (W6): loader and interpreter start-up settings, helper
/// commands (editors, pagers, askpass, git hooks), proxies and CA bundles,
/// and build flags. `skel run` never sets these, whoever asks: a repo could
/// otherwise `want "LD_PRELOAD"` and run code in every command. A list can
/// lag, so whole families are matched by prefix and suffix.
pub fn is_loader_env(s: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "LD_",
        "DYLD_",
        "GCONV_",
        "MALLOC_",
        "GLIBC_",
        "BASH_FUNC_",
        "GIT_",
        "PYTHON",
        "PERL",
        "RUBY",
        "NODE_",
        "JAVA_",
        "_JAVA_",
        "JDK_",
        "LESS",
        "SSL_",
        "RUSTC",
    ];
    const SUFFIXES: &[&str] = &[
        "_OPTIONS",
        "_OPTS",
        "_ASKPASS",
        "_PROXY",
        "_WRAPPER",
        "FLAGS",
        "_CA_BUNDLE",
        "_CA_CERTS",
        "_EDITOR",
        "_PAGER",
    ];
    const NAMES: &[&str] = &[
        "BASH_ENV",
        "BASHOPTS",
        "BROWSER",
        "CARGO_HOME",
        "CDPATH",
        "EDITOR",
        "ENV",
        "HOME",
        "IFS",
        "PAGER",
        "PATH",
        "PROMPT_COMMAND",
        "PS4",
        "SHELL",
        "SHELLOPTS",
        "SSH_AUTH_SOCK",
        "TERMINFO",
        "TMPDIR",
        "VISUAL",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_RUNTIME_DIR",
        "ZDOTDIR",
    ];
    let upper = s.to_ascii_uppercase();
    PREFIXES.iter().any(|p| upper.starts_with(p))
        || SUFFIXES.iter().any(|x| upper.ends_with(x))
        || NAMES.contains(&upper.as_str())
}

/// Vault ids: `vlt_` + 26 lowercase base32 characters (128-bit, F8).
pub fn is_vault_id(s: &str) -> bool {
    s.strip_prefix("vlt_").is_some_and(|rest| {
        rest.len() == 26
            && rest
                .bytes()
                .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
    })
}

/// A reference to a value: `vault/item#field`, with `#field` optional.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RefPath {
    pub vault: String,
    pub item: String,
    pub field: Option<String>,
}

/// Why a reference didn't parse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefError {
    MissingSlash,
    BadVault,
    BadItem,
    BadField,
}

impl fmt::Display for RefError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            RefError::MissingSlash => "a reference is `vault/item#field`; the `/` is missing",
            RefError::BadVault => "the vault name may only use a-z, 0-9, `_` and `-`",
            RefError::BadItem => {
                "the item name may only use printable ASCII without `/`, `#` or spaces"
            }
            RefError::BadField => {
                "the field name must start with a-z and use only a-z, 0-9 and `-`"
            }
        })
    }
}

impl RefPath {
    pub fn parse(s: &str) -> Result<RefPath, RefError> {
        let (vault, rest) = s.split_once('/').ok_or(RefError::MissingSlash)?;
        let (item, field) = match rest.split_once('#') {
            Some((item, field)) => (item, Some(field)),
            None => (rest, None),
        };
        if !is_vault_name(vault) {
            return Err(RefError::BadVault);
        }
        if !is_item_name(item) {
            return Err(RefError::BadItem);
        }
        if let Some(f) = field
            && !is_field_name(f)
        {
            return Err(RefError::BadField);
        }
        Ok(RefPath {
            vault: vault.to_owned(),
            item: item.to_owned(),
            field: field.map(str::to_owned),
        })
    }

    /// Parses `skel://vault/item#field`, the form used in other tools' files.
    pub fn parse_uri(s: &str) -> Option<RefPath> {
        RefPath::parse(s.strip_prefix("skel://")?).ok()
    }
}

impl fmt::Display for RefPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.vault, self.item)?;
        if let Some(field) = &self.field {
            write!(f, "#{field}")?;
        }
        Ok(())
    }
}

/// A rule pattern such as `dev/*`, `prod/stripe` or `dev/github.com#*`.
///
/// Each part is either exact, `*` (anything), or ends in `*` (a prefix).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Pattern {
    vault: Part,
    item: Part,
    field: Part,
    text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Part {
    Any,
    Exact(String),
    Prefix(String),
}

impl Part {
    fn parse(s: &str, valid: fn(&str) -> bool) -> Option<Part> {
        if s == "*" {
            Some(Part::Any)
        } else if let Some(prefix) = s.strip_suffix('*') {
            (!prefix.contains('*') && valid(&format!("{prefix}a")))
                .then(|| Part::Prefix(prefix.to_owned()))
        } else {
            (!s.contains('*') && valid(s)).then(|| Part::Exact(s.to_owned()))
        }
    }

    fn matches(&self, s: Option<&str>) -> bool {
        match (self, s) {
            (Part::Any, _) => true,
            (Part::Exact(e), Some(s)) => e == s,
            (Part::Prefix(p), Some(s)) => s.starts_with(p.as_str()),
            (_, None) => false,
        }
    }
}

impl Pattern {
    pub fn parse(s: &str) -> Option<Pattern> {
        let (vault, rest) = match s.split_once('/') {
            Some(parts) => parts,
            None if s == "*" => ("*", "*"),
            None => return None,
        };
        let (item, field) = rest.split_once('#').unwrap_or((rest, "*"));
        Some(Pattern {
            vault: Part::parse(vault, is_vault_name)?,
            item: Part::parse(item, is_item_name)?,
            field: Part::parse(field, is_field_name)?,
            text: s.to_owned(),
        })
    }

    /// Does this pattern cover the reference? A reference without a field
    /// only matches patterns whose field part is `*`.
    pub fn matches(&self, r: &RefPath) -> bool {
        self.vault.matches(Some(&r.vault))
            && self.item.matches(Some(&r.item))
            && (self.field == Part::Any || self.field.matches(r.field.as_deref()))
    }

    /// Does this pattern cover every item of the vault (`vault/*`)?
    pub fn covers_vault(&self, vault: &str) -> bool {
        self.vault.matches(Some(vault)) && self.item == Part::Any && self.field == Part::Any
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert!(is_vault_name("dev_2-x"));
        assert!(!is_vault_name("Dev"));
        assert!(!is_vault_name(""));
        assert!(!is_vault_name(&"a".repeat(65)));
        assert!(is_item_name("github.com"));
        assert!(!is_item_name("a b"));
        assert!(!is_item_name("a/b"));
        assert!(!is_item_name("a#b"));
        assert!(!is_item_name("caf\u{e9}"));
        assert!(!is_item_name("a\u{202e}b"));
        assert!(is_field_name("api-key2"));
        assert!(!is_field_name("2fa"));
        assert!(!is_field_name("Key"));
        for k in ["inf", "nan", "true", "false", "null"] {
            assert!(!is_field_name(k), "{k}");
        }
        assert!(is_field_name("info"));
        assert!(is_env_name("OPENAI_API_KEY"));
        assert!(!is_env_name("1X"));
        assert!(!is_env_name("A-B"));
        assert!(!is_vault_id("vlt_4q7k2m9x3w8r5t1v6y0z2a4b6c")); // 0 and 1 aren't base32
        assert!(is_vault_id("vlt_4q7k2m3x3w6r5t7v6y2z2a4b6c"));
        assert!(!is_vault_id("vlt_short"));
    }

    #[test]
    fn refs() {
        let r = RefPath::parse("dev/github.com#password").unwrap();
        assert_eq!(r.vault, "dev");
        assert_eq!(r.item, "github.com");
        assert_eq!(r.field.as_deref(), Some("password"));
        assert_eq!(r.to_string(), "dev/github.com#password");
        assert_eq!(RefPath::parse("dev/x").unwrap().field, None);
        assert_eq!(RefPath::parse("devx"), Err(RefError::MissingSlash));
        assert_eq!(RefPath::parse("Dev/x"), Err(RefError::BadVault));
        assert_eq!(RefPath::parse("dev/"), Err(RefError::BadItem));
        assert_eq!(RefPath::parse("dev/x#"), Err(RefError::BadField));
        assert_eq!(RefPath::parse("dev/x#a#b"), Err(RefError::BadField));
        assert_eq!(
            RefPath::parse_uri("skel://dev/postgres#url"),
            RefPath::parse("dev/postgres#url").ok()
        );
        assert_eq!(RefPath::parse_uri("dev/postgres"), None);
    }

    #[test]
    fn patterns() {
        let r = |s| RefPath::parse(s).unwrap();
        let p = Pattern::parse("dev/*").unwrap();
        assert!(p.matches(&r("dev/x")));
        assert!(p.matches(&r("dev/x#y")));
        assert!(!p.matches(&r("prod/x")));
        assert!(p.covers_vault("dev"));
        let p = Pattern::parse("dev/github.com#*").unwrap();
        assert!(p.matches(&r("dev/github.com#password")));
        assert!(p.matches(&r("dev/github.com")));
        assert!(!p.covers_vault("dev"));
        let p = Pattern::parse("dev/git*#password").unwrap();
        assert!(p.matches(&r("dev/github#password")));
        assert!(!p.matches(&r("dev/github")));
        assert!(!p.matches(&r("dev/github#totp")));
        assert!(Pattern::parse("*").unwrap().matches(&r("a/b")));
        assert!(Pattern::parse("dev").is_none());
        assert!(Pattern::parse("d*v/x").is_none());
        assert!(Pattern::parse("dev/a b").is_none());
    }
}
