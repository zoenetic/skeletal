//! Where things live on disk (SPEC-001 section 1, SPEC-002 sections 2, 9).
//!
//! ```text
//! ~/.skeletal/
//!   device.key                     this device's wrapped key
//!   <name>.skel.kdl                home vault files (yours to edit)
//!   state/<vault id>/keys          vault keys sealed to devices and recovery
//!   state/<vault id>/log           the signed log
//!   state/<vault id>/history       sealed item history
//!   state/<vault id>/pointer       the latest pointer this device signed
//!   state/<vault id>/hwm           highest pointer seen (rollback check)
//!   state/audit.log, audit.log.1   the audit log (never values)
//!   store/<vault id>/              the folder store
//!   backups/<vault id>/<date>      daily sealed backups
//! ```
//!
//! Hidden folder, uncommitted state only (Oz's rule): nothing here belongs
//! in git.

use std::path::{Path, PathBuf};

use skel_store::folder::{make_dir, read_limited, write_atomic};

const MAX_STATE: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct Home {
    root: PathBuf,
}

impl Home {
    pub fn new(root: impl Into<PathBuf>) -> Home {
        Home { root: root.into() }
    }

    /// `$SKELETAL_HOME`, else `~/.skeletal`.
    pub fn from_env() -> Option<Home> {
        Home::from_vars(|k| std::env::var_os(k))
    }

    /// [`Home::from_env`] with the variables read through `var`. skel-lsp
    /// has its own copy of this rule; a test there checks they agree.
    pub fn from_vars(var: impl Fn(&str) -> Option<std::ffi::OsString>) -> Option<Home> {
        if let Some(h) = var("SKELETAL_HOME").filter(|v| !v.is_empty()) {
            return Some(Home::new(h));
        }
        var("HOME")
            .filter(|v| !v.is_empty())
            .map(|h| Home::new(PathBuf::from(h).join(".skeletal")))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn device_key(&self) -> PathBuf {
        self.root.join("device.key")
    }

    pub fn vault_file(&self, name: &str) -> PathBuf {
        self.root.join(format!("{name}.skel.kdl"))
    }

    pub fn state(&self, vault_id: &str) -> PathBuf {
        self.root.join("state").join(vault_id)
    }

    pub fn store(&self, vault_id: &str) -> PathBuf {
        self.root.join("store").join(vault_id)
    }

    pub fn backups(&self) -> PathBuf {
        self.root.join("backups")
    }

    pub fn ensure(&self) -> std::io::Result<()> {
        make_dir(&self.root)?;
        make_dir(&self.root.join("state"))
    }

    pub fn read(&self, p: &Path) -> std::io::Result<Option<Vec<u8>>> {
        read_limited(p, MAX_STATE).map_err(|e| match e {
            skel_store::StoreError::Io(e) => e,
            other => std::io::Error::other(other.to_string()),
        })
    }

    pub fn write(&self, p: &Path, bytes: &[u8]) -> std::io::Result<()> {
        write_atomic(p, bytes)
    }

    /// Vault ids with state on this device.
    pub fn vault_ids(&self) -> std::io::Result<Vec<String>> {
        let dir = self.root.join("state");
        let mut out = Vec::new();
        let rd = match std::fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(e),
        };
        for e in rd {
            let name = e?.file_name().to_string_lossy().into_owned();
            if name.len() == 30 && name.starts_with("vlt_") {
                out.push(name);
            }
        }
        out.sort();
        Ok(out)
    }
}
