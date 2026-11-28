//! `skel fmt` and `skel check`: work on files directly, no service needed.

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use skel_core::format::{Diagnostic, parse_bytes};

use crate::exit;

pub(crate) fn defaults(files: Vec<PathBuf>) -> Vec<PathBuf> {
    if files.is_empty() {
        vec![PathBuf::from("skeletal.kdl")]
    } else {
        files
    }
}

fn report(path: &Path, diags: &[Diagnostic]) {
    for d in diags {
        eprintln!("{}:{d}", path.display());
    }
}

fn read(path: &Path) -> Result<Vec<u8>, ()> {
    fs::read(path).map_err(|e| {
        eprintln!("error[SKEL-E401]: can't read {}: {e}", path.display());
        eprintln!("  fix: check the path and its permissions");
    })
}

pub(crate) fn check(files: &[PathBuf], quiet: bool) -> u8 {
    let mut failed = false;
    for path in files {
        let Ok(bytes) = read(path) else {
            failed = true;
            continue;
        };
        match parse_bytes(&bytes) {
            Ok(p) => {
                if !quiet {
                    report(path, &p.warnings);
                }
                if p.read_only() && !quiet {
                    eprintln!(
                        "{}: written by a newer Skeletal; only its root was checked",
                        path.display()
                    );
                }
            }
            Err(diags) => {
                report(path, &diags);
                failed = true;
            }
        }
    }
    if failed { exit::CHECK_FAILED } else { exit::OK }
}

pub(crate) fn fmt(files: &[PathBuf], check_only: bool, quiet: bool) -> u8 {
    let mut failed = false;
    for path in files {
        let Ok(bytes) = read(path) else {
            failed = true;
            continue;
        };
        let parsed = match parse_bytes(&bytes) {
            Ok(p) => p,
            Err(diags) => {
                report(path, &diags);
                failed = true;
                continue;
            }
        };
        if parsed.read_only() {
            eprintln!(
                "{}: written by a newer Skeletal, left as is; update Skeletal to format it",
                path.display()
            );
            continue;
        }
        let canon = parsed.canonical();
        if canon.as_bytes() == bytes.as_slice() {
            continue;
        }
        if check_only {
            eprintln!(
                "{}: not in canonical layout; run `skel fmt`",
                path.display()
            );
            failed = true;
            continue;
        }
        if let Err(e) = write_atomic(path, canon.as_bytes()) {
            eprintln!("error[SKEL-E402]: can't write {}: {e}", path.display());
            failed = true;
        } else if !quiet {
            eprintln!("formatted {}", path.display());
        }
    }
    if failed { exit::CHECK_FAILED } else { exit::OK }
}

/// Writes next to the file, then renames over it, keeping its mode and
/// group. A crash mid-write leaves the old file intact, and the directory
/// is synced so the rename itself survives a crash. A symlink is followed,
/// so the link itself stays a link. Refuses a read-only file, and a file
/// owned by someone else (the rename would take it over).
fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    use std::os::unix::fs::MetadataExt as _;

    let path = &fs::canonicalize(path)?;
    let meta = fs::metadata(path)?;
    if meta.permissions().readonly() {
        return Err(Error::new(
            ErrorKind::PermissionDenied,
            "the file is read-only; make it writable first",
        ));
    }
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    // A fresh name each try, so a file left by a crashed run (or a reused
    // pid) doesn't get in the way. `create_new` never follows a symlink.
    let mut attempt = 0u32;
    let (tmp, mut f) = loop {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or_default();
        let tmp = dir.join(format!(
            ".{name}.skel-fmt.{}.{nanos:x}{attempt}",
            std::process::id()
        ));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
        {
            Ok(f) => break (tmp, f),
            Err(e) if e.kind() == ErrorKind::AlreadyExists && attempt < 16 => attempt += 1,
            Err(e) => return Err(e),
        }
    };
    let result = (|| {
        let mine = f.metadata()?.uid();
        if mine != meta.uid() {
            return Err(Error::new(
                ErrorKind::PermissionDenied,
                "the file belongs to another user",
            ));
        }
        if f.metadata()?.gid() != meta.gid() {
            std::os::unix::fs::fchown(&f, None, Some(meta.gid()))?;
        }
        f.set_permissions(meta.permissions())?;
        f.write_all(data)?;
        f.sync_all()?;
        fs::rename(&tmp, path)?;
        fs::File::open(dir)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("skel-files-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn leftovers(dir: &Path) -> Vec<String> {
        fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".skel-fmt."))
            .collect()
    }

    #[test]
    fn writes_and_keeps_the_mode() {
        let d = temp_dir("ok");
        let f = d.join("a.kdl");
        fs::write(&f, "old").unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o640)).unwrap();
        // A stale temp file from a crashed run with this pid.
        fs::write(
            d.join(format!(".a.kdl.skel-fmt.{}", std::process::id())),
            "x",
        )
        .unwrap();
        write_atomic(&f, b"new").unwrap();
        assert_eq!(fs::read_to_string(&f).unwrap(), "new");
        assert_eq!(
            fs::metadata(&f).unwrap().permissions().mode() & 0o777,
            0o640
        );
        assert_eq!(leftovers(&d).len(), 1, "only the stale file is left");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn read_only_file_is_left_alone() {
        let d = temp_dir("ro");
        let f = d.join("a.kdl");
        fs::write(&f, "old").unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o444)).unwrap();
        assert!(write_atomic(&f, b"new").is_err());
        assert_eq!(fs::read_to_string(&f).unwrap(), "old");
        assert!(leftovers(&d).is_empty());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn failed_rename_leaves_the_old_file_and_no_temp() {
        let d = temp_dir("fail");
        // Renaming a file over a non-empty directory fails, even for root.
        let target = d.join("a.kdl");
        fs::create_dir(&target).unwrap();
        fs::write(target.join("inside"), "keep").unwrap();
        assert!(write_atomic(&target, b"new").is_err());
        assert_eq!(fs::read_to_string(target.join("inside")).unwrap(), "keep");
        assert!(leftovers(&d).is_empty());
        let _ = fs::remove_dir_all(&d);
    }
}
