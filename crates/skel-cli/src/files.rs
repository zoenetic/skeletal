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

/// Writes next to the file, then renames over it, keeping its permissions.
/// A crash mid-write leaves the old file intact.
/// A symlink is followed, so the link itself stays a link.
fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let path = &fs::canonicalize(path)?;
    let meta = fs::metadata(path)?;
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let tmp = dir.join(format!(".{name}.skel-fmt.{}", std::process::id()));
    let result = (|| {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.set_permissions(meta.permissions())?;
        f.write_all(data)?;
        f.sync_all()?;
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}
