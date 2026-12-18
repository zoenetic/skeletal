//! Skeletal for Zed: runs `skel-lsp` (found on your `PATH`) for Skeletal
//! files. Pills come as the server's inlay hints; everything else is the
//! server's too. No secrets and no logic here (SPEC-005 §6, E9).
//!
//! The lookup uses the project's shell environment, so a project could put
//! its own folder first on `PATH`. A `skel-lsp` inside the project (or a
//! relative path) is refused: the server sees every vault file you open.

use std::path::{Component, Path};

use zed_extension_api::{self as zed, LanguageServerId, Result, Worktree};

struct Skeletal;

impl zed::Extension for Skeletal {
    fn new() -> Self {
        Skeletal
    }

    fn language_server_command(
        &mut self,
        _id: &LanguageServerId,
        worktree: &Worktree,
    ) -> Result<zed::Command> {
        let command = worktree
            .which("skel-lsp")
            .ok_or_else(|| "skel-lsp isn't on your PATH. Install Skeletal first.".to_owned())?;
        if let Some(why) = refuse(&command, &worktree.root_path()) {
            return Err(why);
        }
        Ok(zed::Command {
            command,
            args: Vec::new(),
            env: Vec::new(),
        })
    }
}

/// Why `command` mustn't run for the project at `root`, if it mustn't.
fn refuse(command: &str, root: &str) -> Option<String> {
    let path = Path::new(command);
    if !path.is_absolute() {
        return Some(format!(
            "skel-lsp was found at `{command}`, which isn't a full path. Install Skeletal and put it on your PATH."
        ));
    }
    // The extension can't resolve paths, so `..` (which could step back
    // into the project) is refused outright.
    if path.components().any(|c| c == Component::ParentDir) {
        return Some(format!(
            "skel-lsp was found at `{command}`, which has `..` in it, so it wasn't started. Put Skeletal's own folder on your PATH."
        ));
    }
    if path.starts_with(root) {
        return Some(format!(
            "skel-lsp was found inside this project (`{command}`), so it wasn't started. Install Skeletal outside the project."
        ));
    }
    None
}

zed::register_extension!(Skeletal);

#[cfg(test)]
mod tests {
    use super::refuse;

    #[test]
    fn project_and_relative_servers_are_refused() {
        let root = "/home/oz/repo";
        assert!(refuse("/usr/bin/skel-lsp", root).is_none());
        assert!(refuse("/home/oz/repo-other/bin/skel-lsp", root).is_none());
        assert!(refuse("/home/oz/repo/bin/skel-lsp", root).is_some());
        assert!(refuse("/home/oz/repo/skel-lsp", root).is_some());
        assert!(refuse("bin/skel-lsp", root).is_some());
        assert!(refuse("./skel-lsp", root).is_some());
        assert!(refuse("/usr/bin/../home/oz/repo/bin/skel-lsp", root).is_some());
        assert!(refuse("/opt/../usr/bin/skel-lsp", root).is_some());
    }
}
