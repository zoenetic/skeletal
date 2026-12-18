//! Skeletal for Zed: runs `skel-lsp` (found on your `PATH`) for Skeletal
//! files. Pills come as the server's inlay hints; everything else is the
//! server's too. No secrets and no logic here (SPEC-005 §6, E9).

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
        Ok(zed::Command {
            command,
            args: Vec::new(),
            env: Vec::new(),
        })
    }
}

zed::register_extension!(Skeletal);
