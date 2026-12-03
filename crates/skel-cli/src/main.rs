//! `skel`, the Skeletal command line (SPEC-004).

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

mod files;

/// Exit codes (SPEC-004 section 5).
pub(crate) mod exit {
    pub const OK: u8 = 0;
    pub const CHECK_FAILED: u8 = 1;
    pub const USAGE: u8 = 2;
}

#[derive(Parser, Debug)]
#[command(
    name = "skel",
    version,
    about = "Secrets and password management for Linux"
)]
struct Cli {
    /// Less text on stderr.
    #[arg(short, long, global = true)]
    quiet: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Rewrite Skeletal files in the canonical layout.
    Fmt {
        /// Don't write; exit 1 if any file would change.
        #[arg(long)]
        check: bool,
        /// Files to format. Defaults to ./skeletal.kdl.
        files: Vec<PathBuf>,
    },
    /// Check Skeletal files. Exit 0 if they're fine, 1 if not.
    Check {
        /// Files to check. Defaults to ./skeletal.kdl.
        files: Vec<PathBuf>,
    },
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let code = if e.use_stderr() {
                exit::USAGE
            } else {
                exit::OK
            };
            let _ = e.print();
            return ExitCode::from(code);
        }
    };
    let code = match cli.command {
        Command::Fmt { check, files } => files::fmt(&files::defaults(files), check, cli.quiet),
        Command::Check { files } => files::check(&files::defaults(files), cli.quiet),
    };
    ExitCode::from(code)
}
