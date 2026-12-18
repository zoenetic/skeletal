//! `skel`, the Skeletal command line (SPEC-004).

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

mod clipboard;
mod commands;
mod files;
mod hook;
mod log;
mod run;
mod service;
mod want;

/// Exit codes (SPEC-004 section 5).
pub(crate) mod exit {
    pub const OK: u8 = 0;
    pub const CHECK_FAILED: u8 = 1;
    pub const USAGE: u8 = 2;
    pub const LOCKED: u8 = 3;
    pub const REFUSED: u8 = 4;
    pub const NOT_FOUND: u8 = 5;
    pub const CONFLICT: u8 = 6;
    pub const SERVICE: u8 = 10;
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
    /// Machine-readable output. Never holds values, except `get --json`.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum AgentsCommand {
    /// Set agent access for this repo: ask, auto or off. Ask shows each
    /// new command in Skeletal's window; auto runs it and logs it.
    Mode {
        mode: String,
        /// Set the default for repos with no mode of their own.
        #[arg(long)]
        default: bool,
    },
    /// Review changes made to agents.skel.kdl outside Skeletal, and put
    /// them in force.
    Accept,
    /// Undo changes made to agents.skel.kdl outside Skeletal.
    Discard,
}

#[derive(Subcommand, Debug)]
enum WantCommand {
    /// Approve a repo's `want`s from anywhere. The repo is its folder, or
    /// its remote as `skel want` lists it.
    Approve {
        repo: String,
        #[arg(required = true)]
        names: Vec<String>,
        #[arg(long)]
        vault: Option<String>,
    },
    /// Take back approved `want`s. Works for repos that are gone, too.
    Revoke {
        repo: String,
        #[arg(required = true)]
        names: Vec<String>,
    },
}

#[derive(Subcommand, Debug)]
enum VaultsCommand {
    /// Mark a vault sensitive (on) or not (off). Agents need your OK once
    /// per session for its values, and piped gets always ask.
    Sensitive {
        vault: String,
        #[arg(value_parser = ["on", "off"])]
        state: String,
    },
}

#[derive(Subcommand, Debug)]
enum Command {
    /// First run: device key, recovery words and your first vault.
    Init {
        /// Name of the first vault.
        #[arg(long, default_value = "personal")]
        vault: String,
    },
    /// Unlock with your password.
    Unlock,
    /// Lock now: keys leave memory.
    Lock,
    /// Lock state, device and vaults. Never values.
    Status,
    /// List items: names, types and plain fields. Never values.
    Ls {
        /// `vault` or `vault/prefix`.
        filter: Option<String>,
    },
    /// Get a value. At a terminal it's copied; `--reveal` prints it.
    Get {
        /// `vault/item` or `vault/item#field`.
        path: String,
        #[arg(long)]
        reveal: bool,
    },
    /// Create or update an item. Secret values come from a hidden prompt,
    /// --stdin or --from-file, never the command line.
    Set {
        /// `vault/item`.
        path: String,
        /// Plain fields as field=value (e.g. url=https://…, username=oz).
        fields: Vec<String>,
        #[arg(long = "type", value_name = "TYPE")]
        item_type: Option<String>,
        /// Export it as this variable for `skel run`.
        #[arg(long)]
        env: Option<String>,
        /// Which field gets the secret value (default: the type's main one).
        #[arg(long)]
        field: Option<String>,
        #[arg(long, conflicts_with = "from_file")]
        stdin: bool,
        #[arg(long, value_name = "FILE")]
        from_file: Option<PathBuf>,
        /// Only change plain fields; don't ask for a value.
        #[arg(long)]
        no_value: bool,
    },
    /// Seal a new generated value: e.g. `32 symbols`, `6 words`.
    Gen {
        path: String,
        recipe: Vec<String>,
        #[arg(long = "type", value_name = "TYPE")]
        item_type: Option<String>,
    },
    /// A new value: generated if the field has a recipe, else asked for.
    Rotate { path: String },
    /// Old versions with date and device.
    History { path: String },
    /// Bring back an old version as a new one, or a whole daily backup.
    Restore {
        path: Option<String>,
        version: Option<u32>,
        /// A backup day (YYYY-MM-DD); then `path` is the vault.
        #[arg(long, value_name = "DATE")]
        backup: Option<String>,
    },
    /// List daily backups.
    Backups { vault: Option<String> },
    /// The audit log: who asked for what, and whether they got it. Never values.
    Log {
        /// Only since: 30m, 2h, 3d, 1w, or a day like 2026-12-08 (UTC).
        /// Without it, the last 50 entries.
        #[arg(long)]
        since: Option<String>,
        /// Only entries about this item, vault or folder.
        target: Option<String>,
    },
    /// Delete an item (its values stay in history).
    Rm {
        path: String,
        /// Accepted for old scripts; Skeletal's own window still asks.
        #[arg(short, long)]
        yes: bool,
    },
    /// Delete an item's old versions everywhere, backups too.
    Purge {
        path: String,
        /// Accepted for old scripts; Skeletal's own window still asks.
        #[arg(short, long)]
        yes: bool,
    },
    /// Run a command with its values in the environment. In an agent
    /// session, only the repo's approved values, and output is scrubbed.
    Run {
        /// Extra values: NAME=vault/item#field (not from agents).
        #[arg(short = 'e', value_name = "NAME=PATH")]
        env: Vec<String>,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Pick which env block `skel run` uses in this repo.
    Use {
        /// The env name; leave out to see the current one, "-" for the default.
        env: Option<String>,
    },
    /// With names: approve this repo's `want`s for values from your home
    /// vaults. Bare: let the shell hook load its approved values here.
    Allow {
        names: Vec<String>,
        #[arg(long, requires = "names")]
        vault: Option<String>,
    },
    /// Stop the shell hook loading this repo's values.
    Deny,
    /// Print the shell hook for your rc file: bash, zsh or fish.
    /// e.g. `eval "$(skel hook bash)"` in ~/.bashrc.
    Hook { shell: String },
    #[command(name = "__hook-env", hide = true)]
    HookEnv {
        #[arg(long, default_value = "", allow_hyphen_values = true)]
        have: String,
    },
    /// Vaults: which need extra care.
    Vaults {
        #[command(subcommand)]
        command: VaultsCommand,
    },
    /// Home values repos ask for (`want`), approved or waiting.
    Want {
        #[command(subcommand)]
        command: Option<WantCommand>,
    },
    /// Agents: what they ran and which values they got; how they get them.
    #[command(args_conflicts_with_subcommands = true)]
    Agents {
        /// Since: 30m, 2h, 3d, 1w, or a day like 2026-12-08 (UTC).
        /// Without it, the last 24 hours.
        #[arg(long)]
        since: Option<String>,
        #[command(subcommand)]
        command: Option<AgentsCommand>,
    },
    /// Old name for `skel agents mode`.
    #[command(hide = true)]
    AgentMode { mode: String },
    /// Import a .env file into a vault.
    Import {
        file: PathBuf,
        #[arg(long)]
        vault: Option<String>,
    },
    #[command(name = "__clear-clipboard", hide = true)]
    ClearClipboard,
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
    let json = cli.json;
    let r = match cli.command {
        Command::Fmt { check, files } => {
            return ExitCode::from(files::fmt(&files::defaults(files), check, cli.quiet));
        }
        Command::Check { files } => {
            return ExitCode::from(files::check(&files::defaults(files), cli.quiet));
        }
        Command::ClearClipboard => return ExitCode::from(clipboard::clear_later()),
        Command::HookEnv { have } => return ExitCode::from(hook::env(&have)),
        Command::Hook { shell } => hook::snippet(&shell),
        Command::Run { env, command } => {
            return match run::run(&env, &command) {
                Ok(code) => ExitCode::from(code),
                Err(f) => {
                    f.print(json);
                    ExitCode::from(f.code)
                }
            };
        }
        Command::Use { env } => {
            run::use_env(env.as_deref().map(|e| if e == "-" { "" } else { e }), json)
        }
        Command::Allow { names, .. } if names.is_empty() => run::hook_allow(json),
        Command::Allow { names, vault } => run::allow(&names, vault),
        Command::Deny => run::hook_deny(),
        Command::AgentMode { mode } => run::agent_mode(&mode, false),
        Command::Want { command: None } => want::list(json),
        Command::Want {
            command: Some(WantCommand::Approve { repo, names, vault }),
        } => want::approve(&repo, &names, vault),
        Command::Want {
            command: Some(WantCommand::Revoke { repo, names }),
        } => want::revoke(&repo, &names),
        Command::Agents {
            since,
            command: None,
        } => want::agents(since.as_deref(), json),
        Command::Agents {
            command: Some(AgentsCommand::Mode { mode, default }),
            ..
        } => run::agent_mode(&mode, default),
        Command::Agents {
            command: Some(AgentsCommand::Accept),
            ..
        } => run::rules_accept(),
        Command::Vaults {
            command: VaultsCommand::Sensitive { vault, state },
        } => run::vault_sensitive(&vault, state == "on"),
        Command::Agents {
            command: Some(AgentsCommand::Discard),
            ..
        } => run::rules_discard(),
        Command::Import { file, vault } => run::import(&file, vault),
        Command::Init { vault } => commands::init(&vault, json),
        Command::Unlock => commands::unlock(),
        Command::Lock => commands::lock(),
        Command::Status => commands::status(json),
        Command::Ls { filter } => commands::ls(filter.as_deref(), json),
        Command::Get { path, reveal } => commands::get(&path, reveal, json),
        Command::Set {
            path,
            fields,
            item_type,
            env,
            field,
            stdin,
            from_file,
            no_value,
        } => commands::set(
            &path,
            item_type,
            env,
            field,
            &fields,
            stdin,
            from_file.as_deref(),
            no_value,
        ),
        Command::Gen {
            path,
            recipe,
            item_type,
        } => commands::generate(&path, &recipe, item_type),
        Command::Rotate { path } => commands::rotate(&path),
        Command::History { path } => commands::history(&path, json),
        Command::Restore {
            path,
            version,
            backup,
        } => commands::restore(path.as_deref(), version, backup.as_deref()),
        Command::Backups { vault } => commands::backups(vault.as_deref()),
        Command::Log { since, target } => log::log(since.as_deref(), target.as_deref(), json),
        Command::Rm { path, yes } => commands::rm(&path, yes),
        Command::Purge { path, yes } => commands::purge(&path, yes),
    };
    match r {
        Ok(()) => ExitCode::from(exit::OK),
        Err(f) => {
            f.print(json);
            ExitCode::from(f.code)
        }
    }
}
