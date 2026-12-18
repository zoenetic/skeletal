//! `skel-lsp`: the Skeletal language server (SPEC-005).
//!
//! Speaks LSP over stdin and stdout. It never handles a plaintext value:
//! vault files only hold sealed text, and anything typed into the editor
//! is never logged, forwarded or put in a crash report (E5).

mod analysis;
mod complete;
mod lines;
mod nav;
mod server;
mod service;
#[cfg(test)]
mod tests;

use std::process::ExitCode;

/// A logger that drops everything. `lsp-server` logs every message it
/// sends and receives at debug level, document text included; installing
/// this first means no other logger can ever be set in this process.
struct Silent;

impl log::Log for Silent {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
        false
    }
    fn log(&self, _: &log::Record<'_>) {}
    fn flush(&self) {}
}

static SILENT: Silent = Silent;

/// No logging, and panics report only where they happened: a panic
/// message can quote the text being worked on (string slicing does).
fn guard() {
    let _ = log::set_logger(&SILENT);
    log::set_max_level(log::LevelFilter::Off);
    std::panic::set_hook(Box::new(|info| {
        let at = info
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line()))
            .unwrap_or_default();
        #[allow(clippy::print_stderr)]
        {
            eprintln!("skel-lsp: internal error at {at}");
        }
    }));
}

fn main() -> ExitCode {
    guard();
    let mut args = std::env::args().skip(1);
    let mut offline = false;
    match args.next().as_deref() {
        None | Some("--stdio") => {}
        Some("--offline") => offline = true,
        Some("--version") => {
            #[allow(clippy::print_stdout)]
            {
                println!("skel-lsp {}", env!("CARGO_PKG_VERSION"));
            }
            return ExitCode::SUCCESS;
        }
        Some(_) => {
            #[allow(clippy::print_stderr)]
            {
                eprintln!("usage: skel-lsp [--stdio | --offline | --version]");
            }
            return ExitCode::from(2);
        }
    }
    let (conn, io) = lsp_server::Connection::stdio();
    let svc: Box<dyn service::Service> = if offline {
        Box::new(service::Offline)
    } else {
        Box::new(service::Skeletald::default())
    };
    let result = server::run(conn, svc);
    let _ = io.join();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            #[allow(clippy::print_stderr)]
            {
                // Protocol errors only: never document text.
                eprintln!("skel-lsp: {}", protocol_error(&*e));
            }
            ExitCode::FAILURE
        }
    }
}

/// A protocol error's kind, without any payload it might quote.
fn protocol_error(e: &(dyn std::error::Error + Send + Sync + 'static)) -> &'static str {
    if e.is::<lsp_server::ProtocolError>() {
        "the editor closed the connection or sent a bad message"
    } else if e.is::<serde_json::Error>() {
        "the editor sent bad initialize parameters"
    } else {
        "the connection failed"
    }
}
