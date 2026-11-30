//! Command-line entry point. There is no UI and no environment-selected pipe.

use std::io::{self, Write};
use std::process::ExitCode;

use wsecret_agent::{default_pipe_path, AgentServer, ConsoleGuard, VERSION};

fn main() -> ExitCode {
    match parse_args().and_then(run) {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, message)) => {
            let _ignored = writeln!(io::stderr().lock(), "wsecret-agent: {message}");
            ExitCode::from(code)
        }
    }
}

fn parse_args() -> Result<Option<String>, (u8, String)> {
    let mut args = std::env::args().skip(1);
    let Some(first) = args.next() else {
        return Ok(None);
    };
    match first.as_str() {
        "-h" | "--help" => {
            println!(
                "wsecret-agent {VERSION}\n\
                 Usage: wsecret-agent [--pipe <\\\\.\\pipe\\NAME>]\n\
                 Serves Ed25519 SSH-agent requests on an owner-only Windows pipe."
            );
            std::process::exit(0);
        }
        "-V" | "--version" => {
            println!("wsecret-agent {VERSION}");
            std::process::exit(0);
        }
        "--pipe" => {
            let Some(path) = args.next() else {
                return Err((2, "--pipe requires a named-pipe path".to_string()));
            };
            if args.next().is_some() {
                return Err((2, "unexpected argument after --pipe value".to_string()));
            }
            Ok(Some(path))
        }
        _ => Err((2, format!("unknown argument {first:?}; use --help"))),
    }
}

fn run(path: Option<String>) -> Result<(), (u8, String)> {
    let path = match path {
        Some(path) => path,
        None => default_pipe_path().map_err(|error| (1, error.to_string()))?,
    };
    let server = AgentServer::bind(&path).map_err(|error| (1, error.to_string()))?;
    let shutdown = server.shutdown_handle();
    let _console = ConsoleGuard::install(&shutdown).map_err(|error| {
        (
            1,
            format!("installing the console shutdown handler: {error}"),
        )
    })?;
    {
        let mut stdout = io::stdout().lock();
        writeln!(stdout, "wsecret-agent listening on {path}")
            .and_then(|()| stdout.flush())
            .map_err(|error| (1, format!("announcing the agent endpoint: {error}")))?;
    }
    server.run().map_err(|error| (1, error.to_string()))
}
