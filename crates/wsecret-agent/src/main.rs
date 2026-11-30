//! Command-line entry point. There is no UI and no environment-selected pipe.

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use wsecret_agent::{
    default_pipe_path, probe_custody, AgentServer, ConsoleGuard, CustodyConfig, CustodyMode,
    VERSION,
};

fn main() -> ExitCode {
    match parse_args().and_then(run) {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, message)) => {
            let _ignored = writeln!(io::stderr().lock(), "wsecret-agent: {message}");
            ExitCode::from(code)
        }
    }
}

#[derive(Debug)]
struct Options {
    pipe: Option<String>,
    custody: CustodyConfig,
    status: bool,
    #[cfg(debug_assertions)]
    report_enclave_region: bool,
}

fn parse_args() -> Result<Options, (u8, String)> {
    let mut pipe = None;
    let mut mode = CustodyMode::Process;
    let mut image = None;
    let mut status = false;
    #[cfg(debug_assertions)]
    let mut report_enclave_region = false;
    let mut args = std::env::args().skip(1);
    while let Some(argument) = args.next() {
        match argument.as_str() {
            "-h" | "--help" => {
                println!(
                    "wsecret-agent {VERSION}\n\
                     Usage: wsecret-agent [--pipe <\\\\.\\pipe\\NAME>] [--custody process|auto|enclave] [--enclave-image <DLL>] [--status]\n\
                     process: L1 host memory (default); auto: try L2 with explicit L1 fallback; enclave: require L2 and fail closed.\n\
                     L2 is volatile VBS custody without Hello or persistence."
                );
                std::process::exit(0);
            }
            "-V" | "--version" => {
                println!("wsecret-agent {VERSION}");
                std::process::exit(0);
            }
            "--pipe" => {
                let value = args
                    .next()
                    .ok_or_else(|| (2, "--pipe requires a named-pipe path".to_string()))?;
                if pipe.replace(value).is_some() {
                    return Err((2, "--pipe may only be specified once".to_string()));
                }
            }
            "--custody" => {
                let value = args.next().ok_or_else(|| {
                    (2, "--custody requires process, auto or enclave".to_string())
                })?;
                mode = match value.as_str() {
                    "process" => CustodyMode::Process,
                    "auto" => CustodyMode::Auto,
                    "enclave" | "require-enclave" => CustodyMode::RequireEnclave,
                    _ => {
                        return Err((
                            2,
                            format!("unknown custody mode {value:?}; use process, auto or enclave"),
                        ));
                    }
                };
            }
            "--enclave-image" => {
                let value = args
                    .next()
                    .ok_or_else(|| (2, "--enclave-image requires a signed DLL path".to_string()))?;
                if image.replace(PathBuf::from(value)).is_some() {
                    return Err((2, "--enclave-image may only be specified once".to_string()));
                }
            }
            "--status" => status = true,
            #[cfg(debug_assertions)]
            "--report-enclave-region" => report_enclave_region = true,
            _ => return Err((2, format!("unknown argument {argument:?}; use --help"))),
        }
    }
    if status && pipe.is_some() {
        return Err((2, "--status does not accept --pipe".to_string()));
    }
    if image.is_some() && mode == CustodyMode::Process {
        return Err((
            2,
            "--enclave-image requires --custody auto or enclave".to_string(),
        ));
    }
    let mut custody = CustodyConfig::new(mode);
    if let Some(image) = image {
        custody = custody.with_enclave_image(image);
    }
    Ok(Options {
        pipe,
        custody,
        status,
        #[cfg(debug_assertions)]
        report_enclave_region,
    })
}

fn run(options: Options) -> Result<(), (u8, String)> {
    if options.status {
        let status = probe_custody(&options.custody).map_err(|error| (1, error.to_string()))?;
        println!(
            "custody={status}\nrequested={:?}\nfallback={}",
            status.requested, status.fallback
        );
        return Ok(());
    }
    let path = match options.pipe {
        Some(path) => path,
        None => default_pipe_path().map_err(|error| (1, error.to_string()))?,
    };
    let server = AgentServer::bind_with_custody(
        &path,
        wsecret_agent::ServerConfig::default(),
        options.custody,
    )
    .map_err(|error| (1, error.to_string()))?;
    let status = server.custody_status();
    #[cfg(debug_assertions)]
    let region = options
        .report_enclave_region
        .then(|| server.enclave_region())
        .flatten();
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
            .and_then(|()| writeln!(stdout, "wsecret-agent custody={status}"))
            .and_then(|()| {
                #[cfg(debug_assertions)]
                if let Some((base, size)) = region {
                    writeln!(stdout, "wsecret-agent enclave-region=0x{base:x}:0x{size:x}")?;
                }
                stdout.flush()
            })
            .map_err(|error| (1, format!("announcing the agent endpoint: {error}")))?;
    }
    server.run().map_err(|error| (1, error.to_string()))
}
