#![cfg(all(windows, feature = "ssh-seed"))]

//! Explicit maintainer interoperability tests against the disposable WSL
//! OpenSSH/OpenSSL installation. These tests never provision that installation
//! and are ignored during ordinary test runs.

use std::cell::RefCell;
use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Once};
use std::thread::sleep;
use std::time::{Duration, Instant};

use base64ct::{Base64, Encoding as _};
use sha2_011::{Digest as _, Sha512};
use wsecret_core::SecretBytes;
use wsecret_core::ssh_seed::{Algorithm, SeedIdentity};
use wsecret_core::windows::seed_agent::SeedAgent;

const DISTRO: &str = "FedoraLinux-44";
const ROOT: &str = "/home/mfuntowicz/.cache/wsecret-ssh-seed-interop";
const SSHD: &str = "/home/mfuntowicz/.cache/wsecret-ssh-seed-interop/root/usr/bin/sshd";
const SSHD_CONFIG: &str = "/home/mfuntowicz/.cache/wsecret-ssh-seed-interop/sshd_config";
const OPENSSL: &str =
    "/home/mfuntowicz/.cache/wsecret-ssh-seed-interop/openssl-root/usr/bin/openssl";
const KNOWN_HOSTS: &str = "/home/mfuntowicz/.cache/wsecret-ssh-seed-interop/known_hosts";
const ENV_PORT: &str = "WSECRET_CORE_TEST_OPENSSH_RELAY_PORT";
const ENV_PEER: &str = "WSECRET_CORE_TEST_OPENSSH_RELAY_PEER";
const NAMES: &[&[u8]] = &[b"openssh", b"interop"];
const LABEL87: &str = "COMPSIG-MLDSA87-ECDSA-P384-SHA512";
const DATA87: &[u8] = b"synthetic SSH session challenge for independent OpenSSL verification";
const MAX_FRAME: usize = 256 * 1024;

thread_local! {
    static REGISTRATION: RefCell<Option<wsecret_core::windows::security::RegisteredThread>> =
        const { RefCell::new(None) };
}

fn init() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        libhydrogen_sys::init();
        wsecret_core::windows::security::init_process_protection().expect("process protection");
    });
    REGISTRATION.with(|registration| {
        if registration.borrow().is_none() {
            *registration.borrow_mut() = Some(
                wsecret_core::windows::security::register_hardened_thread()
                    .expect("register test thread"),
            );
        }
    });
}

struct Output {
    status: ExitStatus,
    stdout: String,
    stderr: String,
}

impl Output {
    fn combined(&self) -> String {
        format!("{}{}", self.stdout, self.stderr)
    }

    fn description(&self) -> String {
        format!(
            "exit={:?}\nstdout:\n{}\nstderr:\n{}",
            self.status.code(),
            self.stdout,
            self.stderr
        )
    }
}

struct TempOutput {
    stdout: std::path::PathBuf,
    stderr: std::path::PathBuf,
}

impl TempOutput {
    fn new() -> io::Result<(Self, File, File)> {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "wsecret-ssh-seed-openssh-{}-{sequence}",
            std::process::id()
        ));
        let stdout = base.with_extension("stdout");
        let stderr = base.with_extension("stderr");
        let out = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&stdout)?;
        let err = match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&stderr)
        {
            Ok(file) => file,
            Err(error) => {
                let _ = std::fs::remove_file(&stdout);
                return Err(error);
            }
        };
        Ok((Self { stdout, stderr }, out, err))
    }

    fn finish(self) -> Result<(Vec<u8>, Vec<u8>), String> {
        let stdout = std::fs::read(&self.stdout)
            .map_err(|error| format!("read {}: {error}", self.stdout.display()))?;
        let stderr = std::fs::read(&self.stderr)
            .map_err(|error| format!("read {}: {error}", self.stderr.display()))?;
        Ok((stdout, stderr))
    }
}

impl Drop for TempOutput {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.stdout);
        let _ = std::fs::remove_file(&self.stderr);
    }
}

fn run_command(mut command: Command, timeout: Duration) -> Result<Output, String> {
    let description = format!("{command:?}");
    let (capture, stdout, stderr) = TempOutput::new()
        .map_err(|error| format!("create output capture for {description}: {error}"))?;
    let spawned = command
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr))
        .spawn();
    drop(command);
    let mut child = spawned.map_err(|error| format!("spawn {description}: {error}"))?;
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("wait for {description}: {error}"));
            }
        }
        if start.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("{description} exceeded {timeout:?}"));
        }
        sleep(Duration::from_millis(20));
    };
    let (stdout, stderr) = capture.finish()?;
    Ok(Output {
        status,
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
    })
}

fn wsl_command(script: &str) -> Command {
    let mut command = Command::new("wsl.exe");
    command.args(["-d", DISTRO, "--", "bash", "-lc", script]);
    command
}

fn run_wsl(script: &str, timeout: Duration) -> Result<Output, String> {
    run_command(wsl_command(script), timeout)
}

fn run_wsl_registered(script: &str, timeout: Duration) -> Result<Output, String> {
    let output = run_wsl(script, timeout)?;
    wsecret_core::windows::security::register_discovered_threads_for_session()
        .map_err(|error| format!("register native WSL command threads: {error}"))?;
    Ok(output)
}

fn check_wsl(output: Output, script: &str) -> Result<Output, String> {
    if output.status.success() {
        Ok(output)
    } else {
        Err(format!(
            "WSL command failed: {script}\n{}",
            output.description()
        ))
    }
}

fn wsl_ok(script: &str) -> Result<Output, String> {
    check_wsl(run_wsl(script, Duration::from_secs(40))?, script)
}

fn wsl_ok_registered(script: &str) -> Result<Output, String> {
    check_wsl(run_wsl_registered(script, Duration::from_secs(40))?, script)
}

fn path(tag: &str, suffix: &str) -> String {
    format!("{ROOT}/{tag}.{suffix}")
}

fn write_wsl_file(name: &str, bytes: &[u8]) -> Result<(), String> {
    let encoded = Base64::encode_string(bytes);
    wsl_ok(&format!(
        "set -e; umask 077; printf '%s' '{encoded}' | /usr/bin/base64 -d > '{name}'; chmod 600 '{name}'"
    ))?;
    Ok(())
}

fn write_wsl_file_registered(name: &str, bytes: &[u8]) -> Result<(), String> {
    let encoded = Base64::encode_string(bytes);
    wsl_ok_registered(&format!(
        "set -e; umask 077; printf '%s' '{encoded}' | /usr/bin/base64 -d > '{name}'; chmod 600 '{name}'"
    ))?;
    Ok(())
}

fn read_wsl_file_registered(name: &str) -> Result<String, String> {
    let output = wsl_ok_registered(&format!("/usr/bin/cat -- '{name}'"))?;
    Ok(output.stdout)
}

fn cleanup_wsl(tag: &str) -> Result<(), String> {
    let relay_pid = path(tag, "relay.pid");
    let server_pid = path(tag, "server.pid");
    let script = format!(
        "for pidfile in '{relay_pid}' '{server_pid}'; do \
           if test -r \"$pidfile\"; then \
             pid=$(/usr/bin/cat -- \"$pidfile\"); \
             case \"$pid\" in (*[!0-9]*|'') ;; (*) \
               pgid=$(ps -o pgid= -p \"$pid\" | tr -d ' '); \
               if test \"$pgid\" = \"$pid\"; then kill -TERM -- \"-$pid\" 2>/dev/null || true; \
               else kill -TERM \"$pid\" 2>/dev/null || true; fi ;; esac; \
           fi; \
         done; \
         pkill -TERM -f '^/usr/bin/ncat .*{ROOT}/{tag}\\.' 2>/dev/null || true; \
         pkill -TERM -f '^sshd: .*{ROOT}/{tag}\\.' 2>/dev/null || true; \
         sleep 0.2; \
         for pidfile in '{relay_pid}' '{server_pid}'; do \
           if test -r \"$pidfile\"; then \
             pid=$(/usr/bin/cat -- \"$pidfile\"); \
             case \"$pid\" in (*[!0-9]*|'') ;; (*) kill -KILL \"$pid\" 2>/dev/null || true ;; esac; \
           fi; \
         done; \
         pkill -KILL -f '^/usr/bin/ncat .*{ROOT}/{tag}\\.' 2>/dev/null || true; \
         pkill -KILL -f '^sshd: .*{ROOT}/{tag}\\.' 2>/dev/null || true; \
         rm -f -- '{ROOT}/{tag}.'*"
    );
    run_wsl(&script, Duration::from_secs(15)).and_then(|output| {
        if output.status.success() {
            Ok(())
        } else {
            Err(format!(
                "WSL cleanup failed for {tag}: {}",
                output.description()
            ))
        }
    })
}

struct WslCleanup {
    tag: &'static str,
}

impl WslCleanup {
    fn new(tag: &'static str) -> Result<Self, String> {
        cleanup_wsl(tag)?;
        Ok(Self { tag })
    }
}

impl Drop for WslCleanup {
    fn drop(&mut self) {
        if let Err(error) = cleanup_wsl(self.tag) {
            eprintln!("{error}");
        }
    }
}

fn require_prerequisites(hybrid87_only: bool) -> Result<String, String> {
    wsl_ok(&format!(
        "set -e; test -x '{OPENSSL}'; test -x /usr/bin/ncat; test -x /usr/bin/pkill; \
         test -x /usr/bin/nohup; test -x /usr/bin/timeout; test -x /usr/bin/base64"
    ))?;
    let openssl = wsl_ok(&format!("'{OPENSSL}' version"))?;
    if !openssl.stdout.contains("OpenSSL 4.0.3") {
        return Err(format!(
            "expected OpenSSL 4.0.3, got {}",
            openssl.description()
        ));
    }
    if hybrid87_only {
        return Ok(format!("OpenSSL: {}", openssl.stdout.trim()));
    }
    wsl_ok(&format!(
        "set -e; test -x '{SSHD}'; test -r '{SSHD_CONFIG}'; test -r '{KNOWN_HOSTS}'; \
         test -x /usr/bin/ssh; test -x /usr/bin/ssh-add"
    ))?;
    let client = wsl_ok("/usr/bin/ssh -V 2>&1")?;
    let server = wsl_ok(&format!("'{SSHD}' -V 2>&1"))?;
    if !client.combined().contains("OpenSSH_10.6p1")
        || !server.combined().contains("OpenSSH_10.6p1")
    {
        return Err(format!(
            "expected OpenSSH 10.6p1 client and server\nclient: {}\nserver: {}",
            client.description(),
            server.description()
        ));
    }
    Ok(format!(
        "client: {}; server: {}; OpenSSL: {}",
        client.combined().trim(),
        server.combined().trim(),
        openssl.stdout.trim()
    ))
}

fn wsl_network() -> Result<(String, String), String> {
    let route = wsl_ok("/usr/sbin/ip -4 route show default")?;
    let host = route
        .stdout
        .split_whitespace()
        .nth(2)
        .ok_or_else(|| format!("cannot parse WSL default route: {}", route.stdout))?
        .to_owned();
    let addresses = wsl_ok("/usr/sbin/ip -4 -o addr show dev eth0")?;
    let tokens: Vec<&str> = addresses.stdout.split_whitespace().collect();
    let peer = tokens
        .windows(2)
        .find_map(|pair| (pair[0] == "inet").then_some(pair[1]))
        .ok_or_else(|| format!("cannot parse WSL eth0 address: {}", addresses.stdout))?
        .split('/')
        .next()
        .expect("nonempty inet token")
        .to_owned();
    Ok((host, peer))
}

fn start_server(tag: &str, accepted_algorithm: &str) -> Result<(), String> {
    let authorized = path(tag, "authorized_keys");
    let pid = path(tag, "server.pid");
    let sshd_pid = path(tag, "sshd.pid");
    let log = path(tag, "server.log");
    let stderr = path(tag, "server.stderr");
    wsl_ok_registered(&format!(
        "set -e; rm -f -- '{pid}' '{sshd_pid}' '{log}' '{stderr}'; \
         /usr/bin/nohup '{SSHD}' -D -f '{SSHD_CONFIG}' \
           -o PidFile='{sshd_pid}' -o AuthorizedKeysFile='{authorized}' \
           -o PubkeyAcceptedAlgorithms='{accepted_algorithm}' -o LogLevel=DEBUG3 \
           -E '{log}' >'{stderr}' 2>&1 & \
         launcher=$!; printf '%s\\n' \"$launcher\" > '{pid}'; \
         for unused in {{1..100}}; do \
           if /usr/bin/ncat -z -w 1 127.0.0.1 22222 >/dev/null 2>&1; then exit 0; fi; \
           sleep 0.1; \
         done; \
         echo 'extracted sshd did not listen on 127.0.0.1:22222' >&2; \
         /usr/bin/cat -- '{stderr}' '{log}' >&2; exit 1"
    ))?;
    Ok(())
}

fn start_wsl_relay(tag: &str, host: &str, port: u16) -> Result<(), String> {
    let socket = path(tag, "agent.sock");
    let pid = path(tag, "relay.pid");
    let log = path(tag, "relay.log");
    wsl_ok_registered(&format!(
        "set -e; rm -f -- '{socket}' '{pid}' '{log}'; \
         /usr/bin/nohup /usr/bin/ncat -U -l -k '{socket}' \
           -c \"/usr/bin/ncat -4 -n --idle-timeout 20s {host} {port}\" \
           >'{log}' 2>&1 & \
         launcher=$!; printf '%s\\n' \"$launcher\" > '{pid}'; \
         for unused in {{1..100}}; do \
           if test -S '{socket}'; then exit 0; fi; \
           sleep 0.1; \
         done; \
         echo 'ncat did not create the test Unix socket' >&2; \
         /usr/bin/cat -- '{log}' >&2; exit 1"
    ))?;
    Ok(())
}

fn reserve_relay_port() -> Result<u16, String> {
    let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0))
        .map_err(|error| format!("reserve test relay port: {error}"))?;
    Ok(listener
        .local_addr()
        .map_err(|error| format!("read test relay port: {error}"))?
        .port())
}

fn wait_for_windows_relay(port: u16) -> Result<(), String> {
    let address = (Ipv4Addr::LOCALHOST, port);
    for _ in 0..100 {
        match TcpStream::connect_timeout(&address.into(), Duration::from_millis(100)) {
            Ok(stream) => {
                drop(stream);
                return Ok(());
            }
            Err(_) => sleep(Duration::from_millis(20)),
        }
    }
    Err(format!(
        "authorized Windows relay did not listen on port {port}"
    ))
}

fn stop_windows_relay(port: u16) -> Result<(), String> {
    let mut stream =
        TcpStream::connect_timeout(&(Ipv4Addr::LOCALHOST, port).into(), Duration::from_secs(2))
            .map_err(|error| format!("connect to relay control: {error}"))?;
    stream
        .write_all(&0u32.to_be_bytes())
        .map_err(|error| format!("write relay control: {error}"))
}

fn public_line(algorithm: Algorithm, public_blob: &[u8]) -> Vec<u8> {
    format!(
        "{} {} synthetic-{}\n",
        algorithm.ssh_name(),
        Base64::encode_string(public_blob),
        algorithm.selector()
    )
    .into_bytes()
}

struct Evidence {
    add: Output,
    login: Output,
}

fn selected_evidence(log: &str) -> String {
    log.lines()
        .filter(|line| {
            line.contains("sign_and_send_pubkey")
                || line.contains("signing using")
                || line.contains("Server accepts key")
                || line.contains("Accepted publickey")
                || (line.contains("userauth_pubkey:")
                    && (line.contains("pkalg") || line.contains("signature for")))
                || line.contains("Authenticated to")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn openssh_roundtrip(algorithm: Algorithm, tag: &'static str, seed_byte: u8) -> Result<(), String> {
    init();
    let versions = require_prerequisites(false)?;
    println!("{versions}");
    let _cleanup = WslCleanup::new(tag)?;
    let (host, peer) = wsl_network()?;
    println!("WSL relay route: host={host}, peer={peer}");

    let mut seed =
        SecretBytes::from_slice(&[seed_byte; 32]).map_err(|error| format!("seed: {error}"))?;
    let identity = SeedIdentity::activate(&seed, algorithm, NAMES)
        .map_err(|error| format!("activate {algorithm}: {error}"))?;
    seed.clear();
    let line = public_line(algorithm, identity.public_blob());
    write_wsl_file_registered(&path(tag, "pub"), &line)?;
    write_wsl_file_registered(&path(tag, "authorized_keys"), &line)?;

    let signature_algorithm = match algorithm {
        Algorithm::Rsa4096 => "rsa-sha2-512",
        _ => algorithm.ssh_name(),
    };
    start_server(tag, signature_algorithm)?;
    let port = reserve_relay_port()?;
    unsafe {
        std::env::set_var(ENV_PORT, port.to_string());
        std::env::set_var(ENV_PEER, &peer);
    }
    let executable = std::env::current_exe().map_err(|error| format!("current exe: {error}"))?;
    let argv = [
        executable.as_os_str(),
        OsStr::new("--exact"),
        OsStr::new("openssh_agent_relay_child"),
        OsStr::new("--ignored"),
        OsStr::new("--nocapture"),
        OsStr::new("--test-threads=1"),
    ];
    let launched = SeedAgent::launch(executable.as_os_str(), &argv, Arc::new(identity));
    unsafe {
        std::env::remove_var(ENV_PORT);
        std::env::remove_var(ENV_PEER);
    }
    let agent = launched.map_err(|error| format!("launch authorized relay: {error}"))?;
    wait_for_windows_relay(port)?;

    let operation = (|| -> Result<Evidence, String> {
        start_wsl_relay(tag, &host, port)?;
        let socket = path(tag, "agent.sock");
        let public = path(tag, "pub");
        let add = run_wsl_registered(
            &format!(
                "SSH_AUTH_SOCK='{socket}' /usr/bin/timeout --signal=TERM --kill-after=2s 20s \
                 /usr/bin/ssh-add -T '{public}'"
            ),
            Duration::from_secs(30),
        )?;
        let login = run_wsl_registered(
            &format!(
                "SSH_AUTH_SOCK='{socket}' /usr/bin/timeout --signal=TERM --kill-after=2s 25s \
                 /usr/bin/ssh -F /dev/null -vvv -p 22222 \
                 -i '{public}' -o IdentitiesOnly=yes -o BatchMode=yes \
                 -o PubkeyAuthentication=yes -o PreferredAuthentications=publickey \
                 -o HostkeyAlgorithms=ssh-ed25519 \
                 -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no \
                 -o ChallengeResponseAuthentication=no -o NumberOfPasswordPrompts=0 \
                 -o StrictHostKeyChecking=yes -o UserKnownHostsFile='{KNOWN_HOSTS}' \
                 -o GlobalKnownHostsFile=/dev/null -o ConnectionAttempts=1 -o ConnectTimeout=10 \
                 -o ServerAliveInterval=5 -o ServerAliveCountMax=1 \
                 mfuntowicz@127.0.0.1 /bin/true"
            ),
            Duration::from_secs(35),
        )?;
        Ok(Evidence { add, login })
    })();

    let server_log = read_wsl_file_registered(&path(tag, "server.log"))
        .unwrap_or_else(|error| format!("server log unavailable: {error}"));
    let relay_log = read_wsl_file_registered(&path(tag, "relay.log"))
        .unwrap_or_else(|error| format!("relay log unavailable: {error}"));
    let stop = stop_windows_relay(port);
    if operation.is_err() || stop.is_err() {
        agent.terminate();
    }
    let agent_status = agent
        .wait()
        .map_err(|error| format!("wait for relay child: {error}"))?;

    match operation {
        Ok(evidence) => {
            println!("ssh-add -T:\n{}", evidence.add.description());
            println!(
                "client evidence:\n{}",
                selected_evidence(&evidence.login.stderr)
            );
            println!("server evidence:\n{}", selected_evidence(&server_log));
            let mut failures = Vec::new();
            if !evidence.add.status.success() {
                failures.push(format!("ssh-add -T failed: {}", evidence.add.description()));
            }
            if !evidence.login.status.success() {
                failures.push(format!(
                    "loopback login failed: {}",
                    evidence.login.description()
                ));
            }
            if !evidence.login.stderr.contains(&format!(
                "sign_and_send_pubkey: signing using {signature_algorithm}"
            )) {
                failures.push(format!(
                    "client log lacks exact signature algorithm {signature_algorithm}"
                ));
            }
            if !server_log.contains("Accepted publickey") {
                failures.push("server log lacks Accepted publickey".to_owned());
            }
            if !server_log.lines().any(|line| {
                line.contains("userauth_pubkey: authenticated 1 pkalg")
                    && line.contains(signature_algorithm)
            }) {
                failures.push(format!(
                    "server userauth log lacks exact signature algorithm {signature_algorithm}"
                ));
            }
            if agent_status != 0 {
                failures.push(format!("relay helper exited {agent_status}"));
            }
            if let Err(error) = stop {
                failures.push(error);
            }
            if !relay_log.is_empty() {
                println!("ncat relay log:\n{relay_log}");
            }
            if failures.is_empty() {
                println!(
                    "PASS {tag}: ssh-add -T and publickey-only loopback login used {signature_algorithm}"
                );
                Ok(())
            } else {
                Err(format!(
                    "{}\nserver log:\n{}\nrelay log:\n{}",
                    failures.join("\n"),
                    server_log,
                    relay_log
                ))
            }
        }
        Err(error) => Err(format!(
            "{error}\nrelay stop: {stop:?}; relay child exit={agent_status}\nserver log:\n{server_log}\nrelay log:\n{relay_log}"
        )),
    }
}

#[test]
#[ignore = "explicit maintainer test: requires the disposable WSL OpenSSH 10.6 environment"]
fn openssh_p384_agent_login() {
    openssh_roundtrip(Algorithm::P384, "openssh-p384", 0x51).unwrap();
}

#[test]
#[ignore = "explicit maintainer test: requires the disposable WSL OpenSSH 10.6 environment"]
fn openssh_rsa4096_agent_login() {
    openssh_roundtrip(Algorithm::Rsa4096, "openssh-rsa4096", 0x52).unwrap();
}

#[test]
#[ignore = "explicit maintainer test: requires the disposable WSL OpenSSH 10.6 environment"]
fn openssh_hybrid44_agent_login() {
    openssh_roundtrip(Algorithm::Mldsa44Ed25519, "openssh-hybrid44", 0x53).unwrap();
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], String> {
        let end = self
            .offset
            .checked_add(length)
            .ok_or_else(|| "SSH field length overflow".to_owned())?;
        let value = self
            .bytes
            .get(self.offset..end)
            .ok_or_else(|| "truncated SSH field".to_owned())?;
        self.offset = end;
        Ok(value)
    }

    fn string(&mut self) -> Result<&'a [u8], String> {
        let length = u32::from_be_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| "short SSH uint32".to_owned())?,
        ) as usize;
        self.take(length)
    }

    fn finish(self) -> Result<(), String> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err("trailing SSH composite bytes".to_owned())
        }
    }
}

fn check_mpint(value: &[u8]) -> Result<(), String> {
    if value.is_empty() || value.len() > 49 {
        return Err(format!("invalid P-384 mpint length {}", value.len()));
    }
    if value.len() > 1 && value[0] == 0 && value[1] & 0x80 == 0 {
        return Err("non-minimal P-384 mpint".to_owned());
    }
    if value[0] & 0x80 != 0 {
        return Err("negative P-384 mpint".to_owned());
    }
    Ok(())
}

fn der(out: &mut Vec<u8>, tag: u8, value: &[u8]) {
    out.push(tag);
    if value.len() < 128 {
        out.push(value.len() as u8);
    } else {
        assert!(value.len() <= u16::MAX as usize);
        out.extend_from_slice(&[0x82, (value.len() >> 8) as u8, value.len() as u8]);
    }
    out.extend_from_slice(value);
}

fn mldsa87_spki(raw_public: &[u8]) -> Result<Vec<u8>, String> {
    if raw_public.len() != 2_592 {
        return Err(format!("ML-DSA-87 public length {}", raw_public.len()));
    }
    // id-ml-dsa-87 = 2.16.840.1.101.3.4.3.19; parameters are absent.
    let algorithm = [
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13,
    ];
    let mut algorithm_sequence = Vec::new();
    der(&mut algorithm_sequence, 0x30, &algorithm);
    let mut bit_string = Vec::with_capacity(1 + raw_public.len());
    bit_string.push(0); // unused bits
    bit_string.extend_from_slice(raw_public);
    let mut body = algorithm_sequence;
    der(&mut body, 0x03, &bit_string);
    let mut spki = Vec::new();
    der(&mut spki, 0x30, &body);
    Ok(spki)
}

fn openssl_verify(
    key: &str,
    message: &str,
    signature: &str,
    context: Option<&str>,
) -> Result<Output, String> {
    let context_option = context.map_or_else(String::new, |label| {
        format!(" -pkeyopt 'context-string:{label}'")
    });
    run_wsl(
        &format!(
            "'{OPENSSL}' pkeyutl -verify -pubin -inkey '{key}' -keyform DER \
             -rawin -in '{message}' -sigfile '{signature}'{context_option}"
        ),
        Duration::from_secs(30),
    )
}

#[test]
#[ignore = "explicit maintainer test: requires the disposable WSL OpenSSL 4.0.3 environment"]
fn openssl_hybrid87_independent_verification() {
    run_hybrid87_openssl().unwrap();
}

fn run_hybrid87_openssl() -> Result<(), String> {
    init();
    println!("{}", require_prerequisites(true)?);
    let _cleanup = WslCleanup::new("openssl-hybrid87")?;
    let mut seed =
        SecretBytes::from_slice(&[0x54; 32]).map_err(|error| format!("seed: {error}"))?;
    let identity = SeedIdentity::activate(&seed, Algorithm::Mldsa87P384, NAMES)
        .map_err(|error| format!("activate hybrid87: {error}"))?;
    seed.clear();
    let signature = identity
        .sign(DATA87, 0)
        .map_err(|error| format!("sign hybrid87 challenge: {error}"))?;
    identity.revoke();

    let mut public = Reader::new(identity.public_blob());
    if public.string()? != Algorithm::Mldsa87P384.ssh_name().as_bytes() {
        return Err("wrong hybrid87 public key type".to_owned());
    }
    let public_parts = public.string()?;
    public.finish()?;
    if public_parts.len() < 2_592 {
        return Err("short hybrid87 public parts".to_owned());
    }
    let raw_ml_public = &public_parts[..2_592];
    let mut p384_public = Reader::new(&public_parts[2_592..]);
    let point = p384_public.string()?;
    p384_public.finish()?;
    if point.len() != 97 || point[0] != 4 {
        return Err("invalid hybrid87 P-384 public point".to_owned());
    }

    let mut signature_reader = Reader::new(&signature);
    if signature_reader.string()? != Algorithm::Mldsa87P384.ssh_name().as_bytes() {
        return Err("wrong hybrid87 signature type".to_owned());
    }
    let body = signature_reader.string()?;
    signature_reader.finish()?;
    if body.len() < 4_627 {
        return Err("short hybrid87 signature body".to_owned());
    }
    let raw_ml_signature = &body[..4_627];
    let mut p384_signature = Reader::new(&body[4_627..]);
    check_mpint(p384_signature.string()?)?;
    check_mpint(p384_signature.string()?)?;
    p384_signature.finish()?;

    let mut message = b"CompositeAlgorithmSignatures2025".to_vec();
    message.extend_from_slice(LABEL87.as_bytes());
    message.push(0);
    message.extend_from_slice(&Sha512::digest(DATA87));
    let mut changed_message = message.clone();
    let last = changed_message
        .last_mut()
        .expect("composite message is nonempty");
    *last ^= 1;
    let spki = mldsa87_spki(raw_ml_public)?;

    let key = path("openssl-hybrid87", "spki.der");
    let message_file = path("openssl-hybrid87", "mprime");
    let changed_file = path("openssl-hybrid87", "mprime.changed");
    let signature_file = path("openssl-hybrid87", "mldsa87.sig");
    write_wsl_file(&key, &spki)?;
    write_wsl_file(&message_file, &message)?;
    write_wsl_file(&changed_file, &changed_message)?;
    write_wsl_file(&signature_file, raw_ml_signature)?;

    let valid = openssl_verify(&key, &message_file, &signature_file, Some(LABEL87))?;
    let empty = openssl_verify(&key, &message_file, &signature_file, None)?;
    let wrong = openssl_verify(
        &key,
        &message_file,
        &signature_file,
        Some("COMPSIG-MLDSA87-ECDSA-P384-SHA512X"),
    )?;
    let changed = openssl_verify(&key, &changed_file, &signature_file, Some(LABEL87))?;
    println!("exact context: {}", valid.description());
    println!("empty context: {}", empty.description());
    println!("wrong context: {}", wrong.description());
    println!("changed message: {}", changed.description());
    if !valid.status.success() {
        return Err(format!(
            "OpenSSL rejected the valid ML-DSA-87 component: {}",
            valid.description()
        ));
    }
    for (name, output) in [
        ("empty context", &empty),
        ("wrong context", &wrong),
        ("changed message", &changed),
    ] {
        if output.status.success() {
            return Err(format!("OpenSSL unexpectedly accepted {name}"));
        }
    }
    println!(
        "PASS hybrid87: OpenSSL 4.0.3 independently verified the ML-DSA-87 component of M′ with {LABEL87}; empty/wrong contexts and changed M′ failed. No OpenSSH hybrid87 support is claimed."
    );
    Ok(())
}

fn open_pipe(endpoint: &str) -> io::Result<File> {
    let mut last = None;
    for _ in 0..100 {
        match OpenOptions::new().read(true).write(true).open(endpoint) {
            Ok(file) => return Ok(file),
            Err(error) => {
                last = Some(error);
                sleep(Duration::from_millis(20));
            }
        }
    }
    Err(last.unwrap_or_else(|| io::Error::other("named pipe open failed")))
}

fn read_request_header(stream: &mut TcpStream) -> io::Result<Option<[u8; 4]>> {
    let mut header = [0u8; 4];
    loop {
        match stream.read(&mut header[..1]) {
            Ok(0) => return Ok(None),
            Ok(1) => break,
            Ok(_) => unreachable!(),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    stream.read_exact(&mut header[1..])?;
    Ok(Some(header))
}

fn read_frame_payload(stream: &mut TcpStream, header: [u8; 4]) -> io::Result<Vec<u8>> {
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 || length > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid agent frame length {length}"),
        ));
    }
    let mut payload = vec![0u8; length];
    stream.read_exact(&mut payload)?;
    Ok(payload)
}

fn relay_connection(mut stream: TcpStream, endpoint: &str, control: bool) -> io::Result<bool> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(15)))?;
    stream.set_write_timeout(Some(Duration::from_secs(15)))?;
    let Some(mut header) = read_request_header(&mut stream)? else {
        return Ok(false);
    };
    if u32::from_be_bytes(header) == 0 {
        if control {
            return Ok(true);
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "zero-length agent request",
        ));
    }
    let mut pipe = open_pipe(endpoint)?;
    for _ in 0..64 {
        let payload = read_frame_payload(&mut stream, header)?;
        pipe.write_all(&header)?;
        pipe.write_all(&payload)?;
        pipe.flush()?;

        let mut response_header = [0u8; 4];
        pipe.read_exact(&mut response_header)?;
        let response_length = u32::from_be_bytes(response_header) as usize;
        if response_length == 0 || response_length > MAX_FRAME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid agent response length {response_length}"),
            ));
        }
        let mut response = vec![0u8; response_length];
        pipe.read_exact(&mut response)?;
        stream.write_all(&response_header)?;
        stream.write_all(&response)?;
        stream.flush()?;

        let Some(next) = read_request_header(&mut stream)? else {
            return Ok(false);
        };
        if u32::from_be_bytes(next) == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "zero-length agent request",
            ));
        }
        header = next;
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "agent connection exceeded 64 requests",
    ))
}

fn run_relay_child() -> io::Result<()> {
    let port: u16 = std::env::var(ENV_PORT)
        .map_err(|_| io::Error::other("missing relay port"))?
        .parse()
        .map_err(|_| io::Error::other("invalid relay port"))?;
    let peer: IpAddr = std::env::var(ENV_PEER)
        .map_err(|_| io::Error::other("missing WSL peer address"))?
        .parse()
        .map_err(|_| io::Error::other("invalid WSL peer address"))?;
    let endpoint = std::env::var("SSH_AUTH_SOCK")
        .map_err(|_| io::Error::other("missing inherited SSH_AUTH_SOCK"))?;
    let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, port))?;
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut connections = 0usize;
    loop {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "test relay lifetime exceeded",
            ));
        }
        match listener.accept() {
            Ok((stream, address)) => {
                let control = address.ip().is_loopback();
                if !control && address.ip() != peer {
                    continue;
                }
                if !control {
                    connections += 1;
                    if connections > 8 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "test relay exceeded eight WSL connections",
                        ));
                    }
                }
                if relay_connection(stream, &endpoint, control)? {
                    return Ok(());
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                sleep(Duration::from_millis(20));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

#[test]
#[ignore = "launched only as an authorized descendant by the explicit OpenSSH tests"]
fn openssh_agent_relay_child() {
    if let Err(error) = run_relay_child() {
        panic!("authorized test relay failed: {error}");
    }
}
