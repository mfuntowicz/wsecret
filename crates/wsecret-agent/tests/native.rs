//! Unique-endpoint native integration tests; never touches the real SSH agent.

#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use wsecret_agent::{RunningAgent, ServerConfig};
use wsecret_core::Zeroizing;
use wsecret_ssh::{proto, Agent, AgentTransport, Error, PipeTransport, SshKey};

static SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn unique_endpoint(label: &str) -> String {
    let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!(
        r"\\.\pipe\wsecret-agent-test-{label}-{}-{nonce}-{sequence}",
        std::process::id()
    )
}

fn start(path: &str) -> RunningAgent {
    RunningAgent::start_with_config(
        path,
        ServerConfig {
            request_timeout: Duration::from_secs(2),
            max_clients: 8,
        },
    )
    .unwrap()
}

fn connect(path: &str) -> Agent<PipeTransport> {
    Agent::connect(path)
        .unwrap()
        .with_timeout(Duration::from_secs(2))
}

fn verify_signature(key: &SshKey, challenge: &[u8], blob: &[u8]) {
    let (algorithm, signature) = proto::split_signature_blob(blob).unwrap();
    assert_eq!(algorithm, "ssh-ed25519");
    let public: [u8; 32] = key.public_key().unwrap().try_into().unwrap();
    let verifying = VerifyingKey::from_bytes(&public).unwrap();
    verifying
        .verify(
            challenge,
            &Signature::from_bytes(&signature.try_into().unwrap()),
        )
        .unwrap();
}

#[test]
fn wsecret_client_add_list_sign_remove_on_native_pipe() {
    let path = unique_endpoint("client");
    let running = start(&path);
    let key = SshKey::generate_ed25519("native-client-lifecycle").unwrap();
    let mut client = connect(&path);

    assert!(client.identities().unwrap().is_empty());
    client.add_identity(&key).unwrap();
    let identities = client.identities().unwrap();
    assert_eq!(identities.len(), 1);
    assert_eq!(identities[0].public_blob, key.public_blob);
    assert_eq!(identities[0].comment, key.comment);

    let challenge = b"wsecret native client signing challenge";
    let signature = client.sign(&key.public_blob, challenge, 0).unwrap();
    verify_signature(&key, challenge, &signature);

    client.remove_identity(&key.public_blob).unwrap();
    assert!(client.identities().unwrap().is_empty());
    assert!(matches!(
        client.remove_identity(&key.public_blob),
        Err(Error::AgentFailure)
    ));
    drop(client);
    running.stop().unwrap();
}

#[test]
fn malformed_requests_fail_without_poisoning_the_connection() {
    let path = unique_endpoint("malformed");
    let running = start(&path);
    let mut pipe = PipeTransport::connect(&path, Duration::from_secs(2)).unwrap();
    for malformed in [
        vec![],
        vec![proto::SSH_AGENTC_REQUEST_IDENTITIES, 0],
        vec![proto::SSH2_AGENTC_REMOVE_IDENTITY, 0, 0, 0, 0],
        vec![proto::SSH_AGENTC_SIGN_REQUEST, 0, 0, 0, 0],
        vec![0xff],
    ] {
        assert_eq!(
            pipe.exchange(&malformed, Duration::from_secs(2)).unwrap(),
            vec![proto::SSH_AGENT_FAILURE]
        );
    }
    let response = pipe
        .exchange(&proto::request_identities(), Duration::from_secs(2))
        .unwrap();
    assert_eq!(
        proto::decode_response(&response).unwrap(),
        proto::Response::Identities(vec![])
    );

    // A structurally valid add whose seed does not derive its advertised public
    // key must not create an identity. No private bytes appear in diagnostics.
    let key = SshKey::generate_ed25519("malformed-seed").unwrap();
    let mut private = Zeroizing::new(key.private_blob.clone());
    private[0] ^= 1;
    let add = proto::encode_add_identity(
        &key.ktype,
        key.public_key().unwrap(),
        &private,
        &key.comment,
        None,
    )
    .unwrap();
    let add = Zeroizing::new(add);
    assert_eq!(
        pipe.exchange(&add, Duration::from_secs(2)).unwrap(),
        vec![proto::SSH_AGENT_FAILURE]
    );
    drop(pipe);
    running.stop().unwrap();
}

#[test]
fn oversized_frame_is_refused_before_allocation_and_disconnected() {
    let path = unique_endpoint("oversize");
    let running = start(&path);
    let mut pipe = open_raw(&path);
    pipe.write_all(&((proto::MAX_FRAME_LEN as u32 + 1).to_be_bytes()))
        .unwrap();
    pipe.flush().unwrap();
    assert_eq!(
        proto::read_frame(&mut pipe).unwrap(),
        vec![proto::SSH_AGENT_FAILURE]
    );
    let mut trailing = [0u8; 1];
    assert!(matches!(
        pipe.read(&mut trailing),
        Ok(0) | Err(_) // Windows may report ERROR_BROKEN_PIPE instead of EOF.
    ));
    drop(pipe);
    running.stop().unwrap();
}

#[test]
fn partial_request_times_out_and_idle_client_does_not_block_shutdown() {
    let path = unique_endpoint("timeout");
    let running = RunningAgent::start_with_config(
        &path,
        ServerConfig {
            request_timeout: Duration::from_millis(100),
            max_clients: 2,
        },
    )
    .unwrap();
    let mut pipe = open_raw(&path);
    pipe.write_all(&[0, 0]).unwrap();
    pipe.flush().unwrap();

    let (sender, receiver) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let mut reader = pipe;
        let mut byte = [0u8; 1];
        let result = reader.read(&mut byte);
        let _ignored = sender.send(result);
    });
    let outcome = receiver
        .recv_timeout(Duration::from_secs(2))
        .expect("partial request did not hit the server deadline");
    assert!(matches!(outcome, Ok(0) | Err(_)));
    worker.join().unwrap();

    // A separate idle client must also be cancelled rather than holding shutdown.
    let idle = open_raw(&path);
    let started = Instant::now();
    running.stop().unwrap();
    assert!(started.elapsed() < Duration::from_secs(2));
    drop(idle);
}

fn open_raw(path: &str) -> File {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap()
}

struct PublicKeyFile(PathBuf);
impl Drop for PublicKeyFile {
    fn drop(&mut self) {
        let _ignored = std::fs::remove_file(&self.0);
    }
}

fn public_key_file(key: &SshKey) -> PublicKeyFile {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "wsecret-agent-public-{}-{nonce}.pub",
        std::process::id()
    ));
    std::fs::write(&path, format!("{}\n", key.public_openssh_line())).unwrap();
    PublicKeyFile(path)
}

fn run_stock(executable: &str, pipe: &str, args: &[&str], input: &[u8]) -> Result<Output, String> {
    let mut child = Command::new(executable)
        .args(args)
        // Forward slashes avoid ssh_config escaping and are accepted directly by
        // Win32 OpenSSH's AF_UNIX-to-named-pipe compatibility layer.
        .env("SSH_AUTH_SOCK", pipe.replace('\\', "/"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("spawning stock OpenSSH: {error}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(input)
            .map_err(|error| format!("writing stock OpenSSH stdin: {error}"))?;
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return child.wait_with_output().map_err(|error| error.to_string()),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(None) => {
                let _ignored = child.kill();
                let _ignored = child.wait();
                return Err("stock OpenSSH exceeded the five-second test deadline".to_string());
            }
            Err(error) => return Err(format!("waiting for stock OpenSSH: {error}")),
        }
    }
}

fn stock_success(output: &Output) {
    assert!(
        output.status.success(),
        "stock OpenSSH failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn stock_win32_openssh_add_list_sign_and_remove() {
    const SSH_ADD: &str = r"C:\Windows\System32\OpenSSH\ssh-add.exe";
    if !std::path::Path::new(SSH_ADD).is_file() {
        println!("SKIP: stock Win32 OpenSSH ssh-add.exe is not installed");
        return;
    }
    let path = unique_endpoint("stock");
    let running = start(&path);
    let key = SshKey::generate_ed25519("stock-win32-openssh-interop").unwrap();

    // Stock add reads the unencrypted throwaway key from stdin, so no private
    // key file is created. Only this child receives SSH_AUTH_SOCK.
    let pem = Zeroizing::new(key.to_openssh_private_key_pem().unwrap());
    let added = run_stock(SSH_ADD, &path, &["-"], pem.as_bytes()).unwrap();
    stock_success(&added);

    let listed = run_stock(SSH_ADD, &path, &["-l"], &[]).unwrap();
    stock_success(&listed);
    assert!(String::from_utf8_lossy(&listed.stdout).contains("stock-win32-openssh-interop"));

    // -T makes stock ssh-add ask the agent to sign a test challenge for this
    // public key. The temporary file contains public data only.
    let public = public_key_file(&key);
    let tested = run_stock(SSH_ADD, &path, &["-T", &public.0.to_string_lossy()], &[]).unwrap();
    stock_success(&tested);

    let removed = run_stock(SSH_ADD, &path, &["-d", &public.0.to_string_lossy()], &[]).unwrap();
    stock_success(&removed);
    let empty = run_stock(SSH_ADD, &path, &["-l"], &[]).unwrap();
    assert_eq!(empty.status.code(), Some(1));
    let empty_text = format!(
        "{}{}",
        String::from_utf8_lossy(&empty.stdout),
        String::from_utf8_lossy(&empty.stderr)
    );
    assert!(empty_text.contains("no identities"), "{empty_text}");

    running.stop().unwrap();
}
