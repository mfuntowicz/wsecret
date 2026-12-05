#![cfg(windows)]

use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::hash::{Hash, Hasher};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread::sleep;
use std::time::Duration;

use wsecret_core::windows::seed_agent::{SeedAgent, SeedAgentSigner};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn DebugBreak();
}

const PUBLIC: &[u8] = b"\0\0\0\x0bssh-ed25519\0\0\0\x20\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07\x07";

struct SyntheticSigner;

impl SeedAgentSigner for SyntheticSigner {
    fn public_blob(&self) -> &[u8] {
        PUBLIC
    }

    fn sign(&self, data: &[u8], flags: u32) -> io::Result<Vec<u8>> {
        let mut signature = Vec::new();
        put_string(&mut signature, b"ssh-ed25519");
        let mut body = [0u8; 64];
        body[..data.len().min(64)].copy_from_slice(&data[..data.len().min(64)]);
        body[63] ^= flags as u8;
        put_string(&mut signature, &body);
        Ok(signature)
    }
}

fn put_string(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&(value.len() as u32).to_be_bytes());
    out.extend_from_slice(value);
}

fn endpoint() -> String {
    std::env::var("SSH_AUTH_SOCK").expect("seed endpoint in child")
}

fn connect() -> File {
    let endpoint = endpoint();
    let mut last = None;
    for _ in 0..50 {
        match OpenOptions::new().read(true).write(true).open(&endpoint) {
            Ok(file) => return file,
            Err(error) => {
                last = Some(error);
                sleep(Duration::from_millis(20));
            }
        }
    }
    panic!("connect seed endpoint: {last:?}");
}

fn write_frame(file: &mut File, payload: &[u8]) -> io::Result<()> {
    file.write_all(&(payload.len() as u32).to_be_bytes())?;
    file.write_all(payload)?;
    file.flush()
}

fn read_frame(file: &mut File) -> io::Result<Vec<u8>> {
    let mut header = [0u8; 4];
    file.read_exact(&mut header)?;
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 || length > 256 * 1024 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad test frame"));
    }
    let mut payload = vec![0u8; length];
    file.read_exact(&mut payload)?;
    Ok(payload)
}

fn request(file: &mut File, payload: &[u8]) -> io::Result<Vec<u8>> {
    write_frame(file, payload)?;
    read_frame(file)
}

fn take_string<'a>(input: &'a [u8], pos: &mut usize) -> &'a [u8] {
    let length = u32::from_be_bytes(input[*pos..*pos + 4].try_into().unwrap()) as usize;
    *pos += 4;
    let value = &input[*pos..*pos + length];
    *pos += length;
    value
}

fn exercise_agent() {
    let mut file = connect();
    let listed = request(&mut file, &[11]).unwrap();
    assert_eq!(listed[0], 12);
    let mut pos = 1;
    assert_eq!(
        u32::from_be_bytes(listed[pos..pos + 4].try_into().unwrap()),
        1
    );
    pos += 4;
    assert_eq!(take_string(&listed, &mut pos), PUBLIC);
    assert_eq!(take_string(&listed, &mut pos), b"");
    assert_eq!(pos, listed.len());

    let mut sign = vec![13];
    put_string(&mut sign, PUBLIC);
    put_string(&mut sign, b"disposable challenge");
    sign.extend_from_slice(&0u32.to_be_bytes());
    let signed = request(&mut file, &sign).unwrap();
    assert_eq!(signed[0], 14);
    let mut pos = 1;
    let signature = take_string(&signed, &mut pos);
    let mut sig_pos = 0;
    assert_eq!(take_string(signature, &mut sig_pos), b"ssh-ed25519");
    assert_eq!(take_string(signature, &mut sig_pos).len(), 64);
    assert_eq!(sig_pos, signature.len());

    assert_eq!(request(&mut file, &[17]).unwrap(), vec![5]);
    let mut bad_key = vec![13];
    put_string(&mut bad_key, b"not the enrolled key");
    put_string(&mut bad_key, b"challenge");
    bad_key.extend_from_slice(&0u32.to_be_bytes());
    assert_eq!(request(&mut file, &bad_key).unwrap(), vec![5]);
    for flags in [1u32, 3, 5, 0x8000_0000] {
        let mut bad_flags = vec![13];
        put_string(&mut bad_flags, PUBLIC);
        put_string(&mut bad_flags, b"challenge");
        bad_flags.extend_from_slice(&flags.to_be_bytes());
        assert_eq!(request(&mut file, &bad_flags).unwrap(), vec![5]);
    }

    // Two coalesced requests are parsed as two independent frames.
    let mut coalesced = Vec::new();
    coalesced.extend_from_slice(&1u32.to_be_bytes());
    coalesced.push(11);
    coalesced.extend_from_slice(&1u32.to_be_bytes());
    coalesced.push(17);
    file.write_all(&coalesced).unwrap();
    assert_eq!(read_frame(&mut file).unwrap()[0], 12);
    assert_eq!(read_frame(&mut file).unwrap(), vec![5]);

    // Fragmented fields are accepted, while malformed/oversized frames close.
    let mut fragmented = vec![13];
    put_string(&mut fragmented, PUBLIC);
    put_string(&mut fragmented, b"fragmented");
    fragmented.extend_from_slice(&0u32.to_be_bytes());
    let mut frame = Vec::new();
    frame.extend_from_slice(&(fragmented.len() as u32).to_be_bytes());
    frame.extend_from_slice(&fragmented);
    for byte in frame {
        file.write_all(&[byte]).unwrap();
    }
    assert_eq!(read_frame(&mut file).unwrap()[0], 14);

    let mut malformed = connect();
    write_frame(&mut malformed, &[13, 0, 0, 0]).unwrap();
    assert!(read_frame(&mut malformed).is_err());
    let mut oversized = connect();
    oversized
        .write_all(&(256 * 1024u32 + 1).to_be_bytes())
        .unwrap();
    assert!(read_frame(&mut oversized).is_err());
}

fn launch_helper(filter: &str) -> SeedAgent {
    let executable = std::env::current_exe().unwrap();
    let argv = [
        executable.as_os_str(),
        OsStr::new("--exact"),
        OsStr::new(filter),
        OsStr::new("--ignored"),
        OsStr::new("--nocapture"),
    ];
    SeedAgent::launch(executable.as_os_str(), &argv, Arc::new(SyntheticSigner)).unwrap()
}

fn birth_marker() -> std::path::PathBuf {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    std::env::current_exe().unwrap().hash(&mut hasher);
    std::env::temp_dir().join(format!("wsecret-seed-agent-birth-{}", hasher.finish()))
}

#[test]
fn pre_resume_hook_gates_birth_and_failure_tears_down() {
    let marker = birth_marker();
    let _ = std::fs::remove_file(&marker);
    let executable = std::env::current_exe().unwrap();
    let argv = [
        executable.as_os_str(),
        OsStr::new("--exact"),
        OsStr::new("seed_agent_birth_marker_helper"),
        OsStr::new("--ignored"),
        OsStr::new("--nocapture"),
    ];
    let agent = SeedAgent::launch_with_hook(
        executable.as_os_str(),
        &argv,
        Arc::new(SyntheticSigner),
        |control| {
            assert!(control.endpoint().starts_with(r"\\.\pipe\wsecret-ssh-"));
            assert!(!control.is_revoked());
            assert!(!marker.exists(), "root ran before the hook returned");
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(agent.wait().unwrap(), 0);
    assert!(marker.exists());
    std::fs::remove_file(&marker).unwrap();

    let result = SeedAgent::launch_with_hook(
        executable.as_os_str(),
        &argv,
        Arc::new(SyntheticSigner),
        |_| Err(io::Error::other("injected pre-resume failure")),
    );
    assert!(result.is_err());
    assert!(!marker.exists(), "failed hook resumed the root");
}

#[test]
fn one_active_seed_agent_per_process_is_enforced() {
    let agent = launch_helper("seed_agent_exit_helper");
    let executable = std::env::current_exe().unwrap();
    let argv = [
        executable.as_os_str(),
        OsStr::new("--exact"),
        OsStr::new("seed_agent_exit_helper"),
        OsStr::new("--ignored"),
        OsStr::new("--nocapture"),
    ];
    assert!(SeedAgent::launch(executable.as_os_str(), &argv, Arc::new(SyntheticSigner)).is_err());
    assert_eq!(agent.wait().unwrap(), 0);
}

#[test]
fn immediate_child_and_grandchild_can_list_and_sign() {
    let agent = launch_helper("seed_agent_child_helper");
    assert_eq!(agent.wait().unwrap(), 0);
}

#[test]
fn unrelated_same_logon_process_is_denied_with_known_name() {
    let agent = launch_helper("seed_agent_idle_helper");
    let endpoint = agent.endpoint().to_owned();
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(endpoint)
        .unwrap();
    // The parent knows the endpoint and shares the logon SID, but is not a
    // pinned child/descendant and must not receive even an identity list.
    assert!(request(&mut file, &[11]).is_err());
    agent.control().revoke();
    assert_eq!(agent.wait().unwrap(), 0);
}

#[test]
fn revocation_closes_pending_and_already_open_connections() {
    let agent = launch_helper("seed_agent_revoke_helper");
    sleep(Duration::from_millis(1_500));
    agent.control().revoke_for_session_lock();
    assert!(agent.is_revoked());
    assert_eq!(agent.wait().unwrap(), 0);
}

#[test]
fn terminate_revokes_and_kills_the_job() {
    let agent = launch_helper("seed_agent_long_idle_helper");
    agent.control().terminate();
    assert_ne!(agent.wait().unwrap(), 0);
}

#[test]
fn root_exit_tears_down_endpoint() {
    let agent = launch_helper("seed_agent_exit_helper");
    let endpoint = agent.endpoint().to_owned();
    assert_eq!(agent.wait().unwrap(), 0);
    assert!(
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(endpoint)
            .is_err()
    );
}

#[test]
fn later_child_breakpoint_keeps_ordinary_exception_semantics() {
    let agent = launch_helper("seed_agent_breakpoint_helper");
    assert_ne!(agent.wait().unwrap(), 0);
}

#[test]
fn abrupt_parent_death_kills_job_and_releases_endpoint() {
    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
    use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, WaitForSingleObject,
    };

    let executable = std::env::current_exe().unwrap();
    let mut launcher = Command::new(executable)
        .args([
            "--exact",
            "seed_agent_abrupt_launcher_helper",
            "--ignored",
            "--nocapture",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(launcher.stdout.take().unwrap());
    let mut ready = String::new();
    loop {
        ready.clear();
        lines.read_line(&mut ready).unwrap();
        if ready.starts_with("SEED_AGENT_READY ") {
            break;
        }
    }
    let fields: Vec<&str> = ready.trim_end().split(' ').collect();
    let endpoint = fields[1].to_owned();
    let pid: u32 = fields[2].parse().unwrap();
    launcher.kill().unwrap();
    launcher.wait().unwrap();

    // The job's kill-on-close and debug kill-on-exit barriers must reap the
    // root even though its parent was terminated without Rust destructors.
    let process = unsafe { OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if !process.is_null() {
        assert_eq!(
            unsafe { WaitForSingleObject(process, 5_000) },
            WAIT_OBJECT_0
        );
        unsafe { CloseHandle(process) };
    }
    assert!(
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(endpoint)
            .is_err()
    );
}

#[test]
fn concurrent_invocations_keep_independent_bounded_endpoints() {
    let executable = std::env::current_exe().unwrap();
    let mut launchers = Vec::new();
    let mut _readers = Vec::new();
    let mut endpoints = Vec::new();
    for _ in 0..2 {
        let mut child = Command::new(&executable)
            .args([
                "--exact",
                "seed_agent_abrupt_launcher_helper",
                "--ignored",
                "--nocapture",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap());
        let mut ready = String::new();
        loop {
            ready.clear();
            lines.read_line(&mut ready).unwrap();
            if ready.starts_with("SEED_AGENT_READY ") {
                break;
            }
        }
        let fields: Vec<&str> = ready.trim_end().split(' ').collect();
        endpoints.push(fields[1].to_owned());
        launchers.push(child);
        _readers.push(lines);
    }
    assert_ne!(endpoints[0], endpoints[1]);
    for endpoint in endpoints {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(endpoint)
            .unwrap();
        assert!(request(&mut file, &[11]).is_err());
    }
    for mut child in launchers {
        child.kill().unwrap();
        child.wait().unwrap();
    }
}

#[test]
#[ignore]
fn seed_agent_abrupt_launcher_helper() {
    let agent = launch_helper("seed_agent_long_idle_helper");
    println!("SEED_AGENT_READY {} {}", agent.endpoint(), agent.root_id());
    io::stdout().flush().unwrap();
    let _ = agent.wait();
}

#[test]
#[ignore]
fn seed_agent_long_idle_helper() {
    sleep(Duration::from_secs(30));
}

#[test]
#[ignore]
fn seed_agent_child_helper() {
    exercise_agent();
    let executable = std::env::current_exe().unwrap();
    let status = Command::new(executable)
        .args([
            "--exact",
            "seed_agent_grandchild_helper",
            "--ignored",
            "--nocapture",
        ])
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
#[ignore]
fn seed_agent_grandchild_helper() {
    exercise_agent();
}

#[test]
#[ignore]
fn seed_agent_breakpoint_helper() {
    unsafe { DebugBreak() };
}

#[test]
#[ignore]
fn seed_agent_idle_helper() {
    sleep(Duration::from_secs(2));
}

#[test]
#[ignore]
fn seed_agent_revoke_helper() {
    let mut file = connect();
    assert_eq!(request(&mut file, &[11]).unwrap()[0], 12);
    sleep(Duration::from_secs(3));
    let mut sign = vec![13];
    put_string(&mut sign, PUBLIC);
    put_string(&mut sign, b"must not be answered after revoke");
    sign.extend_from_slice(&0u32.to_be_bytes());
    assert!(request(&mut file, &sign).is_err());
}

#[test]
#[ignore]
fn seed_agent_exit_helper() {}

#[test]
#[ignore]
fn seed_agent_birth_marker_helper() {
    std::fs::write(birth_marker(), b"root resumed").unwrap();
}
