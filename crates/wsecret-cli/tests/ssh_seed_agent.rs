//! Focused native `ssh seed agent` tests. Stores, public files, child output,
//! and endpoints are disposable; no user service, vault, or SSH configuration
//! is read or modified.

mod harness;

use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use harness::{ChildStdout, ConsoleSession, Run, run_wsecret_lines_env};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    WTS_CONSOLE_DISCONNECT, WTS_SESSION_LOCK, WTS_SESSION_LOGOFF, WTS_SESSION_UNLOCK,
};
use wsecret_cli::seed_agent::{
    SessionEventAction, apply_session_event, ensure_current_session_active,
};
use wsecret_core::session::{SecretBytes, Session};
use wsecret_core::ssh_seed::{Algorithm, SeedIdentity};
use wsecret_core::store::Store;
use wsecret_core::windows::seed_agent::{SeedAgent, SeedAgentSigner};

const PASS: &str = "correct horse battery staple";
const SEED: [u8; 32] = [0x42; 32];

struct Scenario {
    dir: PathBuf,
    store: PathBuf,
}

impl Scenario {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "wsecret-ssh-seed-agent-{tag}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scenario directory");
        let store = dir.join("store.secret");
        let (mut store_writer, header, _) = Store::create(&store, 10_000).expect("create store");
        let session = Session::unlock(&header, &mut PASS.as_bytes().to_vec()).expect("unlock");
        store_writer
            .append_or_reuse(None, &session, b"seed", &SEED)
            .expect("write seed");
        drop(session);
        drop(store_writer);
        Self { dir, store }
    }

    fn output(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }
}

impl Drop for Scenario {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn invoke(
    session: &ConsoleSession,
    scenario: &Scenario,
    args: &[&str],
    lines: &[&str],
    output: &str,
    extra_env: &[(&str, &OsStr)],
) -> Run {
    let stdout = scenario.output(output);
    run_wsecret_lines_env(
        session,
        &scenario.store,
        args,
        lines,
        Some(&[]),
        ChildStdout::CaptureFile(&stdout),
        extra_env,
    )
}

fn child_executable() -> String {
    std::env::current_exe()
        .unwrap()
        .to_string_lossy()
        .into_owned()
}

const NO_LEGACY_AGENT: &str = r"\\.\pipe\wsecret-seed-test-no-legacy-agent";

#[test]
fn hardened_launcher_starts_powershell_without_profile() {
    let session = ConsoleSession::new();
    let scenario = Scenario::new("powershell");
    let run = invoke(
        &session,
        &scenario,
        &[
            "ssh",
            "seed",
            "agent",
            "seed",
            "p384",
            "--",
            "powershell.exe",
            "-NoProfile",
        ],
        &[PASS],
        "powershell.out",
        &[
            ("POWERSHELL_TELEMETRY_OPTOUT", OsStr::new("1")),
            ("SECRET_AGENT", OsStr::new(NO_LEGACY_AGENT)),
        ],
    );
    assert_eq!(
        run.code,
        0,
        "stdout: {:?}\nstderr: {:?}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}

fn fully_qualified_git() -> String {
    let output = std::process::Command::new("where.exe")
        .arg("git.exe")
        .output()
        .expect("locate git.exe");
    assert!(
        output.status.success(),
        "where.exe git.exe: {:?}",
        String::from_utf8_lossy(&output.stderr)
    );
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let candidate = PathBuf::from(line.trim());
        if candidate.is_absolute() && candidate.is_file() {
            return candidate.to_string_lossy().into_owned();
        }
    }
    panic!("where.exe returned no fully qualified git.exe: {output:?}");
}

#[test]
fn hardened_launcher_starts_fully_qualified_disposable_git() {
    let session = ConsoleSession::new();
    let scenario = Scenario::new("git");
    let git = fully_qualified_git();
    let home = scenario.output("git-home");
    fs::create_dir(&home).expect("disposable Git home");
    let global_config = scenario.output("global.gitconfig");
    let run = invoke(
        &session,
        &scenario,
        &[
            "ssh",
            "seed",
            "agent",
            "seed",
            "p384",
            "--",
            &git,
            "--version",
        ],
        &[PASS],
        "git.out",
        &[
            ("GIT_CONFIG_NOSYSTEM", OsStr::new("1")),
            ("GIT_CONFIG_GLOBAL", global_config.as_os_str()),
            ("GIT_TERMINAL_PROMPT", OsStr::new("0")),
            ("HOME", home.as_os_str()),
            ("SECRET_AGENT", OsStr::new(NO_LEGACY_AGENT)),
        ],
    );
    assert_eq!(
        run.code,
        0,
        "stdout: {:?}\nstderr: {:?}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(
        String::from_utf8_lossy(&run.stdout).starts_with("git version "),
        "unexpected git.exe output: {:?}",
        String::from_utf8_lossy(&run.stdout)
    );
}

#[test]
fn hardened_launcher_starts_openssh_version_without_service() {
    let session = ConsoleSession::new();
    let scenario = Scenario::new("ssh-version");
    let run = invoke(
        &session,
        &scenario,
        &[
            "ssh", "seed", "agent", "seed", "p384", "--", "ssh.exe", "-V",
        ],
        &[PASS],
        "ssh-version.out",
        &[("SECRET_AGENT", OsStr::new(NO_LEGACY_AGENT))],
    );
    assert_eq!(run.code, 0, "{:?}", run.stderr);
    assert!(
        run.stderr
            .windows(b"OpenSSH".len())
            .any(|window| window == b"OpenSSH"),
        "ssh.exe -V did not report OpenSSH: {:?}",
        String::from_utf8_lossy(&run.stderr)
    );
}

mod ctrl_c {
    use super::{ConsoleSession, PASS, Scenario, invoke};
    use std::fs;
    use std::os::windows::io::AsRawHandle;
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_FILE_NOT_FOUND, HANDLE, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;
    use windows_sys::Win32::System::Console::{
        CTRL_C_EVENT, GenerateConsoleCtrlEvent, SetConsoleCtrlHandler,
    };
    use windows_sys::Win32::System::Threading::{
        CREATE_NEW_CONSOLE, OpenProcess, TerminateProcess, WaitForSingleObject,
    };

    const READY: &str = "WSECRET_SEED_TEST_CTRL_C_READY";
    const TRIGGER: &str = "WSECRET_SEED_TEST_CTRL_C_TRIGGER";
    const DESCENDANT_READY: &str = "WSECRET_SEED_TEST_CTRL_C_DESCENDANT_READY";

    fn atomic_marker(path: &Path, contents: &[u8]) {
        let temporary = path.with_extension("tmp");
        fs::write(&temporary, contents).expect("write console-test marker");
        fs::rename(&temporary, path).expect("publish console-test marker");
    }

    unsafe extern "system" fn ignore_ctrl_c(event: u32) -> i32 {
        i32::from(event == CTRL_C_EVENT)
    }

    fn resist_ctrl_c() {
        // The requested root and its descendant must be terminated by the
        // agent's job, not by their own default Ctrl+C handlers.
        assert_ne!(
            unsafe { SetConsoleCtrlHandler(Some(ignore_ctrl_c), 1) },
            0,
            "SetConsoleCtrlHandler: {}",
            std::io::Error::last_os_error()
        );
    }

    struct Cleanup {
        child: Child,
        descendants: Vec<HANDLE>,
    }

    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
            for &process in &self.descendants {
                if unsafe { WaitForSingleObject(process, 0) } != WAIT_OBJECT_0 {
                    unsafe { TerminateProcess(process, 99) };
                }
            }
            for &process in &self.descendants {
                unsafe {
                    WaitForSingleObject(process, 5_000);
                    CloseHandle(process);
                }
            }
        }
    }

    fn wait_for_ready(path: &Path, child: &mut Child, stdout: &Path, stderr: &Path) -> String {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if path.exists() {
                return fs::read_to_string(path).expect("read endpoint-ready marker");
            }
            if let Some(status) = child.try_wait().expect("poll Ctrl+C helper") {
                panic!(
                    "Ctrl+C helper exited before endpoint readiness: {status}\n{}",
                    output(stdout, stderr)
                );
            }
            assert!(Instant::now() < deadline, "endpoint readiness timed out");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn open_for_wait(pid: u32) -> HANDLE {
        let process = unsafe { OpenProcess(SYNCHRONIZE, 0, pid) };
        assert!(
            !process.is_null(),
            "OpenProcess({pid}): {}",
            std::io::Error::last_os_error()
        );
        process
    }

    fn output(stdout: &Path, stderr: &Path) -> String {
        format!(
            "stdout:\n{}\nstderr:\n{}",
            fs::read_to_string(stdout).unwrap_or_default(),
            fs::read_to_string(stderr).unwrap_or_default()
        )
    }

    #[test]
    #[ignore = "explicit maintainer gate: requires WTS_SESSIONSTATE_UNLOCK and an isolated console"]
    fn dedicated_console_ctrl_c_tears_down_job_and_endpoint() {
        let scenario = Scenario::new("ctrl-c");
        let ready = scenario.output("ready");
        let trigger = scenario.output("trigger");
        let descendant_ready = scenario.output("descendant-ready");
        let stdout = scenario.output("helper.stdout");
        let stderr = scenario.output("helper.stderr");
        let executable = std::env::current_exe().unwrap();
        let mut command = Command::new(&executable);
        command
            .args([
                "--exact",
                "ctrl_c::agent_helper",
                "--ignored",
                "--nocapture",
            ])
            .env(READY, &ready)
            .env(TRIGGER, &trigger)
            .env(DESCENDANT_READY, &descendant_ready)
            .stdin(Stdio::null())
            .stdout(Stdio::from(fs::File::create(&stdout).unwrap()))
            .stderr(Stdio::from(fs::File::create(&stderr).unwrap()));
        // CREATE_NEW_PROCESS_GROUP would disable Ctrl+C in the new group,
        // and GenerateConsoleCtrlEvent cannot target Ctrl+C to a nonzero
        // group. A separate console is the safe isolation boundary: the
        // helper sends group zero, which cannot reach this test runner.
        command.creation_flags(CREATE_NEW_CONSOLE);
        let child = command.spawn().expect("spawn isolated Ctrl+C helper");
        let mut cleanup = Cleanup {
            child,
            descendants: Vec::new(),
        };

        let ready_text = wait_for_ready(&ready, &mut cleanup.child, &stdout, &stderr);
        let mut lines = ready_text.lines();
        let endpoint = lines.next().expect("endpoint in ready marker").to_owned();
        let root_pid: u32 = lines.next().expect("root PID").parse().unwrap();
        let descendant_pid: u32 = lines.next().expect("descendant PID").parse().unwrap();
        assert!(lines.next().is_none(), "malformed ready marker");
        assert!(endpoint.starts_with(r"\\.\pipe\wsecret-ssh-"));
        cleanup.descendants.push(open_for_wait(root_pid));
        cleanup.descendants.push(open_for_wait(descendant_pid));

        atomic_marker(&trigger, b"send Ctrl+C\n");
        let process = cleanup.child.as_raw_handle() as HANDLE;
        let wait = unsafe { WaitForSingleObject(process, 20_000) };
        assert_eq!(
            wait,
            WAIT_OBJECT_0,
            "Ctrl+C helper did not exit\n{}",
            output(&stdout, &stderr)
        );
        let status = cleanup.child.wait().expect("reap Ctrl+C helper");
        assert!(
            status.success(),
            "Ctrl+C helper failed: {status}\n{}",
            output(&stdout, &stderr)
        );
        for &process in &cleanup.descendants {
            assert_eq!(
                unsafe { WaitForSingleObject(process, 5_000) },
                WAIT_OBJECT_0,
                "a job descendant survived Ctrl+C"
            );
        }
        let error = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&endpoint)
            .expect_err("seed endpoint remained after Ctrl+C teardown");
        assert_eq!(
            error.raw_os_error(),
            Some(ERROR_FILE_NOT_FOUND as i32),
            "unexpected endpoint-open error"
        );
    }

    #[test]
    #[ignore]
    fn agent_helper() {
        // Keep this helper alive to inspect the real CLI result after the
        // console-wide event. The requested root and its descendant install
        // the same resistance so the agent's job performs the termination.
        resist_ctrl_c();
        let trigger = PathBuf::from(std::env::var_os(TRIGGER).expect("trigger path"));
        let stop = Arc::new(AtomicBool::new(false));
        let injector = {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(30);
                while !trigger.exists() {
                    if stop.load(Ordering::Acquire) {
                        return false;
                    }
                    if Instant::now() >= deadline {
                        eprintln!("timed out waiting for the Ctrl+C trigger");
                        std::process::exit(70);
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                if stop.load(Ordering::Acquire) {
                    return false;
                }
                // This process owns a dedicated CREATE_NEW_CONSOLE console.
                // Group zero means every process on THAT console only.
                if unsafe { GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0) } == 0 {
                    eprintln!(
                        "GenerateConsoleCtrlEvent: {}",
                        std::io::Error::last_os_error()
                    );
                    std::process::exit(71);
                }
                true
            })
        };

        let session = ConsoleSession::new();
        let scenario = Scenario::new("ctrl-c-agent");
        let executable = std::env::current_exe().unwrap();
        let executable = executable.to_string_lossy().into_owned();
        let args = [
            "ssh",
            "seed",
            "agent",
            "seed",
            "p384",
            "--",
            &executable,
            "--exact",
            "ctrl_c::root_helper",
            "--ignored",
            "--nocapture",
        ];
        let run = invoke(&session, &scenario, &args, &[PASS], "agent.out", &[]);
        stop.store(true, Ordering::Release);
        let sent = injector.join().expect("join Ctrl+C injector");
        assert!(sent, "the root exited before a real Ctrl+C was generated");
        assert_eq!(
            run.code, 1,
            "real CLI returned an unexpected Ctrl+C status: {:?}",
            run.stderr
        );
    }

    #[test]
    #[ignore]
    fn root_helper() {
        resist_ctrl_c();
        let descendant_ready =
            PathBuf::from(std::env::var_os(DESCENDANT_READY).expect("descendant-ready path"));
        let mut descendant = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "ctrl_c::descendant_helper",
                "--ignored",
                "--nocapture",
            ])
            .spawn()
            .expect("spawn Ctrl+C-resistant descendant");
        let deadline = Instant::now() + Duration::from_secs(10);
        while !descendant_ready.exists() {
            if let Some(status) = descendant.try_wait().expect("poll descendant") {
                panic!("descendant exited before readiness: {status}");
            }
            if Instant::now() >= deadline {
                let _ = descendant.kill();
                let _ = descendant.wait();
                panic!("descendant readiness timed out");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let endpoint = std::env::var("SSH_AUTH_SOCK").expect("seed endpoint in root");
        let ready = PathBuf::from(std::env::var_os(READY).expect("ready path"));
        atomic_marker(
            &ready,
            format!("{endpoint}\n{}\n{}\n", std::process::id(), descendant.id()).as_bytes(),
        );
        loop {
            std::thread::sleep(Duration::from_secs(60));
        }
    }

    #[test]
    #[ignore]
    fn descendant_helper() {
        resist_ctrl_c();
        let ready =
            PathBuf::from(std::env::var_os(DESCENDANT_READY).expect("descendant-ready path"));
        atomic_marker(&ready, b"ready\n");
        loop {
            std::thread::sleep(Duration::from_secs(60));
        }
    }
}

#[test]
fn literal_child_argv_empty_flag_like_and_help_survive() {
    let session = ConsoleSession::new();
    let scenario = Scenario::new("argv");
    let output = scenario.output("child-argv.bin");
    let executable = child_executable();
    let args = [
        "ssh",
        "seed",
        "agent",
        "seed",
        "p384",
        "--",
        &executable,
        "--exact",
        "seed_agent_child_argv_helper",
        "--ignored",
        "--nocapture",
        "--",
        "",
        "--keys-hex",
        "help",
        "-C",
        "--",
    ];
    let run = invoke(
        &session,
        &scenario,
        &args,
        &[PASS],
        "argv.out",
        &[
            ("WSECRET_SEED_TEST_ARGV", output.as_os_str()),
            ("WSECRET_SEED_TEST_ARGV0", OsStr::new(&executable)),
        ],
    );
    assert_eq!(run.code, 0, "{:?}", run.stderr);
    assert_eq!(fs::read(output).unwrap(), b"literal argv ok");
}

#[test]
fn dangling_delimiter_missing_delimiter_and_bad_executable_are_pre_prompt() {
    let session = ConsoleSession::new();
    let scenario = Scenario::new("pre-prompt");
    for (args, expected) in [
        (
            vec!["ssh", "seed", "agent", "seed", "--"],
            "Option -- requires a command\n",
        ),
        (
            vec!["ssh", "seed", "agent", "seed", "cmd.exe"],
            "Option cmd.exe is unknown\n",
        ),
        (
            vec!["ssh", "seed", "agent", "seed", "-C", "display"],
            "Option -C is not valid for seed agent\n",
        ),
    ] {
        let run = invoke(&session, &scenario, &args, &[], "usage.out", &[]);
        assert_eq!(run.code, 255);
        assert_eq!(run.stderr, expected.as_bytes());
    }

    let missing = format!(r"C:\wsecret-no-such-child-{}.exe", std::process::id());
    let args = ["ssh", "seed", "agent", "seed", "p384", "--", &missing];
    let run = invoke(&session, &scenario, &args, &[], "missing.out", &[]);
    assert_eq!(run.code, 1);
    assert!(run.stderr.starts_with(b"Fatal: "));
    assert!(
        run.stderr
            .windows(b"no-such-child".len())
            .any(|w| w == b"no-such-child")
    );
}

#[test]
fn default_shell_uses_shell_before_comspec() {
    let session = ConsoleSession::new();
    let scenario = Scenario::new("default-shell");
    let run = invoke(
        &session,
        &scenario,
        &["ssh", "seed", "agent", "seed", "p384"],
        &[PASS],
        "shell.out",
        &[
            ("SHELL", OsStr::new("cmd.exe")),
            ("ComSpec", OsStr::new("missing-shell-fallback.exe")),
        ],
    );
    assert_eq!(run.code, 0, "{:?}", run.stderr);
}

#[test]
fn store_is_released_before_child_birth_and_root_status_propagates() {
    let session = ConsoleSession::new();
    let executable = child_executable();

    let released = Scenario::new("released");
    let args = [
        "ssh",
        "seed",
        "agent",
        "seed",
        "p384",
        "--",
        &executable,
        "--exact",
        "seed_agent_release_store_helper",
        "--ignored",
        "--nocapture",
    ];
    let run = invoke(&session, &released, &args, &[PASS], "release.out", &[]);
    assert_eq!(run.code, 0, "{:?}", run.stderr);
    assert!(!released.store.exists());
    assert!(released.output("store.secret.released").exists());

    let exited = Scenario::new("exit-status");
    let args = [
        "ssh",
        "seed",
        "agent",
        "seed",
        "p384",
        "--",
        &executable,
        "--exact",
        "seed_agent_exit_37_helper",
        "--ignored",
        "--nocapture",
    ];
    let run = invoke(&session, &exited, &args, &[PASS], "exit.out", &[]);
    assert_eq!(run.code, 37, "{:?}", run.stderr);
}

#[test]
fn startup_session_query_and_synthetic_events_revoke_permanently() {
    ensure_current_session_active().expect("test session must be active and unlocked");
    // Core process protection is deliberately process-wide. Isolate the
    // native-agent synthetic event run from the store fixtures in this test
    // process, just as the core abrupt-lifetime probes are isolated.
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "seed_agent_synthetic_event_helper",
            "--ignored",
            "--nocapture",
        ])
        .status()
        .unwrap();
    assert!(status.success());
}

fn openssh_challenge(algorithm: Algorithm, selector: &str) {
    let session = ConsoleSession::new();
    let scenario = Scenario::new(selector);
    let public = scenario.output("test.pub");
    let seed = SecretBytes::from_slice(&SEED).unwrap();
    let line = wsecret_core::ssh_seed::public_key(&seed, algorithm, &[], b"").unwrap();
    drop(seed);
    fs::write(&public, line).unwrap();
    let public = public.to_string_lossy().into_owned();
    let args = [
        "ssh",
        "seed",
        "agent",
        "seed",
        selector,
        "--",
        "ssh-add.exe",
        "-T",
        &public,
    ];
    let run = invoke(&session, &scenario, &args, &[PASS], "challenge.out", &[]);
    assert_eq!(run.code, 0, "{selector}: {:?}", run.stderr);
}

#[test]
fn openssh_test_challenge_p384() {
    openssh_challenge(Algorithm::P384, "p384");
}

#[test]
fn openssh_test_challenge_rsa_sha2() {
    openssh_challenge(Algorithm::Rsa4096, "rsa4096");
}

#[test]
#[ignore]
fn seed_agent_child_argv_helper() {
    let args: Vec<OsString> = std::env::args_os().collect();
    let expected_argv0 = std::env::var_os("WSECRET_SEED_TEST_ARGV0").expect("original argv[0]");
    assert_eq!(args.first(), Some(&expected_argv0));
    let delimiter = args
        .iter()
        .position(|arg| arg == "--")
        .expect("libtest delimiter");
    let expected = [
        OsString::new(),
        OsString::from("--keys-hex"),
        OsString::from("help"),
        OsString::from("-C"),
        OsString::from("--"),
    ];
    assert_eq!(&args[delimiter + 1..], &expected);
    let output = std::env::var_os("WSECRET_SEED_TEST_ARGV").expect("argv output path");
    fs::write(PathBuf::from(output), b"literal argv ok").unwrap();
}

#[test]
#[ignore]
fn seed_agent_release_store_helper() {
    let store = PathBuf::from(std::env::var_os("SECRET_STORE").expect("store path"));
    let mut renamed = store.as_os_str().to_os_string();
    renamed.push(".released");
    fs::rename(&store, PathBuf::from(renamed)).expect("store handle released before birth");
}

#[test]
#[ignore]
fn seed_agent_exit_37_helper() {
    std::process::exit(37);
}

#[test]
#[ignore]
fn seed_agent_synthetic_event_helper() {
    let seed = SecretBytes::from_slice(&SEED).unwrap();
    let identity = Arc::new(SeedIdentity::activate(&seed, Algorithm::P384, &[]).unwrap());
    drop(seed);
    let executable = std::env::current_exe().unwrap();
    let argv = [
        executable.as_os_str(),
        OsStr::new("--exact"),
        OsStr::new("seed_agent_noop_helper"),
        OsStr::new("--ignored"),
        OsStr::new("--nocapture"),
    ];
    let signer: Arc<dyn SeedAgentSigner> = identity.clone();
    let hook_identity = identity.clone();
    let result =
        SeedAgent::launch_with_hook(executable.as_os_str(), &argv, signer, move |control| {
            assert_eq!(
                apply_session_event(&hook_identity, &control, WTS_SESSION_LOCK),
                SessionEventAction::Revoke
            );
            assert!(hook_identity.is_revoked() && control.is_revoked());
            assert_eq!(
                apply_session_event(&hook_identity, &control, WTS_SESSION_UNLOCK),
                SessionEventAction::None
            );
            assert!(hook_identity.is_revoked() && control.is_revoked());
            assert_eq!(
                apply_session_event(&hook_identity, &control, WTS_CONSOLE_DISCONNECT),
                SessionEventAction::Revoke
            );
            assert_eq!(
                apply_session_event(&hook_identity, &control, WTS_SESSION_LOGOFF),
                SessionEventAction::Terminate
            );
            assert!(hook_identity.is_revoked() && control.is_revoked());
            Err(std::io::Error::other("synthetic session events complete"))
        });
    assert!(result.is_err());
    assert!(identity.is_revoked());
    assert!(!wsecret_core::windows::security::process_is_poisoned());
}

#[test]
#[ignore]
fn seed_agent_noop_helper() {}
