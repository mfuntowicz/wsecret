//! Focused end-to-end tests for `ssh seed new/public/private`.
//!
//! Every invocation drives the real binary and a temporary store. Private
//! exports stay in test-owned files, are permission-restricted before the
//! independent OpenSSH check, and are removed with their scenario directory.

mod harness;

use std::ffi::{OsStr, OsString, c_void};
use std::fs;
use std::io::Read;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::FromRawHandle;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use harness::{ChildStdout, ConsoleSession, Run, run_wsecret_lines, sha256};
use wsecret_core::{ScanOutcome, Session, Store};

const PASS_A: &str = "correct horse battery staple";
const PASS_B: &str = "second partition passphrase";

struct Scenario {
    dir: PathBuf,
    store: PathBuf,
}

impl Scenario {
    fn new(tag: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("wsecret-ssh-seed-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scenario directory");
        let store = dir.join("store.secret");
        Self { dir, store }
    }

    fn with_records(tag: &str, records: &[(&[u8], &[u8])]) -> Self {
        let scenario = Self::new(tag);
        create_partition(&scenario.store, PASS_A, records);
        scenario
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

fn unlock(header: &wsecret_core::Header, pass: &str) -> Session {
    Session::unlock(header, &mut pass.as_bytes().to_vec()).expect("unlock test partition")
}

fn create_partition(path: &Path, pass: &str, records: &[(&[u8], &[u8])]) {
    let (mut store, header, _) = Store::create(path, 10_000).expect("create store");
    let session = unlock(&header, pass);
    for (name, value) in records {
        store
            .append_or_reuse(None, &session, name, value)
            .expect("append test record");
    }
}

fn add_partition(path: &Path, pass: &str, records: &[(&[u8], &[u8])]) {
    let (mut store, header) = Store::open(path).expect("open store");
    let session = unlock(&header, pass);
    for (name, value) in records {
        store
            .append_or_reuse(None, &session, name, value)
            .expect("append partition record");
    }
}

fn record(path: &Path, pass: &str, name: &[u8]) -> Option<Vec<u8>> {
    let (mut store, header) = Store::open(path).expect("open store");
    let session = unlock(&header, pass);
    match store.find(&session, name, false).expect("lookup") {
        ScanOutcome::Found { value, .. } => Some(value.as_slice().to_vec()),
        ScanOutcome::NotFound { .. } => None,
    }
}

fn invoke(
    session: &ConsoleSession,
    scenario: &Scenario,
    args: &[&str],
    lines: &[&str],
    output: &str,
) -> Run {
    let stdout = scenario.output(output);
    run_wsecret_lines(
        session,
        &scenario.store,
        args,
        lines,
        None,
        ChildStdout::CaptureFile(&stdout),
    )
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let digit = |byte: u8| match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                _ => panic!("bad fixture hex"),
            };
            digit(pair[0]) << 4 | digit(pair[1])
        })
        .collect()
}

#[test]
fn confirmed_create_duplicate_cancellation_and_partition_isolation() {
    let session = ConsoleSession::new();
    let scenario = Scenario::with_records("create", &[(b"a/keep", b"alpha unchanged")]);
    let b_seed = [0x5au8; 32];
    add_partition(
        &scenario.store,
        PASS_B,
        &[(b"b/keep", b"beta unchanged"), (b"partition/seed", &b_seed)],
    );

    let wrong_partition = invoke(
        &session,
        &scenario,
        &["ssh", "seed", "public", "partition/seed", "p384"],
        &[PASS_A],
        "wrong-partition.out",
    );
    assert_eq!(wrong_partition.code, 1);
    assert!(wrong_partition.stdout.is_empty());
    assert_eq!(
        wrong_partition.stderr,
        b"Fatal: Secret partition/seed not found\n"
    );

    let created = invoke(
        &session,
        &scenario,
        &["ssh", "seed", "new", "Work/Git/seed"],
        &[PASS_B],
        "created.out",
    );
    assert_eq!(created.code, 0, "{:?}", created.stderr);
    assert!(created.stdout.is_empty() && created.stderr.is_empty());
    assert_eq!(
        record(&scenario.store, PASS_B, b"Work/Git/seed")
            .unwrap()
            .len(),
        32
    );
    assert_eq!(
        record(&scenario.store, PASS_A, b"a/keep").unwrap(),
        b"alpha unchanged"
    );
    assert_eq!(
        record(&scenario.store, PASS_B, b"b/keep").unwrap(),
        b"beta unchanged"
    );
    assert_eq!(
        record(&scenario.store, PASS_B, b"partition/seed").unwrap(),
        b_seed
    );

    let before = fs::read(&scenario.store).unwrap();
    let duplicate = invoke(
        &session,
        &scenario,
        &["ssh", "seed", "new", "Work/Git/seed"],
        &[PASS_B],
        "duplicate.out",
    );
    assert_eq!(duplicate.code, 1);
    assert!(duplicate.stdout.is_empty());
    assert_eq!(duplicate.stderr, b"Fatal: Secret Work/Git/seed exists!\n");
    assert_eq!(
        fs::read(&scenario.store).unwrap(),
        before,
        "duplicate never overwrites"
    );

    let cancelled = invoke(
        &session,
        &scenario,
        &["ssh", "seed", "new", "cancelled"],
        &[""],
        "cancelled.out",
    );
    assert_eq!(cancelled.code, 0);
    assert!(cancelled.stdout.is_empty() && cancelled.stderr.is_empty());
    assert_eq!(fs::read(&scenario.store).unwrap(), before);

    let empty = Scenario::with_records("confirm-cancel", &[]);
    let empty_before = fs::read(&empty.store).unwrap();
    let cancelled = invoke(
        &session,
        &empty,
        &["ssh", "seed", "new", "cancelled"],
        &[PASS_A, ""],
        "confirm-cancel.out",
    );
    assert_eq!(cancelled.code, 0);
    assert!(cancelled.stdout.is_empty() && cancelled.stderr.is_empty());
    assert_eq!(fs::read(&empty.store).unwrap(), empty_before);
}

#[test]
fn exact_public_vectors_binary_record_names_and_invalid_lengths() {
    let session = ConsoleSession::new();
    let sequential: Vec<u8> = (0u8..32).collect();
    let raw_crlf = unhex("000002030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d0d0a");
    let binary_name = [0x80, 0xff, b'k'];
    let scenario = Scenario::with_records(
        "public",
        &[
            (&binary_name, &sequential),
            (b"alias", &sequential),
            (b"crlf", &raw_crlf),
            (b"31", &[0x31; 31]),
            (b"33", &[0x33; 33]),
            (b"64", &[0x64; 64]),
        ],
    );

    let default = invoke(
        &session,
        &scenario,
        &["--keys-hex", "ssh", "seed", "public", "80ff6b"],
        &[PASS_A],
        "default.out",
    );
    assert_eq!(default.code, 0, "{:?}", default.stderr);
    assert_eq!(
        hex(&sha256(&default.stdout)),
        "e6f7591530f87ec8bd58d1ca564ca50d367924f83702a3d95b4815e9c63f71d8"
    );
    assert!(default.stdout.starts_with(b"ssh-mldsa44-ed25519 "));
    assert!(default.stdout.ends_with(b"\n"));

    let alias = invoke(
        &session,
        &scenario,
        &["ssh", "seed", "public", "alias"],
        &[PASS_A],
        "alias.out",
    );
    assert_eq!(alias.code, 0);
    assert_eq!(
        alias.stdout, default.stdout,
        "vault name is not a derivation input"
    );

    let explicit = invoke(
        &session,
        &scenario,
        &[
            "--keys-hex",
            "ssh",
            "seed",
            "public",
            "80ff6b",
            "mldsa44-ed25519",
        ],
        &[PASS_A],
        "explicit.out",
    );
    assert_eq!(explicit.code, 0);
    assert_eq!(explicit.stdout, default.stdout);

    let named = invoke(
        &session,
        &scenario,
        &[
            "--keys-hex",
            "ssh",
            "seed",
            "public",
            "80ff6b",
            "mldsa44-ed25519",
            "--name",
            "work",
            "--name",
            "2026",
            "-C",
            "Work 2026",
        ],
        &[PASS_A],
        "named.out",
    );
    assert_eq!(named.code, 0, "{:?}", named.stderr);
    assert_eq!(
        hex(&sha256(&named.stdout)),
        "6780ce77f803f7ec46ff13ae5cd9c38630e25593e9bed9021c380ef4c1c9bfb8"
    );

    let crlf = invoke(
        &session,
        &scenario,
        &["ssh", "seed", "public", "crlf", "p384"],
        &[PASS_A],
        "crlf.out",
    );
    assert_eq!(crlf.code, 0, "{:?}", crlf.stderr);
    assert_eq!(
        hex(&sha256(&crlf.stdout)),
        "b5dd3194a7efe90f50e3ef7665e2400bc24ff91d187602f3e7fd18d0d6e211b4",
        "raw NUL/CR/LF seed bytes are not normalized"
    );

    let literal_help = invoke(
        &session,
        &scenario,
        &[
            "ssh", "seed", "public", "crlf", "p384", "--name", "help", "-C", "help",
        ],
        &[PASS_A],
        "literal-help.out",
    );
    assert_eq!(literal_help.code, 0, "{:?}", literal_help.stderr);
    assert!(literal_help.stdout.starts_with(b"ecdsa-sha2-nistp384 "));
    assert!(literal_help.stdout.ends_with(b" help\n"));

    for name in ["31", "33", "64"] {
        let run = invoke(
            &session,
            &scenario,
            &["ssh", "seed", "public", name, "p384"],
            &[PASS_A],
            &format!("invalid-{name}.out"),
        );
        assert_eq!(run.code, 1);
        assert!(run.stdout.is_empty(), "invalid seed {name} emitted bytes");
        // Keep the assertion explicit rather than deriving a seed by truncation.
        let actual_len = match name {
            "31" => 31,
            "33" => 33,
            "64" => 64,
            _ => unreachable!(),
        };
        assert_eq!(
            run.stderr,
            format!("Fatal: ssh seed: record {name} must contain exactly 32 bytes (found {actual_len})\n").as_bytes()
        );
    }

    let missing = invoke(
        &session,
        &scenario,
        &["ssh", "seed", "public", "missing", "p384"],
        &[PASS_A],
        "missing.out",
    );
    assert_eq!(missing.code, 1);
    assert!(missing.stdout.is_empty());
    assert_eq!(missing.stderr, b"Fatal: Secret missing not found\n");
}

#[test]
fn malformed_invocations_fail_before_store_access_or_prompt() {
    let session = ConsoleSession::new();
    let scenario = Scenario::new("malformed"); // deliberately no store file
    let cases: Vec<Vec<&str>> = vec![
        vec!["ssh", "seed", "public", "k", "P384"],
        vec!["ssh", "seed", "public", "k", "--name"],
        vec!["ssh", "seed", "public", "k", "--name", ""],
        vec!["ssh", "seed", "public", "k", "--name", "-work"],
        vec!["ssh", "seed", "public", "k", "--name", "p384"],
        vec!["ssh", "seed", "public", "k", "-C"],
        vec!["ssh", "seed", "public", "k", "-C", "one", "-C", "two"],
        vec!["ssh", "seed", "private", "k", "-C", "bad\rcomment"],
        vec!["ssh", "seed", "private", "k", "-C", "bad\ncomment"],
        vec!["ssh", "seed", "public", "k", "--bogus"],
        vec!["ssh", "seed", "public", "k", "--"],
        vec!["ssh", "--keys-hex", "seed", "public", "6b"],
    ];
    for (index, args) in cases.iter().enumerate() {
        let run = invoke(
            &session,
            &scenario,
            args,
            &[],
            &format!("malformed-{index}.out"),
        );
        assert_eq!(run.code, 255, "args {args:?}: {:?}", run.stderr);
        assert!(run.stdout.is_empty(), "args {args:?} emitted output");
        assert!(!run.stderr.is_empty(), "args {args:?}");
    }
}

#[test]
fn output_capacity_failures_emit_no_public_or_private_prefix() {
    let session = ConsoleSession::new();
    let scenario =
        Scenario::with_records("capacity", &[(b"seed", &[0x42; 32]), (b"64", &[0x64; 64])]);
    let invalid = invoke(
        &session,
        &scenario,
        &["ssh", "seed", "private", "64", "p384"],
        &[PASS_A],
        "private-invalid-length.out",
    );
    assert_eq!(invalid.code, 1);
    assert!(invalid.stdout.is_empty());
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("exactly 32 bytes"));
    let public_comment = "x".repeat(4_200);
    let public = invoke(
        &session,
        &scenario,
        &[
            "ssh",
            "seed",
            "public",
            "seed",
            "p384",
            "-C",
            &public_comment,
        ],
        &[PASS_A],
        "public-capacity.out",
    );
    assert_eq!(public.code, 1);
    assert!(public.stdout.is_empty());

    let private_comment = "x".repeat(9_000);
    let private = invoke(
        &session,
        &scenario,
        &[
            "ssh",
            "seed",
            "private",
            "seed",
            "p384",
            "-C",
            &private_comment,
        ],
        &[PASS_A],
        "private-capacity.out",
    );
    assert_eq!(private.code, 1);
    assert!(
        private.stdout.is_empty(),
        "pre-write failure emitted a PEM prefix"
    );
}

#[test]
fn real_console_private_export_refuses_before_store_open_or_prompt() {
    let session = ConsoleSession::new();
    let scenario = Scenario::new("console-refusal"); // no store: open must not happen
    let run = run_wsecret_lines(
        &session,
        &scenario.store,
        &["ssh", "seed", "private", "seed", "p384"],
        &[],
        None,
        ChildStdout::Console,
    );
    assert_eq!(run.code, 1);
    assert!(run.stdout.is_empty());
    let screen = session.read_screen().0.join("\n");
    assert!(screen.contains("ssh seed private"), "screen: {screen:?}");
    assert!(screen.contains("redirected"), "screen: {screen:?}");
    assert!(
        !screen.contains("Passphrase"),
        "prompted before refusal: {screen:?}"
    );
    assert!(
        !screen.contains("doesn't exist"),
        "opened store first: {screen:?}"
    );
}

struct OwnedHandle(windows_sys::Win32::Foundation::HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: this guard exclusively owns a live test handle.
        unsafe { windows_sys::Win32::Foundation::CloseHandle(self.0) };
    }
}

struct OwnedConpty(windows_sys::Win32::System::Console::HPCON);

impl Drop for OwnedConpty {
    fn drop(&mut self) {
        // SAFETY: this guard exclusively owns the pseudoconsole.
        unsafe { windows_sys::Win32::System::Console::ClosePseudoConsole(self.0) };
    }
}

/// Run the real CLI with its standard handles attached to a Windows ConPTY.
/// The output pipe is drained concurrently and every parent-side handle is
/// closed before joining the reader, including after a process timeout.
fn run_private_in_conpty(store: &Path) -> (u32, Vec<u8>) {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Console::{COORD, CreatePseudoConsole, HPCON};
    use windows_sys::Win32::System::Pipes::CreatePipe;
    use windows_sys::Win32::System::Threading::{
        CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DeleteProcThreadAttributeList,
        EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, InitializeProcThreadAttributeList,
        PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, PROCESS_INFORMATION, STARTF_USESTDHANDLES,
        STARTUPINFOEXW, TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
    };

    let mut input_read: HANDLE = std::ptr::null_mut();
    let mut input_write: HANDLE = std::ptr::null_mut();
    let mut output_read: HANDLE = std::ptr::null_mut();
    let mut output_write: HANDLE = std::ptr::null_mut();
    // SAFETY: all four out-parameters receive fresh anonymous pipe handles.
    unsafe {
        if CreatePipe(&mut input_read, &mut input_write, std::ptr::null(), 0) == 0 {
            panic!(
                "CreatePipe(ConPTY input): {}",
                std::io::Error::last_os_error()
            );
        }
        if CreatePipe(&mut output_read, &mut output_write, std::ptr::null(), 0) == 0 {
            CloseHandle(input_read);
            CloseHandle(input_write);
            panic!(
                "CreatePipe(ConPTY output): {}",
                std::io::Error::last_os_error()
            );
        }
    }
    let input_read = OwnedHandle(input_read);
    let input_write = OwnedHandle(input_write);
    let output_write = OwnedHandle(output_write);

    let mut conpty: HPCON = 0;
    // SAFETY: the pipe ends remain live for this call and through the later
    // CreateProcessW, as required by the ConPTY initialization contract.
    let hr = unsafe {
        CreatePseudoConsole(
            COORD { X: 80, Y: 25 },
            input_read.0,
            output_write.0,
            0,
            &mut conpty,
        )
    };
    if hr < 0 {
        // SAFETY: ownership was not transferred to a reader on this path.
        unsafe { CloseHandle(output_read) };
        panic!("CreatePseudoConsole failed with HRESULT {hr:#x}");
    }
    let conpty = OwnedConpty(conpty);

    let output_read_value = output_read as usize;
    let (send, receive) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        let output_read = output_read_value as HANDLE;
        // SAFETY: ownership moves into this File exactly once.
        let mut file = unsafe { fs::File::from_raw_handle(output_read) };
        let mut bytes = Vec::new();
        let result = file.read_to_end(&mut bytes);
        let _ = send.send((result, bytes));
    });

    let exe = harness::wsecret_exe();
    let app: Vec<u16> = exe
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // The executable path is quoted; every remaining argument is a fixed
    // ASCII token with no whitespace or quoting metacharacters.
    let command = format!("\"{}\" ssh seed private seed p384", exe.display());
    let mut command: Vec<u16> = OsStr::new(&command)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut env: Vec<(OsString, OsString)> = std::env::vars_os().collect();
    env.retain(|(key, _)| key != "SECRET_STORE" && key != "SECRET_AGENT");
    env.push((OsString::from("SECRET_STORE"), store.as_os_str().to_owned()));
    let env = harness::env_block(&env);

    let mut attr_size = 0usize;
    // SAFETY: documented sizing call for a one-attribute list.
    unsafe {
        InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut attr_size);
    }
    let mut attr_storage = vec![0usize; attr_size.div_ceil(std::mem::size_of::<usize>())];
    let attr_list = attr_storage.as_mut_ptr()
        as windows_sys::Win32::System::Threading::LPPROC_THREAD_ATTRIBUTE_LIST;
    // SAFETY: the aligned backing buffer has the size requested by Windows.
    unsafe {
        if InitializeProcThreadAttributeList(attr_list, 1, 0, &mut attr_size) == 0 {
            panic!(
                "InitializeProcThreadAttributeList: {}",
                std::io::Error::last_os_error()
            );
        }
        if UpdateProcThreadAttribute(
            attr_list,
            0,
            PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
            conpty.0 as *const c_void,
            std::mem::size_of::<HPCON>(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        ) == 0
        {
            DeleteProcThreadAttributeList(attr_list);
            panic!(
                "UpdateProcThreadAttribute(ConPTY): {}",
                std::io::Error::last_os_error()
            );
        }
    }

    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    // With redirected parent standard handles, ConPTY otherwise lets the
    // child inherit those handles. Null handles plus this flag force Windows
    // to supply the pseudoconsole's own standard-handle set.
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.lpAttributeList = attr_list;
    let mut process_info = PROCESS_INFORMATION::default();
    // SAFETY: NUL-terminated application/command/environment buffers and a
    // live attribute list remain valid for the duration of this call.
    let created = unsafe {
        CreateProcessW(
            app.as_ptr(),
            command.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
            env.as_ptr() as *const c_void,
            std::ptr::null(),
            &startup.StartupInfo,
            &mut process_info,
        )
    };
    // SAFETY: the initialized attribute list is no longer used by the parent.
    unsafe { DeleteProcThreadAttributeList(attr_list) };
    if created == 0 {
        panic!(
            "CreateProcessW(ConPTY): {}",
            std::io::Error::last_os_error()
        );
    }
    // Microsoft requires the CreatePseudoConsole pipe ends to remain open
    // until after the hosted process has been created.
    drop(input_read);
    drop(output_write);
    // SAFETY: successful creation returned live process and thread handles.
    unsafe { CloseHandle(process_info.hThread) };
    let process = OwnedHandle(process_info.hProcess);

    // A refusal must be prompt; a child that reaches a prompt is terminated.
    let wait = unsafe { WaitForSingleObject(process.0, 10_000) };
    if wait != WAIT_OBJECT_0 {
        // SAFETY: live process handle; the second wait bounds termination.
        unsafe {
            TerminateProcess(process.0, 99);
            WaitForSingleObject(process.0, 5_000);
        }
    }
    let mut code = 0u32;
    // SAFETY: live process handle and valid out-pointer.
    unsafe { GetExitCodeProcess(process.0, &mut code) };
    drop(process);
    drop(input_write);
    drop(conpty);

    let (read_result, output) = receive
        .recv_timeout(Duration::from_secs(5))
        .expect("ConPTY output reader did not finish within 5 s");
    reader.join().expect("ConPTY output reader panicked");
    read_result.expect("read ConPTY output");
    assert_eq!(wait, WAIT_OBJECT_0, "ConPTY child did not exit within 10 s");
    (code, output)
}

#[test]
fn real_conpty_private_export_refuses_before_store_open_or_prompt() {
    let scenario = Scenario::new("conpty-refusal"); // no store: open must not happen
    let (code, output) = run_private_in_conpty(&scenario.store);
    let text = String::from_utf8_lossy(&output);
    assert_eq!(code, 1, "ConPTY output: {text:?}");
    assert!(text.contains("ssh seed private"), "ConPTY output: {text:?}");
    assert!(text.contains("redirected"), "ConPTY output: {text:?}");
    assert!(
        text.contains("stdout is a console or pseudoterminal"),
        "ConPTY did not take the console-mode refusal branch: {text:?}"
    );
    assert!(
        !text.contains("Passphrase"),
        "prompted before refusal: {text:?}"
    );
    assert!(
        !text.contains("doesn't exist"),
        "opened store first: {text:?}"
    );
    assert!(
        !output
            .windows(b"-----BEGIN".len())
            .any(|window| window == b"-----BEGIN")
            && !output
                .windows(b"openssh-key-v1".len())
                .any(|window| window == b"openssh-key-v1"),
        "ConPTY emitted private-key bytes: {output:?}"
    );
    assert!(!scenario.store.exists());
}

fn base64_decode(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut accumulator = 0u32;
    let mut bits = 0u8;
    for &byte in text {
        if byte == b'=' {
            break;
        }
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("invalid Base64 in private export"),
        } as u32;
        accumulator = (accumulator << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((accumulator >> bits) & 0xff) as u8);
        }
    }
    out
}

fn take_string<'a>(raw: &'a [u8], offset: &mut usize) -> &'a [u8] {
    let len = u32::from_be_bytes(raw[*offset..*offset + 4].try_into().unwrap()) as usize;
    *offset += 4;
    let value = &raw[*offset..*offset + len];
    *offset += len;
    value
}

fn check_private_envelope(pem: &[u8]) {
    assert!(pem.starts_with(concat!("-----BEGIN OPENSSH ", "PRIVATE KEY-----\n").as_bytes()));
    assert!(pem.ends_with(concat!("-----END OPENSSH ", "PRIVATE KEY-----\n").as_bytes()));
    assert!(!pem.contains(&b'\r'));
    let text = std::str::from_utf8(pem).unwrap();
    let lines: Vec<_> = text.split('\n').collect();
    let body = &lines[1..lines.len() - 2];
    assert!(!body.is_empty());
    for (index, line) in body.iter().enumerate() {
        assert!(!line.is_empty() && line.len() <= 70);
        if index + 1 != body.len() {
            assert_eq!(line.len(), 70);
        }
    }
    let raw = base64_decode(body.concat().as_bytes());
    let mut offset = 15;
    assert_eq!(&raw[..offset], b"openssh-key-v1\0");
    assert_eq!(take_string(&raw, &mut offset), b"none");
    assert_eq!(take_string(&raw, &mut offset), b"none");
    assert!(take_string(&raw, &mut offset).is_empty());
    assert_eq!(
        u32::from_be_bytes(raw[offset..offset + 4].try_into().unwrap()),
        1
    );
    offset += 4;
    let _public = take_string(&raw, &mut offset);
    let private = take_string(&raw, &mut offset);
    assert_eq!(offset, raw.len());
    assert!(private.len() >= 8);
    assert_eq!(
        &private[..4],
        &private[4..8],
        "checkints must match within output"
    );
}

fn restrict_private_file(path: &Path) {
    let identity = Command::new("whoami")
        .output()
        .expect("run whoami for test-file ACL");
    assert!(identity.status.success());
    let identity = String::from_utf8(identity.stdout).unwrap();
    let grant = format!("{}:(F)", identity.trim());
    let result = Command::new("icacls")
        .arg(path)
        .args(["/inheritance:r", "/grant:r"])
        .arg(grant)
        .output()
        .expect("run icacls for test-owned private file");
    assert!(result.status.success(), "icacls: {:?}", result.stdout);
}

fn public_type_and_blob(line: &[u8]) -> Vec<u8> {
    let text = std::str::from_utf8(line).unwrap();
    let mut fields = text.split_whitespace();
    let kind = fields.next().expect("public type");
    let blob = fields.next().expect("public Base64");
    format!("{kind} {blob}").into_bytes()
}

#[test]
fn anonymous_pipe_private_export_matches_p384_public_identity() {
    let session = ConsoleSession::new();
    let scenario = Scenario::with_records("pipe-export", &[(b"seed", &[0x42; 32])]);
    let public = invoke(
        &session,
        &scenario,
        &[
            "ssh",
            "seed",
            "public",
            "seed",
            "p384",
            "-C",
            "pipe fixture",
        ],
        &[PASS_A],
        "pipe-public.out",
    );
    assert_eq!(public.code, 0, "{:?}", public.stderr);

    let private = run_wsecret_lines(
        &session,
        &scenario.store,
        &[
            "ssh",
            "seed",
            "private",
            "seed",
            "p384",
            "-C",
            "pipe fixture",
        ],
        &[PASS_A],
        None,
        ChildStdout::CapturePipe,
    );
    assert_eq!(private.code, 0, "{:?}", private.stderr);
    assert!(private.stderr.is_empty());
    check_private_envelope(&private.stdout);

    // OpenSSH requires a pathname for -y. Only the captured bytes are
    // written, into a test-owned restricted file removed immediately after.
    let private_path = scenario.output("pipe-p384.pem");
    fs::write(&private_path, &private.stdout).expect("write captured pipe key");
    restrict_private_file(&private_path);
    let derived = Command::new("ssh-keygen")
        .arg("-y")
        .arg("-f")
        .arg(&private_path)
        .stdin(Stdio::null())
        .output()
        .expect("run independent ssh-keygen -y on pipe capture");
    assert!(
        derived.status.success(),
        "pipe ssh-keygen: {}",
        String::from_utf8_lossy(&derived.stderr)
    );
    assert_eq!(
        public_type_and_blob(&derived.stdout),
        public_type_and_blob(&public.stdout),
        "pipe private export does not match its public identity"
    );
    fs::remove_file(&private_path).expect("remove captured pipe private key");
    assert!(!private_path.exists());
}

#[test]
fn openssh_independently_loads_p384_and_rsa_private_exports() {
    let session = ConsoleSession::new();
    let scenario = Scenario::with_records(
        "openssh-export",
        &[(b"p384", &[0x42; 32]), (b"rsa", &[0x42; 32])],
    );
    for (key, algorithm, comment) in [
        ("p384", "p384", "quoted name"),
        ("rsa", "rsa4096", "rsa fixture"),
    ] {
        let private_name = format!("{algorithm}.pem");
        let private_path = scenario.output(&private_name);
        let private = run_wsecret_lines(
            &session,
            &scenario.store,
            &["ssh", "seed", "private", key, algorithm, "-C", comment],
            &[PASS_A],
            None,
            ChildStdout::CaptureFile(&private_path),
        );
        assert_eq!(private.code, 0, "{algorithm}: {:?}", private.stderr);
        check_private_envelope(&private.stdout);
        restrict_private_file(&private_path);

        let public_path = scenario.output(&format!("{algorithm}.pub"));
        let public = run_wsecret_lines(
            &session,
            &scenario.store,
            &["ssh", "seed", "public", key, algorithm, "-C", comment],
            &[PASS_A],
            None,
            ChildStdout::CaptureFile(&public_path),
        );
        assert_eq!(public.code, 0, "{algorithm}: {:?}", public.stderr);

        let derived = Command::new("ssh-keygen")
            .arg("-y")
            .arg("-f")
            .arg(&private_path)
            .stdin(Stdio::null())
            .output()
            .expect("run independent ssh-keygen -y");
        assert!(
            derived.status.success(),
            "{algorithm} ssh-keygen: {}",
            String::from_utf8_lossy(&derived.stderr)
        );
        assert_eq!(
            public_type_and_blob(&derived.stdout),
            public_type_and_blob(&public.stdout),
            "{algorithm} private export does not match its public identity"
        );
        fs::remove_file(&private_path).expect("remove test private key");
        assert!(!private_path.exists());
    }
}
