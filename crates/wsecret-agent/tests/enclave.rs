//! Native custody evidence using only disposable keys and unique pipe endpoints.

#![cfg(all(windows, target_pointer_width = "64"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::ffi::c_void;
use std::io::{self, BufRead, BufReader};
use std::mem::{size_of, MaybeUninit};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use wsecret_ssh::{proto, Agent, PipeTransport, SshKey};

const STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
const CLIENT_TIMEOUT: Duration = Duration::from_secs(5);
const READ_CHUNK_SIZE: usize = 1024 * 1024;
const MAX_NEEDLE_SIZE: usize = 64;
const CARRY_SIZE: usize = MAX_NEEDLE_SIZE - 1;

const PROCESS_VM_READ: u32 = 0x0010;
const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
const MEM_COMMIT: u32 = 0x1000;
const PAGE_NOACCESS: u32 = 0x0001;
const PAGE_GUARD: u32 = 0x0100;

static SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[repr(C)]
struct MemoryBasicInformation {
    base_address: *mut c_void,
    allocation_base: *mut c_void,
    allocation_protect: u32,
    partition_id: u16,
    region_size: usize,
    state: u32,
    protect: u32,
    type_: u32,
}

// Win64 inserts two bytes after PartitionId and four bytes of tail padding.
const _: [(); 48] = [(); size_of::<MemoryBasicInformation>()];

#[link(name = "kernel32")]
extern "system" {
    fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> *mut c_void;
    fn VirtualQueryEx(
        process: *mut c_void,
        address: *const c_void,
        information: *mut MemoryBasicInformation,
        length: usize,
    ) -> usize;
    fn ReadProcessMemory(
        process: *mut c_void,
        base_address: *const c_void,
        buffer: *mut c_void,
        size: usize,
        bytes_read: *mut usize,
    ) -> i32;
    fn CloseHandle(handle: *mut c_void) -> i32;
}

struct ProcessHandle(*mut c_void);

impl ProcessHandle {
    fn open(process_id: u32) -> Self {
        let handle =
            unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, process_id) };
        assert!(
            !handle.is_null(),
            "OpenProcess failed for the spawned child: {}",
            io::Error::last_os_error()
        );
        Self(handle)
    }
}

impl Drop for ProcessHandle {
    fn drop(&mut self) {
        let _closed = unsafe { CloseHandle(self.0) };
    }
}

struct ChildGuard {
    child: Child,
    stdout: Receiver<io::Result<String>>,
}

impl ChildGuard {
    fn id(&self) -> u32 {
        self.child.id()
    }

    fn next_line(&self) -> String {
        match self.stdout.recv_timeout(STARTUP_TIMEOUT) {
            Ok(Ok(line)) => line,
            Ok(Err(error)) => panic!("failed reading spawned child stdout: {error}"),
            Err(RecvTimeoutError::Timeout) => panic!("timed out waiting for child startup output"),
            Err(RecvTimeoutError::Disconnected) => {
                panic!("child stdout closed before startup completed")
            }
        }
    }

    fn wait_for_exit(&mut self) -> ExitStatus {
        let deadline = Instant::now() + STARTUP_TIMEOUT;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < deadline, "child did not exit in time");
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn drain_stdout(&self) -> Vec<String> {
        let deadline = Instant::now() + STARTUP_TIMEOUT;
        let mut lines = Vec::new();
        loop {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .expect("timed out draining child stdout");
            match self.stdout.recv_timeout(remaining) {
                Ok(Ok(line)) => lines.push(line),
                Ok(Err(error)) => panic!("failed reading spawned child stdout: {error}"),
                Err(RecvTimeoutError::Timeout) => panic!("timed out draining child stdout"),
                Err(RecvTimeoutError::Disconnected) => return lines,
            }
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _killed = self.child.kill();
        }
        let _waited = self.child.wait();
    }
}

#[derive(Clone, Copy)]
struct EnclaveRegion {
    base: usize,
    end: usize,
}

#[derive(Clone, Copy)]
struct Needles<'a> {
    seed: &'a [u8],
    private64: &'a [u8],
    negative_control: &'a [u8],
}

#[derive(Default)]
struct ScanReport {
    seed_found: bool,
    private64_found: bool,
    negative_control_found: bool,
    regions_read: usize,
    bytes_read: usize,
    enclave_regions_read: usize,
}

fn unique_id(label: &str) -> String {
    let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{label}-{}-{nonce}-{sequence}", std::process::id())
}

fn unique_endpoint(label: &str) -> String {
    format!(r"\\.\pipe\wsecret-agent-test-{}", unique_id(label))
}

fn nonexistent_image(label: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("{}.dll", unique_id(label)));
    assert!(
        !path.exists(),
        "the supposedly nonexistent enclave image already exists"
    );
    path
}

fn spawn_agent(pipe: &str, custody: &str, image: &Path, report_region: bool) -> ChildGuard {
    let mut command = Command::new(env!("CARGO_BIN_EXE_wsecret-agent"));
    command
        .arg("--pipe")
        .arg(pipe)
        .arg("--custody")
        .arg(custody)
        .arg("--enclave-image")
        .arg(image)
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if report_region {
        command.arg("--report-enclave-region");
    }

    let mut child = command.spawn().unwrap();
    let stdout = child.stdout.take().unwrap();
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            if sender.send(line).is_err() {
                break;
            }
        }
    });
    ChildGuard {
        child,
        stdout: receiver,
    }
}

fn connect(path: &str) -> Agent<PipeTransport> {
    Agent::connect_checked(path)
        .unwrap()
        .with_timeout(CLIENT_TIMEOUT)
}

fn parse_enclave_region(line: &str) -> EnclaveRegion {
    let encoded = line
        .strip_prefix("wsecret-agent enclave-region=0x")
        .expect("missing enclave region diagnostic");
    let (base, size) = encoded
        .split_once(":0x")
        .expect("malformed enclave region diagnostic");
    let base = usize::from_str_radix(base, 16).expect("invalid enclave base");
    let size = usize::from_str_radix(size, 16).expect("invalid enclave size");
    assert!(size != 0, "enclave region must not be empty");
    let end = base.checked_add(size).expect("enclave region overflow");
    EnclaveRegion { base, end }
}

fn record_matches(data: &[u8], needles: &Needles<'_>, report: &mut ScanReport) {
    for offset in 0..data.len() {
        let tail = &data[offset..];
        if !report.seed_found && tail.starts_with(needles.seed) {
            report.seed_found = true;
        }
        if !report.private64_found && tail.starts_with(needles.private64) {
            report.private64_found = true;
        }
        if !report.negative_control_found && tail.starts_with(needles.negative_control) {
            report.negative_control_found = true;
        }
    }
}

fn scan_region(
    process: *mut c_void,
    base: usize,
    region_size: usize,
    needles: &Needles<'_>,
    scratch: &mut [u8],
    report: &mut ScanReport,
) -> bool {
    let mut offset = 0usize;
    let mut carried = 0usize;
    let mut region_was_read = false;

    while offset < region_size {
        let requested = READ_CHUNK_SIZE.min(region_size - offset);
        let mut bytes_read = 0usize;
        let address = base.checked_add(offset).expect("region address overflow");
        // A failed call can still return a readable prefix. Scan exactly the
        // reported bytes; a zero-byte failure ends this region without spinning.
        let _status = unsafe {
            ReadProcessMemory(
                process,
                address as *const c_void,
                scratch[carried..].as_mut_ptr().cast::<c_void>(),
                requested,
                &mut bytes_read,
            )
        };
        assert!(
            bytes_read <= requested,
            "ReadProcessMemory reported an invalid byte count"
        );
        if bytes_read == 0 {
            break;
        }

        let end = carried + bytes_read;
        record_matches(&scratch[..end], needles, report);
        report.bytes_read += bytes_read;
        region_was_read = true;
        offset += bytes_read;

        // Preserve enough tail bytes for seed and seed||public matches that
        // straddle adjacent reads. No match is assembled across a failed read.
        carried = CARRY_SIZE.min(end);
        scratch.copy_within(end - carried..end, 0);
    }

    region_was_read
}

fn scan_child(
    process_id: u32,
    needles: &Needles<'_>,
    enclave: Option<EnclaveRegion>,
) -> ScanReport {
    let process = ProcessHandle::open(process_id);
    let mut report = ScanReport::default();
    let mut scratch = vec![0u8; READ_CHUNK_SIZE + CARRY_SIZE];
    let mut address = 0usize;

    loop {
        let mut information = MaybeUninit::<MemoryBasicInformation>::uninit();
        let returned = unsafe {
            VirtualQueryEx(
                process.0,
                address as *const c_void,
                information.as_mut_ptr(),
                size_of::<MemoryBasicInformation>(),
            )
        };
        if returned == 0 {
            break;
        }
        assert_eq!(
            returned,
            size_of::<MemoryBasicInformation>(),
            "VirtualQueryEx returned an unexpected layout size"
        );
        let information = unsafe { information.assume_init() };
        let base = information.base_address as usize;
        let Some(end) = base.checked_add(information.region_size) else {
            break;
        };
        if end <= address {
            break;
        }

        let committed = information.state == MEM_COMMIT;
        let readable = information.protect & (PAGE_NOACCESS | PAGE_GUARD) == 0;
        let overlaps_enclave = enclave
            .is_some_and(|region| base < region.end && region.base < end && committed && readable);
        if committed && readable {
            let was_read = scan_region(
                process.0,
                base,
                information.region_size,
                needles,
                &mut scratch,
                &mut report,
            );
            if was_read {
                report.regions_read += 1;
                if overlaps_enclave {
                    report.enclave_regions_read += 1;
                }
            }
        }
        address = end;
    }

    report
}

fn verify_signature(key: &SshKey, challenge: &[u8], blob: &[u8]) {
    let (algorithm, signature) = proto::split_signature_blob(blob).unwrap();
    assert_eq!(algorithm, "ssh-ed25519");
    let public: [u8; 32] = key.public_key().unwrap().try_into().unwrap();
    let verifying = VerifyingKey::from_bytes(&public).unwrap();
    let signature: &[u8; 64] = signature.try_into().unwrap();
    verifying
        .verify(challenge, &Signature::from_bytes(signature))
        .unwrap();
}

fn assert_real_absent_scan(report: &ScanReport) {
    assert!(
        report.regions_read != 0,
        "scan did not read any committed child region"
    );
    assert!(
        report.bytes_read != 0,
        "scan did not read any child memory bytes"
    );
    assert!(
        !report.seed_found,
        "private seed was visible in child memory"
    );
    assert!(
        !report.private64_found,
        "private seed||public blob was visible in child memory"
    );
    assert!(
        !report.negative_control_found,
        "never-used negative control appeared in child memory"
    );
    assert_eq!(
        report.enclave_regions_read, 0,
        "a readable committed region overlapping the enclave was read"
    );
}

#[test]
fn auto_fallback_exposes_seed_in_child_host_memory() {
    let pipe = unique_endpoint("l1-fallback");
    let image = nonexistent_image("wsecret-missing-auto-enclave");
    let child = spawn_agent(&pipe, "auto", &image, false);
    assert_eq!(
        child.next_line(),
        format!("wsecret-agent listening on {pipe}")
    );
    assert_eq!(
        child.next_line(),
        "wsecret-agent custody=host-memory (L1; same-user key-reading and silent-signing risk)"
    );

    let key = SshKey::generate_ed25519(&unique_id("l1-key")).unwrap();
    let negative = SshKey::generate_ed25519(&unique_id("l1-negative")).unwrap();
    assert!(
        key.private_blob[..32] != negative.private_blob[..32],
        "negative control collided with the test seed"
    );
    let needles = Needles {
        seed: &key.private_blob[..32],
        private64: &key.private_blob,
        negative_control: &negative.private_blob[..32],
    };
    let mut client = connect(&pipe);
    client.add_identity(&key).unwrap();

    // A complete request after ADD proves the private request frame and dispatch
    // buffers have been dropped without relying on timing or sleeps.
    let identities = client.identities().unwrap();
    assert_eq!(identities.len(), 1);
    assert_eq!(identities[0].public_blob, key.public_blob);

    let report = scan_child(child.id(), &needles, None);
    assert!(
        report.regions_read != 0,
        "scan did not read any committed child region"
    );
    assert!(
        report.bytes_read != 0,
        "scan did not read any child memory bytes"
    );
    assert!(
        report.seed_found,
        "L1 positive control did not find the private seed"
    );
    assert!(
        !report.negative_control_found,
        "never-used negative control appeared in child memory"
    );
}

#[test]
#[ignore = "requires a test-signed VBS enclave image"]
fn vbs_enclave_excludes_private_material_from_child_host_memory() {
    let image = std::env::var_os("WSECRET_TEST_ENCLAVE_DLL")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .expect("WSECRET_TEST_ENCLAVE_DLL must name a test-signed VBS enclave image");
    let pipe = unique_endpoint("l2-enclave");
    let child = spawn_agent(&pipe, "enclave", &image, true);
    assert_eq!(
        child.next_line(),
        format!("wsecret-agent listening on {pipe}")
    );
    assert_eq!(
        child.next_line(),
        "wsecret-agent custody=vbs-enclave (L2; volatile, no Hello or persistence)"
    );
    let region = parse_enclave_region(&child.next_line());

    let key = SshKey::generate_ed25519(&unique_id("l2-key")).unwrap();
    let negative = SshKey::generate_ed25519(&unique_id("l2-negative")).unwrap();
    assert!(
        key.private_blob[..32] != negative.private_blob[..32],
        "negative control collided with the test seed"
    );
    let needles = Needles {
        seed: &key.private_blob[..32],
        private64: &key.private_blob,
        negative_control: &negative.private_blob[..32],
    };
    let mut client = connect(&pipe);
    client.add_identity(&key).unwrap();

    // This is both the ADD quiescence barrier and the list half of list/sign.
    let identities = client.identities().unwrap();
    assert_eq!(identities.len(), 1);
    assert_eq!(identities[0].public_blob, key.public_blob);
    assert_real_absent_scan(&scan_child(child.id(), &needles, Some(region)));

    let challenge = b"wsecret disposable L2 signing challenge";
    let signature = client.sign(&key.public_blob, challenge, 0).unwrap();
    verify_signature(&key, challenge, &signature);
    assert_real_absent_scan(&scan_child(child.id(), &needles, Some(region)));

    client.remove_identity(&key.public_blob).unwrap();
    assert!(client.identities().unwrap().is_empty());
    assert_real_absent_scan(&scan_child(child.id(), &needles, Some(region)));
}

#[test]
fn required_enclave_with_missing_image_fails_closed() {
    let pipe = unique_endpoint("l2-fail-closed");
    let image = nonexistent_image("wsecret-missing-required-enclave");
    let mut child = spawn_agent(&pipe, "enclave", &image, false);
    let status = child.wait_for_exit();
    let stdout = child.drain_stdout();
    assert!(!status.success(), "required enclave startup succeeded");
    assert!(
        !stdout.iter().any(|line| line.contains("listening")),
        "failed required-enclave startup announced a listening endpoint"
    );
    assert!(
        PipeTransport::connect(&pipe, Duration::from_millis(100)).is_err(),
        "failed required-enclave startup left a connectable agent endpoint"
    );
}
