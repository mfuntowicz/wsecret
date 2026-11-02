//! Live integration tests: the real agent, the real mutex, the real registry,
//! real DPAPI and the real binary.
//!
//! `PROJECT.md` §4: "Live integrations must be written so they add exactly one
//! clearly-named key and remove it in a `Drop` guard, and skip with a printed
//! reason if the agent is unavailable." Every test here follows that rule, and
//! every test asserts that the keys it did **not** add are still there afterwards
//! — there is one pre-existing key on the development machine and it must survive.
//!
//! Skip conditions, all printed:
//!
//! * the `ssh-agent` service is not running (or the pipe is not reachable),
//! * the registry is not writable,
//! * DPAPI refuses (a stripped-down or non-Windows host),
//! * the file DACL cannot be read.

// Tests may unwrap freely; the library must not.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use wsecret_core::{Entry, Store};
use wsecret_session::push::{AgentOps, PipeAgent};
use wsecret_session::{autostart, sys, Error, MUTEX_NAME};
use wsecret_ssh::{proto, SshKey};

/// The passphrase every temporary store in these tests uses.
const PASSPHRASE: &[u8] = b"wsecret-session-integration";

/// Serialises the tests that add keys to the one machine-wide agent.
///
/// The agent has a single global key list, so two tests that measure "how many
/// keys are there before and after" would see each other's keys and fail for no
/// good reason. Every agent test takes this lock; a poisoned lock is reused (the
/// tests are independent, so a panic in one must not fail the others).
fn agent_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    match LOCK.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// A temporary directory that cleans itself up.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> TempDir {
        let path =
            std::env::temp_dir().join(format!("wsecret-session-it-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("temp dir");
        TempDir(path)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The agent, or a printed reason to skip.
fn agent() -> Option<PipeAgent> {
    let mut agent = PipeAgent::new();
    match agent.identities() {
        Ok(_) => Some(agent),
        Err(error) => {
            println!("skipped: the ssh-agent is not available ({error})");
            None
        }
    }
}

/// A key that is clearly ours, with a `Drop` guard that removes it again.
struct SelfTestKey {
    agent: PipeAgent,
    public_blob: Vec<u8>,
    removed: bool,
}

impl SelfTestKey {
    /// Push one freshly generated key and remember its public blob.
    fn push(agent: PipeAgent, comment: &str) -> Option<SelfTestKey> {
        let key = match SshKey::generate_ed25519(comment) {
            Ok(key) => key,
            Err(error) => {
                println!("skipped: cannot generate a test key ({error})");
                return None;
            }
        };
        let public_blob = key.public_blob.clone();
        let mut agent = agent;
        if let Err(error) = agent.add(&key) {
            println!("skipped: cannot push a test key ({error})");
            return None;
        }
        Some(SelfTestKey {
            agent,
            public_blob,
            removed: false,
        })
    }

    fn remove(&mut self) -> bool {
        let ok = self.agent.remove(&self.public_blob).is_ok();
        self.removed = ok;
        ok
    }
}

impl Drop for SelfTestKey {
    fn drop(&mut self) {
        if !self.removed {
            let _ = self.agent.remove(&self.public_blob);
        }
    }
}

/// A store with a passphrase and `keys` SSH keys.
fn store_with_keys(dir: &TempDir, keys: usize) -> PathBuf {
    let path = dir.join("store");
    let mut store = Store::create(&path, wsecret_core::format::MIN_OPSLIMIT).expect("create store");
    let store_key = store.unlock(PASSPHRASE);
    for index in 0..keys {
        let key = SshKey::generate_ed25519(&format!("wsecret-session-it-{index}")).expect("keygen");
        let public_key = key.public_key().expect("public key");
        let mut body = proto::encode_add_identity(
            &key.ktype,
            public_key,
            &key.private_blob,
            &key.comment,
            None,
        )
        .expect("encode");
        body.remove(0);
        store
            .insert(
                &store_key,
                &Entry::new(format!("ssh/it{index}").as_bytes(), &body).expect("entry"),
            )
            .expect("insert");
    }
    path
}

#[test]
fn the_live_agent_accepts_our_key_and_keeps_the_others() {
    let _serial = agent_lock();
    let Some(mut agent) = agent() else {
        return;
    };
    let before = agent.identities().expect("identities");
    let mut key = match SelfTestKey::push(agent, "wsecret-session-selftest-add") {
        Some(key) => key,
        None => return,
    };
    let during = key.agent.identities().expect("identities");
    assert_eq!(during.len(), before.len() + 1, "exactly one key was added");
    assert!(during.iter().any(|blob| blob == &key.public_blob));
    // Every pre-existing key is still there.
    for blob in &before {
        assert!(
            during.iter().any(|held| held == blob),
            "a foreign key vanished"
        );
    }

    assert!(key.remove(), "the test key must be removable");
    let after = key.agent.identities().expect("identities");
    assert_eq!(after.len(), before.len(), "back to the baseline");
    assert!(!after.iter().any(|blob| blob == &key.public_blob));
    for blob in &before {
        assert!(after.iter().any(|held| held == blob));
    }
}

#[test]
fn the_push_engine_evicts_only_what_it_pushed() {
    let _serial = agent_lock();
    let Some(mut agent) = agent() else {
        return;
    };
    let before = agent.identities().expect("identities");
    let dir = TempDir::new("engine");
    let path = store_with_keys(&dir, 1);

    let store = Store::open(&path).expect("open");
    let store_key = store.unlock(PASSPHRASE);
    let keys = wsecret_session::keys::collect(&store, &store_key).expect("collect");
    assert_eq!(keys.len(), 1);
    let ours = keys[0].public_blob().to_vec();
    drop(store);

    let mut engine = wsecret_session::PushEngine::new();
    let pushed = engine
        .load(&mut agent, &keys, &wsecret_session::Logger::silent())
        .expect("load");
    assert_eq!(pushed, 1);
    let during = agent.identities().expect("identities");
    assert_eq!(during.len(), before.len() + 1);

    let evicted = engine.evict(&mut agent).expect("evict");
    assert_eq!(evicted, 1);
    let after = agent.identities().expect("identities");
    assert_eq!(after.len(), before.len(), "back to the baseline");
    assert!(!after.iter().any(|blob| blob == &ours));
    for blob in &before {
        assert!(
            after.iter().any(|held| held == blob),
            "a foreign key vanished"
        );
    }
    // A second evict is a no-op success.
    assert_eq!(engine.evict(&mut agent).expect("evict"), 0);
}

#[test]
fn the_single_instance_mutex_refuses_a_second_helper() {
    let first = match sys::SingleInstance::acquire(MUTEX_NAME) {
        Ok(instance) => instance,
        Err(error) => {
            println!("skipped: cannot create the mutex ({error})");
            return;
        }
    };
    match sys::SingleInstance::acquire(MUTEX_NAME) {
        Err(Error::AlreadyRunning) => {}
        Ok(_) => panic!("a second instance must be refused"),
        Err(other) => panic!("unexpected error: {other}"),
    }
    drop(first);
    // Once released, the name is free again.
    match sys::SingleInstance::acquire(MUTEX_NAME) {
        Ok(instance) => drop(instance),
        Err(error) => println!("skipped: the mutex name is still held ({error})"),
    }
}

#[test]
fn the_autostart_value_round_trips_under_a_test_name() {
    // A test-only value name: this can never clobber the user's real entry.
    let value = format!("wsecret-session-selftest-{}", std::process::id());
    let command = r#""C:\nowhere\wsecret-session.exe" --store "C:\nowhere\.secret""#;
    if let Err(error) = autostart::install_as(&value, command) {
        println!("skipped: the registry is not writable ({error})");
        return;
    }
    let read = autostart::status_of(&value).expect("read back");
    assert_eq!(read.as_deref(), Some(command));
    let removed = autostart::uninstall_value(&value).expect("remove");
    assert!(removed);
    assert_eq!(autostart::status_of(&value).expect("read back"), None);
    // Removing it again reports "was not there" instead of failing.
    assert!(!autostart::uninstall_value(&value).expect("remove again"));
}

#[test]
fn dpapi_round_trips_and_the_private_file_gets_an_owner_only_dacl() {
    let plain = b"a 32-byte store key goes here....";
    let cipher = match sys::dpapi_protect(plain) {
        Ok(cipher) => cipher,
        Err(error) => {
            println!("skipped: DPAPI is not available ({error})");
            return;
        }
    };
    assert_ne!(&cipher[..], &plain[..], "the blob must be encrypted");
    let back = sys::dpapi_unprotect(&cipher).expect("unprotect");
    assert_eq!(&back[..], &plain[..]);

    let dir = TempDir::new("dacl");
    let path = dir.join("store.unlock.dpapi");
    if let Err(error) = sys::write_private_file(&path, &cipher) {
        println!("skipped: cannot create a private file ({error})");
        return;
    }
    assert_eq!(std::fs::read(&path).expect("read back"), cipher);
    match sys::file_dacl_sddl(&path) {
        Ok(sddl) => {
            // D14: owner, SYSTEM and Administrators only, and protected from
            // inheritance.
            assert!(
                sddl.starts_with("D:P"),
                "the DACL must be protected: {sddl}"
            );
            assert!(sddl.contains(";;;OW)"), "the owner must be present: {sddl}");
            assert!(sddl.contains(";;;SY)"), "SYSTEM must be present: {sddl}");
            assert!(
                sddl.contains(";;;BA)"),
                "Administrators must be present: {sddl}"
            );
            assert!(
                !sddl.contains(";;;AU)") && !sddl.contains(";;;WD)"),
                "no broad principal may be granted access: {sddl}"
            );
        }
        Err(error) => println!("skipped: cannot read the DACL ({error})"),
    }
}

#[test]
fn the_binary_unlocks_pushes_prints_and_evicts() {
    let _serial = agent_lock();
    let Some(mut agent) = agent() else {
        return;
    };
    let before = agent.identities().expect("identities");
    drop(agent);

    let dir = TempDir::new("once");
    let path = store_with_keys(&dir, 1);
    let exe = env!("CARGO_BIN_EXE_wsecret-session");
    let mut child = match Command::new(exe)
        .args(["--no-tray", "--once", "--store"])
        .arg(&path)
        .env("SECRET_NO_CONSOLE", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(error) => {
            println!("skipped: cannot run {exe} ({error})");
            return;
        }
    };
    if let Some(mut stdin) = child.stdin.take() {
        // The passphrase, exactly as the CLI is fed it.
        let _ = stdin.write_all(PASSPHRASE);
        let _ = stdin.write_all(b"\n");
    }
    let output = child.wait_with_output().expect("wait");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    // The "another instance is already running" note goes to stderr (it is a log
    // line), so both streams have to be checked — otherwise this test fails for the
    // wrong reason whenever another test holds the single-instance mutex.
    if stdout.contains("already running") || stderr.contains("already running") {
        println!("skipped: a wsecret-session helper is running in this session");
        return;
    }
    assert!(
        output.status.success(),
        "exit {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status.code()
    );
    assert!(stdout.contains("unlocked with passphrase"), "{stdout}");
    assert!(stdout.contains("loaded 1 key"), "{stdout}");
    assert!(stdout.contains("agent identities ("));
    assert!(stdout.contains("[wsecret:ssh/it0]"), "{stdout}");
    assert!(stdout.contains("evicted 1 key"), "{stdout}");
    // Nothing about the passphrase or the private key may reach the output.
    assert!(!stdout.contains("wsecret-session-integration"));
    assert!(!stderr.contains("wsecret-session-integration"));

    // The key is gone again and the user's own keys are untouched.
    let mut agent = PipeAgent::new();
    let after = agent.identities().expect("identities");
    assert_eq!(after.len(), before.len(), "the pushed key must be evicted");
    for blob in &before {
        assert!(
            after.iter().any(|held| held == blob),
            "a foreign key vanished"
        );
    }
}

#[test]
fn a_second_once_run_is_refused_while_the_mutex_is_held() {
    let dir = TempDir::new("mutex");
    let path = store_with_keys(&dir, 1);
    let exe = env!("CARGO_BIN_EXE_wsecret-session");
    let instance = match sys::SingleInstance::acquire(MUTEX_NAME) {
        Ok(instance) => instance,
        Err(error) => {
            println!("skipped: cannot create the mutex ({error})");
            return;
        }
    };
    let output = Command::new(exe)
        .args(["--no-tray", "--once", "--store"])
        .arg(&path)
        .env("SECRET_NO_CONSOLE", "1")
        .stdin(Stdio::null())
        .output();
    let output = match output {
        Ok(output) => output,
        Err(error) => {
            println!("skipped: cannot run {exe} ({error})");
            return;
        }
    };
    drop(instance);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "a second instance exits 0, not with an error: {stderr}"
    );
    assert!(
        stderr.contains("already running"),
        "the user must be told why nothing happened: {stderr}"
    );
}

#[test]
fn the_unlock_blob_is_written_next_to_the_store_and_binds_the_header() {
    let dir = TempDir::new("enrol");
    let path = store_with_keys(&dir, 0);
    let store = Store::open(&path).expect("open");
    let key = store.unlock(PASSPHRASE);
    let blob = match wsecret_session::DpapiProvider::enrol(&store, &key) {
        Ok(blob) => blob,
        Err(error) => {
            println!("skipped: DPAPI is not available ({error})");
            return;
        }
    };
    assert_eq!(blob, wsecret_session::unlock::blob_path(&path));
    assert!(blob.is_file());
    assert!(
        wsecret_session::unlock::is_enrolled(&path),
        "the tier selector must now pick DPAPI"
    );
    // The DPAPI tier reads it back and returns the same key.
    let mut provider = wsecret_session::DpapiProvider::for_store(&path);
    let unlocked = wsecret_session::UnlockProvider::unlock(&mut provider, &store).expect("unlock");
    assert_eq!(unlocked.as_bytes(), key.as_bytes());

    // A different store must not open with this blob.
    let other_path = dir.join("other");
    let other = Store::create(&other_path, wsecret_core::format::MIN_OPSLIMIT).expect("create");
    let mut foreign = wsecret_session::DpapiProvider::for_store(&path);
    match wsecret_session::UnlockProvider::unlock(&mut foreign, &other) {
        Err(Error::SealedBlob(_)) => {}
        other => panic!("a swapped store must be refused, got {other:?}"),
    }
    // The blob is not the raw key.
    let raw = std::fs::read(&blob).expect("read blob");
    assert!(
        !raw.windows(32).any(|window| window == key.as_bytes()),
        "the raw store key must never be written"
    );
    drop(store);
    drop(other);
    let _ = Path::new(&blob);
}
