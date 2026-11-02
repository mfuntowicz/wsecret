//! Test-only helpers: throw-away directories for real store files.
//!
//! Deliberately not a dependency: a unique directory under the OS temp dir is
//! all these tests need, and the workspace rule is "no new crates".

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};

/// A temporary directory, removed (best effort) when dropped.
pub(crate) struct TestDir {
    path: PathBuf,
}

impl TestDir {
    /// Create a unique directory named after `tag`.
    pub(crate) fn new(tag: &str) -> TestDir {
        crate::init();
        let mut random = [0u8; 8];
        hydrogen_sys::random_buf(&mut random);
        let suffix: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let path = std::env::temp_dir().join(format!(
            "wsecret-core-{tag}-{}-{suffix}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        TestDir { path }
    }

    /// The directory itself.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// A path inside the directory.
    pub(crate) fn file(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_and_removes() {
        let dir = TestDir::new("testutil");
        assert!(dir.path().is_dir());
        let file = dir.file("x");
        std::fs::write(&file, b"hi").unwrap();
        let path = dir.path().to_path_buf();
        drop(dir);
        assert!(!path.exists(), "Drop must clean up");
    }
}
