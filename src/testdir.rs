//! Scratch directories for tests, under the system temp directory, that
//! remove themselves when the test that asked for them ends, whether it
//! passed or failed.
//!
//! The test harness runs every test on a thread of its own, so the
//! directories are kept in a thread-local guard: its `Drop` runs when that
//! thread ends, after a panic too, and removes each one. Helpers that hand a
//! test only a `Db` or a path therefore need no guard of their own.

use std::cell::RefCell;
use std::path::{Component, Path, PathBuf};

/// The directories this thread's test made; removed when the thread ends.
struct Cleanup(Vec<PathBuf>);

impl Drop for Cleanup {
    fn drop(&mut self) {
        for dir in self.0.drain(..) {
            // A test may name a single file (a backup) rather than a directory.
            if std::fs::remove_dir_all(&dir).is_err() {
                let _ = std::fs::remove_file(&dir);
            }
        }
    }
}

thread_local! {
    static DIRS: RefCell<Cleanup> = const { RefCell::new(Cleanup(Vec::new())) };
}

/// `std::env::temp_dir().join(name)`, with the top directory of `name`
/// removed when the calling test ends. Nothing is created here.
pub fn temp(name: impl AsRef<Path>) -> PathBuf {
    let name = name.as_ref();
    let top = match name.components().next() {
        Some(Component::Normal(top)) => std::env::temp_dir().join(top),
        _ => panic!(
            "a test directory must be a relative name: {}",
            name.display()
        ),
    };
    let _ = DIRS.try_with(|dirs| {
        let mut dirs = dirs.borrow_mut();
        if !dirs.0.contains(&top) {
            dirs.0.push(top);
        }
    });
    std::env::temp_dir().join(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_directory_goes_when_its_test_thread_ends_even_after_a_panic() {
        let made = std::thread::spawn(|| {
            let dir = temp(format!("lore-testdir-self-{}/inner", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("file"), b"x").unwrap();
            dir.parent().unwrap().to_path_buf()
        })
        .join()
        .unwrap();
        assert!(!made.exists());

        let top = std::env::temp_dir().join(format!("lore-testdir-panic-{}", std::process::id()));
        let result = std::thread::spawn(|| {
            let dir = temp(format!("lore-testdir-panic-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            panic!("the test failed");
        })
        .join();
        assert!(result.is_err());
        assert!(!top.exists());
    }
}
