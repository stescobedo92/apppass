//! Mutual exclusion between apppass processes that change the vault.
//!
//! The credential store has no transactions: reading the index, changing it and writing it
//! back are three separate operations. Two processes doing that at the same time would each
//! write what they read plus their own change, and one of the changes would be lost. Every
//! such sequence therefore runs while holding this lock.
//!
//! The lock is a lock on an empty file, taken with the operating system's file locking, so
//! it is released even if the process holding it dies.

use crate::app::error::AppResult;

/// Held while the vault is being changed. Dropping it releases the lock.
///
/// A second lock must never be requested while one is held by the same process: the request
/// would wait for itself.
pub struct VaultLock {
    #[cfg(not(test))]
    _file: std::fs::File,
}

/// Waits for the lock and returns it.
///
/// Unit tests work on a store that is private to their thread, so there is nothing to
/// exclude and no file is involved.
#[cfg(test)]
pub fn acquire() -> AppResult<VaultLock> {
    Ok(VaultLock {})
}

/// Waits for the lock and returns it.
///
/// # Errors
///
/// [`crate::app::error::AppError::Busy`] if another process keeps the vault locked for too
/// long; [`crate::app::error::AppError::File`] if the lock file cannot be used.
#[cfg(not(test))]
pub fn acquire() -> AppResult<VaultLock> {
    use crate::app::error::AppError;
    use std::fs::{OpenOptions, TryLockError};
    use std::time::{Duration, Instant};

    /// Changes to the vault take milliseconds; waiting this long means something is stuck.
    const WAIT_LIMIT: Duration = Duration::from_secs(15);
    const RETRY_EVERY: Duration = Duration::from_millis(15);

    let path = files::lock_file()?;
    let shown = path.display().to_string();
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .map_err(|error| AppError::file(&shown, error))?;

    let started = Instant::now();
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(VaultLock { _file: file }),
            Err(TryLockError::WouldBlock) if started.elapsed() < WAIT_LIMIT => std::thread::sleep(RETRY_EVERY),
            Err(TryLockError::WouldBlock) => return Err(AppError::Busy),
            Err(TryLockError::Error(error)) => return Err(AppError::file(&shown, error)),
        }
    }
}

mod files {
    use std::path::PathBuf;

    /// The directory that holds the lock file. It must be private to the current user:
    /// a directory other users can write to would let them hold the lock forever, or plant
    /// a link where the lock file is expected. There is deliberately no fallback to a shared
    /// temporary directory; `None` means the environment names no private directory.
    ///
    /// `var` looks an environment variable up; only absolute paths are accepted.
    #[cfg_attr(feature = "test-store", allow(dead_code))] // a test build locks inside its store
    pub fn user_dir(var: impl Fn(&str) -> Option<PathBuf>) -> Option<PathBuf> {
        let dir_from = |name: &str| var(name).filter(|dir| dir.is_absolute());

        #[cfg(windows)]
        let base = dir_from("LOCALAPPDATA");
        #[cfg(target_os = "macos")]
        let base = dir_from("HOME").map(|home| home.join("Library").join("Application Support"));
        #[cfg(all(unix, not(target_os = "macos")))]
        let base = dir_from("XDG_RUNTIME_DIR")
            .or_else(|| dir_from("XDG_STATE_HOME"))
            .or_else(|| dir_from("HOME").map(|home| home.join(".local").join("state")));
        #[cfg(not(any(windows, unix)))]
        let base: Option<PathBuf> = None;

        base.map(|dir| dir.join("apppass"))
    }

    #[cfg(not(test))]
    pub use on_disk::lock_file;

    #[cfg(not(test))]
    mod on_disk {
        use crate::app::error::{AppError, AppResult};
        use std::path::PathBuf;

        const LOCK_FILE: &str = "vault.lock";

        /// The lock file, inside a directory that only the current user can write to.
        pub fn lock_file() -> AppResult<PathBuf> {
            let dir = lock_dir()?;
            create_private_dir(&dir).map_err(|error| AppError::file(&dir.display().to_string(), error))?;
            Ok(dir.join(LOCK_FILE))
        }

        /// A test build locks inside its own store directory, so that every test vault has
        /// its own lock.
        #[cfg(feature = "test-store")]
        fn lock_dir() -> AppResult<PathBuf> {
            crate::app::teststore::ensure_installed();
            Ok(PathBuf::from(std::env::var_os(crate::app::teststore::file::STORE_DIR_VAR).unwrap_or_default()))
        }

        #[cfg(not(feature = "test-store"))]
        fn lock_dir() -> AppResult<PathBuf> {
            super::user_dir(|name| std::env::var_os(name).map(PathBuf::from)).ok_or_else(|| {
                AppError::file(
                    "the vault lock",
                    std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "no directory private to the current user is known (LOCALAPPDATA on Windows, HOME elsewhere)",
                    ),
                )
            })
        }

        #[cfg(unix)]
        fn create_private_dir(dir: &std::path::Path) -> std::io::Result<()> {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)
        }

        #[cfg(not(unix))]
        fn create_private_dir(dir: &std::path::Path) -> std::io::Result<()> {
            std::fs::create_dir_all(dir)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::files::user_dir;
    use std::path::PathBuf;

    /// An environment with exactly these variables.
    fn env<'a>(variables: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<PathBuf> + 'a {
        move |name| variables.iter().find(|(key, _)| *key == name).map(|(_, value)| PathBuf::from(value))
    }

    #[test]
    fn without_a_private_directory_there_is_no_lock_directory_at_all() {
        // In particular there is no fallback to the shared temporary directory, where another
        // user could squat on the lock.
        assert_eq!(user_dir(env(&[])), None);
        assert_eq!(user_dir(env(&[("TMP", "/tmp"), ("TEMP", "/tmp"), ("TMPDIR", "/tmp"), ("USER", "alice")])), None);
    }

    #[test]
    fn a_relative_directory_is_not_trusted() {
        assert_eq!(
            user_dir(env(&[("LOCALAPPDATA", "relative"), ("HOME", "relative"), ("XDG_RUNTIME_DIR", ".")])),
            None
        );
    }

    #[cfg(windows)]
    #[test]
    fn on_windows_the_lock_lives_in_the_local_application_data_of_the_user() {
        let dir = user_dir(env(&[("LOCALAPPDATA", r"C:\Users\alice\AppData\Local")]));

        assert_eq!(dir, Some(PathBuf::from(r"C:\Users\alice\AppData\Local\apppass")));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn on_macos_the_lock_lives_in_the_application_support_of_the_user() {
        let dir = user_dir(env(&[("HOME", "/Users/alice")]));

        assert_eq!(dir, Some(PathBuf::from("/Users/alice/Library/Application Support/apppass")));
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn on_linux_the_runtime_directory_is_preferred_and_home_is_the_last_resort() {
        let home = [("HOME", "/home/alice")];
        let both = [("HOME", "/home/alice"), ("XDG_RUNTIME_DIR", "/run/user/1000")];

        assert_eq!(user_dir(env(&both)), Some(PathBuf::from("/run/user/1000/apppass")));
        assert_eq!(user_dir(env(&home)), Some(PathBuf::from("/home/alice/.local/state/apppass")));
    }
}
