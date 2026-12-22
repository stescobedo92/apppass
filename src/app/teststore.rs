//! Credential stores used only by the test-suite. This module is not compiled into normal
//! builds: it exists so that tests never read or write the real operating-system keyring.
//!
//! * Unit tests use [`memory`]: one private store per test thread.
//! * Integration tests run a binary built with the `test-store` feature, which uses [`file`]:
//!   one plain file per credential inside the directory named by `APPPASS_TEST_STORE`.
//!
//! Both stores can emulate two real backend conditions that matter for the application logic:
//! a maximum secret size (Windows rejects secrets over 2560 bytes in UTF-16) and a store whose
//! secrets cannot be read (a locked collection, or a denied keychain prompt).

use keyring::Error;
use std::sync::Once;

static INSTALL: Once = Once::new();

/// Installs the test credential store as the default for every entry created afterwards.
pub fn ensure_installed() {
    INSTALL.call_once(|| {
        #[cfg(test)]
        keyring::set_default_credential_builder(Box::new(memory::Builder));
        #[cfg(not(test))]
        keyring::set_default_credential_builder(Box::new(file::Builder::from_env()));
    });
}

/// A unique path in the system temporary directory, removed when the value is dropped
/// (whether a test made it a file or a directory).
/// Tests use it for the files they ask the application to write, so nothing lands in the
/// repository even when an assertion fails.
#[cfg(test)]
pub struct TempPath(std::path::PathBuf);

#[cfg(test)]
impl TempPath {
    pub fn new(name: &str) -> Self {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let unique = format!(
            "apppass-test-{}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst),
            name
        );
        Self(std::env::temp_dir().join(unique))
    }

    pub fn as_str(&self) -> &str {
        self.0.to_str().expect("temporary paths are valid UTF-8")
    }
}

#[cfg(test)]
impl Drop for TempPath {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Size of a secret as the Windows backend measures it.
fn utf16_size(secret: &[u8]) -> usize {
    String::from_utf8_lossy(secret).encode_utf16().count() * 2
}

fn too_long(limit: usize) -> Error {
    Error::TooLong("secret encoded as UTF-16".to_string(), limit as u32)
}

fn read_denied() -> Error {
    Error::NoStorageAccess("test store: reading secrets is denied".into())
}

/// How many days after today the tests say that it is.
pub fn days_later() -> u64 {
    #[cfg(test)]
    {
        memory::DAYS_LATER.with(|days| days.get())
    }
    #[cfg(not(test))]
    {
        std::env::var(file::DAYS_LATER_VAR).ok().and_then(|days| days.parse().ok()).unwrap_or(0)
    }
}

/// The size limit that the test store emulates at the moment, in bytes of UTF-16.
pub fn blob_limit() -> Option<usize> {
    #[cfg(test)]
    {
        memory::blob_limit()
    }
    #[cfg(not(test))]
    {
        std::env::var(file::BLOB_LIMIT_VAR).ok().and_then(|limit| limit.parse().ok())
    }
}

#[cfg(test)]
pub mod memory {
    use super::{read_denied, too_long, utf16_size};
    use keyring::credential::{Credential, CredentialApi, CredentialBuilderApi, CredentialPersistence};
    use keyring::{Error, Result};
    use std::any::Any;
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;

    thread_local! {
        static SECRETS: RefCell<BTreeMap<(String, String), Vec<u8>>> = const { RefCell::new(BTreeMap::new()) };
        static BLOB_LIMIT: Cell<Option<usize>> = const { Cell::new(None) };
        static IGNORE_CASE: Cell<bool> = const { Cell::new(false) };
        pub(super) static DAYS_LATER: Cell<u64> = const { Cell::new(0) };
        static DENY_READS_OF: RefCell<Option<(String, Vec<String>)>> = const { RefCell::new(None) };
        static DENY_DELETES_OF: RefCell<Option<(String, Option<String>)>> = const { RefCell::new(None) };
    }

    /// Empties this thread's store and clears every emulated condition.
    pub fn fresh() {
        super::ensure_installed();
        SECRETS.with(|s| s.borrow_mut().clear());
        BLOB_LIMIT.with(|l| l.set(None));
        IGNORE_CASE.with(|i| i.set(false));
        days_later(0);
        DENY_READS_OF.with(|d| *d.borrow_mut() = None);
        DENY_DELETES_OF.with(|d| *d.borrow_mut() = None);
        // A new store is a new vault: nothing is known about its master password.
        crate::app::vaults::reset();
        crate::app::lock::forget();
    }

    /// From now on it is `days` days after today, for this thread.
    pub fn days_later(days: u64) {
        DAYS_LATER.with(|later| later.set(days));
    }

    /// Makes every deletion under `service` fail with `NoStorageAccess`, leaving the entry
    /// where it is: a store that became unavailable between two steps of an operation.
    pub fn deny_deletes_of(service: &str) {
        DENY_DELETES_OF.with(|d| *d.borrow_mut() = Some((service.to_string(), None)));
    }

    /// Like [`deny_deletes_of`], for the one entry stored for `user` under `service`.
    pub fn deny_deleting(service: &str, user: &str) {
        DENY_DELETES_OF.with(|d| *d.borrow_mut() = Some((service.to_string(), Some(user.to_string()))));
    }

    /// Deletions work again.
    pub fn allow_deletes() {
        DENY_DELETES_OF.with(|d| *d.borrow_mut() = None);
    }

    /// The limit set with [`set_blob_limit`].
    pub fn blob_limit() -> Option<usize> {
        BLOB_LIMIT.with(Cell::get)
    }

    /// Rejects secrets larger than `limit` bytes in UTF-16, like the Windows backend does.
    #[allow(dead_code)] // hook for the regression tests that need this condition
    pub fn set_blob_limit(limit: Option<usize>) {
        BLOB_LIMIT.with(|l| l.set(limit));
    }

    /// Takes keys that differ only in their capital letters for the same one, like the Windows
    /// backend does. Call it with the store empty.
    pub fn ignore_case() {
        IGNORE_CASE.with(|i| i.set(true));
    }

    /// Whether [`ignore_case`] was called.
    pub fn ignores_case() -> bool {
        IGNORE_CASE.with(Cell::get)
    }

    /// Makes every read under `service` fail with `NoStorageAccess`, except for the users in
    /// `except`. This is what a locked collection or a denied keychain prompt looks like.
    pub fn deny_reads_of(service: &str, except: &[&str]) {
        let except = except.iter().map(|user| user.to_string()).collect();
        DENY_READS_OF.with(|d| *d.borrow_mut() = Some((service.to_string(), except)));
    }

    /// Reads work again.
    pub fn allow_reads() {
        DENY_READS_OF.with(|d| *d.borrow_mut() = None);
    }

    /// The user names stored under `service`, sorted.
    #[allow(dead_code)] // hook for the regression tests that need this condition
    pub fn users_of(service: &str) -> Vec<String> {
        SECRETS.with(|s| s.borrow().keys().filter(|(svc, _)| svc == service).map(|(_, user)| user.clone()).collect())
    }

    pub struct MemoryCredential {
        service: String,
        user: String,
    }

    impl MemoryCredential {
        fn key(&self) -> (String, String) {
            match ignores_case() {
                true => (self.service.to_lowercase(), self.user.to_lowercase()),
                false => (self.service.clone(), self.user.clone()),
            }
        }
    }

    impl CredentialApi for MemoryCredential {
        fn set_secret(&self, secret: &[u8]) -> Result<()> {
            if let Some(limit) = BLOB_LIMIT.with(Cell::get) {
                if utf16_size(secret) > limit {
                    return Err(too_long(limit));
                }
            }
            SECRETS.with(|s| s.borrow_mut().insert(self.key(), secret.to_vec()));
            Ok(())
        }

        fn get_secret(&self) -> Result<Vec<u8>> {
            let denied = DENY_READS_OF.with(|d| {
                d.borrow()
                    .as_ref()
                    .is_some_and(|(service, except)| *service == self.service && !except.contains(&self.user))
            });
            if denied {
                return Err(read_denied());
            }
            SECRETS.with(|s| s.borrow().get(&self.key()).cloned()).ok_or(Error::NoEntry)
        }

        fn delete_credential(&self) -> Result<()> {
            let denied = DENY_DELETES_OF.with(|d| {
                d.borrow().as_ref().is_some_and(|(service, user)| {
                    *service == self.service && user.as_ref().is_none_or(|user| *user == self.user)
                })
            });
            if denied {
                return Err(Error::NoStorageAccess("test store: deleting is denied".into()));
            }
            SECRETS.with(|s| s.borrow_mut().remove(&self.key())).map(|_| ()).ok_or(Error::NoEntry)
        }

        fn as_any(&self) -> &dyn Any {
            self
        }

        fn debug_fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "MemoryCredential({}, {})", self.service, self.user)
        }
    }

    pub struct Builder;

    impl CredentialBuilderApi for Builder {
        fn build(&self, _target: Option<&str>, service: &str, user: &str) -> Result<Box<Credential>> {
            Ok(Box::new(MemoryCredential { service: service.to_string(), user: user.to_string() }))
        }

        fn as_any(&self) -> &dyn Any {
            self
        }

        fn persistence(&self) -> CredentialPersistence {
            CredentialPersistence::ProcessOnly
        }
    }
}

#[cfg(not(test))]
pub mod file {
    use super::{read_denied, too_long, utf16_size};
    use keyring::credential::{Credential, CredentialApi, CredentialBuilderApi, CredentialPersistence};
    use keyring::{Error, Result};
    use std::any::Any;
    use std::path::PathBuf;

    /// Directory that replaces the credential store. Required: a `test-store` build refuses to
    /// run without it, so it can never fall back to the real keyring by accident.
    pub const STORE_DIR_VAR: &str = "APPPASS_TEST_STORE";
    /// Optional: maximum secret size in UTF-16 bytes (Windows uses 2560).
    pub const BLOB_LIMIT_VAR: &str = "APPPASS_TEST_BLOB_LIMIT";
    /// Optional: how many days after today it is.
    pub const DAYS_LATER_VAR: &str = "APPPASS_TEST_DAYS_LATER";
    /// Optional: service whose secrets cannot be read.
    pub const DENY_READS_VAR: &str = "APPPASS_TEST_DENY_READS_OF";
    /// Optional: comma-separated users that stay readable while reads are denied.
    pub const DENY_READS_EXCEPT_VAR: &str = "APPPASS_TEST_DENY_READS_EXCEPT";

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn platform_failure(error: std::io::Error) -> Error {
        Error::PlatformFailure(Box::new(error))
    }

    pub struct FileCredential {
        dir: PathBuf,
        service: String,
        user: String,
    }

    impl FileCredential {
        fn path(&self) -> PathBuf {
            self.dir.join(format!("{}.{}", hex(self.service.as_bytes()), hex(self.user.as_bytes())))
        }
    }

    impl CredentialApi for FileCredential {
        fn set_secret(&self, secret: &[u8]) -> Result<()> {
            if let Some(limit) = std::env::var(BLOB_LIMIT_VAR).ok().and_then(|v| v.parse::<usize>().ok()) {
                if utf16_size(secret) > limit {
                    return Err(too_long(limit));
                }
            }
            // Write to a temporary file and rename it into place, so that a concurrent reader
            // never sees a half-written credential. Each single operation is atomic, exactly
            // like in a real credential store; nothing spans several operations.
            let nanos =
                std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
            let temp = self.dir.join(format!(".tmp-{}-{}", std::process::id(), nanos));
            std::fs::write(&temp, secret).map_err(platform_failure)?;
            let mut last_error = None;
            for _ in 0..200 {
                match std::fs::rename(&temp, self.path()) {
                    Ok(()) => return Ok(()),
                    Err(error) => {
                        last_error = Some(error);
                        std::thread::sleep(std::time::Duration::from_millis(2));
                    }
                }
            }
            let _ = std::fs::remove_file(&temp);
            Err(platform_failure(last_error.expect("the loop ran at least once")))
        }

        fn get_secret(&self) -> Result<Vec<u8>> {
            if std::env::var(DENY_READS_VAR).ok().as_deref() == Some(self.service.as_str()) {
                let except = std::env::var(DENY_READS_EXCEPT_VAR).unwrap_or_default();
                if !except.split(',').any(|user| user == self.user) {
                    return Err(read_denied());
                }
            }
            match std::fs::read(self.path()) {
                Ok(secret) => Ok(secret),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Err(Error::NoEntry),
                Err(error) => Err(platform_failure(error)),
            }
        }

        fn delete_credential(&self) -> Result<()> {
            match std::fs::remove_file(self.path()) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Err(Error::NoEntry),
                Err(error) => Err(platform_failure(error)),
            }
        }

        fn as_any(&self) -> &dyn Any {
            self
        }

        fn debug_fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "FileCredential({}, {})", self.service, self.user)
        }
    }

    pub struct Builder {
        dir: PathBuf,
    }

    impl Builder {
        pub fn from_env() -> Self {
            let Some(dir) = std::env::var_os(STORE_DIR_VAR).filter(|v| !v.is_empty()) else {
                eprintln!(
                    "apppass was built with the `test-store` feature, which replaces the system \
                     credential store with plain files and is meant only for the test-suite.\n\
                     Set {STORE_DIR_VAR} to a directory, or rebuild without `--features test-store`."
                );
                std::process::exit(78);
            };
            let dir = PathBuf::from(dir);
            if let Err(error) = std::fs::create_dir_all(&dir) {
                eprintln!("apppass: cannot create the test store directory {}: {error}", dir.display());
                std::process::exit(78);
            }
            Self { dir }
        }
    }

    impl CredentialBuilderApi for Builder {
        fn build(&self, _target: Option<&str>, service: &str, user: &str) -> Result<Box<Credential>> {
            Ok(Box::new(FileCredential { dir: self.dir.clone(), service: service.to_string(), user: user.to_string() }))
        }

        fn as_any(&self) -> &dyn Any {
            self
        }

        fn persistence(&self) -> CredentialPersistence {
            CredentialPersistence::UntilDelete
        }
    }
}
