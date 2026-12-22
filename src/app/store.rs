//! Single choke point for reaching the credential store.
//!
//! Every credential entry in the application is created through [`entry`]. That makes one
//! guarantee easy to state and to test: a test build can never read or write the real
//! operating-system credential store.

use keyring::{Entry, Error as KeyringError};

/// The most UTF-16 code units that the credential store takes for one value, where it is
/// known to take few. `None` where no such limit is known.
///
/// The Windows credential store takes 2560 bytes for a value and measures them in UTF-16.
pub fn most_units() -> Option<usize> {
    #[cfg(any(test, feature = "test-store"))]
    if let Some(bytes) = crate::app::teststore::blob_limit() {
        return Some(bytes / 2);
    }
    cfg!(windows).then_some(1280)
}

/// Whether the credential store takes names that differ only in their capital letters for the
/// same one, as the one of Windows does.
pub fn ignores_case() -> bool {
    #[cfg(test)]
    {
        crate::app::teststore::memory::ignores_case()
    }
    #[cfg(not(test))]
    {
        // The files of the test store are named so that it tells them apart.
        cfg!(all(windows, not(feature = "test-store")))
    }
}

/// Returns the credential entry for `user` under `service`, in the vault in use.
///
/// In test builds (unit tests, or binaries built with the `test-store` feature) the entry is
/// backed by a store private to the test-suite instead of the operating-system keyring.
pub fn entry(service: &str, user: &str) -> Result<Entry, KeyringError> {
    shared_entry(&crate::app::vaults::service(service), user)
}

/// Returns the credential entry for `user` under exactly `service`, whichever vault is in
/// use: for what the vaults have in common.
pub fn shared_entry(service: &str, user: &str) -> Result<Entry, KeyringError> {
    #[cfg(any(test, feature = "test-store"))]
    crate::app::teststore::ensure_installed();

    Entry::new(service, user)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::teststore::memory::MemoryCredential;

    #[test]
    fn test_builds_never_reach_the_os_credential_store() {
        let entry = entry("apppass", "any-name").unwrap();

        assert!(
            entry.get_credential().is::<MemoryCredential>(),
            "entries created in a test build must be backed by the in-memory store"
        );
    }

    #[test]
    fn in_memory_store_is_shared_between_entries_with_the_same_name() {
        crate::app::teststore::memory::fresh();

        entry("apppass", "shared").unwrap().set_password("s3cret").unwrap();

        assert_eq!(entry("apppass", "shared").unwrap().get_password().unwrap(), "s3cret");
    }
}
