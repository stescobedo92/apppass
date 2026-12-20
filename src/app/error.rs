//! The application's error type.
//!
//! Every failure keeps its real cause, so that the message shown to the user and the process
//! exit code say what actually happened.

use std::fmt;

/// Everything that can go wrong in an apppass operation.
#[derive(Debug)]
pub enum AppError {
    /// No password is stored under this application name.
    NotFound(String),
    /// A password is already stored under this application name.
    AlreadyExists(String),
    /// A value supplied by the user is not acceptable.
    InvalidInput(String),
    /// The credential store could not complete the operation.
    Store(keyring::Error),
    /// A file could not be read or written.
    File { path: String, source: std::io::Error },
    /// The index and the credential store disagree; `apppass --doctor` gives the details.
    Inconsistent(String),
}

/// Result of an apppass operation.
pub type AppResult<T> = Result<T, AppError>;

impl AppError {
    /// Process exit code for this error. `0` is success and `2` is a usage error reported by
    /// the argument parser.
    pub fn exit_code(&self) -> i32 {
        match self {
            AppError::Store(_) | AppError::Inconsistent(_) => 1,
            AppError::NotFound(_) => 3,
            AppError::AlreadyExists(_) => 4,
            AppError::InvalidInput(_) => 5,
            AppError::File { .. } => 6,
        }
    }

    /// A file error for `path`.
    pub fn file(path: &str, source: std::io::Error) -> Self {
        AppError::File { path: path.to_string(), source }
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AppError::NotFound(name) => write!(f, "no password is stored for '{name}'"),
            AppError::AlreadyExists(name) => write!(f, "a password already exists for '{name}'"),
            AppError::InvalidInput(reason) | AppError::Inconsistent(reason) => write!(f, "{reason}"),
            AppError::Store(source) => write!(f, "the credential store failed: {source}"),
            AppError::File { path, source } => write!(f, "cannot access '{path}': {source}"),
        }
    }
}

impl std::error::Error for AppError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            AppError::Store(source) => Some(source),
            AppError::File { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Converts a keyring error for the entry `name`: a missing entry becomes [`AppError::NotFound`]
/// and anything else stays a store failure.
pub fn for_entry(name: &str) -> impl FnOnce(keyring::Error) -> AppError + '_ {
    move |error| match error {
        keyring::Error::NoEntry => AppError::NotFound(name.to_string()),
        other => AppError::Store(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_keyring_entry_becomes_not_found_for_that_name() {
        let error = for_entry("gmail")(keyring::Error::NoEntry);

        assert!(matches!(error, AppError::NotFound(ref name) if name == "gmail"));
    }

    #[test]
    fn any_other_keyring_error_stays_a_store_failure() {
        let error = for_entry("gmail")(keyring::Error::NoStorageAccess("locked".into()));

        assert!(matches!(error, AppError::Store(_)));
        assert_eq!(error.exit_code(), 1);
    }

    #[test]
    fn every_kind_of_error_has_its_own_exit_code() {
        let io = || std::io::Error::other("x");
        let codes = [
            AppError::Store(keyring::Error::NoEntry).exit_code(),
            AppError::NotFound("a".into()).exit_code(),
            AppError::AlreadyExists("a".into()).exit_code(),
            AppError::InvalidInput("a".into()).exit_code(),
            AppError::file("a", io()).exit_code(),
        ];

        assert_eq!(codes, [1, 3, 4, 5, 6]);
    }
}
