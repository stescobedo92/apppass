//! The application's error type.
//!
//! Every failure keeps its real cause, so that the message shown to the user and the process
//! exit code say what actually happened.

use crate::app::display::printable;
use std::fmt;

/// Everything that can go wrong in an apppass operation.
#[derive(Debug)]
pub enum AppError {
    /// No password is stored under this application name.
    NotFound(String),
    /// No deleted entry with this name is in the trash.
    NotInTrash(String),
    /// A password is already stored under this application name.
    AlreadyExists(String),
    /// A password is in the credential store under this name, but the vault does not list it.
    Unlisted(String),
    /// A file to import names these applications, which already have a password.
    ImportConflicts(Vec<String>),
    /// A value supplied by the user is not acceptable.
    InvalidInput(String),
    /// The credential store could not complete the operation.
    Store(keyring::Error),
    /// A file could not be read or written.
    File { path: String, source: std::io::Error },
    /// The index and the credential store disagree; `apppass --doctor` gives the details.
    Inconsistent(String),
    /// The secret could not be copied because there is no usable clipboard.
    #[cfg_attr(test, allow(dead_code))] // unit tests never start the clipboard helper
    Clipboard(String),
    /// Another apppass process kept the vault locked for too long.
    #[cfg_attr(test, allow(dead_code))] // unit tests never wait for the lock
    Busy,
    /// The vault has a master password and it has not been given.
    Locked,
    /// Everything was checked, and something in it is to be improved.
    NeedsAttention(String),
    /// Nothing in the vault is what a line of a file asks for a variable.
    NotForVariable { variable: String, file: String, line: usize },
    /// There is no vault with that name.
    NoSuchVault(String),
    /// The password given is not the master password of the vault.
    WrongMasterPassword,
    /// What was given is not the recovery code of the vault.
    WrongRecoveryCode,
    /// The computer did not recognise its user, for this reason.
    NotRecognised(String),
}

/// Result of an apppass operation.
pub type AppResult<T> = Result<T, AppError>;

impl AppError {
    /// Process exit code for this error. `0` is success and `2` is a usage error reported by
    /// the argument parser.
    pub fn exit_code(&self) -> i32 {
        match self {
            AppError::Store(_) | AppError::Inconsistent(_) | AppError::Busy | AppError::Clipboard(_) => 1,
            AppError::NotFound(_)
            | AppError::NotInTrash(_)
            | AppError::NoSuchVault(_)
            | AppError::NotForVariable { .. } => 3,
            AppError::AlreadyExists(_) | AppError::Unlisted(_) | AppError::ImportConflicts(_) => 4,
            AppError::InvalidInput(_) => 5,
            AppError::File { .. } => 6,
            AppError::Locked
            | AppError::WrongMasterPassword
            | AppError::WrongRecoveryCode
            | AppError::NotRecognised(_) => 7,
            AppError::NeedsAttention(_) => 8,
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
            AppError::NotFound(name) => write!(f, "no password is stored for '{}'", printable(name)),
            AppError::NotInTrash(name) => write!(f, "nothing called '{}' is in the trash", printable(name)),
            AppError::NotForVariable { variable, file, line } => write!(
                f,
                "line {line} of '{}' does not name an entry of the vault, or one of its secrets, for {variable}. \
                 The file says where each value comes from, and must not have the values themselves",
                printable(file)
            ),
            AppError::NoSuchVault(name) => write!(
                f,
                "there is no vault called '{}': `apppass vault list` says which there are, and \
                 `apppass vault create NAME` creates one",
                printable(name)
            ),
            AppError::AlreadyExists(name) => write!(f, "a password already exists for '{}'", printable(name)),
            // The command is suggested with a placeholder: a name can hold anything a shell
            // would act on, and a suggestion is something people paste.
            AppError::Unlisted(name) => write!(
                f,
                "a password for '{}' is in the credential store but is not listed; \
                 run `apppass --adopt NAME` with that name to list it",
                printable(name)
            ),
            AppError::ImportConflicts(names) => write!(
                f,
                "{} of the applications in the file already have a password, so nothing was imported: {}\n\
                 Use `--on-conflict skip` to keep the passwords in the vault or \
                 `--on-conflict overwrite` to replace them",
                names.len(),
                names.iter().map(|name| printable(name)).collect::<Vec<_>>().join(", ")
            ),
            AppError::InvalidInput(reason) | AppError::Inconsistent(reason) | AppError::NeedsAttention(reason) => {
                write!(f, "{reason}")
            }
            AppError::Clipboard(reason) => write!(
                f,
                "the password could not be copied to the clipboard ({}); use --show to print it instead",
                printable(reason)
            ),
            AppError::Busy => write!(f, "another apppass process is using the vault; try again in a moment"),
            AppError::Locked => write!(
                f,
                "the vault is locked: its master password is needed. Run the command at a terminal to be asked \
                 for it, or put it in the APPPASS_MASTER_PASSWORD environment variable for a script"
            ),
            AppError::WrongMasterPassword => write!(f, "that is not the master password of the vault"),
            AppError::WrongRecoveryCode => write!(f, "that is not the recovery code of the vault"),
            AppError::NotRecognised(reason) => {
                write!(f, "{} did not open the vault: {}", crate::app::biometric::CALLED, printable(reason))
            }
            AppError::Store(source) => write!(f, "the credential store failed: {source}"),
            AppError::File { path, source } => write!(f, "cannot access '{}': {source}", printable(path)),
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

#[cfg(test)]
mod tests {
    use super::*;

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
