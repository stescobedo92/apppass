#[cfg(feature = "console")]
pub mod audit;
#[cfg(feature = "console")]
pub mod backup;
pub mod base64;
pub mod biometric;
pub mod browser;
pub mod clipboard;
pub mod details;
pub mod display;
pub mod envelope;
pub mod error;
pub mod fields;
pub mod foreign;
pub mod generator;
#[cfg(feature = "console")]
pub mod git;
pub mod guard;
pub mod index;
pub mod keyring;
#[cfg(feature = "console")]
pub mod leaks;
pub mod limits;
pub mod lock;
pub mod names;
pub mod otp;
pub mod passphrase;
pub mod password;
#[cfg(feature = "console")]
pub mod qr;
#[cfg_attr(not(feature = "console"), allow(dead_code))]
pub mod recovery;
pub mod rotation;
#[cfg(feature = "console")]
pub mod run;
pub mod seal;
pub mod search;
pub mod session;
pub mod settings;
#[cfg(feature = "console")]
pub mod ssh;
#[cfg(feature = "console")]
pub mod ssh_agent;
pub mod store;
#[cfg(feature = "console")]
pub mod sync;
#[cfg(any(test, feature = "test-store"))]
pub mod teststore;
pub mod totp;
pub mod transfer;
pub mod vaults;

/// Namespace of the credential store that holds the passwords. The user name of each entry
/// is the application name chosen by the user.
pub const SECRET_SERVICE: &str = "apppass";

/// Namespace of the credential store that holds the passwords an application had before its
/// current one. The user name of each entry is a random key recorded in the index, so nothing
/// here is named after an application.
pub const HISTORY_SERVICE: &str = "apppass-history";

/// Namespace of the credential store that holds the passwords of deleted entries until they
/// are restored or destroyed. As in [`HISTORY_SERVICE`], the user name of each entry is a
/// random key recorded in the index.
pub const TRASH_SERVICE: &str = "apppass-trash";

/// Namespace of the credential store that holds the secrets of the entries that are not their
/// password. As in [`HISTORY_SERVICE`], the user name of each is a random key recorded in the
/// index.
pub const FIELDS_SERVICE: &str = "apppass-fields";

/// Namespace of the credential store that holds what apppass records for itself: the list of
/// applications and the settings. No user-supplied name is ever used here, so an application
/// can be called anything without colliding with it.
pub const META_SERVICE: &str = "apppass-meta";
