//! The master password: optional encryption of the vault, on top of the credential store.
//!
//! Without a master password the vault is what the credential store makes of it: whatever
//! runs as the user can read it. With one, what the vault holds is encrypted before it
//! reaches the store: passwords, previous passwords, the trash, the settings, and the list
//! with what it records about each entry.
//!
//! Not the names of the applications. A password in use is the entry of the credential store
//! called like its application, as it always was, and that label is not ours to encrypt:
//! whatever can list the store reads it.
//!
//! # Keys
//!
//! The data is encrypted with a random *data key*. The data key is kept in the store wrapped
//! (encrypted) with a key derived from the master password by Argon2id, in the entry
//! [`DESCRIPTOR_KEY`]. Changing the master password wraps the same data key again and does
//! not touch the data. Forgetting it leaves nothing that can unwrap the data key: there is
//! no recovery.
//!
//! # What the store says is not trusted
//!
//! Whoever can read the credential store can usually write to it. So nothing that is read
//! from it without being decrypted decides what happens to the vault:
//!
//! * A value that is not encrypted, in a protected vault, was not stored by someone who has
//!   the key. It is refused rather than handed over, or whoever can write to the store could
//!   replace a password with one of their choosing. The same goes for a list in an older
//!   format, which was never encrypted, and for the layout of 1.x.
//! * A protected vault always has a list, and the list is always an encrypted document, even
//!   when there is nothing in it. A list that is missing, or that says it holds nothing
//!   without anything encrypted to show for it, is a list that was taken away. It is not an
//!   empty vault.
//! * The descriptor only says how to unwrap the data key. It does not say what to do. In
//!   particular it cannot ask for the vault to be decrypted: the only thing that decrypts a
//!   vault, or encrypts what was left unencrypted, is the user asking for it in a vault that
//!   they have unlocked ([`unprotect`], [`finish_protecting`]).
//! * A descriptor that disappears does not turn a vault that this process knew as protected
//!   into an unprotected one. The process stops instead of starting to store plain text.
//!
//! # State
//!
//! A process starts not knowing whether the vault is protected. It finds out once, and from
//! then on it is one of: not protected, locked (protected, key not known) or unlocked. A
//! locked vault refuses to be read and, just as important, to be written: nothing is ever
//! stored in plain text next to encrypted data.
//!
//! Another process may give the vault a master password, or replace it, while this one runs.
//! Before anything is written, with the vault lock held, the store is looked at again
//! ([`resync`]); and a read that finds something that does not fit what the process believes
//! looks again before it decides.
//!
//! # The key is never replaced or thrown away by mistake
//!
//! Storing a descriptor over another one, or removing it while something is still encrypted,
//! loses the vault for good. So the descriptor is only ever written or removed with the vault
//! lock held, after the store was looked at with it held. And the master password is only
//! removed from a vault whose list decrypted: the list says what there is to decrypt, and an
//! entry that it no longer names would stay encrypted with nothing left to decrypt it.
//!
//! # Turning it on and off
//!
//! The wrapped data key is stored before the first value is encrypted, and removed after the
//! last one is decrypted, so there is never an encrypted value without the means to decrypt
//! it. If either is interrupted the vault is left part encrypted and part not, and it says
//! so: [`finish_protecting`] encrypts the rest, which the user must ask for.

use crate::app::display::printable;
use crate::app::error::{AppError, AppResult};
use crate::app::index::{self, Record};
use crate::app::seal::{self, Cost, Key, KEY_BYTES, SALT_BYTES};
use crate::app::{base64, biometric};
use crate::app::{store, FIELDS_SERVICE, HISTORY_SERVICE, META_SERVICE, SECRET_SERVICE, TRASH_SERVICE};
use keyring::Error as KeyringError;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Key of the descriptor among what apppass records for itself.
pub const DESCRIPTOR_KEY: &str = "lock";
/// Key under which the store keeps what the recovery code opens the vault with, if it has one.
pub const RECOVERY_KEY: &str = "recovery";
/// The key under which the store keeps what the computer opens when it recognises its user.
pub const BIOMETRICS_KEY: &str = "biometrics";

/// The environment variable in which a script gives the master password.
pub const MASTER_PASSWORD_VARIABLE: &str = "APPPASS_MASTER_PASSWORD";

/// Starts `command` without the master password in its environment. A script gives it to
/// apppass in a variable, and a process that apppass starts has no use for it.
pub fn keep_from(command: &mut std::process::Command) {
    command.env_remove(MASTER_PASSWORD_VARIABLE);
}

/// What an encrypted value starts with in the store. Nothing a person would type as a
/// password, and versioned.
const SEALED: &str = "apppass-sealed:1:";

/// What can open the vault. Each has its own copy of the data key in the store, wrapped with a
/// key that is derived from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Opener {
    MasterPassword,
    /// What was written on paper for the day that the master password is forgotten (see
    /// `app::recovery`).
    RecoveryCode,
    /// What the computer gives when it recognises its user (see `app::biometric`).
    Biometrics,
}

impl Opener {
    /// The key under which the store keeps what it opens with.
    fn key(self) -> &'static str {
        match self {
            Opener::MasterPassword => DESCRIPTOR_KEY,
            Opener::RecoveryCode => RECOVERY_KEY,
            Opener::Biometrics => BIOMETRICS_KEY,
        }
    }

    /// What the wrapped data key is tied to in the first place, so that what is kept for one
    /// is worth nothing in the place of the other.
    fn context(self) -> &'static str {
        match self {
            Opener::MasterPassword => "apppass data key",
            Opener::RecoveryCode => "apppass data key for recovery",
            Opener::Biometrics => "apppass data key for biometrics",
        }
    }

    fn called(self) -> &'static str {
        match self {
            Opener::MasterPassword => "master password",
            Opener::RecoveryCode => "recovery code",
            Opener::Biometrics => "biometric unlocking",
        }
    }

    /// What is said when the vault does not open with it.
    fn missing(self) -> AppError {
        AppError::InvalidInput(match self {
            Opener::MasterPassword => "the vault has no master password".to_string(),
            Opener::RecoveryCode => "the vault has no recovery code".to_string(),
            Opener::Biometrics => format!(
                "the vault does not open with {}: `apppass master-password biometric` sets it up",
                biometric::CALLED
            ),
        })
    }

    fn wrong(self) -> AppError {
        match self {
            Opener::MasterPassword => AppError::WrongMasterPassword,
            Opener::RecoveryCode => AppError::WrongRecoveryCode,
            Opener::Biometrics => AppError::NotRecognised(
                "its key is not the one that it was set up with, as when the PIN is reset. Set it up again".to_string(),
            ),
        }
    }
}

/// What the store keeps about the master password, or about the recovery code: how to derive the
/// key that unwraps the data key, and the wrapped data key. Nothing here is secret, and nothing
/// here is an instruction: a field that this build does not know is ignored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Descriptor {
    version: u32,
    /// Names the data key: it is made with it and stays the same while the master password
    /// only changes. A process that holds a key checks this to know that the key is still
    /// the one of the vault.
    id: String,
    /// Argon2id: memory in kibibytes, passes and lanes.
    m: u32,
    t: u32,
    p: u32,
    /// The salt of the key derivation, in base64.
    salt: String,
    /// The data key, encrypted with the key derived from the master password, in base64.
    key: String,
}

impl Descriptor {
    /// What the wrapped data key is tied to: the format of the descriptor and the name of
    /// the key. A descriptor in which either was changed does not unwrap.
    ///
    /// In a vault that is not the default one, also to the vault: copied over another, it does
    /// not open there what was protected here.
    fn context(opener: Opener, id: &str) -> Vec<u8> {
        let opener = opener.context();
        match crate::app::vaults::current() {
            // With a beginning of its own, and the name of the vault first, which has no line
            // breaks: the name of a key, which the store gives, cannot make it look like
            // that of another vault.
            Some(vault) => format!("{opener} of a vault\n1\n{vault}\n{id}").into_bytes(),
            None => format!("{opener}\n1\n{id}").into_bytes(),
        }
    }

    /// A descriptor that wraps `data_key`, which is called `id`, with `secret`.
    fn wrapping(opener: Opener, data_key: &Key, id: &str, secret: &str) -> AppResult<Self> {
        let (cost, salt) = (Cost::for_new_keys(), seal::random_bytes::<SALT_BYTES>());
        let wrapping_key = seal::derive_key(secret, &salt, cost)?;
        let wrapped = seal::seal(&wrapping_key, &Self::context(opener, id), data_key.as_slice())?;
        Ok(Self {
            version: 1,
            id: id.to_string(),
            m: cost.memory_kib,
            t: cost.passes,
            p: cost.lanes,
            salt: base64::encode(&salt),
            key: base64::encode(&wrapped),
        })
    }

    /// The data key, if `secret` is the one that wrapped it.
    fn unwrap(&self, opener: Opener, secret: &str) -> AppResult<Key> {
        let damaged = || {
            AppError::Inconsistent(format!(
                "what the vault records about its {} is damaged and was left untouched",
                opener.called()
            ))
        };
        let salt = base64::decode(&self.salt).map_err(|_| damaged())?;
        let wrapped = base64::decode(&self.key).map_err(|_| damaged())?;
        let cost = Cost { memory_kib: self.m, passes: self.t, lanes: self.p };
        let wrapping_key = seal::derive_key(secret, &salt, cost)?;
        let data_key =
            seal::open(&wrapping_key, &Self::context(opener, &self.id), &wrapped).ok_or_else(|| opener.wrong())?;
        let bytes: [u8; KEY_BYTES] = data_key.as_slice().try_into().map_err(|_| damaged())?;
        Ok(Zeroizing::new(bytes))
    }

    fn read(opener: Opener) -> AppResult<Option<Self>> {
        let entry = store::entry(META_SERVICE, opener.key()).map_err(AppError::Store)?;
        let text = match entry.get_password() {
            Ok(text) => text,
            Err(KeyringError::NoEntry) => return Ok(None),
            Err(error) => return Err(AppError::Store(error)),
        };
        let descriptor: Self = serde_json::from_str(&text).map_err(|error| {
            AppError::Inconsistent(format!(
                "what the vault records about its {} cannot be read and was left untouched ({error})",
                opener.called()
            ))
        })?;
        if descriptor.version != 1 {
            return Err(AppError::Inconsistent(format!(
                "this vault was protected by a newer apppass (format {} of the {}, this build understands 1); \
                 update apppass to use it",
                descriptor.version,
                opener.called()
            )));
        }
        Ok(Some(descriptor))
    }

    fn write(&self, opener: Opener) -> AppResult<()> {
        let text = serde_json::to_string(self).map_err(|error| {
            AppError::Inconsistent(format!("the {} could not be recorded: {error}", opener.called()))
        })?;
        store::entry(META_SERVICE, opener.key()).map_err(AppError::Store)?.set_password(&text).map_err(AppError::Store)
    }

    /// Removes what is kept for `opener` and returns whether there was something.
    fn remove(opener: Opener) -> AppResult<bool> {
        match store::entry(META_SERVICE, opener.key()).map_err(AppError::Store)?.delete_credential() {
            Ok(()) => Ok(true),
            Err(KeyringError::NoEntry) => Ok(false),
            Err(error) => Err(AppError::Store(error)),
        }
    }
}

/// What this process knows about the protection of the vault.
#[derive(Clone)]
enum State {
    /// Not looked at yet.
    Unknown,
    /// The vault has no master password.
    Unprotected,
    /// It has one, and the data key is not known.
    Locked,
    /// It has one, and this is the data key.
    Unlocked {
        key: Key,
        /// The name of the key, as its descriptor gives it.
        id: String,
        /// The conversion of the whole vault that this process is carrying out because the
        /// user asked for it, if it is. Only meanwhile is something that is not encrypted
        /// accepted.
        converting: Option<Direction>,
    },
}

// The state belongs to the process. The unit tests run in one process, each with a store of
// its own per thread, so there it belongs to the thread.
#[cfg(not(test))]
static STATE: std::sync::Mutex<State> = std::sync::Mutex::new(State::Unknown);
#[cfg(test)]
thread_local! {
    static STATE: std::cell::RefCell<State> = const { std::cell::RefCell::new(State::Unknown) };
}

fn with_state<T>(action: impl FnOnce(&mut State) -> T) -> T {
    #[cfg(not(test))]
    {
        // A panic while holding it leaves the state as it was, which is still valid.
        action(&mut STATE.lock().unwrap_or_else(std::sync::PoisonError::into_inner))
    }
    #[cfg(test)]
    {
        STATE.with(|state| action(&mut state.borrow_mut()))
    }
}

/// The state, found out from the store the first time it is asked for.
fn state() -> AppResult<State> {
    if let Some(known) = with_state(|state| (!matches!(state, State::Unknown)).then(|| state.clone())) {
        return Ok(known);
    }
    let found = if Descriptor::read(Opener::MasterPassword)?.is_some() { State::Locked } else { State::Unprotected };
    with_state(|state| *state = found.clone());
    Ok(found)
}

fn the_master_password_is_gone() -> AppError {
    AppError::Inconsistent(
        "this vault had a master password, and what the credential store kept about it is no longer there. \
         apppass stops here rather than start storing things unencrypted. If you removed the master password \
         yourself, start apppass again; if you did not, something else changed the credential store"
            .to_string(),
    )
}

/// Looks again at what the store says about the protection of the vault, and makes what this
/// process knows agree with it, where that is safe.
///
/// A key that this process holds stays if it is still the key of the vault (a master
/// password that was only changed wraps the same key). If the vault got a master password,
/// or another data key, the process is locked out until it unlocks.
///
/// Called with the vault lock held before anything is written, so that nothing is ever
/// stored the wrong way round.
///
/// # Errors
///
/// [`AppError::Inconsistent`] if this process knew the vault as protected and the store no
/// longer says so. The process does not conclude that the vault is unprotected: that is what
/// someone who wanted the next password stored in plain text would make it look like.
/// [`AppError::Store`] if the credential store cannot be read.
pub fn resync() -> AppResult<()> {
    let descriptor = Descriptor::read(Opener::MasterPassword)?;
    with_state(|state| match (&*state, &descriptor) {
        (State::Unknown | State::Unprotected, None) => {
            *state = State::Unprotected;
            Ok(())
        }
        (State::Unlocked { id, .. }, Some(descriptor)) if *id == descriptor.id => Ok(()),
        (_, Some(_)) => {
            *state = State::Locked;
            Ok(())
        }
        (State::Locked | State::Unlocked { .. }, None) => {
            *state = State::Locked;
            Err(the_master_password_is_gone())
        }
    })
}

/// Forgets what this process knows about the vault, the data key included: another vault is
/// going to be used.
pub fn forget() {
    with_state(|state| *state = State::Unknown);
}

/// Whether the vault has a master password.
///
/// # Errors
///
/// [`AppError::Store`] if the credential store cannot be read.
pub fn is_protected() -> AppResult<bool> {
    Ok(!matches!(state()?, State::Unprotected))
}

/// Whether the vault has a master password and has not been unlocked in this process.
pub fn is_locked() -> AppResult<bool> {
    Ok(matches!(state()?, State::Locked))
}

/// Unlocks the vault with its master password.
///
/// Unlocking only makes the vault readable. It never changes how the vault is stored,
/// whatever the store says.
///
/// # Errors
///
/// [`AppError::WrongMasterPassword`] if it is not the master password, or if what the store
/// keeps about it was altered. [`AppError::InvalidInput`] if the vault has no master
/// password: a caller that has one to give believes the vault is protected, and is told that
/// it is not rather than let through.
pub fn unlock(master_password: &str) -> AppResult<()> {
    let Some(descriptor) = Descriptor::read(Opener::MasterPassword)? else {
        // If this process knew the vault as protected, that is what is wrong, and it is said.
        resync()?;
        return Err(AppError::InvalidInput("the vault has no master password to unlock it with".to_string()));
    };
    let key = descriptor.unwrap(Opener::MasterPassword, master_password)?;
    with_state(|state| *state = State::Unlocked { key, id: descriptor.id, converting: None });
    Ok(())
}

/// Unlocks the vault with its data key, which another process of apppass kept. Returns whether
/// it is the key of the vault: called as the store says, and able to read the list, which a
/// protected vault always has. If it is not, the vault stays locked.
///
/// # Errors
///
/// [`AppError::Store`] if the credential store cannot be read.
pub fn unlock_with_key(key: Key, id: &str) -> AppResult<bool> {
    if Descriptor::read(Opener::MasterPassword)?.is_none_or(|descriptor| descriptor.id != id) {
        return Ok(false);
    }
    with_state(|state| *state = State::Unlocked { key, id: id.to_string(), converting: None });
    match index::load() {
        Ok(_) => Ok(true),
        Err(error) => {
            lock();
            match error {
                AppError::Store(_) => Err(error),
                _ => Ok(false),
            }
        }
    }
}

/// Checks that `master_password` is the master password of the vault, without changing
/// anything. It is asked for again before it is changed or removed from a session that was
/// left unlocked: whoever finds it open must not be able to lock its owner out.
///
/// # Errors
///
/// [`AppError::WrongMasterPassword`] if it is not; [`AppError::InvalidInput`] if the vault
/// has none.
pub fn verify(master_password: &str) -> AppResult<()> {
    let (held, id) = unlocked_key()?;
    let descriptor = Descriptor::read(Opener::MasterPassword)?.ok_or_else(the_master_password_is_gone)?;
    let unwrapped = descriptor.unwrap(Opener::MasterPassword, master_password)?;
    // What the store keeps may have been put there by someone else, under a password of
    // their own. It is the master password of this vault only if it gives the key that
    // this process reads the vault with.
    let difference = held.iter().zip(unwrapped.iter()).fold(0u8, |so_far, (a, b)| so_far | (a ^ b));
    if descriptor.id == id && difference == 0 {
        Ok(())
    } else {
        Err(AppError::WrongMasterPassword)
    }
}

/// Stops if a master password was given in the environment and the vault has none.
///
/// Giving one says that the vault is protected. A vault that says it is not had what the
/// credential store kept about its master password taken away, and going on would read and
/// write things unencrypted, in a script with nobody there to notice that it stopped asking.
///
/// # Errors
///
/// [`AppError::Inconsistent`] in that case; [`AppError::Store`] if the store cannot be read.
pub fn check_what_the_environment_says() -> AppResult<()> {
    if std::env::var_os(MASTER_PASSWORD_VARIABLE).is_some() && !is_protected()? {
        return Err(AppError::Inconsistent(format!(
            "{MASTER_PASSWORD_VARIABLE} is set, but this vault has no master password: it was removed, or what \
             the credential store kept about it is gone. Nothing was read or written. If the vault is meant \
             to have none, unset the variable"
        )));
    }
    Ok(())
}

/// Forgets the data key: the vault is locked again until [`unlock`]. A vault without a
/// master password has nothing to lock.
pub fn lock() {
    with_state(|state| {
        if matches!(state, State::Unlocked { .. }) {
            *state = State::Locked;
        }
    });
}

/// Gives the vault a master password and encrypts everything in it.
///
/// # Errors
///
/// [`AppError::InvalidInput`] if the password is too short or the vault already has one. If
/// encrypting stops half way the vault keeps its new master password, and
/// [`finish_protecting`] encrypts the rest.
pub fn protect(master_password: &str) -> AppResult<()> {
    seal::check_new_password("master password", master_password)?;
    let already = || {
        AppError::InvalidInput("the vault already has a master password: change it instead of setting it".to_string())
    };
    // Made before the lock is taken: deriving a key from a password takes a while.
    let key: Key = Zeroizing::new(seal::random_bytes());
    let id = crate::app::password::random_alphanumeric(16);
    let descriptor = Descriptor::wrapping(Opener::MasterPassword, &key, &id, master_password)?;

    let protected = index::transaction(|vault| {
        // The lock is held, and the store was looked at with it held. Over a vault that has
        // a master password, this one would throw away the key everything is encrypted with.
        if !matches!(state()?, State::Unprotected) || Descriptor::read(Opener::MasterPassword)?.is_some() {
            return Err(already());
        }
        // What could stop it half way is found out before the vault is changed: every value
        // is encrypted in memory first, and one that would not fit the store stops it here.
        let changes = planned(Direction::Seal, vault.index(), &key)?;
        // The list goes to the store before the master password does: the one of a 1.x vault
        // was converted when it was loaded just now, and a vault that never stored one gets
        // one. From here on, a protected vault without a list had its list taken away.
        if !vault.rewrite()? {
            return Err(AppError::Inconsistent(
                "an older copy of the list could not be removed from the credential store, so the master \
                 password was not set. Nothing is lost: try again"
                    .to_string(),
            ));
        }
        // What was left there for these is of another key.
        Descriptor::remove(Opener::RecoveryCode)?;
        Descriptor::remove(Opener::Biometrics)?;
        // The means to decrypt is stored before anything is encrypted.
        descriptor.write(Opener::MasterPassword)?;
        with_state(|state| {
            *state = State::Unlocked { key: key.clone(), id: id.clone(), converting: Some(Direction::Seal) };
        });
        apply(Direction::Seal, &changes)?;
        finish(Direction::Seal, vault, &key, &id)
    });
    stop_converting();
    match protected {
        Ok(_) => Ok(()),
        // Another process gave it one first, and this one found out with the lock held.
        Err(AppError::Locked) => Err(already()),
        Err(error) => Err(error),
    }
}

/// What [`finish_protecting`] did.
#[derive(Debug, PartialEq, Eq)]
pub struct Repaired {
    /// How many values were not encrypted and are now.
    pub encrypted: usize,
    /// Whether the vault had no list and an empty one was started. What the vault held is
    /// then still in the store, encrypted, and listed by nothing.
    pub list_started_again: bool,
}

/// Encrypts whatever in an unlocked vault is not encrypted. It finishes what [`protect`]
/// started if that was interrupted, and it starts the list again if the list is gone.
///
/// Call it only because the user asked: it takes what it finds unencrypted as theirs.
///
/// # Errors
///
/// [`AppError::Locked`] if the vault is not unlocked; [`AppError::InvalidInput`] if it has no
/// master password.
pub fn finish_protecting() -> AppResult<Repaired> {
    converting(Direction::Seal).map(|(encrypted, list_started_again)| Repaired { encrypted, list_started_again })
}

/// Replaces the master password of an unlocked vault. The data is not touched: the same data
/// key is wrapped with the new password.
///
/// That is also its limit. Whoever had the old master password and a copy of the credential
/// store from then has the data key, which is still the key of the vault.
///
/// # Errors
///
/// [`AppError::Locked`] if the vault is not unlocked; [`AppError::InvalidInput`] if the new
/// password is too short or the vault has none to change.
pub fn change_master_password(new_master_password: &str) -> AppResult<()> {
    seal::check_new_password("master password", new_master_password)?;
    let (key, id) = unlocked_key()?;
    // Made before the lock is taken: deriving a key from a password takes a while.
    let descriptor = Descriptor::wrapping(Opener::MasterPassword, &key, &id, new_master_password)?;
    index::transaction(|_vault| {
        // The lock is held, and the store was looked at with it held: the key that was
        // wrapped again is still the key of the vault.
        match state()? {
            State::Unlocked { id: current, .. } if current == id => descriptor.write(Opener::MasterPassword),
            _ => Err(AppError::Locked),
        }
    })?;
    // Whoever changes it expects to be asked for the new one from now on.
    match crate::app::session::end() {
        Ok(_) => Ok(()),
        Err(error) => Err(AppError::Inconsistent(format!("the master password was changed, but {error}"))),
    }
}

/// Makes `code` open the vault, besides its master password. If another one did, it no longer
/// does.
///
/// # Errors
///
/// [`AppError::Locked`] if the vault is not unlocked; [`AppError::InvalidInput`] if it has no
/// master password that could be forgotten.
#[cfg_attr(not(feature = "console"), allow(dead_code))]
pub fn set_recovery_code(code: &str) -> AppResult<()> {
    let (key, id) = unlocked_key()?;
    let descriptor = Descriptor::wrapping(Opener::RecoveryCode, &key, &id, code)?;
    index::transaction(|_vault| match state()? {
        State::Unlocked { id: current, .. } if current == id => descriptor.write(Opener::RecoveryCode),
        _ => Err(AppError::Locked),
    })
}

/// Whether the vault has a recovery code, and one of the key that it is encrypted with.
///
/// # Errors
///
/// [`AppError::Store`] if the credential store cannot be read; [`AppError::Inconsistent`] if
/// what it keeps cannot be understood.
#[cfg_attr(not(feature = "console"), allow(dead_code))]
pub fn has_recovery_code() -> AppResult<bool> {
    Ok(match Descriptor::read(Opener::RecoveryCode)? {
        Some(kept) => Descriptor::read(Opener::MasterPassword)?.is_none_or(|descriptor| descriptor.id == kept.id),
        None => false,
    })
}

/// The recovery code no longer opens the vault.
///
/// # Errors
///
/// [`AppError::Store`] if the credential store fails.
#[cfg_attr(not(feature = "console"), allow(dead_code))]
pub fn remove_recovery_code() -> AppResult<()> {
    index::transaction(|_vault| Descriptor::remove(Opener::RecoveryCode).map(drop))
}

/// Unlocks the vault with its recovery code, to give it another master password with
/// [`change_master_password_after_recovery`].
///
/// It does so even if what the store kept about the master password is gone: the vault is then
/// encrypted with a key that nothing else has.
///
/// # Errors
///
/// [`AppError::WrongRecoveryCode`] if it is not the recovery code; [`AppError::InvalidInput`]
/// if the vault has none; [`AppError::Inconsistent`] if what it opens is not the key of the
/// vault. The vault stays locked in all of them.
#[cfg_attr(not(feature = "console"), allow(dead_code))]
pub fn unlock_with_recovery_code(code: &str) -> AppResult<()> {
    let kept = Descriptor::read(Opener::RecoveryCode)?.ok_or_else(|| Opener::RecoveryCode.missing())?;
    unlock_with(Opener::RecoveryCode, kept, code)
}

/// Unlocks the vault with what is `kept` for `opener`, if `secret` is what it was made with.
fn unlock_with(opener: Opener, kept: Descriptor, secret: &str) -> AppResult<()> {
    let key = kept.unwrap(opener, secret)?;
    let not_its_key = || {
        AppError::Inconsistent(format!(
            "what the {} opens is not the key of this vault: something else changed the credential store. Nothing \
             was changed",
            opener.called()
        ))
    };
    // All of it is kept in the same place, and can have been put there by someone else. What
    // decides is that the list of the vault, which it always has, decrypts with the key.
    let descriptor = Descriptor::read(Opener::MasterPassword)?;
    if descriptor.is_some_and(|descriptor| descriptor.id != kept.id) {
        return Err(not_its_key());
    }
    with_state(|state| *state = State::Unlocked { key, id: kept.id, converting: None });
    index::load().map(drop).map_err(|error| {
        with_state(|state| *state = State::Locked);
        match error {
            AppError::Store(_) => error,
            _ => not_its_key(),
        }
    })
}

/// Gives another master password to a vault that [`unlock_with_recovery_code`] opened.
///
/// # Errors
///
/// Those of [`change_master_password`].
#[cfg_attr(not(feature = "console"), allow(dead_code))]
pub fn change_master_password_after_recovery(new_master_password: &str) -> AppResult<()> {
    seal::check_new_password("master password", new_master_password)?;
    if Descriptor::read(Opener::MasterPassword)?.is_none() {
        // What the store kept is gone. It is written again, for the same key.
        let (key, id) = unlocked_key()?;
        Descriptor::wrapping(Opener::MasterPassword, &key, &id, new_master_password)?.write(Opener::MasterPassword)?;
    }
    change_master_password(new_master_password)
}

/// Makes the computer open the vault when it recognises its user, besides the master password.
/// It asks for the user twice: to make a key and to use it.
///
/// # Errors
///
/// [`AppError::Locked`] if the vault is not unlocked; [`AppError::InvalidInput`] if it has no
/// master password, or if the computer cannot do it; [`AppError::NotRecognised`] if the user is
/// not recognised.
#[cfg_attr(not(feature = "console"), allow(dead_code))]
pub fn set_biometrics() -> AppResult<()> {
    let (key, id) = unlocked_key()?;
    biometric::make_key()?;
    // What there was is of a key that is not there any more.
    Descriptor::remove(Opener::Biometrics)?;
    let secret = biometric::secret_from(&Descriptor::context(Opener::Biometrics, &id))?;
    let descriptor = Descriptor::wrapping(Opener::Biometrics, &key, &id, &secret)?;
    index::transaction(|_vault| match state()? {
        State::Unlocked { id: current, .. } if current == id => descriptor.write(Opener::Biometrics),
        _ => Err(AppError::Locked),
    })
}

/// Whether the computer opens the vault when it recognises its user.
///
/// # Errors
///
/// [`AppError::Store`] if the credential store cannot be read; [`AppError::Inconsistent`] if
/// what it keeps cannot be understood.
pub fn has_biometrics() -> AppResult<bool> {
    let kept = Descriptor::read(Opener::Biometrics)?;
    let descriptor = Descriptor::read(Opener::MasterPassword)?;
    Ok(kept.zip(descriptor).is_some_and(|(kept, descriptor)| kept.id == descriptor.id))
}

/// The computer no longer opens the vault.
///
/// # Errors
///
/// [`AppError::Store`] if the credential store fails.
#[cfg_attr(not(feature = "console"), allow(dead_code))]
pub fn remove_biometrics() -> AppResult<()> {
    index::transaction(|_vault| Descriptor::remove(Opener::Biometrics))?;
    biometric::forget_key();
    Ok(())
}

/// Unlocks the vault if the computer recognises its user, which it asks for.
///
/// # Errors
///
/// [`AppError::InvalidInput`] if it was not set up; [`AppError::NotRecognised`] if the user is
/// not recognised; [`AppError::Inconsistent`] if what it opens is not the key of the vault. The
/// vault stays locked in all of them.
pub fn unlock_with_biometrics() -> AppResult<()> {
    let kept = Descriptor::read(Opener::Biometrics)?.ok_or_else(|| Opener::Biometrics.missing())?;
    if Descriptor::read(Opener::MasterPassword)?.is_none() {
        return Err(the_master_password_is_gone());
    }
    let secret = biometric::secret_from(&Descriptor::context(Opener::Biometrics, &kept.id))?;
    unlock_with(Opener::Biometrics, kept, &secret)
}

/// Removes the master password of an unlocked vault: everything is decrypted and stored as
/// the credential store alone protects it. Call it only because the user asked.
///
/// # Errors
///
/// [`AppError::Locked`] if the vault is not unlocked; [`AppError::InvalidInput`] if it has no
/// master password; [`AppError::Inconsistent`] if the list of the vault does not decrypt, in
/// which case nothing is changed.
pub fn unprotect() -> AppResult<()> {
    converting(Direction::Unseal)?;
    // The key that a session has reads nothing any more.
    let _ = crate::app::session::end();
    Ok(())
}

/// The data key of a vault that is protected and unlocked, and its name.
///
/// # Errors
///
/// [`AppError::Locked`] if it is not unlocked; [`AppError::InvalidInput`] if it has no master
/// password.
pub fn unlocked_key() -> AppResult<(Key, String)> {
    match state()? {
        State::Unlocked { key, id, .. } => Ok((key, id)),
        State::Locked | State::Unknown => Err(AppError::Locked),
        State::Unprotected => Err(AppError::InvalidInput("the vault has no master password".to_string())),
    }
}

/// Whether `stored` is an encrypted value.
pub fn is_sealed(stored: &str) -> bool {
    stored.starts_with(SEALED)
}

/// `value` as it is written to the store under `context`: encrypted when the vault has a
/// master password, as it is when it has none.
///
/// `context` says where the value lives (which namespace, under which key). An encrypted
/// value only decrypts with the context it was encrypted with, so one entry's password
/// cannot be planted under another entry.
///
/// # Errors
///
/// [`AppError::Locked`] if the vault is protected and locked: nothing is written in plain
/// text next to encrypted data.
pub fn sealed(context: &str, value: &str) -> AppResult<String> {
    match state()? {
        State::Unprotected => Ok(value.to_string()),
        State::Unlocked { key, .. } => seal_with(&key, context.as_bytes(), value),
        State::Locked | State::Unknown => Err(AppError::Locked),
    }
}

/// The value that was written to the store under `context` as `stored`.
///
/// # Errors
///
/// [`AppError::Locked`] if the vault is protected and locked; [`AppError::Inconsistent`] if
/// the value does not decrypt (it was changed, or moved from somewhere else), if it is not
/// encrypted in a vault where everything is, or if it is encrypted and the vault has nothing
/// to decrypt it with.
pub fn opened(context: &str, stored: &str) -> AppResult<String> {
    open_stored(context.as_bytes(), stored, Found::PlainValue)
}

/// What the encrypted index is tied to: its format and its generation, as the head of the
/// index gives them. Pieces of one version of the index do not decrypt under the head of
/// another.
fn index_context(version: u32, generation: u64) -> Vec<u8> {
    format!("apppass index\n{version}\n{generation}").into_bytes()
}

/// The index document as it is written to the store, in the given format and generation. See
/// [`sealed`].
pub fn sealed_index(document: &str, version: u32, generation: u64) -> AppResult<String> {
    match state()? {
        State::Unprotected => Ok(document.to_string()),
        State::Unlocked { key, .. } => seal_with(&key, &index_context(version, generation), document),
        State::Locked | State::Unknown => Err(AppError::Locked),
    }
}

/// The index document that was written to the store as `stored`, in the given format and
/// generation. See [`opened`].
pub fn opened_index(stored: &str, version: u32, generation: u64) -> AppResult<String> {
    open_stored(&index_context(version, generation), stored, Found::PlainList)
}

/// Whether a list that was never encrypted (one in an older format) may be taken for the
/// list of this vault. In a protected vault it may not.
///
/// # Errors
///
/// As [`opened`] for a value that is not encrypted.
pub fn accept_plain_index() -> AppResult<()> {
    tolerated(Found::PlainList)
}

/// Whether a vault may have no list in the store, or one with nothing stored for it. A vault
/// without a master password may: it is new, or it is in the layout of 1.x. A protected one
/// may not, unless the user asked to start its list again.
///
/// # Errors
///
/// [`AppError::Inconsistent`] in a protected vault; [`AppError::Locked`] in a locked one.
pub fn accept_missing_index() -> AppResult<()> {
    tolerated(Found::NoList)
}

/// What was found in the store where a protected vault keeps something encrypted.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Found {
    /// A value that is not encrypted.
    PlainValue,
    /// A list that is not encrypted.
    PlainList,
    /// No list, or one with nothing stored for it.
    NoList,
}

impl Found {
    /// Why it is refused, and what the user can do about it.
    fn refused(self) -> AppError {
        AppError::Inconsistent(
            match self {
                Found::PlainValue => {
                    "an entry of the vault is not encrypted, in a vault that has a master password: it was not \
                     stored with it, so it is not trusted. If setting the master password was interrupted, \
                     `apppass --master-password repair` encrypts what was left; if removing it was, \
                     `apppass --master-password remove` finishes that. If neither happened, something else \
                     wrote to the credential store"
                }
                Found::PlainList => {
                    "the list of the vault is not encrypted, in a vault that has a master password: it was not \
                     stored with it, so it is not trusted. If setting or removing the master password was \
                     interrupted, `apppass --master-password repair` encrypts what was left. If neither \
                     happened, something else wrote to the credential store: after a repair, check with \
                     `apppass --list` that nothing is missing before you ever remove the master password, \
                     which throws away the key of whatever the list does not name"
                }
                Found::NoList => {
                    "the vault has a master password, but its list is gone from the credential store: it was \
                     deleted or damaged, and nothing in the vault can be found without it. \
                     `apppass --master-password repair` starts an empty list, after which \
                     `apppass --adopt NAME` lists again an entry whose name you remember. Do that before you \
                     ever remove the master password, which throws away the key of whatever is not listed"
                }
            }
            .to_string(),
        )
    }
}

/// Whether what was found is acceptable in the vault as this process knows it.
fn tolerated(found: Found) -> AppResult<()> {
    // Twice at most: when what is stored does not fit what this process believes about the
    // protection of the vault, it looks at the store again before it decides.
    for looked_again in [false, true] {
        match state()? {
            State::Unprotected => return Ok(()),
            State::Locked | State::Unknown => return Err(AppError::Locked),
            // The user asked for everything to be encrypted: what is not is taken as theirs,
            // and a list that is gone is started again.
            State::Unlocked { converting: Some(Direction::Seal), .. } => return Ok(()),
            // The user asked for everything to be decrypted, and part of it may already be.
            // Not the list: it is decrypted last, and it says what there is to decrypt.
            State::Unlocked { converting: Some(Direction::Unseal), .. } if found == Found::PlainValue => {
                return Ok(());
            }
            State::Unlocked { .. } if !looked_again => resync()?,
            State::Unlocked { .. } => return Err(found.refused()),
        }
    }
    Err(AppError::Locked)
}

fn open_stored(context: &[u8], stored: &str, if_plain: Found) -> AppResult<String> {
    if !is_sealed(stored) {
        return tolerated(if_plain).map(|()| stored.to_string());
    }
    for looked_again in [false, true] {
        match state()? {
            State::Unlocked { key, .. } => return open_with(&key, context, stored),
            State::Locked | State::Unknown => return Err(AppError::Locked),
            State::Unprotected if !looked_again => resync()?,
            State::Unprotected => {
                return Err(AppError::Inconsistent(
                    "an entry of the vault is encrypted, but the vault has no master password to decrypt it \
                     with: what it recorded about one is gone from the credential store"
                        .to_string(),
                ))
            }
        }
    }
    Err(AppError::Locked)
}

fn seal_with(key: &Key, context: &[u8], value: &str) -> AppResult<String> {
    Ok(format!("{SEALED}{}", base64::encode(&seal::seal(key, context, value.as_bytes())?)))
}

fn open_with(key: &Key, context: &[u8], stored: &str) -> AppResult<String> {
    let failed = || {
        AppError::Inconsistent(
            "an encrypted entry of the vault does not decrypt: it was changed, or it was not written for where \
             it is"
                .to_string(),
        )
    };
    let sealed = base64::decode(&stored[SEALED.len()..]).map_err(|_| failed())?;
    let value = seal::open(key, context, &sealed).ok_or_else(failed)?;
    String::from_utf8(value.to_vec()).map_err(|_| failed())
}

/// Where a password in use is stored, for [`sealed`] and [`opened`].
pub fn secret_context(name: &str) -> String {
    format!("{SECRET_SERVICE}\n{name}")
}

/// Where a setting is stored.
pub fn setting_context(key: &str) -> String {
    format!("{META_SERVICE}\n{key}")
}

/// Where a previous password is stored.
pub fn previous_context(id: &str) -> String {
    format!("{HISTORY_SERVICE}\n{id}")
}

/// Where a secret of an entry that is not its password is stored.
pub fn field_context(id: &str) -> String {
    format!("{FIELDS_SERVICE}\n{id}")
}

/// Where the password of a deleted entry is stored.
pub fn trashed_context(id: &str) -> String {
    format!("{TRASH_SERVICE}\n{id}")
}

/// One value of the vault besides the list, as a conversion of the whole vault sees it.
struct Stored {
    service: &'static str,
    /// The key it is stored under.
    user: String,
    /// What it is tied to when it is encrypted.
    context: String,
    /// What to call it when telling the user about it.
    what: String,
}

/// Every value of the vault besides the list: the passwords in use, the previous ones, the
/// ones in the trash, the other secrets of the entries and the settings.
fn values_of(index: &index::Index) -> Vec<Stored> {
    // What goes with an entry wherever the entry is, in use or in the trash.
    fn kept_with(record: &Record) -> impl Iterator<Item = Stored> + '_ {
        let previous = record.history.iter().map(|version| Stored {
            service: HISTORY_SERVICE,
            user: version.id.clone(),
            context: previous_context(&version.id),
            what: format!("a previous password of '{}'", printable(&record.name)),
        });
        let fields = record.fields.iter().map(|field| Stored {
            service: FIELDS_SERVICE,
            user: field.id.clone(),
            context: field_context(&field.id),
            what: format!("the secret '{}' of '{}'", printable(&field.name), printable(&record.name)),
        });
        let seed = record.totp.iter().map(|id| Stored {
            service: FIELDS_SERVICE,
            user: id.clone(),
            context: field_context(id),
            what: format!("the seed of the one-time codes of '{}'", printable(&record.name)),
        });
        let pending = record.pending.iter().map(|id| Stored {
            service: FIELDS_SERVICE,
            user: id.clone(),
            context: field_context(id),
            what: format!("a secret of '{}' that was being replaced", printable(&record.name)),
        });
        previous.chain(fields).chain(seed).chain(pending)
    }
    let mut values = Vec::new();
    for record in index.records() {
        values.push(Stored {
            service: SECRET_SERVICE,
            user: record.name.clone(),
            context: secret_context(&record.name),
            what: format!("the password of '{}'", printable(&record.name)),
        });
        values.extend(kept_with(record));
    }
    for deleted in index.trash() {
        values.push(Stored {
            service: TRASH_SERVICE,
            user: deleted.id.clone(),
            context: trashed_context(&deleted.id),
            what: format!("the password of '{}', which is in the trash", printable(&deleted.record.name)),
        });
        values.extend(kept_with(&deleted.record));
    }
    for key in crate::app::settings::Setting::stored_keys() {
        values.push(Stored {
            service: META_SERVICE,
            user: key.to_string(),
            context: setting_context(key),
            what: format!("the setting '{key}'"),
        });
    }
    values
}

/// Deletes every value of the vault besides its list, for the whole vault to go. The caller
/// holds the vault lock.
///
/// # Errors
///
/// [`AppError::Store`] at the first one that the store does not delete.
pub fn destroy_values(index: &index::Index) -> AppResult<()> {
    for value in values_of(index) {
        match store::entry(value.service, &value.user).map_err(AppError::Store)?.delete_credential() {
            Ok(()) | Err(KeyringError::NoEntry) => {}
            Err(error) => return Err(AppError::Store(error)),
        }
    }
    Ok(())
}

/// Throws away the means to decrypt the vault, once nothing of it is left.
pub fn destroy_descriptor() -> AppResult<()> {
    if Descriptor::remove(Opener::Biometrics)? {
        biometric::forget_key();
    }
    Descriptor::remove(Opener::RecoveryCode)?;
    Descriptor::remove(Opener::MasterPassword).map(drop)
}

/// Which way the whole vault is being converted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Direction {
    /// Everything that is not encrypted is encrypted.
    Seal,
    /// Everything is decrypted, after which the vault has no master password.
    Unseal,
}

/// This process goes back to accepting only what is encrypted, if the vault is protected.
fn stop_converting() {
    with_state(|state| {
        if let State::Unlocked { converting, .. } = state {
            *converting = None;
        }
    });
}

/// Converts the vault because the user asked, accepting meanwhile that part of it is as it
/// was. Returns how many values were converted, and whether the vault had no list.
fn converting(direction: Direction) -> AppResult<(usize, bool)> {
    let (key, id) = unlocked_key()?;
    with_state(|state| {
        if let State::Unlocked { converting, .. } = state {
            *converting = Some(direction);
        }
    });
    let converted = index::transaction(|vault| {
        let had_no_list = vault.had_no_list();
        let changes = planned(direction, vault.index(), &key)?;
        apply(direction, &changes)?;
        finish(direction, vault, &key, &id)?;
        Ok((changes.len(), had_no_list))
    });
    stop_converting();
    converted
}

/// One value as it is going to be stored instead of how it is.
struct Change {
    entry: keyring::Entry,
    what: String,
    stored: Zeroizing<String>,
}

/// What converting the vault is going to write, worked out before anything is written, so
/// that what can be known beforehand stops a conversion before it starts: a value that does
/// not decrypt, or one that would not fit the store once it is encrypted.
fn planned(direction: Direction, index: &index::Index, key: &Key) -> AppResult<Vec<Change>> {
    let most = store::most_units();
    let mut changes = Vec::new();
    for value in values_of(index) {
        let entry = store::entry(value.service, &value.user).map_err(AppError::Store)?;
        let stored = match entry.get_password() {
            Ok(stored) => Zeroizing::new(stored),
            // Listed without a value: for `--doctor` to report, not for this to stop at.
            Err(KeyringError::NoEntry) => continue,
            Err(error) => return Err(AppError::Store(error)),
        };
        let changed = match (direction, is_sealed(&stored)) {
            (Direction::Seal, false) => {
                let sealed = seal_with(key, value.context.as_bytes(), &stored)?;
                // An encrypted value is written in ASCII: its length is what the store measures.
                if most.is_some_and(|most| sealed.len() > most) {
                    return Err(AppError::InvalidInput(format!(
                        "{} is too long to be stored encrypted on this system, where it takes about a third \
                         more room than it does now. Nothing was changed. Make it shorter, or delete it, and \
                         try again",
                        value.what
                    )));
                }
                sealed
            }
            (Direction::Unseal, true) => open_with(key, value.context.as_bytes(), &stored).map_err(|_| {
                AppError::Inconsistent(format!(
                    "{} does not decrypt: it was changed, or it was not written for where it is. The master \
                     password was not removed and nothing was changed. Delete that entry, or restore it from \
                     an export, and remove the master password again",
                    value.what
                ))
            })?,
            _ => continue,
        };
        changes.push(Change { entry, what: value.what, stored: Zeroizing::new(changed) });
    }
    Ok(changes)
}

/// Writes what was planned.
fn apply(direction: Direction, changes: &[Change]) -> AppResult<()> {
    for change in changes {
        change.entry.set_password(&change.stored).map_err(|error| {
            let (how, next) = match direction {
                Direction::Seal => ("encrypted", "`apppass --master-password repair` encrypts the rest"),
                Direction::Unseal => ("decrypted", "remove the master password again to finish"),
            };
            AppError::Inconsistent(format!(
                "{} could not be stored {how}: {error}. Nothing is lost: {next}",
                change.what
            ))
        })?;
    }
    Ok(())
}

/// Ends a conversion: the list is written last, in the form it is going to have from now
/// on. The caller holds the vault lock, which is what `vault` is.
fn finish(direction: Direction, vault: &mut index::Transaction, key: &Key, id: &str) -> AppResult<()> {
    match direction {
        Direction::Seal => {
            // The copy of the list that this one replaces is the one that is not encrypted.
            if !vault.rewrite()? {
                return Err(AppError::Inconsistent(
                    "everything is stored encrypted, but the copy of the list from before, which is not, could \
                     not be removed from the credential store. `apppass --master-password repair` writes over it"
                        .to_string(),
                ));
            }
        }
        Direction::Unseal => {
            with_state(|state| *state = State::Unprotected);
            // Nothing is encrypted any more once the list is written: the means to decrypt
            // can go, with the lock still held. A copy of the encrypted list that stays
            // behind is of no use to anyone.
            if let Err(error) = vault.rewrite().and_then(|_| destroy_descriptor()) {
                with_state(|state| {
                    *state = State::Unlocked { key: key.clone(), id: id.to_string(), converting: None };
                });
                return Err(error);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::details::Details;
    use crate::app::index::Kind;
    use crate::app::keyring::{
        create_password, create_password_with_details, create_temporary, get_from_keyring, history_of, move_to_trash,
        now, previous_password, record_for, records, replace_password, restore, roll_back, trash,
    };
    use crate::app::settings::Setting;
    use crate::app::teststore::memory;

    const MASTER: &str = "correct horse battery staple";

    /// A vault with a bit of everything: an entry with details and a previous password, one
    /// in the trash, and one that is temporary.
    fn a_vault_in_use() {
        memory::fresh();
        let details = Details {
            username: "me@example.com".into(),
            notes: "recovery codes in the safe".into(),
            ..Details::default()
        };
        create_password_with_details("gmail", "gmail-first", Kind::Custom, details).unwrap();
        replace_password("gmail", "gmail-current", Kind::Custom).unwrap();
        create_password("bank", "bank-current", Kind::Auto).unwrap();
        move_to_trash("bank").unwrap();
        create_temporary("vpn", "vpn-current", now() + 600).unwrap();
    }

    /// What the vault holds, which nobody must be able to read in what is stored. A name is
    /// in the list too, and so is looked for; as the label of an entry it stays readable.
    const PRIVATE: [&str; 8] = [
        "gmail",
        "gmail-first",
        "gmail-current",
        "bank",
        "bank-current",
        "vpn-current",
        "me@example.com",
        "recovery codes",
    ];

    /// Every value in the credential store, as it is stored.
    fn everything_stored() -> Vec<String> {
        [SECRET_SERVICE, HISTORY_SERVICE, TRASH_SERVICE, META_SERVICE]
            .iter()
            .flat_map(|service| {
                memory::users_of(service)
                    .into_iter()
                    .map(|user| store::entry(service, &user).unwrap().get_password().unwrap())
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    fn readable_in_the_store(text: &str) -> bool {
        everything_stored().iter().any(|value| value.contains(text))
    }

    #[test]
    fn a_vault_without_a_master_password_is_not_protected() {
        a_vault_in_use();

        assert!(!is_protected().unwrap() && !is_locked().unwrap());
        assert!(readable_in_the_store("gmail-current"), "it is what the credential store makes of it");
        assert!(matches!(unlock("anything"), Err(AppError::InvalidInput(_))), "there is nothing to unlock");
        assert_eq!(get_from_keyring("gmail").unwrap(), "gmail-current");
    }

    #[test]
    fn protecting_a_vault_encrypts_everything_it_holds() {
        a_vault_in_use();

        protect(MASTER).unwrap();

        for private in PRIVATE {
            assert!(!readable_in_the_store(private), "'{private}' can be read in the credential store");
        }
        assert!(is_protected().unwrap() && !is_locked().unwrap(), "and it is left unlocked for this process");
    }

    #[test]
    fn a_protected_vault_reads_as_it_did_before() {
        a_vault_in_use();
        let before = (records().unwrap(), trash().unwrap());

        protect(MASTER).unwrap();

        assert_eq!((records().unwrap(), trash().unwrap()), before);
        assert_eq!(get_from_keyring("gmail").unwrap(), "gmail-current");
        assert_eq!(previous_password("gmail", 1).unwrap(), "gmail-first");
        assert_eq!(get_from_keyring("vpn").unwrap(), "vpn-current");
        restore("bank").unwrap();
        assert_eq!(get_from_keyring("bank").unwrap(), "bank-current");
    }

    #[test]
    fn a_locked_vault_cannot_be_read() {
        a_vault_in_use();
        protect(MASTER).unwrap();

        lock();

        assert!(is_locked().unwrap());
        assert!(matches!(get_from_keyring("gmail"), Err(AppError::Locked)));
        assert!(matches!(records(), Err(AppError::Locked)));
        assert!(matches!(trash(), Err(AppError::Locked)));
        assert!(matches!(history_of("gmail"), Err(AppError::Locked)));
    }

    #[test]
    fn a_locked_vault_cannot_be_written_and_nothing_lands_in_it_in_plain_text() {
        a_vault_in_use();
        protect(MASTER).unwrap();
        lock();
        let before = everything_stored();

        assert!(matches!(create_password("planted", "in-plain-text", Kind::Custom), Err(AppError::Locked)));
        assert!(matches!(replace_password("gmail", "in-plain-text", Kind::Custom), Err(AppError::Locked)));
        assert!(matches!(move_to_trash("gmail"), Err(AppError::Locked)));

        assert_eq!(everything_stored(), before);
    }

    #[test]
    fn an_empty_vault_that_is_protected_does_not_take_plain_text_either() {
        // There is no index yet to fail to decrypt: the refusal must not depend on one.
        memory::fresh();
        protect(MASTER).unwrap();
        lock();

        assert!(matches!(create_password("first", "in-plain-text", Kind::Custom), Err(AppError::Locked)));

        assert!(!readable_in_the_store("in-plain-text") && !readable_in_the_store("first"));
    }

    #[test]
    fn the_master_password_unlocks_the_vault_and_no_other_does() {
        a_vault_in_use();
        protect(MASTER).unwrap();
        lock();

        assert!(matches!(unlock("correct horse battery stapl3"), Err(AppError::WrongMasterPassword)));
        assert!(is_locked().unwrap(), "a wrong password leaves it locked");

        unlock(MASTER).unwrap();
        assert_eq!(get_from_keyring("gmail").unwrap(), "gmail-current");
    }

    #[test]
    fn what_is_created_in_a_protected_vault_is_encrypted_too() {
        memory::fresh();
        protect(MASTER).unwrap();

        create_password("github", "gh-s3cret", Kind::Custom).unwrap();
        replace_password("github", "gh-second", Kind::Custom).unwrap();
        move_to_trash("github").unwrap();
        restore("github").unwrap();
        roll_back("github", 1).unwrap();

        assert_eq!(get_from_keyring("github").unwrap(), "gh-s3cret");
        for private in ["github", "gh-s3cret", "gh-second"] {
            assert!(!readable_in_the_store(private), "'{private}' can be read in the credential store");
        }
    }

    #[test]
    fn changing_the_master_password_does_not_touch_the_data() {
        a_vault_in_use();
        protect(MASTER).unwrap();
        let data = |service: &str| {
            memory::users_of(service)
                .into_iter()
                .map(|user| store::entry(service, &user).unwrap().get_password().unwrap())
                .collect::<Vec<_>>()
        };
        let before = data(SECRET_SERVICE);

        change_master_password("another horse entirely").unwrap();

        assert_eq!(data(SECRET_SERVICE), before, "the same data key encrypts it");
        lock();
        assert!(matches!(unlock(MASTER), Err(AppError::WrongMasterPassword)), "the old one no longer opens it");
        unlock("another horse entirely").unwrap();
        assert_eq!(get_from_keyring("gmail").unwrap(), "gmail-current");
    }

    const FORGOTTEN: &str = "whatever it was that I chose";
    const NEW: &str = "a new one that I will remember";

    /// A protected vault with a recovery code, locked.
    fn a_vault_whose_master_password_was_forgotten() -> Zeroizing<String> {
        a_vault_in_use();
        protect(FORGOTTEN).unwrap();
        let code = crate::app::recovery::new_code();
        set_recovery_code(&code).unwrap();
        forget();
        code
    }

    #[test]
    fn the_recovery_code_opens_the_vault_to_give_it_another_master_password() {
        let code = a_vault_whose_master_password_was_forgotten();
        let before = everything_stored();
        assert!(matches!(get_from_keyring("gmail"), Err(AppError::Locked)));

        unlock_with_recovery_code(&code).unwrap();
        change_master_password_after_recovery(NEW).unwrap();

        assert_eq!(get_from_keyring("gmail").unwrap(), "gmail-current");
        forget();
        assert!(matches!(unlock(FORGOTTEN), Err(AppError::WrongMasterPassword)));
        unlock(NEW).unwrap();
        assert_eq!(get_from_keyring("gmail").unwrap(), "gmail-current");
        let untouched = everything_stored().iter().filter(|value| before.contains(value)).count();
        assert_eq!(untouched, before.len() - 1, "only what is kept about the master password changed");
        forget();
        unlock_with_recovery_code(&code).unwrap();
    }

    #[test]
    fn another_code_or_the_master_password_are_not_the_recovery_code() {
        let code = a_vault_whose_master_password_was_forgotten();
        let before = everything_stored();

        for wrong in [crate::app::recovery::new_code().as_str(), FORGOTTEN, ""] {
            assert!(matches!(unlock_with_recovery_code(wrong), Err(AppError::WrongRecoveryCode)), "{wrong}");
            assert!(is_locked().unwrap());
        }
        assert!(matches!(unlock(&code), Err(AppError::WrongMasterPassword)), "nor the other way round");

        assert_eq!(everything_stored(), before);
    }

    #[test]
    fn nothing_of_the_recovery_code_can_be_read_in_the_store() {
        let code = a_vault_whose_master_password_was_forgotten();
        for text in [code.as_str(), &code.replace('-', ""), &code[..11]] {
            assert!(!readable_in_the_store(text), "{text}");
        }
    }

    #[test]
    fn the_recovery_code_is_the_same_when_the_master_password_changes_and_goes_when_it_is_removed() {
        let code = a_vault_whose_master_password_was_forgotten();
        unlock(FORGOTTEN).unwrap();
        change_master_password(NEW).unwrap();
        assert!(has_recovery_code().unwrap());
        forget();
        unlock_with_recovery_code(&code).unwrap();

        unprotect().unwrap();

        assert!(!has_recovery_code().unwrap());
        assert!(memory::users_of(META_SERVICE).iter().all(|key| key != RECOVERY_KEY), "nothing is left of it");
        assert!(matches!(set_recovery_code(&code), Err(AppError::InvalidInput(_))), "there is nothing to recover");
        assert!(matches!(unlock_with_recovery_code(&code), Err(AppError::InvalidInput(_))));
        protect(NEW).unwrap();
        assert!(!has_recovery_code().unwrap());
    }

    #[test]
    fn a_new_recovery_code_replaces_the_one_before_and_it_can_be_removed() {
        let first = a_vault_whose_master_password_was_forgotten();
        assert!(matches!(set_recovery_code(&first), Err(AppError::Locked)));
        unlock(FORGOTTEN).unwrap();
        let second = crate::app::recovery::new_code();
        set_recovery_code(&second).unwrap();
        forget();
        assert!(matches!(unlock_with_recovery_code(&first), Err(AppError::WrongRecoveryCode)));
        unlock_with_recovery_code(&second).unwrap();

        remove_recovery_code().unwrap();
        forget();
        assert!(matches!(unlock_with_recovery_code(&second), Err(AppError::InvalidInput(_))));
        unlock(FORGOTTEN).unwrap();
    }

    /// Without it, the loss of that one entry of the store is the loss of the vault.
    #[test]
    fn the_recovery_code_opens_a_vault_that_lost_what_it_kept_about_its_master_password() {
        let code = a_vault_whose_master_password_was_forgotten();
        store::entry(META_SERVICE, DESCRIPTOR_KEY).unwrap().delete_credential().unwrap();
        // It looks like a vault that never had one, and setting one must not make it worse.
        assert!(protect(NEW).is_err());
        forget();

        unlock_with_recovery_code(&code).unwrap();
        change_master_password_after_recovery(NEW).unwrap();

        forget();
        unlock(NEW).unwrap();
        assert_eq!(get_from_keyring("gmail").unwrap(), "gmail-current");
    }

    #[test]
    fn a_recovery_code_of_another_key_does_not_open_the_vault() {
        // Someone who can write in the store puts there one of theirs, called as the key is.
        let code = a_vault_whose_master_password_was_forgotten();
        let id = Descriptor::read(Opener::MasterPassword).unwrap().unwrap().id;
        let theirs: Key = Zeroizing::new([7; KEY_BYTES]);
        Descriptor::wrapping(Opener::RecoveryCode, &theirs, &id, "their code")
            .unwrap()
            .write(Opener::RecoveryCode)
            .unwrap();

        assert!(matches!(unlock_with_recovery_code("their code"), Err(AppError::Inconsistent(_))));
        assert!(is_locked().unwrap());
        assert!(matches!(unlock_with_recovery_code(&code), Err(AppError::WrongRecoveryCode)));
        // Nor does what wraps the key for the master password work as if it was for the code.
        let descriptor = store::entry(META_SERVICE, DESCRIPTOR_KEY).unwrap().get_password().unwrap();
        store::entry(META_SERVICE, RECOVERY_KEY).unwrap().set_password(&descriptor).unwrap();
        assert!(matches!(unlock_with_recovery_code(FORGOTTEN), Err(AppError::WrongRecoveryCode)));
    }

    /// Says what a computer that can recognise its user answers from now on.
    fn the_user_is_recognised(answer: &str) {
        use crate::app::biometric::system::{ANSWER, KEYS};
        store::shared_entry(KEYS, ANSWER).unwrap().set_password(answer).unwrap();
    }

    /// A protected vault that the computer opens when it recognises its user, locked.
    fn a_vault_that_opens_with_a_finger() {
        a_vault_in_use();
        the_user_is_recognised("yes");
        protect(FORGOTTEN).unwrap();
        set_biometrics().unwrap();
        forget();
    }

    #[test]
    fn the_vault_opens_when_the_computer_recognises_its_user() {
        a_vault_that_opens_with_a_finger();
        assert!(has_biometrics().unwrap());
        assert!(matches!(get_from_keyring("gmail"), Err(AppError::Locked)));

        unlock_with_biometrics().unwrap();
        assert_eq!(get_from_keyring("gmail").unwrap(), "gmail-current");

        forget();
        the_user_is_recognised("no");
        assert!(matches!(unlock_with_biometrics(), Err(AppError::NotRecognised(_))));
        assert!(is_locked().unwrap());
        unlock(FORGOTTEN).unwrap();
    }

    #[test]
    fn it_is_not_set_up_where_it_cannot_be_used_nor_in_a_vault_that_is_not_open() {
        a_vault_in_use();
        assert!(matches!(set_biometrics(), Err(AppError::InvalidInput(_))), "there is no master password to spare");
        protect(FORGOTTEN).unwrap();
        assert!(matches!(set_biometrics(), Err(AppError::InvalidInput(_))), "the computer has no such thing");
        the_user_is_recognised("no");
        assert!(matches!(set_biometrics(), Err(AppError::NotRecognised(_))));
        assert!(!has_biometrics().unwrap());
        assert!(matches!(unlock_with_biometrics(), Err(AppError::InvalidInput(_))));
        forget();
        the_user_is_recognised("yes");
        assert!(matches!(set_biometrics(), Err(AppError::Locked)));
    }

    #[test]
    fn the_computer_opens_nothing_with_another_key_than_the_one_it_was_set_up_with() {
        a_vault_that_opens_with_a_finger();
        // What happens when the PIN is reset, or the security chip is cleared.
        crate::app::biometric::make_key().unwrap();
        assert!(matches!(unlock_with_biometrics(), Err(AppError::NotRecognised(_))));
        assert!(is_locked().unwrap());

        crate::app::biometric::forget_key();
        assert!(matches!(unlock_with_biometrics(), Err(AppError::NotRecognised(_))));
        // It is set up again, and it is good again.
        unlock(FORGOTTEN).unwrap();
        set_biometrics().unwrap();
        forget();
        unlock_with_biometrics().unwrap();
    }

    #[test]
    fn something_put_in_the_store_that_the_computer_opens_is_not_taken_for_the_key_of_the_vault() {
        a_vault_that_opens_with_a_finger();
        let mut descriptor = Descriptor::read(Opener::Biometrics).unwrap().unwrap();
        // The one who wrote it can ask the computer too, and does not know the key of the vault.
        let secret = crate::app::biometric::secret_from(&Descriptor::context(Opener::Biometrics, &descriptor.id));
        let theirs: Key = Zeroizing::new([7; KEY_BYTES]);
        descriptor = Descriptor::wrapping(Opener::Biometrics, &theirs, &descriptor.id, &secret.unwrap()).unwrap();
        descriptor.write(Opener::Biometrics).unwrap();

        assert!(matches!(unlock_with_biometrics(), Err(AppError::Inconsistent(_))));
        assert!(is_locked().unwrap());
    }

    #[test]
    fn it_goes_on_when_the_master_password_changes_and_goes_when_it_is_removed() {
        use crate::app::biometric::system::KEYS;
        a_vault_that_opens_with_a_finger();
        unlock(FORGOTTEN).unwrap();
        change_master_password(NEW).unwrap();
        forget();
        unlock_with_biometrics().unwrap();

        remove_biometrics().unwrap();
        assert!(!has_biometrics().unwrap());
        assert!(store::shared_entry(KEYS, "apppass").unwrap().get_password().is_err(), "nor is its key left");
        forget();
        assert!(matches!(unlock_with_biometrics(), Err(AppError::InvalidInput(_))));

        unlock(NEW).unwrap();
        set_biometrics().unwrap();
        unprotect().unwrap();
        assert!(!has_biometrics().unwrap());
        assert!(store::entry(META_SERVICE, BIOMETRICS_KEY).unwrap().get_password().is_err());
        assert!(store::shared_entry(KEYS, "apppass").unwrap().get_password().is_err());
    }

    #[test]
    fn removing_the_master_password_stores_everything_as_it_was() {
        a_vault_in_use();
        let before = (records().unwrap(), trash().unwrap());
        protect(MASTER).unwrap();

        unprotect().unwrap();

        assert!(!is_protected().unwrap());
        assert!(memory::users_of(META_SERVICE).iter().all(|key| key != DESCRIPTOR_KEY), "nothing is left of it");
        assert!(readable_in_the_store("gmail-current") && !everything_stored().iter().any(|value| is_sealed(value)));
        forget();
        assert_eq!((records().unwrap(), trash().unwrap()), before, "and no password is asked for any more");
        assert_eq!(previous_password("gmail", 1).unwrap(), "gmail-first");
    }

    #[test]
    fn an_encrypted_password_does_not_decrypt_under_another_entry() {
        // Someone who can write to the store, and cannot read it, plants the password of one
        // entry under another, to be handed over when the second one is asked for.
        memory::fresh();
        protect(MASTER).unwrap();
        create_password("bank", "bank-s3cret", Kind::Custom).unwrap();
        create_password("forum", "forum-s3cret", Kind::Custom).unwrap();
        let of_the_bank = store::entry(SECRET_SERVICE, "bank").unwrap().get_password().unwrap();

        store::entry(SECRET_SERVICE, "forum").unwrap().set_password(&of_the_bank).unwrap();

        assert!(matches!(get_from_keyring("forum"), Err(AppError::Inconsistent(_))));
        assert_eq!(get_from_keyring("bank").unwrap(), "bank-s3cret");
    }

    // --- Interrupted conversions are finished when the user asks, never by themselves ---------

    /// The descriptor as it is stored, changed by `change` the way someone with access to
    /// the credential store, and no master password, could change it.
    fn tamper_with_the_descriptor(change: impl FnOnce(&mut serde_json::Value)) {
        let entry = store::entry(META_SERVICE, DESCRIPTOR_KEY).unwrap();
        let mut descriptor: serde_json::Value = serde_json::from_str(&entry.get_password().unwrap()).unwrap();
        change(&mut descriptor);
        entry.set_password(&descriptor.to_string()).unwrap();
    }

    #[test]
    fn nothing_written_in_the_store_makes_an_unlock_decrypt_the_vault() {
        // The descriptor is not encrypted, so whoever can write to the store can add to it.
        // An earlier design kept a "conversion pending" mark there and finished the
        // conversion at the next unlock: a mark saying "decrypt" would have had the owner
        // decrypt the whole vault by typing the master password.
        a_vault_in_use();
        protect(MASTER).unwrap();
        lock();
        tamper_with_the_descriptor(|descriptor| {
            descriptor["pending"] = "unseal".into();
            descriptor["state"] = "unsealing".into();
        });

        unlock(MASTER).unwrap();

        assert!(is_protected().unwrap());
        assert_eq!(get_from_keyring("gmail").unwrap(), "gmail-current");
        for private in PRIVATE {
            assert!(!readable_in_the_store(private), "'{private}' was decrypted into the credential store");
        }
    }

    #[test]
    fn nothing_written_in_the_store_makes_an_unlock_accept_plain_text() {
        a_vault_in_use();
        protect(MASTER).unwrap();
        lock();
        tamper_with_the_descriptor(|descriptor| descriptor["pending"] = "seal".into());
        store::entry(SECRET_SERVICE, "gmail").unwrap().set_password("chosen-by-someone-else").unwrap();

        unlock(MASTER).unwrap();

        assert!(matches!(get_from_keyring("gmail"), Err(AppError::Inconsistent(_))));
    }

    #[test]
    fn a_descriptor_whose_key_was_renamed_does_not_unlock() {
        a_vault_in_use();
        protect(MASTER).unwrap();
        lock();

        tamper_with_the_descriptor(|descriptor| descriptor["id"] = "another-name".into());

        assert!(matches!(unlock(MASTER), Err(AppError::WrongMasterPassword)));
        assert!(is_locked().unwrap());
    }

    #[test]
    fn a_protection_that_was_interrupted_is_finished_when_the_user_asks() {
        // As if the program had died right after storing the wrapped key: the vault has a
        // master password and everything in it is still in plain text.
        a_vault_in_use();
        let key: Key = Zeroizing::new(seal::random_bytes());
        Descriptor::wrapping(Opener::MasterPassword, &key, "an-id", MASTER)
            .unwrap()
            .write(Opener::MasterPassword)
            .unwrap();
        forget();

        unlock(MASTER).unwrap();
        assert!(matches!(records(), Err(AppError::Inconsistent(_))), "it is not accepted as it is");
        assert!(readable_in_the_store("gmail-current"), "and unlocking did not convert it");

        assert!(finish_protecting().unwrap().encrypted > 0);

        assert!(!readable_in_the_store("gmail-current") && !readable_in_the_store("gmail"));
        assert_eq!(get_from_keyring("gmail").unwrap(), "gmail-current");
        assert_eq!(finish_protecting().unwrap().encrypted, 0, "nothing is left to encrypt");
    }

    #[test]
    fn a_removal_that_was_interrupted_is_finished_by_asking_again() {
        // Part of the vault was decrypted and the program died: the vault still has its
        // master password, and a password that is already in plain text.
        a_vault_in_use();
        protect(MASTER).unwrap();
        store::entry(SECRET_SERVICE, "gmail").unwrap().set_password("gmail-current").unwrap();
        forget();
        unlock(MASTER).unwrap();

        unprotect().unwrap();

        assert!(!is_protected().unwrap() && readable_in_the_store("gmail-current"));
        assert_eq!(Descriptor::read(Opener::MasterPassword).unwrap(), None);
        assert!(!everything_stored().iter().any(|value| is_sealed(value)));
        forget();
        assert_eq!(get_from_keyring("gmail").unwrap(), "gmail-current");
    }

    #[test]
    fn a_process_does_not_stay_lenient_after_a_conversion() {
        memory::fresh();
        protect(MASTER).unwrap();
        create_password("bank", "bank-s3cret", Kind::Custom).unwrap();
        finish_protecting().unwrap();

        store::entry(SECRET_SERVICE, "bank").unwrap().set_password("chosen-by-someone-else").unwrap();

        assert!(matches!(get_from_keyring("bank"), Err(AppError::Inconsistent(_))));
    }

    #[test]
    fn a_master_password_too_short_to_protect_anything_is_refused() {
        memory::fresh();

        assert!(matches!(protect("short"), Err(AppError::InvalidInput(_))));
        assert!(!is_protected().unwrap());
        protect(MASTER).unwrap();
        assert!(matches!(change_master_password("short"), Err(AppError::InvalidInput(_))));
    }

    #[test]
    fn a_vault_is_not_protected_twice_and_one_without_a_password_has_none_to_remove() {
        memory::fresh();
        assert!(matches!(unprotect(), Err(AppError::InvalidInput(_))));
        assert!(matches!(change_master_password(MASTER), Err(AppError::InvalidInput(_))));

        protect(MASTER).unwrap();
        assert!(matches!(protect("another horse entirely"), Err(AppError::InvalidInput(_))));
    }

    #[test]
    fn the_master_password_cannot_be_changed_or_removed_while_locked() {
        memory::fresh();
        protect(MASTER).unwrap();
        lock();

        assert!(matches!(change_master_password("another horse entirely"), Err(AppError::Locked)));
        assert!(matches!(unprotect(), Err(AppError::Locked)));
    }

    #[test]
    fn details_can_be_read_and_changed_in_a_protected_vault() {
        a_vault_in_use();
        protect(MASTER).unwrap();

        assert_eq!(record_for("gmail").unwrap().details.username, "me@example.com");
    }

    #[test]
    fn a_value_that_starts_like_an_encrypted_one_is_not_mistaken_in_a_vault_without_a_master_password() {
        // Nobody chooses this as a password, but the vault must not eat it if somebody does.
        memory::fresh();
        let odd = format!("{SEALED}not-really");

        let outcome = create_password("odd", &odd, Kind::Custom);

        assert!(matches!(outcome, Err(AppError::InvalidInput(_))), "refused, not stored to be misread: {outcome:?}");
        assert!(records().unwrap().is_empty());
    }

    // --- What is stored in a protected vault was stored by someone who has its key -----------

    #[test]
    fn a_value_planted_in_plain_text_in_a_protected_vault_is_not_taken_for_a_password() {
        // Someone who can write to the credential store, and cannot read what is encrypted
        // in it, replaces a password with one of their choosing.
        memory::fresh();
        protect(MASTER).unwrap();
        create_password("bank", "bank-s3cret", Kind::Custom).unwrap();

        store::entry(SECRET_SERVICE, "bank").unwrap().set_password("chosen-by-someone-else").unwrap();

        let read = get_from_keyring("bank");
        assert!(matches!(read, Err(AppError::Inconsistent(_))), "it was handed over as the password: {read:?}");
    }

    #[test]
    fn an_index_planted_in_plain_text_in_a_protected_vault_is_not_taken_for_the_list() {
        memory::fresh();
        protect(MASTER).unwrap();
        create_password("bank", "bank-s3cret", Kind::Custom).unwrap();
        let head = store::entry(META_SERVICE, "index").unwrap().get_password().unwrap();
        let piece = if head.contains(r#""slot":"a""#) { "index.a.0" } else { "index.b.0" };

        store::entry(META_SERVICE, piece)
            .unwrap()
            .set_password(r#"{"entries":[{"name":"planted","kind":"custom"}]}"#)
            .unwrap();

        assert!(matches!(records(), Err(AppError::Inconsistent(_))), "{:?}", records());
    }

    #[test]
    fn a_list_in_an_older_format_that_was_never_encrypted_is_not_accepted_in_a_protected_vault() {
        // The head of the index is not encrypted either. Saying there that the list is in
        // the old format, whose pieces were plain text, must not get a planted list read.
        memory::fresh();
        protect(MASTER).unwrap();
        create_password("bank", "bank-s3cret", Kind::Custom).unwrap();

        let head = r#"{"version":2,"slot":"a","pieces":1,"generation":99}"#;
        store::entry(META_SERVICE, "index").unwrap().set_password(head).unwrap();
        store::entry(META_SERVICE, "index.a.0")
            .unwrap()
            .set_password(r#"[{"name":"planted","kind":"custom"}]"#)
            .unwrap();

        assert!(matches!(records(), Err(AppError::Inconsistent(_))), "{:?}", records());
        lock();
        assert!(matches!(records(), Err(AppError::Locked)));
    }

    #[test]
    fn the_layout_of_version_1_is_not_migrated_into_a_protected_vault() {
        // With the index gone, a list in the 1.x layout is what a planted list would look
        // like. It is migrated in a vault without a master password, and only there.
        memory::fresh();
        protect(MASTER).unwrap();
        create_password("bank", "bank-s3cret", Kind::Custom).unwrap();
        for key in memory::users_of(META_SERVICE) {
            if key != DESCRIPTOR_KEY {
                store::entry(META_SERVICE, &key).unwrap().delete_credential().unwrap();
            }
        }
        store::entry(SECRET_SERVICE, "apppass_index").unwrap().set_password("planted").unwrap();
        store::entry(SECRET_SERVICE, "planted").unwrap().set_password("chosen-by-someone-else").unwrap();

        assert!(matches!(records(), Err(AppError::Inconsistent(_))), "{:?}", records());
        // Not even when the user asks for the list to be started again.
        finish_protecting().unwrap();

        let listed = records().unwrap();
        assert!(listed.is_empty(), "{listed:?}");
        assert!(
            store::entry(SECRET_SERVICE, "apppass_index").unwrap().get_password().is_ok(),
            "and nothing was touched"
        );
    }

    #[test]
    fn the_pieces_of_one_version_of_the_list_do_not_decrypt_under_the_head_of_another() {
        memory::fresh();
        protect(MASTER).unwrap();

        let sealed = sealed_index("the list", 3, 7).unwrap();

        assert_eq!(opened_index(&sealed, 3, 7).unwrap(), "the list");
        assert!(matches!(opened_index(&sealed, 3, 8), Err(AppError::Inconsistent(_))), "another generation");
        assert!(matches!(opened_index(&sealed, 4, 7), Err(AppError::Inconsistent(_))), "another format");
    }

    // --- The key that reads the vault is never replaced or thrown away by mistake -------------

    #[test]
    fn a_process_that_does_not_know_the_vault_is_protected_cannot_replace_its_key() {
        // Setting a master password stores a new key. Over a vault that already has one,
        // that would throw away the key that everything is encrypted with.
        a_vault_in_use();
        assert_eq!(get_from_keyring("gmail").unwrap(), "gmail-current"); // this process has seen it unprotected
        as_another_process(|| protect(MASTER).unwrap());

        let outcome = protect("another horse entirely");

        assert!(matches!(outcome, Err(AppError::InvalidInput(_))), "{outcome:?}");
        forget();
        assert!(matches!(unlock("another horse entirely"), Err(AppError::WrongMasterPassword)));
        unlock(MASTER).unwrap();
        assert_eq!(get_from_keyring("gmail").unwrap(), "gmail-current", "the key that reads the vault is still there");
    }

    #[test]
    fn protecting_a_vault_still_in_the_layout_of_version_1_encrypts_its_passwords() {
        memory::fresh();
        for (key, value) in [
            ("apppass_index", "gmail,bank"),
            ("gmail", "gmail-s3cret"),
            ("gmail_type", "custom"),
            ("bank", "bank-s3cret"),
        ] {
            store::entry(SECRET_SERVICE, key).unwrap().set_password(value).unwrap();
        }

        protect(MASTER).unwrap();

        for private in ["gmail-s3cret", "bank-s3cret", "gmail", "bank"] {
            assert!(!readable_in_the_store(private), "'{private}' can be read in the credential store");
        }
        assert_eq!(get_from_keyring("gmail").unwrap(), "gmail-s3cret");
        assert_eq!(records().unwrap().len(), 2);
    }

    // --- A protected vault always has a list, and it is always encrypted ----------------------

    fn stored(key: &str) -> Option<String> {
        store::entry(META_SERVICE, key).unwrap().get_password().ok()
    }

    /// Ways in which someone with access to the store, and no key, can make the list of a
    /// protected vault say nothing.
    fn ways_to_empty_the_list() -> Vec<(&'static str, fn())> {
        vec![
            ("a head that says there is nothing", || {
                let head = r#"{"version":3,"slot":"a","pieces":0,"generation":99}"#;
                store::entry(META_SERVICE, "index").unwrap().set_password(head).unwrap();
            }),
            ("no list at all", || store::entry(META_SERVICE, "index").unwrap().delete_credential().unwrap()),
            ("a list that is not encrypted", || {
                let head = r#"{"version":3,"slot":"a","pieces":1,"generation":99}"#;
                store::entry(META_SERVICE, "index").unwrap().set_password(head).unwrap();
                store::entry(META_SERVICE, "index.a.0").unwrap().set_password(r#"{"entries":[],"trash":[]}"#).unwrap();
            }),
        ]
    }

    #[test]
    fn a_protected_vault_with_nothing_in_it_still_stores_an_encrypted_list() {
        memory::fresh();

        protect(MASTER).unwrap();

        let head: serde_json::Value = serde_json::from_str(&stored("index").expect("a list is stored")).unwrap();
        assert!(head["pieces"].as_u64().unwrap() >= 1, "{head}");
        let piece = stored(&format!("index.{}.0", head["slot"].as_str().unwrap())).unwrap();
        assert!(is_sealed(&piece), "{piece}");
        assert!(records().unwrap().is_empty());
    }

    #[test]
    fn a_list_made_to_say_nothing_is_not_taken_for_an_empty_vault() {
        for (how, empty_it) in ways_to_empty_the_list() {
            a_vault_in_use();
            protect(MASTER).unwrap();

            empty_it();

            assert!(matches!(records(), Err(AppError::Inconsistent(_))), "{how}: {:?}", records());
            let outcome = create_password("late", "late-s3cret", Kind::Custom);
            assert!(matches!(outcome, Err(AppError::Inconsistent(_))), "{how}: {outcome:?}");
            lock();
            assert!(matches!(records(), Err(AppError::Locked)), "{how}: {:?}", records());
        }
    }

    #[test]
    fn the_master_password_is_not_removed_from_a_vault_whose_list_cannot_be_trusted() {
        // Removing it throws away the key. With a list that someone else emptied, the entries
        // it no longer names would stay encrypted with nothing left to decrypt them.
        for (how, empty_it) in ways_to_empty_the_list() {
            a_vault_in_use();
            protect(MASTER).unwrap();
            empty_it();

            let outcome = unprotect();

            assert!(matches!(outcome, Err(AppError::Inconsistent(_))), "{how}: {outcome:?}");
            assert!(Descriptor::read(Opener::MasterPassword).unwrap().is_some(), "{how}: the key was thrown away");
            assert!(is_protected().unwrap(), "{how}");
            let gmail = store::entry(SECRET_SERVICE, "gmail").unwrap().get_password().unwrap();
            assert_eq!(open_with_the_key(&secret_context("gmail"), &gmail), "gmail-current", "{how}");
        }
    }

    /// What `stored` decrypts to with the data key that this process holds.
    fn open_with_the_key(context: &str, stored: &str) -> String {
        let (key, _) = unlocked_key().unwrap();
        open_with(&key, context.as_bytes(), stored).unwrap()
    }

    #[test]
    fn a_list_that_is_gone_is_started_again_by_repair_and_its_entries_can_be_listed_again() {
        a_vault_in_use();
        protect(MASTER).unwrap();
        store::entry(META_SERVICE, "index").unwrap().delete_credential().unwrap();

        let repaired = finish_protecting().unwrap();

        assert!(repaired.list_started_again, "it does not say that what the vault held is listed by nothing");
        assert!(!finish_protecting().unwrap().list_started_again, "and a repair of a vault with its list says it");
        assert!(records().unwrap().is_empty());
        crate::app::keyring::adopt("gmail").unwrap();
        assert_eq!(get_from_keyring("gmail").unwrap(), "gmail-current");
        let head: serde_json::Value = serde_json::from_str(&stored("index").unwrap()).unwrap();
        assert!(is_sealed(&stored(&format!("index.{}.0", head["slot"].as_str().unwrap())).unwrap()));
    }

    #[test]
    fn a_removal_interrupted_at_its_very_last_step_is_finished_by_repairing_and_removing_again() {
        // Everything was decrypted and the program died before it threw the key away: the
        // vault has a master password and nothing in it is encrypted.
        a_vault_in_use();
        protect(MASTER).unwrap();
        let descriptor = stored(DESCRIPTOR_KEY).unwrap();
        unprotect().unwrap();
        store::entry(META_SERVICE, DESCRIPTOR_KEY).unwrap().set_password(&descriptor).unwrap();
        forget();
        unlock(MASTER).unwrap();

        assert!(matches!(unprotect(), Err(AppError::Inconsistent(_))), "a list that is not encrypted is not trusted");
        assert!(finish_protecting().unwrap().encrypted > 0);
        unprotect().unwrap();

        assert!(!is_protected().unwrap() && Descriptor::read(Opener::MasterPassword).unwrap().is_none());
        assert_eq!(get_from_keyring("gmail").unwrap(), "gmail-current");
        assert!(!everything_stored().iter().any(|value| is_sealed(value)));
    }

    #[test]
    fn removing_the_master_password_changes_nothing_if_something_does_not_decrypt() {
        // Otherwise the vault would be left half decrypted, with no way to go on.
        a_vault_in_use();
        protect(MASTER).unwrap();
        // The last value a removal gets to: the one in the trash, replaced by another's.
        let trashed = memory::users_of(TRASH_SERVICE).remove(0);
        let elsewhere = store::entry(SECRET_SERVICE, "gmail").unwrap().get_password().unwrap();
        store::entry(TRASH_SERVICE, &trashed).unwrap().set_password(&elsewhere).unwrap();
        let before = everything_stored();

        let outcome = unprotect();

        assert!(matches!(outcome, Err(AppError::Inconsistent(_))), "{outcome:?}");
        assert_eq!(everything_stored(), before, "something was decrypted");
        assert!(is_protected().unwrap());
        assert_eq!(get_from_keyring("gmail").unwrap(), "gmail-current");
    }

    #[test]
    fn a_process_that_does_not_know_the_vault_is_protected_does_not_convert_a_planted_list() {
        memory::fresh();
        assert!(records().unwrap().is_empty()); // this process has seen it unprotected
        as_another_process(|| protect(MASTER).unwrap());
        store::entry(META_SERVICE, "index").unwrap().delete_credential().unwrap();
        store::entry(SECRET_SERVICE, "apppass_index").unwrap().set_password("planted").unwrap();
        store::entry(SECRET_SERVICE, "planted").unwrap().set_password("chosen-by-someone-else").unwrap();

        assert!(matches!(records(), Err(AppError::Locked)), "{:?}", records());
        assert!(store::entry(SECRET_SERVICE, "apppass_index").unwrap().get_password().is_ok(), "it was converted");
        assert!(stored("index").is_none(), "a list was written in plain text");
    }

    // --- Setting a master password does not stop half way for something known beforehand ------

    #[test]
    fn a_password_too_long_to_store_encrypted_stops_a_master_password_before_anything_changes() {
        // An encrypted value takes more room than the value. One that fits the store as it
        // is, and not encrypted, would leave the vault half protected with no way forward.
        memory::fresh();
        create_password("early", "early-s3cret", Kind::Custom).unwrap();
        create_password("late", &"x".repeat(1000), Kind::Custom).unwrap();
        memory::set_blob_limit(Some(2560)); // what the Windows credential store takes
        let before = everything_stored();

        let outcome = protect(MASTER);

        assert!(matches!(&outcome, Err(AppError::InvalidInput(why)) if why.contains("'late'")), "{outcome:?}");
        assert_eq!(everything_stored(), before, "something was changed");
        assert!(!is_protected().unwrap());
        assert_eq!(get_from_keyring("early").unwrap(), "early-s3cret");
    }

    // --- Nothing readable is left behind --------------------------------------------------------

    /// The slot that the list is stored in, as the head of the index says.
    fn slot_in_use() -> String {
        let head: serde_json::Value = serde_json::from_str(&stored("index").unwrap()).unwrap();
        head["slot"].as_str().unwrap().to_string()
    }

    #[test]
    fn the_unencrypted_list_is_not_left_behind_when_the_store_does_not_remove_it() {
        // The list is written to one of two places in turn, and the copy in the other is
        // removed afterwards. That copy is the unencrypted list.
        a_vault_in_use();
        // Protecting stores the list where it is not now, and then encrypted where it is now:
        // the copy to be removed at the end is the one in the other place.
        let other = if slot_in_use() == "a" { "b" } else { "a" };
        memory::deny_deleting(META_SERVICE, &format!("index.{other}.0"));

        let outcome = protect(MASTER);

        assert!(outcome.is_err(), "it said that everything was encrypted");
        assert!(readable_in_the_store("me@example.com"), "the test did not leave the copy it is about");
        memory::allow_deletes();
        finish_protecting().unwrap();
        for private in PRIVATE {
            assert!(!readable_in_the_store(private), "'{private}' can be read in the credential store");
        }
    }

    // --- The settings are part of what is protected ---------------------------------------------

    #[test]
    fn the_settings_of_a_protected_vault_are_encrypted_with_the_rest() {
        memory::fresh();
        Setting::Length.set("32").unwrap();
        Setting::Symbols.set("#%&").unwrap();

        protect(MASTER).unwrap();
        Setting::History.set("3").unwrap();

        for key in ["password_length", "symbols", "history"] {
            assert!(is_sealed(&stored(key).unwrap()), "{key}: {:?}", stored(key));
        }
        assert_eq!(
            (Setting::Length.value(), Setting::Symbols.value(), Setting::History.value()),
            ("32".to_string(), "#%&".to_string(), "3".to_string())
        );

        unprotect().unwrap();
        assert_eq!(stored("password_length").as_deref(), Some("32"));
        assert_eq!(stored("history").as_deref(), Some("3"));
    }

    #[test]
    fn a_setting_that_is_not_encrypted_is_ignored_in_a_protected_vault() {
        // Whoever can write to the store, and has no key, must not be able to turn the
        // auto-lock off or make the next generated password a short one.
        memory::fresh();
        Setting::AutoLock.set("120").unwrap();
        protect(MASTER).unwrap();

        store::entry(META_SERVICE, "auto_lock_seconds").unwrap().set_password("0").unwrap();
        store::entry(META_SERVICE, "password_length").unwrap().set_password("8").unwrap();

        assert_eq!(Setting::AutoLock.value(), Setting::AutoLock.default_value());
        assert_eq!(Setting::Length.value(), Setting::Length.default_value());
    }

    #[test]
    fn a_setting_of_one_name_does_not_pass_for_another() {
        memory::fresh();
        protect(MASTER).unwrap();
        Setting::History.set("0").unwrap();

        let history = stored("history").unwrap();
        store::entry(META_SERVICE, "auto_lock_seconds").unwrap().set_password(&history).unwrap();

        assert_eq!(Setting::AutoLock.value(), Setting::AutoLock.default_value());
    }

    #[test]
    fn the_settings_of_a_locked_vault_read_as_their_defaults_and_cannot_be_changed() {
        memory::fresh();
        protect(MASTER).unwrap();
        Setting::Length.set("32").unwrap();
        lock();

        assert_eq!(Setting::Length.value(), Setting::Length.default_value());
        assert!(matches!(Setting::Length.set("20"), Err(AppError::Locked)));
        assert!(matches!(Setting::Length.reset(), Err(AppError::Locked)));
        unlock(MASTER).unwrap();
        assert_eq!(Setting::Length.value(), "32");
    }

    // --- The master password again, before it is changed or removed -----------------------------

    #[test]
    fn the_master_password_can_be_checked_again_in_an_unlocked_vault() {
        a_vault_in_use();
        protect(MASTER).unwrap();

        assert!(verify(MASTER).is_ok());
        assert!(matches!(verify("correct horse battery stapl3"), Err(AppError::WrongMasterPassword)));
        assert!(!is_locked().unwrap(), "checking it changes nothing");
    }

    #[test]
    fn checking_the_master_password_again_checks_it_against_the_key_in_use() {
        // Someone who can write to the store puts there a key of their own, under a password
        // that they know and with the name of the real key. That password is not the master
        // password of this vault: it does not give the key the vault is read with.
        a_vault_in_use();
        protect(MASTER).unwrap();
        let (_, id) = unlocked_key().unwrap();
        let theirs: Key = Zeroizing::new(seal::random_bytes());
        Descriptor::wrapping(Opener::MasterPassword, &theirs, &id, "known to someone else")
            .unwrap()
            .write(Opener::MasterPassword)
            .unwrap();

        let outcome = verify("known to someone else");

        assert!(matches!(outcome, Err(AppError::WrongMasterPassword)), "{outcome:?}");
    }

    #[test]
    fn the_master_password_is_not_checked_again_in_a_vault_that_is_not_unlocked() {
        a_vault_in_use();
        protect(MASTER).unwrap();
        lock();

        assert!(matches!(verify(MASTER), Err(AppError::Locked)));
    }

    #[test]
    fn a_setting_that_cannot_be_trusted_never_makes_apppass_keep_less() {
        // The default applies when a setting is not set. When it is set and cannot be read,
        // the default could be less than what the user chose, and what is kept less is
        // destroyed: previous passwords, and what is in the trash.
        use crate::app::settings::{history_limit, trash_days, MAX_HISTORY, MAX_TRASH_DAYS};
        memory::fresh();
        protect(MASTER).unwrap();
        Setting::History.set("20").unwrap();
        Setting::TrashDays.set("365").unwrap();
        assert_eq!((history_limit(), trash_days()), (20, 365));

        store::entry(META_SERVICE, "history").unwrap().set_password("0").unwrap();
        store::entry(META_SERVICE, "trash_days").unwrap().set_password("0").unwrap();

        assert_eq!((history_limit(), trash_days()), (MAX_HISTORY, MAX_TRASH_DAYS));
        lock();
        assert_eq!((history_limit(), trash_days()), (MAX_HISTORY, MAX_TRASH_DAYS), "nor while it is locked");
    }

    #[test]
    fn a_child_process_is_started_without_the_master_password() {
        let mut command = std::process::Command::new("anything");
        command.env(MASTER_PASSWORD_VARIABLE, "from a caller");

        keep_from(&mut command);

        let kept = command.get_envs().any(|(name, value)| name == MASTER_PASSWORD_VARIABLE && value.is_some());
        let removed = command.get_envs().any(|(name, value)| name == MASTER_PASSWORD_VARIABLE && value.is_none());
        assert!(!kept && removed, "the variable is inherited");
    }

    // --- Two processes: what one does to the protection, the other finds out ------------------

    /// Runs `action` as another process would: one that does not know what this one knows.
    fn as_another_process<T>(action: impl FnOnce() -> T) -> T {
        let mine = with_state(|state| std::mem::replace(state, State::Unknown));
        let outcome = action();
        with_state(|state| *state = mine);
        outcome
    }

    #[test]
    fn a_process_that_was_running_when_the_vault_got_a_master_password_stops_writing_plain_text() {
        a_vault_in_use();
        assert_eq!(get_from_keyring("gmail").unwrap(), "gmail-current"); // this process has seen it unprotected

        as_another_process(|| protect(MASTER).unwrap());

        assert!(matches!(create_password("late", "in-plain-text", Kind::Custom), Err(AppError::Locked)));
        assert!(matches!(replace_password("gmail", "in-plain-text", Kind::Custom), Err(AppError::Locked)));
        assert!(matches!(get_from_keyring("gmail"), Err(AppError::Locked)), "and it reads nothing either");
        assert!(!readable_in_the_store("in-plain-text") && !readable_in_the_store("late"));
    }

    #[test]
    fn a_process_that_knew_the_vault_as_protected_does_not_start_storing_plain_text() {
        // What the store keeps about the master password disappears while this process
        // runs. That is what removing it from another apppass looks like, and also what
        // someone who wanted the next password stored in plain text would do.
        a_vault_in_use();
        protect(MASTER).unwrap();

        as_another_process(|| {
            unlock(MASTER).unwrap();
            unprotect().unwrap();
        });

        let outcome = create_password("late", "late-s3cret", Kind::Custom);
        assert!(matches!(outcome, Err(AppError::Inconsistent(_))), "{outcome:?}");
        assert!(!readable_in_the_store("late-s3cret"), "nothing was stored");
        assert!(matches!(replace_password("gmail", "in-plain-text", Kind::Custom), Err(AppError::Inconsistent(_))));
        assert!(!readable_in_the_store("in-plain-text"));
        // A process started afterwards finds an ordinary unprotected vault.
        assert_eq!(as_another_process(|| get_from_keyring("gmail")).unwrap(), "gmail-current");
    }

    #[test]
    fn a_vault_made_to_look_new_does_not_get_plain_text_from_a_process_that_has_it_unlocked() {
        // Someone with access to the store, and no master password, cannot read the vault.
        // They can delete what says that it is protected, and its list with it, so that it
        // looks like a vault nobody has used. A process that has it unlocked must not then
        // store the next password where they can read it.
        a_vault_in_use();
        protect(MASTER).unwrap();

        for key in memory::users_of(META_SERVICE) {
            store::entry(META_SERVICE, &key).unwrap().delete_credential().unwrap();
        }

        let outcome = create_password("late", "late-s3cret", Kind::Custom);
        assert!(matches!(outcome, Err(AppError::Inconsistent(_))), "{outcome:?}");
        assert!(!readable_in_the_store("late-s3cret"), "it was stored in plain text");
    }

    #[test]
    fn a_locked_process_does_not_take_a_vanished_master_password_for_no_master_password() {
        a_vault_in_use();
        protect(MASTER).unwrap();
        lock();

        store::entry(META_SERVICE, DESCRIPTOR_KEY).unwrap().delete_credential().unwrap();

        assert!(matches!(create_password("late", "in-plain-text", Kind::Custom), Err(AppError::Inconsistent(_))));
        assert!(matches!(unlock(MASTER), Err(AppError::Inconsistent(_))));
        assert!(!readable_in_the_store("in-plain-text"));
    }

    #[test]
    fn a_key_from_a_protection_that_was_replaced_is_not_used_again() {
        a_vault_in_use();
        protect(MASTER).unwrap();

        // The master password is removed and another one set: there is a new data key.
        as_another_process(|| {
            unlock(MASTER).unwrap();
            unprotect().unwrap();
            protect("another horse entirely").unwrap();
        });

        assert!(matches!(create_password("late", "late-s3cret", Kind::Custom), Err(AppError::Locked)));
        assert!(matches!(unlock(MASTER), Err(AppError::WrongMasterPassword)));
        unlock("another horse entirely").unwrap();
        create_password("late", "late-s3cret", Kind::Custom).unwrap();
        assert_eq!(
            as_another_process(|| unlock("another horse entirely").and_then(|()| get_from_keyring("late"))).unwrap(),
            "late-s3cret"
        );
    }

    #[test]
    fn a_changed_master_password_does_not_lock_out_a_process_that_was_already_unlocked() {
        a_vault_in_use();
        protect(MASTER).unwrap();

        as_another_process(|| {
            unlock(MASTER).unwrap();
            change_master_password("another horse entirely").unwrap();
        });

        // The data key is the same one: this process goes on working.
        create_password("late", "late-s3cret", Kind::Custom).unwrap();
        assert_eq!(get_from_keyring("late").unwrap(), "late-s3cret");
    }
}
