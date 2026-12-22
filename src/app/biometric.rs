//! Opening the vault with what the user signs in to the computer with: the finger, the face or
//! the PIN of Windows Hello.
//!
//! It is not a question whose answer is yes or no, which a program could skip. Windows makes a
//! pair of keys for the vault, in the security chip of the computer if it has one, and signs with
//! the private one only when it recognises the user. The signature of the same words is always
//! the same (RSASSA-PKCS1-v1_5, which has nothing random in it), nobody can work it out without
//! that key, and it is what the data key is wrapped with in `app::lock`. Neither the signature nor
//! anything that gives it is stored.
//!
//! macOS would need `apppass` to be signed with a certificate of Apple to do the same with Touch
//! ID: without one the system refuses to keep a key under it, and a mere question would be worth
//! nothing to a program that does not ask it.

use crate::app::error::{AppError, AppResult};
use crate::app::{base64, vaults};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

/// What it is called on this system.
pub const CALLED: &str = "Windows Hello";

/// What the key of the vault in use is called among those that the system has.
fn key_name() -> String {
    vaults::service("apppass")
}

/// Whether this computer can recognise its user. Nothing is asked to find out.
pub fn is_available() -> bool {
    system::is_available()
}

/// Makes a new key for the vault, in the place of the one that there was. The system asks for
/// the user to be recognised.
///
/// # Errors
///
/// [`AppError::InvalidInput`] if the computer cannot do it; [`AppError::NotRecognised`] if the
/// user is not recognised.
pub fn make_key() -> AppResult<()> {
    if !is_available() {
        return Err(AppError::InvalidInput(if cfg!(windows) {
            format!("{CALLED} is not set up on this computer: Settings, Accounts, Sign-in options")
        } else {
            format!("opening the vault without its master password needs {CALLED}, which this system does not have")
        }));
    }
    system::make_key(&key_name()).map_err(AppError::NotRecognised)
}

/// What only this computer and its user, together, get from `words`: always the same until
/// another key is made. The system asks for the user to be recognised.
///
/// # Errors
///
/// [`AppError::NotRecognised`] if the user is not recognised or the key is not there any more.
pub fn secret_from(words: &[u8]) -> AppResult<Zeroizing<String>> {
    let signature = system::signature(&key_name(), words).map_err(AppError::NotRecognised)?;
    let mut digest = Sha256::digest(&*signature);
    let secret = Zeroizing::new(base64::encode(digest.as_slice()));
    digest.as_mut_slice().zeroize();
    Ok(secret)
}

/// Throws the key of the vault away. One that is left there opens nothing, so it is not an
/// error if it cannot be done.
pub fn forget_key() {
    system::delete_key(&key_name());
}

#[cfg(all(windows, not(any(test, feature = "test-store"))))]
mod system {
    use super::Zeroizing;
    use windows::core::HSTRING;
    use windows::Security::Credentials::{KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus};
    use windows::Security::Cryptography::CryptographicBuffer;
    use zeroize::Zeroize;

    pub fn is_available() -> bool {
        KeyCredentialManager::IsSupportedAsync().and_then(|answer| answer.join()).unwrap_or(false)
    }

    /// Why there is no signature, in words.
    fn reason(status: KeyCredentialStatus) -> String {
        match status {
            KeyCredentialStatus::NotFound => "it has no key for this vault any more".to_string(),
            KeyCredentialStatus::UserCanceled => "it was cancelled".to_string(),
            KeyCredentialStatus::UserPrefersPassword => "the password was chosen instead".to_string(),
            KeyCredentialStatus::SecurityDeviceLocked => {
                "the security chip is locked after too many attempts".to_string()
            }
            KeyCredentialStatus(other) => format!("it failed with status {other}"),
        }
    }

    fn failed(error: windows::core::Error) -> String {
        format!("it failed: {}", error.message())
    }

    pub fn make_key(name: &str) -> Result<(), String> {
        let made = KeyCredentialManager::RequestCreateAsync(
            &HSTRING::from(name),
            KeyCredentialCreationOption::ReplaceExisting,
        )
        .and_then(|asked| asked.join())
        .map_err(failed)?;
        match made.Status().map_err(failed)? {
            KeyCredentialStatus::Success => Ok(()),
            other => Err(reason(other)),
        }
    }

    pub fn signature(name: &str, words: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        let opened =
            KeyCredentialManager::OpenAsync(&HSTRING::from(name)).and_then(|asked| asked.join()).map_err(failed)?;
        match opened.Status().map_err(failed)? {
            KeyCredentialStatus::Success => {}
            other => return Err(reason(other)),
        }
        let signed = opened
            .Credential()
            .and_then(|key| key.RequestSignAsync(&CryptographicBuffer::CreateFromByteArray(words)?))
            .and_then(|asked| asked.join())
            .map_err(failed)?;
        match signed.Status().map_err(failed)? {
            KeyCredentialStatus::Success => {}
            other => return Err(reason(other)),
        }
        let mut bytes = windows::core::Array::<u8>::new();
        signed.Result().and_then(|buffer| CryptographicBuffer::CopyToByteArray(&buffer, &mut bytes)).map_err(failed)?;
        let signature = Zeroizing::new(bytes.to_vec());
        bytes.zeroize();
        // One of nothing would be the same for everybody.
        if signature.is_empty() {
            return Err("it gave no signature".to_string());
        }
        Ok(signature)
    }

    pub fn delete_key(name: &str) {
        let _ = KeyCredentialManager::DeleteAsync(&HSTRING::from(name)).and_then(|asked| asked.join());
    }
}

#[cfg(all(not(windows), not(any(test, feature = "test-store"))))]
mod system {
    use super::Zeroizing;

    const NOT_HERE: &str = "this system does not have it";

    pub fn is_available() -> bool {
        false
    }

    pub fn make_key(_name: &str) -> Result<(), String> {
        Err(NOT_HERE.to_string())
    }

    pub fn signature(_name: &str, _words: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        Err(NOT_HERE.to_string())
    }

    pub fn delete_key(_name: &str) {}
}

/// What the test-suite has instead of a computer that recognises its user: nothing is asked, and
/// the keys are in the store of the tests, with what the user would answer.
#[cfg(any(test, feature = "test-store"))]
pub mod system {
    use super::Zeroizing;
    use crate::app::{seal, store};
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    pub const KEYS: &str = "apppass-test-hello";
    /// Under which name it says if the user is recognised: `yes` or `no`. Without it, the
    /// computer does not have such a thing.
    pub const ANSWER: &str = "answer";

    fn read(name: &str) -> Option<String> {
        store::shared_entry(KEYS, name).ok()?.get_password().ok()
    }

    pub fn is_available() -> bool {
        read(ANSWER).is_some()
    }

    fn recognised() -> Result<(), String> {
        (read(ANSWER).as_deref() == Some("yes")).then_some(()).ok_or("it was cancelled".to_string())
    }

    pub fn make_key(name: &str) -> Result<(), String> {
        recognised()?;
        let key = crate::app::base64::encode(&seal::random_bytes::<32>());
        store::shared_entry(KEYS, name).unwrap().set_password(&key).map_err(|error| error.to_string())
    }

    pub fn signature(name: &str, words: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        let key = read(name).ok_or("it has no key for this vault any more")?;
        recognised()?;
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key.as_bytes()).unwrap();
        mac.update(words);
        Ok(Zeroizing::new(mac.finalize().into_bytes().to_vec()))
    }

    pub fn delete_key(name: &str) {
        let _ = store::shared_entry(KEYS, name).unwrap().delete_credential();
    }
}
