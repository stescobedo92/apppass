//! Encryption with a password.
//!
//! A key is derived from the password with Argon2id, which costs memory and time on purpose:
//! it is what stands between a stolen file and someone trying passwords against it. Data is
//! encrypted with XChaCha20-Poly1305, which also authenticates it: data that was changed, or
//! that was encrypted with another key, does not decrypt to something wrong, it does not
//! decrypt at all. Every message has its own random nonce, which at 192 bits can be drawn at
//! random without ever worrying about repeating one.

use crate::app::display::printable;
use crate::app::error::{AppError, AppResult};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::Zeroizing;

/// Bytes of a key.
pub const KEY_BYTES: usize = 32;
/// Bytes of the salt that goes with a password.
pub const SALT_BYTES: usize = 16;
/// Bytes of the nonce that goes in front of every encrypted message.
pub const NONCE_BYTES: usize = 24;
/// Bytes that authenticate an encrypted message, after it.
pub const TAG_BYTES: usize = 16;

/// A key. Its bytes are wiped when it is dropped.
pub type Key = Zeroizing<[u8; KEY_BYTES]>;

/// How much deriving a key from a password costs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cost {
    /// Memory, in kibibytes.
    pub memory_kib: u32,
    /// Passes over that memory.
    pub passes: u32,
    /// Lanes computed in parallel.
    pub lanes: u32,
}

impl Cost {
    /// What apppass uses: 64 MiB and three passes, the second parameter set that RFC 9106
    /// recommends, on one lane. About a fifth of a second on a laptop.
    pub const STANDARD: Cost = Cost { memory_kib: 64 * 1024, passes: 3, lanes: 1 };

    /// The least that Argon2 accepts. Only for the test-suite, which derives many keys.
    const QUICK: Cost = Cost { memory_kib: 8, passes: 1, lanes: 1 };

    /// The most memory accepted from a file, in kibibytes (1 GiB).
    const MOST_MEMORY_KIB: u32 = 1024 * 1024;

    /// The cost of a key that is being made now.
    pub const fn for_new_keys() -> Cost {
        if cfg!(any(test, feature = "test-store")) {
            Cost::QUICK
        } else {
            Cost::STANDARD
        }
    }

    /// This cost, if it is one that this program will pay. A file says what its key cost,
    /// and a file can come from anywhere: one that asks for more memory than a computer has
    /// would otherwise stop the program, or the computer.
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidInput`] if a parameter is outside what Argon2 accepts or above
    /// 1 GiB of memory, 16 passes or 16 lanes.
    pub fn checked(self) -> AppResult<Cost> {
        let acceptable = (8 * self.lanes.max(1)..=Self::MOST_MEMORY_KIB).contains(&self.memory_kib)
            && (1..=16).contains(&self.passes)
            && (1..=16).contains(&self.lanes);
        if acceptable {
            Ok(self)
        } else {
            Err(AppError::InvalidInput(format!(
                "the key derivation parameters are not ones apppass accepts: m={} t={} p={}",
                self.memory_kib, self.passes, self.lanes
            )))
        }
    }
}

/// `N` bytes from the random number generator of the operating system.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

/// The key that `password` and `salt` give at `cost`.
///
/// # Errors
///
/// Those of [`Cost::checked`]; [`AppError::Inconsistent`] if the memory cannot be had.
pub fn derive_key(password: &str, salt: &[u8], cost: Cost) -> AppResult<Key> {
    let cost = cost.checked()?;
    let failed = |error: argon2::Error| AppError::Inconsistent(format!("the key could not be derived: {error}"));
    let params = Params::new(cost.memory_kib, cost.passes, cost.lanes, Some(KEY_BYTES)).map_err(failed)?;
    let mut key = Zeroizing::new([0u8; KEY_BYTES]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, key.as_mut_slice())
        .map_err(failed)?;
    Ok(key)
}

/// Encrypts `plaintext` with `key`: a fresh nonce followed by the encrypted message and its
/// authentication tag.
///
/// `context` is not encrypted and not part of the result, but the message only decrypts
/// when the same context is given back: it ties the message to where it belongs (the header
/// of its file, the name it is stored under), so that it cannot be moved somewhere else.
pub fn seal(key: &Key, context: &[u8], plaintext: &[u8]) -> AppResult<Vec<u8>> {
    let nonce: [u8; NONCE_BYTES] = random_bytes();
    let encrypted = cipher(key)
        .encrypt(&XNonce::from(nonce), Payload { msg: plaintext, aad: context })
        .map_err(|_| AppError::Inconsistent("the data could not be encrypted".to_string()))?;
    Ok([nonce.as_slice(), &encrypted].concat())
}

/// The message that [`seal`] encrypted, or `None` if `sealed` was not made with this key and
/// this context, or was changed since. The message is wiped when dropped.
pub fn open(key: &Key, context: &[u8], sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if sealed.len() < NONCE_BYTES + TAG_BYTES {
        return None;
    }
    let (nonce, encrypted) = sealed.split_at(NONCE_BYTES);
    let nonce: [u8; NONCE_BYTES] = nonce.try_into().ok()?;
    cipher(key).decrypt(&XNonce::from(nonce), Payload { msg: encrypted, aad: context }).ok().map(Zeroizing::new)
}

fn cipher(key: &Key) -> XChaCha20Poly1305 {
    // The key has exactly the length the cipher takes.
    XChaCha20Poly1305::new_from_slice(key.as_slice()).expect("a 32-byte key")
}

/// Checks a password that is about to protect something. It is not a strength meter: it
/// only refuses what is too short to be worth encrypting with.
///
/// # Errors
///
/// [`AppError::InvalidInput`] if it has fewer than [`MIN_PASSWORD_CHARS`] characters.
pub fn check_new_password(what: &str, password: &str) -> AppResult<()> {
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(AppError::InvalidInput(format!(
            "the {} must have at least {MIN_PASSWORD_CHARS} characters: a short one can be guessed however \
             well the data is encrypted",
            printable(what)
        )));
    }
    Ok(())
}

/// Fewest characters of a password that protects something.
pub const MIN_PASSWORD_CHARS: usize = 8;

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn key() -> Key {
        derive_key("correct horse battery staple", b"0123456789abcdef", Cost::QUICK).unwrap()
    }

    #[test]
    fn the_key_derivation_is_argon2id_as_everybody_else_computes_it() {
        // The value that the reference implementation prints for
        // `echo -n password | argon2 somesalt -id -t 2 -m 16 -p 1 -l 32`.
        let cost = Cost { memory_kib: 65_536, passes: 2, lanes: 1 };

        let key = derive_key("password", b"somesalt", cost).unwrap();

        assert_eq!(hex(key.as_slice()), "09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7");
    }

    #[test]
    fn the_same_password_and_salt_give_the_same_key_and_anything_else_another() {
        let other_password = derive_key("correct horse battery stapl3", b"0123456789abcdef", Cost::QUICK).unwrap();
        let other_salt = derive_key("correct horse battery staple", b"0123456789abcdeX", Cost::QUICK).unwrap();

        assert_eq!(key(), key());
        assert_ne!(key(), other_password);
        assert_ne!(key(), other_salt);
    }

    #[test]
    fn the_cost_of_real_keys_is_at_least_what_is_recommended() {
        // OWASP's minimum for Argon2id is 19 MiB with two passes. Checked when compiling.
        const { assert!(Cost::STANDARD.memory_kib >= 19 * 1024 && Cost::STANDARD.passes >= 2) };
        assert!(Cost::STANDARD.checked().is_ok());
        assert_eq!(Cost::for_new_keys(), Cost::QUICK, "this is a test build");
    }

    #[test]
    fn a_cost_that_a_file_could_use_to_exhaust_the_computer_is_refused() {
        let absurd = [
            Cost { memory_kib: 4 * 1024 * 1024, passes: 1, lanes: 1 },
            Cost { memory_kib: 64, passes: 1_000_000, lanes: 1 },
            Cost { memory_kib: 64, passes: 1, lanes: 4096 },
            Cost { memory_kib: 0, passes: 1, lanes: 1 },
            Cost { memory_kib: 64, passes: 0, lanes: 1 },
            Cost { memory_kib: 64, passes: 1, lanes: 0 },
        ];

        for cost in absurd {
            assert!(matches!(derive_key("password", b"somesaltsomesalt", cost), Err(AppError::InvalidInput(_))));
        }
    }

    #[test]
    fn what_is_sealed_opens_with_the_same_key_and_context() {
        let message = "ñandú 🔐 s3cret".as_bytes();

        let sealed = seal(&key(), b"where it belongs", message).unwrap();

        assert_eq!(sealed.len(), NONCE_BYTES + message.len() + TAG_BYTES);
        assert_eq!(open(&key(), b"where it belongs", &sealed).unwrap().as_slice(), message);
    }

    #[test]
    fn it_does_not_open_with_another_key_another_context_or_after_any_change() {
        let sealed = seal(&key(), b"context", b"s3cret").unwrap();
        let other_key: Key = Zeroizing::new(random_bytes());

        assert!(open(&other_key, b"context", &sealed).is_none());
        assert!(open(&key(), b"another context", &sealed).is_none());
        for at in 0..sealed.len() {
            let mut changed = sealed.clone();
            changed[at] ^= 1;
            assert!(open(&key(), b"context", &changed).is_none(), "a change in byte {at} went unnoticed");
        }
        assert!(open(&key(), b"context", &sealed[..sealed.len() - 1]).is_none(), "truncated");
        assert!(open(&key(), b"context", b"short").is_none());
    }

    #[test]
    fn sealing_the_same_message_twice_gives_different_data() {
        let first = seal(&key(), b"", b"s3cret").unwrap();
        let second = seal(&key(), b"", b"s3cret").unwrap();

        assert_ne!(first, second, "every message has its own nonce");
        assert!(!first.windows(6).any(|window| window == b"s3cret"), "the message is not readable in it");
    }

    #[test]
    fn an_empty_message_can_be_sealed() {
        let sealed = seal(&key(), b"context", b"").unwrap();

        assert_eq!(open(&key(), b"context", &sealed).unwrap().as_slice(), b"");
    }

    #[test]
    fn a_password_too_short_to_protect_anything_is_refused() {
        assert!(check_new_password("passphrase", "seven77").is_err());
        assert!(check_new_password("passphrase", "eight888").is_ok());
        assert!(check_new_password("passphrase", "ñandúes8").is_ok(), "characters, not bytes");
    }
}
