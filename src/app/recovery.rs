//! The recovery code of a vault: what is written on paper for the day that the master password
//! is forgotten.
//!
//! It is made here, of 30 characters that cannot be mistaken for each other when they are read
//! from paper (Crockford's base 32: no I, L, O or U), which are 150 bits: nobody guesses it.
//! What it opens is in `app::lock`.

use crate::app::error::{AppError, AppResult};
use crate::app::seal;
use zeroize::Zeroizing;

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CHARS: usize = 30;
const GROUP: usize = 5;

/// A code that nobody else has, in groups of five characters.
pub fn new_code() -> Zeroizing<String> {
    // Each byte gives five bits, and 256 is a multiple of 32: no character is likelier.
    let random = Zeroizing::new(seal::random_bytes::<CHARS>());
    grouped(random.iter().map(|byte| ALPHABET[usize::from(byte % 32)] as char))
}

fn grouped(code: impl Iterator<Item = char>) -> Zeroizing<String> {
    let mut text = Zeroizing::new(String::with_capacity(CHARS + CHARS / GROUP));
    for (number, character) in code.enumerate() {
        if number > 0 && number % GROUP == 0 {
            text.push('-');
        }
        text.push(character);
    }
    text
}

/// The code that was typed, as [`new_code`] writes it: small letters are as good as capital
/// ones, the groups can be written in any way, and the letters that the code does not have are
/// the digits that they look like.
///
/// # Errors
///
/// [`AppError::InvalidInput`] if it cannot be a code.
pub fn typed(text: &str) -> AppResult<Zeroizing<String>> {
    let mut code = Zeroizing::new(String::with_capacity(text.len()));
    for character in text.chars().filter(|c| !c.is_whitespace() && *c != '-') {
        code.push(match character.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            known if known.is_ascii() && ALPHABET.contains(&(known as u8)) => known,
            _ => return Err(not_a_code()),
        });
    }
    if code.len() != CHARS {
        return Err(not_a_code());
    }
    Ok(grouped(code.chars()))
}

fn not_a_code() -> AppError {
    AppError::InvalidInput(format!(
        "that is not a recovery code: it has {CHARS} letters and digits, in groups of {GROUP}, without I, L, O or U"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::error::AppError;

    #[test]
    fn a_code_is_long_different_each_time_and_easy_to_copy() {
        let code = new_code();

        let groups: Vec<&str> = code.split('-').collect();
        assert_eq!(groups.len(), 6);
        assert!(groups.iter().all(|group| group.len() == 5), "{}", *code);
        assert!(code.chars().all(|c| c == '-' || c.is_ascii_digit() || c.is_ascii_uppercase()));
        assert!(!code.contains(['I', 'L', 'O', 'U']));
        assert_ne!(*code, *new_code());
    }

    #[test]
    fn every_character_is_used() {
        let used: std::collections::BTreeSet<char> =
            (0..100).flat_map(|_| new_code().chars().collect::<Vec<_>>()).filter(|c| *c != '-').collect();
        assert_eq!(used.len(), 32);
    }

    #[test]
    fn a_code_is_understood_however_it_is_copied() {
        let code = "0123A-45678-9ABCD-EFGH1-JKMN0-PQRST";
        for text in [
            code,
            "0123a45678 9abcd efgh1jkmn0pqrst",
            "  o123A - 45678 - 9ABCD - EFGHi - JKMNo - PQRST\n",
            "O123A-45678-9ABCD-EFGHl-JKMN0-PQRST",
        ] {
            assert_eq!(*typed(text).unwrap(), code, "{text}");
        }
    }

    #[test]
    fn what_cannot_be_a_code_is_said_before_it_is_tried() {
        let code = new_code();
        for text in ["", "correct horse battery staple", &code[..34], &format!("{}7", *code), &code.replace('-', "#")] {
            assert!(matches!(typed(text), Err(AppError::InvalidInput(_))), "{text}");
        }
    }
}
