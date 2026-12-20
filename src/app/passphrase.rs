//! Memorizable passwords: diceware passphrases.
//!
//! Each word is drawn uniformly at random from the EFF long word list (7776 words, about
//! 12.9 bits each) with the same cryptographically secure generator used for random
//! passwords. The words are capitalized and followed by a two-digit number so that the result
//! also satisfies sites that demand upper case, lower case, a digit and a symbol.
//!
//! Word list: "EFF's Long Wordlist" by the Electronic Frontier Foundation
//! (<https://www.eff.org/dice>), used under the Creative Commons Attribution 3.0 US license.

use crate::app::error::{AppError, AppResult};
use rand::{thread_rng, Rng};
use std::fmt;
use std::sync::OnceLock;

const EFF_LONG_WORD_LIST: &str = include_str!("eff_large_wordlist.txt");

/// Fewest words in a passphrase (about 71 bits with the number).
pub const MIN_WORDS: usize = 5;
/// Most words in a passphrase.
pub const MAX_WORDS: usize = 12;
/// Words in a passphrase when the user has not chosen (about 84 bits with the number).
pub const DEFAULT_WORDS: usize = 6;

/// The numbers a passphrase can end with.
const NUMBERS: std::ops::RangeInclusive<u32> = 10..=99;

/// The words and the range of numbers used by the generator this module replaces. It chose
/// two of eight words and a number, so it could only produce 5696 different passwords.
const OLD_GENERATOR_WORDS: [&str; 8] = ["Tiger", "Orange", "Mountain", "River", "Cloud", "Sky", "Sun", "Moon"];

/// The EFF long word list.
pub fn word_list() -> &'static [&'static str] {
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| EFF_LONG_WORD_LIST.lines().collect())
}

/// A randomly generated passphrase. It holds a secret, so it deliberately has no `Debug`.
pub struct Passphrase {
    pub words: Vec<&'static str>,
    pub number: u32,
}

impl Passphrase {
    /// Generates a passphrase of `words` words.
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidInput`] if `words` is outside [`MIN_WORDS`]..=[`MAX_WORDS`].
    pub fn generate(words: usize) -> AppResult<Self> {
        check_words(words)?;
        let list = word_list();
        let mut rng = thread_rng();
        Ok(Self {
            words: (0..words).map(|_| list[rng.gen_range(0..list.len())]).collect(),
            number: rng.gen_range(NUMBERS),
        })
    }
}

impl fmt::Display for Passphrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for word in &self.words {
            let mut letters = word.chars();
            if let Some(first) = letters.next() {
                write!(f, "{}{}-", first.to_ascii_uppercase(), letters.as_str())?;
            }
        }
        write!(f, "{}", self.number)
    }
}

/// Accepts `words` if a passphrase may have that many words.
pub fn check_words(words: usize) -> AppResult<usize> {
    if (MIN_WORDS..=MAX_WORDS).contains(&words) {
        Ok(words)
    } else {
        Err(AppError::InvalidInput(format!(
            "a memorizable password must have between {MIN_WORDS} and {MAX_WORDS} words, not {words}"
        )))
    }
}

/// Parses a number of words typed by the user.
pub fn parse_words(text: &str) -> AppResult<usize> {
    let words = text.parse::<usize>().map_err(|_| {
        AppError::InvalidInput(format!(
            "'{}' is not a valid number of words: expected a whole number",
            crate::app::display::printable(text)
        ))
    })?;
    check_words(words)
}

/// Entropy, in bits, of a passphrase of `words` words: every word and the final number are
/// independent uniform choices.
pub fn entropy_bits(words: usize) -> f64 {
    let numbers = f64::from(NUMBERS.end() - NUMBERS.start() + 1);
    words as f64 * (word_list().len() as f64).log2() + numbers.log2()
}

/// Whether `password` has the shape produced by the generator this module replaces
/// (`Word-NN-Word` with both words among its eight). Such a password is one of only 5696
/// possibilities and should be replaced.
pub fn is_from_the_old_generator(password: &str) -> bool {
    let parts: Vec<&str> = password.split('-').collect();
    match parts.as_slice() {
        [first, number, second] => {
            OLD_GENERATOR_WORDS.contains(first)
                && OLD_GENERATOR_WORDS.contains(second)
                && number.len() == 2
                && number.bytes().all(|digit| digit.is_ascii_digit())
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::error::AppError;
    use std::collections::HashSet;

    #[test]
    fn the_word_list_is_the_complete_eff_long_list() {
        let list = word_list();

        assert_eq!(list.len(), 7776);
        assert_eq!(list.first(), Some(&"abacus"));
        assert_eq!(list.last(), Some(&"zoom"));
        assert_eq!(list.iter().collect::<HashSet<_>>().len(), 7776, "every word is distinct");
    }

    #[test]
    fn a_passphrase_has_the_requested_number_of_words_all_from_the_list() {
        let list: HashSet<&str> = word_list().iter().copied().collect();

        let passphrase = Passphrase::generate(6).unwrap();

        assert_eq!(passphrase.words.len(), 6);
        assert!(passphrase.words.iter().all(|word| list.contains(word)));
        assert!((10..=99).contains(&passphrase.number));
    }

    #[test]
    fn a_passphrase_is_written_as_capitalized_words_and_a_number_joined_by_hyphens() {
        let passphrase = Passphrase { words: vec!["abacus", "t-shirt", "zoom"], number: 42 };

        assert_eq!(passphrase.to_string(), "Abacus-T-shirt-Zoom-42");
    }

    #[test]
    fn the_number_of_words_is_limited() {
        for words in [0, 1, MIN_WORDS - 1, MAX_WORDS + 1] {
            assert!(matches!(Passphrase::generate(words), Err(AppError::InvalidInput(_))), "{words} words");
        }
        assert!(Passphrase::generate(MIN_WORDS).is_ok());
        assert!(Passphrase::generate(MAX_WORDS).is_ok());
    }

    #[test]
    fn the_default_passphrase_has_at_least_77_bits_of_entropy() {
        let bits = entropy_bits(DEFAULT_WORDS);

        assert!(bits >= 77.0, "{bits} bits");
        assert!((entropy_bits(6) - 84.04).abs() < 0.01, "6 words + number = {} bits", entropy_bits(6));
    }

    #[test]
    fn passphrases_draw_from_the_whole_list() {
        // 2000 passphrases are 12000 draws: about 6100 distinct words are expected from a
        // uniform choice among 7776. The previous generator knew 8 words.
        let mut seen = HashSet::new();
        for _ in 0..2000 {
            seen.extend(Passphrase::generate(6).unwrap().words);
        }

        assert!(seen.len() > 5500, "only {} distinct words were drawn", seen.len());
    }

    #[test]
    fn two_passphrases_are_different() {
        assert_ne!(Passphrase::generate(6).unwrap().to_string(), Passphrase::generate(6).unwrap().to_string());
    }

    #[test]
    fn passwords_from_the_old_generator_are_recognised() {
        for old in ["Tiger-85-Cloud", "Moon-10-Sun", "Sky-98-Sky"] {
            assert!(is_from_the_old_generator(old), "{old}");
        }
        for other in ["tiger-85-cloud", "Tiger-5-Cloud", "Tiger-85-Abacus", "Abacus-T-shirt-Zoom-42", ""] {
            assert!(!is_from_the_old_generator(other), "{other}");
        }
    }
}
