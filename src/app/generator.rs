//! What a generated password is made of.
//!
//! A password is drawn uniformly at random from the set of strings that use every kind of
//! character of its recipe at least once: a lower-case letter, an upper-case letter, a digit
//! and, when asked for, a symbol. Sites that demand "one of each" then accept it, and nothing
//! about the password can be guessed from the rule except what the rule itself excludes,
//! which [`Recipe::entropy_bits`] accounts for.

use crate::app::display::printable;
use crate::app::error::{AppError, AppResult};
use rand::{thread_rng, Rng};

const LOWER_CASE: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPER_CASE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";

/// The symbols used when symbols are asked for without saying which. They are the ones that
/// sites which restrict symbols most often accept.
pub const DEFAULT_SYMBOLS: &str = "!@#$%^&*-_=+?";

/// Characters that are easy to take for one another when a password is read aloud, copied
/// from paper or typed from a screen.
pub const AMBIGUOUS: &str = "0Oo1lI|";

/// What generated passwords are made of: the kinds of character they draw from, each of
/// which appears at least once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recipe {
    /// Lower case, upper case, digits and, last, the symbols if there are any.
    kinds: Vec<Vec<char>>,
}

impl Default for Recipe {
    /// Letters and digits.
    fn default() -> Self {
        Self { kinds: [LOWER_CASE, UPPER_CASE, DIGITS].iter().map(|kind| kind.chars().collect()).collect() }
    }
}

impl Recipe {
    /// Letters and digits, plus `symbols` if given, minus the characters in [`AMBIGUOUS`] if
    /// `no_ambiguous`.
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidInput`] if `symbols` is empty or holds anything that is not an
    /// ASCII punctuation character, or if leaving out the ambiguous ones leaves no symbol.
    pub fn new(symbols: Option<&str>, no_ambiguous: bool) -> AppResult<Self> {
        let mut kinds = Self::default().kinds;
        if let Some(symbols) = symbols {
            if symbols.is_empty() || !symbols.chars().all(|symbol| symbol.is_ascii_punctuation()) {
                return Err(AppError::InvalidInput(format!(
                    "'{}' is not a set of symbols: write the symbols to use one after another, as in {DEFAULT_SYMBOLS}",
                    printable(symbols)
                )));
            }
            let mut set: Vec<char> = symbols.chars().collect();
            set.sort_unstable();
            set.dedup();
            kinds.push(set);
        }
        if no_ambiguous {
            for kind in &mut kinds {
                kind.retain(|character| !AMBIGUOUS.contains(*character));
            }
            if kinds.iter().any(Vec::is_empty) {
                return Err(AppError::InvalidInput(
                    "no symbol is left once the ambiguous ones are removed: choose other symbols".to_string(),
                ));
            }
        }
        Ok(Self { kinds })
    }

    /// A random password of `length` characters that has at least one of each kind.
    ///
    /// Candidates are drawn uniformly from every string over the alphabet and the first one
    /// that has all the kinds is kept, so every acceptable password is equally likely.
    /// `length` must be at least the number of kinds; the limits of the program guarantee it.
    pub fn generate(&self, length: usize) -> String {
        let alphabet: Vec<char> = self.kinds.concat();
        let mut rng = thread_rng();
        loop {
            let candidate: String = (0..length).map(|_| alphabet[rng.gen_range(0..alphabet.len())]).collect();
            if self.kinds.iter().all(|kind| candidate.chars().any(|character| kind.contains(&character))) {
                return candidate;
            }
        }
    }

    /// Entropy, in bits, of a password of `length` characters made with this recipe: the
    /// base-two logarithm of how many different passwords [`Recipe::generate`] can return.
    pub fn entropy_bits(&self, length: usize) -> f64 {
        bits_of(&self.kinds.iter().map(Vec::len).collect::<Vec<_>>(), length)
    }

    /// The recipe in words, for a message: "letters, digits and the symbols !@#".
    pub fn describe(&self) -> String {
        let alphabet: Vec<char> = self.kinds.concat();
        let without_ambiguous = !AMBIGUOUS.chars().any(|character| alphabet.contains(&character));
        let mut description = match self.kinds.get(3) {
            Some(symbols) => format!("letters, digits and the symbols {}", symbols.iter().collect::<String>()),
            None => "letters and digits".to_string(),
        };
        if without_ambiguous {
            description.push_str(", without characters that look alike");
        }
        description
    }
}

/// The base-two logarithm of how many strings of `length` characters, over an alphabet made
/// of kinds of these sizes, use every kind at least once.
///
/// By inclusion and exclusion, that count is the sum over every set of kinds of
/// `(-1)^(size of the set) * (alphabet - characters of the set)^length`. It is computed as a
/// fraction of all the strings, which keeps the numbers small enough for floating point.
fn bits_of(kind_sizes: &[usize], length: usize) -> f64 {
    let alphabet: usize = kind_sizes.iter().sum();
    let mut fraction = 0.0;
    for left_out in 0u32..(1 << kind_sizes.len()) {
        let excluded: usize =
            kind_sizes.iter().enumerate().filter(|(kind, _)| left_out & (1 << kind) != 0).map(|(_, size)| size).sum();
        let term = ((alphabet - excluded) as f64 / alphabet as f64).powf(length as f64);
        fraction += if left_out.count_ones() % 2 == 0 { term } else { -term };
    }
    length as f64 * (alphabet as f64).log2() + fraction.log2()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn samples(recipe: &Recipe, length: usize) -> Vec<String> {
        (0..200).map(|_| recipe.generate(length)).collect()
    }

    #[test]
    fn the_default_recipe_is_letters_and_digits_with_one_of_each_kind() {
        for password in samples(&Recipe::default(), 8) {
            assert_eq!(password.chars().count(), 8);
            assert!(password.chars().all(|c| c.is_ascii_alphanumeric()), "{password}");
            assert!(password.chars().any(|c| c.is_ascii_lowercase()), "{password}");
            assert!(password.chars().any(|c| c.is_ascii_uppercase()), "{password}");
            assert!(password.chars().any(|c| c.is_ascii_digit()), "{password}");
        }
    }

    #[test]
    fn a_recipe_with_symbols_always_uses_one() {
        let recipe = Recipe::new(Some(DEFAULT_SYMBOLS), false).unwrap();

        for password in samples(&recipe, 8) {
            assert!(password.chars().any(|c| DEFAULT_SYMBOLS.contains(c)), "{password}");
            assert!(password.chars().all(|c| c.is_ascii_alphanumeric() || DEFAULT_SYMBOLS.contains(c)), "{password}");
        }
    }

    #[test]
    fn only_the_chosen_symbols_are_used() {
        let recipe = Recipe::new(Some("#--#"), false).unwrap();

        for password in samples(&recipe, 12) {
            assert!(password.contains(['#', '-']), "{password}");
            assert!(password.chars().all(|c| c.is_ascii_alphanumeric() || "#-".contains(c)), "{password}");
        }
        assert_eq!(recipe, Recipe::new(Some("-#"), false).unwrap(), "order and repetition do not matter");
    }

    #[test]
    fn characters_that_look_alike_are_never_used_when_left_out() {
        let recipe = Recipe::new(Some("|!"), true).unwrap();

        for password in samples(&recipe, 40) {
            assert!(!password.contains(|c| AMBIGUOUS.contains(c)), "{password}");
        }
    }

    #[test]
    fn a_set_that_is_not_made_of_symbols_is_refused() {
        for set in ["", "abc", "1", "# -", "é", "!\u{1b}"] {
            assert!(matches!(Recipe::new(Some(set), false), Err(AppError::InvalidInput(_))), "{set:?}");
        }
        assert!(
            matches!(Recipe::new(Some("|"), true), Err(AppError::InvalidInput(_))),
            "the only symbol is an ambiguous one"
        );
    }

    #[test]
    fn every_password_that_meets_the_rule_can_come_out() {
        // With a tiny length, every kind of arrangement shows up quickly.
        let recipe = Recipe::default();
        let starts_with =
            |test: fn(&char) -> bool| (0..300).any(|_| recipe.generate(3).chars().next().is_some_and(|c| test(&c)));

        assert!(starts_with(char::is_ascii_lowercase));
        assert!(starts_with(char::is_ascii_uppercase));
        assert!(starts_with(char::is_ascii_digit));
    }

    #[test]
    fn the_number_of_possible_passwords_is_counted_exactly() {
        // Small enough to count by hand: one character of each of two kinds, in either order.
        assert!((bits_of(&[1, 1], 2) - 1.0).abs() < 1e-9);
        // {a, b} and {X}, two characters: aX, Xa, bX, Xb.
        assert!((bits_of(&[2, 1], 2) - 2.0).abs() < 1e-9);
        // Three kinds of one character, three characters: the 3! orders.
        assert!((bits_of(&[1, 1, 1], 3) - 6f64.log2()).abs() < 1e-9);
        // {a, b}, {X}, three characters: all 27 minus those without X (8) minus XXX (1).
        assert!((bits_of(&[2, 1], 3) - 18f64.log2()).abs() < 1e-9);
    }

    #[test]
    fn the_rule_costs_almost_nothing_at_the_default_length() {
        let plain = 30.0 * 62f64.log2();
        let bits = Recipe::default().entropy_bits(30);

        assert!(bits < plain && bits > plain - 0.01, "{bits} against {plain}");
        assert!(Recipe::new(Some(DEFAULT_SYMBOLS), false).unwrap().entropy_bits(30) > bits, "symbols add to it");
        assert!(Recipe::new(None, true).unwrap().entropy_bits(30) < bits, "a smaller alphabet takes from it");
    }

    #[test]
    fn a_recipe_says_what_it_is_made_of() {
        assert_eq!(Recipe::default().describe(), "letters and digits");
        assert_eq!(Recipe::new(Some("#-"), false).unwrap().describe(), "letters, digits and the symbols #-");
        assert!(Recipe::new(None, true).unwrap().describe().ends_with("without characters that look alike"));
    }
}
