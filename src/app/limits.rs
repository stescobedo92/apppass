//! Limits for the values a user can choose, defined once for the command line, the
//! interactive menu and the TUI.

use crate::app::display::printable;
use crate::app::error::{AppError, AppResult};

/// Shortest password apppass generates.
pub const MIN_PASSWORD_LENGTH: usize = 8;
/// Longest password apppass generates.
pub const MAX_PASSWORD_LENGTH: usize = 128;
/// Length used when the user has not chosen one.
pub const DEFAULT_PASSWORD_LENGTH: usize = 30;

/// Shortest life of a temporary password, in seconds.
pub const MIN_TTL_SECONDS: u64 = 1;
/// Longest life of a temporary password, in seconds (one year).
pub const MAX_TTL_SECONDS: u64 = 365 * 24 * 60 * 60;
/// Life of a temporary password when the user has not chosen one, in seconds.
pub const DEFAULT_TTL_SECONDS: u64 = 300;

/// Accepts `length` if a generated password may have that many characters.
pub fn check_length(length: usize) -> AppResult<usize> {
    if (MIN_PASSWORD_LENGTH..=MAX_PASSWORD_LENGTH).contains(&length) {
        Ok(length)
    } else {
        Err(AppError::InvalidInput(format!(
            "the password length must be between {MIN_PASSWORD_LENGTH} and {MAX_PASSWORD_LENGTH} characters, not {length}"
        )))
    }
}

/// Parses a password length typed by the user. Anything that is not a number in range is an
/// error: a mistyped length must not silently become the default.
pub fn parse_length(text: &str) -> AppResult<usize> {
    let length = text.parse::<usize>().map_err(|_| {
        AppError::InvalidInput(format!("'{}' is not a valid password length: expected a whole number", printable(text)))
    })?;
    check_length(length)
}

/// Accepts `ttl` if a temporary password may live that many seconds.
pub fn check_ttl(ttl: u64) -> AppResult<u64> {
    if (MIN_TTL_SECONDS..=MAX_TTL_SECONDS).contains(&ttl) {
        Ok(ttl)
    } else {
        Err(AppError::InvalidInput(format!(
            "the time-to-live must be between {MIN_TTL_SECONDS} and {MAX_TTL_SECONDS} seconds, not {ttl}"
        )))
    }
}

/// Parses a time-to-live in seconds typed by the user.
pub fn parse_ttl(text: &str) -> AppResult<u64> {
    let ttl = text.parse::<u64>().map_err(|_| {
        AppError::InvalidInput(format!(
            "'{}' is not a valid time-to-live: expected a whole number of seconds",
            printable(text)
        ))
    })?;
    check_ttl(ttl)
}

/// The default password length chosen in the settings. A stored value that is missing,
/// unreadable or outside the limits is ignored in favour of [`DEFAULT_PASSWORD_LENGTH`].
pub fn configured_length() -> usize {
    crate::app::keyring::setting(crate::app::keyring::PASSWORD_LENGTH_SETTING)
        .and_then(|stored| stored.parse::<usize>().ok())
        .and_then(|length| check_length(length).ok())
        .unwrap_or(DEFAULT_PASSWORD_LENGTH)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::error::AppError;

    #[test]
    fn lengths_inside_the_range_are_accepted() {
        assert_eq!(check_length(MIN_PASSWORD_LENGTH).unwrap(), 8);
        assert_eq!(check_length(30).unwrap(), 30);
        assert_eq!(check_length(MAX_PASSWORD_LENGTH).unwrap(), 128);
    }

    #[test]
    fn lengths_outside_the_range_are_rejected() {
        for length in [0, 1, 7, 129, usize::MAX] {
            assert!(matches!(check_length(length), Err(AppError::InvalidInput(_))), "length {length}");
        }
    }

    #[test]
    fn a_length_that_is_not_a_number_is_rejected_instead_of_ignored() {
        for text in ["abc", "", "-5", "12.5", " 16"] {
            assert!(matches!(parse_length(text), Err(AppError::InvalidInput(_))), "text {text:?}");
        }
        assert_eq!(parse_length("16").unwrap(), 16);
    }

    #[test]
    fn a_ttl_must_be_a_number_of_seconds_between_one_second_and_one_year() {
        assert_eq!(parse_ttl("1").unwrap(), 1);
        assert_eq!(parse_ttl("300").unwrap(), 300);
        assert_eq!(check_ttl(MAX_TTL_SECONDS).unwrap(), MAX_TTL_SECONDS);
        for text in ["0", "abc", "", "-1", "31536001", "18446744073709551615"] {
            assert!(matches!(parse_ttl(text), Err(AppError::InvalidInput(_))), "text {text:?}");
        }
    }

    #[test]
    fn the_configured_length_falls_back_to_the_default_when_unset_or_out_of_range() {
        crate::app::teststore::memory::fresh();
        assert_eq!(configured_length(), DEFAULT_PASSWORD_LENGTH);

        use crate::app::keyring::{set_setting, PASSWORD_LENGTH_SETTING};
        for stored in ["1", "0", "99999999999", "abc"] {
            set_setting(PASSWORD_LENGTH_SETTING, stored).unwrap();
            assert_eq!(configured_length(), DEFAULT_PASSWORD_LENGTH, "stored {stored:?}");
        }

        set_setting(PASSWORD_LENGTH_SETTING, "64").unwrap();
        assert_eq!(configured_length(), 64);
    }
}
