//! Limits for the values a user can choose, defined once for the command line and the TUI.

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

/// Shortest idle time after which the interactive interface closes, in seconds.
pub const MIN_AUTO_LOCK_SECONDS: u64 = 10;
/// Longest idle time after which the interactive interface closes, in seconds (one day).
pub const MAX_AUTO_LOCK_SECONDS: u64 = 24 * 60 * 60;
/// Idle time used when the user has not chosen one, in seconds.
pub const DEFAULT_AUTO_LOCK_SECONDS: u64 = 300;

/// Parses the idle time typed by the user: `0` turns auto-lock off, anything else must be
/// within the limits.
pub fn parse_auto_lock(text: &str) -> AppResult<u64> {
    match text.parse::<u64>() {
        Ok(0) => Ok(0),
        Ok(seconds) if (MIN_AUTO_LOCK_SECONDS..=MAX_AUTO_LOCK_SECONDS).contains(&seconds) => Ok(seconds),
        _ => Err(AppError::InvalidInput(format!(
            "'{}' is not a valid idle time: use 0 to turn auto-lock off, or a number of seconds between \
             {MIN_AUTO_LOCK_SECONDS} and {MAX_AUTO_LOCK_SECONDS}",
            printable(text)
        ))),
    }
}

/// The idle time after which the interactive interface closes: the one saved in the
/// settings, or [`DEFAULT_AUTO_LOCK_SECONDS`] if none is saved or the saved value is not
/// valid. `None` means the user turned auto-lock off.
pub fn configured_auto_lock() -> Option<std::time::Duration> {
    let seconds = crate::app::keyring::setting(crate::app::keyring::AUTO_LOCK_SETTING)
        .and_then(|stored| parse_auto_lock(&stored).ok())
        .unwrap_or(DEFAULT_AUTO_LOCK_SECONDS);
    (seconds > 0).then(|| std::time::Duration::from_secs(seconds))
}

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

/// Parses how long the vault is to stay unlocked, as in `90s`, `15m` or `2h`, into seconds.
pub fn parse_session(text: &str) -> AppResult<u64> {
    use crate::app::session::{MAX_SECONDS, MIN_SECONDS};
    let seconds = text.trim().char_indices().last().and_then(|(at, unit)| {
        let each = match unit {
            's' => 1,
            'm' => 60,
            'h' => 60 * 60,
            _ => return None,
        };
        text.trim()[..at].parse::<u64>().ok()?.checked_mul(each)
    });
    seconds.filter(|seconds| (MIN_SECONDS..=MAX_SECONDS).contains(seconds)).ok_or_else(|| {
        AppError::InvalidInput(format!(
            "'{}' is not how long to stay unlocked: write a number followed by s, m or h, as in 15m, up to {}h",
            printable(text),
            MAX_SECONDS / 3600
        ))
    })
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
    fn the_auto_lock_time_is_zero_for_off_or_a_number_of_seconds_within_limits() {
        assert_eq!(parse_auto_lock("0").unwrap(), 0);
        assert_eq!(parse_auto_lock("10").unwrap(), 10);
        assert_eq!(parse_auto_lock("86400").unwrap(), 86400);
        for text in ["1", "9", "86401", "soon", "", "-1"] {
            assert!(matches!(parse_auto_lock(text), Err(AppError::InvalidInput(_))), "text {text:?}");
        }
    }

    #[test]
    fn the_configured_auto_lock_falls_back_to_five_minutes() {
        use crate::app::keyring::{set_setting, AUTO_LOCK_SETTING};
        crate::app::teststore::memory::fresh();
        assert_eq!(configured_auto_lock(), Some(std::time::Duration::from_secs(300)));

        for stored in ["3", "abc", "999999999"] {
            set_setting(AUTO_LOCK_SETTING, stored).unwrap();
            assert_eq!(configured_auto_lock(), Some(std::time::Duration::from_secs(300)), "stored {stored:?}");
        }

        set_setting(AUTO_LOCK_SETTING, "0").unwrap();
        assert_eq!(configured_auto_lock(), None, "zero turns it off");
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

    #[test]
    fn how_long_to_stay_unlocked_needs_a_unit_and_has_a_limit() {
        for (text, seconds) in [("90s", 90), ("15m", 900), ("2h", 7200), (" 12h ", 43200)] {
            assert_eq!(parse_session(text).unwrap(), seconds, "{text}");
        }
        for text in ["", "15", "m", "0m", "13h", "1d", "-5m", "1.5h", "99999999999999999999h", "15é"] {
            assert!(matches!(parse_session(text), Err(AppError::InvalidInput(_))), "'{text}' was accepted");
        }
    }
}
