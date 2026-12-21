//! Application names: what a user may call an entry of the vault.
//!
//! Names are free text. Passwords and the vault's own bookkeeping live in different
//! namespaces of the credential store, so no name is reserved and no character needs to be
//! escaped. The rules below only keep out names that cannot be typed back or that would
//! corrupt a terminal when printed.

use crate::app::error::{AppError, AppResult};

/// Longest application name, in characters.
pub const MAX_NAME_CHARS: usize = 128;

/// Checks that `name` can be used for a new entry.
pub fn validate(name: &str) -> AppResult<()> {
    let problem = if name.is_empty() {
        "it cannot be empty".to_string()
    } else if name.chars().count() > MAX_NAME_CHARS {
        format!("it is longer than {MAX_NAME_CHARS} characters")
    } else if name.chars().any(crate::app::display::is_unsafe_to_print) {
        "it contains control or text-direction characters".to_string()
    } else if name != name.trim() {
        "it starts or ends with white space".to_string()
    } else {
        return Ok(());
    };

    Err(AppError::InvalidInput(format!(
        "'{}' is not a valid application name: {problem}",
        crate::app::display::printable(name)
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::error::AppError;

    #[test]
    fn ordinary_names_are_valid_including_those_the_old_format_reserved() {
        for name in [
            "gmail",
            "My Bank",
            "aws,prod",
            "content_type",
            "account_otp_expiry",
            "apppass_index",
            "password_length",
            "index",
            "ñandú-✓",
            "a",
        ] {
            assert!(validate(name).is_ok(), "{name:?} should be valid");
        }
        assert!(validate(&"x".repeat(MAX_NAME_CHARS)).is_ok());
    }

    #[test]
    fn empty_padded_overlong_and_control_character_names_are_rejected() {
        let too_long = "x".repeat(MAX_NAME_CHARS + 1);
        for name in [
            "",
            " gmail",
            "gmail ",
            "\tgmail",
            "a\nb",
            "a\rb",
            "safe\x1b[2Kspoofed",
            "bell\x07",
            "c1\u{9b}2K",
            "gmail\u{202e}moc.live",
            too_long.as_str(),
        ] {
            assert!(matches!(validate(name), Err(AppError::InvalidInput(_))), "{name:?} should be rejected");
        }
    }

    #[test]
    fn the_error_message_does_not_carry_control_characters() {
        let message = validate("evil\x1b[2Kname").unwrap_err().to_string();

        assert!(!message.chars().any(char::is_control), "{message:?}");
    }
}
