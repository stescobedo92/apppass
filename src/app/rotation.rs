//! Reminders to change a password: `apppass edit bank --rotate-every 90d`.
//!
//! The vault already records when each password was last set. An entry can also say how often
//! its password should be changed, and then apppass says when it is time: where the entry is
//! listed, when the password is used, and with `list --due`, which is made for a script that
//! runs now and then. Nothing is changed by itself: only the site can accept a new password.

use crate::app::display::printable;
use crate::app::error::{AppError, AppResult};
use crate::app::index::Record;

const SECONDS_IN_A_DAY: u64 = 24 * 60 * 60;
/// The longest interval, in days: ten years.
const MAX_DAYS: u32 = 3650;

/// Parses how often a password is to be changed, in days: `90d`, `12w` or `1y`. An empty text
/// or `never` is no reminder.
///
/// # Errors
///
/// [`AppError::InvalidInput`] if it is none of those.
pub fn parse_interval(text: &str) -> AppResult<Option<u32>> {
    let text = text.trim();
    if text.is_empty() || text.eq_ignore_ascii_case("never") {
        return Ok(None);
    }
    let days = text.char_indices().last().and_then(|(at, unit)| {
        let each = match unit {
            'd' => 1,
            'w' => 7,
            'y' => 365,
            _ => return None,
        };
        text[..at].parse::<u32>().ok()?.checked_mul(each)
    });
    days.filter(|days| (1..=MAX_DAYS).contains(days)).map(Some).ok_or_else(|| {
        AppError::InvalidInput(format!(
            "'{}' is not how often to change a password: write a number followed by d, w or y, as in 90d, or never",
            printable(text)
        ))
    })
}

/// When a password is to be changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Due {
    /// In this many days, at least one.
    In(u64),
    /// It has been time for this many days; none if it is today.
    For(u64),
    /// When it was last changed is not known: it was stored before that was recorded.
    Unknown,
}

impl Due {
    /// Whether it is time to change it.
    pub fn is_now(self) -> bool {
        !matches!(self, Due::In(_))
    }

    /// For a message, after the name of the entry or a colon.
    pub fn describe(self) -> String {
        let days = |count: u64| if count == 1 { "1 day".to_string() } else { format!("{count} days") };
        match self {
            Due::In(count) => format!("to be changed in {}", days(count)),
            Due::For(0) => "to be changed today".to_string(),
            Due::For(count) => format!("to be changed, {} late", days(count)),
            Due::Unknown => "to be changed: it is not known when it last was".to_string(),
        }
    }
}

/// When the password of `record` is to be changed. `None` if it has no reminder, or if it is
/// a temporary one, which has an end of its own.
pub fn due(record: &Record, now: u64) -> Option<Due> {
    let every = record.details.rotate_every?;
    if record.kind == crate::app::index::Kind::Temporary {
        return None;
    }
    let Some(changed_at) = record.changed_at else {
        return Some(Due::Unknown);
    };
    let at = changed_at.saturating_add(u64::from(every) * SECONDS_IN_A_DAY);
    Some(match now.checked_sub(at) {
        Some(late) => Due::For(late / SECONDS_IN_A_DAY),
        None => Due::In((at - now).div_ceil(SECONDS_IN_A_DAY)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::index::Kind;

    const DAY: u64 = SECONDS_IN_A_DAY;

    #[test]
    fn how_often_is_written_with_a_unit() {
        for (text, days) in [("90d", 90), ("12w", 84), (" 1y ", 365), ("1d", 1), ("10y", 3650)] {
            assert_eq!(parse_interval(text).unwrap(), Some(days), "{text}");
        }
        for text in ["", "never", "Never"] {
            assert_eq!(parse_interval(text).unwrap(), None, "'{text}'");
        }
        for text in ["90", "d", "0d", "11y", "3m", "-5d", "1.5y", "99999999999d", "5é"] {
            assert!(matches!(parse_interval(text), Err(AppError::InvalidInput(_))), "'{text}' was accepted");
        }
    }

    fn changed(at: Option<u64>, every: Option<u32>) -> Record {
        let mut record = Record { changed_at: at, ..Record::new("bank", Kind::Auto) };
        record.details.rotate_every = every;
        record
    }

    #[test]
    fn it_is_time_once_the_days_have_passed() {
        let now = 1000 * DAY;
        assert_eq!(due(&changed(Some(now), None), now), None, "without a reminder");
        assert_eq!(due(&changed(Some(now), Some(90)), now), Some(Due::In(90)));
        assert_eq!(due(&changed(Some(now - 89 * DAY - 1), Some(90)), now), Some(Due::In(1)));
        assert_eq!(due(&changed(Some(now - 90 * DAY), Some(90)), now), Some(Due::For(0)));
        assert_eq!(due(&changed(Some(now - 102 * DAY), Some(90)), now), Some(Due::For(12)));
        assert_eq!(due(&changed(None, Some(90)), now), Some(Due::Unknown));
        assert_eq!(due(&changed(Some(now + 10 * DAY), Some(1)), now), Some(Due::In(11)), "a clock that was wrong");
        assert_eq!(due(&changed(Some(u64::MAX), Some(3650)), now).map(Due::is_now), Some(false), "no overflow");
    }

    #[test]
    fn a_temporary_password_is_not_to_be_changed() {
        let record = Record { kind: Kind::Temporary, ..changed(Some(0), Some(1)) };

        assert_eq!(due(&record, 1000 * DAY), None);
    }

    #[test]
    fn it_is_said_in_words() {
        assert_eq!(Due::In(1).describe(), "to be changed in 1 day");
        assert_eq!(Due::For(0).describe(), "to be changed today");
        assert_eq!(Due::For(12).describe(), "to be changed, 12 days late");
    }
}
