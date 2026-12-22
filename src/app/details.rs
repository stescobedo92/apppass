//! What a user records about an entry besides its password: who signs in, where, and notes.
//!
//! The details live in the index next to the name of the entry (see [`crate::app::index`]),
//! so they are protected by the credential store exactly like the list of applications is.
//! They are free text. The rules below only keep out what could not be shown back safely on
//! a terminal and what would make the index grow without limit.

use crate::app::display::{is_unsafe_to_print, printable};
use crate::app::error::{AppError, AppResult};
use serde::{Deserialize, Serialize};

/// Longest user name, in characters.
pub const MAX_USERNAME_CHARS: usize = 256;
/// Longest address, in characters.
pub const MAX_URL_CHARS: usize = 2048;
/// Longest notes, in characters.
pub const MAX_NOTES_CHARS: usize = 2000;
/// Most tags an entry can have.
pub const MAX_TAGS: usize = 20;
/// Longest tag, in characters.
pub const MAX_TAG_CHARS: usize = 40;

/// The details of one entry. An empty field means that nothing was recorded.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Details {
    /// The account the password belongs to.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub username: String,
    /// Where the password is used.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
    /// Anything else worth remembering. The only field that can have several lines.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub notes: String,
    /// Labels to find the entry by, in the order they were given.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// How often the password should be changed, in days (see [`crate::app::rotation`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotate_every: Option<u32>,
}

impl Details {
    /// Whether nothing was recorded.
    pub fn is_empty(&self) -> bool {
        self.username.is_empty()
            && self.url.is_empty()
            && self.notes.is_empty()
            && self.tags.is_empty()
            && self.rotate_every.is_none()
    }

    /// The same details, tidied and checked as [`DetailsChange::validated`] does.
    pub fn validated(self) -> AppResult<Self> {
        let all = DetailsChange {
            username: Some(self.username),
            url: Some(self.url),
            notes: Some(self.notes),
            tags: Some(self.tags),
            rotate_every: Some(self.rotate_every),
        };
        Ok(all.validated()?.into_details())
    }
}

/// A change to the details of an entry. A field that is `None` is left as it is; an empty
/// value clears it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DetailsChange {
    pub username: Option<String>,
    pub url: Option<String>,
    pub notes: Option<String>,
    pub tags: Option<Vec<String>>,
    /// `Some(None)` removes the reminder.
    pub rotate_every: Option<Option<u32>>,
}

impl DetailsChange {
    /// Whether the change leaves every field as it is.
    pub fn is_empty(&self) -> bool {
        self.username.is_none()
            && self.url.is_none()
            && self.notes.is_none()
            && self.tags.is_none()
            && self.rotate_every.is_none()
    }

    /// The same change with every value tidied (surrounding white space removed, line breaks
    /// unified, repeated tags dropped) and checked against the limits.
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidInput`] naming the field that is too long or holds characters that
    /// cannot be shown safely.
    pub fn validated(self) -> AppResult<Self> {
        Ok(Self {
            username: self.username.map(|value| single_line("user name", &value, MAX_USERNAME_CHARS)).transpose()?,
            url: self.url.map(|value| single_line("address", &value, MAX_URL_CHARS)).transpose()?,
            notes: self.notes.map(|value| notes(&value)).transpose()?,
            tags: self.tags.map(tags).transpose()?,
            rotate_every: self.rotate_every,
        })
    }

    /// Applies the change to `details`.
    pub fn apply_to(&self, details: &mut Details) {
        if let Some(username) = &self.username {
            details.username.clone_from(username);
        }
        if let Some(url) = &self.url {
            details.url.clone_from(url);
        }
        if let Some(notes) = &self.notes {
            details.notes.clone_from(notes);
        }
        if let Some(tags) = &self.tags {
            details.tags.clone_from(tags);
        }
        if let Some(rotate_every) = self.rotate_every {
            details.rotate_every = rotate_every;
        }
    }

    /// The details of a new entry that starts with this change.
    pub fn into_details(self) -> Details {
        let mut details = Details::default();
        self.apply_to(&mut details);
        details
    }
}

/// Splits a comma-separated list of tags. Checking them is left to [`DetailsChange::validated`].
pub fn parse_tags(text: &str) -> Vec<String> {
    text.split(',').map(str::trim).filter(|tag| !tag.is_empty()).map(String::from).collect()
}

fn too_long(what: &str, limit: usize) -> AppError {
    AppError::InvalidInput(format!("the {what} is longer than {limit} characters"))
}

fn unsafe_characters(what: &str) -> AppError {
    AppError::InvalidInput(format!("the {what} contains control or text-direction characters"))
}

/// A value that must fit on one line.
fn single_line(what: &str, value: &str, limit: usize) -> AppResult<String> {
    let value = value.trim();
    if value.chars().any(is_unsafe_to_print) {
        return Err(unsafe_characters(what));
    }
    if value.chars().count() > limit {
        return Err(too_long(what, limit));
    }
    Ok(value.to_string())
}

/// Notes: several lines of text. Line breaks are stored as `\n` whatever the file or the
/// terminal they came from used.
fn notes(value: &str) -> AppResult<String> {
    let value = value.replace("\r\n", "\n").replace('\r', "\n");
    let value = value.trim();
    if value.chars().any(|c| c != '\n' && is_unsafe_to_print(c)) {
        return Err(unsafe_characters("notes"));
    }
    if value.chars().count() > MAX_NOTES_CHARS {
        return Err(too_long("notes", MAX_NOTES_CHARS));
    }
    Ok(value.to_string())
}

fn tags(given: Vec<String>) -> AppResult<Vec<String>> {
    let mut kept: Vec<String> = Vec::new();
    for tag in given {
        let tag = tag.trim();
        if tag.is_empty() || kept.iter().any(|known| known == tag) {
            continue;
        }
        if tag.contains(',') || tag.chars().any(is_unsafe_to_print) {
            return Err(AppError::InvalidInput(format!(
                "'{}' is not a valid tag: it contains a comma, or control or text-direction characters",
                printable(tag)
            )));
        }
        if tag.chars().count() > MAX_TAG_CHARS {
            return Err(AppError::InvalidInput(format!(
                "'{}' is not a valid tag: it is longer than {MAX_TAG_CHARS} characters",
                printable(tag)
            )));
        }
        kept.push(tag.to_string());
    }
    if kept.len() > MAX_TAGS {
        return Err(AppError::InvalidInput(format!("an entry can have at most {MAX_TAGS} tags, not {}", kept.len())));
    }
    Ok(kept)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn change() -> DetailsChange {
        DetailsChange::default()
    }

    fn rejected(change: DetailsChange) -> String {
        match change.validated() {
            Err(AppError::InvalidInput(reason)) => reason,
            other => panic!("expected the change to be rejected, got {other:?}"),
        }
    }

    #[test]
    fn a_change_that_names_no_field_is_empty() {
        assert!(change().is_empty());
        assert!(!DetailsChange { notes: Some(String::new()), ..change() }.is_empty(), "clearing is a change");
    }

    #[test]
    fn values_are_stored_without_surrounding_white_space() {
        let tidy = DetailsChange {
            username: Some("  me@example.com ".into()),
            url: Some(" https://example.com/login\t".into()),
            notes: Some("\n first line \r\nsecond line\n\n".into()),
            tags: Some(vec![" work ".into(), "mail".into()]),
            rotate_every: None,
        }
        .validated()
        .unwrap();

        assert_eq!(tidy.username.as_deref(), Some("me@example.com"));
        assert_eq!(tidy.url.as_deref(), Some("https://example.com/login"));
        assert_eq!(tidy.notes.as_deref(), Some("first line \nsecond line"), "line breaks become \\n");
        assert_eq!(tidy.tags, Some(vec!["work".to_string(), "mail".to_string()]));
    }

    #[test]
    fn only_the_fields_named_by_a_change_are_modified() {
        let mut details = Details { username: "me".into(), url: "example.com".into(), ..Details::default() };

        DetailsChange { url: Some(String::new()), notes: Some("pin in the safe".into()), ..change() }
            .apply_to(&mut details);

        assert_eq!(details.username, "me", "not named: kept");
        assert_eq!(details.url, "", "named with an empty value: cleared");
        assert_eq!(details.notes, "pin in the safe");
    }

    #[test]
    fn a_new_entry_starts_with_the_details_of_its_change() {
        let details = DetailsChange { username: Some("me".into()), ..change() }.into_details();

        assert_eq!(details, Details { username: "me".into(), ..Details::default() });
        assert!(Details::default().is_empty() && !details.is_empty());
    }

    #[test]
    fn values_over_the_limits_are_rejected_naming_the_field() {
        let long = |chars: usize| "x".repeat(chars);

        assert!(
            rejected(DetailsChange { username: Some(long(MAX_USERNAME_CHARS + 1)), ..change() }).contains("user name")
        );
        assert!(rejected(DetailsChange { url: Some(long(MAX_URL_CHARS + 1)), ..change() }).contains("address"));
        assert!(rejected(DetailsChange { notes: Some(long(MAX_NOTES_CHARS + 1)), ..change() }).contains("notes"));
        assert!(rejected(DetailsChange { tags: Some(vec![long(MAX_TAG_CHARS + 1)]), ..change() }).contains("tag"));
        let many = (0..=MAX_TAGS).map(|n| format!("t{n}")).collect();
        assert!(rejected(DetailsChange { tags: Some(many), ..change() }).contains("at most"));

        let at_the_limit = DetailsChange {
            username: Some(long(MAX_USERNAME_CHARS)),
            url: Some(long(MAX_URL_CHARS)),
            notes: Some(long(MAX_NOTES_CHARS)),
            tags: Some((0..MAX_TAGS).map(|n| format!("t{n}")).collect()),
            rotate_every: None,
        };
        assert!(at_the_limit.validated().is_ok());
    }

    #[test]
    fn the_limits_count_characters_not_bytes() {
        let accented = "ñ".repeat(MAX_TAG_CHARS);

        assert!(DetailsChange { tags: Some(vec![accented]), ..change() }.validated().is_ok());
    }

    #[test]
    fn text_that_could_drive_a_terminal_is_rejected() {
        let escape = "\u{1b}[2J";
        let right_to_left = "safe\u{202e}txt.exe";

        assert!(rejected(DetailsChange { username: Some(escape.into()), ..change() }).contains("user name"));
        assert!(rejected(DetailsChange { url: Some(right_to_left.into()), ..change() }).contains("address"));
        assert!(rejected(DetailsChange { notes: Some(escape.into()), ..change() }).contains("notes"));
        assert!(rejected(DetailsChange { tags: Some(vec![escape.into()]), ..change() }).contains("not a valid tag"));
        assert!(
            rejected(DetailsChange { username: Some("two\nlines".into()), ..change() }).contains("user name"),
            "only the notes can have several lines"
        );
    }

    #[test]
    fn notes_keep_their_line_breaks() {
        let kept = DetailsChange { notes: Some("one\ntwo\n\nfour".into()), ..change() }.validated().unwrap();

        assert_eq!(kept.notes.as_deref(), Some("one\ntwo\n\nfour"));
    }

    #[test]
    fn tags_are_split_on_commas_and_repeated_or_empty_ones_dropped() {
        assert_eq!(parse_tags(" work, mail ,,work "), ["work", "mail", "work"]);
        assert!(parse_tags(" , ").is_empty());

        let kept = DetailsChange { tags: Some(parse_tags("work, mail,, work")), ..change() }.validated().unwrap();
        assert_eq!(kept.tags, Some(vec!["work".to_string(), "mail".to_string()]));
    }

    #[test]
    fn details_that_are_empty_take_no_room_in_the_index() {
        assert_eq!(serde_json::to_string(&Details::default()).unwrap(), "{}");

        let stored = serde_json::to_string(&Details { username: "me".into(), ..Details::default() }).unwrap();
        assert_eq!(stored, r#"{"username":"me"}"#);
        assert_eq!(serde_json::from_str::<Details>("{}").unwrap(), Details::default());
    }
}
