//! Finding entries by what is recorded about them.
//!
//! The same rule serves `apppass --list TEXT` and the search of the interactive interface:
//! an entry is found when every word of the text appears somewhere in its name, user name,
//! address, tags or notes, or in what its secrets are called, whatever the case of the
//! letters.

use crate::app::index::Record;

/// Whether `record` is found by `text`. An empty text finds everything.
pub fn matches(record: &Record, text: &str) -> bool {
    let details = &record.details;
    let haystack = [record.name.as_str(), details.username.as_str(), details.url.as_str(), details.notes.as_str()]
        .into_iter()
        .chain(details.tags.iter().map(String::as_str))
        .chain(record.fields.iter().map(|field| field.name.as_str()))
        .map(str::to_lowercase)
        .collect::<Vec<_>>();
    text.split_whitespace().map(str::to_lowercase).all(|word| haystack.iter().any(|field| field.contains(&word)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::index::Kind;

    fn github() -> Record {
        let mut record = Record::new("GitHub", Kind::Auto);
        record.details.username = "octocat".into();
        record.details.url = "https://github.com/login".into();
        record.details.notes = "Recovery codes in the safe".into();
        record.details.tags = vec!["work".into(), "Código".into()];
        record
    }

    #[test]
    fn an_entry_is_found_by_any_of_what_is_recorded_about_it() {
        for text in ["git", "octo", "/login", "safe", "work"] {
            assert!(matches(&github(), text), "'{text}' should find it");
        }
        assert!(!matches(&github(), "gitlab"));
    }

    #[test]
    fn the_case_of_the_letters_does_not_matter_including_accented_ones() {
        assert!(matches(&github(), "GITHUB"));
        assert!(matches(&github(), "OCTOCAT"));
        assert!(matches(&github(), "CÓDIGO"));
    }

    #[test]
    fn every_word_must_be_found_but_not_in_the_same_field() {
        assert!(matches(&github(), "octocat work"));
        assert!(matches(&github(), "  work   git  "), "extra spaces are not words");
        assert!(!matches(&github(), "octocat personal"));
    }

    #[test]
    fn a_word_is_not_found_across_two_fields() {
        // "hubocto" would match if the fields were joined into one text.
        assert!(!matches(&github(), "hubocto"));
    }

    #[test]
    fn an_empty_text_finds_everything() {
        assert!(matches(&github(), ""));
        assert!(matches(&github(), "   "));
        assert!(matches(&Record::new("plain", Kind::Custom), ""));
    }
}
