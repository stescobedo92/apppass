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

/// Most names that [`closest`] gives.
#[cfg(feature = "console")]
const MOST_CLOSE: usize = 3;

/// The ones among `names` that `typed` may have been meant to be, the most alike first: what is
/// written the same but for the case of the letters, what has it inside, and what is only a few
/// letters away.
#[cfg(feature = "console")]
pub fn closest<'a>(names: impl Iterator<Item = &'a str>, typed: &str) -> Vec<&'a str> {
    let wanted = typed.trim().to_lowercase();
    let length = wanted.chars().count();
    let mut close: Vec<(usize, &str)> = names
        .filter(|name| *name != typed)
        .filter_map(|name| {
            let candidate = name.to_lowercase();
            let apart = strsim::osa_distance(&candidate, &wanted);
            let one_has_the_other = |a: &str, b: &str| b.chars().count() >= 3 && a.contains(b);
            if apart == 0 {
                Some((0, name))
            } else if length >= 3 && apart <= (length / 3).min(3) {
                Some((apart, name))
            } else if one_has_the_other(&candidate, &wanted) || one_has_the_other(&wanted, &candidate) {
                Some((4, name))
            } else {
                None
            }
        })
        .collect();
    close.sort();
    close.into_iter().map(|(_, name)| name).take(MOST_CLOSE).collect()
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

    #[cfg(feature = "console")]
    #[test]
    fn a_mistyped_name_is_close_to_the_one_that_was_meant() {
        let names = ["bank", "github", "Gmail", "gmail work", "vpn"];
        let close_to = |typed: &str| closest(names.into_iter(), typed);

        assert_eq!(close_to("gmial"), ["Gmail"]);
        assert_eq!(close_to("gmail"), ["Gmail", "gmail work"], "the same letters come first");
        assert_eq!(close_to("gihtub"), ["github"]);
        assert_eq!(close_to("github.com"), ["github"]);
        assert_eq!(close_to("bnak"), ["bank"]);
        assert!(close_to("amazon").is_empty());
        assert!(close_to("x").is_empty(), "two letters are close to everything");
        assert!(close_to("vpn").is_empty(), "it is not close to itself");
        assert!(close_to("").is_empty());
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
