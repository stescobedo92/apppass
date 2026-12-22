//! What could be better about the passwords in the vault: `apppass audit`.
//!
//! Three things make a password worth changing: that it is used in more than one place, that
//! it can be guessed, and that it has been the same for long. All of it is worked out here,
//! from what is in the vault: nothing is sent anywhere, and no list of leaked passwords is
//! asked about any of them.
//!
//! How easy a password is to guess is what `zxcvbn` says, which looks for what people do
//! (words, names, dates, keyboard rows, letters changed for digits) instead of counting kinds
//! of characters. It is told what is recorded about the entry, so that the name of the site
//! or of the user does not count for anything in its password.

use crate::app::display::printable;
use crate::app::error::AppResult;
use crate::app::index::{Kind, Record};
use crate::app::rotation::{due, Due};
use std::collections::HashMap;

/// The least `zxcvbn` score, out of 4, that is not weak: "safely unguessable".
const GOOD_SCORE: u8 = 3;
/// A longer password is not measured whole: the time it takes grows with the square of the
/// length, and one like this is strong if its beginning is.
const MEASURED_CHARS: usize = 100;

/// Something that could be better about a password.
#[derive(Debug, PartialEq, Eq)]
pub enum Problem {
    /// It is in the data that was stolen from sites, this many times.
    Leaked(u64),
    /// These other applications have the same one.
    Reused(Vec<String>),
    /// It can be guessed: in how long, trying ten thousand passwords each second, and why.
    Weak { guessed_in: String, why: Option<String> },
    /// It has been the same for this many days.
    Old(u64),
    /// The entry has a reminder, and it is time.
    Due(Due),
}

impl Problem {
    /// The problem in a few words, to go after the name of the application.
    pub fn describe(&self) -> String {
        match self {
            Problem::Leaked(times) => {
                let times = if *times == 1 { "once".to_string() } else { format!("{times} times") };
                format!("leaked, seen {times} in what was stolen from sites: change it first")
            }
            Problem::Reused(others) => format!(
                "used also for {}",
                others.iter().map(|name| printable(name).to_string()).collect::<Vec<_>>().join(", ")
            ),
            Problem::Weak { guessed_in, why } => {
                let why = why.as_ref().map_or(String::new(), |why| format!(": {}", why.trim_end_matches('.')));
                format!("weak, it could be guessed in {guessed_in}{why}")
            }
            Problem::Old(days) => format!("old, the same for {days} days"),
            Problem::Due(due) => due.describe(),
        }
    }
}

/// An application whose password has some problem.
#[derive(Debug, PartialEq, Eq)]
pub struct Finding {
    pub name: String,
    pub problems: Vec<Problem>,
}

/// What an audit found.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Audit {
    /// How many passwords were looked at.
    pub checked: usize,
    /// In the order of the list.
    pub findings: Vec<Finding>,
    /// How many have no date, because they were stored before dates were recorded.
    pub of_unknown_age: usize,
}

/// Says how many times each password was seen in what was stolen from sites.
pub type TimesSeen<'a> = &'a dyn Fn(&[&str]) -> AppResult<Vec<u64>>;

/// Looks at every permanent password. One that has not changed in `old_days` is old, unless
/// the entry says how often it should change. Whether they were leaked is looked at only with
/// `times_seen`, which has to ask someone else.
///
/// # Errors
///
/// Those of reading the vault: if a password cannot be read, nothing is said about the rest. And
/// those of `times_seen`.
pub fn audit(old_days: u32, now: u64, times_seen: Option<TimesSeen>) -> AppResult<Audit> {
    let entries: Vec<(Record, zeroize::Zeroizing<String>)> = crate::app::keyring::records_with_passwords()?
        .into_iter()
        .filter(|(record, _)| record.kind != Kind::Temporary)
        // One that is missing is for `--doctor` to report.
        .filter_map(|(record, password)| Some((record, zeroize::Zeroizing::new(password?))))
        .collect();

    let mut used_by: HashMap<&str, Vec<&str>> = HashMap::new();
    for (record, password) in &entries {
        used_by.entry(password.as_str()).or_default().push(&record.name);
    }

    let passwords: Vec<&str> = entries.iter().map(|(_, password)| password.as_str()).collect();
    let leaks = times_seen.map(|times_seen| times_seen(&passwords)).transpose()?.unwrap_or_default();

    let mut found = Audit { checked: entries.len(), ..Audit::default() };
    for (at, (record, password)) in entries.iter().enumerate() {
        let mut problems = Vec::new();
        problems.extend(leaks.get(at).filter(|times| **times > 0).map(|times| Problem::Leaked(*times)));
        let others: Vec<String> = used_by[password.as_str()]
            .iter()
            .filter(|name| **name != record.name)
            .map(|name| name.to_string())
            .collect();
        if !others.is_empty() {
            problems.push(Problem::Reused(others));
        }
        problems.extend(weakness(password, record));
        match (due(record, now), record.changed_at) {
            (Some(due), _) if due.is_now() => problems.push(Problem::Due(due)),
            (Some(_), _) => {}
            (None, Some(changed_at)) => {
                let days = now.saturating_sub(changed_at) / (24 * 60 * 60);
                if days >= u64::from(old_days) {
                    problems.push(Problem::Old(days));
                }
            }
            (None, None) => found.of_unknown_age += 1,
        }
        if !problems.is_empty() {
            found.findings.push(Finding { name: record.name.clone(), problems });
        }
    }
    Ok(found)
}

/// Why `password` can be guessed, if it can.
fn weakness(password: &str, record: &Record) -> Option<Problem> {
    // An estimate does not know how a password was made. These look like three things put
    // together, and there were only 5,696 of them; `--doctor` reports them too.
    if crate::app::passphrase::is_from_the_old_generator(password) {
        return Some(Problem::Weak {
            guessed_in: "less than a second".to_string(),
            why: Some("Made by the old memorizable generator, which had only 5,696 possible values".to_string()),
        });
    }
    let details = &record.details;
    let known: Vec<&str> = [record.name.as_str(), details.username.as_str(), details.url.as_str()]
        .into_iter()
        .chain(details.tags.iter().map(String::as_str))
        // "me@example.com" also says "me" and "example".
        .flat_map(|text| std::iter::once(text).chain(text.split(|c: char| !c.is_alphanumeric())))
        .filter(|word| word.chars().count() > 2)
        .collect();
    let measured: zeroize::Zeroizing<String> = zeroize::Zeroizing::new(password.chars().take(MEASURED_CHARS).collect());
    let estimate = zxcvbn::zxcvbn(&measured, &known);
    (u8::from(estimate.score()) < GOOD_SCORE).then(|| Problem::Weak {
        guessed_in: estimate.crack_times().offline_slow_hashing_1e4_per_second().to_string(),
        why: estimate.feedback().and_then(|feedback| feedback.warning()).map(|warning| warning.to_string()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::details::{Details, DetailsChange};
    use crate::app::keyring::{change_details, create_password, create_password_with_details, create_temporary, now};
    use crate::app::teststore::memory;

    const STRONG: &str = "xR7kQ2mWz9LpT4vB";
    const DAY: u64 = 24 * 60 * 60;
    const DEFAULT_OLD_DAYS: u32 = 365;

    fn problems_of(name: &str, audit: &Audit) -> Vec<String> {
        let found = audit.findings.iter().find(|finding| finding.name == name);
        found.map_or_else(Vec::new, |finding| finding.problems.iter().map(|problem| format!("{problem:?}")).collect())
    }

    #[test]
    fn a_leaked_password_is_the_first_thing_that_is_said() {
        memory::fresh();
        create_password("forum", "Summer2024!", Kind::Custom).unwrap();
        create_password("gmail", STRONG, Kind::Auto).unwrap();
        create_password("shop", "Summer2024!", Kind::Custom).unwrap();
        create_temporary("vpn", "Summer2024!", now() + 600).unwrap();
        let asked = std::cell::RefCell::new(Vec::new());
        let seen = |passwords: &[&str]| {
            *asked.borrow_mut() = passwords.iter().map(|password| password.to_string()).collect();
            Ok(passwords.iter().map(|password| if *password == STRONG { 0 } else { 41 }).collect())
        };

        let found = audit(DEFAULT_OLD_DAYS, now(), Some(&seen)).unwrap();

        assert_eq!(*asked.borrow(), ["Summer2024!", STRONG, "Summer2024!"]);
        assert_eq!(found.findings.len(), 2);
        assert!(found.findings.iter().all(|finding| finding.problems[0] == Problem::Leaked(41)), "{found:?}");

        let failed = |_: &[&str]| Err(crate::app::error::AppError::InvalidInput("no connection".to_string()));
        assert!(audit(DEFAULT_OLD_DAYS, now(), Some(&failed)).is_err(), "half an audit is not one");
    }

    #[test]
    fn a_vault_with_good_passwords_has_nothing_to_improve() {
        memory::fresh();
        create_password("gmail", STRONG, Kind::Auto).unwrap();
        create_password("bank", "Kj4nP8sVw2YhGq6D", Kind::Custom).unwrap();

        let audit = audit(DEFAULT_OLD_DAYS, now(), None).unwrap();

        assert_eq!(audit, Audit { checked: 2, findings: vec![], of_unknown_age: 0 });
    }

    #[test]
    fn a_password_used_twice_is_found_in_both_places_with_the_name_of_the_other() {
        memory::fresh();
        create_password("gmail", STRONG, Kind::Custom).unwrap();
        create_password("forum", STRONG, Kind::Custom).unwrap();
        create_password("bank", "Kj4nP8sVw2YhGq6D", Kind::Custom).unwrap();

        let audit = audit(DEFAULT_OLD_DAYS, now(), None).unwrap();

        assert_eq!(problems_of("gmail", &audit), [r#"Reused(["forum"])"#]);
        assert_eq!(problems_of("forum", &audit), [r#"Reused(["gmail"])"#]);
        assert!(problems_of("bank", &audit).is_empty());
        assert!(!format!("{audit:?}").contains(STRONG), "it never says what the password is");
    }

    #[test]
    fn what_people_use_is_weak_however_many_kinds_of_characters_it_has() {
        // The last one is of the memorizable generator of 1.x.
        for weak in ["password1", "P@ssw0rd!", "Qwerty123!", "abc12345", "Summer2024!", "11111111", "Tiger-85-Cloud"] {
            memory::fresh();
            create_password("site", weak, Kind::Custom).unwrap();

            assert!(
                matches!(audit(365, now(), None).unwrap().findings[0].problems[0], Problem::Weak { .. }),
                "'{weak}'"
            );
        }
    }

    #[test]
    fn what_is_known_about_the_entry_does_not_make_its_password_stronger() {
        memory::fresh();
        let details = Details { username: "wolfeschlegel@example.com".into(), ..Details::default() };
        create_password_with_details("myintranet", "wolfeschlegel77", Kind::Custom, details).unwrap();

        assert_eq!(audit(365, now(), None).unwrap().findings.len(), 1);
    }

    #[test]
    fn a_password_is_old_after_the_days_that_are_said_or_when_its_reminder_says() {
        memory::fresh();
        create_password("gmail", STRONG, Kind::Custom).unwrap();
        create_password("bank", "Kj4nP8sVw2YhGq6D", Kind::Custom).unwrap();
        change_details("bank", DetailsChange { rotate_every: Some(Some(30)), ..DetailsChange::default() }).unwrap();

        assert!(audit(90, now() + 20 * DAY, None).unwrap().findings.is_empty());
        let later = audit(90, now() + 100 * DAY, None).unwrap();
        assert_eq!(problems_of("gmail", &later), ["Old(100)"]);
        assert_eq!(problems_of("bank", &later), ["Due(For(70))"], "its own reminder counts, and only it");
    }

    #[test]
    fn temporary_passwords_and_missing_ones_are_left_out() {
        memory::fresh();
        create_temporary("vpn", "password1", now() + 600).unwrap();
        create_password("ghost", "password1", Kind::Custom).unwrap();
        crate::app::store::entry(crate::app::SECRET_SERVICE, "ghost").unwrap().delete_credential().unwrap();

        assert_eq!(audit(365, now(), None).unwrap(), Audit::default());
    }

    #[test]
    fn a_very_long_password_is_measured_in_no_time() {
        memory::fresh();
        create_password("long", &"aB3$xyz".repeat(120), Kind::Custom).unwrap();
        let started = std::time::Instant::now();

        audit(365, now(), None).unwrap();

        assert!(started.elapsed().as_secs() < 5);
    }
}
