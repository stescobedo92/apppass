//! Output for programs: what `--json` prints.
//!
//! The shape of each document is part of the interface of the program. Every key is always
//! present, so a script can read a field without first asking whether it is there: text that
//! was never recorded is an empty string, and a moment that is not known is `null`. Moments
//! are seconds since the Unix epoch. A password is included only where `--show` asked for it.

use crate::app::display::is_unsafe_to_print;
use crate::app::error::{AppError, AppResult};
use crate::app::index::{Kind, Record, Trashed, Version};
use crate::app::keyring::{now, Health};
use crate::app::rotation::{due, Due};
use crate::app::settings::{trash_retention_seconds, Setting};
use serde::Serialize;

fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::Auto => "generated",
        Kind::Custom => "custom",
        Kind::Temporary => "temporary",
    }
}

/// An application, as `--list --json` and `--info --json` describe it.
#[derive(Serialize)]
pub(super) struct Entry<'a> {
    name: &'a str,
    kind: &'static str,
    username: &'a str,
    url: &'a str,
    tags: &'a [String],
    notes: &'a str,
    /// What its secrets are called: never their values.
    secrets: Vec<&'a str>,
    /// Whether it has one-time codes.
    one_time_codes: bool,
    /// How often its password should be changed, in days.
    rotate_every_days: Option<u32>,
    /// Whether it is time to change it.
    due: bool,
    created_at: Option<u64>,
    changed_at: Option<u64>,
    expires_at: Option<u64>,
    previous_passwords: usize,
    /// Whether the credential store has its password. Only a listing checks that.
    #[serde(skip_serializing_if = "Option::is_none")]
    password_stored: Option<bool>,
    /// Only with `--show`.
    #[serde(skip_serializing_if = "Option::is_none")]
    password: Option<&'a str>,
}

impl<'a> Entry<'a> {
    /// What is recorded about an application.
    pub(super) fn of(record: &'a Record) -> Self {
        Self {
            name: &record.name,
            kind: kind_name(record.kind),
            username: &record.details.username,
            url: &record.details.url,
            tags: &record.details.tags,
            notes: &record.details.notes,
            secrets: record.fields.iter().map(|field| field.name.as_str()).collect(),
            one_time_codes: record.totp.is_some(),
            rotate_every_days: record.details.rotate_every,
            due: due(record, now()).is_some_and(Due::is_now),
            created_at: record.created_at,
            changed_at: record.changed_at,
            expires_at: record.expires_at,
            previous_passwords: record.history.len(),
            password_stored: None,
            password: None,
        }
    }

    /// The same, saying whether its password is in the store and, if `show`, what it is.
    pub(super) fn listed(record: &'a Record, password: Option<&'a str>, show: bool) -> Self {
        Self { password_stored: Some(password.is_some()), password: password.filter(|_| show), ..Self::of(record) }
    }
}

/// What `audit --json` found about a password.
#[derive(Serialize)]
pub(super) struct Audited<'a> {
    name: &'a str,
    /// How many times it was seen in what was stolen from sites. Only with `--leaked`.
    leaked: Option<u64>,
    /// The other applications that have the same password.
    reused_with: &'a [String],
    weak: bool,
    /// In how long a weak one could be guessed. Empty if it is not weak.
    guessed_in: &'a str,
    /// For how many days it has been the same, if that is too many.
    old_days: Option<u64>,
    /// Whether its reminder says that it is time to change it.
    due: bool,
}

#[derive(Serialize)]
pub(super) struct Audit<'a> {
    checked: usize,
    findings: Vec<Audited<'a>>,
    of_unknown_age: usize,
}

pub(super) fn audit(found: &crate::app::audit::Audit) -> Audit<'_> {
    use crate::app::audit::Problem;
    let findings = found
        .findings
        .iter()
        .map(|finding| {
            let mut audited = Audited {
                name: &finding.name,
                leaked: None,
                reused_with: &[],
                weak: false,
                guessed_in: "",
                old_days: None,
                due: false,
            };
            for problem in &finding.problems {
                match problem {
                    Problem::Leaked(times) => audited.leaked = Some(*times),
                    Problem::Reused(others) => audited.reused_with = others,
                    Problem::Weak { guessed_in, .. } => (audited.weak, audited.guessed_in) = (true, guessed_in),
                    Problem::Old(days) => audited.old_days = Some(*days),
                    Problem::Due(_) => audited.due = true,
                }
            }
            audited
        })
        .collect();
    Audit { checked: found.checked, findings, of_unknown_age: found.of_unknown_age }
}

/// A previous password, as `--history --json` describes it.
#[derive(Serialize)]
pub(super) struct Previous {
    /// What `--previous` takes: 1 is the most recent.
    number: usize,
    replaced_at: u64,
    kind: &'static str,
}

/// The previous passwords of an application, the most recent first (see `keyring::history_of`).
pub(super) fn history(versions: &[Version]) -> Vec<Previous> {
    versions
        .iter()
        .enumerate()
        .map(|(at, version)| Previous {
            number: at + 1,
            replaced_at: version.replaced_at,
            kind: kind_name(version.kind),
        })
        .collect()
}

/// A deleted application, as `--trash --json` describes it.
#[derive(Serialize)]
pub(super) struct Deleted<'a> {
    name: &'a str,
    deleted_at: u64,
    /// When it will be destroyed if it is not restored before.
    kept_until: u64,
}

pub(super) fn trash(deleted: &[Trashed]) -> Vec<Deleted<'_>> {
    let retention = trash_retention_seconds();
    deleted
        .iter()
        .map(|entry| Deleted {
            name: &entry.record.name,
            deleted_at: entry.deleted_at,
            kept_until: entry.deleted_at.saturating_add(retention),
        })
        .collect()
}

/// The settings, as `--config --json` describes them: a number where the setting is one, a
/// switch as true or false, and the symbols as `off`, `on` or the ones chosen.
pub(super) fn settings() -> serde_json::Value {
    let mut document = serde_json::Map::new();
    for setting in Setting::ALL {
        let value = setting.value();
        let typed = match setting {
            Setting::Symbols => serde_json::Value::String(value),
            Setting::NoAmbiguous => serde_json::Value::Bool(value == "on"),
            _ => value.parse::<u64>().map(serde_json::Value::from).unwrap_or(serde_json::Value::String(value)),
        };
        document.insert(setting.name().to_string(), typed);
    }
    serde_json::Value::Object(document)
}

/// One application in the report of `--doctor --json`.
#[derive(Serialize)]
struct Checked<'a> {
    name: &'a str,
    /// `ok`, `weak`, `missing` or `unreadable`.
    status: &'static str,
    /// Why, when the status is not `ok`.
    detail: String,
    /// Previous passwords that `--rollback` could bring back, for a `missing` entry.
    recoverable_from: usize,
}

/// The report of `--doctor --json`.
#[derive(Serialize)]
pub(super) struct Report<'a> {
    entries: Vec<Checked<'a>>,
    ok: usize,
    weak: usize,
    missing: usize,
    unreadable: usize,
}

pub(super) fn report(checked: &[(String, Health)]) -> Report<'_> {
    let entries: Vec<Checked> = checked
        .iter()
        .map(|(name, health)| {
            let (status, detail, recoverable_from) = match health {
                Health::Ok => ("ok", String::new(), 0),
                Health::Weak(reason) => ("weak", reason.clone(), 0),
                Health::Missing => ("missing", "listed, but no password is stored".to_string(), 0),
                Health::Recoverable(previous) => {
                    ("missing", "no password is stored, but previous passwords are kept".to_string(), *previous)
                }
                Health::KeepsSecrets(_) => {
                    ("missing", "no password is stored, but its other secrets are kept".to_string(), 0)
                }
                Health::LostSecrets(names) => {
                    ("incomplete", format!("listed, but not stored: {}", names.join(", ")), 0)
                }
                Health::Unreadable(error) => ("unreadable", error.to_string(), 0),
            };
            Checked { name, status, detail, recoverable_from }
        })
        .collect();
    let count = |status: &str| entries.iter().filter(|entry| entry.status == status).count();
    Report { ok: count("ok"), weak: count("weak"), missing: count("missing"), unreadable: count("unreadable"), entries }
}

/// A JSON document with every character that a terminal would act on written as a JSON
/// escape (`\u009b`).
///
/// The encoder only escapes what JSON requires: the controls below U+0020. It writes the
/// rest as they are, among them delete (U+007F), the eight-bit controls (U+0080 to U+009F,
/// where U+009B means "escape [" to some terminals) and the characters that reverse the
/// direction of the text. The output is often read on a terminal, so those are escaped too.
/// They can only occur inside strings, so the document stays valid and a program that
/// decodes it gets exactly the same values. The line breaks of the layout are left alone.
fn safe_for_a_terminal(json: &str) -> String {
    let mut safe = String::with_capacity(json.len());
    for character in json.chars() {
        if character != '\n' && is_unsafe_to_print(character) {
            for unit in character.encode_utf16(&mut [0; 2]) {
                safe.push_str(&format!("\\u{unit:04x}"));
            }
        } else {
            safe.push(character);
        }
    }
    safe
}

/// Prints `document` on standard output as JSON.
pub(super) fn print(document: &impl Serialize) -> AppResult<()> {
    let text = serde_json::to_string_pretty(document)
        .map_err(|error| AppError::Inconsistent(format!("the output could not be written as JSON: {error}")))?;
    println!("{}", safe_for_a_terminal(&text));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Everything the encoder leaves as it is and a terminal would act on.
    const LEFT_BY_THE_ENCODER: [char; 6] = ['\u{7f}', '\u{85}', '\u{9b}', '\u{61c}', '\u{202e}', '\u{2069}'];

    #[test]
    fn what_the_encoder_does_not_escape_is_escaped_and_decodes_to_the_same_text() {
        for hostile in LEFT_BY_THE_ENCODER {
            let value = format!("before{hostile}after \"quoted\" \\ ñ 日本 🔒");
            let encoded = serde_json::to_string_pretty(&vec![value.clone()]).unwrap();

            let safe = safe_for_a_terminal(&encoded);

            assert!(!safe.contains(hostile), "U+{:04X} is still there", hostile as u32);
            assert!(safe.contains(&format!("\\u{:04x}", hostile as u32)), "{safe}");
            assert_eq!(serde_json::from_str::<Vec<String>>(&safe).unwrap(), [value]);
        }
    }

    #[test]
    fn the_layout_of_the_document_is_left_as_it_is() {
        let encoded = serde_json::to_string_pretty(&vec!["one", "two"]).unwrap();

        assert_eq!(safe_for_a_terminal(&encoded), encoded);
        assert!(encoded.contains('\n'));
    }
}
