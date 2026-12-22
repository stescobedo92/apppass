//! Secrets of an entry besides its password: a PIN, an API key, recovery codes.
//!
//! What an entry records in its details can be read by whoever can list it (`--info` prints
//! it). A secret field is treated like the password instead: only its name is recorded, and
//! its value is in the credential store under a random key, is never shown unless it is
//! asked for, and is encrypted when the vault has a master password.
//!
//! The rule that keeps the store in order is the one of the previous passwords: a value is
//! written only where the index already says it is, and stops being listed only once it is
//! gone.

use crate::app::display::printable;
use crate::app::error::{AppError, AppResult};
use crate::app::index::{self, Field, Record};
use crate::app::keyring::{listed, now, record_for};
use crate::app::{lock, store, FIELDS_SERVICE};
use keyring::Error as KeyringError;

/// Longest name of a secret, in characters.
pub const MAX_NAME_CHARS: usize = 64;
/// Most secrets an entry can have.
pub const MAX_FIELDS: usize = 20;

/// Names that stand for something an entry already has.
const TAKEN: [&str; 7] = ["password", "username", "url", "notes", "tags", "code", "totp"];

fn entry(id: &str) -> AppResult<keyring::Entry> {
    store::entry(FIELDS_SERVICE, id).map_err(AppError::Store)
}

/// The value kept under `id`. `None` if the store has nothing there.
pub fn read_value(id: &str) -> AppResult<Option<String>> {
    match entry(id)?.get_password() {
        Ok(stored) => lock::opened(&lock::field_context(id), &stored).map(Some),
        Err(KeyringError::NoEntry) => Ok(None),
        Err(error) => Err(AppError::Store(error)),
    }
}

/// Writes the value kept under `id`, which the index must list already.
pub fn write_value(id: &str, value: &str) -> AppResult<()> {
    let stored = lock::sealed(&lock::field_context(id), value)?;
    entry(id)?.set_password(&stored).map_err(AppError::Store)
}

/// Removes the value kept under `id`, if there is one.
pub fn delete_value(id: &str) -> AppResult<()> {
    match entry(id)?.delete_credential() {
        Ok(()) | Err(KeyringError::NoEntry) => Ok(()),
        Err(error) => Err(AppError::Store(error)),
    }
}

/// Checks that `name` can be the name of a secret, and returns it without the space around.
pub fn valid_name(name: &str) -> AppResult<String> {
    let name = name.trim();
    let problem = if name.is_empty() {
        "it cannot be empty".to_string()
    } else if name.chars().count() > MAX_NAME_CHARS {
        format!("it is longer than {MAX_NAME_CHARS} characters")
    } else if name.contains(['#', '=']) || name.chars().any(crate::app::display::is_unsafe_to_print) {
        "it contains '#', '=', or control or text-direction characters".to_string()
    } else if TAKEN.iter().any(|taken| taken.eq_ignore_ascii_case(name)) {
        "an entry already has something called that".to_string()
    } else {
        return Ok(name.to_string());
    };
    Err(AppError::InvalidInput(format!("'{}' cannot be the name of a secret: {problem}", printable(name))))
}

/// Checks that `value` can be stored as a secret.
pub fn valid_value(name: &str, value: &str) -> AppResult<()> {
    let problem = if value.is_empty() {
        "it is empty"
    } else if lock::is_sealed(value) {
        "it starts with the mark apppass gives to encrypted values"
    } else {
        return Ok(());
    };
    Err(AppError::InvalidInput(format!("the secret '{}' cannot be stored: {problem}", printable(name))))
}

/// Keeps `value` as the secret `field` of `name`, new or in place of the one it had. The one
/// it had is not kept: only passwords have a history.
///
/// # Errors
///
/// [`AppError::NotFound`] if there is no such entry; [`AppError::InvalidInput`] if the name
/// or the value is not acceptable, or if the entry has too many secrets.
pub fn set(name: &str, field: &str, value: &str) -> AppResult<()> {
    let field = valid_name(field)?;
    valid_value(&field, value)?;
    index::transaction(|vault| {
        let record = listed(vault.index(), name)?;
        if let Some(known) = record.fields.iter().find(|known| known.name == field) {
            write_value(&known.id, value)?;
            return vault.save(|index| index.upsert(Record { updated_at: Some(now()), ..record.clone() }));
        }
        if record.fields.len() >= MAX_FIELDS {
            return Err(AppError::InvalidInput(format!("an entry can have at most {MAX_FIELDS} secrets")));
        }
        let new = Field { name: field.clone(), id: crate::app::password::random_alphanumeric(24) };
        let id = new.id.clone();
        vault.save(|index| {
            let mut record = Record { updated_at: Some(now()), ..record.clone() };
            record.fields.push(new);
            index.upsert(record);
        })?;
        write_value(&id, value).inspect_err(|_| {
            // Nothing was written: it stops being listed. If even that cannot be saved it
            // stays listed without a value, which `--doctor` reports.
            let _ = vault.save(|index| index.upsert(record));
        })
    })
}

/// Removes the secret `field` of `name`, for good.
///
/// # Errors
///
/// [`AppError::NotFound`] if there is no such entry; [`AppError::InvalidInput`] if it has no
/// such secret; [`AppError::Store`] if it could not be removed, in which case it is still
/// listed.
pub fn remove(name: &str, field: &str) -> AppResult<()> {
    index::transaction(|vault| {
        let mut record = listed(vault.index(), name)?;
        let id = find(&record, field)?.id.clone();
        delete_value(&id)?;
        record.fields.retain(|known| known.id != id);
        record.updated_at = Some(now());
        vault.save(|index| index.upsert(record))
    })
}

fn find<'a>(record: &'a Record, field: &str) -> AppResult<&'a Field> {
    record.fields.iter().find(|known| known.name == field.trim()).ok_or_else(|| {
        let known: Vec<String> = record.fields.iter().map(|known| printable(&known.name).to_string()).collect();
        AppError::InvalidInput(format!(
            "'{}' has no secret called '{}'{}",
            printable(&record.name),
            printable(field),
            if known.is_empty() { String::new() } else { format!(": it has {}", known.join(", ")) }
        ))
    })
}

/// The value of something of `name` that is not its password: one of its secrets or, for a
/// script, its user name, address or notes.
///
/// # Errors
///
/// Those of [`record_for`]; [`AppError::InvalidInput`] if the entry has nothing called like
/// that; [`AppError::Inconsistent`] if it is listed but no longer in the credential store.
pub fn get(name: &str, field: &str) -> AppResult<String> {
    let record = record_for(name)?;
    let recorded = match field.trim().to_ascii_lowercase().as_str() {
        "username" => Some(&record.details.username),
        "url" => Some(&record.details.url),
        "notes" => Some(&record.details.notes),
        _ => None,
    };
    if let Some(recorded) = recorded {
        return match recorded.is_empty() {
            false => Ok(recorded.clone()),
            true => Err(AppError::InvalidInput(format!(
                "no {} is recorded for '{}'",
                field.trim().to_ascii_lowercase(),
                printable(name)
            ))),
        };
    }
    let known = find(&record, field)?;
    read_value(&known.id)?.ok_or_else(|| {
        AppError::Inconsistent(format!(
            "the secret '{}' of '{}' is listed but is no longer in the credential store",
            printable(&known.name),
            printable(name)
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::index::Kind;
    use crate::app::keyring::{
        create_password, delete_from_keyring, diagnose, empty_trash, move_to_trash, repair, restore, Health,
    };
    use crate::app::teststore::memory;
    use crate::app::SECRET_SERVICE;

    const MASTER: &str = "correct horse battery staple";

    fn a_bank() {
        memory::fresh();
        create_password("bank", "bank-password", Kind::Custom).unwrap();
        set("bank", "pin", "4321").unwrap();
    }

    fn values_stored() -> usize {
        memory::users_of(FIELDS_SERVICE).len()
    }

    #[test]
    fn a_secret_is_kept_read_replaced_and_removed() {
        a_bank();
        set("bank", " recovery codes ", "aaaa-1111\nbbbb-2222").unwrap();

        assert_eq!(get("bank", "pin").unwrap(), "4321");
        assert_eq!(get("bank", "recovery codes").unwrap(), "aaaa-1111\nbbbb-2222");
        set("bank", "pin", "9999").unwrap();
        assert_eq!((get("bank", "pin").unwrap().as_str(), values_stored()), ("9999", 2), "it is replaced, not added");

        remove("bank", "pin").unwrap();
        assert!(matches!(get("bank", "pin"), Err(AppError::InvalidInput(why)) if why.contains("recovery codes")));
        assert_eq!(values_stored(), 1, "its value is gone from the store");
    }

    #[test]
    fn what_is_recorded_can_be_read_the_same_way_and_its_names_are_not_for_secrets() {
        a_bank();
        crate::app::keyring::change_details(
            "bank",
            crate::app::details::DetailsChange { username: Some("me@example.com".into()), ..Default::default() },
        )
        .unwrap();

        assert_eq!(get("bank", "username").unwrap(), "me@example.com");
        assert!(matches!(get("bank", "url"), Err(AppError::InvalidInput(_))), "nothing is recorded");
        for name in ["", "  ", "username", "Password", "a#b", "a=b", "x\u{1b}[31m", &"x".repeat(65)] {
            assert!(matches!(set("bank", name, "value"), Err(AppError::InvalidInput(_))), "'{name}' was accepted");
        }
        assert!(matches!(set("bank", "empty", ""), Err(AppError::InvalidInput(_))));
        assert!(matches!(set("nobody", "pin", "1"), Err(AppError::NotFound(_))));
    }

    #[test]
    fn the_secrets_go_to_the_trash_and_back_with_the_entry_and_are_destroyed_with_it() {
        a_bank();
        move_to_trash("bank").unwrap();
        assert_eq!(values_stored(), 1);
        restore("bank").unwrap();
        assert_eq!(get("bank", "pin").unwrap(), "4321");

        move_to_trash("bank").unwrap();
        empty_trash().unwrap();
        assert_eq!(values_stored(), 0, "emptying the trash left a secret that nothing lists");

        a_bank();
        delete_from_keyring("bank").unwrap();
        assert_eq!(values_stored(), 0, "deleting for good left a secret that nothing lists");
    }

    #[test]
    fn a_secret_that_cannot_be_written_or_removed_leaves_the_list_as_it_is() {
        a_bank();
        memory::set_blob_limit(Some(200));
        assert!(set("bank", "long", &"x".repeat(150)).is_err());
        memory::set_blob_limit(None);
        assert_eq!(record_for("bank").unwrap().fields.len(), 1, "it is listed without being there");

        memory::deny_deletes_of(FIELDS_SERVICE);
        assert!(remove("bank", "pin").is_err());
        assert!(delete_from_keyring("bank").is_err());
        memory::allow_deletes();
        assert_eq!(get("bank", "pin").unwrap(), "4321", "what is still in the store is still listed");
    }

    #[test]
    fn a_master_password_encrypts_the_secrets_too() {
        a_bank();
        move_to_trash("bank").unwrap(); // also the ones of an entry in the trash
        create_password("mail", "mail-password", Kind::Custom).unwrap();
        set("mail", "api key", "key-s3cret").unwrap();

        lock::protect(MASTER).unwrap();

        for id in memory::users_of(FIELDS_SERVICE) {
            let stored = store::entry(FIELDS_SERVICE, &id).unwrap().get_password().unwrap();
            assert!(lock::is_sealed(&stored), "{stored}");
        }
        assert_eq!(get("mail", "api key").unwrap(), "key-s3cret");
        lock::lock();
        assert!(matches!(get("mail", "api key"), Err(AppError::Locked)));
        lock::unlock(MASTER).unwrap();
        lock::unprotect().unwrap();
        assert_eq!(get("mail", "api key").unwrap(), "key-s3cret");
    }

    #[test]
    fn repairing_does_not_forget_an_entry_that_still_has_secrets() {
        a_bank();
        store::entry(SECRET_SERVICE, "bank").unwrap().delete_credential().unwrap();

        assert!(matches!(diagnose().unwrap()[0].1, Health::KeepsSecrets(1)));
        assert!(repair().unwrap().is_empty());

        assert_eq!(record_for("bank").unwrap().fields.len(), 1);
    }

    #[test]
    fn an_entry_that_takes_the_place_of_a_temporary_one_leaves_no_secret_behind() {
        use crate::app::keyring::{create_temporary, now, save_password};
        // In place of one that is still good, and of one whose time is up.
        for expires_at in [now() + 600, now() + 1] {
            memory::fresh();
            create_temporary("vpn", "first", expires_at).unwrap();
            set("vpn", "pin", "4321").unwrap();
            if expires_at > now() + 60 {
                create_temporary("vpn", "second", expires_at).unwrap();
            } else {
                std::thread::sleep(std::time::Duration::from_millis(1100));
                save_password("vpn", "second", Kind::Custom).unwrap();
            }

            let listed = record_for("vpn").unwrap().fields.len();
            assert_eq!(values_stored(), listed, "a secret is in the store and nothing lists it");
        }
    }

    #[test]
    fn emptying_the_trash_does_not_destroy_what_belongs_to_an_entry_in_use() {
        use crate::app::keyring::{previous_password, replace_password, trash};
        use crate::app::TRASH_SERVICE;
        a_bank();
        replace_password("bank", "second-password", Kind::Custom).unwrap();
        move_to_trash("bank").unwrap();
        // The entry is restored, and its copy in the trash cannot be removed: it stays listed
        // there, to be destroyed later.
        memory::deny_deletes_of(TRASH_SERVICE);
        restore("bank").unwrap();
        memory::allow_deletes();
        assert_eq!(trash().unwrap().len(), 1, "the test did not leave the copy that it is about");

        empty_trash().unwrap();

        assert_eq!(get("bank", "pin").unwrap(), "4321");
        assert_eq!(previous_password("bank", 1).unwrap(), "bank-password");
        assert!(trash().unwrap().is_empty());
    }

    #[test]
    fn of_many_that_are_created_at_once_each_is_checked_whatever_its_name_had() {
        use crate::app::keyring::{create_many, create_temporary, now, NewEntry};
        memory::fresh();
        create_temporary("vpn", "first", now()).unwrap(); // its time is up already
        let entry = |name: &str, password: &str| {
            NewEntry::new(Record::new(name, Kind::Custom), password, std::iter::empty(), None).unwrap()
        };
        let looks_encrypted = "apppass-sealed:1:AAAA";

        let left_out = create_many(vec![
            entry("vpn", looks_encrypted),
            entry("mail", looks_encrypted),
            entry("empty", ""),
            entry("good", "x"),
        ])
        .unwrap();

        let names: Vec<&str> = left_out.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["vpn", "mail", "empty"]);
        assert_eq!(crate::app::keyring::get_from_keyring("good").unwrap(), "x");
    }

    #[test]
    fn a_secret_that_is_gone_is_reported() {
        a_bank();
        let id = memory::users_of(FIELDS_SERVICE).remove(0);
        delete_value(&id).unwrap();

        assert!(matches!(get("bank", "pin"), Err(AppError::Inconsistent(_))));
        assert!(matches!(&diagnose().unwrap()[0].1, Health::LostSecrets(names) if names == &["pin"]));
    }
}
