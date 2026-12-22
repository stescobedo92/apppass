//! Separate vaults: `apppass --vault work`.
//!
//! A vault is a list of applications with their passwords, its settings and, if it has one,
//! its master password. There is always one, the default, which is what apppass had before
//! there could be others. Another vault is the same thing in namespaces of its own of the
//! credential store: where the default one uses `apppass-meta`, the vault `work` uses
//! `apppass-meta@work`. Every access goes through [`crate::app::store::entry`], which asks
//! [`service`] for the namespace, so nothing else has to know which vault is in use, and
//! nothing can reach into another one by mistake.
//!
//! A process works with one vault, chosen before anything is read.
//!
//! The store cannot be enumerated, so the names of the vaults are recorded, in the default
//! namespaces. They are not encrypted: they are readable in the store anyway, as part of the
//! names of its entries.

use crate::app::display::printable;
use crate::app::error::{AppError, AppResult};
use crate::app::{guard, index, lock, store, META_SERVICE};
use keyring::Error as KeyringError;

/// The environment variable that chooses the vault when the command line does not.
pub const VAULT_VARIABLE: &str = "APPPASS_VAULT";

/// What the vault that is always there is called.
pub const DEFAULT: &str = "default";

/// Where the names of the other vaults are recorded.
const LIST_KEY: &str = "vaults";

const MAX_NAME_CHARS: usize = 32;
/// The list is one value, and the Windows credential store takes 1280 characters for one.
const MOST_VAULTS: usize = 30;

// The choice belongs to the process. The unit tests run in one process, each with a store of
// its own per thread, so there it belongs to the thread.
#[cfg(not(test))]
static CURRENT: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
#[cfg(test)]
thread_local! {
    static CURRENT: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// The vault in use: `None` for the default one.
pub fn current() -> Option<String> {
    #[cfg(not(test))]
    {
        CURRENT.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }
    #[cfg(test)]
    {
        CURRENT.with(|current| current.borrow().clone())
    }
}

fn set_current(name: Option<String>) {
    #[cfg(not(test))]
    {
        *CURRENT.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = name;
    }
    #[cfg(test)]
    {
        CURRENT.with(|current| *current.borrow_mut() = name);
    }
    // What was known about the protection of a vault says nothing about another.
    lock::forget();
}

/// The namespace that the vault in use has for `base`, which is one of those of the default.
pub fn service(base: &str) -> String {
    match current() {
        Some(name) => format!("{base}@{name}"),
        None => base.to_string(),
    }
}

/// Checks that `name` can be the name of a vault. Capital letters are left out because the
/// Windows credential store does not tell them from small ones: `Work` and `work` would be
/// the same vault there.
fn validate(name: &str) -> AppResult<()> {
    let allowed = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_';
    if !name.is_empty() && name.len() <= MAX_NAME_CHARS && name.chars().all(allowed) && !name.starts_with('-') {
        return Ok(());
    }
    Err(AppError::InvalidInput(format!(
        "'{}' cannot be the name of a vault: use small letters, digits, '-' and '_', up to {MAX_NAME_CHARS} characters",
        printable(name)
    )))
}

/// The names of the vaults besides the default one, sorted.
///
/// # Errors
///
/// [`AppError::Store`] if the credential store cannot be read; [`AppError::Inconsistent`] if
/// what it holds is not a list of names.
pub fn names() -> AppResult<Vec<String>> {
    let text = match store::shared_entry(META_SERVICE, LIST_KEY).map_err(AppError::Store)?.get_password() {
        Ok(text) => text,
        Err(KeyringError::NoEntry) => return Ok(Vec::new()),
        Err(error) => return Err(AppError::Store(error)),
    };
    let mut names: Vec<String> = serde_json::from_str(&text)
        .map_err(|error| AppError::Inconsistent(format!("the list of vaults cannot be read ({error})")))?;
    names.retain(|name| validate(name).is_ok());
    names.sort();
    names.dedup();
    Ok(names)
}

fn save_names(names: &[String]) -> AppResult<()> {
    let text = serde_json::to_string(names)
        .map_err(|error| AppError::Inconsistent(format!("the list of vaults cannot be written: {error}")))?;
    store::shared_entry(META_SERVICE, LIST_KEY).map_err(AppError::Store)?.set_password(&text).map_err(AppError::Store)
}

/// Makes `name` the vault that this process works with.
///
/// # Errors
///
/// [`AppError::NoSuchVault`] if there is none called like that. It is not created: a
/// mistyped name would otherwise open an empty vault as if everything had been lost.
pub fn select(name: &str) -> AppResult<()> {
    if name == DEFAULT {
        set_current(None);
        return Ok(());
    }
    validate(name)?;
    if !names()?.iter().any(|known| known == name) {
        return Err(AppError::NoSuchVault(name.to_string()));
    }
    set_current(Some(name.to_string()));
    Ok(())
}

/// Chooses the vault that `asked` names or, if the command line named none, the one in the
/// environment.
pub fn select_asked(asked: Option<&str>) -> AppResult<()> {
    match asked {
        Some(name) => select(name),
        None => match std::env::var(VAULT_VARIABLE) {
            Ok(name) if !name.is_empty() => select(&name),
            _ => Ok(()),
        },
    }
}

/// Checks, with the vault lock held, that the vault in use has not been destroyed by another
/// process: what was written in it now would be listed by nothing.
pub fn check_it_is_there() -> AppResult<()> {
    match current() {
        Some(name) if !names()?.contains(&name) => Err(AppError::NoSuchVault(name)),
        _ => Ok(()),
    }
}

/// Creates the vault `name`. It becomes usable; the vault in use stays the same. Returns
/// whether there was something stored for it already, which it has again: a vault can only
/// be found through the list of their names, and the list can be lost.
///
/// # Errors
///
/// [`AppError::InvalidInput`] if the name is not acceptable, if there is one already or if
/// there are too many.
pub fn create(name: &str) -> AppResult<bool> {
    validate(name)?;
    let _lock = guard::acquire()?;
    let mut names = names()?;
    if name == DEFAULT || names.iter().any(|known| known == name) {
        return Err(AppError::InvalidInput(format!("there is already a vault called '{name}'")));
    }
    if names.len() >= MOST_VAULTS {
        return Err(AppError::InvalidInput(format!("there can be {MOST_VAULTS} vaults besides the default one")));
    }
    let mut found = false;
    for key in [index::HEAD_KEY, lock::DESCRIPTOR_KEY] {
        let entry = store::shared_entry(&format!("{META_SERVICE}@{name}"), key).map_err(AppError::Store)?;
        found |= match entry.get_password() {
            Ok(_) => true,
            Err(KeyringError::NoEntry) => false,
            Err(error) => return Err(AppError::Store(error)),
        };
    }
    names.push(name.to_string());
    names.sort();
    save_names(&names)?;
    Ok(found)
}

/// Destroys the vault in use with everything in it, and goes back to the default one.
/// Returns how many applications it had. Nothing of it can be recovered.
///
/// # Errors
///
/// [`AppError::InvalidInput`] for the default vault; [`AppError::Locked`] if it is locked,
/// because its list says what there is to destroy. If the store stops answering half way the
/// vault keeps its list, and destroying it again goes on.
pub fn destroy() -> AppResult<usize> {
    let Some(name) = current() else {
        return Err(AppError::InvalidInput("the default vault cannot be deleted".to_string()));
    };
    crate::app::session::end()?;
    let destroyed = index::transaction(|vault| {
        let applications = vault.index().records().len();
        lock::destroy_values(vault.index())?;
        // The list goes after everything it names, and the means to decrypt it last.
        vault.erase()?;
        lock::destroy_descriptor()?;
        // With the same lock held: a process waiting for it finds the vault gone.
        let mut names = names()?;
        names.retain(|known| *known != name);
        save_names(&names)?;
        Ok(applications)
    })?;
    set_current(None);
    Ok(destroyed)
}

/// Back to the default vault. The tests start from here.
#[cfg(test)]
pub fn reset() {
    CURRENT.with(|current| *current.borrow_mut() = None);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::index::Kind;
    use crate::app::keyring::{create_password, get_from_keyring, move_to_trash, records, replace_password};
    use crate::app::settings::Setting;
    use crate::app::teststore::memory;
    use crate::app::{HISTORY_SERVICE, SECRET_SERVICE, TRASH_SERVICE};

    const MASTER: &str = "correct horse battery staple";

    fn stored_under(service: &str) -> Vec<String> {
        memory::users_of(service)
    }

    #[test]
    fn what_is_in_one_vault_is_not_in_another() {
        memory::fresh();
        create_password("gmail", "personal-one", Kind::Custom).unwrap();
        create("work").unwrap();

        select("work").unwrap();
        assert!(records().unwrap().is_empty());
        create_password("gmail", "work-one", Kind::Custom).unwrap();
        Setting::Length.set("50").unwrap();

        assert_eq!(get_from_keyring("gmail").unwrap(), "work-one");
        select(DEFAULT).unwrap();
        assert_eq!(get_from_keyring("gmail").unwrap(), "personal-one");
        assert_eq!(Setting::Length.value(), Setting::Length.default_value(), "each has its own settings");
        assert_eq!(names().unwrap(), ["work"]);
    }

    #[test]
    fn a_vault_that_was_not_created_is_not_opened() {
        memory::fresh();
        create("work").unwrap();

        assert!(matches!(select("wrok"), Err(AppError::NoSuchVault(name)) if name == "wrok"));
        assert_eq!(current(), None, "the one in use stays");
    }

    #[test]
    fn a_vault_has_a_master_password_of_its_own() {
        memory::fresh();
        create_password("gmail", "personal-one", Kind::Custom).unwrap();
        create("work").unwrap();
        select("work").unwrap();
        create_password("vpn", "work-one", Kind::Custom).unwrap();
        lock::protect(MASTER).unwrap();

        select(DEFAULT).unwrap();
        assert!(!lock::is_protected().unwrap());
        assert_eq!(get_from_keyring("gmail").unwrap(), "personal-one");

        select("work").unwrap();
        assert!(lock::is_locked().unwrap(), "choosing it again does not find it unlocked");
        assert!(matches!(get_from_keyring("vpn"), Err(AppError::Locked)));
        lock::unlock(MASTER).unwrap();
        assert_eq!(get_from_keyring("vpn").unwrap(), "work-one");
    }

    #[test]
    fn names_that_the_store_would_confuse_or_that_are_taken_are_refused() {
        memory::fresh();
        for name in ["", "Work", "my vault", "a/b", "-x", "café", &"x".repeat(33), DEFAULT] {
            assert!(matches!(create(name), Err(AppError::InvalidInput(_))), "'{name}' was accepted");
        }
        create("work").unwrap();
        assert!(matches!(create("work"), Err(AppError::InvalidInput(_))));
    }

    #[test]
    fn destroying_a_vault_leaves_nothing_of_it_and_does_not_touch_the_others() {
        memory::fresh();
        create_password("gmail", "personal-one", Kind::Custom).unwrap();
        create("work").unwrap();
        create("other").unwrap();
        select("work").unwrap();
        create_password("vpn", "first", Kind::Custom).unwrap();
        replace_password("vpn", "second", Kind::Custom).unwrap();
        create_password("old", "third", Kind::Custom).unwrap();
        move_to_trash("old").unwrap();
        Setting::Length.set("50").unwrap();
        lock::protect(MASTER).unwrap();

        assert_eq!(destroy().unwrap(), 1);

        for base in [SECRET_SERVICE, HISTORY_SERVICE, TRASH_SERVICE, META_SERVICE] {
            assert_eq!(stored_under(&format!("{base}@work")), Vec::<String>::new(), "{base}");
        }
        assert_eq!((current(), names().unwrap()), (None, vec!["other".to_string()]));
        assert_eq!(get_from_keyring("gmail").unwrap(), "personal-one");
    }

    #[test]
    fn a_locked_vault_and_the_default_one_are_not_destroyed() {
        memory::fresh();
        create_password("gmail", "personal-one", Kind::Custom).unwrap();
        assert!(matches!(destroy(), Err(AppError::InvalidInput(_))));

        create("work").unwrap();
        select("work").unwrap();
        create_password("vpn", "work-one", Kind::Custom).unwrap();
        lock::protect(MASTER).unwrap();
        lock::lock();
        assert!(matches!(destroy(), Err(AppError::Locked)));
        lock::unlock(MASTER).unwrap();
        assert_eq!(get_from_keyring("vpn").unwrap(), "work-one");
    }

    #[test]
    fn destroying_can_be_done_again_after_the_store_stopped_answering() {
        memory::fresh();
        create("work").unwrap();
        select("work").unwrap();
        create_password("vpn", "work-one", Kind::Custom).unwrap();
        memory::deny_deletes_of(&service(SECRET_SERVICE));

        assert!(destroy().is_err());
        assert_eq!(names().unwrap(), ["work"], "it is still listed: something of it is still there");
        memory::allow_deletes();

        assert_eq!(destroy().unwrap(), 1);
        assert!(names().unwrap().is_empty());
    }

    #[test]
    fn destroying_leaves_nothing_even_if_pieces_of_the_list_were_left_behind_before() {
        memory::fresh();
        create("work").unwrap();
        select("work").unwrap();
        create_password("vpn", "work-one", Kind::Custom).unwrap();
        // Pieces that an earlier save could not remove, in both places.
        for key in ["index.a.1", "index.b.0", "index.b.1"] {
            if store::entry(META_SERVICE, key).unwrap().get_password().is_err() {
                store::entry(META_SERVICE, key)
                    .unwrap()
                    .set_password(r#"{"entries":[{"name":"secret-project"#)
                    .unwrap();
            }
        }

        destroy().unwrap();

        assert_eq!(stored_under("apppass-meta@work"), Vec::<String>::new());
    }

    #[test]
    fn a_vault_destroyed_by_another_process_is_not_written_to() {
        memory::fresh();
        create("work").unwrap();
        select("work").unwrap();
        create_password("vpn", "work-one", Kind::Custom).unwrap();
        // Another process destroys it: this one still has it as the vault in use.
        destroy().unwrap();
        set_current(Some("work".to_string()));

        let outcome = create_password("late", "late-s3cret", Kind::Custom);

        assert!(matches!(outcome, Err(AppError::NoSuchVault(_))), "{outcome:?}");
        assert!(matches!(records(), Err(AppError::NoSuchVault(_))));
        assert_eq!(stored_under("apppass@work"), Vec::<String>::new(), "something was left where nothing lists it");
    }

    #[test]
    fn a_vault_that_was_taken_off_the_list_is_found_again_when_it_is_created() {
        memory::fresh();
        assert!(!create("work").unwrap(), "there was nothing");
        select("work").unwrap();
        create_password("vpn", "work-one", Kind::Custom).unwrap();
        select(DEFAULT).unwrap();
        store::shared_entry(META_SERVICE, LIST_KEY).unwrap().delete_credential().unwrap();

        assert!(create("work").unwrap(), "it says that there was something");

        select("work").unwrap();
        assert_eq!(get_from_keyring("vpn").unwrap(), "work-one");
    }

    #[test]
    fn a_vault_put_in_the_place_of_another_does_not_open() {
        // Someone who can write to the store and has no key copies everything of one vault
        // over another, so that what is meant for the one is kept in the other.
        memory::fresh();
        create("work").unwrap();
        select("work").unwrap();
        create_password("vpn", "work-one", Kind::Custom).unwrap();
        lock::protect(MASTER).unwrap();
        for base in [SECRET_SERVICE, META_SERVICE] {
            for user in stored_under(&format!("{base}@work")) {
                let stored = store::entry(base, &user).unwrap().get_password().unwrap();
                store::shared_entry(base, &user).unwrap().set_password(&stored).unwrap();
            }
        }

        select(DEFAULT).unwrap();

        assert!(lock::is_locked().unwrap());
        assert!(matches!(lock::unlock(MASTER), Err(AppError::WrongMasterPassword)));

        // Nor with the name of the vault moved to where the name of the key goes.
        let entry = store::entry(META_SERVICE, lock::DESCRIPTOR_KEY).unwrap();
        let mut descriptor: serde_json::Value = serde_json::from_str(&entry.get_password().unwrap()).unwrap();
        descriptor["id"] = format!("{}\nwork", descriptor["id"].as_str().unwrap()).into();
        entry.set_password(&descriptor.to_string()).unwrap();
        assert!(matches!(lock::unlock(MASTER), Err(AppError::WrongMasterPassword)));
    }
}
