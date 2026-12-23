//! The vault: the passwords in the credential store and the index that lists them.
//!
//! A password is stored under [`SECRET_SERVICE`] keyed by the application name, exactly as
//! in 1.x. What the vault knows about it (that it exists, how it was made, when it expires)
//! is a [`Record`] in the index, which lives in a separate namespace. See [`crate::app::index`].

use crate::app::details::{Details, DetailsChange};
use crate::app::error::{AppError, AppResult};
use crate::app::index::{self, Kind, Record, Trashed, Version};
use crate::app::lock;
use crate::app::{names, store, HISTORY_SERVICE, META_SERVICE, SECRET_SERVICE, TRASH_SERVICE};
use keyring::Error as KeyringError;
use std::cell::RefCell;
use zeroize::Zeroizing;

/// How many previous passwords are kept for each application unless the settings say
/// otherwise (see `settings::history_limit`). The oldest is dropped when a replacement would
/// exceed the limit.
pub const HISTORY_LIMIT: usize = 5;

/// Key of the default password length among the settings.
pub const PASSWORD_LENGTH_SETTING: &str = "password_length";

/// Key of the idle time, in seconds, after which the interactive interface closes.
pub const AUTO_LOCK_SETTING: &str = "auto_lock_seconds";

/// Seconds since the Unix epoch.
pub fn now() -> u64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0);
    // A test does not wait for days to go by.
    #[cfg(any(test, feature = "test-store"))]
    let now = now + crate::app::teststore::days_later() * 86_400;
    now
}

fn secret(name: &str) -> AppResult<keyring::Entry> {
    store::entry(SECRET_SERVICE, name).map_err(AppError::Store)
}

/// The password stored under `name`, whether or not it is listed. `None` if there is none.
fn read_secret(name: &str) -> AppResult<Option<String>> {
    match secret(name)?.get_password() {
        // Decrypted, when the vault has a master password.
        Ok(stored) => lock::opened(&lock::secret_context(name), &stored).map(Some),
        Err(KeyringError::NoEntry) => Ok(None),
        Err(error) => Err(AppError::Store(error)),
    }
}

/// Stores `password` as the permanent password of a new application.
///
/// The check and the write are one transaction: of several processes creating the same name
/// at the same time, exactly one succeeds.
///
/// # Errors
///
/// [`AppError::AlreadyExists`] if the application is listed; [`AppError::Unlisted`] if the
/// credential store holds a password under that name that the vault does not list.
pub fn create_password(name: &str, password: &str, kind: Kind) -> AppResult<()> {
    create(name, password, kind, None, Details::default())
}

/// Like [`create_password`], recording `details` about the new application in the same step.
///
/// # Errors
///
/// Those of [`create_password`], and [`AppError::InvalidInput`] if the details are not
/// acceptable (see [`DetailsChange::validated`]); nothing is stored in that case.
pub fn create_password_with_details(name: &str, password: &str, kind: Kind, details: Details) -> AppResult<()> {
    create(name, password, kind, None, details)
}

/// Stores `password` as a temporary password, valid until `expires_at`, for a new application
/// or in place of another temporary password. It never replaces a permanent password.
pub fn create_temporary(name: &str, password: &str, expires_at: u64) -> AppResult<()> {
    create(name, password, Kind::Temporary, Some(expires_at), Details::default())
}

fn create(name: &str, password: &str, kind: Kind, expires_at: Option<u64>, details: Details) -> AppResult<()> {
    check(name, password)?;
    let details = details.validated()?;
    index::update_then(
        |index| {
            match index.get(name) {
                // A temporary password whose time is up no longer counts.
                Some(existing) if existing.is_expired(now()) => {}
                Some(existing) if kind == Kind::Temporary && existing.kind == Kind::Temporary => {}
                Some(_) => return Err(AppError::AlreadyExists(name.to_string())),
                None if read_secret(name)?.is_some() => return Err(AppError::Unlisted(name.to_string())),
                None => {}
            }
            make_way(index, name)?;
            let at = now();
            index.upsert(Record {
                expires_at,
                details,
                created_at: Some(at),
                changed_at: Some(at),
                ..Record::new(name, kind)
            });
            Ok(())
        },
        || write_secret(name, password),
    )
}

/// An application to be created with everything it has. The record lists the keys of `values`.
pub struct NewEntry {
    record: Record,
    password: Zeroizing<String>,
    /// Its other secrets, each under its key among them.
    values: Vec<(String, Zeroizing<String>)>,
    /// Its previous passwords, each under its key among them.
    previous: Vec<(String, Zeroizing<String>)>,
}

impl NewEntry {
    /// `record`, which has no secrets yet, with these: each with its name, and the seed of its
    /// one-time codes.
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidInput`] if the name of a secret or the seed is not valid.
    pub fn new<'a>(
        mut record: Record,
        password: &str,
        secrets: impl Iterator<Item = (&'a str, &'a str)>,
        seed: Option<&str>,
    ) -> AppResult<Self> {
        let mut values = Vec::new();
        let mut keep = |value: Zeroizing<String>| {
            let id = crate::app::password::random_alphanumeric(24);
            values.push((id.clone(), value));
            id
        };
        for (name, value) in secrets {
            let name = crate::app::fields::valid_name(name)?;
            crate::app::fields::valid_value(&name, value)?;
            if record.fields.iter().any(|field| field.name == name) {
                return Err(AppError::InvalidInput(format!(
                    "'{}' has two secrets called '{}'",
                    crate::app::display::printable(&record.name),
                    crate::app::display::printable(&name)
                )));
            }
            record.fields.push(index::Field { name, id: keep(Zeroizing::new(value.to_string())) });
        }
        if let Some(seed) = seed {
            record.totp = Some(keep(crate::app::totp::as_stored(seed)?));
        }
        Ok(Self { record, password: Zeroizing::new(password.to_string()), values, previous: Vec::new() })
    }

    /// The same, with the passwords that it had before, the oldest first.
    pub fn with_previous(mut self, previous: impl Iterator<Item = (Kind, u64, Zeroizing<String>)>) -> Self {
        for (kind, replaced_at, password) in previous {
            let id = crate::app::password::random_alphanumeric(24);
            self.record.history.push(Version { id: id.clone(), kind, replaced_at });
            self.previous.push((id, password));
        }
        self
    }
}

/// `name` with everything it has, as an entry to be created in another vault, with keys of its
/// own for its secrets.
///
/// # Errors
///
/// Those of [`record_for`]; [`AppError::Inconsistent`] if something that it lists is not in the
/// store: it would be lost without notice.
#[cfg_attr(not(feature = "console"), allow(dead_code))]
pub fn copy_of(name: &str) -> AppResult<NewEntry> {
    let record = record_for(name)?;
    if !record.pending.is_empty() {
        return Err(AppError::Inconsistent(format!(
            "'{}' was being replaced by `apppass sync` when something stopped it: synchronise again first",
            crate::app::display::printable(name)
        )));
    }
    let lost = |what: &str| {
        AppError::Inconsistent(format!(
            "'{}' lists {what} that is not in the credential store; `apppass --doctor` gives the details",
            crate::app::display::printable(name)
        ))
    };
    let password = read_secret(name)?.map(Zeroizing::new).ok_or_else(|| listed_without_a_password(name))?;
    let value =
        |id: &str| crate::app::fields::read_value(id)?.map(Zeroizing::new).ok_or_else(|| lost("a secret or a seed"));
    let secrets = record
        .fields
        .iter()
        .map(|field| Ok((field.name.as_str(), value(&field.id)?)))
        .collect::<AppResult<Vec<_>>>()?;
    let seed = record.totp.as_deref().map(value).transpose()?;
    let previous = record
        .history
        .iter()
        .map(|version| {
            let password = read_previous(&version.id)?.ok_or_else(|| lost("a previous password"))?;
            Ok((version.kind, version.replaced_at, Zeroizing::new(password)))
        })
        .collect::<AppResult<Vec<_>>>()?;
    let bare =
        Record { history: Vec::new(), fields: Vec::new(), totp: None, updated_at: Some(now()), ..record.clone() };
    let secrets = secrets.iter().map(|(name, value)| (*name, value.as_str()));
    let copy = NewEntry::new(bare, &password, secrets, seed.as_ref().map(|seed| seed.as_str()))?;
    Ok(copy.with_previous(previous.into_iter()))
}

/// Creates many applications at once. The list is written once and not once for each, which
/// is what takes the time when there are hundreds. Returns the ones that could not be
/// created because their name is taken, and why; the others are created.
///
/// They are all listed before any password is written, as always. If the store fails half
/// way, the ones that are not complete stop being listed.
///
/// # Errors
///
/// [`AppError::Store`] if the store fails. The ones created until then stay.
pub fn create_many(entries: Vec<NewEntry>) -> AppResult<Vec<(String, AppError)>> {
    index::transaction(|vault| {
        let mut left_out = Vec::new();
        let mut accepted = Vec::new();
        for entry in entries {
            let name = entry.record.name.as_str();
            let refused = match (check(name, &entry.password), vault.index().get(name)) {
                (Err(error), _) => Some(error),
                (Ok(()), Some(existing)) if existing.is_expired(now()) => make_way(vault.index(), name).err(),
                (Ok(()), Some(_)) => Some(AppError::AlreadyExists(name.to_string())),
                (Ok(()), None) if read_secret(name)?.is_some() => Some(AppError::Unlisted(name.to_string())),
                (Ok(()), None) => None,
            };
            match refused {
                Some(AppError::Store(error)) => return Err(AppError::Store(error)),
                Some(error) => left_out.push((name.to_string(), error)),
                None => accepted.push(entry),
            }
        }
        vault.save(|index| accepted.iter().for_each(|entry| index.upsert(entry.record.clone())))?;

        let write = |entry: &NewEntry| {
            entry.values.iter().try_for_each(|(id, value)| crate::app::fields::write_value(id, value))?;
            entry.previous.iter().try_for_each(|(id, password)| write_previous(id, password))?;
            write_secret(&entry.record.name, &entry.password)
        };
        for (done, entry) in accepted.iter().enumerate() {
            if let Err(error) = write(entry) {
                // This one may have some of its values written: they go first. If they cannot,
                // it stays listed without a password, which `--doctor` reports.
                let incomplete = if delete_what_goes_with(&entry.record).is_ok() { done } else { done + 1 };
                let _ = vault.save(|index| {
                    for entry in &accepted[incomplete..] {
                        index.remove(&entry.record.name);
                    }
                });
                return Err(error);
            }
        }
        Ok(left_out)
    })
}

/// Puts `entry` in the place of the application of that name, with everything it has: password,
/// details, secrets and dates. The password it had goes to its history.
///
/// It becomes the new one in one step, when the index is saved with it. If something stops it
/// before that, or before the old secrets are gone, the record says so ([`Record::pending`]),
/// and doing it again finishes it.
///
/// # Errors
///
/// Those of [`record_for`]; [`AppError::Store`] if the store fails.
#[cfg_attr(not(feature = "console"), allow(dead_code))]
pub fn replace_whole(entry: NewEntry) -> AppResult<()> {
    let NewEntry { record: new, password, values, .. } = entry;
    let name = new.name.clone();
    check(&name, &password)?;
    index::transaction(|vault| {
        let before = listed(vault.index(), &name)?;
        let current = read_secret(&name)?.map(Zeroizing::new);

        // Listed before anything is written: the keys of the new secrets, and the version that
        // the password it has becomes.
        let mut meanwhile = before.clone();
        meanwhile.pending.extend(values.iter().map(|(id, _)| id.clone()));
        let retired = current.filter(|current| *current != password && crate::app::settings::history_limit() > 0).map(
            |current| {
                let id = crate::app::password::random_alphanumeric(24);
                (Version { id, kind: before.kind, replaced_at: now() }, current)
            },
        );
        meanwhile.history.extend(retired.iter().map(|(version, _)| version.clone()));
        let history = meanwhile.history.clone();
        vault.save(|index| index.upsert(meanwhile))?;

        values.iter().try_for_each(|(id, value)| crate::app::fields::write_value(id, value))?;
        if let Some((version, current)) = &retired {
            write_previous(&version.id, current)?;
        }
        write_secret(&name, &password)?;

        // From here on it is the new one. What it had is only waiting to be removed.
        let old: Vec<String> =
            before.fields.into_iter().map(|field| field.id).chain(before.totp).chain(before.pending).collect();
        let after = Record { history, pending: old, ..new };
        vault.save(|index| index.upsert(after.clone()))?;
        remove_pending(vault, after)
    })?;
    trim_history(&name);
    Ok(())
}

/// Removes from the store the secrets that `record` does not need, and then from the record.
fn remove_pending(vault: &mut index::Transaction, mut record: Record) -> AppResult<()> {
    if record.pending.is_empty() {
        return Ok(());
    }
    record.pending.iter().try_for_each(|id| crate::app::fields::delete_value(id))?;
    record.pending.clear();
    vault.save(|index| index.upsert(record))
}

/// Takes `name` for what it has now, if a replacement of it was interrupted and there is
/// nothing to finish it with.
#[cfg_attr(not(feature = "console"), allow(dead_code))]
pub fn give_up_replacing(name: &str) -> AppResult<()> {
    index::transaction(|vault| {
        let record = listed(vault.index(), name)?;
        remove_pending(vault, record)
    })
}

/// Writes the password itself. Called once its record is in the index (see
/// [`index::update_then`]).
fn write_secret(name: &str, password: &str) -> AppResult<()> {
    // Encrypted, when the vault has a master password.
    let stored = lock::sealed(&lock::secret_context(name), password)?;
    secret(name)?.set_password(&stored).map_err(AppError::Store)
}

/// Replaces the password of an application that already has one, making it a permanent
/// password of the given kind.
///
/// # Errors
///
/// [`AppError::NotFound`] if the application has no password (or only an expired one).
pub fn replace_password(name: &str, password: &str, kind: Kind) -> AppResult<()> {
    check(name, password)?;
    let retired = RefCell::new(Retired::default());
    let outcome = index::update_then(
        |index| {
            let existing = index.get(name).cloned();
            let alive = match &existing {
                Some(existing) => !existing.is_expired(now()),
                None => read_secret(name)?.is_some(),
            };
            if !alive {
                return Err(AppError::NotFound(name.to_string()));
            }
            // What was recorded about the application stays: only its password is new, and
            // the one it replaces becomes a previous version.
            let mut record = existing.unwrap_or_else(|| Record::new(name, kind));
            *retired.borrow_mut() = retire_current(&mut record, name, password)?;
            index.upsert(Record { kind, expires_at: None, changed_at: Some(now()), ..record });
            Ok(())
        },
        || retired.borrow_mut().around(|| write_secret(name, password)),
    );
    retired.into_inner().settle(name, name, outcome)
}

/// What replacing a password has to do in the credential store besides writing the new one.
///
/// The credential store cannot be enumerated: a previous password that nothing lists could
/// never be found or removed again. So one rule holds through every failure: a previous
/// password stops being listed only after it is really gone from the store.
#[derive(Default)]
struct Retired {
    /// The password that is being replaced, as the previous version it becomes.
    kept: Option<(Version, Zeroizing<String>)>,
    /// Whether the copy in `kept` was written and could then not be removed again.
    stranded: bool,
    /// Whether the history now holds more versions than the limit.
    over_the_limit: bool,
}

impl Retired {
    /// Stores the replaced password as a previous version and runs `write`, which stores the
    /// new one. If `write` fails, the copy just made is removed again, because the index is
    /// about to be put back as it was and would not list it.
    fn around(&mut self, write: impl FnOnce() -> AppResult<()>) -> AppResult<()> {
        if let Some((version, password)) = &self.kept {
            write_previous(&version.id, password)?;
        }
        let written = write();
        if let (Err(_), Some((version, _))) = (&written, &self.kept) {
            self.stranded = delete_previous(&version.id).is_err();
        }
        written
    }

    /// Finishes a replacement whose result is `outcome`, with the lock released.
    ///
    /// After a failure, `listed_as` is the name under which the entry is still listed, and a
    /// copy that could not be removed is listed there as a previous password. After a
    /// success, `now_listed_as` is the name the entry has, and the versions beyond the limit
    /// are dropped from it.
    fn settle(self, listed_as: &str, now_listed_as: &str, outcome: AppResult<()>) -> AppResult<()> {
        match (&outcome, self.kept) {
            (Err(_), Some((version, _))) if self.stranded => {
                // Best effort: if the index cannot be written either, there is nothing left
                // to try, and the failure of the update is what gets reported.
                let _ = index::update(|index| {
                    if let Some(mut record) = index.get(listed_as).cloned() {
                        record.history.push(version);
                        index.upsert(record);
                    }
                    Ok(())
                });
            }
            (Ok(()), _) if self.over_the_limit => trim_history(now_listed_as),
            _ => {}
        }
        outcome
    }
}

/// Drops the oldest previous passwords of `name` beyond the limit.
///
/// Each is removed from the store first and from the list only then. One that cannot be
/// removed stays listed, where the next replacement finds it and tries again.
fn trim_history(name: &str) {
    // A failure to save leaves the versions listed, which is the safe state.
    let _ = index::update(|index| {
        let Some(mut record) = index.get(name).cloned() else {
            return Ok(());
        };
        let limit = crate::app::settings::history_limit();
        while record.history.len() > limit && delete_previous(&record.history[0].id).is_ok() {
            record.history.remove(0);
        }
        index.upsert(record);
        Ok(())
    });
}

/// Notes in `record` that its password, stored under `stored_under`, is about to be replaced
/// by `new_password`: the current one becomes the most recent previous version. Call it
/// before changing the kind of the record. Temporary passwords keep no history.
fn retire_current(record: &mut Record, stored_under: &str, new_password: &str) -> AppResult<Retired> {
    let mut retired = Retired::default();
    if record.kind == Kind::Temporary {
        return Ok(retired);
    }
    let Some(current) = read_secret(stored_under)?.map(Zeroizing::new) else {
        return Ok(retired);
    };
    if current.as_str() == new_password {
        return Ok(retired);
    }
    let limit = crate::app::settings::history_limit();
    if limit > 0 {
        let version =
            Version { id: crate::app::password::random_alphanumeric(24), kind: record.kind, replaced_at: now() };
        record.history.push(version.clone());
        retired.kept = Some((version, current));
    }
    // The versions beyond the limit are dropped once the new password is in place.
    retired.over_the_limit = record.history.len() > limit;
    Ok(retired)
}

fn previous(id: &str) -> AppResult<keyring::Entry> {
    store::entry(HISTORY_SERVICE, id).map_err(AppError::Store)
}

/// The previous password kept under `id`. `None` if the store has nothing there.
fn read_previous(id: &str) -> AppResult<Option<String>> {
    match previous(id)?.get_password() {
        Ok(stored) => lock::opened(&lock::previous_context(id), &stored).map(Some),
        Err(KeyringError::NoEntry) => Ok(None),
        Err(error) => Err(AppError::Store(error)),
    }
}

fn write_previous(id: &str, password: &str) -> AppResult<()> {
    let stored = lock::sealed(&lock::previous_context(id), password)?;
    previous(id)?.set_password(&stored).map_err(AppError::Store)
}

fn delete_previous(id: &str) -> AppResult<()> {
    match previous(id)?.delete_credential() {
        Ok(()) | Err(KeyringError::NoEntry) => Ok(()),
        Err(error) => Err(AppError::Store(error)),
    }
}

/// The passwords `name` had before the current one, the most recent first: the first is
/// number 1 for [`previous_password`] and [`roll_back`]. The passwords are not read.
///
/// # Errors
///
/// Those of [`record_for`].
pub fn history_of(name: &str) -> AppResult<Vec<Version>> {
    let mut versions = record_for(name)?.history;
    versions.reverse();
    Ok(versions)
}

/// Previous version `number` of `record`, counting from 1 for the most recent.
fn nth_previous(record: &Record, number: usize) -> AppResult<&Version> {
    let kept = record.history.len();
    kept.checked_sub(number).filter(|_| number > 0).and_then(|at| record.history.get(at)).ok_or_else(|| {
        let name = crate::app::display::printable(&record.name);
        AppError::InvalidInput(match kept {
            0 => format!("'{name}' has no previous passwords"),
            1 => format!("'{name}' has 1 previous password: there is no number {number}"),
            kept => format!(
                "'{name}' has {kept} previous passwords, numbered from 1 (the most recent): there is no number {number}"
            ),
        })
    })
}

/// Previous password `number` of `name`, counting from 1 for the most recent.
///
/// # Errors
///
/// Those of [`record_for`]; [`AppError::InvalidInput`] if there is no such version;
/// [`AppError::Inconsistent`] if it is listed but no longer in the credential store.
pub fn previous_password(name: &str, number: usize) -> AppResult<String> {
    let record = record_for(name)?;
    let version = nth_previous(&record, number)?;
    read_previous(&version.id)?.ok_or_else(|| {
        AppError::Inconsistent(format!(
            "previous password {number} of '{}' is listed but is no longer in the credential store",
            crate::app::display::printable(name)
        ))
    })
}

/// Adds `password` to the previous passwords of `name` without it having been the current one
/// here: it was somewhere else, and lost to the one that is. `replaced_at` is when it was set.
///
/// # Errors
///
/// Those of [`record_for`]; [`AppError::Store`] if it could not be stored.
pub fn keep_as_previous(name: &str, password: &str, kind: Kind, replaced_at: u64) -> AppResult<()> {
    if crate::app::settings::history_limit() == 0 {
        return Ok(());
    }
    index::transaction(|vault| {
        let record = listed(vault.index(), name)?;
        let version = Version { id: crate::app::password::random_alphanumeric(24), kind, replaced_at };
        let id = version.id.clone();
        let mut with_it = record.clone();
        with_it.history.push(version);
        vault.save(|index| index.upsert(with_it))?;
        write_previous(&id, password).inspect_err(|_| {
            let _ = vault.save(|index| index.upsert(record));
        })
    })?;
    trim_history(name);
    Ok(())
}

/// Makes previous password `number` of `name` its current password again, as the kind of
/// password it was. The password it replaces becomes the most recent previous version, so a
/// roll-back can itself be rolled back.
///
/// # Errors
///
/// Those of [`previous_password`] and of [`replace_password`].
pub fn roll_back(name: &str, number: usize) -> AppResult<()> {
    let version = nth_previous(&record_for(name)?, number)?.clone();
    let password = Zeroizing::new(previous_password(name, number)?);
    replace_password(name, &password, version.kind)?;

    // The version that is in use again is no longer a previous one. It leaves the store
    // first: if that fails it stays listed, as a previous password equal to the current one.
    index::update(|index| {
        let mut record = listed(index, name)?;
        delete_previous(&version.id)?;
        record.history.retain(|kept| kept.id != version.id);
        index.upsert(record);
        Ok(())
    })
}

/// Moves the password of `old` to the name `new` and sets it to `password`, as a permanent
/// password of the given kind. With `old == new` this is [`replace_password`].
///
/// The new name is recorded and written before anything of the old one is removed, in one
/// transaction: a rename that cannot be completed leaves the original untouched.
///
/// # Errors
///
/// [`AppError::NotFound`] if `old` has no password; [`AppError::AlreadyExists`] or
/// [`AppError::Unlisted`] if `new` is taken (a rename never takes over another application);
/// [`AppError::InvalidInput`] if `new` is not a valid name.
pub fn rename_and_replace(old: &str, new: &str, password: &str, kind: Kind) -> AppResult<()> {
    if old == new {
        return replace_password(old, password, kind);
    }
    check(new, password)?;
    let retired = RefCell::new(Retired::default());
    let outcome = change_name(old, new, &retired, |record| {
        *retired.borrow_mut() = retire_current(record, old, password)?;
        (record.kind, record.expires_at, record.changed_at) = (kind, None, Some(now()));
        Ok(Zeroizing::new(password.to_string()))
    });
    retired.into_inner().settle(old, new, outcome)
}

/// Gives the application `old` the name `new`. Everything else about it stays as it was.
///
/// # Errors
///
/// Those of [`rename_and_replace`]; [`AppError::Inconsistent`] if `old` is listed without a
/// password.
#[cfg_attr(not(feature = "console"), allow(dead_code))]
pub fn rename(old: &str, new: &str) -> AppResult<()> {
    names::validate(new)?;
    if old == new {
        return record_for(old).map(drop);
    }
    change_name(old, new, &RefCell::default(), |record| {
        record.updated_at = Some(now());
        read_secret(old)?.map(Zeroizing::new).ok_or_else(|| listed_without_a_password(old))
    })
}

/// Lists under `new` what is listed under `old`, once `change` has done what else there is to
/// do with its record and has said which password it is to have.
fn change_name(
    old: &str,
    new: &str,
    retired: &RefCell<Retired>,
    change: impl FnOnce(&mut Record) -> AppResult<Zeroizing<String>>,
) -> AppResult<()> {
    // Where the store does not tell capital letters from small ones, a name that only changes
    // those is the same entry of the store: it is written over, and it is not to be removed.
    let same_entry = store::ignores_case() && old.to_lowercase() == new.to_lowercase();
    let password = RefCell::new(Zeroizing::new(String::new()));
    index::update_then(
        |index| {
            let Some(mut moved) = index.get(old).filter(|existing| !existing.is_expired(now())).cloned() else {
                return Err(AppError::NotFound(old.to_string()));
            };
            match index.get(new) {
                Some(existing) if !existing.is_expired(now()) => return Err(AppError::AlreadyExists(new.to_string())),
                None if !same_entry && read_secret(new)?.is_some() => return Err(AppError::Unlisted(new.to_string())),
                _ => {}
            }
            make_way(index, new)?;
            *password.borrow_mut() = change(&mut moved)?;
            index.remove(old);
            index.upsert(Record { name: new.to_string(), ..moved });
            Ok(())
        },
        || {
            retired.borrow_mut().around(|| {
                write_secret(new, &password.borrow())?;
                if same_entry {
                    return Ok(());
                }
                // The new name is complete. Whatever happens now, the password is not lost.
                match secret(old)?.delete_credential() {
                    Ok(()) | Err(KeyringError::NoEntry) => Ok(()),
                    Err(error) => {
                        // It keeps the old name, and nothing would list the copy.
                        let _ = secret(new).map(|copy| copy.delete_credential());
                        Err(AppError::Store(error))
                    }
                }
            })
        },
    )
}

fn listed_without_a_password(name: &str) -> AppError {
    AppError::Inconsistent(format!(
        "'{}' is listed but has no password in the credential store; `apppass --doctor` gives the details",
        crate::app::display::printable(name)
    ))
}

fn check(name: &str, password: &str) -> AppResult<()> {
    names::validate(name)?;
    if password.is_empty() {
        return Err(AppError::InvalidInput("the password cannot be empty".to_string()));
    }
    // What an encrypted value starts with is how one is told from a password stored as it
    // is. A password that started the same way could not be read back for what it is.
    if lock::is_sealed(password) {
        return Err(AppError::InvalidInput(
            "the password starts with the mark apppass gives to encrypted values, so it cannot be stored".to_string(),
        ));
    }
    Ok(())
}

/// Stores `password` for `name` as a permanent password of the given kind, creating the entry
/// or replacing the one that exists. If the name held a temporary password it becomes
/// permanent.
///
/// # Errors
///
/// [`AppError::InvalidInput`] if the name or the password is not acceptable.
pub fn save_password(name: &str, password: &str, kind: Kind) -> AppResult<()> {
    put(name, password, kind, None)
}

/// Stores `password` for `name` as a temporary password that is valid until `expires_at`,
/// whatever was there. A shorthand for the tests.
#[cfg(test)]
pub fn save_temporary(name: &str, password: &str, expires_at: u64) -> AppResult<()> {
    put(name, password, Kind::Temporary, Some(expires_at))
}

/// Stores `password` for `name` as a permanent password, keeping the kind it already had
/// (generated by apppass for a new entry). A shorthand for the tests.
#[cfg(test)]
pub fn save_to_keyring(name: &str, password: &str) -> AppResult<()> {
    let kind = match index::load()?.get(name) {
        Some(record) if record.kind != Kind::Temporary => record.kind,
        _ => Kind::Auto,
    };
    save_password(name, password, kind)
}

fn put(name: &str, password: &str, kind: Kind, expires_at: Option<u64>) -> AppResult<()> {
    check(name, password)?;
    // The index is loaded, and a 1.x vault migrated, before the password is written.
    // Written the other way round, a first password stored for an application called like
    // the old index would be mistaken for old bookkeeping.
    let retired = RefCell::new(Retired::default());
    let outcome = index::update_then(
        |index| {
            let at = now();
            // An entry that is still alive keeps what was recorded about it.
            let kept = index.get(name).filter(|existing| !existing.is_expired(at)).cloned();
            if kept.is_none() {
                make_way(index, name)?;
            }
            let mut record = kept.unwrap_or_else(|| Record { created_at: Some(at), ..Record::new(name, kind) });
            if expires_at.is_none() {
                *retired.borrow_mut() = retire_current(&mut record, name, password)?;
            }
            index.upsert(Record { kind, expires_at, changed_at: Some(at), ..record });
            Ok(())
        },
        || retired.borrow_mut().around(|| write_secret(name, password)),
    );
    retired.into_inner().settle(name, name, outcome)
}

/// What the vault records about `name`.
///
/// # Errors
///
/// [`AppError::NotFound`] if the application is not listed or its temporary password has
/// expired; [`AppError::Unlisted`] if the credential store holds a password under that name
/// that the vault does not list.
pub fn record_for(name: &str) -> AppResult<Record> {
    listed(&index::load()?, name)
}

/// The record of `name` in `index`, if it is listed and alive.
pub fn listed(index: &index::Index, name: &str) -> AppResult<Record> {
    match index.get(name) {
        Some(record) if !record.is_expired(now()) => Ok(record.clone()),
        Some(_) => Err(AppError::NotFound(name.to_string())),
        None if read_secret(name)?.is_some() => Err(AppError::Unlisted(name.to_string())),
        None => Err(AppError::NotFound(name.to_string())),
    }
}

/// Changes what is recorded about `name` (user name, address, notes, tags) and returns the
/// record as it is afterwards. The password is not read or written.
///
/// # Errors
///
/// Those of [`record_for`], and [`AppError::InvalidInput`] if the change is not acceptable
/// (see [`DetailsChange::validated`]); nothing changes in that case.
pub fn change_details(name: &str, change: DetailsChange) -> AppResult<Record> {
    let change = change.validated()?;
    index::update(|index| {
        let mut record = listed(index, name)?;
        change.apply_to(&mut record.details);
        record.updated_at = Some(now());
        index.upsert(record.clone());
        Ok(record)
    })
}

/// Retrieves the password of an application.
///
/// Expiry is enforced here: a temporary password whose time is up is removed on first
/// contact and reported as not found. A command-line process does not live long enough to
/// run a timer, so reading is the only place where the deadline can be honoured.
///
/// # Errors
///
/// [`AppError::NotFound`] if nothing is stored under `name`; [`AppError::Store`] if the
/// credential store could not be read.
pub fn get_from_keyring(name: &str) -> AppResult<String> {
    if index::load()?.get(name).is_some_and(|record| record.is_expired(now())) {
        let _ = delete_from_keyring(name);
        return Err(AppError::NotFound(name.to_string()));
    }
    read_secret(name)?.ok_or_else(|| AppError::NotFound(name.to_string()))
}

/// Deletes the password of an application together with everything recorded about it.
///
/// The password goes first and the record second: an interruption between the two leaves a
/// record without a password, which `--doctor` reports, rather than a password that nothing
/// lists.
///
/// # Errors
///
/// [`AppError::NotFound`] if the vault has neither a password nor a record for `name`.
pub fn delete_from_keyring(name: &str) -> AppResult<()> {
    let (had_password, had_record) = index::update(|index| {
        // Its previous passwords and its other secrets go first, while the record still lists
        // them: if one cannot be removed, the deletion fails with everything still listed and
        // can be tried again.
        if let Some(record) = index.get(name) {
            delete_what_goes_with(record)?;
        }
        let had_password = match secret(name)?.delete_credential() {
            Ok(()) => true,
            Err(KeyringError::NoEntry) => false,
            Err(error) => return Err(AppError::Store(error)),
        };
        Ok((had_password, index.remove(name).is_some()))
    })?;

    if had_password || had_record {
        Ok(())
    } else {
        Err(AppError::NotFound(name.to_string()))
    }
}

/// The keys under which everything that `record` lists besides its password is stored.
fn ids_that_go_with(record: &Record) -> impl Iterator<Item = &str> {
    let previous = record.history.iter().map(|version| version.id.as_str());
    let fields = record.fields.iter().map(|field| field.id.as_str());
    previous.chain(fields).chain(record.totp.iter().chain(&record.pending).map(String::as_str))
}

/// Removes from the credential store everything that `record` lists besides its password.
fn delete_what_goes_with(record: &Record) -> AppResult<()> {
    record.history.iter().try_for_each(|version| delete_previous(&version.id))?;
    record.fields.iter().try_for_each(|field| crate::app::fields::delete_value(&field.id))?;
    record.totp.iter().chain(&record.pending).try_for_each(|id| crate::app::fields::delete_value(id))
}

/// Removes what goes with the entry that `name` has, if it has one, because another is about to
/// take its place in the index: a temporary one, or one whose time is up. Its password is
/// written over; the rest would stay in the store with nothing listing it.
fn make_way(index: &index::Index, name: &str) -> AppResult<()> {
    index.get(name).map_or(Ok(()), delete_what_goes_with)
}

/// How long a deleted entry stays in the trash before it is destroyed, in seconds (30 days),
/// unless the settings say otherwise (see `settings::trash_retention_seconds`).
pub const TRASH_RETENTION_SECONDS: u64 = 30 * 24 * 60 * 60;

/// What became of an entry that was deleted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposal {
    /// It is in the trash, from where it can be restored.
    Trashed,
    /// It was destroyed: a temporary password is not kept.
    Destroyed,
}

fn trashed(id: &str) -> AppResult<keyring::Entry> {
    store::entry(TRASH_SERVICE, id).map_err(AppError::Store)
}

fn delete_trashed(id: &str) -> AppResult<()> {
    match trashed(id)?.delete_credential() {
        Ok(()) | Err(KeyringError::NoEntry) => Ok(()),
        Err(error) => Err(AppError::Store(error)),
    }
}

/// Deletes `name` in a way that can be undone: the entry moves to the trash with everything
/// recorded about it, and its name is free for a new one. A temporary password is destroyed
/// instead, as it would have been when its time was up.
///
/// The entry is listed in the trash before its password is copied there, and it is removed
/// from the vault only once the copy exists. If the original cannot be removed, the entry
/// stays in use and the copy is taken back.
///
/// # Errors
///
/// Those of [`record_for`]; [`AppError::Inconsistent`] if the entry is listed without a
/// password; [`AppError::Store`] if the credential store fails, in which case the entry is
/// still in the vault.
pub fn move_to_trash(name: &str) -> AppResult<Disposal> {
    // A temporary password is not kept, and neither is anything when the settings give the
    // trash no days.
    if record_for(name)?.kind == Kind::Temporary || crate::app::settings::trash_retention_seconds() == 0 {
        delete_from_keyring(name)?;
        return Ok(Disposal::Destroyed);
    }

    let id = crate::app::password::random_alphanumeric(24);
    index::transaction(|vault| {
        let record = listed(vault.index(), name)?;
        let Some(password) = read_secret(name)?.map(Zeroizing::new) else {
            return Err(listed_without_a_password(name));
        };

        vault.save(|index| index.trash_add(Trashed { id: id.clone(), deleted_at: now(), record }))?;
        let copied = lock::sealed(&lock::trashed_context(&id), &password)
            .and_then(|stored| trashed(&id)?.set_password(&stored).map_err(AppError::Store));
        if let Err(error) = copied {
            // Nothing was copied: the trash stops listing it. If even that cannot be saved,
            // it stays listed without a password, which emptying the trash clears.
            let _ = vault.save(|index| drop(index.trash_take(&id)));
            return Err(error);
        }

        match secret(name)?.delete_credential() {
            Ok(()) | Err(KeyringError::NoEntry) => vault.save(|index| drop(index.remove(name))),
            Err(error) => {
                // The entry is still in use. Its copy leaves the trash, store first; one
                // that cannot be removed stays listed there, to be destroyed later.
                if delete_trashed(&id).is_ok() {
                    let _ = vault.save(|index| drop(index.trash_take(&id)));
                }
                Err(AppError::Store(error))
            }
        }
    })?;
    Ok(Disposal::Trashed)
}

/// The deleted entries that can still be restored, the most recently deleted first.
pub fn trash() -> AppResult<Vec<Trashed>> {
    Ok(index::load()?.trash().iter().rev().cloned().collect())
}

/// Brings `name` back from the trash as it was: password, details, dates and previous
/// passwords. Of several deleted entries with that name, the last one deleted.
///
/// The entry is listed in the vault before its password is written, and it leaves the trash
/// only once it is in use again.
///
/// # Errors
///
/// [`AppError::NotInTrash`] if the trash has nothing with that name;
/// [`AppError::AlreadyExists`] or [`AppError::Unlisted`] if the name is in use again;
/// [`AppError::Inconsistent`] if its password is no longer in the credential store.
pub fn restore(name: &str) -> AppResult<()> {
    restore_the_one(|deleted| deleted.record.name == name, name)
}

/// Like [`restore`], for the deleted entry kept under the key `id`: how to say which one,
/// when several deleted entries had the same name.
pub fn restore_trashed(id: &str) -> AppResult<()> {
    restore_the_one(|deleted| deleted.id == id, "the selected entry")
}

/// Restores the most recently deleted entry that `wanted` selects. `described` is how the
/// error calls it when there is none.
fn restore_the_one(wanted: impl Fn(&Trashed) -> bool, described: &str) -> AppResult<()> {
    index::transaction(|vault| {
        let Some(deleted) = vault.index().trash().iter().rev().find(|deleted| wanted(deleted)).cloned() else {
            return Err(AppError::NotInTrash(described.to_string()));
        };
        let name = deleted.record.name.as_str();
        match vault.index().get(name) {
            Some(existing) if !existing.is_expired(now()) => return Err(AppError::AlreadyExists(name.to_string())),
            None if read_secret(name)?.is_some() => return Err(AppError::Unlisted(name.to_string())),
            _ => {}
        }
        let password = match trashed(&deleted.id)?.get_password() {
            Ok(stored) => Zeroizing::new(lock::opened(&lock::trashed_context(&deleted.id), &stored)?),
            Err(KeyringError::NoEntry) => {
                return Err(AppError::Inconsistent(format!(
                    "'{}' is in the trash, but its password is no longer in the credential store",
                    crate::app::display::printable(name)
                )))
            }
            Err(error) => return Err(AppError::Store(error)),
        };

        make_way(vault.index(), name)?;
        vault.save(|index| index.upsert(deleted.record.clone()))?;
        if let Err(error) = write_secret(name, &password) {
            let _ = vault.save(|index| drop(index.remove(name)));
            return Err(error);
        }
        // It is in use again. Its copy leaves the trash, store first; one that cannot be
        // removed stays listed there, to be destroyed later.
        if delete_trashed(&deleted.id).is_ok() {
            let _ = vault.save(|index| drop(index.trash_take(&deleted.id)));
        }
        Ok(())
    })
}

/// Destroys everything in the trash and returns how many entries that was.
///
/// # Errors
///
/// [`AppError::Store`] if something could not be removed from the credential store. What
/// could not be destroyed is still listed in the trash; the rest is gone.
pub fn empty_trash() -> AppResult<usize> {
    destroy_trashed(|_| true)
}

/// Destroys the entries that have been in the trash for as long as the settings keep them
/// (see `settings::trash_retention_seconds`), and returns how many that was. A failure is not reported: they stay listed and
/// are tried again the next time.
pub fn purge_old_trash() -> usize {
    let now = now();
    let retention = crate::app::settings::trash_retention_seconds();
    destroy_trashed(|deleted| now.saturating_sub(deleted.deleted_at) >= retention).unwrap_or(0)
}

/// Destroys the trashed entries that `doomed` selects: the password of each and its previous
/// passwords leave the credential store first, and the trash stops listing it only then.
fn destroy_trashed(doomed: impl Fn(&Trashed) -> bool) -> AppResult<usize> {
    // Nearly always there is nothing to do, and then the lock is not even taken.
    if !index::load()?.trash().iter().any(&doomed) {
        return Ok(0);
    }
    index::transaction(|vault| {
        let mut destroyed = Vec::new();
        let mut failure = None;
        // An entry that was restored can still have its copy here, if the copy could not be
        // removed then. What goes with it belongs to the entry in use, and is not destroyed.
        let in_use: std::collections::HashSet<String> =
            vault.index().records().iter().flat_map(ids_that_go_with).map(String::from).collect();
        for deleted in vault.index().trash().iter().filter(|deleted| doomed(deleted)) {
            let shared = ids_that_go_with(&deleted.record).any(|id| in_use.contains(id));
            let gone = if shared { Ok(()) } else { delete_what_goes_with(&deleted.record) }
                .and_then(|()| delete_trashed(&deleted.id));
            match gone {
                Ok(()) => destroyed.push(deleted.id.clone()),
                Err(error) => failure = failure.or(Some(error)),
            }
        }
        vault.save(|index| {
            for id in &destroyed {
                index.trash_take(id);
            }
        })?;
        match failure {
            Some(error) => Err(error),
            None => Ok(destroyed.len()),
        }
    })
}

/// Whether the vault has a password under `name`, listed or not. A temporary password whose
/// time is up does not count.
pub fn has_password(name: &str) -> AppResult<bool> {
    match index::load()?.get(name) {
        Some(record) => Ok(!record.is_expired(now())),
        None => Ok(read_secret(name)?.is_some()),
    }
}

/// What the vault records about `name`, if it is listed.
#[cfg(test)]
pub fn record_of(name: &str) -> AppResult<Option<Record>> {
    Ok(index::load()?.get(name).cloned())
}

/// Every listed application, sorted by name.
pub fn records() -> AppResult<Vec<Record>> {
    Ok(index::load()?.records().to_vec())
}

/// Every listed application with its record and its password, after removing the temporary
/// passwords that have expired. The password is `None` when the index names an application
/// whose password is no longer in the credential store.
///
/// Listing never modifies the index beyond that. If a password cannot be read for any reason
/// other than being absent, the whole listing fails and nothing is changed: an unreadable
/// store must not be mistaken for an empty one.
pub fn list_applications() -> AppResult<Vec<(Record, Option<String>)>> {
    purge_expired();
    records_with_passwords()
}

/// Every listed application with its record and its password, `None` when the password is
/// no longer in the credential store.
pub fn records_with_passwords() -> AppResult<Vec<(Record, Option<String>)>> {
    let mut listed = Vec::new();
    for record in records()? {
        let password = read_secret(&record.name)?;
        listed.push((record, password));
    }
    Ok(listed)
}

/// What the credential store holds for a listed application.
#[derive(Debug)]
pub enum Health {
    /// The password is stored and readable.
    Ok,
    /// The password is stored but is too easy to guess; the text says why.
    Weak(String),
    /// The store answered that there is no password under this name.
    Missing,
    /// As [`Health::Missing`], but the entry still has this many previous passwords, so
    /// `roll_back` can bring it back.
    Recoverable(usize),
    /// As [`Health::Missing`], but the entry still has this many secrets of its own, which
    /// would be lost with it.
    KeepsSecrets(usize),
    /// The password is there, and the secrets with these names are not.
    LostSecrets(Vec<String>),
    /// The store could not be read, so nothing is known about this entry.
    Unreadable(AppError),
}

/// Checks every listed application against the credential store.
pub fn diagnose() -> AppResult<Vec<(String, Health)>> {
    Ok(records()?
        .into_iter()
        .map(|record| {
            let health = match read_secret(&record.name) {
                Ok(Some(password)) if crate::app::passphrase::is_from_the_old_generator(&password) => Health::Weak(
                    "made by the old memorizable generator, which had only 5,696 possible values".to_string(),
                ),
                Ok(Some(_)) => check_secrets(&record),
                Ok(None) if !record.history.is_empty() => Health::Recoverable(record.history.len()),
                // Also the ones of a replacement that was interrupted: nothing else lists them.
                Ok(None) if ids_that_go_with(&record).next().is_some() => {
                    Health::KeepsSecrets(ids_that_go_with(&record).count())
                }
                Ok(None) => Health::Missing,
                Err(error) => Health::Unreadable(error),
            };
            (record.name, health)
        })
        .collect())
}

/// Whether every secret that `record` lists besides its password is in the store.
fn check_secrets(record: &Record) -> Health {
    let mut lost = Vec::new();
    let fields = record.fields.iter().map(|field| (field.name.as_str(), &field.id));
    for (name, id) in fields.chain(record.totp.iter().map(|id| ("one-time codes", id))) {
        match crate::app::fields::read_value(id) {
            Ok(Some(_)) => {}
            Ok(None) => lost.push(name.to_string()),
            Err(error) => return Health::Unreadable(error),
        }
    }
    if lost.is_empty() {
        Health::Ok
    } else {
        Health::LostSecrets(lost)
    }
}

/// Removes from the index the applications whose password is confirmed to be absent, and
/// returns their names. Entries that merely could not be read are left untouched, and so are
/// those that still have previous passwords ([`Health::Recoverable`]) or other secrets
/// ([`Health::KeepsSecrets`]): removing the record would leave those in the store with
/// nothing listing them, and the previous passwords are also what can bring the entry back.
pub fn repair() -> AppResult<Vec<String>> {
    let missing: Vec<String> =
        diagnose()?.into_iter().filter(|(_, health)| matches!(health, Health::Missing)).map(|(name, _)| name).collect();
    if !missing.is_empty() {
        index::update(|index| {
            for name in &missing {
                index.remove(name);
            }
            Ok(())
        })?;
    }
    Ok(missing)
}

/// Removes every expired temporary password from the credential store and returns how many
/// were removed.
pub fn purge_expired() -> usize {
    let Ok(index) = index::load() else {
        return 0;
    };
    let now = now();
    let mut removed = 0;
    for record in index.records().iter().filter(|record| record.is_expired(now)) {
        match delete_from_keyring(&record.name) {
            Ok(()) => removed += 1,
            Err(error) => eprintln!(
                "Warning: could not remove the expired password '{}': {error}",
                crate::app::display::printable(&record.name)
            ),
        }
    }
    removed
}

/// Lists a password that is in the credential store but not in the index.
///
/// 1.x could store a password and fail to list it: names containing a comma or ending in
/// `_type` or `_otp_expiry`, entries lost to concurrent writes, and entries beyond the size
/// limit of its index. Those passwords are still in the store, and this brings them back.
///
/// # Errors
///
/// [`AppError::NotFound`] if nothing is stored under `name`; [`AppError::AlreadyExists`] if
/// it is already listed.
pub fn adopt(name: &str) -> AppResult<()> {
    index::update(|index| {
        if index.get(name).is_some() {
            return Err(AppError::AlreadyExists(name.to_string()));
        }
        if read_secret(name)?.is_none() {
            return Err(AppError::NotFound(name.to_string()));
        }
        // When it was made is not known, so no date is recorded.
        index.upsert(Record::new(name, Kind::Custom));
        Ok(())
    })
}

fn any_record(wanted: impl Fn(&Record) -> bool) -> bool {
    records().is_ok_and(|records| records.iter().any(wanted))
}

/// Whether the vault lists any application.
pub fn has_any_passwords() -> bool {
    any_record(|_| true)
}

/// Whether the vault lists any password generated by apppass.
#[cfg(test)]
pub fn has_auto_passwords() -> bool {
    any_record(|record| record.kind == Kind::Auto)
}

/// Whether the vault lists any password chosen by the user.
#[cfg(test)]
pub fn has_custom_passwords() -> bool {
    any_record(|record| record.kind == Kind::Custom)
}

/// The stored value of a setting, if there is one.
pub fn setting(key: &str) -> Option<String> {
    match stored_setting(key) {
        StoredSetting::Is(value) => Some(value),
        StoredSetting::Unset | StoredSetting::NotReadable => None,
    }
}

/// What the store holds for a setting.
#[derive(Debug, PartialEq, Eq)]
pub enum StoredSetting {
    /// Nothing: its default applies.
    Unset,
    Is(String),
    /// Something that cannot be read, or that cannot be trusted: the store did not answer,
    /// the vault is locked, or, in a vault with a master password, the value is not
    /// encrypted or does not decrypt, so it was not stored by its owner.
    ///
    /// For most settings this is as good as not set. Not for the ones that say how much is
    /// kept: the default could be less than what the user chose, and what is kept less is
    /// destroyed.
    NotReadable,
}

/// What the store holds for a setting. In a vault with a master password the settings are
/// encrypted with the rest.
pub fn stored_setting(key: &str) -> StoredSetting {
    let Ok(entry) = store::entry(META_SERVICE, key) else {
        return StoredSetting::NotReadable;
    };
    match entry.get_password() {
        Ok(stored) => match lock::opened(&lock::setting_context(key), &stored) {
            Ok(value) => StoredSetting::Is(value),
            Err(_) => StoredSetting::NotReadable,
        },
        Err(KeyringError::NoEntry) => StoredSetting::Unset,
        Err(_) => StoredSetting::NotReadable,
    }
}

/// Stores the value of a setting.
///
/// # Errors
///
/// [`AppError::Locked`] if the vault has a master password and is locked.
pub fn set_setting(key: &str, value: &str) -> AppResult<()> {
    // Another process may have given the vault a master password meanwhile.
    lock::resync()?;
    let stored = lock::sealed(&lock::setting_context(key), value)?;
    let entry = store::entry(META_SERVICE, key).map_err(AppError::Store)?;
    entry.set_password(&stored).map_err(AppError::Store)
}

/// Removes the stored value of a setting, so that its default applies again.
///
/// # Errors
///
/// [`AppError::Locked`] if the vault has a master password and is locked.
pub fn unset_setting(key: &str) -> AppResult<()> {
    lock::resync()?;
    if lock::is_locked()? {
        return Err(AppError::Locked);
    }
    match store::entry(META_SERVICE, key).map_err(AppError::Store)?.delete_credential() {
        Ok(()) | Err(KeyringError::NoEntry) => Ok(()),
        Err(error) => Err(AppError::Store(error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::details::MAX_NOTES_CHARS;
    use crate::app::teststore::memory;

    fn fresh_store() {
        memory::fresh();
    }

    fn names() -> Vec<String> {
        records().unwrap().into_iter().map(|record| record.name).collect()
    }

    /// Removes a password behind the vault's back, as a tool outside apppass would.
    fn delete_secret_directly(name: &str) {
        store::entry(SECRET_SERVICE, name).unwrap().delete_credential().unwrap();
    }

    /// Stores a password behind the vault's back: it is in the store but nothing lists it.
    fn store_secret_directly(name: &str, password: &str) {
        store::entry(SECRET_SERVICE, name).unwrap().set_password(password).unwrap();
    }

    // --- Basic operations ------------------------------------------------------------------

    #[test]
    fn a_saved_password_can_be_read_back_and_is_listed() {
        fresh_store();

        save_password("gmail", "s3cret", Kind::Custom).unwrap();

        assert_eq!(get_from_keyring("gmail").unwrap(), "s3cret");
        let listed = records().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!((listed[0].name.as_str(), listed[0].kind, listed[0].expires_at), ("gmail", Kind::Custom, None));
    }

    #[test]
    fn reading_a_name_that_was_never_stored_is_not_found() {
        fresh_store();

        assert!(matches!(get_from_keyring("nope"), Err(AppError::NotFound(ref name)) if name == "nope"));
    }

    #[test]
    fn saving_again_replaces_the_password_and_keeps_the_kind() {
        fresh_store();
        save_password("gmail", "first", Kind::Custom).unwrap();

        save_to_keyring("gmail", "second").unwrap();

        assert_eq!(get_from_keyring("gmail").unwrap(), "second");
        assert_eq!(record_of("gmail").unwrap().unwrap().kind, Kind::Custom);
    }

    #[test]
    fn deleting_removes_the_password_and_its_record() {
        fresh_store();
        save_password("gmail", "s3cret", Kind::Auto).unwrap();

        delete_from_keyring("gmail").unwrap();

        assert!(matches!(get_from_keyring("gmail"), Err(AppError::NotFound(_))));
        assert!(names().is_empty());
        assert!(memory::users_of(SECRET_SERVICE).is_empty());
    }

    #[test]
    fn deleting_a_name_that_was_never_stored_is_not_found() {
        fresh_store();

        assert!(matches!(delete_from_keyring("nope"), Err(AppError::NotFound(_))));
    }

    #[test]
    fn an_empty_password_is_never_stored() {
        fresh_store();

        assert!(matches!(save_password("gmail", "", Kind::Custom), Err(AppError::InvalidInput(_))));
        assert!(names().is_empty());
    }

    #[test]
    fn the_kinds_present_in_the_vault_are_reported() {
        fresh_store();
        assert!(!has_any_passwords() && !has_auto_passwords() && !has_custom_passwords());

        save_password("generated", "x", Kind::Auto).unwrap();
        assert!(has_any_passwords() && has_auto_passwords() && !has_custom_passwords());

        save_password("chosen", "y", Kind::Custom).unwrap();
        assert!(has_custom_passwords());
    }

    #[test]
    fn listing_returns_every_application_with_its_password() {
        fresh_store();
        save_to_keyring("gmail", "pw-1").unwrap();
        save_to_keyring("github", "pw-2").unwrap();

        let listed = list_applications().unwrap();

        let listed: Vec<(String, Option<String>)> =
            listed.into_iter().map(|(record, password)| (record.name, password)).collect();
        assert_eq!(
            listed,
            [("github".to_string(), Some("pw-2".to_string())), ("gmail".to_string(), Some("pw-1".to_string()))]
        );
    }

    #[test]
    fn settings_are_stored_apart_from_the_passwords() {
        fresh_store();

        set_setting(PASSWORD_LENGTH_SETTING, "40").unwrap();

        assert_eq!(setting(PASSWORD_LENGTH_SETTING).as_deref(), Some("40"));
        assert!(memory::users_of(SECRET_SERVICE).is_empty());
        assert!(names().is_empty(), "a setting is not an application");
    }

    // --- Creating and replacing check and write in one step ---------------------------------

    #[test]
    fn creating_fails_when_the_application_already_has_a_password() {
        fresh_store();
        create_password("gmail", "first", Kind::Auto).unwrap();

        let again = create_password("gmail", "second", Kind::Auto);

        assert!(matches!(again, Err(AppError::AlreadyExists(ref name)) if name == "gmail"), "got {again:?}");
        assert_eq!(get_from_keyring("gmail").unwrap(), "first");
    }

    #[test]
    fn replacing_requires_an_application_that_has_a_password() {
        fresh_store();
        save_temporary("expired", "x", 1).unwrap();

        assert!(matches!(replace_password("nope", "x", Kind::Custom), Err(AppError::NotFound(_))));
        assert!(matches!(replace_password("expired", "x", Kind::Custom), Err(AppError::NotFound(_))));
        assert!(names().iter().all(|name| name != "nope"));
    }

    #[test]
    fn replacing_changes_the_password_and_records_the_new_kind() {
        fresh_store();
        create_password("gmail", "generated", Kind::Auto).unwrap();

        replace_password("gmail", "chosen", Kind::Custom).unwrap();

        assert_eq!(get_from_keyring("gmail").unwrap(), "chosen");
        assert_eq!(record_of("gmail").unwrap().unwrap().kind, Kind::Custom);
    }

    // --- A password that cannot be stored leaves no trace in the index ----------------------

    /// The Windows credential store rejects secrets over 2560 bytes, measured in UTF-16.
    const WINDOWS_LIMIT: usize = 2560;

    #[test]
    fn creating_a_password_the_store_rejects_does_not_list_the_application() {
        fresh_store();
        memory::set_blob_limit(Some(WINDOWS_LIMIT));

        let result = create_password("gmail", &"x".repeat(2000), Kind::Custom);

        assert!(matches!(result, Err(AppError::Store(_))), "got {result:?}");
        assert!(names().is_empty(), "nothing may be listed for a password that was not stored");
        assert!(memory::users_of(SECRET_SERVICE).is_empty());
    }

    #[test]
    fn replacing_with_a_password_the_store_rejects_keeps_the_old_one_and_its_record() {
        fresh_store();
        create_password("gmail", "current", Kind::Custom).unwrap();
        memory::set_blob_limit(Some(WINDOWS_LIMIT));

        let result = replace_password("gmail", &"x".repeat(2000), Kind::Auto);

        assert!(matches!(result, Err(AppError::Store(_))), "got {result:?}");
        assert_eq!(get_from_keyring("gmail").unwrap(), "current");
        assert_eq!(record_of("gmail").unwrap().unwrap().kind, Kind::Custom);
    }

    #[test]
    fn hundreds_of_applications_fit_under_the_windows_size_limit() {
        fresh_store();
        memory::set_blob_limit(Some(WINDOWS_LIMIT));

        for n in 0..200 {
            create_password(&format!("service-account-{n:04}"), "s3cret", Kind::Auto).unwrap();
        }

        assert_eq!(names().len(), 200);
        assert!(diagnose().unwrap().iter().all(|(_, health)| matches!(health, Health::Ok)));
    }

    // --- Renaming ---------------------------------------------------------------------------

    #[test]
    fn renaming_moves_the_password_and_its_record_to_the_new_name() {
        fresh_store();
        save_password("old", "s3cret", Kind::Custom).unwrap();

        rename_and_replace("old", "new", "s3cret", Kind::Custom).unwrap();

        assert_eq!(names(), ["new"]);
        assert_eq!(get_from_keyring("new").unwrap(), "s3cret");
        assert_eq!(memory::users_of(SECRET_SERVICE), ["new"], "nothing is left under the old name");
    }

    #[test]
    fn renaming_never_takes_over_a_name_that_is_in_use() {
        fresh_store();
        save_password("a", "password-of-A", Kind::Custom).unwrap();
        save_password("b", "password-of-B", Kind::Custom).unwrap();
        store_secret_directly("unlisted", "left behind");

        assert!(matches!(rename_and_replace("a", "b", "x", Kind::Custom), Err(AppError::AlreadyExists(_))));
        assert!(matches!(rename_and_replace("a", "unlisted", "x", Kind::Custom), Err(AppError::Unlisted(_))));

        assert_eq!(get_from_keyring("a").unwrap(), "password-of-A");
        assert_eq!(get_from_keyring("b").unwrap(), "password-of-B");
        assert_eq!(get_from_keyring("unlisted").unwrap(), "left behind");
    }

    #[test]
    fn a_rename_to_an_invalid_name_or_of_a_missing_application_changes_nothing() {
        fresh_store();
        save_password("a", "password-of-A", Kind::Custom).unwrap();

        assert!(matches!(rename_and_replace("a", "a ", "x", Kind::Custom), Err(AppError::InvalidInput(_))));
        assert!(matches!(rename_and_replace("nope", "new", "x", Kind::Custom), Err(AppError::NotFound(_))));

        assert_eq!(names(), ["a"]);
        assert_eq!(get_from_keyring("a").unwrap(), "password-of-A");
    }

    #[test]
    fn a_rename_whose_password_the_store_rejects_keeps_the_original() {
        fresh_store();
        save_password("a", "password-of-A", Kind::Custom).unwrap();
        memory::set_blob_limit(Some(WINDOWS_LIMIT));

        let result = rename_and_replace("a", "b", &"x".repeat(2000), Kind::Custom);

        assert!(matches!(result, Err(AppError::Store(_))), "got {result:?}");
        assert_eq!(names(), ["a"]);
        assert_eq!(get_from_keyring("a").unwrap(), "password-of-A");
    }

    #[test]
    fn renaming_to_the_same_name_just_replaces_the_password() {
        fresh_store();
        save_password("a", "old", Kind::Auto).unwrap();

        rename_and_replace("a", "a", "new", Kind::Custom).unwrap();

        assert_eq!(get_from_keyring("a").unwrap(), "new");
        assert_eq!(record_of("a").unwrap().unwrap().kind, Kind::Custom);
    }

    // --- Passwords and bookkeeping live in different namespaces -----------------------------

    #[test]
    fn the_secret_namespace_holds_nothing_but_passwords() {
        fresh_store();

        save_password("gmail", "s3cret", Kind::Custom).unwrap();
        save_temporary("vpn", "temporary", now() + 60).unwrap();
        set_setting(PASSWORD_LENGTH_SETTING, "40").unwrap();

        assert_eq!(memory::users_of(SECRET_SERVICE), ["gmail", "vpn"]);
    }

    #[test]
    fn names_the_old_format_reserved_or_could_not_index_are_ordinary_applications() {
        fresh_store();
        let awkward = ["apppass_index", "password_length", "index", "content_type", "account_otp_expiry", "aws,prod"];

        for name in awkward {
            save_password(name, "s3cret", Kind::Auto).unwrap();
        }

        let mut expected: Vec<&str> = awkward.to_vec();
        expected.sort();
        assert_eq!(names(), expected);
        for name in awkward {
            assert_eq!(get_from_keyring(name).unwrap(), "s3cret", "{name}");
        }
    }

    #[test]
    fn an_application_named_like_the_old_index_cannot_hide_the_others() {
        fresh_store();
        save_password("a", "pw-a", Kind::Auto).unwrap();
        save_password("b", "pw-b", Kind::Auto).unwrap();

        save_password("apppass_index", "zzz", Kind::Custom).unwrap();
        delete_from_keyring("apppass_index").unwrap();

        assert_eq!(names(), ["a", "b"]);
        assert_eq!(get_from_keyring("a").unwrap(), "pw-a");
    }

    #[test]
    fn the_index_cannot_be_read_or_changed_as_if_it_were_an_application() {
        fresh_store();
        save_password("a", "pw-a", Kind::Auto).unwrap();

        assert!(matches!(get_from_keyring("index"), Err(AppError::NotFound(_))));
        assert!(matches!(delete_from_keyring("index"), Err(AppError::NotFound(_))));
        assert_eq!(names(), ["a"]);
    }

    #[test]
    fn an_invalid_name_is_rejected_and_nothing_is_stored() {
        fresh_store();

        for name in ["", " padded ", "line\nbreak", "esc\x1b[2K"] {
            let result = save_password(name, "s3cret", Kind::Auto);
            assert!(matches!(result, Err(AppError::InvalidInput(_))), "{name:?}: {result:?}");
        }
        assert!(memory::users_of(SECRET_SERVICE).is_empty());
        assert!(names().is_empty());
    }

    // --- Passwords that exist but are not listed --------------------------------------------

    #[test]
    fn a_password_that_is_not_listed_can_be_read_by_name_but_not_created_over() {
        fresh_store();
        store_secret_directly("orphan", "left behind");

        let created = create_password("orphan", "new", Kind::Auto);

        assert!(matches!(created, Err(AppError::Unlisted(ref name)) if name == "orphan"), "got {created:?}");
        assert_eq!(get_from_keyring("orphan").unwrap(), "left behind");
        assert!(names().is_empty());
    }

    #[test]
    fn adopting_lists_a_password_that_was_not_listed() {
        fresh_store();
        store_secret_directly("aws,prod", "left behind by 1.x");

        adopt("aws,prod").unwrap();

        assert_eq!(names(), ["aws,prod"]);
        assert_eq!(get_from_keyring("aws,prod").unwrap(), "left behind by 1.x");
    }

    #[test]
    fn only_an_existing_unlisted_password_can_be_adopted() {
        fresh_store();
        save_password("listed", "x", Kind::Auto).unwrap();

        assert!(matches!(adopt("nothing-here"), Err(AppError::NotFound(_))));
        assert!(matches!(adopt("listed"), Err(AppError::AlreadyExists(_))));
    }

    // --- Temporary passwords ----------------------------------------------------------------

    #[test]
    fn an_expired_temporary_password_does_not_block_creating_a_new_entry() {
        fresh_store();
        save_temporary("vpn", "temporary", 1).unwrap();

        create_password("vpn", "permanent", Kind::Auto).unwrap();

        assert_eq!(get_from_keyring("vpn").unwrap(), "permanent");
        assert_eq!(record_of("vpn").unwrap().unwrap().expires_at, None);
    }

    #[test]
    fn a_temporary_password_replaces_another_temporary_one_but_never_a_permanent_one() {
        fresh_store();
        create_temporary("vpn", "first", now() + 600).unwrap();
        save_password("gmail", "permanent", Kind::Custom).unwrap();

        create_temporary("vpn", "second", now() + 600).unwrap();
        let over_permanent = create_temporary("gmail", "temporary", now() + 600);

        assert_eq!(get_from_keyring("vpn").unwrap(), "second");
        assert!(matches!(over_permanent, Err(AppError::AlreadyExists(_))), "got {over_permanent:?}");
        assert_eq!(get_from_keyring("gmail").unwrap(), "permanent");
        assert_eq!(record_of("gmail").unwrap().unwrap().kind, Kind::Custom);
    }

    #[test]
    fn purging_removes_only_the_expired_temporary_passwords() {
        fresh_store();
        save_temporary("expired", "x", 1).unwrap();
        save_temporary("alive", "y", now() + 600).unwrap();
        save_password("permanent", "z", Kind::Auto).unwrap();

        assert_eq!(purge_expired(), 1);

        assert_eq!(names(), ["alive", "permanent"]);
    }

    #[test]
    fn saving_a_permanent_password_over_a_temporary_one_makes_it_permanent() {
        fresh_store();
        save_temporary("bank", "temporary", now() + 600).unwrap();

        save_to_keyring("bank", "chosen-by-the-user").unwrap();

        let record = record_of("bank").unwrap().unwrap();
        assert_eq!((record.kind, record.expires_at), (Kind::Auto, None));
    }

    // --- A store that cannot be read must never cost the user the index --------------------

    /// Stores `names` and then makes their passwords unreadable: a locked collection, or a
    /// keychain prompt answered with "Deny".
    fn store_whose_secrets_cannot_be_read(names: &[&str]) {
        for name in names {
            save_to_keyring(name, "secret").unwrap();
        }
        memory::deny_reads_of(SECRET_SERVICE, &[]);
    }

    #[test]
    fn listing_fails_without_changing_the_index_when_secrets_cannot_be_read() {
        fresh_store();
        store_whose_secrets_cannot_be_read(&["a", "b", "c"]);

        let listed = list_applications();

        assert!(matches!(listed, Err(AppError::Store(_))), "got {listed:?}");
        assert_eq!(names(), ["a", "b", "c"]);
    }

    #[test]
    fn listing_shows_an_entry_whose_secret_is_missing_instead_of_dropping_it() {
        fresh_store();
        save_to_keyring("ghost", "secret").unwrap();
        delete_secret_directly("ghost");

        let listed = list_applications().unwrap();

        assert_eq!(listed.len(), 1);
        assert_eq!((listed[0].0.name.as_str(), &listed[0].1), ("ghost", &None));
        assert_eq!(names(), ["ghost"]);
    }

    #[test]
    fn doctor_tells_missing_secrets_apart_from_unreadable_ones() {
        fresh_store();
        save_to_keyring("ghost", "secret").unwrap();
        delete_secret_directly("ghost");
        save_to_keyring("healthy", "secret").unwrap();
        save_to_keyring("locked", "secret").unwrap();
        memory::deny_reads_of(SECRET_SERVICE, &["healthy", "ghost"]);

        let report = diagnose().unwrap();

        assert_eq!(report.len(), 3);
        assert!(matches!(report[0], (ref name, Health::Missing) if name == "ghost"));
        assert!(matches!(report[1], (ref name, Health::Ok) if name == "healthy"));
        assert!(matches!(report[2], (ref name, Health::Unreadable(_)) if name == "locked"));
    }

    #[test]
    fn repair_removes_from_the_index_only_the_entries_confirmed_missing() {
        fresh_store();
        save_to_keyring("ghost", "secret").unwrap();
        delete_secret_directly("ghost");
        save_to_keyring("healthy", "secret").unwrap();
        save_to_keyring("locked", "secret").unwrap();
        memory::deny_reads_of(SECRET_SERVICE, &["healthy", "ghost"]);

        let removed = repair().unwrap();

        assert_eq!(removed, ["ghost"]);
        assert_eq!(names(), ["healthy", "locked"]);
    }

    #[test]
    fn repair_changes_nothing_when_no_secret_can_be_read() {
        fresh_store();
        store_whose_secrets_cannot_be_read(&["a", "b", "c"]);

        let removed = repair().unwrap();

        assert!(removed.is_empty());
        memory::allow_reads();
        assert_eq!(get_from_keyring("a").unwrap(), "secret");
        assert_eq!(names(), ["a", "b", "c"]);
    }

    #[test]
    fn doctor_flags_passwords_made_by_the_old_memorizable_generator_as_weak() {
        fresh_store();
        save_to_keyring("legacy", "Tiger-85-Cloud").unwrap();
        save_to_keyring("strong", "aB1nwWQyyu2rts7xc3vh90hGk0amlt").unwrap();

        let report = diagnose().unwrap();

        assert!(matches!(report[0], (ref name, Health::Weak(_)) if name == "legacy"), "{report:?}");
        assert!(matches!(report[1], (ref name, Health::Ok) if name == "strong"), "{report:?}");
    }

    #[test]
    fn repair_never_removes_a_weak_password() {
        fresh_store();
        save_to_keyring("legacy", "Tiger-85-Cloud").unwrap();

        assert!(repair().unwrap().is_empty());
        assert_eq!(get_from_keyring("legacy").unwrap(), "Tiger-85-Cloud");
    }

    // --- Details and dates ------------------------------------------------------------------

    fn details_of_gmail() -> Details {
        Details {
            username: "me@example.com".into(),
            url: "https://mail.example.com".into(),
            notes: "recovery codes in the safe".into(),
            tags: vec!["mail".into(), "personal".into()],
            rotate_every: None,
        }
    }

    /// Moves the dates of `name` back, as if it had been created `seconds` ago.
    fn age(name: &str, seconds: u64) {
        index::update(|index| {
            let mut record = index.get(name).cloned().unwrap();
            record.created_at = record.created_at.map(|at| at - seconds);
            record.changed_at = record.changed_at.map(|at| at - seconds);
            index.upsert(record);
            Ok(())
        })
        .unwrap();
    }

    fn stored(name: &str) -> Record {
        record_of(name).unwrap().unwrap()
    }

    #[test]
    fn a_new_password_records_when_it_was_created() {
        fresh_store();
        let before = now();

        create_password("gmail", "s3cret", Kind::Custom).unwrap();

        let record = stored("gmail");
        assert!(record.created_at.is_some_and(|at| at >= before), "{record:?}");
        assert_eq!(record.changed_at, record.created_at);
        assert!(record.details.is_empty());
    }

    #[test]
    fn a_password_can_be_created_together_with_its_details() {
        fresh_store();

        create_password_with_details("gmail", "s3cret", Kind::Custom, details_of_gmail()).unwrap();

        assert_eq!(stored("gmail").details, details_of_gmail());
        assert_eq!(get_from_keyring("gmail").unwrap(), "s3cret");
    }

    #[test]
    fn a_password_is_not_created_with_details_that_are_not_valid() {
        fresh_store();
        let hostile = Details { username: "\u{1b}[2J".into(), ..Details::default() };

        let outcome = create_password_with_details("gmail", "s3cret", Kind::Custom, hostile);

        assert!(matches!(outcome, Err(AppError::InvalidInput(_))), "{outcome:?}");
        assert!(names().is_empty() && memory::users_of(SECRET_SERVICE).is_empty());
    }

    #[test]
    fn replacing_a_password_keeps_the_details_and_the_creation_date() {
        fresh_store();
        create_password_with_details("gmail", "first", Kind::Custom, details_of_gmail()).unwrap();
        age("gmail", 1000);
        let created = stored("gmail").created_at;

        replace_password("gmail", "second", Kind::Auto).unwrap();

        let record = stored("gmail");
        assert_eq!(record.details, details_of_gmail());
        assert_eq!(record.created_at, created);
        assert!(record.changed_at > created, "the password was set now: {record:?}");
        assert_eq!(record.kind, Kind::Auto);
    }

    #[test]
    fn saving_over_an_entry_keeps_its_details_and_its_creation_date() {
        fresh_store();
        create_password_with_details("gmail", "first", Kind::Custom, details_of_gmail()).unwrap();
        age("gmail", 1000);
        let created = stored("gmail").created_at;

        save_password("gmail", "second", Kind::Custom).unwrap();

        let record = stored("gmail");
        assert_eq!((record.details, record.created_at), (details_of_gmail(), created));
        assert!(record.changed_at > created);
    }

    #[test]
    fn renaming_keeps_the_details_and_the_creation_date() {
        fresh_store();
        create_password_with_details("gmail", "first", Kind::Custom, details_of_gmail()).unwrap();
        age("gmail", 1000);
        let created = stored("gmail").created_at;

        rename_and_replace("gmail", "google", "second", Kind::Custom).unwrap();

        let record = stored("google");
        assert_eq!((record.details, record.created_at), (details_of_gmail(), created));
        assert!(record_of("gmail").unwrap().is_none());
    }

    #[test]
    fn the_details_can_be_changed_without_touching_the_password() {
        fresh_store();
        create_password_with_details("gmail", "s3cret", Kind::Auto, details_of_gmail()).unwrap();
        age("gmail", 1000);
        let before = stored("gmail");

        let after = change_details(
            "gmail",
            DetailsChange { url: Some(String::new()), tags: Some(vec!["work".into()]), ..DetailsChange::default() },
        )
        .unwrap();

        assert_eq!(after, stored("gmail"));
        assert_eq!(after.details.username, "me@example.com", "not named by the change");
        assert_eq!(after.details.url, "", "cleared");
        assert_eq!(after.details.tags, ["work"]);
        assert_eq!((after.kind, after.changed_at), (Kind::Auto, before.changed_at), "the password is the same");
        assert_eq!(get_from_keyring("gmail").unwrap(), "s3cret");
    }

    #[test]
    fn details_that_are_not_valid_are_rejected_and_nothing_changes() {
        fresh_store();
        create_password_with_details("gmail", "s3cret", Kind::Auto, details_of_gmail()).unwrap();

        let outcome = change_details(
            "gmail",
            DetailsChange { notes: Some("x".repeat(MAX_NOTES_CHARS + 1)), ..DetailsChange::default() },
        );

        assert!(matches!(outcome, Err(AppError::InvalidInput(_))), "{outcome:?}");
        assert_eq!(stored("gmail").details, details_of_gmail());
    }

    #[test]
    fn the_details_of_an_entry_that_does_not_exist_cannot_be_changed() {
        fresh_store();
        save_temporary("expired", "x", now() - 1).unwrap();
        store_secret_directly("unlisted", "x");
        let change = || DetailsChange { username: Some("me".into()), ..DetailsChange::default() };

        assert!(matches!(change_details("nope", change()), Err(AppError::NotFound(_))));
        assert!(matches!(change_details("expired", change()), Err(AppError::NotFound(_))));
        assert!(matches!(change_details("unlisted", change()), Err(AppError::Unlisted(_))));
    }

    #[test]
    fn what_is_recorded_about_an_entry_can_be_read() {
        fresh_store();
        create_password_with_details("gmail", "s3cret", Kind::Auto, details_of_gmail()).unwrap();
        save_temporary("expired", "x", now() - 1).unwrap();

        assert_eq!(record_for("gmail").unwrap().details, details_of_gmail());
        assert!(matches!(record_for("nope"), Err(AppError::NotFound(_))));
        assert!(matches!(record_for("expired"), Err(AppError::NotFound(_))));
    }

    #[test]
    fn a_password_adopted_from_the_store_has_no_dates() {
        fresh_store();
        store_secret_directly("old", "x");

        adopt("old").unwrap();

        assert_eq!(stored("old"), Record::new("old", Kind::Custom), "when it was made is not known");
    }

    // --- Previous passwords -------------------------------------------------------------------

    use crate::app::HISTORY_SERVICE;

    /// Creates `name` and replaces its password once for every other value given.
    fn entry_with_passwords(name: &str, passwords: &[&str]) {
        create_password(name, passwords[0], Kind::Custom).unwrap();
        for password in &passwords[1..] {
            replace_password(name, password, Kind::Custom).unwrap();
        }
    }

    #[test]
    fn replacing_a_password_keeps_the_previous_one() {
        fresh_store();
        create_password("gmail", "first", Kind::Custom).unwrap();
        let before = now();

        replace_password("gmail", "second", Kind::Auto).unwrap();

        let versions = history_of("gmail").unwrap();
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].kind, Kind::Custom, "the kind the replaced password had");
        assert!(versions[0].replaced_at >= before);
        assert_eq!(previous_password("gmail", 1).unwrap(), "first");
        assert_eq!(get_from_keyring("gmail").unwrap(), "second");
    }

    #[test]
    fn previous_passwords_are_numbered_from_the_most_recent() {
        fresh_store();
        entry_with_passwords("gmail", &["first", "second", "third"]);

        assert_eq!(previous_password("gmail", 1).unwrap(), "second");
        assert_eq!(previous_password("gmail", 2).unwrap(), "first");
    }

    #[test]
    fn only_the_most_recent_previous_passwords_are_kept() {
        fresh_store();
        let passwords: Vec<String> = (0..HISTORY_LIMIT + 4).map(|n| format!("password-{n}")).collect();
        entry_with_passwords("gmail", &passwords.iter().map(String::as_str).collect::<Vec<_>>());

        assert_eq!(history_of("gmail").unwrap().len(), HISTORY_LIMIT);
        assert_eq!(previous_password("gmail", 1).unwrap(), format!("password-{}", HISTORY_LIMIT + 2));
        assert_eq!(previous_password("gmail", HISTORY_LIMIT).unwrap(), "password-3", "the oldest one kept");
        assert_eq!(memory::users_of(HISTORY_SERVICE).len(), HISTORY_LIMIT, "the dropped ones left the store");
    }

    #[test]
    fn setting_the_same_password_again_adds_no_version() {
        fresh_store();
        entry_with_passwords("gmail", &["same", "same"]);

        assert!(history_of("gmail").unwrap().is_empty());
        assert!(memory::users_of(HISTORY_SERVICE).is_empty());
    }

    #[test]
    fn saving_over_an_entry_keeps_the_previous_password_too() {
        fresh_store();
        create_password("gmail", "first", Kind::Custom).unwrap();

        save_password("gmail", "second", Kind::Custom).unwrap();

        assert_eq!(previous_password("gmail", 1).unwrap(), "first");
    }

    #[test]
    fn renaming_changes_the_name_and_nothing_else() {
        fresh_store();
        entry_with_passwords("gmail", &["first", "second"]);
        change_details(
            "gmail",
            DetailsChange { username: Some("me".to_string()), rotate_every: Some(Some(90)), ..Default::default() },
        )
        .unwrap();
        crate::app::fields::set("gmail", "pin", "1234").unwrap();
        crate::app::totp::set("gmail", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
        let before = record_for("gmail").unwrap();

        rename("gmail", "google").unwrap();

        let after = record_for("google").unwrap();
        assert_eq!(names(), ["google"]);
        assert_eq!(get_from_keyring("google").unwrap(), "second");
        assert_eq!(previous_password("google", 1).unwrap(), "first");
        assert_eq!(crate::app::fields::get("google", "pin").unwrap(), "1234");
        assert!(crate::app::totp::code_of("google").is_ok());
        assert_eq!(Record { name: "gmail".to_string(), updated_at: before.updated_at, ..after }, before);
        assert_eq!(memory::users_of(SECRET_SERVICE), ["google"], "nothing is left under the old name");
    }

    #[test]
    fn a_rename_never_takes_over_another_application() {
        fresh_store();
        save_password("a", "password-of-A", Kind::Custom).unwrap();
        save_password("b", "password-of-B", Kind::Custom).unwrap();
        store::entry(SECRET_SERVICE, "unlisted").unwrap().set_password("u").unwrap();

        assert!(matches!(rename("a", "b"), Err(AppError::AlreadyExists(_))));
        assert!(matches!(rename("a", "unlisted"), Err(AppError::Unlisted(_))));
        assert!(matches!(rename("a", "a "), Err(AppError::InvalidInput(_))));
        assert!(matches!(rename("nope", "new"), Err(AppError::NotFound(_))));

        assert_eq!(get_from_keyring("a").unwrap(), "password-of-A");
        assert_eq!(get_from_keyring("b").unwrap(), "password-of-B");
    }

    #[test]
    fn a_temporary_password_keeps_its_deadline_when_it_is_renamed() {
        fresh_store();
        let until = now() + 60;
        create_temporary("vpn", "s3cret", until).unwrap();

        rename("vpn", "office vpn").unwrap();

        let record = record_for("office vpn").unwrap();
        assert_eq!((record.kind, record.expires_at), (Kind::Temporary, Some(until)));
    }

    /// The Windows credential store takes `gmail` and `Gmail` for the same entry. Writing the
    /// new one and removing the old one would remove the password.
    #[test]
    fn a_name_can_change_only_its_capital_letters_where_the_store_does_not_see_them() {
        for protected in [false, true] {
            fresh_store();
            memory::ignore_case();
            save_password("gmail", "s3cret", Kind::Custom).unwrap();
            if protected {
                lock::protect("correct horse battery staple").unwrap();
            }

            rename("gmail", "Gmail").unwrap();
            assert_eq!(names(), ["Gmail"]);
            assert_eq!(get_from_keyring("Gmail").unwrap(), "s3cret");

            rename_and_replace("Gmail", "GMAIL", "another", Kind::Custom).unwrap();
            assert_eq!(names(), ["GMAIL"]);
            assert_eq!(get_from_keyring("GMAIL").unwrap(), "another");
            assert_eq!(previous_password("GMAIL", 1).unwrap(), "s3cret");
        }
    }

    #[test]
    fn a_rename_that_the_store_does_not_let_finish_keeps_the_original() {
        fresh_store();
        save_password("gmail", "s3cret", Kind::Custom).unwrap();
        memory::deny_deleting(SECRET_SERVICE, "gmail");

        assert!(matches!(rename("gmail", "google"), Err(AppError::Store(_))));
        memory::allow_deletes();

        assert_eq!(names(), ["gmail"]);
        assert_eq!(get_from_keyring("gmail").unwrap(), "s3cret");
        assert_eq!(memory::users_of(SECRET_SERVICE), ["gmail"], "the copy is not left behind, listed by nothing");
        rename("gmail", "google").unwrap();
    }

    #[test]
    fn previous_passwords_follow_a_rename() {
        fresh_store();
        entry_with_passwords("gmail", &["first", "second"]);

        rename_and_replace("gmail", "google", "third", Kind::Custom).unwrap();

        assert_eq!(previous_password("google", 1).unwrap(), "second");
        assert_eq!(previous_password("google", 2).unwrap(), "first");
        assert!(matches!(history_of("gmail"), Err(AppError::NotFound(_))));
    }

    #[test]
    fn previous_passwords_live_apart_from_the_passwords_in_use() {
        fresh_store();
        entry_with_passwords("gmail", &["first", "second"]);

        assert_eq!(memory::users_of(SECRET_SERVICE), ["gmail"]);
        let kept = memory::users_of(HISTORY_SERVICE);
        assert_eq!(kept.len(), 1);
        assert!(!kept[0].contains("gmail"), "the key is not made from the name: {kept:?}");
    }

    #[test]
    fn deleting_an_entry_deletes_its_previous_passwords() {
        fresh_store();
        entry_with_passwords("gmail", &["first", "second", "third"]);

        delete_from_keyring("gmail").unwrap();

        assert!(memory::users_of(HISTORY_SERVICE).is_empty());
    }

    #[test]
    fn a_temporary_password_keeps_no_history() {
        fresh_store();
        create_temporary("vpn", "first", now() + 60).unwrap();

        create_temporary("vpn", "second", now() + 60).unwrap();

        assert!(history_of("vpn").unwrap().is_empty());
        assert!(memory::users_of(HISTORY_SERVICE).is_empty());
    }

    #[test]
    fn asking_for_a_version_that_does_not_exist_is_refused() {
        fresh_store();
        entry_with_passwords("gmail", &["first", "second"]);

        assert!(matches!(previous_password("gmail", 2), Err(AppError::InvalidInput(_))));
        assert!(matches!(previous_password("gmail", 0), Err(AppError::InvalidInput(_))));
        assert!(matches!(previous_password("nope", 1), Err(AppError::NotFound(_))));
    }

    #[test]
    fn rolling_back_makes_a_previous_password_the_current_one() {
        fresh_store();
        create_password("gmail", "first", Kind::Auto).unwrap();
        replace_password("gmail", "second", Kind::Custom).unwrap();
        replace_password("gmail", "third", Kind::Custom).unwrap();

        roll_back("gmail", 2).unwrap();

        assert_eq!(get_from_keyring("gmail").unwrap(), "first");
        assert_eq!(stored("gmail").kind, Kind::Auto, "it is again the kind of password it was");
        assert_eq!(previous_password("gmail", 1).unwrap(), "third", "what it replaced can be rolled back to");
        assert_eq!(previous_password("gmail", 2).unwrap(), "second");
        assert_eq!(history_of("gmail").unwrap().len(), 2, "the version in use is not also a previous one");
    }

    #[test]
    fn a_replacement_the_store_rejects_leaves_no_previous_version_behind() {
        fresh_store();
        create_password("gmail", "current", Kind::Custom).unwrap();
        memory::set_blob_limit(Some(WINDOWS_LIMIT));

        let result = replace_password("gmail", &"x".repeat(2000), Kind::Auto);

        assert!(matches!(result, Err(AppError::Store(_))), "got {result:?}");
        assert!(history_of("gmail").unwrap().is_empty());
        assert!(memory::users_of(HISTORY_SERVICE).is_empty(), "no copy of the password is left unreferenced");
    }

    #[test]
    fn a_previous_password_missing_from_the_store_is_reported_as_such() {
        fresh_store();
        entry_with_passwords("gmail", &["first", "second"]);
        let key = memory::users_of(HISTORY_SERVICE).remove(0);
        store::entry(HISTORY_SERVICE, &key).unwrap().delete_credential().unwrap();

        assert!(matches!(previous_password("gmail", 1), Err(AppError::Inconsistent(_))));
    }

    // --- A previous password is never left in the store with nothing listing it -------------
    //
    // The store cannot be enumerated: a copy that nothing lists could never be found or
    // removed again. Whatever fails, a previous password stays listed until it is really gone.

    /// How many previous passwords the store holds, and how many `name` lists.
    fn kept_and_listed(name: &str) -> (usize, usize) {
        (memory::users_of(HISTORY_SERVICE).len(), history_of(name).unwrap().len())
    }

    #[test]
    fn an_entry_whose_previous_passwords_cannot_be_removed_is_not_forgotten() {
        fresh_store();
        entry_with_passwords("gmail", &["first", "second"]);
        memory::deny_deletes_of(HISTORY_SERVICE);

        let outcome = delete_from_keyring("gmail");

        assert!(matches!(outcome, Err(AppError::Store(_))), "got {outcome:?}");
        assert_eq!(names(), ["gmail"], "it stays listed, so that deleting can be tried again");
        assert_eq!(kept_and_listed("gmail"), (1, 1));

        memory::allow_deletes();
        delete_from_keyring("gmail").unwrap();
        assert!(memory::users_of(HISTORY_SERVICE).is_empty());
    }

    #[test]
    fn a_version_that_cannot_be_dropped_from_a_full_history_stays_listed() {
        fresh_store();
        let passwords: Vec<String> = (0..=HISTORY_LIMIT).map(|n| format!("password-{n}")).collect();
        entry_with_passwords("gmail", &passwords.iter().map(String::as_str).collect::<Vec<_>>());
        let current = get_from_keyring("gmail").unwrap();
        memory::deny_deletes_of(HISTORY_SERVICE);

        replace_password("gmail", "one-more", Kind::Custom).unwrap();

        // The update itself goes through. The oldest version could not be removed from the
        // store, so it is still listed instead of being forgotten there.
        assert_eq!(get_from_keyring("gmail").unwrap(), "one-more");
        assert_eq!(previous_password("gmail", 1).unwrap(), current);
        assert_eq!(kept_and_listed("gmail"), (HISTORY_LIMIT + 1, HISTORY_LIMIT + 1));

        memory::allow_deletes();
        replace_password("gmail", "and-another", Kind::Custom).unwrap();
        assert_eq!(kept_and_listed("gmail"), (HISTORY_LIMIT, HISTORY_LIMIT), "the next update catches up");
    }

    #[test]
    fn a_copy_that_cannot_be_removed_after_a_failed_update_stays_listed() {
        // The new password is refused and, on top of that, the copy just made of the current
        // one cannot be removed. It must end up listed, not stranded.
        fresh_store();
        create_password("gmail", "current", Kind::Custom).unwrap();
        memory::set_blob_limit(Some(WINDOWS_LIMIT));
        memory::deny_deletes_of(HISTORY_SERVICE);

        let outcome = replace_password("gmail", &"x".repeat(2000), Kind::Auto);

        assert!(matches!(outcome, Err(AppError::Store(_))), "got {outcome:?}");
        memory::set_blob_limit(None);
        assert_eq!(get_from_keyring("gmail").unwrap(), "current");
        assert_eq!(kept_and_listed("gmail"), (1, 1));
        assert_eq!(previous_password("gmail", 1).unwrap(), "current");
    }

    #[test]
    fn rolling_back_keeps_listing_a_version_that_it_could_not_remove() {
        fresh_store();
        entry_with_passwords("gmail", &["first", "second"]);
        memory::deny_deletes_of(HISTORY_SERVICE);

        let outcome = roll_back("gmail", 1);

        assert!(matches!(outcome, Err(AppError::Store(_))), "got {outcome:?}");
        let (kept, listed) = kept_and_listed("gmail");
        assert_eq!(kept, listed, "everything in the store is listed");
    }

    #[test]
    fn repair_leaves_an_entry_that_its_previous_passwords_can_bring_back() {
        fresh_store();
        entry_with_passwords("gmail", &["first", "second"]);
        save_to_keyring("ghost", "x").unwrap();
        delete_secret_directly("ghost");
        delete_secret_directly("gmail");

        let report = diagnose().unwrap();
        assert!(matches!(report[0], (ref name, Health::Missing) if name == "ghost"), "{report:?}");
        assert!(matches!(report[1], (ref name, Health::Recoverable(1)) if name == "gmail"), "{report:?}");

        assert_eq!(repair().unwrap(), ["ghost"], "only the one that nothing can bring back");
        assert_eq!(names(), ["gmail"]);
        assert_eq!(kept_and_listed("gmail"), (1, 1), "its previous password is still reachable");

        roll_back("gmail", 1).unwrap();
        assert_eq!(get_from_keyring("gmail").unwrap(), "first");
        assert!(memory::users_of(HISTORY_SERVICE).is_empty());
    }

    // --- The trash: a deleted entry can be restored -------------------------------------------

    use crate::app::TRASH_SERVICE;

    fn trashed_names() -> Vec<String> {
        trash().unwrap().into_iter().map(|deleted| deleted.record.name).collect()
    }

    /// Moves the deletion date of everything in the trash back by `seconds`.
    fn age_the_trash(seconds: u64) {
        index::update(|index| {
            let ids: Vec<String> = index.trash().iter().map(|deleted| deleted.id.clone()).collect();
            for id in ids {
                let mut deleted = index.trash_take(&id).unwrap();
                deleted.deleted_at -= seconds;
                index.trash_add(deleted);
            }
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn a_deleted_entry_goes_to_the_trash_with_everything_recorded_about_it() {
        fresh_store();
        create_password_with_details("gmail", "s3cret", Kind::Custom, details_of_gmail()).unwrap();
        let before = now();

        assert_eq!(move_to_trash("gmail").unwrap(), Disposal::Trashed);

        assert!(names().is_empty());
        assert!(matches!(get_from_keyring("gmail"), Err(AppError::NotFound(_))));
        assert!(memory::users_of(SECRET_SERVICE).is_empty(), "the name is free for a new entry");
        let trash = trash().unwrap();
        assert_eq!(trash.len(), 1);
        assert_eq!((trash[0].record.name.as_str(), &trash[0].record.details), ("gmail", &details_of_gmail()));
        assert!(trash[0].deleted_at >= before);
        assert_eq!(memory::users_of(TRASH_SERVICE), [trash[0].id.clone()], "under a key that is not its name");
    }

    #[test]
    fn a_trashed_entry_is_restored_as_it_was() {
        fresh_store();
        create_password_with_details("gmail", "first", Kind::Custom, details_of_gmail()).unwrap();
        replace_password("gmail", "second", Kind::Auto).unwrap();
        let before = stored("gmail");
        move_to_trash("gmail").unwrap();

        restore("gmail").unwrap();

        assert_eq!(get_from_keyring("gmail").unwrap(), "second");
        assert_eq!(stored("gmail"), before, "details, dates, kind and history are back");
        assert_eq!(previous_password("gmail", 1).unwrap(), "first");
        assert!(trash().unwrap().is_empty());
        assert!(memory::users_of(TRASH_SERVICE).is_empty());
    }

    #[test]
    fn the_name_of_a_trashed_entry_can_be_used_again_and_then_blocks_its_restoration() {
        fresh_store();
        create_password("gmail", "old", Kind::Custom).unwrap();
        move_to_trash("gmail").unwrap();
        create_password("gmail", "new", Kind::Custom).unwrap();

        let outcome = restore("gmail");

        assert!(matches!(outcome, Err(AppError::AlreadyExists(_))), "got {outcome:?}");
        assert_eq!(get_from_keyring("gmail").unwrap(), "new");
        assert_eq!(trashed_names(), ["gmail"], "it is still in the trash");
    }

    #[test]
    fn of_several_deleted_entries_with_one_name_the_last_deleted_is_restored() {
        fresh_store();
        for password in ["one", "two"] {
            create_password("gmail", password, Kind::Custom).unwrap();
            move_to_trash("gmail").unwrap();
        }

        restore("gmail").unwrap();

        assert_eq!(get_from_keyring("gmail").unwrap(), "two");
        assert_eq!(trashed_names(), ["gmail"], "the older one is still there");
    }

    #[test]
    fn the_trash_lists_the_most_recently_deleted_first() {
        fresh_store();
        for name in ["first-deleted", "last-deleted"] {
            create_password(name, "x", Kind::Custom).unwrap();
            move_to_trash(name).unwrap();
        }

        assert_eq!(trashed_names(), ["last-deleted", "first-deleted"]);
    }

    #[test]
    fn a_temporary_password_is_destroyed_instead_of_trashed() {
        fresh_store();
        create_temporary("vpn", "x", now() + 60).unwrap();

        assert_eq!(move_to_trash("vpn").unwrap(), Disposal::Destroyed);

        assert!(trash().unwrap().is_empty());
        assert!(memory::users_of(SECRET_SERVICE).is_empty() && memory::users_of(TRASH_SERVICE).is_empty());
    }

    #[test]
    fn trashing_or_restoring_something_that_is_not_there_is_not_found() {
        fresh_store();
        save_temporary("expired", "x", now() - 1).unwrap();

        assert!(matches!(move_to_trash("nope"), Err(AppError::NotFound(_))));
        assert!(matches!(move_to_trash("expired"), Err(AppError::NotFound(_))));
        assert!(matches!(restore("nope"), Err(AppError::NotInTrash(_))));
    }

    #[test]
    fn emptying_the_trash_destroys_the_passwords_and_their_previous_versions() {
        fresh_store();
        entry_with_passwords("gmail", &["first", "second"]);
        create_password("other", "x", Kind::Custom).unwrap();
        move_to_trash("gmail").unwrap();
        move_to_trash("other").unwrap();

        assert_eq!(empty_trash().unwrap(), 2);

        assert!(trash().unwrap().is_empty());
        assert!(memory::users_of(TRASH_SERVICE).is_empty());
        assert!(memory::users_of(HISTORY_SERVICE).is_empty());
    }

    #[test]
    fn what_has_been_in_the_trash_longer_than_the_retention_is_destroyed() {
        fresh_store();
        create_password("old", "x", Kind::Custom).unwrap();
        move_to_trash("old").unwrap();
        age_the_trash(TRASH_RETENTION_SECONDS);
        create_password("recent", "x", Kind::Custom).unwrap();
        move_to_trash("recent").unwrap();
        age_the_trash(1);

        assert_eq!(purge_old_trash(), 1);

        assert_eq!(trashed_names(), ["recent"]);
        assert_eq!(memory::users_of(TRASH_SERVICE).len(), 1);
    }

    #[test]
    fn a_trashed_password_that_cannot_be_destroyed_stays_in_the_trash() {
        fresh_store();
        create_password("gmail", "x", Kind::Custom).unwrap();
        move_to_trash("gmail").unwrap();
        memory::deny_deletes_of(TRASH_SERVICE);

        let outcome = empty_trash();

        assert!(matches!(outcome, Err(AppError::Store(_))), "got {outcome:?}");
        assert_eq!(trashed_names(), ["gmail"], "still listed, so that it can be tried again");
        memory::allow_deletes();
        assert_eq!(empty_trash().unwrap(), 1);
        assert!(memory::users_of(TRASH_SERVICE).is_empty());
    }

    #[test]
    fn an_entry_whose_password_cannot_be_copied_to_the_trash_stays_where_it_was() {
        fresh_store();
        create_password("gmail", "current", Kind::Custom).unwrap();
        memory::deny_reads_of(SECRET_SERVICE, &[]);

        let outcome = move_to_trash("gmail");

        memory::allow_reads();
        assert!(matches!(outcome, Err(AppError::Store(_))), "got {outcome:?}");
        assert_eq!(get_from_keyring("gmail").unwrap(), "current");
        assert!(trash().unwrap().is_empty() && memory::users_of(TRASH_SERVICE).is_empty());
    }

    #[test]
    fn an_entry_that_cannot_be_removed_after_being_copied_to_the_trash_is_not_lost_or_stranded() {
        // The copy is in the trash and then the original cannot be removed: the entry stays
        // in use, and whatever is in the trash namespace is listed there.
        fresh_store();
        create_password("gmail", "current", Kind::Custom).unwrap();
        memory::deny_deletes_of(SECRET_SERVICE);

        let outcome = move_to_trash("gmail");

        assert!(matches!(outcome, Err(AppError::Store(_))), "got {outcome:?}");
        memory::allow_deletes();
        assert_eq!(get_from_keyring("gmail").unwrap(), "current");
        assert_eq!(names(), ["gmail"]);
        assert_eq!(memory::users_of(TRASH_SERVICE).len(), trash().unwrap().len(), "nothing unlisted in the trash");
    }

    #[test]
    fn a_restored_entry_whose_trash_copy_cannot_be_removed_is_in_use_and_the_copy_stays_listed() {
        fresh_store();
        create_password("gmail", "current", Kind::Custom).unwrap();
        move_to_trash("gmail").unwrap();
        memory::deny_deletes_of(TRASH_SERVICE);

        restore("gmail").unwrap();

        assert_eq!(get_from_keyring("gmail").unwrap(), "current");
        assert_eq!(memory::users_of(TRASH_SERVICE).len(), trash().unwrap().len(), "nothing unlisted in the trash");
        memory::allow_deletes();
        assert_eq!(empty_trash().unwrap(), 1, "the leftover copy can be destroyed later");
        assert_eq!(get_from_keyring("gmail").unwrap(), "current", "without touching the restored entry");
    }

    #[test]
    fn deleting_permanently_skips_the_trash() {
        fresh_store();
        create_password("gmail", "x", Kind::Custom).unwrap();

        delete_from_keyring("gmail").unwrap();

        assert!(trash().unwrap().is_empty());
        assert!(memory::users_of(SECRET_SERVICE).is_empty() && memory::users_of(TRASH_SERVICE).is_empty());
    }
}
