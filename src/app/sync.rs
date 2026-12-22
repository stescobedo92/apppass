//! The same passwords on several computers: `apppass sync FILE`.
//!
//! There is no server. The computers share a file, encrypted with a passphrase, through
//! whatever the user already has for that: a folder that a cloud service keeps the same
//! everywhere, a network drive, a USB stick. Each `sync` brings the vault and the file to the
//! same state.
//!
//! # What changed, and where
//!
//! Comparing the vault with the file says where they differ and not who is right: an entry
//! that is only in the file may be new there or deleted here. So the vault remembers how each
//! entry was the last time they were the same (its [`Mark`]), and what is different from that
//! is what changed. Deleting does not depend on the clocks of the computers, nor needs the
//! names of what was deleted to be kept for ever.
//!
//! * Changed on one side: the other side gets it.
//! * Deleted on one side and not changed on the other: it goes to the trash here, and out of
//!   the file.
//! * Deleted on one side and changed on the other: it stays. Losing a password is worse than
//!   having one too many.
//! * Changed on both sides: the most recent one stays. The password of the other goes to the
//!   history of the entry, and its secrets and notes, if they are others, are kept as secrets
//!   of the entry with a name that says where they come from.
//!
//! # A file that does not come from the last one
//!
//! A cloud service can bring an old version back, and two computers can write the file at the
//! same time, and then only one of the two versions stays. Each version has a name and has
//! those of the versions that it comes from. If the last one seen here is not among them,
//! what is not in the file was not necessarily deleted: nothing is deleted because of it.
//! An entry that is older in it than it was the last time is not taken for a change either,
//! nor one that was deleted for a new one. Only then are the dates looked at for that, since
//! the clocks of two computers need not agree.
//!
//! # What is not in the file
//!
//! Temporary passwords, the trash, the previous passwords and the settings stay in each
//! computer.

use crate::app::base64;
use crate::app::details::DetailsChange;
use crate::app::display::printable;
use crate::app::envelope::{self, Contents};
use crate::app::error::{AppError, AppResult};
use crate::app::index::{self, Kind, Mark, Record, Shared};
use crate::app::keyring::NewEntry;
use crate::app::{fields, keyring, names, seal, totp, transfer};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::{Zeroize, Zeroizing};

const FORMAT: u32 = 1;
/// How many times it starts again if the file changes while it is being used.
const ATTEMPTS: usize = 3;
/// How many files a vault remembers. One that is not used any more makes room for others.
const MOST_FILES: usize = 4;
/// How many of the versions that it comes from the file remembers. A computer that has missed
/// more than these deletes nothing the next time.
const MOST_REVISIONS: usize = 300;
/// How many deleted entries a vault remembers of each file.
const MOST_GONE: usize = 200;

/// An entry with all of its secrets, as it is in the file. What this version does not know is
/// refused and not ignored: it would be lost for everyone the next time the file is written.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    name: String,
    generated: bool,
    password: String,
    details: DetailsInFile,
    created_at: Option<u64>,
    changed_at: Option<u64>,
    /// When anything of it was last changed.
    updated_at: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    secrets: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    totp: Option<String>,
}

/// The details of an entry, always written whole.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DetailsInFile {
    username: String,
    url: String,
    notes: String,
    tags: Vec<String>,
    rotate_every: Option<u32>,
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.password.zeroize();
        self.secrets.values_mut().for_each(Zeroize::zeroize);
        self.totp.iter_mut().for_each(Zeroize::zeroize);
    }
}

/// What the file holds.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    format: u32,
    /// Names the file, wherever it is.
    id: String,
    /// The name of this version, at the end, and before it those of the ones it comes from.
    revisions: Vec<String>,
    entries: Vec<Entry>,
}

type Entries = BTreeMap<String, Entry>;

/// What happened to an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// It is new here, or changed: it came from the file.
    Received,
    /// It is new in the file, or changed: it went from here.
    Sent,
    /// It had been deleted on another computer: it is in the trash here.
    Trashed,
    /// It had been deleted here: it is no longer in the file.
    Removed,
    /// It had changed on both sides, and the one in the file is more recent.
    ConflictReceived,
    /// It had changed on both sides, and the one here is more recent.
    ConflictSent,
}

impl Outcome {
    /// What happened in a word, to go before the name of the entry, and what there is to
    /// explain about it, to go after.
    pub fn describe(self) -> (&'static str, &'static str) {
        match self {
            Outcome::Received => ("received", ""),
            Outcome::Sent => ("sent", ""),
            Outcome::Trashed => ("to trash", "  (deleted on another computer)"),
            Outcome::Removed => ("removed", "  (deleted here, and now also in the file)"),
            Outcome::ConflictReceived => (
                "conflict",
                "  (changed in both places: the one in the file is more recent, and the one here is in its history)",
            ),
            Outcome::ConflictSent => (
                "conflict",
                "  (changed in both places: the one here is more recent, and the one in the file is in its history)",
            ),
        }
    }
}

/// What a synchronisation did, or would do.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub outcomes: Vec<(String, Outcome)>,
    /// Entries of the file that could not be stored here, and why. They stay in the file.
    pub left_out: Vec<(String, String)>,
    /// Whether the file does not come from the last one seen here, so nothing was deleted
    /// because of it.
    pub diverged: bool,
    /// Whether the file did not exist and was created.
    pub created: bool,
}

/// A short proof of what an entry holds, which says nothing about it to whoever does not have
/// the vault: it is made with random bytes that only the vault has. The dates are left out.
fn mark_of(entry: &Entry, salt: &[u8]) -> Mark {
    let content = Zeroizing::new(
        serde_json::to_vec(&(&entry.password, &entry.details, &entry.secrets, &entry.totp)).unwrap_or_default(),
    );
    let mut mac = <Hmac<sha2::Sha256> as Mac>::new_from_slice(salt).expect("HMAC takes a key of any length");
    mac.update(&content);
    Mark { print: base64::encode(&mac.finalize().into_bytes()[..16]), at: entry.updated_at }
}

/// What has to be done here and in the file.
#[derive(Default)]
struct Plan {
    report: Report,
    /// To be stored here: the entry of the file or, of one that changed on both sides, what is
    /// to be kept of both.
    take: BTreeMap<String, Entry>,
    /// To be deleted here.
    delete: Vec<String>,
    /// Entries that lost to the ones here, and whose password goes to the history of those.
    lost: Vec<String>,
    /// What the file is to have that is not what is here: entries that are left alone.
    keep_in_file: BTreeSet<String>,
}

/// Decides what to do with every entry. `untouchable` are the names that are not to be
/// touched on either side, and `broken` the entries that are here and lack something: what is
/// missing is not taken for deleted, and if the file has the entry it is made whole.
fn plan(
    here: &Entries,
    there: &Entries,
    shared: &Shared,
    salt: &[u8],
    sets: [&BTreeSet<String>; 2],
    diverged: bool,
) -> Plan {
    let [untouchable, broken] = sets;
    let mut plan = Plan { report: Report { diverged, ..Report::default() }, ..Plan::default() };
    let all: BTreeSet<&String> = here.keys().chain(there.keys()).collect();
    for name in all {
        if untouchable.contains(name) {
            if there.contains_key(name) {
                plan.keep_in_file.insert(name.clone());
            }
            continue;
        }
        let mark = shared.marks.get(name);
        let is_as_it_was = |entry: &Entry| mark.is_some_and(|mark| mark_of(entry, salt).print == mark.print);
        // Not newer than it was the last time, in a file that does not come from that one: an
        // old copy, and not a change.
        let went_back = |entry: &Entry| diverged && mark.is_some_and(|mark| entry.updated_at <= mark.at);
        let was_deleted = |entry: &Entry| {
            let gone = shared.gone.get(name).filter(|_| diverged && mark.is_none());
            gone.is_some_and(|gone| entry.updated_at <= gone.at || mark_of(entry, salt).print == gone.print)
        };
        let outcome = match (here.get(name), there.get(name)) {
            (Some(ours), Some(theirs)) => {
                if mark_of(ours, salt).print == mark_of(theirs, salt).print {
                    continue;
                }
                if is_as_it_was(theirs) || (went_back(theirs) && is_as_it_was(ours)) {
                    Outcome::Sent
                } else if is_as_it_was(ours) {
                    Outcome::Received
                } else if theirs.updated_at > ours.updated_at {
                    Outcome::ConflictReceived
                } else {
                    Outcome::ConflictSent
                }
            }
            (Some(ours), None) if is_as_it_was(ours) && !diverged => Outcome::Trashed,
            (Some(_), None) => Outcome::Sent,
            (None, Some(_)) if broken.contains(name) => Outcome::Received,
            (None, Some(theirs)) if is_as_it_was(theirs) => Outcome::Removed,
            (None, Some(theirs)) if went_back(theirs) || was_deleted(theirs) => Outcome::Removed,
            (None, Some(_)) => Outcome::Received,
            (None, None) => continue,
        };
        match (outcome, here.get(name), there.get(name)) {
            (Outcome::Received, _, Some(theirs)) => drop(plan.take.insert(name.clone(), theirs.clone())),
            (Outcome::ConflictReceived, Some(ours), Some(theirs)) => {
                plan.take.insert(name.clone(), theirs.with_what_is_only_in(ours));
            }
            (Outcome::ConflictSent, Some(ours), Some(theirs)) => {
                plan.lost.push(name.clone());
                let both = ours.with_what_is_only_in(theirs);
                if mark_of(&both, salt).print != mark_of(ours, salt).print {
                    plan.take.insert(name.clone(), both);
                }
            }
            (Outcome::Trashed, ..) => plan.delete.push(name.clone()),
            _ => {}
        }
        plan.report.outcomes.push((name.clone(), outcome));
    }
    plan
}

/// What is in the vault.
struct Here {
    /// The entries that are shared.
    entries: Entries,
    /// The names of the temporary ones, which are not.
    temporary: BTreeSet<String>,
    /// The names of those that lack their password or another of their secrets, or that were
    /// being replaced when something stopped it.
    broken: BTreeSet<String>,
}

fn entries_here() -> AppResult<Here> {
    let mut here = Here { entries: Entries::new(), temporary: BTreeSet::new(), broken: BTreeSet::new() };
    for (record, password) in keyring::records_with_passwords()? {
        let name = record.name.clone();
        if record.kind == Kind::Temporary {
            here.temporary.insert(name);
            continue;
        }
        let complete = match password {
            // One that was being replaced when something stopped it is part old and part new.
            Some(password) if record.pending.is_empty() => entry_of(&record, password)?,
            _ => None,
        };
        match complete {
            Some(entry) => drop(here.entries.insert(name, entry)),
            None => drop(here.broken.insert(name)),
        }
    }
    Ok(here)
}

/// `record` with all of its secrets. `None` if one is missing from the store: an entry that is
/// not whole is not sent, or the others would take what is missing for something deleted.
fn entry_of(record: &Record, password: String) -> AppResult<Option<Entry>> {
    let mut entry = Entry {
        name: record.name.clone(),
        generated: record.kind == Kind::Auto,
        password,
        details: DetailsInFile {
            username: record.details.username.clone(),
            url: record.details.url.clone(),
            notes: record.details.notes.clone(),
            tags: record.details.tags.clone(),
            rotate_every: record.details.rotate_every,
        },
        created_at: record.created_at,
        changed_at: record.changed_at,
        // One of this computer can also have been set while its clock was ahead.
        updated_at: record.last_change().min(keyring::now()),
        secrets: BTreeMap::new(),
        totp: None,
    };
    for field in &record.fields {
        match fields::read_value(&field.id)? {
            Some(value) => drop(entry.secrets.insert(field.name.clone(), value)),
            None => return Ok(None),
        }
    }
    if let Some(id) = &record.totp {
        match fields::read_value(id)? {
            Some(link) => entry.totp = Some(link),
            None => return Ok(None),
        }
    }
    Ok(Some(entry))
}

/// Checks everything that the file says before any of it is used. It could only be written by
/// someone who has the passphrase, but a computer with another version may accept what this
/// one does not.
fn checked(document: Document) -> AppResult<(Document, Entries)> {
    let mut entries = Entries::new();
    let now = keyring::now();
    for entry in &document.entries {
        let wrong = |why: String| {
            AppError::InvalidInput(format!(
                "the file has an entry that cannot be used, '{}': {why}. Nothing was changed",
                printable(&entry.name)
            ))
        };
        names::validate(&entry.name).map_err(|error| wrong(error.to_string()))?;
        if entry.password.is_empty() || crate::app::lock::is_sealed(&entry.password) {
            return Err(wrong("its password is not valid".to_string()));
        }
        entry.change().validated().map_err(|error| wrong(error.to_string()))?;
        if entry.secrets.len() > fields::MAX_FIELDS {
            return Err(wrong("it has too many secrets".to_string()));
        }
        let mut known = BTreeSet::new();
        for (name, value) in &entry.secrets {
            let name = fields::valid_name(name).map_err(|error| wrong(error.to_string()))?;
            fields::valid_value(&name, value).map_err(|error| wrong(error.to_string()))?;
            if !known.insert(name) {
                return Err(wrong("it has two secrets with the same name".to_string()));
            }
        }
        if let Some(link) = &entry.totp {
            totp::Totp::parse(link).map_err(|error| wrong(error.to_string()))?;
        }
        let mut entry = entry.clone();
        // A clock that is ahead must not make an entry win for ever, whichever date it left.
        entry.updated_at = entry.updated_at.min(now);
        entry.changed_at = entry.changed_at.map(|at| at.min(now));
        entry.created_at = entry.created_at.map(|at| at.min(now));
        if entries.insert(entry.name.clone(), entry).is_some() {
            return Err(wrong("it is there twice".to_string()));
        }
    }
    Ok((document, entries))
}

impl Entry {
    /// What makes the details of an entry be the ones of this.
    fn change(&self) -> DetailsChange {
        DetailsChange {
            username: Some(self.details.username.clone()),
            url: Some(self.details.url.clone()),
            notes: Some(self.details.notes.clone()),
            tags: Some(self.details.tags.clone()),
            rotate_every: Some(self.details.rotate_every),
        }
    }

    fn kind(&self) -> Kind {
        if self.generated {
            Kind::Auto
        } else {
            Kind::Custom
        }
    }

    /// This entry as one to be created here, with keys of its own for its secrets.
    fn as_new(&self) -> AppResult<NewEntry> {
        let record = Record {
            details: self.change().validated()?.into_details(),
            created_at: self.created_at,
            changed_at: self.changed_at,
            updated_at: Some(self.updated_at),
            ..Record::new(&self.name, self.kind())
        };
        let secrets = self.secrets.iter().map(|(name, value)| (name.as_str(), value.as_str()));
        NewEntry::new(record, &self.password, secrets, self.totp.as_deref())
    }

    /// This entry, which stays, with the secrets, the seed and the notes of the one that lost to
    /// it, unless it has them too. They are kept as secrets, with a name that says what they
    /// are; one that is in both and is not the same is kept twice. Of what there is no room for,
    /// nothing can be kept.
    fn with_what_is_only_in(&self, other: &Entry) -> Entry {
        let mut both = self.clone();
        let date = crate::app::display::date_utc(other.updated_at);
        let mut keep = |name: &str, value: &str| {
            if both.secrets.values().any(|known| known == value) {
                return;
            }
            let mut called = name.to_string();
            let mut number = 1;
            while both.secrets.contains_key(&called) || fields::valid_name(&called).is_err() {
                let more = if number == 1 { format!(" ({date})") } else { format!(" ({date}, {number})") };
                let room = fields::MAX_NAME_CHARS - more.chars().count();
                called = format!("{}{more}", name.chars().take(room).collect::<String>().trim_end());
                number += 1;
            }
            if both.secrets.len() < fields::MAX_FIELDS {
                both.secrets.insert(called, value.to_string());
            }
        };
        for (name, value) in &other.secrets {
            keep(name, value);
        }
        match (&self.totp, &other.totp) {
            (Some(ours), Some(theirs)) if ours != theirs => keep("one-time codes", theirs),
            (None, Some(theirs)) => keep("one-time codes", theirs),
            _ => {}
        }
        if !other.details.notes.is_empty() && !self.details.notes.contains(&other.details.notes) {
            keep("notes of the other", &other.details.notes);
        }
        both.updated_at = both.updated_at.max(other.updated_at);
        both
    }
}

/// Reads the file. `None` if there is none.
fn read(path: &str, passphrase: &str) -> AppResult<Option<(Vec<u8>, Document, Entries)>> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(AppError::file(path, error)),
    };
    let content = envelope::open(Contents::Shared, &bytes, passphrase)?;
    let document: Document = serde_json::from_slice(&content)
        .map_err(|_| AppError::InvalidInput("the file was written by another version of apppass: update it".into()))?;
    if document.format != FORMAT {
        return Err(AppError::InvalidInput("the file was written by a newer apppass: update this one".to_string()));
    }
    let (document, entries) = checked(document)?;
    Ok(Some((bytes, document, entries)))
}

/// Whether there is a file at `path`, and so a passphrase that it was encrypted with.
///
/// # Errors
///
/// [`AppError::InvalidInput`] if it is something else, which must not be written over.
pub fn is_there(path: &str) -> AppResult<bool> {
    match std::fs::read(path) {
        Ok(bytes) if envelope::is_a(Contents::Shared, &bytes) => Ok(true),
        Ok(_) => Err(AppError::InvalidInput(format!(
            "'{}' is not a file made by `apppass sync`, and it is not written over",
            printable(path)
        ))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(AppError::file(path, error)),
    }
}

/// Brings the vault and the file at `path` to the same state. With `dry_run` it only says
/// what it would do.
///
/// # Errors
///
/// [`AppError::InvalidInput`] if the passphrase is not that of the file, or if the file is not
/// valid; nothing is changed then. If the store or the disk fail half way, what was done is
/// kept, and doing it again goes on from there.
pub fn synchronise(path: &str, passphrase: &str, dry_run: bool) -> AppResult<Report> {
    seal::check_new_password("passphrase", passphrase)?;
    for _ in 0..ATTEMPTS {
        if let Some(report) = attempt(path, passphrase, dry_run)? {
            return Ok(report);
        }
    }
    Err(AppError::Inconsistent(format!(
        "'{}' keeps changing while it is being used: wait for the others to finish, and try again",
        printable(path)
    )))
}

/// Once. `None` if the file changed in the meantime.
fn attempt(path: &str, passphrase: &str, dry_run: bool) -> AppResult<Option<Report>> {
    keyring::purge_expired();
    let (bytes, document, there) = match read(path, passphrase)? {
        Some((bytes, document, there)) => (Some(bytes), document, there),
        None => {
            let id = crate::app::password::random_alphanumeric(24);
            (None, Document { format: FORMAT, id, revisions: Vec::new(), entries: Vec::new() }, Entries::new())
        }
    };
    let known = index::load()?.shared().iter().find(|shared| shared.id == document.id).cloned();
    let shared = known.unwrap_or_else(|| Shared {
        id: document.id.clone(),
        revision: String::new(),
        salt: base64::encode(&seal::random_bytes::<16>()),
        marks: BTreeMap::new(),
        gone: BTreeMap::new(),
        left_in_file: BTreeMap::new(),
    });
    let salt = base64::decode(&shared.salt).unwrap_or_default();
    let diverged = !shared.revision.is_empty() && !document.revisions.contains(&shared.revision);

    if !dry_run {
        // A replacement that was interrupted is finished with what the file has. If the file
        // does not have the entry any more, what it has now is what there is.
        for record in keyring::records()?.iter().filter(|record| !record.pending.is_empty()) {
            if !there.contains_key(&record.name) {
                keyring::give_up_replacing(&record.name).map_err(|error| stopped(&record.name, &error))?;
            }
        }
    }
    let Here { entries: here, temporary, broken } = entries_here()?;
    let mut plan = plan(&here, &there, &shared, &salt, [&temporary, &broken], diverged);
    plan.report.created = bytes.is_none();
    if dry_run {
        return Ok(Some(plan.report));
    }

    // Here first. If something stops it, the file is as it was, and the next time what is
    // already the same on both sides needs nothing.
    let (changed, new): (Vec<&Entry>, Vec<&Entry>) =
        plan.take.values().partition(|entry| here.contains_key(&entry.name) || broken.contains(&entry.name));
    let new = new.into_iter().map(Entry::as_new).collect::<AppResult<Vec<NewEntry>>>()?;
    let left_out = if new.is_empty() {
        Vec::new()
    } else {
        keyring::create_many(new).map_err(|error| stopped("the new entries", &error))?
    };
    for entry in changed {
        entry.as_new().and_then(keyring::replace_whole).map_err(|error| stopped(&entry.name, &error))?;
    }
    // The ones that cannot be here, because something else has their name, stay in the file.
    for (name, error) in left_out {
        plan.report.outcomes.retain(|(known, _)| *known != name);
        plan.report.left_out.push((name.clone(), error.to_string()));
        plan.keep_in_file.insert(name);
    }
    for name in &plan.delete {
        keyring::move_to_trash(name).map_err(|error| stopped(name, &error))?;
    }
    for name in &plan.lost {
        let theirs = &there[name];
        if theirs.password != here[name].password {
            keyring::keep_as_previous(name, &theirs.password, theirs.kind(), theirs.updated_at)
                .map_err(|error| stopped(name, &error))?;
        }
    }

    // Then the file, with what is here now and what was left alone.
    let Here { entries: now_here, broken, .. } = entries_here()?;
    // What is broken here and is not in the file cannot be made whole, and is not sent.
    let mut entries: Vec<Entry> = now_here
        .iter()
        .filter(|(name, _)| !plan.keep_in_file.contains(*name))
        .map(|(_, entry)| entry.clone())
        .collect();
    entries.extend(plan.keep_in_file.iter().filter_map(|name| there.get(name).cloned()));
    entries.sort_by(|a, b| a.name.cmp(&b.name));

    let mut revisions = document.revisions;
    let same = entries.len() == there.len()
        && entries.iter().all(|entry| {
            there.get(&entry.name).is_some_and(|theirs| mark_of(theirs, &salt).print == mark_of(entry, &salt).print)
        });
    if !same || diverged || bytes.is_none() {
        // If it has what the last one seen here had, it comes from that one too. What decides it
        // is what is going to be written, and not what is remembered of how it came to be so:
        // an attempt that was interrupted may have left here something older than it was.
        let written = |name: &str| entries.iter().find(|entry| entry.name == *name);
        let went_back =
            |entry: &Entry, mark: &Mark| entry.updated_at <= mark.at && mark_of(entry, &salt).print != mark.print;
        let has_all_of_it = shared.marks.iter().all(|(name, mark)| match written(name) {
            Some(entry) => !went_back(entry, mark),
            // Not in it because it was deleted here, unless it is here and cannot be sent.
            None => !broken.contains(name) && !temporary.contains(name),
        }) && shared
            .left_in_file
            .iter()
            .all(|(name, mark)| written(name).is_some_and(|entry| !went_back(entry, mark)));
        if diverged && has_all_of_it {
            revisions.push(shared.revision.clone());
        }
        revisions.push(base64::encode(&seal::random_bytes::<9>()));
        revisions.drain(..revisions.len().saturating_sub(MOST_REVISIONS));
        let document = Document { format: FORMAT, id: document.id, revisions: revisions.clone(), entries };
        let content = Zeroizing::new(
            serde_json::to_vec(&document)
                .map_err(|error| AppError::Inconsistent(format!("the file could not be written: {error}")))?,
        );
        let sealed = envelope::seal(Contents::Shared, &content, passphrase)?;
        // Another computer may have written it meanwhile: what it wrote is not lost.
        if std::fs::read(path).ok() != bytes {
            return Ok(None);
        }
        transfer::write_private(path, sealed.as_bytes(), bytes.is_some())
            .map_err(|error| AppError::file(path, error))?;
    }

    let marks: BTreeMap<String, Mark> = now_here
        .iter()
        .filter(|(name, _)| !plan.keep_in_file.contains(*name))
        .map(|(name, entry)| (name.clone(), mark_of(entry, &salt)))
        // What was not touched is still as it was the last time.
        .chain(temporary.iter().chain(&broken).filter_map(|name| Some((name.clone(), shared.marks.get(name)?.clone()))))
        .collect();
    let mut gone = shared.gone;
    gone.extend(shared.marks);
    gone.retain(|name, _| !marks.contains_key(name) && !plan.keep_in_file.contains(name));
    while gone.len() > MOST_GONE {
        // The one that was changed longest ago makes room.
        let oldest = gone.iter().min_by_key(|(_, mark)| mark.at).map(|(name, _)| name.clone());
        oldest.map(|name| gone.remove(&name));
    }
    let revision = revisions.last().cloned().unwrap_or_default();
    let left_in_file =
        plan.keep_in_file.iter().filter_map(|name| Some((name.clone(), mark_of(there.get(name)?, &salt)))).collect();
    let shared = Shared { id: shared.id, revision, salt: shared.salt, marks, gone, left_in_file };
    index::update(|index| {
        index.set_shared(shared.clone(), MOST_FILES);
        Ok(())
    })?;
    Ok(Some(plan.report))
}

fn stopped(name: &str, error: &AppError) -> AppError {
    AppError::Inconsistent(format!(
        "it stopped at '{}': {error}. What was done until then is kept, and the file is as it was: synchronise again \
         to go on",
        printable(name)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::keyring::{
        change_details, create_password, create_temporary, delete_from_keyring, get_from_keyring, move_to_trash, now,
        previous_password, record_for, records, replace_password, trash,
    };
    use crate::app::teststore::{memory, TempPath};
    use crate::app::vaults;
    use Outcome::*;

    const PASSPHRASE: &str = "a passphrase to share";

    /// Two computers: two vaults, which is what two computers are for the file.
    fn two_computers() -> TempPath {
        memory::fresh();
        for name in ["one", "two"] {
            vaults::create(name).unwrap();
        }
        TempPath::new("shared.apppass")
    }

    fn on<T>(computer: &str, action: impl FnOnce() -> T) -> T {
        vaults::select(computer).unwrap();
        action()
    }

    fn sync(computer: &str, file: &TempPath) -> Vec<(String, Outcome)> {
        on(computer, || synchronise(file.as_str(), PASSPHRASE, false).unwrap().outcomes)
    }

    fn did(name: &str, outcome: Outcome) -> Vec<(String, Outcome)> {
        vec![(name.to_string(), outcome)]
    }

    fn names() -> Vec<String> {
        records().unwrap().into_iter().map(|record| record.name).collect()
    }

    /// Sets the moment of the last change, so that the tests do not have to wait for it.
    fn changed_at(name: &str, at: u64) {
        index::update(|index| {
            let mut record = index.get(name).unwrap().clone();
            record.updated_at = Some(at);
            record.changed_at = Some(at);
            index.upsert(record);
            Ok(())
        })
        .unwrap();
    }

    /// Both computers with "gmail", as it was a thousand seconds ago.
    fn both_with_gmail() -> TempPath {
        let file = two_computers();
        on("one", || {
            create_password("gmail", "first", Kind::Custom).unwrap();
            changed_at("gmail", now() - 1000);
        });
        assert_eq!(sync("one", &file), did("gmail", Sent));
        assert_eq!(sync("two", &file), did("gmail", Received));
        file
    }

    #[test]
    fn an_entry_goes_to_the_other_computer_with_all_it_has() {
        let file = two_computers();
        on("one", || {
            create_password("bank", "s3cret", Kind::Auto).unwrap();
            let change = DetailsChange {
                username: Some("me".into()),
                notes: Some("two\nlines".into()),
                tags: Some(vec!["money".into()]),
                rotate_every: Some(Some(90)),
                ..DetailsChange::default()
            };
            change_details("bank", change).unwrap();
            fields::set("bank", "pin", "4321").unwrap();
            totp::set("bank", "GEZDGNBVGY3TQOJQ").unwrap();
            changed_at("bank", 1_700_000_000);
        });

        assert!(on("one", || synchronise(file.as_str(), PASSPHRASE, false)).unwrap().created);
        sync("two", &file);

        let theirs = on("one", || record_for("bank").unwrap());
        on("two", || {
            let ours = record_for("bank").unwrap();
            assert_eq!((ours.kind, &ours.details), (Kind::Auto, &theirs.details));
            assert_eq!((ours.created_at, ours.changed_at), (theirs.created_at, theirs.changed_at));
            assert_eq!(get_from_keyring("bank").unwrap(), "s3cret");
            assert_eq!(fields::get("bank", "pin").unwrap(), "4321");
            assert_eq!(totp::code_of("bank").unwrap().digits.len(), 6);
        });
        assert!(sync("two", &file).is_empty() && sync("one", &file).is_empty(), "and then there is nothing to do");
    }

    #[test]
    fn the_file_says_nothing_without_its_passphrase_and_is_not_written_for_nothing() {
        let file = both_with_gmail();
        let content = std::fs::read(file.as_str()).unwrap();

        assert!(!String::from_utf8_lossy(&content).contains("gmail"));
        let wrong = on("two", || synchronise(file.as_str(), "another passphrase", false));
        assert!(matches!(wrong, Err(AppError::InvalidInput(_))), "{wrong:?}");
        sync("one", &file);
        sync("two", &file);
        assert_eq!(std::fs::read(file.as_str()).unwrap(), content, "a cloud service would copy it again");
    }

    #[test]
    fn a_change_and_a_deletion_reach_the_other_computer() {
        let file = both_with_gmail();
        on("two", || replace_password("gmail", "second", Kind::Custom).unwrap());

        assert_eq!(sync("two", &file), did("gmail", Sent));
        assert_eq!(sync("one", &file), did("gmail", Received));
        on("one", || {
            assert_eq!(get_from_keyring("gmail").unwrap(), "second");
            assert_eq!(previous_password("gmail", 1).unwrap(), "first");
            delete_from_keyring("gmail").unwrap();
        });

        assert_eq!(sync("one", &file), did("gmail", Removed));
        assert_eq!(sync("two", &file), did("gmail", Trashed));
        on("two", || assert!(names().is_empty() && trash().unwrap().len() == 1, "it can be restored"));
        assert!(sync("one", &file).is_empty() && sync("two", &file).is_empty());
    }

    #[test]
    fn a_secret_that_is_removed_or_changed_is_a_change_like_any_other() {
        let file = both_with_gmail();
        on("one", || fields::set("gmail", "pin", "1").unwrap());
        assert_eq!(sync("one", &file), did("gmail", Sent));
        sync("two", &file);
        on("two", || {
            assert_eq!(fields::get("gmail", "pin").unwrap(), "1");
            fields::set("gmail", "pin", "2").unwrap();
        });
        assert_eq!(sync("two", &file), did("gmail", Sent));
        assert_eq!(sync("one", &file), did("gmail", Received));
        on("one", || {
            assert_eq!(fields::get("gmail", "pin").unwrap(), "2");
            fields::remove("gmail", "pin").unwrap();
        });
        sync("one", &file);
        sync("two", &file);
        on("two", || assert!(record_for("gmail").unwrap().fields.is_empty()));
    }

    #[test]
    fn of_two_changes_the_most_recent_stays_and_the_other_password_is_in_the_history() {
        for (newer, outcome) in [("one", ConflictReceived), ("two", ConflictSent)] {
            let file = both_with_gmail();
            for computer in ["one", "two"] {
                on(computer, || {
                    replace_password("gmail", &format!("of {computer}"), Kind::Custom).unwrap();
                    changed_at("gmail", now() - if computer == newer { 10 } else { 500 });
                });
            }
            assert_eq!(sync("one", &file), did("gmail", Sent));

            assert_eq!(sync("two", &file), did("gmail", outcome));
            sync("one", &file);

            let older = if newer == "one" { "two" } else { "one" };
            for computer in ["one", "two"] {
                on(computer, || assert_eq!(get_from_keyring("gmail").unwrap(), format!("of {newer}"), "{computer}"));
            }
            on("two", || {
                let kept: Vec<String> = (1..=record_for("gmail").unwrap().history.len())
                    .map(|number| previous_password("gmail", number).unwrap())
                    .collect();
                assert!(kept.contains(&format!("of {older}")), "{kept:?}");
            });
        }
    }

    #[test]
    fn what_was_changed_on_one_side_is_not_deleted_because_of_the_other() {
        let file = both_with_gmail();
        on("one", || move_to_trash("gmail").unwrap());
        on("two", || replace_password("gmail", "second", Kind::Custom).unwrap());
        assert_eq!(sync("one", &file), did("gmail", Removed));

        assert_eq!(sync("two", &file), did("gmail", Sent));
        assert_eq!(sync("one", &file), did("gmail", Received));
        on("one", || assert_eq!(get_from_keyring("gmail").unwrap(), "second"));
    }

    #[test]
    fn two_vaults_that_meet_for_the_first_time_delete_nothing() {
        let file = two_computers();
        on("one", || {
            create_password("only one", "a", Kind::Custom).unwrap();
            create_password("same", "equal", Kind::Custom).unwrap();
            create_password("differs", "of one", Kind::Custom).unwrap();
            changed_at("differs", now() - 500);
        });
        on("two", || {
            create_password("only two", "b", Kind::Custom).unwrap();
            create_password("same", "equal", Kind::Custom).unwrap();
            create_password("differs", "of two", Kind::Custom).unwrap();
        });
        sync("one", &file);

        let mut outcomes = sync("two", &file);

        outcomes.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            outcomes,
            [("differs", ConflictSent), ("only one", Received), ("only two", Sent)]
                .map(|(name, outcome)| (name.to_string(), outcome))
        );
        on("two", || {
            assert_eq!(names(), ["differs", "only one", "only two", "same"]);
            assert_eq!(previous_password("differs", 1).unwrap(), "of one");
        });
    }

    #[test]
    fn an_old_copy_of_the_file_deletes_nothing_and_brings_nothing_old_back() {
        let file = both_with_gmail();
        let old = std::fs::read(file.as_str()).unwrap();
        on("one", || {
            create_password("bank", "new one", Kind::Custom).unwrap();
            replace_password("gmail", "second", Kind::Custom).unwrap();
        });
        sync("one", &file);

        // The cloud service brings back the file from before that.
        std::fs::write(file.as_str(), &old).unwrap();
        let report = on("one", || synchronise(file.as_str(), PASSPHRASE, false).unwrap());

        assert!(report.diverged);
        on("one", || {
            assert_eq!(names(), ["bank", "gmail"]);
            assert_eq!(get_from_keyring("gmail").unwrap(), "second");
        });
        // And the file is made good again for the others.
        sync("two", &file);
        on("two", || assert_eq!(get_from_keyring("gmail").unwrap(), "second"));
    }

    #[test]
    fn two_computers_that_write_the_file_at_the_same_time_lose_nothing() {
        // Both start from the same version. The service keeps the one of "two".
        let file = both_with_gmail();
        let before = std::fs::read(file.as_str()).unwrap();
        on("one", || create_password("of one", "1", Kind::Custom).unwrap());
        on("two", || create_password("of two", "2", Kind::Custom).unwrap());
        sync("one", &file);
        std::fs::write(file.as_str(), &before).unwrap();
        sync("two", &file);

        let report = on("one", || synchronise(file.as_str(), PASSPHRASE, false).unwrap());

        assert!(report.diverged);
        on("one", || assert_eq!(names(), ["gmail", "of one", "of two"], "what it had sent was taken for deleted"));
        assert_eq!(sync("two", &file), did("of one", Received), "and from here on it goes on as always");
        on("two", || delete_from_keyring("gmail").unwrap());
        sync("two", &file);
        assert_eq!(sync("one", &file), did("gmail", Trashed));
    }

    #[test]
    fn a_third_computer_goes_on_from_whichever_of_two_versions_it_had_seen() {
        let file = both_with_gmail();
        vaults::create("three").unwrap();
        let before = std::fs::read(file.as_str()).unwrap();
        on("one", || create_password("of one", "1", Kind::Custom).unwrap());
        sync("one", &file);
        sync("three", &file); // it sees the version of "one", which then is written over
        std::fs::write(file.as_str(), &before).unwrap();
        on("two", || create_password("of two", "2", Kind::Custom).unwrap());
        sync("two", &file);
        sync("one", &file); // and this one has what both had
        on("one", || delete_from_keyring("gmail").unwrap());
        sync("one", &file);

        let report = on("three", || synchronise(file.as_str(), PASSPHRASE, false).unwrap());

        assert!(!report.diverged, "it comes from the one that it had seen");
        on("three", || assert_eq!(names(), ["of one", "of two"], "and what was deleted since is deleted"));
    }

    #[test]
    fn what_was_deleted_does_not_come_back_with_an_old_copy() {
        let file = both_with_gmail();
        let old = std::fs::read(file.as_str()).unwrap();
        on("one", || delete_from_keyring("gmail").unwrap());
        sync("one", &file);
        sync("two", &file);

        std::fs::write(file.as_str(), &old).unwrap();

        assert_eq!(sync("one", &file), did("gmail", Removed));
        assert!(sync("two", &file).is_empty());
        for computer in ["one", "two"] {
            on(computer, || assert!(names().is_empty(), "{computer}"));
        }
        // One of the same name that is new is another thing.
        on("two", || create_password("gmail", "another", Kind::Custom).unwrap());
        sync("two", &file);
        assert_eq!(sync("one", &file), did("gmail", Received));
    }

    #[test]
    fn a_change_made_with_a_clock_that_is_behind_is_still_a_change() {
        let file = both_with_gmail();
        on("two", || {
            replace_password("gmail", "changed", Kind::Custom).unwrap();
            changed_at("gmail", now() - 100_000); // before what both had
        });
        sync("two", &file);

        assert_eq!(sync("one", &file), did("gmail", Received));
        on("one", || assert_eq!(get_from_keyring("gmail").unwrap(), "changed"));
    }

    #[test]
    fn the_secrets_and_the_notes_of_the_one_that_loses_are_kept() {
        for (newer, outcome) in [("one", ConflictReceived), ("two", ConflictSent)] {
            let file = both_with_gmail();
            for computer in ["one", "two"] {
                on(computer, || {
                    fields::set("gmail", "pin", &format!("pin of {computer}")).unwrap();
                    fields::set("gmail", &format!("only {computer}"), computer).unwrap();
                    let notes = Some(format!("notes of {computer}"));
                    change_details("gmail", DetailsChange { notes, ..DetailsChange::default() }).unwrap();
                    if computer != newer {
                        totp::set("gmail", "GEZDGNBVGY3TQOJQ").unwrap();
                    }
                    changed_at("gmail", now() - if computer == newer { 10 } else { 500 });
                });
            }
            sync("one", &file);

            assert_eq!(sync("two", &file), did("gmail", outcome));
            sync("one", &file);

            let older = if newer == "one" { "two" } else { "one" };
            for computer in ["one", "two"] {
                on(computer, || {
                    let record = record_for("gmail").unwrap();
                    let kept: BTreeSet<String> =
                        record.fields.iter().map(|field| fields::get("gmail", &field.name).unwrap()).collect();
                    for value in ["one", "two", "pin of one", "pin of two", &format!("notes of {older}")] {
                        assert!(kept.contains(value), "'{value}' was lost in {computer}: {:?}", record.fields);
                    }
                    assert!(kept.iter().any(|value| value.starts_with("otpauth://")), "the seed was lost");
                    assert_eq!(fields::get("gmail", "pin").unwrap(), format!("pin of {newer}"));
                    assert_eq!(record.details.notes, format!("notes of {newer}"));
                });
            }
            assert!(sync("one", &file).is_empty() && sync("two", &file).is_empty(), "it does not go on for ever");
        }
    }

    #[test]
    fn a_replacement_that_is_interrupted_is_finished_and_never_sent_as_it_is() {
        let file = both_with_gmail();
        on("one", || {
            replace_password("gmail", "second", Kind::Custom).unwrap();
            fields::set("gmail", "a", "1").unwrap();
            fields::set("gmail", "b", &"long".repeat(300)).unwrap();
        });
        sync("one", &file);
        on("two", || fields::set("gmail", "old", "x").unwrap());
        on("two", || changed_at("gmail", now() - 900)); // it is older, and still wins nothing

        // The store takes the first secret and not the second one.
        memory::set_blob_limit(Some(2200));
        assert!(on("two", || synchronise(file.as_str(), PASSPHRASE, false)).is_err());
        memory::set_blob_limit(None);
        on("two", || {
            // Whatever is done to it meanwhile, it is not taken for a change of this computer.
            changed_at("gmail", now());
            assert_eq!(get_from_keyring("gmail").unwrap(), "first", "it is still the one it was");
        });

        assert_eq!(sync("two", &file), did("gmail", Received));

        on("two", || {
            assert_eq!(get_from_keyring("gmail").unwrap(), "second");
            let record = record_for("gmail").unwrap();
            assert!(record.pending.is_empty() && record.fields.iter().any(|field| field.name == "b"));
            assert_eq!(memory::users_of("apppass-fields@two").len(), record.fields.len(), "nothing is left over");
        });
        assert!(sync("one", &file).is_empty(), "nothing half done got to the file");
    }

    #[test]
    fn temporary_passwords_stay_where_they_are() {
        let file = both_with_gmail();
        on("one", || create_temporary("vpn", "for a while", now() + 600).unwrap());

        assert!(sync("one", &file).is_empty());

        assert!(sync("two", &file).is_empty());
        on("two", || assert_eq!(names(), ["gmail"]));
    }

    #[test]
    fn an_entry_that_lost_its_password_gets_it_back_and_is_never_taken_for_deleted() {
        let file = both_with_gmail();
        let lose = |name: &str| {
            crate::app::store::entry(crate::app::SECRET_SERVICE, name).unwrap().delete_credential().unwrap();
        };
        on("one", || {
            create_password("bank", "x", Kind::Custom).unwrap();
            lose("gmail");
            lose("bank"); // this one is nowhere else
        });

        assert_eq!(sync("one", &file), did("gmail", Received));

        on("one", || {
            assert_eq!(get_from_keyring("gmail").unwrap(), "first");
            assert_eq!(names(), ["bank", "gmail"], "what cannot be made whole is left as it is, for --doctor");
        });
        assert!(sync("two", &file).is_empty());
    }

    #[test]
    fn a_store_that_fails_half_way_leaves_nothing_half_done_and_it_can_be_done_again() {
        let file = two_computers();
        on("one", || {
            for name in ["a", "b", "c"] {
                create_password(name, name, Kind::Custom).unwrap();
            }
            create_password("d", &"long".repeat(300), Kind::Custom).unwrap();
            fields::set("d", "pin", "1").unwrap();
            create_password("e", "e", Kind::Custom).unwrap();
        });
        sync("one", &file);
        on("two", || create_password("own", "x", Kind::Custom).unwrap());

        // The pieces of the list fit in what this store takes, and the password of "d" does not.
        memory::set_blob_limit(Some(2200));
        let failed = on("two", || synchronise(file.as_str(), PASSPHRASE, false));
        memory::set_blob_limit(None);

        assert!(failed.is_err());
        on("two", || {
            assert_eq!(names(), ["a", "b", "c", "own"], "what came before it stays");
            for (record, password) in keyring::records_with_passwords().unwrap() {
                assert!(password.is_some(), "'{}' is listed without its password", record.name);
            }
            let ids: usize = records().unwrap().iter().map(|record| record.fields.len()).sum();
            assert_eq!(memory::users_of("apppass-fields@two").len(), ids, "a secret that nothing lists");
        });
        sync("two", &file);
        on("two", || assert_eq!(names(), ["a", "b", "c", "d", "e", "own"]));
    }

    #[test]
    fn an_entry_that_cannot_be_here_is_left_in_the_file_and_said() {
        let file = both_with_gmail();
        on("one", || create_password("bank", "x", Kind::Custom).unwrap());
        sync("one", &file);
        // A password under that name that this vault does not list.
        let secret = |stored: &str| {
            crate::app::store::entry(crate::app::SECRET_SERVICE, "bank").unwrap().set_password(stored).unwrap();
        };
        on("two", || secret("not listed"));

        let report = on("two", || synchronise(file.as_str(), PASSPHRASE, false).unwrap());

        assert_eq!(report.left_out.len(), 1);
        assert!(report.outcomes.is_empty());
        assert!(sync("one", &file).is_empty(), "and it is not taken for deleted");
    }

    #[test]
    fn what_could_not_be_stored_here_is_not_taken_for_deleted_by_the_others() {
        // "one" has "bank" and sends it. "two" cannot store it, and leaves it in the file.
        let file = both_with_gmail();
        let before = std::fs::read(file.as_str()).unwrap();
        on("one", || create_password("bank", "x", Kind::Custom).unwrap());
        sync("one", &file);
        on("two", || {
            crate::app::store::entry(crate::app::SECRET_SERVICE, "bank").unwrap().set_password("not listed").unwrap();
            create_password("of two", "2", Kind::Custom).unwrap();
            synchronise(file.as_str(), PASSPHRASE, false).unwrap();
        });
        sync("one", &file); // it has seen the version of "two", with "bank" in it

        // That version is lost, and "two" puts together what it knows with an older one.
        std::fs::write(file.as_str(), &before).unwrap();
        on("two", || synchronise(file.as_str(), PASSPHRASE, false).unwrap());
        let report = on("one", || synchronise(file.as_str(), PASSPHRASE, false).unwrap());

        assert_eq!(report.outcomes, did("bank", Sent), "it is not in the file, and nobody had deleted it");
        on("one", || assert_eq!(get_from_keyring("bank").unwrap(), "x"));
    }

    /// What "one" does after "two", which has "bank" only in the file or broken, has put together
    /// a file of its own with an older one that is `before`.
    fn after_two_starts_again_from(before: &[u8], file: &TempPath) -> Vec<(String, Outcome)> {
        std::fs::write(file.as_str(), before).unwrap();
        on("two", || {
            create_password("of two", "2", Kind::Custom).unwrap();
            synchronise(file.as_str(), PASSPHRASE, false).unwrap();
        });
        sync("one", file).into_iter().filter(|(name, _)| name != "of two").collect()
    }

    #[test]
    fn an_older_one_of_what_could_not_be_stored_here_does_not_pass_for_a_change() {
        let file = both_with_gmail();
        on("one", || {
            create_password("bank", "older", Kind::Custom).unwrap();
            changed_at("bank", now() - 500);
        });
        sync("one", &file);
        let before = std::fs::read(file.as_str()).unwrap();
        on("one", || replace_password("bank", "newer", Kind::Custom).unwrap());
        sync("one", &file);
        on("two", || {
            crate::app::store::entry(crate::app::SECRET_SERVICE, "bank").unwrap().set_password("not listed").unwrap();
            create_password("x", "x", Kind::Custom).unwrap();
            synchronise(file.as_str(), PASSPHRASE, false).unwrap();
        });
        sync("one", &file);

        assert_eq!(after_two_starts_again_from(&before, &file), did("bank", Sent));
        on("one", || assert_eq!(get_from_keyring("bank").unwrap(), "newer"));
    }

    #[test]
    fn what_was_broken_here_and_is_made_whole_with_an_older_one_does_not_pass_for_a_change() {
        let file = both_with_gmail();
        on("one", || {
            create_password("bank", "older", Kind::Custom).unwrap();
            changed_at("bank", now() - 500);
        });
        sync("one", &file);
        let before = std::fs::read(file.as_str()).unwrap();
        on("one", || replace_password("bank", "newer", Kind::Custom).unwrap());
        sync("one", &file);
        sync("two", &file);
        on("two", || {
            crate::app::store::entry(crate::app::SECRET_SERVICE, "bank").unwrap().delete_credential().unwrap();
        });

        assert_eq!(after_two_starts_again_from(&before, &file), did("bank", Sent));
        on("one", || assert_eq!(get_from_keyring("bank").unwrap(), "newer"));
        sync("two", &file);
        on("two", || assert_eq!(get_from_keyring("bank").unwrap(), "newer", "and it gets the good one back"));
    }

    #[test]
    fn nor_does_it_if_it_was_made_whole_by_an_attempt_that_did_not_get_to_write_the_file() {
        let file = both_with_gmail();
        on("one", || {
            create_password("bank", "older", Kind::Custom).unwrap();
            changed_at("bank", now() - 500);
        });
        sync("one", &file);
        let before = std::fs::read(file.as_str()).unwrap();
        on("one", || replace_password("bank", "newer", Kind::Custom).unwrap());
        sync("one", &file);
        sync("two", &file);
        on("two", || {
            crate::app::store::entry(crate::app::SECRET_SERVICE, "bank").unwrap().delete_credential().unwrap();
            // What an attempt does before the file, and then something stops it.
            std::fs::write(file.as_str(), &before).unwrap();
            let (_, _, there) = read(file.as_str(), PASSPHRASE).unwrap().unwrap();
            keyring::replace_whole(there["bank"].as_new().unwrap()).unwrap();
            assert_eq!(get_from_keyring("bank").unwrap(), "older");
        });

        assert_eq!(after_two_starts_again_from(&before, &file), did("bank", Sent));
        on("one", || assert_eq!(get_from_keyring("bank").unwrap(), "newer"));
    }

    #[test]
    fn what_is_broken_here_and_missing_in_an_older_file_is_not_taken_for_deleted_by_the_others() {
        let file = both_with_gmail();
        let before = std::fs::read(file.as_str()).unwrap();
        on("one", || create_password("bank", "x", Kind::Custom).unwrap());
        sync("one", &file);
        sync("two", &file);
        on("two", || {
            crate::app::store::entry(crate::app::SECRET_SERVICE, "bank").unwrap().delete_credential().unwrap();
        });

        assert_eq!(after_two_starts_again_from(&before, &file), did("bank", Sent));
        on("one", || assert_eq!(get_from_keyring("bank").unwrap(), "x"));
    }

    #[test]
    fn a_dry_run_changes_nothing() {
        let file = both_with_gmail();
        on("one", || create_password("bank", "x", Kind::Custom).unwrap());
        sync("one", &file);
        let content = std::fs::read(file.as_str()).unwrap();

        let report = on("two", || synchronise(file.as_str(), PASSPHRASE, true).unwrap());

        assert_eq!(report.outcomes, did("bank", Received));
        on("two", || assert_eq!(names(), ["gmail"]));
        assert_eq!(std::fs::read(file.as_str()).unwrap(), content);
        assert_eq!(sync("two", &file), did("bank", Received), "and it still has to be done");
    }

    #[test]
    fn it_works_between_vaults_with_a_master_password() {
        let file = both_with_gmail();
        on("two", || {
            crate::app::lock::protect("correct horse battery staple").unwrap();
            create_password("bank", "x", Kind::Custom).unwrap();
            synchronise(file.as_str(), PASSPHRASE, false).unwrap();
            crate::app::lock::lock();
            assert!(matches!(synchronise(file.as_str(), PASSPHRASE, false), Err(AppError::Locked)));
        });
        assert_eq!(sync("one", &file), did("bank", Received));
    }

    #[test]
    fn a_file_that_is_something_else_is_not_written_over() {
        let file = two_computers();
        std::fs::write(file.as_str(), "my notes").unwrap();

        assert!(is_there(file.as_str()).is_err());
        assert!(on("one", || synchronise(file.as_str(), PASSPHRASE, false)).is_err());
        assert_eq!(std::fs::read(file.as_str()).unwrap(), b"my notes");
    }

    #[test]
    fn what_a_later_version_added_is_not_lost_nor_an_absurd_date_a_problem() {
        let entry = |more: &str| {
            format!(
                r#"{{"format":1,"id":"x","revisions":["r"],"entries":[{{"name":"gmail","generated":false,"password":"p",
                "details":{{"username":"","url":"","notes":"","tags":[],"rotate_every":1{more}}},"created_at":null,
                "changed_at":{max},"updated_at":{max}}}]}}"#,
                max = u64::MAX
            )
        };
        let write = |file: &TempPath, content: &str| {
            let sealed = envelope::seal(Contents::Shared, content.as_bytes(), PASSPHRASE).unwrap();
            std::fs::write(file.as_str(), sealed).unwrap();
        };
        let file = two_computers();
        write(&file, &entry(r#","passkey":"new""#));
        assert!(matches!(
            on("one", || synchronise(file.as_str(), PASSPHRASE, false)),
            Err(AppError::InvalidInput(why)) if why.contains("another version")
        ));

        write(&file, &entry(""));
        assert_eq!(sync("one", &file), did("gmail", Received));
        assert!(sync("one", &file).is_empty());
        on("one", || {
            let record = record_for("gmail").unwrap();
            assert!(record.changed_at.unwrap() <= now() && record.last_change() <= now(), "{record:?}");
        });
    }

    #[test]
    fn two_secrets_whose_names_differ_only_in_the_spaces_around_are_refused() {
        let file = two_computers();
        let content = r#"{"format":1,"id":"x","revisions":["r"],"entries":[{"name":"gmail","generated":false,
            "password":"p","details":{"username":"","url":"","notes":"","tags":[],"rotate_every":null},
            "created_at":null,"changed_at":null,"updated_at":1,"secrets":{"pin":"1"," pin ":"2"}}]}"#;
        std::fs::write(file.as_str(), envelope::seal(Contents::Shared, content.as_bytes(), PASSPHRASE).unwrap())
            .unwrap();

        let refused = on("one", || synchronise(file.as_str(), PASSPHRASE, false));

        assert!(matches!(refused, Err(AppError::InvalidInput(_))), "{refused:?}");
        on("one", || assert!(names().is_empty()));
    }

    #[test]
    fn repairing_does_not_forget_the_secrets_of_a_replacement_that_was_interrupted() {
        let file = both_with_gmail();
        on("one", || {
            fields::set("gmail", "a", "1").unwrap();
            fields::set("gmail", "b", &"long".repeat(300)).unwrap();
        });
        sync("one", &file);
        memory::set_blob_limit(Some(2200));
        assert!(on("two", || synchronise(file.as_str(), PASSPHRASE, false)).is_err());
        memory::set_blob_limit(None);

        on("two", || {
            crate::app::store::entry(crate::app::SECRET_SERVICE, "gmail").unwrap().delete_credential().unwrap();
            assert!(!memory::users_of("apppass-fields@two").is_empty(), "the test needs something half done");
            keyring::repair().unwrap();
            assert_eq!(names(), ["gmail"], "nothing would list what was written");
        });
        assert_eq!(sync("two", &file), did("gmail", Received));
        on("two", || assert_eq!(memory::users_of("apppass-fields@two").len(), 2));
    }

    #[test]
    fn what_the_file_says_is_checked_before_any_of_it_is_used() {
        let good = |name: &str| Entry {
            name: name.into(),
            generated: false,
            password: "x".into(),
            details: DetailsInFile::default(),
            created_at: None,
            changed_at: None,
            updated_at: 1,
            secrets: BTreeMap::new(),
            totp: None,
        };
        let bad: [fn(&mut Entry); 5] = [
            |entry| entry.name = "a\u{1b}[2J".into(),
            |entry| entry.password.clear(),
            |entry| entry.details.username = "x\u{202e}".into(),
            |entry| drop(entry.secrets.insert("username".into(), "x".into())),
            |entry| entry.totp = Some("nothing".into()),
        ];
        for spoil in bad {
            let file = two_computers();
            let mut entry = good("bank");
            spoil(&mut entry);
            let document = Document {
                format: 1,
                id: "x".into(),
                revisions: vec!["r".into()],
                entries: vec![good("gmail"), entry],
            };
            let content = serde_json::to_vec(&document).unwrap();
            std::fs::write(file.as_str(), envelope::seal(Contents::Shared, &content, PASSPHRASE).unwrap()).unwrap();

            let refused = on("one", || synchronise(file.as_str(), PASSPHRASE, false));

            assert!(matches!(refused, Err(AppError::InvalidInput(_))), "{refused:?}");
            on("one", || assert!(names().is_empty(), "part of it was used"));
        }
    }
}
