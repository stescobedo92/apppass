//! Copies of the vault that are saved in a folder, the oldest of which are deleted.
//!
//! A copy is an encrypted export (see `app::transfer`), so `apppass import` brings it back, on
//! this computer or on another one. What there is to know about a copy is in the name of its
//! file:
//!
//! ```text
//! apppass-work-k3v9x0qa-2026-12-21-153012-48-5f0c9a7be2d14386.apppass
//!         │    │        │                 │  └ what proves the rest, and what is in the file
//!         │    │        │                 └ how many times the vault had changed
//!         │    │        └ when it was made, in UTC
//!         │    └ this vault of this computer: another one can use the same folder
//!         └ the name of the vault
//! ```
//!
//! The folder can be one that others write in, and copies are deleted because of what the names
//! of others say. So the last part is a code that only this vault can make, with a key that it
//! keeps: a file that was changed, or whose name was, does not count as a copy and is left
//! alone.

use crate::app::display::{date_utc, printable};
use crate::app::error::{AppError, AppResult};
use crate::app::keyring::{now, purge_expired, set_setting, stored_setting, StoredSetting};
use crate::app::settings::{BACKUP_ID, BACKUP_KEY, BACKUP_PASSPHRASE_USED};
use crate::app::transfer::{encrypted_export, plan_import, write_private, ExportSummary};
use crate::app::{index, password, seal, vaults};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::io::Read;
use std::path::Path;
use zeroize::Zeroizing;

const ID_CHARS: usize = 8;
const KEY_CHARS: usize = 64;
/// Characters of the code that proves a copy: 64 bits, and nobody can try them but the vault.
const CODE_CHARS: usize = 16;
/// Nothing that this vault can export is as long. A file that is, is not read.
const MAX_BYTES: u64 = 256 * 1024 * 1024;
const EXTENSION: &str = ".apppass";
const SECONDS_IN_A_DAY: u64 = 24 * 60 * 60;

/// What became of a copy.
#[derive(Debug)]
pub enum Outcome {
    Made {
        path: String,
        summary: ExportSummary,
        /// Old copies that were deleted.
        deleted: usize,
        /// Old copies that should have been, and could not.
        not_deleted: usize,
        /// Files called like the copies of this vault that it did not make, or that were
        /// changed since. They are not counted, and they are left where they are.
        strange: usize,
    },
    /// The vault has not changed since that one was made.
    Unchanged(String),
    /// There is nothing in the vault that a copy would have.
    Empty,
}

/// What a file in the folder says that it is.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Saved {
    /// When it was made, as [`stamp`] writes it: in order of time and in order are the same.
    stamp: String,
    /// The generation that the index of the vault was at.
    generation: u64,
    code: String,
    path: String,
}

/// Saves a copy of the vault in `folder`, encrypted with `passphrase`, and leaves there no more
/// than `keep` of this vault, itself included.
///
/// The old ones are deleted only once the new one has been read back and has everything.
///
/// # Errors
///
/// Those of [`encrypted_export`], and [`AppError::File`] if the folder cannot be read. No copy
/// is deleted then.
pub fn make(folder: &str, passphrase: &str, keep: usize) -> AppResult<Outcome> {
    purge_expired();
    let start = start_of_names()?;
    let key = key()?;
    let (saved, strange): (Vec<Saved>, Vec<Saved>) =
        look_like_copies(folder, &start)?.into_iter().partition(|copy| copy.is_genuine(&key));
    let generation = index::generation()?;
    // The code says that it is a copy of this, and not that this passphrase opens it.
    let opens = |copy: &&Saved| plan_import(&copy.path, Some(passphrase)).is_ok();
    if let Some(last) = saved.last().filter(|last| last.generation == generation).filter(opens) {
        remember_the_passphrase(&key, passphrase)?;
        return Ok(Outcome::Unchanged(last.path.clone()));
    }

    // Two of the same second would not be in order.
    let stamp = (now()..).map(stamp).find(|stamp| saved.iter().all(|copy| copy.stamp != *stamp)).unwrap_or_default();
    let (contents, mut summary) = encrypted_export(passphrase)?;
    if summary.exported == 0 {
        return Ok(Outcome::Empty);
    }
    // Of what was encrypted here, and not of what is in the file: someone else could have written
    // there meanwhile.
    let code = code(&key, &stamp, generation, contents.as_bytes()).map_err(|error| AppError::file(folder, error))?;
    let path = Path::new(folder).join(name_of(&start, &stamp, generation, &code)).to_string_lossy().into_owned();
    summary.private = write_private(&path, contents.as_bytes(), false).map_err(|error| AppError::file(&path, error))?;
    let copy = Saved { stamp, generation, code, path: path.clone() };
    let read_back = plan_import(&path, Some(passphrase))
        .is_ok_and(|plan| plan.new_names().len() + plan.conflicting_names().len() == summary.exported);
    if !read_back || !copy.is_genuine(&key) {
        let _ = std::fs::remove_file(&path);
        return Err(AppError::Inconsistent(format!(
            "the copy was written to '{}' and could not be read back, so it was deleted; the older ones were kept",
            printable(&path)
        )));
    }

    remember_the_passphrase(&key, passphrase)?;
    let too_many = (saved.len() + 1).saturating_sub(keep.max(1));
    let not_deleted = saved.iter().take(too_many).filter(|old| std::fs::remove_file(&old.path).is_err()).count();
    Ok(Outcome::Made { path, summary, deleted: too_many - not_deleted, not_deleted, strange: strange.len() })
}

/// Whether the last copy in `folder` is at least `days` old and the vault has changed since. Also
/// if the last one that was made opens with another passphrase than `passphrase`.
///
/// # Errors
///
/// [`AppError::File`] if the folder cannot be read.
pub fn is_due(folder: &str, passphrase: &str, days: u32) -> AppResult<bool> {
    let key = key()?;
    if stored_setting(BACKUP_PASSPHRASE_USED) != StoredSetting::Is(code_of_passphrase(&key, passphrase)) {
        return Ok(true);
    }
    // Of all of them, only the last one that is a copy has to be read.
    let files = look_like_copies(folder, &start_of_names()?)?;
    let Some(last) = files.iter().rfind(|copy| copy.is_genuine(&key)) else {
        return Ok(true);
    };
    let old = stamp(now().saturating_sub(u64::from(days) * SECONDS_IN_A_DAY));
    Ok(last.stamp <= old && last.generation != index::generation()?)
}

impl Saved {
    /// Whether this vault made it, and it has been neither changed nor renamed since.
    fn is_genuine(&self, key: &str) -> bool {
        let code = std::fs::File::open(&self.path).and_then(|file| {
            if file.metadata()?.len() > MAX_BYTES {
                return Err(std::io::Error::other("it is too long to be a copy of the vault"));
            }
            code(key, &self.stamp, self.generation, file)
        });
        code.is_ok_and(|code| code == self.code)
    }
}

fn name_of(start: &str, stamp: &str, generation: u64, code: &str) -> String {
    format!("{start}{stamp}-{generation}-{code}{EXTENSION}")
}

/// What proves that a copy with these `contents` was made by who has `key`.
fn code(key: &str, stamp: &str, generation: u64, contents: impl Read) -> std::io::Result<String> {
    let mut mac = keyed(key);
    mac.update(format!("apppass copy\n1\n{stamp}\n{generation}\n").as_bytes());
    let mut contents = contents.take(MAX_BYTES);
    let mut piece = vec![0; 64 * 1024];
    loop {
        match contents.read(&mut piece)? {
            0 => break,
            read => mac.update(&piece[..read]),
        }
    }
    Ok(hex(&mac.finalize().into_bytes())[..CODE_CHARS].to_string())
}

/// What tells a passphrase from another one without saying which it is.
fn code_of_passphrase(key: &str, passphrase: &str) -> String {
    let mut mac = keyed(key);
    mac.update(b"apppass passphrase of the copies\n1\n");
    mac.update(passphrase.as_bytes());
    hex(&mac.finalize().into_bytes())
}

fn remember_the_passphrase(key: &str, passphrase: &str) -> AppResult<()> {
    let code = code_of_passphrase(key, passphrase);
    if stored_setting(BACKUP_PASSPHRASE_USED) == StoredSetting::Is(code.clone()) {
        return Ok(());
    }
    set_setting(BACKUP_PASSPHRASE_USED, &code)
}

fn keyed(key: &str) -> Hmac<Sha256> {
    <Hmac<Sha256> as Mac>::new_from_slice(key.as_bytes()).expect("a key of any length is good")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The key that the copies of this vault are proved with.
fn key() -> AppResult<Zeroizing<String>> {
    kept(BACKUP_KEY, KEY_CHARS, || hex(Zeroizing::new(seal::random_bytes::<{ KEY_CHARS / 2 }>()).as_slice()))
}

/// What the vault keeps for its copies under the key `name`, which is made the first time. One
/// that is there and cannot be read is not replaced: the copies that there are would not be
/// known as such any more.
fn kept(name: &str, chars: usize, make: impl Fn() -> String) -> AppResult<Zeroizing<String>> {
    match stored_setting(name) {
        StoredSetting::Is(value)
            if value.len() == chars && value.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()) =>
        {
            Ok(Zeroizing::new(value))
        }
        StoredSetting::Unset => {
            let value = Zeroizing::new(make());
            set_setting(name, &value)?;
            Ok(value)
        }
        StoredSetting::Is(_) | StoredSetting::NotReadable => {
            Err(AppError::Inconsistent("what the vault keeps about its copies cannot be read".to_string()))
        }
    }
}

/// What the names of the copies of this vault start with.
fn start_of_names() -> AppResult<String> {
    let id = kept(BACKUP_ID, ID_CHARS, || password::random_alphanumeric(ID_CHARS).to_lowercase())?;
    let vault = vaults::current().unwrap_or_else(|| vaults::DEFAULT.to_string());
    Ok(format!("apppass-{vault}-{}-", *id))
}

/// A moment, in UTC, as `2026-12-21-153012`.
fn stamp(seconds: u64) -> String {
    let time = seconds % SECONDS_IN_A_DAY;
    format!("{}-{:02}{:02}{:02}", date_utc(seconds), time / 3600, time / 60 % 60, time % 60)
}

/// The files in `folder` that are called like a copy, with `start` first, in order of age. One
/// that says that it is of a day to come is not counted: the clock was wrong, and it would pass
/// for the last one until that day.
fn look_like_copies(folder: &str, start: &str) -> AppResult<Vec<Saved>> {
    let tomorrow = stamp(now() + SECONDS_IN_A_DAY);
    let cannot = |error| AppError::file(folder, error);
    let mut saved = Vec::new();
    for file in std::fs::read_dir(folder).map_err(cannot)? {
        let file = file.map_err(cannot)?;
        let name = file.file_name();
        let path = file.path();
        let (Some(name), Some(path)) = (name.to_str(), path.to_str()) else {
            continue;
        };
        let Some((stamp, generation, code)) = name
            .strip_prefix(start)
            .and_then(|rest| rest.strip_suffix(EXTENSION))
            .and_then(|rest| rest.rsplit_once('-'))
            .and_then(|(rest, code)| rest.rsplit_once('-').map(|(stamp, generation)| (stamp, generation, code)))
            .filter(|(stamp, ..)| is_a_stamp(stamp) && *stamp <= tomorrow.as_str())
            .filter(|(.., code)| code.len() == CODE_CHARS)
        else {
            continue;
        };
        // Not what a link leads to. And there is only one way to write the name of a copy: with
        // the same number written as 048, a second file with the same contents would count too.
        if let (Ok(generation), true) = (generation.parse(), file.file_type().is_ok_and(|kind| kind.is_file())) {
            if name == name_of(start, stamp, generation, code) {
                let (stamp, code, path) = (stamp.to_string(), code.to_string(), path.to_string());
                saved.push(Saved { stamp, generation, code, path });
            }
        }
    }
    saved.sort();
    Ok(saved)
}

fn is_a_stamp(text: &str) -> bool {
    const LIKE: &str = "0000-00-00-000000";
    text.len() == LIKE.len()
        && text.chars().zip(LIKE.chars()).all(|(c, like)| if like == '0' { c.is_ascii_digit() } else { c == like })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::error::AppError;
    use crate::app::index::Kind;
    use crate::app::keyring::{delete_from_keyring, now, save_password};
    use crate::app::teststore::memory;
    use crate::app::transfer::plan_import;
    use std::path::{Path, PathBuf};

    const PASSPHRASE: &str = "a passphrase for the copies";

    /// A folder of its own for a test, which is deleted at the end.
    struct Folder(PathBuf);

    impl Folder {
        fn new() -> Self {
            memory::fresh();
            let path =
                std::env::temp_dir().join(format!("apppass-backup-{}", crate::app::password::random_alphanumeric(16)));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &str {
            self.0.to_str().unwrap()
        }

        fn files(&self) -> Vec<String> {
            let mut files: Vec<String> = std::fs::read_dir(&self.0)
                .unwrap()
                .map(|file| file.unwrap().file_name().into_string().unwrap())
                .collect();
            files.sort();
            files
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn due(folder: &Folder, days: u32) -> bool {
        is_due(folder.path(), PASSPHRASE, days).unwrap()
    }

    fn made(outcome: AppResult<Outcome>) -> (String, usize) {
        match outcome.unwrap() {
            Outcome::Made { path, deleted, not_deleted: 0, .. } => (path, deleted),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_copy_has_what_there_is_in_the_vault_and_is_encrypted() {
        let folder = Folder::new();
        save_password("gmail", "s3cret", Kind::Custom).unwrap();
        save_password("bank", "m0ney", Kind::Custom).unwrap();

        let (path, deleted) = made(make(folder.path(), PASSPHRASE, 10));

        assert_eq!(deleted, 0);
        assert_eq!(Path::new(&path).parent(), Some(folder.0.as_path()));
        assert!(!std::fs::read_to_string(&path).unwrap().contains("gmail"));
        assert_eq!(plan_import(&path, Some(PASSPHRASE)).unwrap().conflicting_names(), ["bank", "gmail"]);
        let name = Path::new(&path).file_name().unwrap().to_str().unwrap();
        assert!(name.starts_with("apppass-default-") && name.ends_with(".apppass"), "{name}");
    }

    #[test]
    fn a_vault_that_has_not_changed_is_not_copied_again() {
        let folder = Folder::new();
        save_password("gmail", "s3cret", Kind::Custom).unwrap();
        let (path, _) = made(make(folder.path(), PASSPHRASE, 10));

        assert!(matches!(make(folder.path(), PASSPHRASE, 10).unwrap(), Outcome::Unchanged(same) if same == path));

        save_password("gmail", "another", Kind::Custom).unwrap();
        made(make(folder.path(), PASSPHRASE, 10));
        assert_eq!(folder.files().len(), 2);
    }

    #[test]
    fn only_the_last_copies_are_kept_and_nothing_else_is_touched() {
        let folder = Folder::new();
        save_password("gmail", "s3cret", Kind::Custom).unwrap();
        let (first, _) = made(make(folder.path(), PASSPHRASE, 2));
        let first = Path::new(&first);
        let name = first.file_name().unwrap().to_str().unwrap();
        // The same but for one thing: it is of another computer, it is not a copy, or it is
        // not called like one.
        let id = name.split('-').nth(2).unwrap();
        let another_computer = name.replace(id, "zzzzzzzz");
        let not_a_copy = name.replace(".apppass", "0.apppass");
        let renamed = name.replace(".apppass", " (before the trip).apppass");
        std::fs::copy(first, folder.0.join(&another_computer)).unwrap();
        std::fs::copy(first, folder.0.join(&renamed)).unwrap();
        std::fs::write(folder.0.join(&not_a_copy), "my notes").unwrap();

        let mut deleted = 0;
        for password in ["b", "c", "d"] {
            save_password("gmail", password, Kind::Custom).unwrap();
            deleted += made(make(folder.path(), PASSPHRASE, 2)).1;
        }

        let left = folder.files();
        assert!(!first.exists(), "the oldest one is gone");
        for kept in [&another_computer, &renamed, &not_a_copy] {
            assert!(left.contains(kept), "{kept} was deleted: {left:?}");
        }
        assert!(deleted >= 1 && left.len() <= 6, "{left:?}");
    }

    #[test]
    fn the_last_copy_is_not_deleted_for_an_empty_vault() {
        let folder = Folder::new();
        assert!(matches!(make(folder.path(), PASSPHRASE, 1).unwrap(), Outcome::Empty));
        save_password("gmail", "s3cret", Kind::Custom).unwrap();
        made(make(folder.path(), PASSPHRASE, 1));
        delete_from_keyring("gmail").unwrap();

        assert!(matches!(make(folder.path(), PASSPHRASE, 1).unwrap(), Outcome::Empty));

        assert_eq!(folder.files().len(), 1);
    }

    #[test]
    fn a_copy_that_cannot_be_made_leaves_the_others() {
        let folder = Folder::new();
        save_password("gmail", "s3cret", Kind::Custom).unwrap();
        made(make(folder.path(), PASSPHRASE, 1));
        save_password("gmail", "another", Kind::Custom).unwrap();

        assert!(matches!(make(folder.path(), "short", 1), Err(AppError::InvalidInput(_))));
        crate::app::store::entry(crate::app::SECRET_SERVICE, "gmail").unwrap().delete_credential().unwrap();
        assert!(matches!(make(folder.path(), PASSPHRASE, 1), Err(AppError::Inconsistent(_))));
        assert_eq!(folder.files().len(), 1);

        let missing = folder.0.join("unplugged");
        assert!(matches!(make(missing.to_str().unwrap(), PASSPHRASE, 1), Err(AppError::File { .. })));
        assert!(!missing.exists(), "a folder that is not there is not made: it may be a disk that is not connected");
    }

    #[test]
    fn a_copy_is_due_when_the_last_one_is_old_and_something_has_changed() {
        let folder = Folder::new();
        save_password("gmail", "s3cret", Kind::Custom).unwrap();
        assert!(due(&folder, 7), "there is none");

        made(make(folder.path(), PASSPHRASE, 10));
        save_password("gmail", "another", Kind::Custom).unwrap();
        assert!(!due(&folder, 7), "there is one of today");

        memory::days_later(6);
        assert!(!due(&folder, 7));
        assert!(due(&folder, 6));
    }

    #[test]
    fn an_old_copy_of_a_vault_that_has_not_changed_is_enough() {
        let folder = Folder::new();
        save_password("gmail", "s3cret", Kind::Custom).unwrap();
        made(make(folder.path(), PASSPHRASE, 10));
        memory::days_later(100);

        assert!(!due(&folder, 7));
    }

    #[test]
    fn a_copy_that_does_not_open_with_the_passphrase_is_not_the_last_copy() {
        let folder = Folder::new();
        save_password("gmail", "s3cret", Kind::Custom).unwrap();
        let (damaged, _) = made(make(folder.path(), PASSPHRASE, 10));
        let whole = std::fs::read_to_string(&damaged).unwrap();
        std::fs::write(&damaged, &whole[..whole.len() - 20]).unwrap();

        let (path, _) = made(make(folder.path(), PASSPHRASE, 10));
        assert!(matches!(make(folder.path(), PASSPHRASE, 10).unwrap(), Outcome::Unchanged(same) if same == path));

        let (path, _) = made(make(folder.path(), "another passphrase for them", 10));
        assert!(plan_import(&path, Some("another passphrase for them")).is_ok());
        assert_eq!(folder.files().len(), 3);
    }

    #[test]
    fn a_copy_dated_in_the_future_neither_stops_the_copies_nor_takes_the_place_of_one() {
        let folder = Folder::new();
        save_password("gmail", "s3cret", Kind::Custom).unwrap();
        memory::days_later(400);
        made(make(folder.path(), PASSPHRASE, 2));
        memory::days_later(0);
        assert!(due(&folder, 7));

        made(make(folder.path(), PASSPHRASE, 2));
        save_password("gmail", "another", Kind::Custom).unwrap();
        assert_eq!(made(make(folder.path(), PASSPHRASE, 2)).1, 0);

        assert_eq!(folder.files().len(), 3);
    }

    /// The folder may be one that others can write in.
    #[test]
    fn a_file_that_the_vault_did_not_make_does_not_pass_for_a_copy() {
        let folder = Folder::new();
        save_password("gmail", "s3cret", Kind::Custom).unwrap();
        let (genuine, _) = made(make(folder.path(), PASSPHRASE, 2));
        memory::days_later(30);
        save_password("gmail", "another", Kind::Custom).unwrap();
        let today = crate::app::display::date_utc(now());
        let day_of_the_copy = crate::app::display::date_utc(now() - 30 * 86_400);
        // The genuine one with another date, and one that has only the look of it.
        std::fs::copy(&genuine, genuine.replace(&day_of_the_copy, &today)).unwrap();
        let start = &genuine[..genuine.rfind('-').unwrap()];
        std::fs::write(format!("{start}-0123456789abcdef.apppass"), "apppass encrypted export 1\n").unwrap();

        // And the genuine one again, with the same number written in another way.
        let (start, generation) = start.rsplit_once('-').unwrap();
        let code = &genuine[genuine.rfind('-').unwrap()..];
        std::fs::copy(&genuine, format!("{start}-0{generation}{code}")).unwrap();

        assert!(due(&folder, 7), "none of them is the copy of this week");
        let Outcome::Made { deleted, strange, .. } = make(folder.path(), PASSPHRASE, 2).unwrap() else { panic!() };

        assert_eq!((deleted, strange), (0, 2));
        assert!(Path::new(&genuine).exists(), "they do not take the place of a genuine one");
        assert_eq!(folder.files().len(), 5);
    }

    #[test]
    fn another_passphrase_for_the_copies_is_a_reason_to_make_one() {
        let folder = Folder::new();
        save_password("gmail", "s3cret", Kind::Custom).unwrap();
        made(make(folder.path(), PASSPHRASE, 10));
        assert!(!is_due(folder.path(), PASSPHRASE, 7).unwrap());

        // The setting names another entry, or the entry has another password.
        let another = "another passphrase for them";
        assert!(is_due(folder.path(), another, 7).unwrap());
        made(make(folder.path(), another, 10));

        assert!(!is_due(folder.path(), another, 7).unwrap());
    }

    #[test]
    fn each_vault_has_its_own_copies() {
        let folder = Folder::new();
        save_password("gmail", "s3cret", Kind::Custom).unwrap();
        made(make(folder.path(), PASSPHRASE, 1));
        crate::app::vaults::create("work").unwrap();
        crate::app::vaults::select("work").unwrap();
        assert!(due(&folder, 7));
        save_password("vpn", "s3cret", Kind::Custom).unwrap();

        let (path, deleted) = made(make(folder.path(), PASSPHRASE, 1));

        assert!(path.contains("apppass-work-"), "{path}");
        assert_eq!((deleted, folder.files().len()), (0, 2));
    }
}
