//! `apppass backup`, and the copies of the vault that are made by themselves.

use super::output::{at_a_terminal, read_new_password};
use crate::app::backup::{self, Outcome};
use crate::app::display::printable;
use crate::app::error::{AppError, AppResult};
use crate::app::password::get_password_for_specify_app;
use crate::app::settings::{backup_every, backup_folder, backup_keep, backup_passphrase, Setting};
use zeroize::Zeroizing;

/// `apppass backup`: saves a copy now. What is not given is what the settings say, and a
/// passphrase that neither of the two gives is asked for.
pub(super) fn back_up(folder: Option<&str>, keep: Option<&str>, entry: Option<&str>) -> AppResult<()> {
    let folder = folder.map(String::from).or_else(backup_folder).ok_or_else(|| {
        AppError::InvalidInput(
            "it has to know where: use --to DIRECTORY, or set it for every time with \
             `apppass config backup-folder=DIRECTORY`"
                .to_string(),
        )
    })?;
    let keep = match keep {
        Some(copies) => Setting::BackupKeep.checked(copies)?.parse().unwrap_or(usize::MAX),
        None => backup_keep(),
    };
    let entry = entry.map(String::from).or_else(backup_passphrase);
    let passphrase = Zeroizing::new(match &entry {
        Some(entry) => get_password_for_specify_app(entry)?,
        None => read_new_password("Passphrase to encrypt the copy with")?,
    });

    match backup::make(&folder, &passphrase, keep)? {
        Outcome::Empty => println!("There is nothing to copy: no file was written."),
        Outcome::Unchanged(path) => println!("The vault has not changed since the last copy, '{}'.", printable(&path)),
        Outcome::Made { path, summary, deleted, not_deleted, strange } => {
            let left_out = match summary.temporary_left_out {
                0 => String::new(),
                n => format!(" ({n} temporary left out)"),
            };
            println!("{} passwords saved in '{}', encrypted{left_out}.", summary.exported, printable(&path));
            if deleted > 0 {
                println!("Old copies deleted: {deleted}.");
            }
            say_what_was_left(not_deleted, strange);
            if let Some(entry) = entry {
                println!(
                    "It opens with the password of '{}'. Keep that password somewhere else too: if the vault is lost, \
                     the copies cannot be opened without it.",
                    printable(&entry)
                );
            }
        }
    }
    Ok(())
}

/// Saves the copy that the settings ask for, if it is time. It follows a command that did what
/// it was asked to: what goes wrong here is said, and is not a failure of that command.
pub(super) fn back_up_if_due() {
    if let Err(error) = try_to_back_up() {
        eprintln!("Note: the copy of the vault was not made: {error}");
    }
}

fn try_to_back_up() -> AppResult<()> {
    let Some(days) = backup_every()? else {
        return Ok(());
    };
    let not_set = |setting: Setting| AppError::InvalidInput(format!("the setting {} is not set", setting.name()));
    let folder = backup_folder().ok_or_else(|| not_set(Setting::BackupFolder))?;
    let entry = backup_passphrase().ok_or_else(|| not_set(Setting::BackupPassphrase))?;
    let passphrase = Zeroizing::new(get_password_for_specify_app(&entry)?);
    if !backup::is_due(&folder, &passphrase, days)? {
        return Ok(());
    }
    let outcome = backup::make(&folder, &passphrase, backup_keep())?;
    if let Outcome::Made { path, not_deleted, strange, .. } = outcome {
        if at_a_terminal() {
            eprintln!("(a copy of the vault was saved in '{}')", printable(&path));
        }
        say_what_was_left(not_deleted, strange);
    }
    Ok(())
}

fn say_what_was_left(not_deleted: usize, strange: usize) {
    if not_deleted > 0 {
        eprintln!("Note: old copies that could not be deleted: {not_deleted}.");
    }
    if strange > 0 {
        eprintln!(
            "Note: files called like the copies of this vault that it did not make, or that were changed since: \
             {strange}. They do not count as copies, and they were left where they are."
        );
    }
}
