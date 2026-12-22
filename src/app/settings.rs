//! The settings: what the user chooses once instead of saying it in every command.
//!
//! Each setting is one entry among what apppass records for itself in the credential store
//! (see [`crate::app::META_SERVICE`]). A value is checked when it is set, and checked again
//! when it is read: something stored there by an older version, or by another program, that
//! is not valid counts as not set, and the default applies.

use crate::app::clipboard::{parse_clear_after, DEFAULT_CLEAR_AFTER, MAX_CLEAR_AFTER, MIN_CLEAR_AFTER};
use crate::app::display::printable;
use crate::app::error::{AppError, AppResult};
use crate::app::generator::{Recipe, AMBIGUOUS, DEFAULT_SYMBOLS};
use crate::app::keyring::{
    set_setting, setting, unset_setting, AUTO_LOCK_SETTING, HISTORY_LIMIT, PASSWORD_LENGTH_SETTING,
    TRASH_RETENTION_SECONDS,
};
use crate::app::limits::{
    parse_auto_lock, parse_length, DEFAULT_AUTO_LOCK_SECONDS, DEFAULT_PASSWORD_LENGTH, MAX_AUTO_LOCK_SECONDS,
    MAX_PASSWORD_LENGTH, MIN_AUTO_LOCK_SECONDS, MIN_PASSWORD_LENGTH,
};

/// Under this key a vault keeps what tells its copies from those of another computer (see
/// `app::backup`).
pub const BACKUP_ID: &str = "backup_id";
/// Under this one, the key that proves that a copy is one of its own.
pub const BACKUP_KEY: &str = "backup_key";
/// And under this one, what tells whether the last copy opens with a given passphrase.
pub const BACKUP_PASSPHRASE_USED: &str = "backup_passphrase_used";
/// Most previous passwords that can be kept for an entry.
pub const MAX_HISTORY: usize = 20;
/// Longest a deleted entry can be kept in the trash, in days.
pub const MAX_TRASH_DAYS: u64 = 365;

const SECONDS_IN_A_DAY: u64 = 24 * 60 * 60;

use crate::app::rotation::parse_interval;

/// Something the user can set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Setting {
    /// Length of generated passwords.
    Length,
    /// Symbols in generated passwords: `off`, `on` for the usual ones, or the ones to use.
    Symbols,
    /// Whether generated passwords leave out the characters that look alike.
    NoAmbiguous,
    /// Seconds a copied password stays on the clipboard.
    ClipboardTimeout,
    /// Seconds without input after which the interactive interface locks; 0 is never.
    AutoLock,
    /// Previous passwords kept for each entry; 0 keeps none.
    History,
    /// Days a deleted entry stays in the trash; 0 destroys it at once.
    TrashDays,
    /// The folder where the copies of the vault are saved.
    BackupFolder,
    /// The entry whose password encrypts the copies.
    BackupPassphrase,
    /// How often a copy is made by itself.
    BackupEvery,
    /// Copies that are kept.
    BackupKeep,
}

/// What a setting that has nothing says.
const NONE: &str = "none";
/// Copies of the vault kept when the user has not chosen.
const DEFAULT_COPIES: usize = 10;
/// Most copies of the vault that can be kept.
const MAX_COPIES: u64 = 365;

impl Setting {
    /// Every setting, in the order they are listed.
    pub const ALL: [Setting; 11] = [
        Setting::Length,
        Setting::Symbols,
        Setting::NoAmbiguous,
        Setting::ClipboardTimeout,
        Setting::AutoLock,
        Setting::History,
        Setting::TrashDays,
        Setting::BackupFolder,
        Setting::BackupPassphrase,
        Setting::BackupEvery,
        Setting::BackupKeep,
    ];

    /// The name the user gives it.
    pub fn name(self) -> &'static str {
        match self {
            Setting::Length => "length",
            Setting::Symbols => "symbols",
            Setting::NoAmbiguous => "no-ambiguous",
            Setting::ClipboardTimeout => "clipboard-timeout",
            Setting::AutoLock => "auto-lock",
            Setting::History => "history",
            Setting::TrashDays => "trash-days",
            Setting::BackupFolder => "backup-folder",
            Setting::BackupPassphrase => "backup-passphrase",
            Setting::BackupEvery => "backup-every",
            Setting::BackupKeep => "backup-keep",
        }
    }

    /// Whether something is stored for this setting that cannot be read or trusted.
    fn cannot_be_read(self) -> bool {
        crate::app::keyring::stored_setting(self.key()) == crate::app::keyring::StoredSetting::NotReadable
    }

    /// The keys under which the settings are stored, and with them what the vault keeps for
    /// itself in the same way.
    pub fn stored_keys() -> impl Iterator<Item = &'static str> {
        Self::ALL.into_iter().map(Setting::key).chain([BACKUP_ID, BACKUP_KEY, BACKUP_PASSPHRASE_USED])
    }

    /// The key under which it is stored.
    fn key(self) -> &'static str {
        match self {
            Setting::Length => PASSWORD_LENGTH_SETTING,
            Setting::Symbols => "symbols",
            Setting::NoAmbiguous => "no_ambiguous",
            Setting::ClipboardTimeout => "clipboard_timeout",
            Setting::AutoLock => AUTO_LOCK_SETTING,
            Setting::History => "history",
            Setting::TrashDays => "trash_days",
            Setting::BackupFolder => "backup_folder",
            Setting::BackupPassphrase => "backup_passphrase",
            Setting::BackupEvery => "backup_every",
            Setting::BackupKeep => "backup_keep",
        }
    }

    /// What it is and which values it takes, in a sentence.
    pub fn describe(self) -> String {
        match self {
            Setting::Length => {
                format!("Length of generated passwords, from {MIN_PASSWORD_LENGTH} to {MAX_PASSWORD_LENGTH}")
            }
            Setting::Symbols => {
                format!("Symbols in generated passwords: off, on ({DEFAULT_SYMBOLS}) or the symbols to use")
            }
            Setting::NoAmbiguous => {
                format!("Leave the characters that look alike ({AMBIGUOUS}) out of generated passwords: on or off")
            }
            Setting::ClipboardTimeout => {
                format!("Seconds a copied password stays on the clipboard, from {MIN_CLEAR_AFTER} to {MAX_CLEAR_AFTER}")
            }
            Setting::AutoLock => format!(
                "Seconds without input after which the interactive interface locks, from \
                 {MIN_AUTO_LOCK_SECONDS} to {MAX_AUTO_LOCK_SECONDS}, or 0 for never"
            ),
            Setting::History => {
                format!("Previous passwords kept for each application, from 0 (none) to {MAX_HISTORY}")
            }
            Setting::TrashDays => {
                format!("Days a deleted application stays in the trash, from 0 (destroyed at once) to {MAX_TRASH_DAYS}")
            }
            Setting::BackupFolder => "Folder where the copies of the vault are saved, or none".to_string(),
            Setting::BackupPassphrase => {
                "Application whose password encrypts the copies of the vault, or none".to_string()
            }
            Setting::BackupEvery => {
                "How often a copy is made by itself: a number followed by d, w or y, or never".to_string()
            }
            Setting::BackupKeep => format!("Copies of the vault that are kept, from 1 to {MAX_COPIES}"),
        }
    }

    /// The value it has when the user has not set it.
    pub fn default_value(self) -> String {
        match self {
            Setting::Length => DEFAULT_PASSWORD_LENGTH.to_string(),
            Setting::Symbols | Setting::NoAmbiguous => "off".to_string(),
            Setting::ClipboardTimeout => DEFAULT_CLEAR_AFTER.to_string(),
            Setting::AutoLock => DEFAULT_AUTO_LOCK_SECONDS.to_string(),
            Setting::History => HISTORY_LIMIT.to_string(),
            Setting::TrashDays => (TRASH_RETENTION_SECONDS / SECONDS_IN_A_DAY).to_string(),
            Setting::BackupFolder | Setting::BackupPassphrase => NONE.to_string(),
            Setting::BackupEvery => "never".to_string(),
            Setting::BackupKeep => DEFAULT_COPIES.to_string(),
        }
    }

    /// The setting called `name`.
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidInput`], naming the settings that exist.
    pub fn named(name: &str) -> AppResult<Self> {
        Self::ALL.into_iter().find(|setting| setting.name() == name).ok_or_else(|| {
            AppError::InvalidInput(format!(
                "'{}' is not a setting: the settings are {}",
                printable(name),
                Self::ALL.map(Setting::name).join(", ")
            ))
        })
    }

    /// `value` as it is stored for this setting, if it is one it can take.
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidInput`] saying which values the setting takes.
    pub fn checked(self, value: &str) -> AppResult<String> {
        let value = value.trim();
        let refused = || {
            AppError::InvalidInput(format!(
                "'{}' is not a value for {}. {}",
                printable(value),
                self.name(),
                self.describe()
            ))
        };
        let within = |most: u64| value.parse::<u64>().ok().filter(|number| *number <= most).ok_or_else(refused);
        match self {
            Setting::Length => parse_length(value).map(|length| length.to_string()),
            Setting::ClipboardTimeout => parse_clear_after(value).map(|seconds| seconds.to_string()),
            Setting::AutoLock => parse_auto_lock(value).map(|seconds| seconds.to_string()),
            Setting::History => within(MAX_HISTORY as u64).map(|kept| kept.to_string()),
            Setting::TrashDays => within(MAX_TRASH_DAYS).map(|days| days.to_string()),
            Setting::NoAmbiguous => {
                switch(value).map(|on| if on { "on" } else { "off" }.to_string()).ok_or_else(refused)
            }
            Setting::Symbols => match switch(value) {
                Some(true) => Ok("on".to_string()),
                Some(false) => Ok("off".to_string()),
                // Anything else must be a set of symbols.
                None => Recipe::new(Some(value), false).map(|_| value.to_string()).map_err(|_| refused()),
            },
            Setting::BackupFolder | Setting::BackupPassphrase if value.eq_ignore_ascii_case(NONE) => {
                Ok(NONE.to_string())
            }
            Setting::BackupFolder if std::path::Path::new(value).is_absolute() => Ok(value.to_string()),
            Setting::BackupFolder => Err(refused()),
            Setting::BackupPassphrase => crate::app::names::validate(value).map(|_| value.to_string()),
            Setting::BackupEvery => {
                let days = parse_interval(value).map_err(|_| refused())?;
                Ok(days.map_or("never".to_string(), |days| format!("{days}d")))
            }
            Setting::BackupKeep => {
                within(MAX_COPIES).and_then(|kept| if kept == 0 { Err(refused()) } else { Ok(kept.to_string()) })
            }
        }
    }

    /// `value`, if the copies of the vault could be made with it. They are made when nobody is
    /// looking, so what can be known now is not left for then.
    fn would_work(self, value: &str) -> AppResult<String> {
        let refused = |why: String| Err(AppError::InvalidInput(why));
        match self {
            Setting::BackupFolder if !value.trim().eq_ignore_ascii_case(NONE) => {
                // The next command may run in another folder.
                let folder = std::path::absolute(value.trim()).unwrap_or_default();
                match folder.to_str() {
                    Some(folder) if std::path::Path::new(folder).is_dir() => Ok(folder.to_string()),
                    _ => refused(format!("'{}' is not a folder that is there", printable(value.trim()))),
                }
            }
            Setting::BackupPassphrase if !value.trim().eq_ignore_ascii_case(NONE) => {
                let passphrase = crate::app::password::get_password_for_specify_app(value.trim())?;
                crate::app::seal::check_new_password("password that encrypts the copies", &passphrase)?;
                Ok(value.to_string())
            }
            Setting::BackupEvery if parse_interval(value).is_ok_and(|days| days.is_some()) => {
                match [Setting::BackupFolder, Setting::BackupPassphrase].into_iter().find(|s| s.value() == NONE) {
                    Some(missing) => refused(format!("set {} first: {}", missing.name(), missing.describe())),
                    None => Ok(value.to_string()),
                }
            }
            _ => Ok(value.to_string()),
        }
    }

    /// The value in effect: the one that was set, or the default if none was, or if what is
    /// stored is not a value the setting can take.
    pub fn value(self) -> String {
        setting(self.key()).and_then(|stored| self.checked(&stored).ok()).unwrap_or_else(|| self.default_value())
    }

    /// Sets it to `value` and returns the value as stored.
    ///
    /// # Errors
    ///
    /// Those of [`Setting::checked`], in which case nothing changes; [`AppError::Store`] if
    /// the credential store fails. For the copies of the vault, also what would keep them from
    /// being made.
    pub fn set(self, value: &str) -> AppResult<String> {
        let value = self.checked(&self.would_work(value)?)?;
        set_setting(self.key(), &value)?;
        Ok(value)
    }

    /// Puts the default back.
    pub fn reset(self) -> AppResult<()> {
        unset_setting(self.key())
    }
}

/// `on`/`off` as people write it.
fn switch(value: &str) -> Option<bool> {
    match value.to_lowercase().as_str() {
        "on" | "yes" | "true" => Some(true),
        "off" | "no" | "false" => Some(false),
        _ => None,
    }
}

/// The symbols that generated passwords use according to the settings, if any.
pub fn configured_symbols() -> Option<String> {
    match Setting::Symbols.value().as_str() {
        "off" => None,
        "on" => Some(DEFAULT_SYMBOLS.to_string()),
        set => Some(set.to_string()),
    }
}

/// Whether the settings leave the characters that look alike out of generated passwords.
pub fn configured_no_ambiguous() -> bool {
    Setting::NoAmbiguous.value() == "on"
}

/// How long a copied password stays on the clipboard, in seconds.
pub fn configured_clear_after() -> u64 {
    Setting::ClipboardTimeout.value().parse().unwrap_or(DEFAULT_CLEAR_AFTER)
}

/// How many previous passwords are kept for each entry.
///
/// If something is stored for it that cannot be read or trusted, the most that can be kept:
/// the default could be less than what the user chose, and the rest would be destroyed.
pub fn history_limit() -> usize {
    if Setting::History.cannot_be_read() {
        return MAX_HISTORY;
    }
    Setting::History.value().parse().unwrap_or(HISTORY_LIMIT)
}

/// Where the copies of the vault are saved, if it has been chosen.
#[cfg(feature = "console")]
pub fn backup_folder() -> Option<String> {
    Some(Setting::BackupFolder.value()).filter(|folder| folder != NONE)
}

/// The entry whose password encrypts the copies of the vault, if it has been chosen.
#[cfg(feature = "console")]
pub fn backup_passphrase() -> Option<String> {
    Some(Setting::BackupPassphrase.value()).filter(|entry| entry != NONE)
}

/// Every how many days a copy of the vault is made by itself. `None` if none is.
///
/// # Errors
///
/// [`AppError::Inconsistent`] if something is stored for it that cannot be read or trusted: to
/// take it for `never` would leave the user without the copies that they believe they have.
#[cfg(feature = "console")]
pub fn backup_every() -> AppResult<Option<u32>> {
    if Setting::BackupEvery.cannot_be_read() {
        return Err(AppError::Inconsistent("the setting backup-every cannot be read: set it again".to_string()));
    }
    parse_interval(&Setting::BackupEvery.value())
}

/// How many copies of the vault are kept. As with [`history_limit`], the most that can be kept
/// if what is stored for it cannot be read or trusted.
#[cfg(feature = "console")]
pub fn backup_keep() -> usize {
    if Setting::BackupKeep.cannot_be_read() {
        return MAX_COPIES as usize;
    }
    Setting::BackupKeep.value().parse().unwrap_or(DEFAULT_COPIES)
}

/// How many days a deleted entry stays in the trash. As with [`history_limit`], the longest
/// that it can stay if what is stored for it cannot be read or trusted.
pub fn trash_days() -> u64 {
    if Setting::TrashDays.cannot_be_read() {
        return MAX_TRASH_DAYS;
    }
    Setting::TrashDays.value().parse().unwrap_or(TRASH_RETENTION_SECONDS / SECONDS_IN_A_DAY)
}

/// How long a deleted entry stays in the trash, in seconds.
pub fn trash_retention_seconds() -> u64 {
    trash_days() * SECONDS_IN_A_DAY
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::teststore::memory;

    #[test]
    fn every_setting_starts_at_its_default_and_the_default_is_a_value_it_takes() {
        memory::fresh();

        for setting in Setting::ALL {
            assert_eq!(setting.value(), setting.default_value(), "{}", setting.name());
            assert_eq!(setting.checked(&setting.default_value()).unwrap(), setting.default_value());
        }
    }

    #[test]
    fn a_setting_is_found_by_the_name_it_shows() {
        for setting in Setting::ALL {
            assert_eq!(Setting::named(setting.name()).unwrap(), setting);
        }
        assert!(matches!(Setting::named("colour"), Err(AppError::InvalidInput(_))));
        assert!(matches!(Setting::named("Length"), Err(AppError::InvalidInput(_))), "names are written as shown");
    }

    #[test]
    fn a_value_is_stored_and_read_back_and_the_default_can_be_put_back() {
        memory::fresh();

        assert_eq!(Setting::History.set(" 3 ").unwrap(), "3");
        assert_eq!(history_limit(), 3);

        Setting::History.reset().unwrap();
        assert_eq!(history_limit(), HISTORY_LIMIT);
        Setting::History.reset().unwrap(); // putting the default back twice is not an error
    }

    #[test]
    fn values_outside_what_a_setting_takes_are_refused_and_change_nothing() {
        memory::fresh();
        let refused = [
            (Setting::Length, "7"),
            (Setting::Length, "129"),
            (Setting::ClipboardTimeout, "0"),
            (Setting::ClipboardTimeout, "601"),
            (Setting::AutoLock, "5"),
            (Setting::History, "21"),
            (Setting::History, "-1"),
            (Setting::TrashDays, "366"),
            (Setting::TrashDays, "a week"),
            (Setting::NoAmbiguous, "sometimes"),
            (Setting::Symbols, "abc"),
            (Setting::Symbols, ""),
        ];

        for (setting, value) in refused {
            assert!(matches!(setting.set(value), Err(AppError::InvalidInput(_))), "{} = {value:?}", setting.name());
            assert_eq!(setting.value(), setting.default_value());
        }
    }

    #[test]
    fn the_limits_themselves_are_accepted() {
        memory::fresh();

        assert_eq!(Setting::History.set("0").unwrap(), "0");
        assert_eq!(Setting::History.set(&MAX_HISTORY.to_string()).unwrap(), MAX_HISTORY.to_string());
        assert_eq!(Setting::TrashDays.set("0").unwrap(), "0");
        assert_eq!(trash_retention_seconds(), 0);
        assert_eq!(Setting::AutoLock.set("0").unwrap(), "0", "never");
    }

    #[test]
    fn switches_are_written_as_people_write_them() {
        memory::fresh();

        for (written, stored) in [("on", "on"), ("YES", "on"), ("true", "on"), ("Off", "off"), ("no", "off")] {
            assert_eq!(Setting::NoAmbiguous.set(written).unwrap(), stored);
        }
        assert!(!configured_no_ambiguous());
    }

    #[test]
    fn the_symbols_are_off_the_usual_ones_or_the_ones_chosen() {
        memory::fresh();
        assert_eq!(configured_symbols(), None);

        Setting::Symbols.set("on").unwrap();
        assert_eq!(configured_symbols().as_deref(), Some(DEFAULT_SYMBOLS));

        Setting::Symbols.set("#-").unwrap();
        assert_eq!(configured_symbols().as_deref(), Some("#-"));

        Setting::Symbols.set("off").unwrap();
        assert_eq!(configured_symbols(), None);
    }

    #[test]
    fn a_stored_value_that_is_not_valid_counts_as_not_set() {
        memory::fresh();
        set_setting(Setting::History.key(), "lots").unwrap();
        set_setting(Setting::ClipboardTimeout.key(), "99999").unwrap();

        assert_eq!(history_limit(), HISTORY_LIMIT);
        assert_eq!(configured_clear_after(), DEFAULT_CLEAR_AFTER);
    }

    #[test]
    fn the_existing_settings_keep_the_keys_they_were_stored_under() {
        // Vaults made before this module have these two. They must still be read.
        memory::fresh();
        set_setting(PASSWORD_LENGTH_SETTING, "40").unwrap();
        set_setting(AUTO_LOCK_SETTING, "120").unwrap();

        assert_eq!(Setting::Length.value(), "40");
        assert_eq!(Setting::AutoLock.value(), "120");
    }
}
