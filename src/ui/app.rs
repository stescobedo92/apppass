#[cfg(feature = "console")]
pub(super) mod audit;
pub(super) mod entry;
#[cfg(feature = "console")]
pub(super) mod sync;
pub(super) mod vaults;

use crate::app::details::{parse_tags, DetailsChange};
use crate::app::generator::{Recipe, DEFAULT_SYMBOLS};
use crate::app::index::{Kind, Record, Trashed};
use crate::app::keyring::{
    change_details, create_password, empty_trash, get_from_keyring, has_any_passwords, has_auto_passwords,
    has_custom_passwords, move_to_trash, previous_password, record_for, records, rename_and_replace, restore_trashed,
    roll_back, set_setting, trash, Disposal, PASSWORD_LENGTH_SETTING,
};
use crate::app::settings::{configured_clear_after, configured_no_ambiguous, configured_symbols, trash_days};
use crossterm::event::{KeyCode, KeyEvent};
use std::io;
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

/// How often the running TUI removes temporary passwords that have expired.
const SWEEP_INTERVAL: Duration = Duration::from_secs(1);

/// Application modes
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Mode {
    /// Main menu
    Menu,
    /// Create new password (auto-generated)
    Create,
    /// Create custom password (user-specified)
    CreateCustom,
    /// List all passwords
    List,
    /// Update auto-generated password (change app name only, regenerates password)
    UpdateAuto,
    /// Update custom password (change app name and/or password)
    UpdateCustom,
    /// Delete password
    Delete,
    /// View single password
    View,
    /// Generate OTP
    GenerateOTP,
    /// Generate memorizable password
    Memorizable,
    /// Export passwords
    Export,
    /// Import passwords
    Import,
    /// Settings (password length configuration)
    Settings,
    /// Auto-lock (idle time after which the interface closes)
    AutoLock,
    /// Edit what is recorded about the entry being viewed (user name, address, tags, notes)
    Details,
    /// The passwords the entry being viewed had before the current one
    History,
    /// The deleted entries that can still be restored
    Trash,
    /// The vault is locked: its master password is asked for
    Unlock,
    /// Set, change or remove the master password
    MasterPassword,
    /// The passwords that should be changed, and why
    #[cfg(feature = "console")]
    Audit,
    /// Bring the vault and a file to the same state
    #[cfg(feature = "console")]
    Sync,
    /// The vaults that there are, to choose one or create another
    Vaults,
    /// The other secrets of the entry being viewed
    Secrets,
    /// Keep the seed of the one-time codes of the entry being viewed
    Seed,
    /// Give another name to the entry being viewed
    Rename,
}

/// An entry of the main menu.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum MenuItem {
    Create,
    CreateCustom,
    List,
    UpdateAuto,
    UpdateCustom,
    Delete,
    Temporary,
    Memorizable,
    Export,
    Import,
    Length,
    AutoLock,
    Trash,
    MasterPassword,
    #[cfg(feature = "console")]
    Audit,
    #[cfg(feature = "console")]
    Sync,
    Vaults,
    Exit,
}

/// The main menu, in order.
pub const MENU: &[MenuItem] = &[
    MenuItem::Create,
    MenuItem::CreateCustom,
    MenuItem::List,
    MenuItem::UpdateAuto,
    MenuItem::UpdateCustom,
    MenuItem::Delete,
    MenuItem::Temporary,
    MenuItem::Memorizable,
    MenuItem::Export,
    MenuItem::Import,
    MenuItem::Length,
    MenuItem::AutoLock,
    MenuItem::Trash,
    MenuItem::MasterPassword,
    #[cfg(feature = "console")]
    MenuItem::Audit,
    #[cfg(feature = "console")]
    MenuItem::Sync,
    MenuItem::Vaults,
    MenuItem::Exit,
];

/// The fields of the details form, in the order they are walked.
pub const DETAIL_FIELDS: [&str; 5] =
    ["User name", "Address", "Tags (separated by commas)", "Notes (F3: line break)", "Change it every (90d, 12w, 1y)"];
/// Position of the notes among [`DETAIL_FIELDS`]: the only field that can have several lines.
pub const NOTES_FIELD: usize = 3;

/// Something that destroys a password and therefore waits for an explicit "y".
#[derive(Debug, Clone, PartialEq)]
pub enum Pending {
    /// Delete the password of this application
    Delete(String),
    /// Replace the password of `from` with a newly generated one, under the name `to`
    Regenerate { from: String, to: String },
    /// Make previous password `number` of this application its current one again
    RollBack { name: String, number: usize },
    /// Destroy everything in the trash
    EmptyTrash,
    /// Remove the master password: everything is stored unencrypted again
    RemoveMasterPassword,
    /// Destroy one of the other secrets of the entry `name`
    DestroySecret { name: String, secret: String },
    /// Destroy the seed of the one-time codes of this application
    DestroySeed(String),
    /// Ask someone else about the leaked passwords
    #[cfg(feature = "console")]
    LookForLeaks,
}

/// Input field for forms. It may hold a password, so its text is wiped when it is cleared or
/// dropped, it cannot be cloned, and its `Debug` form does not include the text.
pub struct InputField {
    pub value: String,
    /// Position of the cursor, counted in characters (not bytes) from the start of `value`.
    pub cursor_position: usize,
}

impl InputField {
    pub fn new() -> Self {
        Self { value: String::new(), cursor_position: 0 }
    }

    /// Does what `key` does in any field: type, delete or move. Any other key does nothing.
    pub fn edit(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char(c) => self.insert_char(c),
            KeyCode::Backspace => self.delete_char(),
            KeyCode::Left => self.move_cursor_left(),
            KeyCode::Right => self.move_cursor_right(),
            _ => {}
        }
    }

    /// Replaces the text and puts the cursor at its end.
    pub fn set(&mut self, value: String) {
        self.value.zeroize();
        self.cursor_position = value.chars().count();
        self.value = value;
    }

    /// Byte offset of the character at position `characters`, or the end of the text.
    ///
    /// A `String` is indexed in bytes and a character can take up to four, so the cursor
    /// position cannot be used as an index directly: doing so splits a character in two.
    fn byte_offset(&self, characters: usize) -> usize {
        self.value.char_indices().nth(characters).map_or(self.value.len(), |(offset, _)| offset)
    }

    pub fn insert_char(&mut self, c: char) {
        let at = self.byte_offset(self.cursor_position);
        self.value.insert(at, c);
        self.cursor_position += 1;
    }

    pub fn delete_char(&mut self) {
        if self.cursor_position > 0 {
            let at = self.byte_offset(self.cursor_position - 1);
            self.value.remove(at);
            self.cursor_position -= 1;
        }
    }

    pub fn clear(&mut self) {
        self.value.zeroize();
        self.cursor_position = 0;
    }

    pub fn move_cursor_left(&mut self) {
        if self.cursor_position > 0 {
            self.cursor_position -= 1;
        }
    }

    pub fn move_cursor_right(&mut self) {
        if self.cursor_position < self.value.chars().count() {
            self.cursor_position += 1;
        }
    }

    /// The text before the cursor.
    pub fn before_cursor(&self) -> &str {
        &self.value[..self.byte_offset(self.cursor_position)]
    }

    /// Screen column of the cursor: the width of the text before it. Some characters are two
    /// cells wide and some are none, so this is neither the byte nor the character count.
    pub fn cursor_column(&self) -> u16 {
        ratatui::text::Line::from(self.before_cursor()).width().min(u16::MAX as usize) as u16
    }
}

impl Drop for InputField {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

impl std::fmt::Debug for InputField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InputField")
            .field("value", &"<hidden>")
            .field("cursor_position", &self.cursor_position)
            .finish()
    }
}

/// What to tell the user after an export that wrote `path`. A plain-text file that could not
/// be made private is not reported as a success like any other: it does not start with the
/// mark that the screens draw in green.
fn export_status(summary: &crate::app::transfer::ExportSummary, path: &str) -> String {
    match (summary.encrypted, summary.private) {
        (true, _) => {
            format!("✓ {} passwords exported to '{}', encrypted with your passphrase", summary.exported, path)
        }
        (false, true) => {
            format!("✓ {} passwords exported in PLAIN TEXT to '{}': keep that file safe", summary.exported, path)
        }
        (false, false) => format!(
            "! {} passwords exported in PLAIN TEXT to '{}', which could not be made readable only by you: it \
             has the permissions of its folder. Move it somewhere only you can open, or export with a passphrase",
            summary.exported, path
        ),
    }
}

/// The name the interface uses for each kind of password
fn kind_label(kind: Kind) -> &'static str {
    match kind {
        Kind::Auto => "auto",
        Kind::Custom => "custom",
        Kind::Temporary => "temporary",
    }
}

/// An application in a list. The password is deliberately not here: lists only show names,
/// and a password is read from the vault at the moment it is viewed, copied or edited.
#[derive(Debug, Clone)]
pub struct PasswordEntry {
    pub app_name: String,
    #[allow(dead_code)]
    pub password_type: String, // "auto", "custom" or "temporary"
    /// Who signs in and the tags, as shown next to the name. Empty when neither is recorded.
    pub summary: String,
}

/// How many entries a page key moves the selection of a list.
const PAGE: usize = 10;

/// Main application state
pub struct App {
    /// Current mode
    pub mode: Mode,
    /// Should quit flag
    pub should_quit: bool,
    /// Selected menu item
    pub selected_menu: usize,
    /// Input field for app name
    pub app_name_input: InputField,
    /// Input field for password
    pub password_input: InputField,
    /// Input field for password length
    pub length_input: InputField,
    /// The applications shown in the current list: the ones loaded that the search finds
    pub password_list: Vec<PasswordEntry>,
    /// The applications loaded for the current list, before the search narrows them
    loaded: Vec<Record>,
    /// What the list is being searched for
    pub search: InputField,
    /// Whether the keys are going into the search instead of acting on the list
    pub searching: bool,
    /// First row drawn of the list on screen. The screens keep it between two draws, so that
    /// a list scrolls only when the selection would leave it.
    pub list_offset: std::cell::Cell<usize>,
    /// Selected item in list
    pub selected_list_item: usize,
    /// Status message
    pub status_message: String,
    /// Active input field (0 = app name, 1 = password/length)
    pub active_input: usize,
    /// Default password length for auto-generation
    pub default_password_length: usize,
    /// Whether we are in editing mode (for Update screens)
    pub is_editing: bool,
    /// When expired temporary passwords are removed next
    next_sweep: Instant,
    /// Idle time after which the interface closes; `None` when auto-lock is off
    pub auto_lock: Option<Duration>,
    /// When the last key was pressed
    pub last_activity: Instant,
    /// Set when the interface closed because nobody was using it
    pub closed_for_inactivity: bool,
    /// A destructive action that has been asked for and not yet confirmed
    pub pending: Option<Pending>,
    /// The password being viewed, held only while its screen is open
    pub viewed: Option<Zeroizing<String>>,
    /// What is recorded about the entry being viewed, held only while its screen is open
    pub viewed_record: Option<Record>,
    /// The fields of the details form, in the order of [`DETAIL_FIELDS`]
    pub detail_inputs: [InputField; DETAIL_FIELDS.len()],
    /// Selected previous password in the history screen: 0 is the most recent
    pub selected_version: usize,
    /// Whether generated passwords have symbols (F3 in the create screen)
    pub with_symbols: bool,
    /// The symbols they have then: the ones of the settings, or the usual ones
    symbol_set: String,
    /// Whether generated passwords leave out the characters that look alike (F4)
    pub no_ambiguous: bool,
    /// The deleted entries shown in the trash screen, the most recently deleted first
    pub trash_list: Vec<Trashed>,
    /// Selected entry in the trash screen
    pub selected_trash: usize,
    /// Whether the password on screen (viewed or being typed) is shown instead of masked
    pub reveal: bool,
    /// The current master password, typed again before it is changed or removed
    pub current_master_input: InputField,
    /// The screen that the entry being viewed was opened from, where leaving it leads
    back: Mode,
    /// What the audit found, held only while its screen is open
    #[cfg(feature = "console")]
    pub audited: Option<crate::app::audit::Audit>,
    /// Selected row of what the audit found, or of what the last synchronisation did
    #[cfg(feature = "console")]
    pub selected_line: usize,
    /// What the last synchronisation did, one line for each entry
    #[cfg(feature = "console")]
    pub synced: Vec<String>,
    /// The vaults that there are, the default one first
    pub vault_list: Vec<String>,
    /// Selected vault in their list
    pub selected_vault: usize,
    /// Selected secret of the entry being viewed
    pub selected_secret: usize,
    /// The secret on the screen, held only while it is
    pub shown_secret: Option<Zeroizing<String>>,
    /// The secret whose value is being typed again; `None` if it is a new one
    pub changing: Option<String>,
}

/// The screen on which the vault in use is opened, and what to say there. One with a master
/// password starts locked: nothing else can be done first. If it cannot be found out whether it
/// has one, it is not opened as if it had none.
fn first_screen() -> (Mode, String) {
    match crate::app::lock::is_locked() {
        Ok(false) => (Mode::Menu, String::new()),
        Ok(true) => (Mode::Unlock, String::new()),
        Err(e) => (Mode::Unlock, format!("✗ Error: {}", e)),
    }
}

/// Whether the vault opens when the computer recognises its user, and they are in front of it:
/// from another computer the question would be on a screen that nobody is looking at.
pub fn the_computer_can_open_it() -> bool {
    std::env::var_os("SSH_CONNECTION").is_none() && crate::app::lock::has_biometrics().unwrap_or(false)
}

impl App {
    /// Creates a new App instance
    pub fn new() -> Self {
        // What has been in the trash for longer than it is kept is destroyed now.
        crate::app::keyring::purge_old_trash();

        // Load default password length from keyring (persistent setting)
        let default_password_length = crate::app::limits::configured_length();

        let (mode, status_message) = first_screen();

        Self {
            mode,
            should_quit: false,
            selected_menu: 0,
            app_name_input: InputField::new(),
            password_input: InputField::new(),
            length_input: InputField::new(),
            password_list: Vec::new(),
            loaded: Vec::new(),
            search: InputField::new(),
            searching: false,
            list_offset: std::cell::Cell::new(0),
            selected_list_item: 0,
            default_password_length,
            status_message,
            active_input: 0,
            is_editing: false,
            next_sweep: Instant::now(),
            auto_lock: crate::app::limits::configured_auto_lock(),
            last_activity: Instant::now(),
            closed_for_inactivity: false,
            pending: None,
            viewed: None,
            viewed_record: None,
            detail_inputs: std::array::from_fn(|_| InputField::new()),
            selected_version: 0,
            with_symbols: configured_symbols().is_some(),
            symbol_set: configured_symbols().unwrap_or_else(|| DEFAULT_SYMBOLS.to_string()),
            no_ambiguous: configured_no_ambiguous(),
            trash_list: Vec::new(),
            selected_trash: 0,
            reveal: false,
            current_master_input: InputField::new(),
            back: Mode::List,
            #[cfg(feature = "console")]
            audited: None,
            #[cfg(feature = "console")]
            selected_line: 0,
            #[cfg(feature = "console")]
            synced: Vec::new(),
            vault_list: Vec::new(),
            selected_vault: 0,
            selected_secret: 0,
            shown_secret: None,
            changing: None,
        }
    }

    /// Called on every pass of the event loop. Temporary passwords expire while the TUI is
    /// open, so they are removed here instead of only at start-up.
    pub fn tick(&mut self) {
        self.tick_at(Instant::now());
    }

    /// [`App::tick`] at a given moment.
    pub fn tick_at(&mut self, now: Instant) {
        // Auto-lock: nothing stays on the screen of an unattended interface, and nothing
        // stays in memory.
        if let Some(limit) = self.auto_lock {
            let idle = now.saturating_duration_since(self.last_activity) >= limit;
            if idle && self.mode == Mode::Unlock {
                // Already locked. What was typed there and left is not kept, in memory or
                // on the screen.
                self.password_input.clear();
                self.reveal = false;
            } else if idle {
                if crate::app::lock::is_protected().unwrap_or(false) {
                    // With a master password there is something to ask for again: the
                    // vault is locked, and the interface waits for it.
                    self.lock_now();
                    self.status_message = format!("Locked after {} seconds without input", limit.as_secs());
                } else {
                    // Without one there is nothing to unlock, so the interface closes.
                    self.forget_secrets();
                    self.closed_for_inactivity = true;
                    self.should_quit = true;
                }
                return;
            }
        }

        if now < self.next_sweep {
            return;
        }
        self.next_sweep = now + SWEEP_INTERVAL;

        let removed = crate::app::keyring::purge_expired();
        if removed > 0 && matches!(self.mode, Mode::List | Mode::Delete) {
            self.load_passwords();
        }
    }

    /// Drops everything secret, or possibly secret, that the interface is holding.
    fn forget_secrets(&mut self) {
        self.password_list.clear();
        self.loaded.clear();
        self.search.clear();
        self.searching = false;
        self.app_name_input.clear();
        self.password_input.clear();
        self.length_input.clear();
        self.status_message.zeroize();
        self.viewed = None;
        self.viewed_record = None;
        self.detail_inputs.iter_mut().for_each(InputField::clear);
        self.trash_list.clear();
        self.reveal = false;
        self.pending = None;
        self.current_master_input.clear();
        self.vault_list.clear();
        self.shown_secret = None;
        self.changing = None;
        self.is_editing = false;
        #[cfg(feature = "console")]
        {
            self.audited = None;
            self.synced.clear();
        }
    }

    /// What is done when a vault can be read, before anything else in it.
    fn prepare(&mut self) {
        self.load_settings();
        crate::app::keyring::purge_old_trash();
    }

    /// Reads the settings again. In a vault with a master password they are encrypted with
    /// the rest, so what was read before it was unlocked were the defaults.
    fn load_settings(&mut self) {
        self.default_password_length = crate::app::limits::configured_length();
        self.auto_lock = crate::app::limits::configured_auto_lock();
        self.with_symbols = configured_symbols().is_some();
        self.symbol_set = configured_symbols().unwrap_or_else(|| DEFAULT_SYMBOLS.to_string());
        self.no_ambiguous = configured_no_ambiguous();
    }

    /// Locks the vault and shows the unlock screen: every secret the interface holds is
    /// dropped, and so is the key that reads the vault.
    fn lock_now(&mut self) {
        self.forget_secrets();
        crate::app::lock::lock();
        self.mode = Mode::Unlock;
    }

    /// What the passwords generated from this interface are made of.
    pub fn recipe(&self) -> Recipe {
        // A set of symbols that does not survive leaving out the ambiguous ones (it was only
        // "|") falls back to letters and digits rather than failing in the middle of a screen.
        Recipe::new(self.with_symbols.then_some(self.symbol_set.as_str()), self.no_ambiguous).unwrap_or_default()
    }

    /// Copies `secret` to the clipboard and returns what to tell the user about it.
    fn copy(&self, secret: &str) -> String {
        let clear_after = configured_clear_after();
        match crate::app::clipboard::copy_secret(secret, clear_after) {
            Ok(()) => format!("Copied to the clipboard, which will be cleared in {} seconds.", clear_after),
            Err(_) => "The clipboard is not available: open it from the list to see it.".to_string(),
        }
    }

    /// The application selected in the current list, if there is one.
    fn selected_name(&self) -> Option<String> {
        self.password_list.get(self.selected_list_item).map(|entry| entry.app_name.clone())
    }

    /// Copies the password of `name` without displaying it.
    fn copy_password_of(&mut self, name: &str) {
        self.status_message = match get_from_keyring(name) {
            Ok(password) => {
                let password = Zeroizing::new(password);
                format!("✓ Password for '{}'. {}", name, self.copy(&password))
            }
            Err(e) => format!("✗ Error: {}", e),
        };
    }

    /// Save the default password length among the settings
    fn save_password_length_setting(length: usize) -> crate::app::error::AppResult<()> {
        set_setting(PASSWORD_LENGTH_SETTING, &length.to_string())
    }

    /// Handles keyboard input
    pub fn handle_key(&mut self, key: KeyEvent) -> io::Result<()> {
        let handled = self.act_on(key);
        // From when it was done: the time that something took is not time without input.
        self.last_activity = Instant::now();
        handled
    }

    fn act_on(&mut self, key: KeyEvent) -> io::Result<()> {
        // A destructive action waits for "y". Any other key cancels it, and that key is
        // consumed: it must not also act on the screen underneath.
        if let Some(pending) = self.pending.take() {
            match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => self.confirm(pending),
                _ => self.status_message = "Cancelled: nothing was changed".to_string(),
            }
            return Ok(());
        }

        // What every list of applications shares: a search, and moving by pages.
        if self.lists_applications() {
            if self.searching {
                self.handle_search_key(key);
                return Ok(());
            }
            let (last, selected) = (self.password_list.len().saturating_sub(1), self.selected_list_item);
            match key.code {
                KeyCode::Char('/') => {
                    self.searching = true;
                    self.status_message.clear();
                    return Ok(());
                }
                // The first Esc undoes the search; the next one leaves the list.
                KeyCode::Esc if !self.search.value.is_empty() => {
                    self.search.clear();
                    self.apply_search();
                    return Ok(());
                }
                KeyCode::PageDown => self.selected_list_item = (selected + PAGE).min(last),
                KeyCode::PageUp => self.selected_list_item = selected.saturating_sub(PAGE),
                KeyCode::Home => self.selected_list_item = 0,
                KeyCode::End => self.selected_list_item = last,
                _ => {}
            }
            if matches!(key.code, KeyCode::PageDown | KeyCode::PageUp | KeyCode::Home | KeyCode::End) {
                return Ok(());
            }
        }

        match self.mode {
            Mode::Menu => self.handle_menu_key(key),
            Mode::Create => self.handle_create_key(key),
            Mode::CreateCustom => self.handle_create_custom_key(key),
            Mode::List => self.handle_list_key(key),
            Mode::UpdateAuto => self.handle_update_auto_key(key),
            Mode::UpdateCustom => self.handle_update_custom_key(key),
            Mode::Delete => self.handle_delete_key(key),
            Mode::View => self.handle_view_key(key),
            Mode::GenerateOTP => self.handle_generate_otp_key(key),
            Mode::Memorizable => self.handle_memorizable_key(key),
            Mode::Export => self.handle_export_key(key),
            Mode::Import => self.handle_import_key(key),
            Mode::Settings => self.handle_settings_key(key),
            Mode::AutoLock => self.handle_auto_lock_key(key),
            Mode::Details => self.handle_details_key(key),
            Mode::History => self.handle_history_key(key),
            Mode::Trash => self.handle_trash_key(key),
            Mode::Unlock => self.handle_unlock_key(key),
            Mode::MasterPassword => self.handle_master_password_key(key),
            #[cfg(feature = "console")]
            Mode::Audit => self.handle_audit_key(key),
            #[cfg(feature = "console")]
            Mode::Sync => self.handle_sync_key(key),
            Mode::Vaults => self.handle_vaults_key(key),
            Mode::Secrets => self.handle_secrets_key(key),
            Mode::Seed => self.handle_seed_key(key),
            Mode::Rename => self.handle_rename_key(key),
        }
    }

    /// Whether the screen is a list of applications to choose from, which can be searched.
    fn lists_applications(&self) -> bool {
        match self.mode {
            Mode::List | Mode::Delete => true,
            Mode::UpdateAuto | Mode::UpdateCustom => !self.is_editing,
            _ => false,
        }
    }

    /// Handles a key while the search of a list is being typed. Letters are text here, not
    /// the commands they are on the list.
    fn handle_search_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char(c) => self.search.insert_char(c),
            KeyCode::Backspace => self.search.delete_char(),
            KeyCode::Left => return self.search.move_cursor_left(),
            KeyCode::Right => return self.search.move_cursor_right(),
            // Done typing: the keys act on the narrowed list again.
            KeyCode::Enter | KeyCode::Down | KeyCode::Tab => return self.searching = false,
            KeyCode::Esc => {
                self.search.clear();
                self.searching = false;
            }
            _ => return,
        }
        self.apply_search();
    }

    /// Shows, of the applications loaded for the list, the ones the search finds: all of them
    /// when nothing is being searched for.
    fn apply_search(&mut self) {
        self.password_list = self
            .loaded
            .iter()
            .filter(|record| crate::app::search::matches(record, &self.search.value))
            .map(|record| {
                let mut summary = record.details.username.clone();
                if !record.details.tags.is_empty() {
                    summary.push_str(&format!("  [{}]", record.details.tags.join(", ")));
                }
                let due = crate::app::rotation::due(record, crate::app::keyring::now());
                if let Some(due) = due.filter(|due| due.is_now()) {
                    summary.push_str(&format!("  ({})", due.describe()));
                }
                PasswordEntry {
                    password_type: kind_label(record.kind).to_string(),
                    app_name: record.name.clone(),
                    summary: summary.trim().to_string(),
                }
            })
            .collect();
        self.selected_list_item = 0;
    }

    /// Asks for confirmation of a destructive action. It is carried out by the next key
    /// press, and only if that key is "y".
    fn ask(&mut self, pending: Pending) {
        self.status_message = match &pending {
            Pending::Delete(name) => format!(
                "Delete '{}'? It goes to the trash, where it is kept for {} days. Press y to confirm",
                name,
                trash_days()
            ),
            Pending::EmptyTrash => {
                "Destroy everything in the trash? This cannot be undone. Press y to confirm".to_string()
            }
            Pending::DestroySecret { name, secret } => {
                format!("Destroy '{secret}' of '{name}'? This cannot be undone. Press y to confirm")
            }
            Pending::DestroySeed(name) => format!(
                "Destroy the seed of the one-time codes of '{name}'? Without another way to sign in to the site you \
                 are left out of it. This cannot be undone. Press y to confirm"
            ),
            #[cfg(feature = "console")]
            Pending::LookForLeaks => format!(
                "Ask {} about the leaks? It is told the first 5 of the 40 characters of the hash of each password, \
                 and neither the passwords nor what they are of. Press y to confirm",
                crate::app::leaks::SERVICE
            ),
            Pending::RemoveMasterPassword => "Remove the master password? Everything will be stored unencrypted, \
                                              protected by the credential store alone. Press y to confirm"
                .to_string(),
            Pending::Regenerate { from, .. } => {
                format!(
                    "Generate a new password for '{}'? The current one is kept as a previous password. \
                     Press y to confirm",
                    from
                )
            }
            Pending::RollBack { name, number } => format!(
                "Bring back previous password {} of '{}'? The current one is kept as a previous password. \
                 Press y to confirm",
                number, name
            ),
        };
        self.pending = Some(pending);
    }

    /// Carries out a destructive action that has just been confirmed.
    fn confirm(&mut self, pending: Pending) {
        match pending {
            Pending::Delete(name) => match move_to_trash(&name) {
                Ok(disposal) => {
                    self.status_message = match disposal {
                        Disposal::Trashed => {
                            format!("✓ '{}' moved to the trash, where it is kept for {} days", name, trash_days())
                        }
                        Disposal::Destroyed => format!("✓ '{}' was deleted permanently", name),
                    };
                    self.load_passwords();
                }
                Err(e) => self.status_message = format!("✗ Error: {}", e),
            },
            Pending::DestroySecret { name, secret } => self.destroy_secret(&name, &secret),
            Pending::DestroySeed(name) => self.destroy_seed(&name),
            #[cfg(feature = "console")]
            Pending::LookForLeaks => self.look_at_the_passwords(true),
            Pending::RemoveMasterPassword => {
                self.current_master_input.clear();
                self.status_message = match crate::app::lock::unprotect() {
                    Ok(()) => "✓ The vault has no master password any more".to_string(),
                    Err(e) => format!("✗ Error: {}", e),
                };
            }
            Pending::EmptyTrash => {
                self.status_message = match empty_trash() {
                    Ok(1) => "✓ 1 entry destroyed".to_string(),
                    Ok(destroyed) => format!("✓ {} entries destroyed", destroyed),
                    Err(e) => format!("✗ Error: {}", e),
                };
                self.load_trash();
            }
            Pending::Regenerate { from, to } => {
                let new_password = Zeroizing::new(self.recipe().generate(self.default_password_length));
                match rename_and_replace(&from, &to, &new_password, Kind::Auto) {
                    Ok(_) => {
                        self.status_message = format!(
                            "✓ Password updated for '{}' (regenerated with {} chars). {}",
                            to,
                            self.default_password_length,
                            self.copy(&new_password)
                        );
                        self.is_editing = false;
                        self.app_name_input.clear();
                        self.load_passwords_of(Kind::Auto);
                    }
                    Err(e) => self.status_message = format!("✗ Error: {}", e),
                }
            }
            Pending::RollBack { name, number } => {
                let rolled_back = roll_back(&name, number).and_then(|()| get_from_keyring(&name));
                match rolled_back {
                    Ok(password) => {
                        // Back to the entry, which now has that password.
                        self.viewed = Some(Zeroizing::new(password));
                        self.viewed_record = record_for(&name).ok();
                        self.reveal = false;
                        self.mode = Mode::View;
                        self.status_message = format!("✓ '{}' has its previous password {} again", name, number);
                    }
                    Err(e) => self.status_message = format!("✗ Error: {}", e),
                }
            }
        }
    }

    /// Handles keys in menu mode
    fn handle_menu_key(&mut self, key: KeyEvent) -> io::Result<()> {
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => {
                self.should_quit = true;
            }
            // Lock now, for a vault that has a master password to unlock it with.
            KeyCode::Char('l') => {
                if crate::app::lock::is_protected().unwrap_or(false) {
                    self.lock_now();
                }
            }
            KeyCode::Up => {
                if self.selected_menu > 0 {
                    self.selected_menu -= 1;
                }
            }
            KeyCode::Down => {
                self.selected_menu = (self.selected_menu + 1).min(MENU.len() - 1);
            }
            KeyCode::Enter => {
                self.status_message.clear();
                // A list is opened whole: a search belongs to one visit.
                self.search.clear();
                self.searching = false;
                let has_passwords = self.has_passwords();
                let has_auto = has_auto_passwords();
                let has_custom = has_custom_passwords();

                match MENU[self.selected_menu.min(MENU.len() - 1)] {
                    MenuItem::Create => {
                        // Create New Password (auto-generated)
                        self.mode = Mode::Create;
                        self.app_name_input.clear();
                        self.length_input.clear();
                        self.active_input = 0;
                    }
                    MenuItem::CreateCustom => {
                        // Create Custom Password
                        self.mode = Mode::CreateCustom;
                        self.app_name_input.clear();
                        self.password_input.clear();
                        self.reveal = false;
                        self.active_input = 0;
                    }
                    MenuItem::List => {
                        // List All Passwords
                        if !has_passwords {
                            self.status_message = "✗ No passwords to list".to_string();
                            return Ok(());
                        }
                        self.mode = Mode::List;
                        self.load_passwords();
                    }
                    MenuItem::UpdateAuto => {
                        // Update Auto-generated Password
                        if !has_auto {
                            self.status_message = "✗ No auto-generated passwords to update".to_string();
                            return Ok(());
                        }
                        self.mode = Mode::UpdateAuto;
                        self.app_name_input.clear();
                        self.is_editing = false;
                        self.load_passwords_of(Kind::Auto); // Load only auto passwords
                        self.selected_list_item = 0;
                    }
                    MenuItem::UpdateCustom => {
                        // Update Custom Password
                        if !has_custom {
                            self.status_message = "✗ No custom passwords to update".to_string();
                            return Ok(());
                        }
                        self.mode = Mode::UpdateCustom;
                        self.app_name_input.clear();
                        self.password_input.clear();
                        self.is_editing = false;
                        self.load_passwords_of(Kind::Custom); // Load only custom passwords
                        self.selected_list_item = 0;
                        self.active_input = 0;
                    }
                    MenuItem::Delete => {
                        // Delete Password
                        if !has_passwords {
                            self.status_message = "✗ No passwords to delete".to_string();
                            return Ok(());
                        }
                        self.mode = Mode::Delete;
                        self.app_name_input.clear();
                        self.load_passwords(); // Load passwords for selection
                        self.selected_list_item = 0;
                    }
                    MenuItem::Temporary => {
                        // Generate OTP: creates a new entry, so it never needs existing ones
                        self.mode = Mode::GenerateOTP;
                        self.app_name_input.clear();
                        self.length_input.clear(); // Use for TTL
                        self.active_input = 0;
                    }
                    MenuItem::Memorizable => {
                        // Generate Memorizable Password: creates a new entry too
                        self.mode = Mode::Memorizable;
                        self.app_name_input.clear();
                    }
                    MenuItem::Export => {
                        // Export Passwords
                        if !has_passwords {
                            self.status_message = "✗ No passwords to export".to_string();
                            return Ok(());
                        }
                        self.mode = Mode::Export;
                        self.leave_file_form_fields(); // the file path and the passphrase
                    }
                    MenuItem::Import => {
                        // Import Passwords
                        self.mode = Mode::Import;
                        self.leave_file_form_fields();
                    }
                    MenuItem::Length => {
                        // Settings (Password Length)
                        self.mode = Mode::Settings;
                        self.length_input.set(self.default_password_length.to_string());
                    }
                    MenuItem::AutoLock => {
                        // Auto-Lock: idle time after which the interface closes
                        self.mode = Mode::AutoLock;
                        self.length_input.set(self.auto_lock.map_or(0, |limit| limit.as_secs()).to_string());
                    }
                    MenuItem::Trash => {
                        // Trash: deleted entries that can still be restored
                        self.mode = Mode::Trash;
                        self.load_trash();
                    }
                    MenuItem::MasterPassword => {
                        // Master Password: set, change or remove it
                        self.mode = Mode::MasterPassword;
                        self.leave_file_form_fields(); // the same two fields, emptied
                    }
                    MenuItem::Exit => {
                        // Exit
                        self.should_quit = true;
                    }
                    #[cfg(feature = "console")]
                    MenuItem::Audit => {
                        if !has_passwords {
                            self.status_message = "✗ No passwords to audit".to_string();
                            return Ok(());
                        }
                        self.open_audit();
                    }
                    #[cfg(feature = "console")]
                    MenuItem::Sync => self.open_sync(),
                    MenuItem::Vaults => self.open_vaults(),
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Handles keys in create mode (auto-generate password)
    fn handle_create_key(&mut self, key: KeyEvent) -> io::Result<()> {
        match key.code {
            KeyCode::Esc => {
                self.mode = Mode::Menu;
            }
            KeyCode::Enter => {
                if !self.app_name_input.value.is_empty() {
                    // Auto-generate password with configured default length
                    match crate::app::password::create_generated(
                        &self.app_name_input.value,
                        Some(self.default_password_length),
                        &self.recipe(),
                    ) {
                        Ok((password, bits)) => {
                            let password = Zeroizing::new(password);
                            self.status_message = format!(
                                "✓ Password auto-generated ({} chars, about {} bits) for '{}'. {}",
                                self.default_password_length,
                                bits.floor(),
                                self.app_name_input.value,
                                self.copy(&password)
                            );
                            self.app_name_input.clear();
                        }
                        Err(e) => {
                            self.status_message = format!("✗ Error: {}", e);
                        }
                    }
                }
            }
            KeyCode::F(3) => {
                self.with_symbols = !self.with_symbols;
            }
            KeyCode::F(4) => {
                self.no_ambiguous = !self.no_ambiguous;
            }
            KeyCode::Char(c) => {
                self.app_name_input.insert_char(c);
            }
            KeyCode::Backspace => {
                self.app_name_input.delete_char();
            }
            KeyCode::Left => {
                self.app_name_input.move_cursor_left();
            }
            KeyCode::Right => {
                self.app_name_input.move_cursor_right();
            }
            _ => {}
        }
        Ok(())
    }

    /// Handles keys in create custom mode (user-specified password)
    fn handle_create_custom_key(&mut self, key: KeyEvent) -> io::Result<()> {
        match key.code {
            KeyCode::Esc => {
                self.password_input.clear();
                self.reveal = false;
                self.mode = Mode::Menu;
            }
            KeyCode::F(2) => {
                self.reveal = !self.reveal;
            }
            KeyCode::Tab => {
                self.active_input = (self.active_input + 1) % 2;
            }
            KeyCode::Enter => {
                if !self.app_name_input.value.is_empty() && !self.password_input.value.is_empty() {
                    // Creating never replaces: an existing application is changed from
                    // "Update Custom Password".
                    match create_password(&self.app_name_input.value, &self.password_input.value, Kind::Custom) {
                        Ok(_) => {
                            self.status_message =
                                format!("✓ Custom password saved for '{}'", self.app_name_input.value);
                            self.reveal = false;
                            self.app_name_input.clear();
                            self.password_input.clear();
                            self.active_input = 0;
                        }
                        Err(e) => {
                            self.status_message = format!("✗ Error: {}", e);
                        }
                    }
                }
            }
            KeyCode::Char(c) => {
                if self.active_input == 0 {
                    self.app_name_input.insert_char(c);
                } else {
                    self.password_input.insert_char(c);
                }
            }
            KeyCode::Backspace => {
                if self.active_input == 0 {
                    self.app_name_input.delete_char();
                } else {
                    self.password_input.delete_char();
                }
            }
            KeyCode::Left => {
                if self.active_input == 0 {
                    self.app_name_input.move_cursor_left();
                } else {
                    self.password_input.move_cursor_left();
                }
            }
            KeyCode::Right => {
                if self.active_input == 0 {
                    self.app_name_input.move_cursor_right();
                } else {
                    self.password_input.move_cursor_right();
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Loads every listed password
    fn load_passwords(&mut self) {
        self.load_passwords_where(|_| true);
    }

    /// Loads the listed passwords of one kind
    fn load_passwords_of(&mut self, kind: Kind) {
        self.load_passwords_where(|listed| listed == kind);
    }

    fn load_passwords_where(&mut self, wanted: impl Fn(Kind) -> bool) {
        self.loaded = match records() {
            Ok(listed) => listed.into_iter().filter(|record| wanted(record.kind)).collect(),
            Err(e) => {
                self.status_message = format!("✗ Error: {}", e);
                Vec::new()
            }
        };
        // A search in progress survives a reload: the list is still the one being searched.
        self.apply_search();
    }

    /// Whether the vault lists any application
    pub fn has_passwords(&self) -> bool {
        has_any_passwords()
    }

    /// Handles keys in list mode
    fn handle_list_key(&mut self, key: KeyEvent) -> io::Result<()> {
        match key.code {
            KeyCode::Esc => {
                self.mode = Mode::Menu;
            }
            KeyCode::Up => {
                if self.selected_list_item > 0 {
                    self.selected_list_item -= 1;
                }
            }
            KeyCode::Down => {
                if !self.password_list.is_empty() && self.selected_list_item < self.password_list.len() - 1 {
                    self.selected_list_item += 1;
                }
            }
            KeyCode::Enter => {
                if let Some(name) = self.selected_name() {
                    self.view(&name, Mode::List);
                }
            }
            KeyCode::Char('c') => {
                if let Some(name) = self.selected_name() {
                    self.copy_password_of(&name);
                }
            }
            KeyCode::Char('r') => {
                self.load_passwords();
                self.status_message = "✓ List refreshed".to_string();
            }
            _ => {}
        }
        Ok(())
    }

    /// Opens the screen of the entry `name`. Leaving it leads to `back`.
    fn view(&mut self, name: &str, back: Mode) {
        // The password is read now, for this screen only, and starts out masked.
        match get_from_keyring(name) {
            Ok(password) => {
                self.viewed = Some(Zeroizing::new(password));
                self.viewed_record = record_for(name).ok();
                self.reveal = false;
                self.back = back;
                self.mode = Mode::View;
            }
            Err(e) => self.status_message = format!("✗ Error: {}", e),
        }
    }

    /// Handles keys in view mode
    fn handle_view_key(&mut self, key: KeyEvent) -> io::Result<()> {
        match key.code {
            KeyCode::Esc | KeyCode::Enter => {
                // Leaving the screen forgets the password.
                self.viewed = None;
                self.viewed_record = None;
                self.reveal = false;
                self.mode = self.back;
                #[cfg(feature = "console")]
                if self.mode == Mode::Audit && self.audited.is_none() {
                    // It was changed from its screen, and what the audit said is not so.
                    self.look_at_the_passwords(false);
                }
            }
            KeyCode::Char('f') => self.open_secrets(),
            KeyCode::Char('k') => self.open_seed(),
            KeyCode::Char('n') => self.open_rename(),
            KeyCode::Char('o') => self.open_page(),
            KeyCode::Char('s') => {
                self.reveal = !self.reveal;
            }
            KeyCode::Char('t') => {
                if let Some(name) = self.viewed_record.as_ref().map(|record| record.name.clone()) {
                    self.status_message = match crate::app::totp::code_of(&name) {
                        // The code can be seen: it is worth nothing in a moment, and may have
                        // to be typed on another device.
                        Ok(code) => format!(
                            "{}, good for {} more seconds. {}",
                            code.digits,
                            code.seconds_left,
                            self.copy(&code.digits)
                        ),
                        Err(e) => format!("✗ {}", e),
                    };
                }
            }
            KeyCode::Char('h') => {
                if let Some(record) = &self.viewed_record {
                    if record.history.is_empty() {
                        self.status_message = format!("'{}' has no previous passwords", record.name);
                    } else {
                        self.selected_version = 0;
                        self.status_message.clear();
                        self.mode = Mode::History;
                    }
                }
            }
            KeyCode::Char('e') => {
                if let Some(record) = &self.viewed_record {
                    let details = &record.details;
                    let every = details.rotate_every.map_or(String::new(), |days| format!("{days}d"));
                    let values = [&details.username, &details.url, &details.tags.join(", "), &details.notes, &every];
                    for (input, value) in self.detail_inputs.iter_mut().zip(values) {
                        input.set(value.clone());
                    }
                    self.active_input = 0;
                    self.status_message.clear();
                    self.mode = Mode::Details;
                }
            }
            KeyCode::Char('c') => {
                if let Some(password) = self.viewed.take() {
                    let note = self.copy(&password);
                    self.status_message = format!("✓ {}", note);
                    self.viewed = Some(password);
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Handles keys in the unlock screen
    fn handle_unlock_key(&mut self, key: KeyEvent) -> io::Result<()> {
        match key.code {
            KeyCode::Esc => self.should_quit = true,
            KeyCode::F(2) => self.reveal = !self.reveal,
            KeyCode::F(6) => self.open_vaults(),
            KeyCode::F(3) if the_computer_can_open_it() => {
                self.after_unlocking(crate::app::lock::unlock_with_biometrics());
            }
            KeyCode::Enter => {
                let unlocked = crate::app::lock::unlock(&self.password_input.value);
                self.after_unlocking(unlocked);
            }
            KeyCode::Char(c) => self.password_input.insert_char(c),
            KeyCode::Backspace => self.password_input.delete_char(),
            KeyCode::Left => self.password_input.move_cursor_left(),
            KeyCode::Right => self.password_input.move_cursor_right(),
            _ => {}
        }
        Ok(())
    }

    /// Goes on from the unlock screen, if the vault was `unlocked`.
    fn after_unlocking(&mut self, unlocked: crate::app::error::AppResult<()>) {
        use crate::app::{error::AppError, lock};
        self.password_input.clear();
        self.reveal = false;
        match unlocked {
            Ok(()) => {
                self.prepare();
                self.status_message.clear();
                self.selected_menu = 0;
                self.mode = Mode::Menu;
            }
            Err(e) => {
                self.status_message = format!("✗ {}", e);
                if matches!(e, AppError::WrongMasterPassword) && lock::has_recovery_code().unwrap_or(false) {
                    self.status_message.push_str(
                        ". If you forgot it, `apppass master-password recover` opens the vault with its recovery code",
                    );
                }
            }
        }
    }

    /// Handles keys in the master password screen: a new password typed twice sets it, or
    /// changes it if the vault has one, and F8 removes it.
    fn handle_master_password_key(&mut self, key: KeyEvent) -> io::Result<()> {
        // The fields are the new password and the same again. In a vault that has a master
        // password the current one comes first: whoever finds the interface unlocked must
        // not be able to change it, which would lock its owner out, or to remove it. All of
        // them are masked.
        let protected = crate::app::lock::is_protected().unwrap_or(false);
        let fields = if protected { 3 } else { 2 };
        let field = match (protected, self.active_input) {
            (true, 0) => &mut self.current_master_input,
            (true, 1) | (false, 0) => &mut self.password_input,
            _ => &mut self.app_name_input,
        };
        match key.code {
            KeyCode::Esc => {
                self.current_master_input.clear();
                self.leave_file_form_fields();
                self.mode = Mode::Menu;
            }
            KeyCode::Tab | KeyCode::BackTab => self.active_input = (self.active_input + 1) % fields,
            KeyCode::F(2) => self.reveal = !self.reveal,
            KeyCode::F(8) => {
                if !protected {
                    self.status_message = "The vault has no master password to remove".to_string();
                } else if self.current_master_is_right() {
                    self.ask(Pending::RemoveMasterPassword);
                }
            }
            KeyCode::Enter => {
                if protected && !self.current_master_is_right() {
                    return Ok(());
                }
                if self.password_input.value != self.app_name_input.value {
                    self.status_message = "✗ The two fields are different: nothing was changed".to_string();
                    return Ok(());
                }
                let done = if protected {
                    crate::app::lock::change_master_password(&self.password_input.value)
                } else {
                    crate::app::lock::protect(&self.password_input.value)
                };
                match done {
                    Ok(()) => {
                        self.current_master_input.clear();
                        self.leave_file_form_fields();
                        self.status_message = if protected {
                            "✓ The master password was changed".to_string()
                        } else {
                            "✓ The vault has a master password now, and everything in it is stored encrypted. Do \
                             not lose it, or run `apppass master-password recovery-code`"
                                .to_string()
                        };
                    }
                    Err(e) => self.status_message = format!("✗ Error: {}", e),
                }
            }
            KeyCode::Char(c) => field.insert_char(c),
            KeyCode::Backspace => field.delete_char(),
            KeyCode::Left => field.move_cursor_left(),
            KeyCode::Right => field.move_cursor_right(),
            _ => {}
        }
        Ok(())
    }

    /// Whether the current master password was typed in its field. Says so if it was not.
    fn current_master_is_right(&mut self) -> bool {
        match crate::app::lock::verify(&self.current_master_input.value) {
            Ok(()) => true,
            Err(crate::app::error::AppError::WrongMasterPassword) => {
                self.status_message =
                    "✗ Type the current master password in the first field: nothing was changed".to_string();
                false
            }
            Err(e) => {
                self.status_message = format!("✗ Error: {}", e);
                false
            }
        }
    }

    /// Loads what is in the trash
    fn load_trash(&mut self) {
        self.selected_trash = 0;
        match trash() {
            Ok(deleted) => self.trash_list = deleted,
            Err(e) => {
                self.trash_list.clear();
                self.status_message = format!("✗ Error: {}", e);
            }
        }
    }

    /// Handles keys in the trash screen
    fn handle_trash_key(&mut self, key: KeyEvent) -> io::Result<()> {
        match key.code {
            KeyCode::Esc => {
                self.trash_list.clear();
                self.status_message.clear();
                self.mode = Mode::Menu;
            }
            KeyCode::Up => self.selected_trash = self.selected_trash.saturating_sub(1),
            KeyCode::Down => {
                if self.selected_trash + 1 < self.trash_list.len() {
                    self.selected_trash += 1;
                }
            }
            KeyCode::Enter | KeyCode::Char('r') => {
                // By its key, not its name: two deleted entries can have had the same name.
                if let Some(deleted) = self.trash_list.get(self.selected_trash) {
                    let name = deleted.record.name.clone();
                    let restored = restore_trashed(&deleted.id);
                    self.load_trash();
                    self.status_message = match restored {
                        Ok(()) => format!("✓ '{}' was restored from the trash", name),
                        Err(e) => format!("✗ Error: {}", e),
                    };
                }
            }
            KeyCode::Char('x') => {
                if self.trash_list.is_empty() {
                    self.status_message = "The trash is empty".to_string();
                } else {
                    self.ask(Pending::EmptyTrash);
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Handles keys in the history screen: the previous passwords of the entry being viewed
    fn handle_history_key(&mut self, key: KeyEvent) -> io::Result<()> {
        let Some((name, versions)) =
            self.viewed_record.as_ref().map(|record| (record.name.clone(), record.history.len()))
        else {
            self.mode = Mode::List;
            return Ok(());
        };
        // Number 1 is the most recent previous password, and the first row of the list.
        let number = self.selected_version + 1;
        match key.code {
            KeyCode::Esc => {
                self.status_message.clear();
                self.mode = Mode::View;
            }
            KeyCode::Up => self.selected_version = self.selected_version.saturating_sub(1),
            KeyCode::Down => {
                if number < versions {
                    self.selected_version += 1;
                }
            }
            KeyCode::Enter | KeyCode::Char('c') => {
                self.status_message = match previous_password(&name, number) {
                    Ok(password) => {
                        let password = Zeroizing::new(password);
                        format!("✓ Previous password {} of '{}'. {}", number, name, self.copy(&password))
                    }
                    Err(e) => format!("✗ Error: {}", e),
                };
            }
            KeyCode::Char('r') => self.ask(Pending::RollBack { name, number }),
            _ => {}
        }
        Ok(())
    }

    /// Handles keys in the details form: what is recorded about the entry being viewed
    fn handle_details_key(&mut self, key: KeyEvent) -> io::Result<()> {
        let fields = self.detail_inputs.len();
        match key.code {
            KeyCode::Esc => {
                self.detail_inputs.iter_mut().for_each(InputField::clear);
                self.status_message.clear();
                self.mode = Mode::View;
            }
            KeyCode::Tab | KeyCode::Down => {
                self.active_input = (self.active_input + 1) % fields;
            }
            KeyCode::BackTab | KeyCode::Up => {
                self.active_input = (self.active_input + fields - 1) % fields;
            }
            KeyCode::Enter => {
                let Some(name) = self.viewed_record.as_ref().map(|record| record.name.clone()) else {
                    return Ok(());
                };
                let [username, url, tags, notes, every] = &self.detail_inputs;
                let every = match crate::app::rotation::parse_interval(&every.value) {
                    Ok(every) => every,
                    Err(e) => {
                        self.status_message = format!("✗ Error: {}", e);
                        return Ok(());
                    }
                };
                // Every field is sent: what the form shows is what gets recorded.
                let change = DetailsChange {
                    username: Some(username.value.clone()),
                    url: Some(url.value.clone()),
                    notes: Some(notes.value.clone()),
                    tags: Some(parse_tags(&tags.value)),
                    rotate_every: Some(every),
                };
                match change_details(&name, change) {
                    Ok(record) => {
                        self.viewed_record = Some(record);
                        self.detail_inputs.iter_mut().for_each(InputField::clear);
                        self.status_message = format!("✓ What is recorded about '{}' was updated", name);
                        self.mode = Mode::View;
                    }
                    Err(e) => self.status_message = format!("✗ Error: {}", e),
                }
            }
            // A line break, in the only field that can have several lines.
            KeyCode::F(3) if self.active_input == NOTES_FIELD => {
                self.detail_inputs[NOTES_FIELD].insert_char('\n');
            }
            KeyCode::Char(c) => self.detail_inputs[self.active_input % fields].insert_char(c),
            KeyCode::Backspace => self.detail_inputs[self.active_input % fields].delete_char(),
            KeyCode::Left => self.detail_inputs[self.active_input % fields].move_cursor_left(),
            KeyCode::Right => self.detail_inputs[self.active_input % fields].move_cursor_right(),
            _ => {}
        }
        Ok(())
    }

    /// Handles keys in update mode
    /// Handles keys in update auto-generated password mode (list selection + name change only)
    fn handle_update_auto_key(&mut self, key: KeyEvent) -> io::Result<()> {
        match key.code {
            KeyCode::Esc => {
                if self.is_editing {
                    // Cancel editing, return to list selection
                    self.is_editing = false;
                    self.app_name_input.clear();
                    self.status_message = "Editing cancelled".to_string();
                } else {
                    self.mode = Mode::Menu;
                }
            }
            KeyCode::Up => {
                if !self.is_editing && self.selected_list_item > 0 {
                    self.selected_list_item -= 1;
                }
            }
            KeyCode::Down => {
                if !self.is_editing && self.selected_list_item < self.password_list.len().saturating_sub(1) {
                    self.selected_list_item += 1;
                }
            }
            KeyCode::Enter => {
                if !self.password_list.is_empty() && self.selected_list_item < self.password_list.len() {
                    let old_app_name = self.password_list[self.selected_list_item].app_name.clone();

                    if !self.is_editing {
                        // First Enter: start editing app name
                        self.is_editing = true;
                        self.app_name_input.set(old_app_name.clone());
                        self.status_message = "Edit app name and press Enter to save (or Esc to cancel)".to_string();
                    } else {
                        // Second Enter: save with new app name
                        let new_app_name = self.app_name_input.value.clone();

                        if new_app_name.is_empty() {
                            self.status_message = "✗ App name cannot be empty".to_string();
                            return Ok(());
                        }

                        // Regenerating destroys the current password: ask first.
                        self.ask(Pending::Regenerate { from: old_app_name, to: new_app_name });
                    }
                }
            }
            KeyCode::Char('r') => {
                if !self.is_editing {
                    self.load_passwords_of(Kind::Auto);
                    self.status_message = "✓ Auto passwords list refreshed".to_string();
                } else {
                    self.app_name_input.insert_char('r');
                }
            }
            KeyCode::Char(c) => {
                if self.is_editing {
                    self.app_name_input.insert_char(c);
                }
            }
            KeyCode::Backspace => {
                if self.is_editing {
                    self.app_name_input.delete_char();
                }
            }
            KeyCode::Left => {
                if self.is_editing {
                    self.app_name_input.move_cursor_left();
                }
            }
            KeyCode::Right if self.is_editing => {
                self.app_name_input.move_cursor_right();
            }
            _ => {}
        }
        Ok(())
    }

    /// Handles keys in update custom password mode (list selection + name and/or password change)
    fn handle_update_custom_key(&mut self, key: KeyEvent) -> io::Result<()> {
        match key.code {
            KeyCode::Esc => {
                if self.is_editing {
                    // Cancel editing, return to list selection
                    self.is_editing = false;
                    self.reveal = false;
                    self.app_name_input.clear();
                    self.password_input.clear();
                    self.active_input = 0;
                    self.status_message = "Editing cancelled".to_string();
                } else {
                    self.mode = Mode::Menu;
                }
            }
            KeyCode::F(2) => {
                if self.is_editing {
                    self.reveal = !self.reveal;
                }
            }
            KeyCode::Up => {
                if !self.is_editing && self.selected_list_item > 0 {
                    self.selected_list_item -= 1;
                }
            }
            KeyCode::Down => {
                if !self.is_editing && self.selected_list_item < self.password_list.len().saturating_sub(1) {
                    self.selected_list_item += 1;
                }
            }
            KeyCode::Tab => {
                if self.is_editing {
                    self.active_input = (self.active_input + 1) % 2;
                }
            }
            KeyCode::Enter => {
                if !self.is_editing {
                    // First Enter: Load selected password for editing
                    if let Some(name) = self.selected_name() {
                        // The password is read only now that it is going to be edited.
                        match get_from_keyring(&name) {
                            Ok(password) => {
                                self.is_editing = true;
                                self.reveal = false;
                                self.app_name_input.set(name);
                                self.password_input.set(password);
                                self.active_input = 0;
                                self.status_message = "Edit app name/password, press Enter to save (Tab to switch fields, F2 to show, Esc to cancel)".to_string();
                            }
                            Err(e) => self.status_message = format!("✗ Error: {}", e),
                        }
                    }
                } else {
                    // Validate inputs
                    if self.app_name_input.value.is_empty() {
                        self.status_message = "✗ App name cannot be empty".to_string();
                        return Ok(());
                    }
                    if self.password_input.value.is_empty() {
                        self.status_message = "✗ Password cannot be empty".to_string();
                        return Ok(());
                    }

                    // Save changes
                    let old_app_name = self.password_list[self.selected_list_item].app_name.clone();
                    let new_app_name = self.app_name_input.value.clone();
                    let new_password = Zeroizing::new(self.password_input.value.clone());

                    // Saved under the new name before anything of the old one is removed,
                    // and never over another application.
                    match rename_and_replace(&old_app_name, &new_app_name, &new_password, Kind::Custom) {
                        Ok(_) => {
                            self.status_message = format!("✓ Custom password updated for '{}'", new_app_name);
                            self.is_editing = false;
                            self.reveal = false;
                            self.app_name_input.clear();
                            self.password_input.clear();
                            self.active_input = 0;
                            self.load_passwords_of(Kind::Custom); // Reload only custom passwords
                            self.selected_list_item = 0;
                        }
                        Err(e) => {
                            self.status_message = format!("✗ Error: {}", e);
                        }
                    }
                }
            }
            KeyCode::Char('r') => {
                if !self.is_editing {
                    self.load_passwords_of(Kind::Custom);
                    self.status_message = "✓ Custom passwords list refreshed".to_string();
                } else {
                    if self.active_input == 0 {
                        self.app_name_input.insert_char('r');
                    } else {
                        self.password_input.insert_char('r');
                    }
                }
            }
            KeyCode::Char(c) => {
                if self.is_editing {
                    if self.active_input == 0 {
                        self.app_name_input.insert_char(c);
                    } else {
                        self.password_input.insert_char(c);
                    }
                }
            }
            KeyCode::Backspace => {
                if self.is_editing {
                    if self.active_input == 0 {
                        self.app_name_input.delete_char();
                    } else {
                        self.password_input.delete_char();
                    }
                }
            }
            KeyCode::Left => {
                if self.is_editing {
                    if self.active_input == 0 {
                        self.app_name_input.move_cursor_left();
                    } else {
                        self.password_input.move_cursor_left();
                    }
                }
            }
            KeyCode::Right if self.is_editing => {
                if self.active_input == 0 {
                    self.app_name_input.move_cursor_right();
                } else {
                    self.password_input.move_cursor_right();
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Handles keys in delete mode
    fn handle_delete_key(&mut self, key: KeyEvent) -> io::Result<()> {
        match key.code {
            KeyCode::Esc => {
                self.mode = Mode::Menu;
            }
            KeyCode::Up => {
                if self.selected_list_item > 0 {
                    self.selected_list_item -= 1;
                }
            }
            KeyCode::Down => {
                if self.selected_list_item < self.password_list.len().saturating_sub(1) {
                    self.selected_list_item += 1;
                }
            }
            KeyCode::Enter => {
                if !self.password_list.is_empty() && self.selected_list_item < self.password_list.len() {
                    let app_name = self.password_list[self.selected_list_item].app_name.clone();
                    self.ask(Pending::Delete(app_name));
                }
            }
            KeyCode::Char('r') => {
                self.load_passwords();
                self.status_message = "✓ List refreshed".to_string();
            }
            _ => {}
        }
        Ok(())
    }

    /// Handles keys for OTP generation
    fn handle_generate_otp_key(&mut self, key: KeyEvent) -> io::Result<()> {
        match key.code {
            KeyCode::Esc => {
                self.mode = Mode::Menu;
            }
            KeyCode::Tab => {
                self.active_input = (self.active_input + 1) % 2;
            }
            KeyCode::Enter => {
                if !self.app_name_input.value.is_empty() {
                    // An empty TTL means the default; anything else must be a valid number.
                    let ttl = if self.length_input.value.is_empty() {
                        crate::app::limits::DEFAULT_TTL_SECONDS
                    } else {
                        match crate::app::limits::parse_ttl(&self.length_input.value) {
                            Ok(ttl) => ttl,
                            Err(e) => {
                                self.status_message = format!("✗ Error: {}", e);
                                return Ok(());
                            }
                        }
                    };

                    // Use the configured default password length for OTP
                    match crate::app::otp::generate_temporary(
                        &self.app_name_input.value,
                        ttl,
                        self.default_password_length,
                        &self.recipe(),
                    ) {
                        Ok(otp) => {
                            let otp = Zeroizing::new(otp);
                            self.status_message = format!(
                                "✓ Temporary password saved for '{}' (expires in {} seconds). {}",
                                self.app_name_input.value,
                                ttl,
                                self.copy(&otp)
                            );
                        }
                        Err(e) => {
                            self.status_message = format!("✗ Error: {}", e);
                        }
                    }
                    self.app_name_input.clear();
                    self.length_input.clear();
                    self.active_input = 0;
                }
            }
            KeyCode::Char(c) => {
                if self.active_input == 0 {
                    self.app_name_input.insert_char(c);
                } else {
                    self.length_input.insert_char(c);
                }
            }
            KeyCode::Backspace => {
                if self.active_input == 0 {
                    self.app_name_input.delete_char();
                } else {
                    self.length_input.delete_char();
                }
            }
            KeyCode::Left => {
                if self.active_input == 0 {
                    self.app_name_input.move_cursor_left();
                } else {
                    self.length_input.move_cursor_left();
                }
            }
            KeyCode::Right => {
                if self.active_input == 0 {
                    self.app_name_input.move_cursor_right();
                } else {
                    self.length_input.move_cursor_right();
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Handles keys for memorizable password generation
    fn handle_memorizable_key(&mut self, key: KeyEvent) -> io::Result<()> {
        match key.code {
            KeyCode::Esc => {
                self.mode = Mode::Menu;
            }
            KeyCode::Enter => {
                if !self.app_name_input.value.is_empty() {
                    match crate::app::password::generate_memorizable_password(&self.app_name_input.value, None) {
                        Ok((password, bits)) => {
                            let password = Zeroizing::new(password);
                            self.status_message = format!(
                                "✓ Memorizable password generated for '{}' ({} words, about {:.0} bits). {}",
                                self.app_name_input.value,
                                crate::app::passphrase::DEFAULT_WORDS,
                                bits,
                                self.copy(&password)
                            );
                            self.app_name_input.clear();
                        }
                        Err(e) => {
                            self.status_message = format!("✗ Error: {}", e);
                        }
                    }
                }
            }
            KeyCode::Char(c) => {
                self.app_name_input.insert_char(c);
            }
            KeyCode::Backspace => {
                self.app_name_input.delete_char();
            }
            KeyCode::Left => {
                self.app_name_input.move_cursor_left();
            }
            KeyCode::Right => {
                self.app_name_input.move_cursor_right();
            }
            _ => {}
        }
        Ok(())
    }

    /// Handles keys for export passwords
    fn handle_export_key(&mut self, key: KeyEvent) -> io::Result<()> {
        if self.handle_file_form_key(key) {
            return Ok(());
        }
        if key.code == KeyCode::Enter && !self.app_name_input.value.is_empty() {
            // A passphrase encrypts the file; without one it is plain text. An existing
            // file is never replaced from here.
            let passphrase = Some(self.password_input.value.as_str()).filter(|typed| !typed.is_empty());
            match crate::app::transfer::export_passwords(&self.app_name_input.value, false, passphrase) {
                Ok(summary) if summary.exported == 0 => {
                    self.status_message = "✗ Nothing to export: no file was written".to_string();
                }
                Ok(summary) => {
                    self.status_message = export_status(&summary, &self.app_name_input.value);
                    self.leave_file_form_fields();
                }
                Err(e) => self.status_message = format!("✗ Error: {}", e),
            }
        }
        Ok(())
    }

    /// Handles keys for import passwords
    fn handle_import_key(&mut self, key: KeyEvent) -> io::Result<()> {
        if self.handle_file_form_key(key) {
            return Ok(());
        }
        if key.code == KeyCode::Enter && !self.app_name_input.value.is_empty() {
            let passphrase = Some(self.password_input.value.as_str()).filter(|typed| !typed.is_empty());
            // Existing applications are never overwritten from here: resolving conflicts is
            // an explicit choice made on the command line.
            let imported = match (crate::app::transfer::is_encrypted(&self.app_name_input.value), passphrase) {
                (Ok(true), None) => {
                    self.status_message =
                        "✗ This file is encrypted: type its passphrase in the second field (Tab)".to_string();
                    self.active_input = 1;
                    return Ok(());
                }
                (Err(e), _) => Err(e),
                (Ok(_), passphrase) => crate::app::transfer::import_passwords(
                    &self.app_name_input.value,
                    crate::app::transfer::OnConflict::Fail,
                    passphrase,
                ),
            };
            match imported {
                Ok(summary) => {
                    self.status_message =
                        format!("✓ {} passwords imported from '{}'", summary.created, self.app_name_input.value);
                    if summary.without_password > 0 {
                        self.status_message
                            .push_str(&format!(" ({} entries without a password left out)", summary.without_password));
                    }
                    if summary.seeds_left_out > 0 {
                        self.status_message.push_str(&format!(
                            ". {} had a seed of one-time codes that is not understood: keep the file until you have \
                             seen to them",
                            summary.seeds_left_out
                        ));
                    }
                    self.leave_file_form_fields();
                }
                Err(e) => self.status_message = format!("✗ Error: {}", e),
            }
        }
        Ok(())
    }

    /// Empties the two fields of the export and import forms.
    fn leave_file_form_fields(&mut self) {
        self.app_name_input.clear();
        self.password_input.clear();
        self.reveal = false;
        self.active_input = 0;
    }

    /// Handles what the export and import forms share: a file path, a passphrase that is
    /// masked as it is typed, and moving between the two. Returns whether the key was one of
    /// those; Enter is left to the form.
    fn handle_file_form_key(&mut self, key: KeyEvent) -> bool {
        let passphrase = self.active_input == 1;
        let field = if passphrase { &mut self.password_input } else { &mut self.app_name_input };
        match key.code {
            KeyCode::Esc => {
                self.leave_file_form_fields();
                self.mode = Mode::Menu;
            }
            KeyCode::Tab | KeyCode::BackTab => self.active_input = (self.active_input + 1) % 2,
            KeyCode::F(2) => self.reveal = !self.reveal,
            KeyCode::Char(c) => field.insert_char(c),
            KeyCode::Backspace => field.delete_char(),
            KeyCode::Left => field.move_cursor_left(),
            KeyCode::Right => field.move_cursor_right(),
            _ => return false,
        }
        true
    }

    /// Handles keys in the auto-lock screen
    fn handle_auto_lock_key(&mut self, key: KeyEvent) -> io::Result<()> {
        match key.code {
            KeyCode::Esc => {
                self.mode = Mode::Menu;
            }
            KeyCode::Enter => match crate::app::limits::parse_auto_lock(&self.length_input.value) {
                Ok(seconds) => {
                    let saved = set_setting(crate::app::keyring::AUTO_LOCK_SETTING, &seconds.to_string());
                    self.auto_lock = (seconds > 0).then(|| Duration::from_secs(seconds));
                    self.status_message = match (saved, seconds) {
                        (Err(e), _) => format!("✗ Failed to save setting: {}", e),
                        (Ok(()), 0) => "✓ Auto-lock is off".to_string(),
                        (Ok(()), seconds) => {
                            format!("✓ The interface will close after {} seconds without input", seconds)
                        }
                    };
                    self.mode = Mode::Menu;
                }
                Err(e) => {
                    self.status_message = format!("✗ Error: {}", e);
                }
            },
            KeyCode::Char(c) if c.is_ascii_digit() => {
                self.length_input.insert_char(c);
            }
            KeyCode::Backspace => {
                self.length_input.delete_char();
            }
            KeyCode::Left => {
                self.length_input.move_cursor_left();
            }
            KeyCode::Right => {
                self.length_input.move_cursor_right();
            }
            _ => {}
        }
        Ok(())
    }

    /// Handles keys in settings mode
    fn handle_settings_key(&mut self, key: KeyEvent) -> io::Result<()> {
        match key.code {
            KeyCode::Esc => {
                self.mode = Mode::Menu;
            }
            KeyCode::Enter => {
                // Parse and save the new default password length
                match crate::app::limits::parse_length(&self.length_input.value) {
                    Ok(length) => {
                        self.default_password_length = length;
                        // Save to keyring for persistence
                        if let Err(e) = Self::save_password_length_setting(length) {
                            self.status_message = format!("✗ Failed to save setting: {}", e);
                        } else {
                            self.status_message =
                                format!("✓ Default password length set to {} characters (saved)", length);
                        }
                        self.mode = Mode::Menu;
                    }
                    Err(e) => {
                        self.status_message = format!("✗ Error: {}", e);
                    }
                }
            }
            KeyCode::Char(c) if c.is_ascii_digit() => {
                self.length_input.insert_char(c);
            }
            KeyCode::Backspace => {
                self.length_input.delete_char();
            }
            KeyCode::Left => {
                self.length_input.move_cursor_left();
            }
            KeyCode::Right => {
                self.length_input.move_cursor_right();
            }
            _ => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::keyring::{save_temporary, save_to_keyring};
    use crossterm::event::KeyModifiers;

    pub(super) fn fresh_app() -> App {
        crate::app::teststore::memory::fresh();
        App::new()
    }

    pub(super) fn press(app: &mut App, code: KeyCode) {
        app.handle_key(KeyEvent::new(code, KeyModifiers::NONE)).unwrap();
    }

    /// Opens `item` from the main menu.
    pub(super) fn choose(app: &mut App, item: MenuItem) {
        app.selected_menu = MENU.iter().position(|listed| *listed == item).unwrap();
        press(app, KeyCode::Enter);
    }

    pub(super) fn type_text(app: &mut App, text: &str) {
        for c in text.chars() {
            press(app, KeyCode::Char(c));
        }
    }

    #[test]
    fn a_temporary_password_can_be_generated_in_an_empty_vault() {
        let mut app = fresh_app();
        app.selected_menu = 6; // Generate OTP

        press(&mut app, KeyCode::Enter);

        assert_eq!(app.mode, Mode::GenerateOTP, "status: {}", app.status_message);
    }

    #[test]
    fn a_memorizable_password_can_be_generated_in_an_empty_vault() {
        let mut app = fresh_app();
        app.selected_menu = 7; // Generate Memorizable Password

        press(&mut app, KeyCode::Enter);

        assert_eq!(app.mode, Mode::Memorizable, "status: {}", app.status_message);
    }

    #[test]
    fn generating_a_temporary_password_for_an_existing_application_is_refused() {
        let mut app = fresh_app();
        save_to_keyring("gmail", "permanent-in-use").unwrap();
        app.selected_menu = 6; // Generate OTP
        press(&mut app, KeyCode::Enter);
        type_text(&mut app, "gmail");

        press(&mut app, KeyCode::Enter);

        assert!(app.status_message.contains("already exists"), "status: {}", app.status_message);
        assert_eq!(get_from_keyring("gmail").unwrap(), "permanent-in-use");
    }

    #[test]
    fn expired_temporary_passwords_are_removed_while_the_tui_is_running() {
        let mut app = fresh_app();
        save_temporary("vpn", "expired-temporary", 1).unwrap();

        app.tick();

        let raw = crate::app::store::entry(crate::app::SECRET_SERVICE, "vpn").unwrap().get_password();
        assert!(matches!(raw, Err(keyring::Error::NoEntry)), "got {raw:?}");
    }

    #[test]
    fn an_invalid_ttl_is_reported_and_nothing_is_stored() {
        let mut app = fresh_app();
        app.selected_menu = 6; // Generate Temporary Password
        press(&mut app, KeyCode::Enter);
        type_text(&mut app, "vpn");
        press(&mut app, KeyCode::Tab);
        type_text(&mut app, "soon");

        press(&mut app, KeyCode::Enter);

        assert!(app.status_message.contains("not a valid time-to-live"), "status: {}", app.status_message);
        assert!(get_from_keyring("vpn").is_err());
    }

    #[test]
    fn the_default_length_setting_rejects_values_outside_the_limits() {
        let mut app = fresh_app();
        app.selected_menu = 10; // Settings
        press(&mut app, KeyCode::Enter);
        while !app.length_input.value.is_empty() {
            press(&mut app, KeyCode::Backspace);
        }
        type_text(&mut app, "4");

        press(&mut app, KeyCode::Enter);

        assert!(app.status_message.contains("between 8 and 128"), "status: {}", app.status_message);
        assert_eq!(app.default_password_length, 30);
    }

    // --- What the screen shows ---------------------------------------------------------------

    /// The interface drawn on an 110x40 screen, one string per row.
    pub(super) fn screen(app: &App) -> Vec<String> {
        use ratatui::{backend::TestBackend, Terminal};
        let mut terminal = Terminal::new(TestBackend::new(110, 40)).unwrap();
        terminal.draw(|frame| crate::ui::ui_render::render(frame, app)).unwrap();
        let buffer = terminal.backend().buffer().clone();
        (0..buffer.area.height)
            .map(|y| (0..buffer.area.width).map(|x| buffer[(x, y)].symbol()).collect::<String>())
            .collect()
    }

    fn row_of<'a>(rows: &'a [String], text: &str) -> &'a str {
        rows.iter().find(|row| row.contains(text)).unwrap_or_else(|| panic!("no row shows {text:?}"))
    }

    const ALL_MODES: [Mode; 25] = [
        Mode::Menu,
        Mode::Create,
        Mode::CreateCustom,
        Mode::List,
        Mode::UpdateAuto,
        Mode::UpdateCustom,
        Mode::Delete,
        Mode::View,
        Mode::GenerateOTP,
        Mode::Memorizable,
        Mode::Export,
        Mode::Import,
        Mode::Settings,
        Mode::AutoLock,
        Mode::Details,
        Mode::History,
        Mode::Trash,
        Mode::Unlock,
        Mode::MasterPassword,
        Mode::Audit,
        Mode::Sync,
        Mode::Vaults,
        Mode::Secrets,
        Mode::Seed,
        Mode::Rename,
    ];

    #[test]
    fn every_screen_can_be_drawn_on_large_and_tiny_terminals() {
        use ratatui::{backend::TestBackend, Terminal};
        for editing in [false, true] {
            for (width, height) in [(110, 40), (40, 12), (10, 4), (1, 1)] {
                for mode in ALL_MODES {
                    let mut app = app_with_three_entries(2); // a list is loaded
                    app.mode = mode;
                    app.is_editing = editing;
                    app.viewed = Some(Zeroizing::new("viewed-password".to_string()));
                    app.password_input.set("contraseña 日本 🔒".to_string());
                    app.status_message =
                        "✓ a status message long enough to need wrapping on a narrow screen".to_string();

                    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
                    terminal.draw(|frame| crate::ui::ui_render::render(frame, &app)).unwrap();
                }
            }
        }
    }

    #[test]
    fn the_list_does_not_reveal_how_long_each_password_is() {
        let mut app = fresh_app();
        crate::app::keyring::save_password("short-one", "12345", Kind::Custom).unwrap();
        crate::app::keyring::save_password("long-one", &"x".repeat(30), Kind::Custom).unwrap();
        app.selected_menu = 2; // List All Passwords
        press(&mut app, KeyCode::Enter);

        let rows = screen(&app);

        // A row is the name and what is recorded about the entry. Nothing in it comes from
        // the password: not the password, and not a mask whose length would give its away.
        let after_the_name =
            |name: &str| row_of(&rows, name).split_once(name).unwrap().1.trim_matches([' ', '│']).len();
        assert_eq!(after_the_name("short-one"), after_the_name("long-one"));
        assert!(!rows.iter().any(|row| row.contains("12345") || row.contains(&"x".repeat(30))));
    }

    pub(super) fn shows(app: &App, text: &str) -> bool {
        screen(app).iter().any(|row| row.contains(text))
    }

    /// A vault with one custom password, opened at the given menu entry.
    fn app_with_bank_password(menu: usize) -> App {
        let mut app = fresh_app();
        crate::app::keyring::save_password("bank", "Sup3rS3cretBank", Kind::Custom).unwrap();
        app.selected_menu = menu;
        press(&mut app, KeyCode::Enter);
        app
    }

    #[test]
    fn a_password_being_typed_is_masked_until_the_user_asks_to_see_it() {
        let mut app = fresh_app();
        app.selected_menu = 1; // Create Custom Password
        press(&mut app, KeyCode::Enter);
        type_text(&mut app, "github");
        press(&mut app, KeyCode::Tab);
        type_text(&mut app, "MyTypedSecret42");

        assert!(!shows(&app, "MyTypedSecret42"), "the password is on screen in clear");
        assert!(shows(&app, "github"), "the name is not a secret");

        press(&mut app, KeyCode::F(2));
        assert!(shows(&app, "MyTypedSecret42"), "F2 shows it");

        press(&mut app, KeyCode::F(2));
        assert!(!shows(&app, "MyTypedSecret42"), "and F2 hides it again");
    }

    #[test]
    fn screens_that_only_show_names_hold_no_passwords_in_memory() {
        for menu in [2, 4, 5] {
            // List, Update Custom, Delete
            let app = app_with_bank_password(menu);

            assert!(!app.password_list.is_empty());
            assert!(!format!("{:?}", app.password_list).contains("Sup3rS3cretBank"), "menu {menu}");
            assert_eq!(app.password_input.value, "", "menu {menu}");
            assert!(app.viewed.is_none(), "menu {menu}");
        }
    }

    #[test]
    fn a_viewed_password_stays_hidden_until_asked_and_is_forgotten_on_leaving() {
        let mut app = app_with_bank_password(2); // List All Passwords

        press(&mut app, KeyCode::Enter); // view "bank"
        assert_eq!(app.mode, Mode::View);
        assert!(!shows(&app, "Sup3rS3cretBank"), "viewing does not put the password on screen by itself");

        press(&mut app, KeyCode::Char('s'));
        assert!(shows(&app, "Sup3rS3cretBank"));

        press(&mut app, KeyCode::Esc);
        assert_eq!(app.mode, Mode::List);
        assert!(app.viewed.is_none(), "the password is not kept after leaving the screen");
        assert!(!shows(&app, "Sup3rS3cretBank"));
    }

    #[test]
    fn a_password_can_be_copied_from_the_list_without_ever_being_shown() {
        let mut app = app_with_bank_password(2);

        press(&mut app, KeyCode::Char('c'));

        assert_eq!(crate::app::clipboard::last_copied().as_deref(), Some("Sup3rS3cretBank"));
        assert!(app.status_message.contains("clipboard"), "status: {}", app.status_message);
        assert!(!shows(&app, "Sup3rS3cretBank"));
        assert!(app.viewed.is_none());
    }

    #[test]
    fn a_new_temporary_password_is_copied_instead_of_being_left_in_the_status_bar() {
        let mut app = fresh_app();
        app.selected_menu = 6; // Generate Temporary Password
        press(&mut app, KeyCode::Enter);
        type_text(&mut app, "vpn");

        press(&mut app, KeyCode::Enter);

        let stored = get_from_keyring("vpn").unwrap();
        assert!(!app.status_message.contains(&stored), "status: {}", app.status_message);
        assert!(!shows(&app, &stored));
        assert_eq!(crate::app::clipboard::last_copied(), Some(stored));
    }

    #[test]
    fn a_newly_generated_password_is_copied_so_it_can_be_used() {
        let mut app = fresh_app();
        app.selected_menu = 0; // Create New Password
        press(&mut app, KeyCode::Enter);
        type_text(&mut app, "gmail");

        press(&mut app, KeyCode::Enter);

        assert_eq!(crate::app::clipboard::last_copied(), Some(get_from_keyring("gmail").unwrap()));
        assert!(app.status_message.contains("clipboard"), "status: {}", app.status_message);
    }

    #[test]
    fn a_custom_password_is_loaded_only_while_it_is_being_edited() {
        let mut app = app_with_bank_password(4); // Update Custom Password
        assert_eq!(app.password_input.value, "");

        press(&mut app, KeyCode::Enter); // start editing
        assert_eq!(app.password_input.value, "Sup3rS3cretBank");
        assert!(!shows(&app, "Sup3rS3cretBank"), "and it is masked while editing");

        press(&mut app, KeyCode::Esc); // cancel
        assert_eq!(app.password_input.value, "");
    }

    #[test]
    fn the_debug_form_of_an_input_field_does_not_contain_what_was_typed() {
        let field = typed("s3cret-typed");

        assert!(!format!("{field:?}").contains("s3cret-typed"));
    }

    // --- Nothing is destroyed without a confirmation ---------------------------------------

    /// Opens a menu entry on a vault with two custom and one generated password.
    fn app_with_three_entries(menu: usize) -> App {
        let mut app = fresh_app();
        crate::app::keyring::save_password("a", "password-of-A", Kind::Custom).unwrap();
        crate::app::keyring::save_password("b", "password-of-B", Kind::Custom).unwrap();
        crate::app::keyring::save_password("generated", "ORIGINAL-IN-USE", Kind::Auto).unwrap();
        app.selected_menu = menu;
        press(&mut app, KeyCode::Enter);
        app
    }

    #[test]
    fn deleting_asks_first_and_any_other_key_cancels() {
        let mut app = app_with_three_entries(5); // Delete Password

        press(&mut app, KeyCode::Enter);
        assert!(get_from_keyring("a").is_ok(), "one key press must not delete: {}", app.status_message);
        assert!(app.status_message.contains("Delete 'a'?"), "status: {}", app.status_message);

        press(&mut app, KeyCode::Char('n'));
        assert!(get_from_keyring("a").is_ok());
        assert!(app.status_message.contains("Cancelled"), "status: {}", app.status_message);

        // The cancelled question is gone: a later "y" confirms nothing.
        press(&mut app, KeyCode::Char('y'));
        assert!(get_from_keyring("a").is_ok());
    }

    #[test]
    fn deleting_happens_once_confirmed_with_y() {
        let mut app = app_with_three_entries(5);

        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Char('y'));

        assert!(get_from_keyring("a").is_err());
        assert!(get_from_keyring("b").is_ok(), "only the selected entry is deleted");
    }

    #[test]
    fn regenerating_asks_first_and_keeps_the_password_it_replaces() {
        let mut app = app_with_three_entries(3); // Update Auto-generated Password

        press(&mut app, KeyCode::Enter); // select "generated"
        press(&mut app, KeyCode::Enter); // save
        assert_eq!(get_from_keyring("generated").unwrap(), "ORIGINAL-IN-USE", "status: {}", app.status_message);
        assert!(app.status_message.contains("Press y to confirm"), "status: {}", app.status_message);

        press(&mut app, KeyCode::Esc);
        assert_eq!(get_from_keyring("generated").unwrap(), "ORIGINAL-IN-USE");

        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Char('y'));
        assert_ne!(get_from_keyring("generated").unwrap(), "ORIGINAL-IN-USE");
        assert_eq!(previous_password("generated", 1).unwrap(), "ORIGINAL-IN-USE", "it can be brought back");
    }

    #[test]
    fn renaming_onto_an_existing_application_is_refused_and_both_keep_their_passwords() {
        let mut app = app_with_three_entries(4); // Update Custom Password

        press(&mut app, KeyCode::Enter); // edit "a"
        press(&mut app, KeyCode::Backspace);
        type_text(&mut app, "b");
        press(&mut app, KeyCode::Enter);

        assert!(app.status_message.contains("already exists"), "status: {}", app.status_message);
        assert_eq!(get_from_keyring("a").unwrap(), "password-of-A");
        assert_eq!(get_from_keyring("b").unwrap(), "password-of-B");
    }

    #[test]
    fn a_rename_that_cannot_be_saved_does_not_lose_the_original() {
        let mut app = app_with_three_entries(4);

        press(&mut app, KeyCode::Enter); // edit "a"
        type_text(&mut app, " "); // a name ending in a space is not valid
        press(&mut app, KeyCode::Enter);

        assert!(app.status_message.starts_with('✗'), "status: {}", app.status_message);
        assert_eq!(get_from_keyring("a").unwrap(), "password-of-A", "the original must still be there");
    }

    #[test]
    fn renaming_moves_the_password_to_the_new_name() {
        let mut app = app_with_three_entries(4);

        press(&mut app, KeyCode::Enter); // edit "a"
        type_text(&mut app, "-renamed");
        press(&mut app, KeyCode::Enter);

        assert_eq!(get_from_keyring("a-renamed").unwrap(), "password-of-A", "status: {}", app.status_message);
        assert!(get_from_keyring("a").is_err());
    }

    #[test]
    fn creating_a_custom_password_never_replaces_an_existing_application() {
        let mut app = app_with_three_entries(1); // Create Custom Password
        type_text(&mut app, "a");
        press(&mut app, KeyCode::Tab);
        type_text(&mut app, "something-else");

        press(&mut app, KeyCode::Enter);

        assert!(app.status_message.contains("already exists"), "status: {}", app.status_message);
        assert_eq!(get_from_keyring("a").unwrap(), "password-of-A");
    }

    // --- Text input works with any character ------------------------------------------------

    fn typed(text: &str) -> InputField {
        let mut field = InputField::new();
        for c in text.chars() {
            field.insert_char(c);
        }
        field
    }

    #[test]
    fn accented_wide_and_emoji_characters_can_be_typed() {
        for text in ["contraseña", "é1", "🔒x", "日本語 パスワード", "ñ", "naïve café"] {
            assert_eq!(typed(text).value, text);
        }
    }

    #[test]
    fn backspace_removes_one_character_whatever_its_size_in_bytes() {
        let mut field = typed("añ🔒");

        field.delete_char();
        assert_eq!(field.value, "añ");
        field.delete_char();
        assert_eq!(field.value, "a");
        field.delete_char();
        field.delete_char(); // nothing left to delete
        assert_eq!(field.value, "");
    }

    #[test]
    fn the_cursor_moves_by_characters_so_text_can_be_inserted_anywhere() {
        let mut field = typed("ñ🔒b");

        field.move_cursor_left();
        field.insert_char('X');
        assert_eq!(field.value, "ñ🔒Xb");

        for _ in 0..10 {
            field.move_cursor_left(); // stops at the start
        }
        field.insert_char('¿');
        assert_eq!(field.value, "¿ñ🔒Xb");

        for _ in 0..10 {
            field.move_cursor_right(); // stops at the end
        }
        field.insert_char('!');
        assert_eq!(field.value, "¿ñ🔒Xb!");
    }

    #[test]
    fn the_cursor_column_counts_screen_cells_not_bytes() {
        assert_eq!(typed("abc").cursor_column(), 3);
        assert_eq!(typed("añ").cursor_column(), 2, "ñ is two bytes and one cell");
        assert_eq!(typed("日本").cursor_column(), 4, "each of these is three bytes and two cells");
    }

    #[test]
    fn a_field_loaded_with_text_has_its_cursor_at_the_end() {
        let mut field = InputField::new();

        field.set("contraseña".to_string());
        field.insert_char('!');

        assert_eq!(field.value, "contraseña!");
    }

    #[test]
    fn a_name_and_a_password_with_accents_can_be_saved_from_the_interface() {
        let mut app = fresh_app();
        app.selected_menu = 1; // Create Custom Password
        press(&mut app, KeyCode::Enter);
        type_text(&mut app, "Mi contraseña del banco");
        press(&mut app, KeyCode::Tab);
        type_text(&mut app, "señal-única-🔒");

        press(&mut app, KeyCode::Enter);

        assert_eq!(
            get_from_keyring("Mi contraseña del banco").unwrap(),
            "señal-única-🔒",
            "status: {}",
            app.status_message
        );
    }

    #[test]
    fn editing_an_existing_name_with_accents_does_not_panic() {
        let mut app = fresh_app();
        crate::app::keyring::save_password("señal", "pw", Kind::Custom).unwrap();
        app.selected_menu = 4; // Update Custom Password
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Enter); // start editing "señal"

        press(&mut app, KeyCode::Backspace);
        type_text(&mut app, "ización");

        assert_eq!(app.app_name_input.value, "señaización");
    }

    // --- Auto-lock: the interface closes itself when nobody is using it --------------------

    pub(super) fn idle_for(app: &mut App, seconds: u64) {
        let now = app.last_activity + Duration::from_secs(seconds);
        app.tick_at(now);
    }

    /// An application in use: a list with passwords loaded and a password half typed.
    fn app_holding_secrets() -> App {
        let mut app = fresh_app();
        save_to_keyring("bank", "Sup3rS3cretBank").unwrap();
        app.selected_menu = 2; // List All Passwords
        press(&mut app, KeyCode::Enter);
        app.password_input.value = "half-typed-secret".to_string();
        app.status_message = "something shown earlier".to_string();
        assert!(!app.password_list.is_empty());
        app
    }

    #[test]
    fn by_default_the_interface_closes_after_five_minutes_without_input() {
        let mut app = fresh_app();

        idle_for(&mut app, 299);
        assert!(!app.should_quit);

        idle_for(&mut app, 300);
        assert!(app.should_quit && app.closed_for_inactivity);
    }

    #[test]
    fn closing_for_inactivity_forgets_every_secret_held_in_memory() {
        let mut app = app_holding_secrets();

        idle_for(&mut app, 300);

        assert!(app.password_list.is_empty());
        assert_eq!(app.password_input.value, "");
        assert_eq!(app.app_name_input.value, "");
        assert_eq!(app.status_message, "");
    }

    #[test]
    fn a_key_press_starts_the_idle_time_again() {
        let mut app = fresh_app();
        app.last_activity -= Duration::from_secs(290); // almost idle for too long

        press(&mut app, KeyCode::Down);

        idle_for(&mut app, 299);
        assert!(!app.should_quit, "the key press must have restarted the count");
    }

    #[test]
    fn the_idle_time_comes_from_the_settings_and_zero_turns_auto_lock_off() {
        crate::app::teststore::memory::fresh();
        set_setting(crate::app::keyring::AUTO_LOCK_SETTING, "60").unwrap();
        let mut app = App::new();
        idle_for(&mut app, 59);
        assert!(!app.should_quit);
        idle_for(&mut app, 60);
        assert!(app.should_quit);

        set_setting(crate::app::keyring::AUTO_LOCK_SETTING, "0").unwrap();
        let mut app = App::new();
        idle_for(&mut app, 100_000);
        assert!(!app.should_quit, "auto-lock is off");
    }

    #[test]
    fn the_idle_time_is_set_from_the_menu_and_remembered() {
        let mut app = fresh_app();
        app.selected_menu = 11; // Auto-Lock
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.mode, Mode::AutoLock);
        while !app.length_input.value.is_empty() {
            press(&mut app, KeyCode::Backspace);
        }
        type_text(&mut app, "120");

        press(&mut app, KeyCode::Enter);

        assert_eq!(crate::app::keyring::setting(crate::app::keyring::AUTO_LOCK_SETTING).as_deref(), Some("120"));
        idle_for(&mut app, 119);
        assert!(!app.should_quit);
        idle_for(&mut app, 120);
        assert!(app.should_quit);
    }

    #[test]
    fn an_idle_time_outside_the_limits_is_rejected() {
        let mut app = fresh_app();
        app.selected_menu = 11;
        press(&mut app, KeyCode::Enter);
        while !app.length_input.value.is_empty() {
            press(&mut app, KeyCode::Backspace);
        }
        type_text(&mut app, "5");

        press(&mut app, KeyCode::Enter);

        assert_eq!(app.mode, Mode::AutoLock, "the screen stays open: {}", app.status_message);
        assert!(app.status_message.contains("between 10 and"), "status: {}", app.status_message);
        assert_eq!(crate::app::keyring::setting(crate::app::keyring::AUTO_LOCK_SETTING), None);
    }

    // --- What is recorded about an entry besides its password -------------------------------

    pub(super) fn app_viewing_gmail() -> App {
        crate::app::teststore::memory::fresh();
        let details = crate::app::details::Details {
            username: "me@example.com".into(),
            url: "https://mail.example.com".into(),
            notes: "first line\nsecond line".into(),
            tags: vec!["mail".into()],
            rotate_every: None,
        };
        crate::app::keyring::create_password_with_details("gmail", "s3cret-password", Kind::Custom, details).unwrap();
        let mut app = App::new();
        app.selected_menu = 2;
        press(&mut app, KeyCode::Enter); // the list
        press(&mut app, KeyCode::Enter); // view "gmail"
        app
    }

    fn details_of_gmail() -> crate::app::details::Details {
        crate::app::keyring::record_of("gmail").unwrap().unwrap().details
    }

    #[test]
    fn viewing_an_entry_shows_what_is_recorded_about_it() {
        let app = app_viewing_gmail();

        assert_eq!(app.mode, Mode::View);
        for expected in ["me@example.com", "https://mail.example.com", "mail", "first line", "second line"] {
            assert!(shows(&app, expected), "'{expected}' is not on the screen");
        }
        assert!(!shows(&app, "s3cret-password"), "the password stays masked");
    }

    #[test]
    fn the_details_are_edited_from_the_view_without_touching_the_password() {
        let mut app = app_viewing_gmail();

        press(&mut app, KeyCode::Char('e'));
        assert_eq!(app.mode, Mode::Details);
        assert_eq!(app.detail_inputs[0].value, "me@example.com", "the form starts with what is recorded");
        for _ in 0.."me@example.com".len() {
            press(&mut app, KeyCode::Backspace);
        }
        type_text(&mut app, "other@example.com");
        press(&mut app, KeyCode::Tab); // address
        press(&mut app, KeyCode::Tab); // tags
        type_text(&mut app, ", work");
        press(&mut app, KeyCode::Enter);

        assert_eq!(app.mode, Mode::View, "{}", app.status_message);
        let details = details_of_gmail();
        assert_eq!(details.username, "other@example.com");
        assert_eq!(details.tags, ["mail", "work"]);
        assert_eq!(details.url, "https://mail.example.com");
        assert_eq!(details.notes, "first line\nsecond line", "a field that was not edited keeps its line breaks");
        assert_eq!(get_from_keyring("gmail").unwrap(), "s3cret-password");
        assert!(shows(&app, "other@example.com"), "the view shows the new details");
    }

    #[test]
    fn leaving_the_details_form_with_esc_changes_nothing() {
        let mut app = app_viewing_gmail();
        let before = details_of_gmail();

        press(&mut app, KeyCode::Char('e'));
        type_text(&mut app, "-edited");
        press(&mut app, KeyCode::Esc);

        assert_eq!(app.mode, Mode::View);
        assert_eq!(details_of_gmail(), before);
    }

    #[test]
    fn details_that_are_not_valid_are_reported_and_the_form_stays_open() {
        let mut app = app_viewing_gmail();
        let before = details_of_gmail();

        press(&mut app, KeyCode::Char('e'));
        press(&mut app, KeyCode::Tab);
        press(&mut app, KeyCode::Tab); // tags
        type_text(&mut app, &format!(", {}", "x".repeat(41)));
        press(&mut app, KeyCode::Enter);

        assert_eq!(app.mode, Mode::Details);
        assert!(app.status_message.starts_with('✗'), "{}", app.status_message);
        assert_eq!(details_of_gmail(), before);
    }

    #[test]
    fn a_line_break_can_be_typed_in_the_notes_and_nowhere_else() {
        let mut app = app_viewing_gmail();

        press(&mut app, KeyCode::Char('e'));
        press(&mut app, KeyCode::F(3)); // in the user name: ignored
        for _ in 0..3 {
            press(&mut app, KeyCode::Tab);
        }
        press(&mut app, KeyCode::F(3));
        type_text(&mut app, "third line");
        press(&mut app, KeyCode::Enter);

        let details = details_of_gmail();
        assert_eq!(details.notes, "first line\nsecond line\nthird line");
        assert_eq!(details.username, "me@example.com");
    }

    #[test]
    fn the_fields_of_the_details_form_are_walked_in_both_directions() {
        let mut app = app_viewing_gmail();
        press(&mut app, KeyCode::Char('e'));

        press(&mut app, KeyCode::BackTab);
        assert_eq!(app.active_input, DETAIL_FIELDS.len() - 1, "from the first field back to the last");
        press(&mut app, KeyCode::Tab);
        assert_eq!(app.active_input, 0);
        press(&mut app, KeyCode::Down);
        assert_eq!(app.active_input, 1);
        press(&mut app, KeyCode::Up);
        assert_eq!(app.active_input, 0);
    }

    #[test]
    fn closing_for_inactivity_forgets_the_details_on_screen() {
        let mut app = app_viewing_gmail();
        press(&mut app, KeyCode::Char('e'));

        idle_for(&mut app, 300);

        assert!(app.viewed_record.is_none());
        assert!(app.detail_inputs.iter().all(|input| input.value.is_empty()));
    }

    #[test]
    fn how_often_to_change_a_password_is_one_of_its_details() {
        let mut app = app_viewing_gmail();
        press(&mut app, KeyCode::Char('e'));
        press(&mut app, KeyCode::BackTab); // the last field
        type_text(&mut app, "soon");
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.mode, Mode::Details);
        assert!(app.status_message.starts_with('✗'), "{}", app.status_message);
        for _ in 0..4 {
            press(&mut app, KeyCode::Backspace);
        }
        type_text(&mut app, "12w");
        press(&mut app, KeyCode::Enter);

        assert_eq!(details_of_gmail().rotate_every, Some(84), "{}", app.status_message);
        press(&mut app, KeyCode::Char('e'));
        assert!(shows(&app, "84d"), "the form starts with what is recorded");
        press(&mut app, KeyCode::Enter);
        assert_eq!(details_of_gmail().rotate_every, Some(84));
    }

    // --- Previous passwords -------------------------------------------------------------------

    fn app_viewing_an_entry_replaced_twice() -> App {
        crate::app::teststore::memory::fresh();
        create_password("gmail", "first-password", Kind::Custom).unwrap();
        crate::app::keyring::replace_password("gmail", "second-password", Kind::Custom).unwrap();
        crate::app::keyring::replace_password("gmail", "third-password", Kind::Custom).unwrap();
        let mut app = App::new();
        app.selected_menu = 2;
        press(&mut app, KeyCode::Enter); // the list
        press(&mut app, KeyCode::Enter); // view "gmail"
        app
    }

    #[test]
    fn the_view_says_how_many_previous_passwords_an_entry_has() {
        let app = app_viewing_an_entry_replaced_twice();

        assert!(shows(&app, "Previous passwords: 2"));
    }

    #[test]
    fn previous_passwords_are_listed_without_being_shown() {
        let mut app = app_viewing_an_entry_replaced_twice();

        press(&mut app, KeyCode::Char('h'));

        assert_eq!(app.mode, Mode::History);
        assert!(shows(&app, "replaced"));
        for password in ["first-password", "second-password", "third-password"] {
            assert!(!shows(&app, password), "'{password}' is on the screen");
        }
    }

    #[test]
    fn the_one_time_code_of_an_entry_is_copied_from_its_screen() {
        let mut app = app_viewing_an_entry_replaced_twice();
        press(&mut app, KeyCode::Char('t'));
        assert!(app.status_message.starts_with('✗'), "it has none: {}", app.status_message);

        let name = app.viewed_record.as_ref().unwrap().name.clone();
        crate::app::totp::set(&name, "GEZDGNBVGY3TQOJQ").unwrap();
        press(&mut app, KeyCode::Char('t'));

        let copied = crate::app::clipboard::last_copied().unwrap();
        assert!(copied.len() == 6 && copied.bytes().all(|digit| digit.is_ascii_digit()), "{copied}");
        assert!(shows(&app, &copied));
    }

    #[test]
    fn a_previous_password_is_copied_from_the_history_without_being_shown() {
        let mut app = app_viewing_an_entry_replaced_twice();
        press(&mut app, KeyCode::Char('h'));

        press(&mut app, KeyCode::Down); // number 2, the older one
        press(&mut app, KeyCode::Char('c'));

        assert_eq!(crate::app::clipboard::last_copied().as_deref(), Some("first-password"));
        assert!(!shows(&app, "first-password"));
    }

    #[test]
    fn rolling_back_from_the_history_asks_first_and_any_other_key_cancels() {
        let mut app = app_viewing_an_entry_replaced_twice();
        press(&mut app, KeyCode::Char('h'));

        press(&mut app, KeyCode::Char('r'));
        assert!(app.pending.is_some(), "it waits for a confirmation");
        press(&mut app, KeyCode::Char('n'));

        assert_eq!(get_from_keyring("gmail").unwrap(), "third-password");
    }

    #[test]
    fn rolling_back_once_confirmed_returns_to_the_entry_with_its_previous_password() {
        let mut app = app_viewing_an_entry_replaced_twice();
        press(&mut app, KeyCode::Char('h'));

        press(&mut app, KeyCode::Char('r'));
        press(&mut app, KeyCode::Char('y'));

        assert_eq!(get_from_keyring("gmail").unwrap(), "second-password");
        assert_eq!(app.mode, Mode::View);
        assert_eq!(app.viewed.as_ref().map(|password| password.as_str()), Some("second-password"));
        assert!(shows(&app, "Previous passwords: 2"), "the replaced one is kept, the restored one is not");
    }

    #[test]
    fn an_entry_whose_password_was_never_replaced_has_no_history_to_open() {
        let mut app = app_with_bank_password(2);
        press(&mut app, KeyCode::Enter); // view "bank"

        press(&mut app, KeyCode::Char('h'));

        assert_eq!(app.mode, Mode::View);
        assert!(app.status_message.contains("no previous passwords"), "{}", app.status_message);
    }

    #[test]
    fn leaving_the_history_returns_to_the_entry() {
        let mut app = app_viewing_an_entry_replaced_twice();
        press(&mut app, KeyCode::Char('h'));

        press(&mut app, KeyCode::Esc);

        assert_eq!(app.mode, Mode::View);
        assert!(app.viewed.is_some(), "the entry is still open");
    }

    // --- The trash ------------------------------------------------------------------------------

    /// An interface with "a" deleted and the trash screen open.
    fn app_with_a_in_the_trash() -> App {
        let mut app = app_with_three_entries(5); // Delete Password
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Char('y'));
        press(&mut app, KeyCode::Esc);
        app.selected_menu = 12; // Trash
        press(&mut app, KeyCode::Enter);
        app
    }

    #[test]
    fn deleting_from_the_interface_moves_the_entry_to_the_trash() {
        let mut app = app_with_three_entries(5);

        press(&mut app, KeyCode::Enter);
        assert!(app.status_message.contains("trash"), "the question says where it goes: {}", app.status_message);
        press(&mut app, KeyCode::Char('y'));

        assert!(get_from_keyring("a").is_err());
        let trash = crate::app::keyring::trash().unwrap();
        assert_eq!(trash.iter().map(|deleted| deleted.record.name.as_str()).collect::<Vec<_>>(), ["a"]);
        assert!(app.status_message.contains("trash"), "{}", app.status_message);
    }

    #[test]
    fn the_trash_screen_lists_what_was_deleted_and_never_a_password() {
        let app = app_with_a_in_the_trash();

        assert_eq!(app.mode, Mode::Trash);
        assert!(shows(&app, "deleted 20") && shows(&app, "kept until 20"));
        assert!(!shows(&app, "password-of-A"));
    }

    #[test]
    fn a_deleted_entry_is_restored_from_the_trash_screen() {
        let mut app = app_with_a_in_the_trash();

        press(&mut app, KeyCode::Enter);

        assert_eq!(get_from_keyring("a").unwrap(), "password-of-A");
        assert!(crate::app::keyring::trash().unwrap().is_empty());
        assert!(app.status_message.starts_with('✓'), "{}", app.status_message);
    }

    #[test]
    fn emptying_the_trash_asks_first_and_any_other_key_cancels() {
        let mut app = app_with_a_in_the_trash();

        press(&mut app, KeyCode::Char('x'));
        assert!(app.pending.is_some(), "it waits for a confirmation");
        press(&mut app, KeyCode::Char('n'));
        assert_eq!(crate::app::keyring::trash().unwrap().len(), 1);

        press(&mut app, KeyCode::Char('x'));
        press(&mut app, KeyCode::Char('y'));
        assert!(crate::app::keyring::trash().unwrap().is_empty());
        assert!(shows(&app, "The trash is empty"));
    }

    #[test]
    fn of_two_deleted_entries_with_one_name_the_selected_one_is_restored() {
        crate::app::teststore::memory::fresh();
        for password in ["older", "newer"] {
            create_password("gmail", password, Kind::Custom).unwrap();
            crate::app::keyring::move_to_trash("gmail").unwrap();
        }
        let mut app = App::new();
        app.selected_menu = 12;
        press(&mut app, KeyCode::Enter);

        press(&mut app, KeyCode::Down); // the second row: the one deleted first
        press(&mut app, KeyCode::Enter);

        assert_eq!(get_from_keyring("gmail").unwrap(), "older");
    }

    #[test]
    fn leaving_the_trash_returns_to_the_menu() {
        let mut app = app_with_a_in_the_trash();

        press(&mut app, KeyCode::Esc);

        assert_eq!(app.mode, Mode::Menu);
    }

    // --- What generated passwords are made of ------------------------------------------------

    /// The create screen, with passwords long enough for any character to show up.
    fn app_in_the_create_screen() -> App {
        let mut app = fresh_app();
        app.default_password_length = 128;
        press(&mut app, KeyCode::Enter); // Create New Password
        app
    }

    #[test]
    fn symbols_are_switched_on_in_the_create_screen() {
        let mut app = app_in_the_create_screen();

        press(&mut app, KeyCode::F(3));
        type_text(&mut app, "gmail");
        press(&mut app, KeyCode::Enter);

        let password = get_from_keyring("gmail").unwrap();
        assert!(password.chars().any(|c| c.is_ascii_punctuation()), "{password}");
    }

    #[test]
    fn characters_that_look_alike_are_switched_off_in_the_create_screen() {
        let mut app = app_in_the_create_screen();

        press(&mut app, KeyCode::F(4));
        type_text(&mut app, "gmail");
        press(&mut app, KeyCode::Enter);

        let password = get_from_keyring("gmail").unwrap();
        assert!(!password.contains(|c| crate::app::generator::AMBIGUOUS.contains(c)), "{password}");
    }

    #[test]
    fn the_create_screen_says_what_the_password_is_made_of_and_how_strong_it_is() {
        let mut app = app_in_the_create_screen();
        assert!(shows(&app, "letters and digits") && shows(&app, "bits"));

        press(&mut app, KeyCode::F(3));
        assert!(shows(&app, "symbols"));

        press(&mut app, KeyCode::F(3));
        assert!(shows(&app, "letters and digits"), "the same key switches them off again");
    }

    #[test]
    fn what_was_chosen_also_shapes_a_regenerated_password() {
        let mut app = app_with_three_entries(3); // Update Auto-generated Password
        app.default_password_length = 128;
        app.with_symbols = true;

        press(&mut app, KeyCode::Enter); // select "generated"
        press(&mut app, KeyCode::Enter); // save
        press(&mut app, KeyCode::Char('y'));

        let password = get_from_keyring("generated").unwrap();
        assert!(password.chars().any(|c| c.is_ascii_punctuation()), "{password}");
    }

    // --- Exporting and importing with a passphrase -------------------------------------------

    use crate::app::teststore::TempPath;

    const PASSPHRASE: &str = "correct horse battery";

    /// Exports the vault of `app_with_bank_password` to `file` from the interface, typing
    /// `passphrase` in the second field if there is one.
    fn export_from_the_interface(file: &TempPath, passphrase: &str) -> App {
        let mut app = app_with_bank_password(8); // Export Passwords
        type_text(&mut app, file.as_str());
        press(&mut app, KeyCode::Tab);
        type_text(&mut app, passphrase);
        press(&mut app, KeyCode::Enter);
        app
    }

    fn import_from_the_interface(file: &TempPath, passphrase: &str) -> App {
        crate::app::teststore::memory::fresh();
        let mut app = App::new();
        app.selected_menu = 9; // Import Passwords
        press(&mut app, KeyCode::Enter);
        type_text(&mut app, file.as_str());
        press(&mut app, KeyCode::Tab);
        type_text(&mut app, passphrase);
        press(&mut app, KeyCode::Enter);
        app
    }

    #[test]
    fn an_export_with_a_passphrase_is_encrypted_and_imports_back_with_it() {
        let file = TempPath::new("interface-export.apppass");

        let app = export_from_the_interface(&file, PASSPHRASE);
        assert!(
            app.status_message.starts_with('✓') && app.status_message.contains("encrypted"),
            "{}",
            app.status_message
        );
        let written = std::fs::read_to_string(file.as_str()).unwrap();
        assert!(written.starts_with("apppass encrypted export") && !written.contains("Sup3rS3cretBank"));

        let app = import_from_the_interface(&file, PASSPHRASE);
        assert!(app.status_message.starts_with('✓'), "{}", app.status_message);
        assert_eq!(get_from_keyring("bank").unwrap(), "Sup3rS3cretBank");
    }

    #[test]
    fn an_export_without_a_passphrase_is_plain_text_and_says_so() {
        let file = TempPath::new("interface-export.csv");

        let app = export_from_the_interface(&file, "");

        assert!(app.status_message.contains("PLAIN TEXT"), "{}", app.status_message);
        assert!(std::fs::read_to_string(file.as_str()).unwrap().contains("Sup3rS3cretBank"));
    }

    #[test]
    fn a_passphrase_too_short_exports_nothing() {
        let file = TempPath::new("interface-short.apppass");

        let app = export_from_the_interface(&file, "short");

        assert!(app.status_message.starts_with('✗'), "{}", app.status_message);
        assert!(!std::path::Path::new(file.as_str()).exists());
    }

    #[test]
    fn importing_an_encrypted_file_asks_for_its_passphrase_and_refuses_another() {
        let file = TempPath::new("interface-import.apppass");
        export_from_the_interface(&file, PASSPHRASE);

        let without = import_from_the_interface(&file, "");
        assert!(without.status_message.contains("passphrase"), "{}", without.status_message);
        assert!(get_from_keyring("bank").is_err());

        let wrong = import_from_the_interface(&file, "another horse battery");
        assert!(wrong.status_message.starts_with('✗'), "{}", wrong.status_message);
        assert!(get_from_keyring("bank").is_err());
    }

    #[test]
    fn a_plain_file_is_not_imported_when_a_passphrase_was_typed_for_it() {
        let file = TempPath::new("interface-swapped.csv");
        std::fs::write(file.as_str(), "application,password\r\nbank,planted\r\n").unwrap();

        let app = import_from_the_interface(&file, PASSPHRASE);

        assert!(
            app.status_message.starts_with('✗') && app.status_message.contains("not encrypted"),
            "{}",
            app.status_message
        );
        assert!(get_from_keyring("bank").is_err(), "nothing was imported");
    }

    #[test]
    fn a_plain_export_that_could_not_be_made_private_says_so() {
        use crate::app::transfer::ExportSummary;
        let exported = |private| ExportSummary { exported: 3, private, ..ExportSummary::default() };

        let private = export_status(&exported(true), "vault.csv");
        let exposed = export_status(&exported(false), "vault.csv");
        let encrypted = export_status(&ExportSummary { encrypted: true, ..exported(false) }, "vault.apppass");

        assert!(private.contains("PLAIN TEXT") && !private.contains("could not"), "{private}");
        assert!(
            exposed.contains("PLAIN TEXT") && exposed.contains("could not be made readable only by you"),
            "{exposed}"
        );
        assert!(exposed.starts_with('!'), "it is not reported as a plain success: {exposed}");
        assert!(encrypted.starts_with('✓') && encrypted.contains("encrypted"), "{encrypted}");
    }

    #[test]
    fn a_passphrase_is_masked_while_it_is_typed_and_forgotten_on_leaving() {
        let mut app = app_with_bank_password(8);
        press(&mut app, KeyCode::Tab);
        type_text(&mut app, PASSPHRASE);

        assert!(!shows(&app, PASSPHRASE));
        press(&mut app, KeyCode::F(2));
        assert!(shows(&app, PASSPHRASE), "F2 shows what is being typed");

        press(&mut app, KeyCode::Esc);
        assert!(app.password_input.value.is_empty() && !app.reveal);
    }

    // --- Long lists: the selection is always on the screen ------------------------------------

    /// What a terminal of `width` by `height` shows.
    pub(super) fn screen_of(app: &App, width: u16, height: u16) -> Vec<String> {
        use ratatui::{backend::TestBackend, Terminal};
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|frame| crate::ui::ui_render::render(frame, app)).unwrap();
        let buffer = terminal.backend().buffer().clone();
        (0..buffer.area.height)
            .map(|y| (0..buffer.area.width).map(|x| buffer[(x, y)].symbol()).collect::<String>())
            .collect()
    }

    fn on_a_small_screen(app: &App, text: &str) -> bool {
        screen_of(app, 80, 16).iter().any(|row| row.contains(text))
    }

    /// An interface with sixty entries, "entry-00" to "entry-59", and the screen of `menu` open.
    fn app_with_sixty_entries(menu: usize) -> App {
        let mut app = fresh_app();
        for number in 0..60 {
            crate::app::keyring::save_password(&format!("entry-{number:02}"), "x", Kind::Auto).unwrap();
        }
        app.selected_menu = menu;
        press(&mut app, KeyCode::Enter);
        app
    }

    #[test]
    fn the_selected_entry_of_a_long_list_is_always_on_the_screen() {
        for menu in [2, 3, 5] {
            // List All Passwords, Update Auto-generated Password, Delete Password
            let mut app = app_with_sixty_entries(menu);
            assert!(on_a_small_screen(&app, "entry-00"));

            for _ in 0..45 {
                press(&mut app, KeyCode::Down);
                // Drawing after every key, as the interface does.
                on_a_small_screen(&app, "");
            }

            assert!(on_a_small_screen(&app, "entry-45"), "menu {menu}: the selection went off the screen");
            assert!(!on_a_small_screen(&app, "entry-00"), "menu {menu}: the list did not scroll");
        }
    }

    #[test]
    fn going_back_up_a_long_list_scrolls_it_back() {
        let mut app = app_with_sixty_entries(2);
        for _ in 0..45 {
            press(&mut app, KeyCode::Down);
            on_a_small_screen(&app, "");
        }

        for _ in 0..45 {
            press(&mut app, KeyCode::Up);
            on_a_small_screen(&app, "");
        }

        assert!(on_a_small_screen(&app, "entry-00"));
    }

    #[test]
    fn a_long_list_is_walked_by_pages_and_to_its_ends() {
        let mut app = app_with_sixty_entries(2);

        press(&mut app, KeyCode::PageDown);
        assert_eq!(app.selected_list_item, 10);
        press(&mut app, KeyCode::End);
        assert_eq!(app.selected_list_item, 59);
        assert!(on_a_small_screen(&app, "entry-59"));
        press(&mut app, KeyCode::PageDown);
        assert_eq!(app.selected_list_item, 59, "it stops at the end");
        press(&mut app, KeyCode::PageUp);
        assert_eq!(app.selected_list_item, 49);
        press(&mut app, KeyCode::Home);
        assert_eq!(app.selected_list_item, 0);
        press(&mut app, KeyCode::PageUp);
        assert_eq!(app.selected_list_item, 0, "and at the start");
    }

    #[test]
    fn the_menu_keeps_its_selection_on_the_screen_of_a_short_terminal() {
        let mut app = fresh_app();
        for _ in 0..MENU.len() {
            press(&mut app, KeyCode::Down);
            screen_of(&app, 80, 12);
        }

        assert!(screen_of(&app, 80, 12).iter().any(|row| row.contains("Exit")));
    }

    // --- A terminal of the usual size --------------------------------------------------------

    /// Whether `text` is read on a terminal of 80 columns and 24 rows, on one row or on several.
    pub(super) fn is_read(app: &App, text: &str) -> bool {
        let rows = screen_of(app, 80, 24);
        let rows: Vec<&str> = rows.iter().map(|row| row.trim_matches(['│', ' '])).collect();
        rows.join(" ").contains(text)
    }

    #[test]
    fn what_the_keys_do_fits_at_the_foot_of_every_screen() {
        for mode in ALL_MODES {
            for editing in [false, true] {
                let mut app = app_with_three_entries(2);
                (app.mode, app.is_editing) = (mode, editing);
                let foot = screen_of(&app, 80, 24)[22].trim_matches(['│', ' ']).to_string();
                assert!(["Back", "Cancel", "Quit"].iter().any(|end| foot.ends_with(end)), "{mode:?}: {foot}");
            }
        }
    }

    #[test]
    fn a_question_is_read_to_its_end() {
        let mut app = app_viewing_gmail();
        crate::app::totp::set("gmail", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
        let questions = [
            (Mode::Audit, Pending::LookForLeaks),
            (Mode::Seed, Pending::DestroySeed("gmail".into())),
            (Mode::Secrets, Pending::DestroySecret { name: "gmail".into(), secret: "x".repeat(64) }),
            (Mode::Delete, Pending::Delete("x".repeat(128))),
            (Mode::MasterPassword, Pending::RemoveMasterPassword),
        ];
        for (mode, question) in questions {
            app.mode = mode;
            app.ask(question);
            assert!(is_read(&app, "Press y to confirm"), "{mode:?}: {:#?}", screen_of(&app, 80, 24));
        }
    }

    #[test]
    fn everything_that_an_entry_has_is_seen_on_its_screen() {
        let mut app = app_viewing_gmail();
        crate::app::fields::set("gmail", "pin", "1111").unwrap();
        crate::app::totp::set("gmail", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
        crate::app::keyring::replace_password("gmail", "another-one", Kind::Custom).unwrap();
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Enter);

        for expected in ["gmail", "me@example.com", "second line", "Created", "pin", "One-time codes", "Previous"] {
            assert!(is_read(&app, expected), "'{expected}' is not on the screen: {:#?}", screen_of(&app, 80, 24));
        }
    }

    #[test]
    fn the_auto_lock_screen_says_all_that_it_has_to_say() {
        let mut app = fresh_app();
        choose(&mut app, MenuItem::AutoLock);

        assert!(is_read(&app, "or 0 to turn it off."));
    }

    // --- Searching a list ------------------------------------------------------------------------

    /// "github" (octocat, tagged work), "gmail" and "bank", with the list open.
    fn app_listing_three_entries(menu: usize) -> App {
        let mut app = fresh_app();
        let details = crate::app::details::Details {
            username: "octocat".into(),
            tags: vec!["work".into()],
            ..crate::app::details::Details::default()
        };
        crate::app::keyring::create_password_with_details("github", "pw-github", Kind::Auto, details).unwrap();
        crate::app::keyring::save_password("gmail", "pw-gmail", Kind::Auto).unwrap();
        crate::app::keyring::save_password("bank", "pw-bank", Kind::Auto).unwrap();
        app.selected_menu = menu;
        press(&mut app, KeyCode::Enter);
        app
    }

    fn listed_names(app: &App) -> Vec<&str> {
        app.password_list.iter().map(|entry| entry.app_name.as_str()).collect()
    }

    #[test]
    fn typing_after_a_slash_narrows_the_list_to_what_matches() {
        let mut app = app_listing_three_entries(2);
        assert_eq!(listed_names(&app), ["bank", "github", "gmail"]);

        press(&mut app, KeyCode::Char('/'));
        type_text(&mut app, "g");
        assert_eq!(listed_names(&app), ["github", "gmail"]);
        type_text(&mut app, "m");
        assert_eq!(listed_names(&app), ["gmail"]);
        assert!(shows(&app, "gm"), "what is being searched is on the screen");
    }

    #[test]
    fn a_search_looks_in_what_is_recorded_about_an_entry_and_the_list_shows_it() {
        let mut app = app_listing_three_entries(2);
        assert!(shows(&app, "octocat"), "the list shows who signs in");

        press(&mut app, KeyCode::Char('/'));
        type_text(&mut app, "WORK");

        assert_eq!(listed_names(&app), ["github"]);
    }

    #[test]
    fn the_letters_of_a_search_are_text_not_commands() {
        let mut app = app_listing_three_entries(2);

        press(&mut app, KeyCode::Char('/'));
        type_text(&mut app, "c"); // "c" copies when it is not being typed into the search

        assert_eq!(crate::app::clipboard::last_copied(), None);
        assert_eq!(listed_names(&app), ["github"], "only github has a c: in who signs in");
    }

    #[test]
    fn enter_ends_the_typing_and_the_keys_act_on_the_narrowed_list() {
        let mut app = app_listing_three_entries(2);
        press(&mut app, KeyCode::Char('/'));
        type_text(&mut app, "git");

        press(&mut app, KeyCode::Enter); // done typing
        press(&mut app, KeyCode::Char('c')); // now it copies

        assert_eq!(crate::app::clipboard::last_copied().as_deref(), Some("pw-github"));
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.mode, Mode::View);
        assert_eq!(app.viewed.as_ref().map(|password| password.as_str()), Some("pw-github"));
    }

    #[test]
    fn esc_clears_a_search_before_it_leaves_the_list() {
        let mut app = app_listing_three_entries(2);
        press(&mut app, KeyCode::Char('/'));
        type_text(&mut app, "git");
        press(&mut app, KeyCode::Enter);

        press(&mut app, KeyCode::Esc);
        assert_eq!(app.mode, Mode::List);
        assert_eq!(listed_names(&app).len(), 3, "the search is gone and the list is whole again");

        press(&mut app, KeyCode::Esc);
        assert_eq!(app.mode, Mode::Menu);
    }

    #[test]
    fn a_search_that_finds_nothing_says_so_instead_of_saying_the_vault_is_empty() {
        let mut app = app_listing_three_entries(2);

        press(&mut app, KeyCode::Char('/'));
        type_text(&mut app, "nothing-like-this");

        assert!(listed_names(&app).is_empty());
        assert!(shows(&app, "Nothing matches"));
        assert!(!shows(&app, "No passwords stored"));
    }

    #[test]
    fn deleting_from_a_narrowed_list_deletes_the_entry_that_is_selected_in_it() {
        let mut app = app_listing_three_entries(5); // Delete Password
        press(&mut app, KeyCode::Char('/'));
        type_text(&mut app, "gmail");
        press(&mut app, KeyCode::Enter); // done typing

        press(&mut app, KeyCode::Enter); // delete the only entry shown
        press(&mut app, KeyCode::Char('y'));

        assert!(get_from_keyring("gmail").is_err());
        assert!(get_from_keyring("bank").is_ok() && get_from_keyring("github").is_ok());
    }

    #[test]
    fn a_new_visit_to_a_list_starts_without_the_previous_search() {
        let mut app = app_listing_three_entries(2);
        press(&mut app, KeyCode::Char('/'));
        type_text(&mut app, "git");
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Esc); // back in the menu

        press(&mut app, KeyCode::Enter); // the list again

        assert_eq!(listed_names(&app).len(), 3);
    }

    // --- What happened is said where it happened ----------------------------------------------

    #[test]
    fn copying_from_the_list_says_so_on_the_list() {
        let mut app = app_with_bank_password(2);

        press(&mut app, KeyCode::Char('c'));

        assert!(shows(&app, "clipboard"), "the status is drawn in the list screen");
    }

    #[test]
    fn the_menu_says_why_an_entry_could_not_be_opened() {
        let mut app = fresh_app();
        app.selected_menu = 2; // List All Passwords, with an empty vault

        press(&mut app, KeyCode::Enter);

        assert_eq!(app.mode, Mode::Menu);
        assert!(shows(&app, "No passwords to list"));
    }

    // --- A master password: the interface locks, and asks for it ------------------------------

    use crate::app::lock;

    pub(super) const MASTER: &str = "correct horse battery staple";

    /// The interface as it starts on a vault that has "bank" in it and a master password.
    pub(super) fn app_on_a_protected_vault() -> App {
        crate::app::teststore::memory::fresh();
        crate::app::keyring::save_password("bank", "Sup3rS3cretBank", Kind::Custom).unwrap();
        lock::protect(MASTER).unwrap();
        lock::lock(); // as a new process finds it
        App::new()
    }

    pub(super) fn unlocked_app() -> App {
        let mut app = app_on_a_protected_vault();
        type_text(&mut app, MASTER);
        press(&mut app, KeyCode::Enter);
        app
    }

    #[test]
    fn a_protected_vault_opens_on_the_unlock_screen() {
        let app = app_on_a_protected_vault();

        assert_eq!(app.mode, Mode::Unlock);
        assert!(shows(&app, "master password"));
    }

    #[test]
    fn the_master_password_opens_the_vault_and_another_does_not() {
        let mut app = app_on_a_protected_vault();

        type_text(&mut app, "correct horse battery stapl3");
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.mode, Mode::Unlock);
        assert!(app.status_message.starts_with('✗'), "{}", app.status_message);
        assert!(app.password_input.value.is_empty(), "what was typed is not kept");

        type_text(&mut app, MASTER);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.mode, Mode::Menu);
        app.selected_menu = 2;
        press(&mut app, KeyCode::Enter);
        assert_eq!(listed_names(&app), ["bank"]);
    }

    #[test]
    fn the_master_password_is_masked_as_it_is_typed() {
        let mut app = app_on_a_protected_vault();

        type_text(&mut app, MASTER);

        assert!(!shows(&app, MASTER));
        press(&mut app, KeyCode::F(2));
        assert!(shows(&app, MASTER), "F2 shows it");
    }

    #[test]
    fn esc_on_the_unlock_screen_closes_the_interface() {
        let mut app = app_on_a_protected_vault();

        press(&mut app, KeyCode::Esc);

        assert!(app.should_quit);
    }

    #[test]
    fn a_protected_vault_locks_itself_when_idle_instead_of_closing() {
        let mut app = unlocked_app();
        app.selected_menu = 2;
        press(&mut app, KeyCode::Enter); // the list
        press(&mut app, KeyCode::Enter); // view "bank"
        assert!(app.viewed.is_some());

        idle_for(&mut app, 300);

        assert_eq!(app.mode, Mode::Unlock);
        assert!(!app.should_quit && !app.closed_for_inactivity, "it locks: there is something to unlock now");
        assert!(lock::is_locked().unwrap(), "the key is forgotten, not just the screen changed");
        assert!(app.viewed.is_none() && app.password_list.is_empty(), "and so is everything that was on it");
        assert!(matches!(get_from_keyring("bank"), Err(crate::app::error::AppError::Locked)));
    }

    #[test]
    fn after_locking_itself_it_opens_again_with_the_master_password() {
        let mut app = unlocked_app();
        idle_for(&mut app, 300);

        type_text(&mut app, MASTER);
        press(&mut app, KeyCode::Enter);

        assert_eq!(app.mode, Mode::Menu);
        assert_eq!(get_from_keyring("bank").unwrap(), "Sup3rS3cretBank");
    }

    #[test]
    fn a_master_password_left_half_typed_is_forgotten_when_the_interface_is_left_alone() {
        let mut app = app_on_a_protected_vault();
        type_text(&mut app, "correct horse");
        press(&mut app, KeyCode::F(2));
        assert!(shows(&app, "correct horse"));

        idle_for(&mut app, 3600);

        assert!(app.password_input.value.is_empty(), "what was typed is still in memory");
        assert!(!app.reveal && !shows(&app, "correct horse"), "and on the screen");
        assert_eq!(app.mode, Mode::Unlock);
        assert!(!app.should_quit);
    }

    #[test]
    fn the_interface_does_not_open_a_vault_whose_protection_it_could_not_find_out() {
        crate::app::teststore::memory::fresh();
        crate::app::teststore::memory::deny_reads_of(crate::app::META_SERVICE, &[]);

        let app = App::new();
        crate::app::teststore::memory::allow_reads();

        assert_eq!(app.mode, Mode::Unlock, "it went on as if the vault had no master password");
        assert!(app.status_message.starts_with('✗'), "{}", app.status_message);
    }

    #[test]
    fn who_forgot_the_master_password_is_told_about_the_recovery_code_if_there_is_one() {
        let mut app = app_on_a_protected_vault();
        type_text(&mut app, "not the master password");
        press(&mut app, KeyCode::Enter);
        assert!(!app.status_message.contains("recover"), "{}", app.status_message);

        lock::unlock(MASTER).unwrap();
        lock::set_recovery_code("7K3QD0XV9MR2T5HC8WNA4JZ6PE1BYG").unwrap();
        lock::lock();
        type_text(&mut app, "not the master password");
        press(&mut app, KeyCode::Enter);
        assert!(app.status_message.contains("`apppass master-password recover`"), "{}", app.status_message);
    }

    #[test]
    fn the_computer_opens_the_vault_if_it_was_set_up_to() {
        let mut app = app_on_a_protected_vault();
        press(&mut app, KeyCode::F(3));
        assert_eq!(app.mode, Mode::Unlock);
        assert!(!shows(&app, "F3"), "it is not offered");

        let answer = |answer: &str| {
            crate::app::store::shared_entry("apppass-test-hello", "answer").unwrap().set_password(answer).unwrap();
        };
        answer("yes");
        lock::unlock(MASTER).unwrap();
        lock::set_biometrics().unwrap();
        lock::lock();
        let mut app = App::new();
        assert!(shows(&app, "F3"), "it is offered");
        answer("no");
        press(&mut app, KeyCode::F(3));
        assert_eq!(app.mode, Mode::Unlock);
        assert!(app.status_message.contains("Windows Hello did not open the vault"), "{}", app.status_message);
        answer("yes");
        press(&mut app, KeyCode::F(3));

        assert_eq!(app.mode, Mode::Menu, "{}", app.status_message);
        assert_eq!(get_from_keyring("bank").unwrap(), "Sup3rS3cretBank");
    }

    #[test]
    fn the_auto_lock_screen_says_what_happens_with_a_master_password_and_without_it() {
        let mut app = fresh_app();
        choose(&mut app, MenuItem::AutoLock);

        assert!(shows(&app, "master password it locks"));
        assert!(!shows(&app, "apppass has no master password"));
    }

    #[test]
    fn a_locked_interface_stays_open_however_long_it_waits() {
        let mut app = app_on_a_protected_vault();

        idle_for(&mut app, 3600);

        assert!(!app.should_quit);
        assert_eq!(app.mode, Mode::Unlock);
    }

    #[test]
    fn the_vault_can_be_locked_from_the_menu() {
        let mut app = unlocked_app();

        press(&mut app, KeyCode::Char('l'));

        assert_eq!(app.mode, Mode::Unlock);
        assert!(lock::is_locked().unwrap());
    }

    #[test]
    fn a_vault_without_a_master_password_has_nothing_to_lock_from_the_menu() {
        let mut app = fresh_app();

        press(&mut app, KeyCode::Char('l'));

        assert_eq!(app.mode, Mode::Menu);
    }

    /// Opens the master password screen and types `new` and `again` in its two fields.
    fn typing_a_master_password(app: &mut App, new: &str, again: &str) {
        app.selected_menu = 13; // Master Password
        press(app, KeyCode::Enter);
        assert_eq!(app.mode, Mode::MasterPassword);
        type_text(app, new);
        press(app, KeyCode::Tab);
        type_text(app, again);
        press(app, KeyCode::Enter);
    }

    #[test]
    fn a_master_password_is_set_from_the_menu() {
        let mut app = app_with_bank_password(0);
        press(&mut app, KeyCode::Esc); // back to the menu

        typing_a_master_password(&mut app, MASTER, MASTER);

        assert!(app.status_message.starts_with('✓'), "{}", app.status_message);
        assert!(lock::is_protected().unwrap());
        assert_eq!(get_from_keyring("bank").unwrap(), "Sup3rS3cretBank", "and the vault is left unlocked");
        assert!(!shows(&app, MASTER));
    }

    #[test]
    fn the_two_fields_of_a_new_master_password_must_agree() {
        let mut app = fresh_app();

        typing_a_master_password(&mut app, MASTER, "correct horse battery stable");

        assert!(app.status_message.starts_with('✗'), "{}", app.status_message);
        assert!(!lock::is_protected().unwrap());
        assert_eq!(app.mode, Mode::MasterPassword);
    }

    /// On the master password screen of a vault that has one: the current one, then a new
    /// one twice.
    fn changing_the_master_password(app: &mut App, current: &str, new: &str) {
        app.selected_menu = 13; // Master Password
        press(app, KeyCode::Enter);
        type_text(app, current);
        for _ in 0..2 {
            press(app, KeyCode::Tab);
            type_text(app, new);
        }
        press(app, KeyCode::Enter);
    }

    #[test]
    fn a_master_password_is_changed_from_the_menu() {
        let mut app = unlocked_app();

        changing_the_master_password(&mut app, MASTER, "another horse entirely");

        assert!(app.status_message.starts_with('✓'), "{}", app.status_message);
        assert!(app.current_master_input.value.is_empty(), "what was typed is not kept");
        lock::lock();
        assert!(lock::unlock(MASTER).is_err());
        assert!(lock::unlock("another horse entirely").is_ok());
    }

    #[test]
    fn the_master_password_is_not_changed_by_whoever_finds_the_interface_unlocked() {
        // Changing it would lock the owner out of their own vault, for good.
        for current in ["", "correct horse battery stapl3"] {
            let mut app = unlocked_app();

            changing_the_master_password(&mut app, current, "another horse entirely");

            assert!(app.status_message.starts_with('✗'), "{current:?}: {}", app.status_message);
            lock::lock();
            assert!(lock::unlock("another horse entirely").is_err(), "{current:?}: it was changed");
            assert!(lock::unlock(MASTER).is_ok());
        }
    }

    #[test]
    fn the_master_password_is_not_removed_by_whoever_finds_the_interface_unlocked() {
        let mut app = unlocked_app();
        app.selected_menu = 13;
        press(&mut app, KeyCode::Enter);

        press(&mut app, KeyCode::F(8));

        assert!(app.pending.is_none(), "it went on to ask for a confirmation");
        assert!(app.status_message.starts_with('✗'), "{}", app.status_message);
        press(&mut app, KeyCode::Char('y'));
        assert!(lock::is_protected().unwrap());
    }

    #[test]
    fn the_master_password_screen_asks_for_the_current_one_only_when_there_is_one() {
        let mut app = unlocked_app();
        app.selected_menu = 13;
        press(&mut app, KeyCode::Enter);
        assert!(shows(&app, "Current master password"));

        let mut app = fresh_app();
        app.selected_menu = 13;
        press(&mut app, KeyCode::Enter);
        assert!(!shows(&app, "Current master password"));
    }

    #[test]
    fn the_settings_of_a_protected_vault_are_read_once_it_is_unlocked() {
        crate::app::teststore::memory::fresh();
        lock::protect(MASTER).unwrap();
        crate::app::settings::Setting::Length.set("40").unwrap();
        crate::app::settings::Setting::AutoLock.set("120").unwrap();
        lock::lock();

        let mut app = App::new();
        assert_ne!(app.default_password_length, 40, "they cannot be read while it is locked");
        type_text(&mut app, MASTER);
        press(&mut app, KeyCode::Enter);

        assert_eq!(app.default_password_length, 40);
        assert_eq!(app.auto_lock, Some(Duration::from_secs(120)));
    }

    #[test]
    fn the_master_password_is_removed_from_the_menu_after_a_confirmation() {
        let mut app = unlocked_app();
        app.selected_menu = 13;
        press(&mut app, KeyCode::Enter);

        type_text(&mut app, MASTER); // the current one, in the first field
        press(&mut app, KeyCode::F(8));
        assert!(app.pending.is_some(), "it waits for a confirmation");
        press(&mut app, KeyCode::Char('n'));
        assert!(lock::is_protected().unwrap());

        press(&mut app, KeyCode::F(8));
        press(&mut app, KeyCode::Char('y'));
        assert!(!lock::is_protected().unwrap());
        assert!(app.current_master_input.value.is_empty(), "what was typed is not kept");
        assert_eq!(get_from_keyring("bank").unwrap(), "Sup3rS3cretBank");
    }

    #[test]
    fn creating_a_duplicate_says_that_the_entry_already_exists() {
        let mut app = fresh_app();
        save_to_keyring("gmail", "existing").unwrap();
        app.selected_menu = 0; // Create New Password
        press(&mut app, KeyCode::Enter);
        type_text(&mut app, "gmail");

        press(&mut app, KeyCode::Enter);

        assert!(app.status_message.contains("already exists"), "status: {}", app.status_message);
    }
}
