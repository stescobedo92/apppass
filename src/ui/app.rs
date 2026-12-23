#[cfg(feature = "console")]
pub(super) mod audit;
pub(super) mod create;
pub(super) mod entry;
pub(super) mod login;
pub(super) mod security;
pub(super) mod settings_ui;
pub(super) mod strength;
#[cfg(feature = "console")]
pub(super) mod sync;
pub(super) mod vaults;

use crate::app::details::{parse_tags, DetailsChange};
use crate::app::display::printable;
use crate::app::generator::{Recipe, DEFAULT_SYMBOLS};
use crate::app::index::{Kind, Record, Trashed};
use crate::app::keyring::{
    change_details, empty_trash, get_from_keyring, has_any_passwords, move_to_trash, now, previous_password,
    record_for, records, rename_and_replace, restore_trashed, roll_back, trash, Disposal,
};
use crate::app::passphrase::DEFAULT_WORDS;
use crate::app::rotation;
use crate::app::settings::{configured_clear_after, configured_no_ambiguous, configured_symbols, trash_days};
use crate::app::transfer::{is_encrypted, plan_import, OnConflict};
use crate::app::{browser, lock, totp};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::cell::Cell;
use std::io;
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

/// How often the running TUI sweeps expired temporary passwords and refreshes countdowns.
const SWEEP_INTERVAL: Duration = Duration::from_secs(1);

/// Application modes
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Mode {
    /// Main menu
    Menu,
    /// Unified entry creation (auto-generated, custom, memorizable, temporary)
    Create,
    /// Scratchpad password & passphrase generator without saving
    Generator,
    /// List and manage passwords
    List,
    /// View single password
    View,
    /// Export passwords
    Export,
    /// Import passwords
    Import,
    /// Settings & automatic backup configuration
    Settings,
    /// Edit what is recorded about the entry being viewed (user name, address, tags, notes, rotation)
    Details,
    /// The passwords the entry being viewed had before the current one
    History,
    /// The deleted entries that can still be restored
    Trash,
    /// The vault is locked: its master password is asked for
    Unlock,
    /// Security hub: master password, recovery code, biometrics, doctor link
    MasterPassword,
    /// Newly generated recovery code shown once to write down on paper
    RecoveryCodeShown,
    /// Unlock and reset master password using a recovery code
    Recover,
    /// Vault diagnostic and repair screen
    Doctor,
    /// The passwords that should be changed, and why
    #[cfg(feature = "console")]
    Audit,
    /// Bring the vault and a file to the same state
    #[cfg(feature = "console")]
    Sync,
    /// The vaults that there are, to choose, create, or delete one
    Vaults,
    /// The other secrets of the entry being viewed
    Secrets,
    /// Keep the seed of the one-time codes of the entry being viewed
    Seed,
    /// Give another name to the entry being viewed
    Rename,
    /// Step-by-step guided sign-in wizard
    GuidedLogin,
    /// Replace the viewed entry's password with a custom one
    ReplacePassword,
    /// Move or copy the viewed entry to another vault
    MoveEntry,
    /// Display a QR code (entry password, Wi-Fi, or secret)
    #[cfg(feature = "console")]
    Qr,
    /// Manage the Ed25519 SSH key of the viewed entry
    #[cfg(feature = "console")]
    SshKey,
}

/// An entry of the streamlined main menu.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum MenuItem {
    List,
    Create,
    Generator,
    #[cfg(feature = "console")]
    Audit,
    #[cfg(feature = "console")]
    Sync,
    Export,
    Import,
    Trash,
    Vaults,
    Settings,
    MasterPassword,
    Exit,
}

/// The main menu, in order.
pub const MENU: &[MenuItem] = &[
    MenuItem::List,
    MenuItem::Create,
    MenuItem::Generator,
    #[cfg(feature = "console")]
    MenuItem::Audit,
    #[cfg(feature = "console")]
    MenuItem::Sync,
    MenuItem::Export,
    MenuItem::Import,
    MenuItem::Trash,
    MenuItem::Vaults,
    MenuItem::Settings,
    MenuItem::MasterPassword,
    MenuItem::Exit,
];

/// Quick filter applied to `Mode::List`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListFilter {
    All,
    Due,
    TwoFactor,
    Temporary,
    Auto,
    Custom,
}

impl ListFilter {
    pub fn next(self) -> Self {
        match self {
            ListFilter::All => ListFilter::Due,
            ListFilter::Due => ListFilter::TwoFactor,
            ListFilter::TwoFactor => ListFilter::Temporary,
            ListFilter::Temporary => ListFilter::Auto,
            ListFilter::Auto => ListFilter::Custom,
            ListFilter::Custom => ListFilter::All,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ListFilter::All => "All",
            ListFilter::Due => "Due",
            ListFilter::TwoFactor => "2FA",
            ListFilter::Temporary => "Temporary",
            ListFilter::Auto => "Generated",
            ListFilter::Custom => "Custom",
        }
    }
}

/// Sort order applied to `Mode::List`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListSort {
    NameAsc,
    RecentlyChanged,
    OldestChanged,
}

impl ListSort {
    pub fn next(self) -> Self {
        match self {
            ListSort::NameAsc => ListSort::RecentlyChanged,
            ListSort::RecentlyChanged => ListSort::OldestChanged,
            ListSort::OldestChanged => ListSort::NameAsc,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ListSort::NameAsc => "Name A-Z",
            ListSort::RecentlyChanged => "Newest",
            ListSort::OldestChanged => "Oldest",
        }
    }
}

/// The fields of the details form, in the order they are walked.
pub const DETAIL_FIELDS: [&str; 5] = [
    "User name",
    "Address",
    "Tags (separated by commas)",
    "Notes (F3 / Alt+Enter: line break)",
    "Change it every (90d, 12w, 1y)",
];
/// Position of the notes among [`DETAIL_FIELDS`]: the only field that can have several lines.
pub const NOTES_FIELD: usize = 3;

/// Something that destroys data or reduces protection and waits for an explicit "y".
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
    /// Remove the recovery code
    RemoveRecoveryCode,
    /// Disable Windows Hello / biometric unlocking
    RemoveBiometrics,
    /// Remove confirmed missing entries from the vault index
    RepairVault,
    /// Permanently destroy an entire non-default vault
    DestroyVault { name: String, entries: usize },
    /// Move or copy an entry from a protected vault to an unprotected one
    MoveToUnprotectedVault { name: String, target: String, keep: bool },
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

    /// Does what `key` does in any field: type, delete, word-edit or navigate.
    pub fn edit(&mut self, key: KeyEvent) {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        match key.code {
            KeyCode::Char('a') if ctrl && !alt => self.move_home(),
            KeyCode::Char('e') if ctrl && !alt => self.move_end(),
            KeyCode::Char('u') if ctrl && !alt => self.clear(),
            KeyCode::Char('k') if ctrl && !alt => self.delete_to_end(),
            KeyCode::Char('w') if ctrl && !alt => self.delete_word_back(),
            KeyCode::Char('b') if alt && !ctrl => self.move_word_left(),
            KeyCode::Char('f') if alt && !ctrl => self.move_word_right(),
            // On some keyboards AltGr (e.g. `@`) arrives as Ctrl + Alt.
            KeyCode::Char(c) if !ctrl || alt => self.insert_char(c),
            KeyCode::Backspace if ctrl || alt => self.delete_word_back(),
            KeyCode::Backspace => self.delete_char(),
            KeyCode::Delete => self.delete_forward(),
            KeyCode::Home => self.move_home(),
            KeyCode::End => self.move_end(),
            KeyCode::Left if ctrl || alt => self.move_word_left(),
            KeyCode::Right if ctrl || alt => self.move_word_right(),
            KeyCode::Left => self.move_cursor_left(),
            KeyCode::Right => self.move_cursor_right(),
            _ => {}
        }
    }

    /// Inserts pasted text safely, stripping control characters and optionally allowing newlines.
    pub fn paste(&mut self, text: &str, allow_newlines: bool) {
        for ch in text.chars() {
            match ch {
                '\r' => {}
                '\n' if allow_newlines => self.insert_char('\n'),
                '\n' => self.insert_char(' '),
                c if c.is_control() => {}
                c => self.insert_char(c),
            }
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

    pub fn delete_forward(&mut self) {
        let len = self.value.chars().count();
        if self.cursor_position < len {
            let at = self.byte_offset(self.cursor_position);
            self.value.remove(at);
        }
    }

    pub fn delete_word_back(&mut self) {
        if self.cursor_position == 0 {
            return;
        }
        let target = self.prev_word_boundary();
        let start_byte = self.byte_offset(target);
        let end_byte = self.byte_offset(self.cursor_position);
        let mut removed = self.value.drain(start_byte..end_byte).collect::<String>();
        removed.zeroize();
        self.cursor_position = target;
    }

    pub fn delete_to_end(&mut self) {
        let at = self.byte_offset(self.cursor_position);
        if at < self.value.len() {
            let mut tail = self.value.split_off(at);
            tail.zeroize();
        }
    }

    pub fn clear(&mut self) {
        self.value.zeroize();
        self.cursor_position = 0;
    }

    pub fn move_home(&mut self) {
        self.cursor_position = 0;
    }

    pub fn move_end(&mut self) {
        self.cursor_position = self.value.chars().count();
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

    fn prev_word_boundary(&self) -> usize {
        let chars: Vec<char> = self.value[..self.byte_offset(self.cursor_position)].chars().collect();
        let mut pos = chars.len();
        while pos > 0 && chars[pos - 1].is_whitespace() {
            pos -= 1;
        }
        while pos > 0 && !chars[pos - 1].is_whitespace() {
            pos -= 1;
        }
        pos
    }

    pub fn move_word_left(&mut self) {
        self.cursor_position = self.prev_word_boundary();
    }

    pub fn move_word_right(&mut self) {
        let chars: Vec<char> = self.value.chars().collect();
        let mut pos = self.cursor_position.min(chars.len());
        while pos < chars.len() && !chars[pos].is_whitespace() {
            pos += 1;
        }
        while pos < chars.len() && chars[pos].is_whitespace() {
            pos += 1;
        }
        self.cursor_position = pos;
    }

    /// The text before the cursor.
    pub fn before_cursor(&self) -> &str {
        &self.value[..self.byte_offset(self.cursor_position)]
    }

    /// `(line_index, char_column)` of the cursor when text may contain `\n`.
    pub fn cursor_line_and_col(&self) -> (usize, usize) {
        let before = self.before_cursor();
        let line = before.chars().filter(|c| *c == '\n').count();
        let line_start = before.rfind('\n').map_or(0, |pos| pos + 1);
        let col = before[line_start..].chars().count();
        (line, col)
    }

    /// `(line_index, display_column)` of the cursor in screen cells.
    pub fn cursor_line_and_display_col(&self) -> (usize, u16) {
        let before = self.before_cursor();
        let line = before.chars().filter(|c| *c == '\n').count();
        let line_start = before.rfind('\n').map_or(0, |pos| pos + 1);
        let col = ratatui::text::Line::from(&before[line_start..]).width().min(u16::MAX as usize) as u16;
        (line, col)
    }

    /// Moves the cursor one line up in multi-line text. Returns `false` if already on line 0.
    pub fn move_line_up(&mut self) -> bool {
        let (line, col) = self.cursor_line_and_col();
        if line == 0 {
            return false;
        }
        self.set_cursor_line_col(line - 1, col);
        true
    }

    /// Moves the cursor one line down in multi-line text. Returns `false` if on the last line.
    pub fn move_line_down(&mut self) -> bool {
        let (line, col) = self.cursor_line_and_col();
        let total = self.value.split('\n').count();
        if line + 1 >= total {
            return false;
        }
        self.set_cursor_line_col(line + 1, col);
        true
    }

    fn set_cursor_line_col(&mut self, target_line: usize, target_col: usize) {
        let mut char_offset = 0usize;
        for (idx, line_text) in self.value.split('\n').enumerate() {
            let line_chars = line_text.chars().count();
            if idx == target_line {
                self.cursor_position = char_offset + target_col.min(line_chars);
                return;
            }
            char_offset += line_chars + 1;
        }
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

/// An application in a list. The password is deliberately not here: lists only show names,
/// and a password is read from the vault at the moment it is viewed, copied or edited.
#[derive(Debug, Clone)]
pub struct PasswordEntry {
    pub app_name: String,
    /// Metadata badges (username, tags, 2FA, SSH, expiry, rotation). Empty when none apply.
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
    /// Input field for app name / primary text input
    pub app_name_input: InputField,
    /// Input field for password / passphrase / secret
    pub password_input: InputField,
    /// Input field for numeric settings (length, words, TTL)
    pub length_input: InputField,
    /// The applications shown in the current list: the ones loaded that the search & filter find
    pub password_list: Vec<PasswordEntry>,
    /// The applications loaded for the current list, before search/filter
    loaded: Vec<Record>,
    /// What the list is being searched for
    pub search: InputField,
    /// Whether the keys are going into the search instead of acting on the list
    pub searching: bool,
    /// Whether the current list results came from fuzzy fallback (`closest`)
    pub search_is_fuzzy: bool,
    /// Active filter in `Mode::List`
    pub list_filter: ListFilter,
    /// Active sort order in `Mode::List`
    pub list_sort: ListSort,
    /// First row drawn of the list on screen
    pub list_offset: Cell<usize>,
    /// Selected item in list
    pub selected_list_item: usize,
    /// Status message
    pub status_message: String,
    /// Active input field index
    pub active_input: usize,
    /// Default password length for auto-generation
    pub default_password_length: usize,
    /// Whether an inline edit sub-form is active
    pub is_editing: bool,
    /// When expired temporary passwords are removed next
    next_sweep: Instant,
    /// Idle time after which the interface closes or locks; `None` when auto-lock is off
    pub auto_lock: Option<Duration>,
    /// When the last key or paste arrived
    pub last_activity: Instant,
    /// Set when the interface closed because nobody was using it
    pub closed_for_inactivity: bool,
    /// When the clipboard will be cleared after the last copy
    pub clipboard_until: Cell<Option<Instant>>,
    /// A destructive action that has been asked for and not yet confirmed
    pub pending: Option<Pending>,
    /// Whether the contextual help overlay (`?` / `F1`) is open
    pub show_help: bool,
    /// The password being viewed, held only while its screen is open
    pub viewed: Option<Zeroizing<String>>,
    /// What is recorded about the entry being viewed, held only while its screen is open
    pub viewed_record: Option<Record>,
    /// Parsed TOTP configuration for the entry being viewed
    pub viewed_totp: Option<totp::Totp>,
    /// The fields of the details form, in the order of [`DETAIL_FIELDS`]
    pub detail_inputs: [InputField; DETAIL_FIELDS.len()],
    /// Selected previous password in the history screen: 0 is the most recent
    pub selected_version: usize,
    /// Whether generated passwords have symbols (F3 in create/generator)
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
    /// Secondary input (current master password, recovery code, or second sync passphrase)
    pub current_master_input: InputField,
    /// The screen that the current sub-screen returns to
    pub(super) back: Mode,
    /// Selected creation kind in `Mode::Create`
    pub create_kind: create::CreateKind,
    /// Scratchpad candidate in `Mode::Generator`
    pub scratch_password: Option<Zeroizing<String>>,
    /// Whether `Mode::Generator` generates Diceware passphrases instead of random characters
    pub scratch_passphrase: bool,
    /// Character length in `Mode::Generator`
    pub scratch_length: usize,
    /// Word count in `Mode::Generator`
    pub scratch_words: usize,
    /// Selected setting row in `Mode::Settings`
    pub selected_setting: usize,
    /// Newly created recovery code shown once in `Mode::RecoveryCodeShown`
    pub recovery_shown: Option<Zeroizing<String>>,
    /// Rows shown in `Mode::Doctor`: `(name, description, is_ok)`
    pub doctor_rows: Vec<(String, String, bool)>,
    /// Selected row in `Mode::Doctor`
    pub selected_doctor: usize,
    /// Conflict handling policy in `Mode::Import`
    pub import_on_conflict: OnConflict,
    /// Lines produced by `Mode::Import` dry-run preview
    pub import_preview: Vec<String>,
    /// Selected preview row in `Mode::Import`
    pub selected_import_line: usize,
    /// What the audit found, held only while its screen is open
    #[cfg(feature = "console")]
    pub audited: Option<crate::app::audit::Audit>,
    /// Selected row of what the audit found, or of what the last synchronisation did
    #[cfg(feature = "console")]
    pub selected_line: usize,
    /// Configurable age threshold (in days) used by `Mode::Audit`
    #[cfg(feature = "console")]
    pub audit_old_days: u32,
    /// In-flight HIBP leak check receiver
    #[cfg(feature = "console")]
    pub audit_leaks_rx: Option<audit::LeaksReceiver>,
    /// What the last synchronisation did, one line for each entry
    #[cfg(feature = "console")]
    pub synced: Vec<String>,
    /// Whether `Mode::Sync` reads the passphrase from a vault entry instead of typing it
    #[cfg(feature = "console")]
    pub sync_passphrase_from_entry: bool,
    /// The vaults that there are
    pub vault_list: Vec<String>,
    /// Selected vault in `Mode::Vaults` or `Mode::MoveEntry`
    pub selected_vault: usize,
    /// In `Mode::MoveEntry`, whether to keep a copy in the source vault (`false` = move)
    pub move_keep_copy: bool,
    /// Selected secret of the entry being viewed
    pub selected_secret: usize,
    /// The secret on the screen, held only while it is
    pub shown_secret: Option<Zeroizing<String>>,
    /// The secret whose value is being typed again; `None` if it is a new one
    pub changing: Option<String>,
    /// Active step-by-step guided sign-in state
    pub guided_login: Option<login::GuidedLoginState>,
    /// Drawn QR code shown in `Mode::Qr`
    #[cfg(feature = "console")]
    pub qr_drawing: Option<Zeroizing<String>>,
    /// Title for `Mode::Qr`
    #[cfg(feature = "console")]
    pub qr_title: String,
    /// Where `Mode::Qr` returns
    #[cfg(feature = "console")]
    pub qr_back: Mode,
    /// Public SSH half displayed in `Mode::SshKey` when the entry already has a key
    #[cfg(feature = "console")]
    pub ssh_public: Option<String>,
    /// Whether `Mode::SshKey` is importing a key file instead of generating a new key
    #[cfg(feature = "console")]
    pub ssh_import_mode: bool,
}

/// The screen on which the vault in use is opened, and what to say there. One with a master
/// password starts locked: nothing else can be done first. If it cannot be found out whether it
/// has one, it is not opened as if it had none.
fn first_screen() -> (Mode, String) {
    match lock::is_locked() {
        Ok(false) => (Mode::Menu, String::new()),
        Ok(true) => (Mode::Unlock, String::new()),
        Err(e) => (Mode::Unlock, format!("✗ Error: {}", e)),
    }
}

/// Whether the vault opens when the computer recognises its user, and they are in front of it:
/// from another computer the question would be on a screen that nobody is looking at.
pub fn the_computer_can_open_it() -> bool {
    std::env::var_os("SSH_CONNECTION").is_none() && lock::has_biometrics().unwrap_or(false)
}

impl App {
    /// Creates a new App instance
    pub fn new() -> Self {
        // What has been in the trash for longer than it is kept is destroyed now.
        crate::app::keyring::purge_old_trash();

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
            search_is_fuzzy: false,
            list_filter: ListFilter::All,
            list_sort: ListSort::NameAsc,
            list_offset: Cell::new(0),
            selected_list_item: 0,
            default_password_length,
            status_message,
            active_input: 0,
            is_editing: false,
            next_sweep: Instant::now(),
            auto_lock: crate::app::limits::configured_auto_lock(),
            last_activity: Instant::now(),
            closed_for_inactivity: false,
            clipboard_until: Cell::new(None),
            pending: None,
            show_help: false,
            viewed: None,
            viewed_record: None,
            viewed_totp: None,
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
            create_kind: create::CreateKind::Auto,
            scratch_password: None,
            scratch_passphrase: false,
            scratch_length: default_password_length,
            scratch_words: DEFAULT_WORDS,
            selected_setting: 0,
            recovery_shown: None,
            doctor_rows: Vec::new(),
            selected_doctor: 0,
            import_on_conflict: OnConflict::Fail,
            import_preview: Vec::new(),
            selected_import_line: 0,
            #[cfg(feature = "console")]
            audited: None,
            #[cfg(feature = "console")]
            selected_line: 0,
            #[cfg(feature = "console")]
            audit_old_days: audit::OLD_DAYS,
            #[cfg(feature = "console")]
            audit_leaks_rx: None,
            #[cfg(feature = "console")]
            synced: Vec::new(),
            #[cfg(feature = "console")]
            sync_passphrase_from_entry: false,
            vault_list: Vec::new(),
            selected_vault: 0,
            move_keep_copy: false,
            selected_secret: 0,
            shown_secret: None,
            changing: None,
            guided_login: None,
            #[cfg(feature = "console")]
            qr_drawing: None,
            #[cfg(feature = "console")]
            qr_title: String::new(),
            #[cfg(feature = "console")]
            qr_back: Mode::View,
            #[cfg(feature = "console")]
            ssh_public: None,
            #[cfg(feature = "console")]
            ssh_import_mode: false,
        }
    }

    /// Finds `name` inside the loaded metadata records without touching the credential store.
    pub(super) fn record_in_loaded(&self, name: &str) -> Option<&Record> {
        self.loaded.iter().find(|record| record.name == name)
    }

    /// Called on every pass of the event loop. Temporary passwords expire while the TUI is
    /// open, and live timers / background checks update here.
    pub fn tick(&mut self) {
        self.tick_at(Instant::now());
    }

    /// [`App::tick`] at a given moment.
    pub fn tick_at(&mut self, now_inst: Instant) {
        // Auto-lock: nothing stays on the screen of an unattended interface, and nothing
        // stays in memory.
        if let Some(limit) = self.auto_lock {
            let idle = now_inst.saturating_duration_since(self.last_activity) >= limit;
            if idle && self.mode == Mode::Unlock {
                self.password_input.clear();
                self.reveal = false;
            } else if idle {
                if lock::is_protected().unwrap_or(false) {
                    self.lock_now();
                    self.status_message = format!("Locked after {} seconds without input", limit.as_secs());
                } else {
                    self.forget_secrets();
                    self.closed_for_inactivity = true;
                    self.should_quit = true;
                }
                return;
            }
        }

        if self.clipboard_until.get().is_some_and(|until| now_inst >= until) {
            self.clipboard_until.set(None);
        }

        #[cfg(feature = "console")]
        self.poll_audit_leaks();

        if now_inst < self.next_sweep {
            return;
        }
        self.next_sweep = now_inst + SWEEP_INTERVAL;

        let removed = crate::app::keyring::purge_expired();
        if removed > 0 && self.mode == Mode::List {
            self.load_passwords();
        } else if self.mode == Mode::List && self.loaded.iter().any(|record| record.kind == Kind::Temporary) {
            self.refresh_list_entries(true);
        }
    }

    /// Drops everything secret, or possibly secret, that the interface is holding.
    pub(super) fn forget_secrets(&mut self) {
        self.password_list.clear();
        self.loaded.clear();
        self.search.clear();
        self.searching = false;
        self.search_is_fuzzy = false;
        self.app_name_input.clear();
        self.password_input.clear();
        self.length_input.clear();
        self.status_message.zeroize();
        self.clipboard_until.set(None);
        self.show_help = false;
        self.viewed = None;
        self.viewed_record = None;
        self.viewed_totp = None;
        self.detail_inputs.iter_mut().for_each(InputField::clear);
        self.trash_list.clear();
        self.reveal = false;
        self.pending = None;
        self.current_master_input.clear();
        self.vault_list.clear();
        self.move_keep_copy = false;
        self.shown_secret = None;
        self.changing = None;
        self.is_editing = false;
        self.scratch_password = None;
        self.recovery_shown = None;
        self.doctor_rows.clear();
        self.import_preview.clear();
        self.guided_login = None;
        #[cfg(feature = "console")]
        {
            self.audited = None;
            self.audit_leaks_rx = None;
            self.synced.clear();
            self.qr_drawing = None;
            self.qr_title.clear();
            self.ssh_public = None;
            self.ssh_import_mode = false;
        }
    }

    /// What is done when a vault can be read, before anything else in it.
    pub(super) fn prepare(&mut self) {
        self.load_settings();
        crate::app::keyring::purge_old_trash();
    }

    /// Reads the settings again. In a vault with a master password they are encrypted with
    /// the rest, so what was read before it was unlocked were the defaults.
    pub(super) fn load_settings(&mut self) {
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
        lock::lock();
        self.mode = Mode::Unlock;
    }

    /// What the passwords generated from this interface are made of.
    pub fn recipe(&self) -> Recipe {
        Recipe::new(self.with_symbols.then_some(self.symbol_set.as_str()), self.no_ambiguous).unwrap_or_default()
    }

    /// Copies `secret` to the clipboard and returns what to tell the user about it.
    pub(super) fn copy(&self, secret: &str) -> String {
        let clear_after = configured_clear_after();
        match crate::app::clipboard::copy_secret(secret, clear_after) {
            Ok(()) => {
                self.clipboard_until.set(Some(Instant::now() + Duration::from_secs(clear_after)));
                format!("Copied to the clipboard, which will be cleared in {} seconds.", clear_after)
            }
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

    /// Handles bracketed paste events by inserting text into whichever input field has focus.
    pub fn handle_paste(&mut self, text: &str) {
        self.last_activity = Instant::now();
        if self.pending.is_some() || self.show_help {
            return;
        }
        if self.lists_applications() && self.searching {
            self.search.paste(text, false);
            self.apply_search();
            return;
        }
        match self.mode {
            Mode::Create => match self.active_input {
                0 => self.app_name_input.paste(text, false),
                1 if self.create_kind == create::CreateKind::Custom => self.password_input.paste(text, false),
                1 => {
                    let digits: String = text.chars().filter(|c| c.is_ascii_digit()).collect();
                    self.length_input.paste(&digits, false);
                }
                2 => self.detail_inputs[0].paste(text, false),
                3 => self.detail_inputs[1].paste(text, false),
                4 => self.detail_inputs[2].paste(text, false),
                _ => {}
            },
            Mode::Export | Mode::Import => {
                if self.active_input == 1 {
                    self.password_input.paste(text, false);
                } else {
                    self.app_name_input.paste(text, false);
                }
            }
            Mode::Settings if self.is_editing => self.app_name_input.paste(text, false),
            Mode::Details => {
                let idx = self.active_input % self.detail_inputs.len();
                self.detail_inputs[idx].paste(text, idx == NOTES_FIELD);
            }
            Mode::Unlock | Mode::Seed | Mode::ReplacePassword => self.password_input.paste(text, false),
            Mode::MasterPassword => {
                let protected = lock::is_protected().unwrap_or(false);
                let field = match (protected, self.active_input) {
                    (true, 0) => &mut self.current_master_input,
                    (true, 1) | (false, 0) => &mut self.password_input,
                    _ => &mut self.app_name_input,
                };
                field.paste(text, false);
            }
            Mode::Recover => {
                let field = match self.active_input {
                    0 => &mut self.current_master_input,
                    1 => &mut self.password_input,
                    _ => &mut self.app_name_input,
                };
                field.paste(text, false);
            }
            Mode::Doctor if self.is_editing => self.app_name_input.paste(text, false),
            #[cfg(feature = "console")]
            Mode::Sync => {
                let field = match self.active_input {
                    0 => &mut self.app_name_input,
                    1 => &mut self.password_input,
                    _ => &mut self.current_master_input,
                };
                field.paste(text, false);
            }
            Mode::Vaults if self.is_editing => self.app_name_input.paste(text, false),
            Mode::Secrets if self.is_editing => {
                if self.active_input == 0 {
                    self.app_name_input.paste(text, false);
                } else {
                    self.password_input.paste(text, false);
                }
            }
            Mode::Rename => self.app_name_input.paste(text, false),
            Mode::MoveEntry if self.active_input == 1 => self.password_input.paste(text, false),
            #[cfg(feature = "console")]
            Mode::SshKey if self.ssh_public.is_none() => {
                if self.ssh_import_mode && self.active_input == 1 {
                    self.password_input.paste(text, false);
                } else {
                    self.app_name_input.paste(text, false);
                }
            }
            _ => {}
        }
    }

    /// Handles keyboard input
    pub fn handle_key(&mut self, key: KeyEvent) -> io::Result<()> {
        let handled = self.act_on(key);
        self.last_activity = Instant::now();
        handled
    }

    fn allows_question_mark_help(&self) -> bool {
        match self.mode {
            Mode::Menu | Mode::Generator | Mode::View | Mode::History | Mode::Trash | Mode::GuidedLogin => true,
            Mode::List => !self.searching,
            Mode::Settings | Mode::Doctor | Mode::Vaults | Mode::Secrets => !self.is_editing,
            #[cfg(feature = "console")]
            Mode::Audit | Mode::Qr => true,
            #[cfg(feature = "console")]
            Mode::SshKey => self.ssh_public.is_some(),
            _ => false,
        }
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

        if self.show_help {
            if matches!(key.code, KeyCode::Esc | KeyCode::F(1) | KeyCode::Enter | KeyCode::Char('?' | 'q' | ' ')) {
                self.show_help = false;
            }
            return Ok(());
        }

        if key.code == KeyCode::Char('l') && key.modifiers.contains(KeyModifiers::CONTROL) {
            self.clipboard_until.set(None);
            self.status_message = match crate::app::clipboard::clear_now() {
                Ok(()) => "✓ Clipboard cleared".to_string(),
                Err(e) => format!("✗ Error: {e}"),
            };
            return Ok(());
        }

        if key.code == KeyCode::F(1) || (key.code == KeyCode::Char('?') && self.allows_question_mark_help()) {
            self.show_help = true;
            return Ok(());
        }

        // What every list of applications shares: search and page navigation.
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
                // The first Esc undoes the search; the next clears filter or leaves the list.
                KeyCode::Esc if !self.search.value.is_empty() => {
                    self.search.clear();
                    self.apply_search();
                    return Ok(());
                }
                KeyCode::PageDown => {
                    self.selected_list_item = (selected + PAGE).min(last);
                    return Ok(());
                }
                KeyCode::PageUp => {
                    self.selected_list_item = selected.saturating_sub(PAGE);
                    return Ok(());
                }
                KeyCode::Home => {
                    self.selected_list_item = 0;
                    return Ok(());
                }
                KeyCode::End => {
                    self.selected_list_item = last;
                    return Ok(());
                }
                _ => {}
            }
        }

        match self.mode {
            Mode::Menu => self.handle_menu_key(key),
            Mode::Create => self.handle_create_key(key),
            Mode::Generator => self.handle_generator_key(key),
            Mode::List => self.handle_list_key(key),
            Mode::View => self.handle_view_key(key),
            Mode::Export => self.handle_export_key(key),
            Mode::Import => self.handle_import_key(key),
            Mode::Settings => self.handle_settings_key(key),
            Mode::Details => self.handle_details_key(key),
            Mode::History => self.handle_history_key(key),
            Mode::Trash => self.handle_trash_key(key),
            Mode::Unlock => self.handle_unlock_key(key),
            Mode::MasterPassword => self.handle_master_password_key(key),
            Mode::RecoveryCodeShown => self.handle_recovery_code_shown_key(key),
            Mode::Recover => self.handle_recover_key(key),
            Mode::Doctor => self.handle_doctor_key(key),
            #[cfg(feature = "console")]
            Mode::Audit => self.handle_audit_key(key),
            #[cfg(feature = "console")]
            Mode::Sync => self.handle_sync_key(key),
            Mode::Vaults => self.handle_vaults_key(key),
            Mode::Secrets => self.handle_secrets_key(key),
            Mode::Seed => self.handle_seed_key(key),
            Mode::Rename => self.handle_rename_key(key),
            Mode::GuidedLogin => self.handle_guided_login_key(key),
            Mode::ReplacePassword => self.handle_replace_password_key(key),
            Mode::MoveEntry => self.handle_move_entry_key(key),
            #[cfg(feature = "console")]
            Mode::Qr => self.handle_qr_key(key),
            #[cfg(feature = "console")]
            Mode::SshKey => self.handle_ssh_key_key(key),
        }
    }

    /// Whether the screen is a list of applications to choose from, which can be searched.
    fn lists_applications(&self) -> bool {
        self.mode == Mode::List
    }

    /// Handles a key while the search of a list is being typed. Letters are text here, not
    /// the commands they are on the list.
    fn handle_search_key(&mut self, key: KeyEvent) {
        match key.code {
            // Done typing: the keys act on the narrowed list again.
            KeyCode::Enter | KeyCode::Down | KeyCode::Tab => return self.searching = false,
            KeyCode::Esc => {
                self.search.clear();
                self.searching = false;
            }
            _ => self.search.edit(key),
        }
        self.apply_search();
    }

    /// Updates `password_list` from `loaded` using current filter, sort, and search query.
    fn apply_search(&mut self) {
        self.refresh_list_entries(false);
    }

    fn refresh_list_entries(&mut self, keep_selection: bool) {
        let previous = keep_selection.then(|| self.selected_name()).flatten();
        let current_time = now();

        let mut pool: Vec<&Record> = self
            .loaded
            .iter()
            .filter(|record| match self.list_filter {
                ListFilter::All => true,
                ListFilter::Due => rotation::due(record, current_time).is_some_and(|d| d.is_now()),
                ListFilter::TwoFactor => record.totp.is_some(),
                ListFilter::Temporary => record.kind == Kind::Temporary,
                ListFilter::Auto => record.kind == Kind::Auto,
                ListFilter::Custom => record.kind == Kind::Custom,
            })
            .collect();

        match self.list_sort {
            ListSort::NameAsc => pool.sort_by(|a, b| a.name.cmp(&b.name)),
            ListSort::RecentlyChanged => pool.sort_by(|a, b| {
                let ta = a.changed_at.or(a.created_at).unwrap_or(0);
                let tb = b.changed_at.or(b.created_at).unwrap_or(0);
                tb.cmp(&ta).then_with(|| a.name.cmp(&b.name))
            }),
            ListSort::OldestChanged => pool.sort_by(|a, b| {
                let ta = a.changed_at.or(a.created_at).unwrap_or(u64::MAX);
                let tb = b.changed_at.or(b.created_at).unwrap_or(u64::MAX);
                ta.cmp(&tb).then_with(|| a.name.cmp(&b.name))
            }),
        }

        let typed = self.search.value.trim().to_lowercase();
        self.search_is_fuzzy = false;

        let chosen: Vec<&Record> = if typed.is_empty() {
            pool
        } else {
            let mut exact: Vec<&Record> =
                pool.iter().copied().filter(|record| crate::app::search::matches(record, &self.search.value)).collect();
            exact.sort_by_key(|record| {
                let name = record.name.to_lowercase();
                (!name.starts_with(&typed), !name.contains(&typed))
            });
            if !exact.is_empty() {
                exact
            } else {
                #[cfg(feature = "console")]
                {
                    let similar =
                        crate::app::search::closest(pool.iter().map(|record| record.name.as_str()), &self.search.value);
                    if !similar.is_empty() {
                        self.search_is_fuzzy = true;
                        similar
                            .into_iter()
                            .filter_map(|name| pool.iter().copied().find(|record| record.name == name))
                            .collect()
                    } else {
                        Vec::new()
                    }
                }
                #[cfg(not(feature = "console"))]
                {
                    Vec::new()
                }
            }
        };

        self.password_list = chosen
            .into_iter()
            .map(|record| {
                let mut parts: Vec<String> = Vec::new();
                if !record.details.username.is_empty() {
                    parts.push(record.details.username.clone());
                }
                if !record.details.tags.is_empty() {
                    parts.push(format!("[{}]", record.details.tags.join(", ")));
                }
                if record.totp.is_some() {
                    parts.push("[2FA]".to_string());
                }
                if record.fields.iter().any(|field| field.name == "ssh key") {
                    parts.push("[SSH]".to_string());
                }
                if record.kind == Kind::Temporary {
                    let left = record.expires_at.unwrap_or(current_time).saturating_sub(current_time);
                    if left >= 60 {
                        parts.push(format!("[temp: {}m {}s]", left / 60, left % 60));
                    } else {
                        parts.push(format!("[temp: {left}s]"));
                    }
                }
                if let Some(due) = rotation::due(record, current_time).filter(|due| due.is_now()) {
                    parts.push(format!("({})", due.describe()));
                }
                PasswordEntry { app_name: record.name.clone(), summary: parts.join("  ") }
            })
            .collect();

        if let Some(prev) = previous {
            self.selected_list_item = self
                .password_list
                .iter()
                .position(|entry| entry.app_name == prev)
                .unwrap_or_else(|| self.selected_list_item.min(self.password_list.len().saturating_sub(1)));
        } else {
            self.selected_list_item = 0;
        }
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
            Pending::RemoveRecoveryCode => {
                "Remove the recovery code? Without it, a forgotten master password cannot be recovered. Press y to confirm"
                    .to_string()
            }
            Pending::RemoveBiometrics => format!(
                "Stop opening the vault with {}? The master password will always be required. Press y to confirm",
                crate::app::biometric::CALLED
            ),
            Pending::RepairVault => {
                "Remove entries from the vault list whose password is missing from the credential store? Press y to confirm"
                    .to_string()
            }
            Pending::DestroyVault { name, entries } => format!(
                "Permanently destroy vault '{name}' and all {entries} entries, trash and settings in it? This cannot be undone. Press y to confirm"
            ),
            Pending::MoveToUnprotectedVault { name, target, keep } => format!(
                "Vault '{target}' has no master password: '{}' will be stored unencrypted there. {} anyway? Press y to confirm",
                printable(name),
                if *keep { "Copy" } else { "Move" }
            ),
            Pending::Regenerate { from, .. } => format!(
                "Generate a new password for '{}'? The current one is kept as a previous password. Press y to confirm",
                from
            ),
            Pending::RollBack { name, number } => format!(
                "Bring back previous password {} of '{}'? The current one is kept as a previous password. Press y to confirm",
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
                    if self.mode == Mode::View {
                        self.viewed = None;
                        self.viewed_record = None;
                        self.viewed_totp = None;
                        self.reveal = false;
                        self.mode = self.back;
                    }
                    #[cfg(feature = "console")]
                    {
                        self.audited = None;
                        if self.mode == Mode::Audit {
                            self.look_at_the_passwords(false);
                        }
                    }
                    self.load_passwords();
                }
                Err(e) => self.status_message = format!("✗ Error: {}", e),
            },
            Pending::DestroySecret { name, secret } => self.destroy_secret(&name, &secret),
            Pending::DestroySeed(name) => self.destroy_seed(&name),
            #[cfg(feature = "console")]
            Pending::LookForLeaks => self.start_leak_check(),
            Pending::RemoveMasterPassword => {
                self.current_master_input.clear();
                self.status_message = match lock::unprotect() {
                    Ok(()) => "✓ The vault has no master password any more".to_string(),
                    Err(e) => format!("✗ Error: {}", e),
                };
            }
            Pending::RemoveRecoveryCode => {
                self.current_master_input.clear();
                self.status_message = match lock::remove_recovery_code() {
                    Ok(()) => "✓ The recovery code was removed".to_string(),
                    Err(e) => format!("✗ Error: {}", e),
                };
            }
            Pending::RemoveBiometrics => {
                self.current_master_input.clear();
                self.status_message = match lock::remove_biometrics() {
                    Ok(()) => format!("✓ {} no longer opens this vault", crate::app::biometric::CALLED),
                    Err(e) => format!("✗ Error: {}", e),
                };
            }
            Pending::RepairVault => self.run_doctor_repair(),
            Pending::DestroyVault { name, .. } => match crate::app::vaults::destroy() {
                Ok(_) => {
                    self.forget_secrets();
                    self.selected_menu = 0;
                    (self.mode, self.status_message) = first_screen();
                    if self.mode == Mode::Menu {
                        self.prepare();
                        self.status_message = format!("✓ Vault '{name}' was permanently destroyed; now in 'default'");
                    }
                }
                Err(e) => self.status_message = format!("✗ Error: {}", e),
            },
            Pending::MoveToUnprotectedVault { name, target, keep } => {
                self.transfer_entry_to_vault(&name, &target, keep, true);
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
                        let copied = self.copy(&new_password);
                        self.status_message = format!(
                            "✓ Password regenerated ({} chars) for '{}'. {}",
                            self.default_password_length,
                            printable(&to),
                            copied
                        );
                        if self.mode == Mode::View {
                            self.viewed = Some(new_password);
                            self.view_again(&to);
                            self.reveal = false;
                        }
                        self.load_passwords();
                        #[cfg(feature = "console")]
                        {
                            self.audited = None;
                            if self.mode == Mode::Audit {
                                self.look_at_the_passwords(false);
                            }
                        }
                    }
                    Err(e) => self.status_message = format!("✗ Error: {}", e),
                }
            }
            Pending::RollBack { name, number } => {
                let rolled_back = roll_back(&name, number).and_then(|()| get_from_keyring(&name));
                match rolled_back {
                    Ok(password) => {
                        self.viewed = Some(Zeroizing::new(password));
                        self.view_again(&name);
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
            KeyCode::Char('l') => {
                if lock::is_protected().unwrap_or(false) {
                    self.lock_now();
                }
            }
            KeyCode::Up | KeyCode::Char('k') => {
                if self.selected_menu > 0 {
                    self.selected_menu -= 1;
                }
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.selected_menu = (self.selected_menu + 1).min(MENU.len() - 1);
            }
            KeyCode::Home => self.selected_menu = 0,
            KeyCode::End => self.selected_menu = MENU.len() - 1,
            KeyCode::Enter => {
                self.status_message.clear();
                self.search.clear();
                self.searching = false;
                self.list_filter = ListFilter::All;
                let has_passwords = self.has_passwords();

                match MENU[self.selected_menu.min(MENU.len() - 1)] {
                    MenuItem::List => {
                        self.mode = Mode::List;
                        self.load_passwords();
                    }
                    MenuItem::Create => {
                        self.open_create(create::CreateKind::Auto, Mode::Menu);
                    }
                    MenuItem::Generator => {
                        self.open_generator();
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
                    MenuItem::Export => {
                        if !has_passwords {
                            self.status_message = "✗ No passwords to export".to_string();
                            return Ok(());
                        }
                        self.mode = Mode::Export;
                        self.leave_file_form_fields();
                    }
                    MenuItem::Import => {
                        self.mode = Mode::Import;
                        self.import_preview.clear();
                        self.selected_import_line = 0;
                        self.leave_file_form_fields();
                    }
                    MenuItem::Trash => {
                        self.mode = Mode::Trash;
                        self.load_trash();
                    }
                    MenuItem::Vaults => self.open_vaults(),
                    MenuItem::Settings => self.open_settings(),
                    MenuItem::MasterPassword => self.open_master_password(),
                    MenuItem::Exit => self.should_quit = true,
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Loads every listed password
    fn load_passwords(&mut self) {
        self.loaded = match records() {
            Ok(listed) => listed,
            Err(e) => {
                self.status_message = format!("✗ Error: {}", e);
                Vec::new()
            }
        };
        self.refresh_list_entries(true);
    }

    /// Whether the vault lists any application
    pub fn has_passwords(&self) -> bool {
        has_any_passwords()
    }

    /// Handles keys in list mode
    fn handle_list_key(&mut self, key: KeyEvent) -> io::Result<()> {
        match key.code {
            KeyCode::Esc => {
                if self.list_filter != ListFilter::All {
                    self.list_filter = ListFilter::All;
                    self.apply_search();
                } else {
                    self.mode = Mode::Menu;
                }
            }
            KeyCode::Up | KeyCode::Char('k') => {
                if self.selected_list_item > 0 {
                    self.selected_list_item -= 1;
                }
            }
            KeyCode::Down | KeyCode::Char('j') => {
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
            KeyCode::Char('u') => {
                if let Some(name) = self.selected_name() {
                    let username = self.record_in_loaded(&name).map(|r| r.details.username.clone()).unwrap_or_default();
                    self.status_message = if username.is_empty() {
                        format!("'{}' has no user name recorded", printable(&name))
                    } else {
                        format!("✓ User name '{}'. {}", printable(&username), self.copy(&username))
                    };
                }
            }
            KeyCode::Char('t') => {
                if let Some(name) = self.selected_name() {
                    self.status_message = match totp::code_of(&name) {
                        Ok(code) => format!(
                            "✓ Code {}: good for {} more seconds. {}",
                            code.digits,
                            code.seconds_left,
                            self.copy(&code.digits)
                        ),
                        Err(e) => format!("✗ {e}"),
                    };
                }
            }
            KeyCode::Char('o') => {
                if let Some(name) = self.selected_name() {
                    let address = self.record_in_loaded(&name).map(|r| r.details.url.clone()).unwrap_or_default();
                    self.status_message = if address.is_empty() {
                        "It has no address recorded".to_string()
                    } else {
                        match browser::page(&address).map(|page| browser::open(&page)) {
                            Some(Ok(())) => "✓ Its page was opened in the browser".to_string(),
                            Some(Err(e)) => format!("✗ Error: {e}"),
                            None => format!("✗ '{}' is not a web page, so it was not opened", printable(&address)),
                        }
                    };
                }
            }
            KeyCode::Char('l') => {
                if let Some(name) = self.selected_name() {
                    self.open_guided_login(&name, Mode::List);
                }
            }
            KeyCode::Char('a') => {
                self.open_create(create::CreateKind::Auto, Mode::List);
            }
            KeyCode::Char('d') | KeyCode::Delete => {
                if let Some(name) = self.selected_name() {
                    self.ask(Pending::Delete(name));
                }
            }
            KeyCode::Char('f') => {
                self.list_filter = self.list_filter.next();
                self.apply_search();
                self.status_message = format!("Filter: {}", self.list_filter.label());
            }
            KeyCode::Char('s') => {
                self.list_sort = self.list_sort.next();
                self.apply_search();
                self.status_message = format!("Sort: {}", self.list_sort.label());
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
        match get_from_keyring(name) {
            Ok(password) => {
                let record = record_for(name).ok();
                self.viewed_totp = record.as_ref().and_then(|rec| totp::of_record(rec).ok().flatten());
                self.viewed = Some(Zeroizing::new(password));
                self.viewed_record = record;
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
                self.viewed = None;
                self.viewed_record = None;
                self.viewed_totp = None;
                self.reveal = false;
                self.mode = self.back;
                #[cfg(feature = "console")]
                if self.mode == Mode::Audit && self.audited.is_none() {
                    self.look_at_the_passwords(false);
                }
            }
            KeyCode::Char('f') => self.open_secrets(),
            KeyCode::Char('k') => self.open_seed(),
            KeyCode::Char('n') => self.open_rename(),
            KeyCode::Char('o') => self.open_page(),
            KeyCode::Char('s') => self.reveal = !self.reveal,
            KeyCode::Char('g') => {
                if let Some(name) = self.viewed_name() {
                    self.ask(Pending::Regenerate { from: name.clone(), to: name });
                }
            }
            KeyCode::Char('p') => self.open_replace_password(),
            KeyCode::Char('d') | KeyCode::Delete => {
                if let Some(name) = self.viewed_name() {
                    self.ask(Pending::Delete(name));
                }
            }
            KeyCode::Char('m') => self.open_move_entry(),
            KeyCode::Char('l') => {
                if let Some(name) = self.viewed_name() {
                    self.open_guided_login(&name, Mode::View);
                }
            }
            #[cfg(feature = "console")]
            KeyCode::Char('q') => self.open_qr_for_entry(),
            #[cfg(feature = "console")]
            KeyCode::Char('S') => self.open_ssh_key(),
            KeyCode::Char('u') => {
                if let Some(record) = &self.viewed_record {
                    let username = record.details.username.clone();
                    self.status_message = if username.is_empty() {
                        format!("'{}' has no user name recorded", printable(&record.name))
                    } else {
                        format!("✓ User name '{}'. {}", printable(&username), self.copy(&username))
                    };
                }
            }
            KeyCode::Char('t') => {
                if let Some(name) = self.viewed_name() {
                    let result = if let Some(parsed) = &self.viewed_totp {
                        Ok(parsed.code_at(now()))
                    } else {
                        totp::code_of(&name)
                    };
                    self.status_message = match result {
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
                self.after_unlocking(lock::unlock_with_biometrics());
            }
            KeyCode::F(7) if lock::has_recovery_code().unwrap_or(false) => {
                self.open_recover();
            }
            KeyCode::Enter => {
                let unlocked = lock::unlock(&self.password_input.value);
                self.after_unlocking(unlocked);
            }
            _ => self.password_input.edit(key),
        }
        Ok(())
    }

    /// Goes on from the unlock screen, if the vault was `unlocked`.
    fn after_unlocking(&mut self, unlocked: crate::app::error::AppResult<()>) {
        use crate::app::error::AppError;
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
                        ". Press F7 to recover with your recovery code, or run `apppass master-password recover`",
                    );
                }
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
            KeyCode::Up | KeyCode::Char('k') => self.selected_trash = self.selected_trash.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => {
                if self.selected_trash + 1 < self.trash_list.len() {
                    self.selected_trash += 1;
                }
            }
            KeyCode::Enter | KeyCode::Char('r') => {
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
        let number = self.selected_version + 1;
        match key.code {
            KeyCode::Esc => {
                self.status_message.clear();
                self.mode = Mode::View;
            }
            KeyCode::Up | KeyCode::Char('k') => self.selected_version = self.selected_version.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => {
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
            KeyCode::Tab => {
                self.active_input = (self.active_input + 1) % fields;
            }
            KeyCode::BackTab => {
                self.active_input = (self.active_input + fields - 1) % fields;
            }
            KeyCode::Down => {
                if self.active_input == NOTES_FIELD && self.detail_inputs[NOTES_FIELD].move_line_down() {
                    return Ok(());
                }
                self.active_input = (self.active_input + 1) % fields;
            }
            KeyCode::Up => {
                if self.active_input == NOTES_FIELD && self.detail_inputs[NOTES_FIELD].move_line_up() {
                    return Ok(());
                }
                self.active_input = (self.active_input + fields - 1) % fields;
            }
            // A line break in notes via F3 or Alt/Shift+Enter; plain Enter saves the form.
            KeyCode::F(3) if self.active_input == NOTES_FIELD => {
                self.detail_inputs[NOTES_FIELD].insert_char('\n');
            }
            KeyCode::Enter
                if self.active_input == NOTES_FIELD
                    && (key.modifiers.contains(KeyModifiers::ALT) || key.modifiers.contains(KeyModifiers::SHIFT)) =>
            {
                self.detail_inputs[NOTES_FIELD].insert_char('\n');
            }
            KeyCode::Enter => {
                let Some(name) = self.viewed_record.as_ref().map(|record| record.name.clone()) else {
                    return Ok(());
                };
                let [username, url, tags, notes, every] = &self.detail_inputs;
                let every = match rotation::parse_interval(&every.value) {
                    Ok(every) => every,
                    Err(e) => {
                        self.status_message = format!("✗ Error: {}", e);
                        return Ok(());
                    }
                };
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
                        self.load_passwords();
                        self.status_message = format!("✓ What is recorded about '{}' was updated", name);
                        self.mode = Mode::View;
                    }
                    Err(e) => self.status_message = format!("✗ Error: {}", e),
                }
            }
            _ => self.detail_inputs[self.active_input % fields].edit(key),
        }
        Ok(())
    }

    /// Handles keys for export passwords
    fn handle_export_key(&mut self, key: KeyEvent) -> io::Result<()> {
        if self.handle_file_form_key(key) {
            return Ok(());
        }
        if key.code == KeyCode::Enter && !self.app_name_input.value.is_empty() {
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

    /// Handles keys for import passwords (with F5 dry-run preview & F6 conflict policy)
    fn handle_import_key(&mut self, key: KeyEvent) -> io::Result<()> {
        match key.code {
            KeyCode::F(6) => {
                self.import_on_conflict = match self.import_on_conflict {
                    OnConflict::Fail => OnConflict::Skip,
                    OnConflict::Skip => OnConflict::Overwrite,
                    OnConflict::Overwrite => OnConflict::Fail,
                };
                return Ok(());
            }
            KeyCode::F(5) if !self.app_name_input.value.is_empty() => {
                self.run_import_dry_run();
                return Ok(());
            }
            KeyCode::Up if !self.import_preview.is_empty() => {
                self.selected_import_line = self.selected_import_line.saturating_sub(1);
                return Ok(());
            }
            KeyCode::Down if !self.import_preview.is_empty() => {
                if self.selected_import_line + 1 < self.import_preview.len() {
                    self.selected_import_line += 1;
                }
                return Ok(());
            }
            _ => {}
        }
        if self.handle_file_form_key(key) {
            return Ok(());
        }
        if key.code == KeyCode::Enter && !self.app_name_input.value.is_empty() {
            let passphrase = Some(self.password_input.value.as_str()).filter(|typed| !typed.is_empty());
            let imported = match (is_encrypted(&self.app_name_input.value), passphrase) {
                (Ok(true), None) => {
                    self.status_message =
                        "✗ This file is encrypted: type its passphrase in the second field (Tab)".to_string();
                    self.active_input = 1;
                    return Ok(());
                }
                (Err(e), _) => Err(e),
                (Ok(_), passphrase) => crate::app::transfer::import_passwords(
                    &self.app_name_input.value,
                    self.import_on_conflict,
                    passphrase,
                ),
            };
            match imported {
                Ok(summary) => {
                    let mut msg =
                        format!("✓ {} passwords imported from '{}'", summary.created, self.app_name_input.value);
                    if summary.replaced > 0 || summary.skipped > 0 {
                        msg.push_str(&format!(" ({} replaced, {} skipped)", summary.replaced, summary.skipped));
                    }
                    if summary.without_password > 0 {
                        msg.push_str(&format!(" ({} entries without a password left out)", summary.without_password));
                    }
                    if summary.seeds_left_out > 0 {
                        msg.push_str(&format!(
                            ". {} had a seed of one-time codes that is not understood: keep the file until you have \
                             seen to them",
                            summary.seeds_left_out
                        ));
                    }
                    self.status_message = msg;
                    self.import_preview.clear();
                    self.selected_import_line = 0;
                    self.leave_file_form_fields();
                }
                Err(e) => self.status_message = format!("✗ Error: {}", e),
            }
        }
        Ok(())
    }

    fn run_import_dry_run(&mut self) {
        let path = self.app_name_input.value.clone();
        let passphrase = Some(self.password_input.value.as_str()).filter(|typed| !typed.is_empty());
        match (is_encrypted(&path), passphrase) {
            (Ok(true), None) => {
                self.status_message =
                    "✗ This file is encrypted: type its passphrase in the second field (Tab)".to_string();
                self.active_input = 1;
            }
            (Err(e), _) => self.status_message = format!("✗ Error: {e}"),
            (Ok(_), passphrase) => match plan_import(&path, passphrase) {
                Ok(plan) => {
                    let mut lines = vec![format!(
                        "Encrypted: {} | Total valid entries: {}",
                        if plan.encrypted { "yes" } else { "no (plain text)" },
                        plan.new_names().len() + plan.conflicting_names().len()
                    )];
                    if let Some(cols) = &plan.recognised {
                        lines.push(format!("Recognised foreign format: {cols}"));
                    }
                    let new_names = plan.new_names();
                    let conflicts = plan.conflicting_names();
                    lines.push(format!("New entries ({}): {}", new_names.len(), summarise_names(&new_names)));
                    lines.push(format!("Already in vault ({}): {}", conflicts.len(), summarise_names(&conflicts)));
                    if plan.without_password > 0 {
                        lines.push(format!("Without password (skipped): {}", plan.without_password));
                    }
                    if plan.seeds_left_out > 0 {
                        lines.push(format!("Unrecognised TOTP seeds: {}", plan.seeds_left_out));
                    }
                    self.import_preview = lines;
                    self.selected_import_line = 0;
                    self.status_message = "✓ Dry run complete: nothing was changed".to_string();
                }
                Err(e) => self.status_message = format!("✗ Error: {e}"),
            },
        }
    }

    /// Empties the two fields of the export and import forms.
    pub(super) fn leave_file_form_fields(&mut self) {
        self.app_name_input.clear();
        self.password_input.clear();
        self.reveal = false;
        self.active_input = 0;
    }

    /// Handles what the export and import forms share.
    fn handle_file_form_key(&mut self, key: KeyEvent) -> bool {
        let passphrase = self.active_input == 1;
        let field = if passphrase { &mut self.password_input } else { &mut self.app_name_input };
        match key.code {
            KeyCode::Esc => {
                self.leave_file_form_fields();
                self.import_preview.clear();
                self.mode = Mode::Menu;
            }
            KeyCode::Tab | KeyCode::BackTab => self.active_input = (self.active_input + 1) % 2,
            KeyCode::F(2) => self.reveal = !self.reveal,
            KeyCode::Char(_)
            | KeyCode::Backspace
            | KeyCode::Delete
            | KeyCode::Home
            | KeyCode::End
            | KeyCode::Left
            | KeyCode::Right => field.edit(key),
            _ => return false,
        }
        true
    }
}

fn summarise_names(names: &[&str]) -> String {
    if names.is_empty() {
        return "none".to_string();
    }
    const LIMIT: usize = 8;
    let shown: Vec<String> = names.iter().take(LIMIT).map(|n| printable(n).to_string()).collect();
    if names.len() > LIMIT {
        format!("{}, ... (+{} more)", shown.join(", "), names.len() - LIMIT)
    } else {
        shown.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::keyring::{create_password, save_temporary, save_to_keyring, set_setting};
    use crate::app::settings::Setting;
    use crossterm::event::KeyModifiers;

    pub(super) fn fresh_app() -> App {
        crate::app::teststore::memory::fresh();
        App::new()
    }

    pub(super) fn press(app: &mut App, code: KeyCode) {
        app.handle_key(KeyEvent::new(code, KeyModifiers::NONE)).unwrap();
    }

    fn press_mod(app: &mut App, code: KeyCode, modifiers: KeyModifiers) {
        app.handle_key(KeyEvent::new(code, modifiers)).unwrap();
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

    fn open_create_kind(app: &mut App, kind: create::CreateKind) {
        choose(app, MenuItem::Create);
        while app.create_kind != kind {
            press(app, KeyCode::F(5));
        }
    }

    #[test]
    fn a_temporary_password_can_be_generated_in_an_empty_vault() {
        let mut app = fresh_app();
        open_create_kind(&mut app, create::CreateKind::Temporary);

        assert_eq!(app.mode, Mode::Create, "status: {}", app.status_message);
        assert_eq!(app.create_kind, create::CreateKind::Temporary);
    }

    #[test]
    fn a_memorizable_password_can_be_generated_in_an_empty_vault() {
        let mut app = fresh_app();
        open_create_kind(&mut app, create::CreateKind::Memorizable);

        assert_eq!(app.mode, Mode::Create, "status: {}", app.status_message);
        assert_eq!(app.create_kind, create::CreateKind::Memorizable);
    }

    #[test]
    fn generating_a_temporary_password_for_an_existing_application_is_refused() {
        let mut app = fresh_app();
        save_to_keyring("gmail", "permanent-in-use").unwrap();
        open_create_kind(&mut app, create::CreateKind::Temporary);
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
        open_create_kind(&mut app, create::CreateKind::Temporary);
        type_text(&mut app, "vpn");
        press(&mut app, KeyCode::Tab);
        // Directly set non-digit input via paste/set to verify parser rejection too.
        app.length_input.set("0".to_string());

        press(&mut app, KeyCode::Enter);

        assert!(app.status_message.contains("time-to-live"), "status: {}", app.status_message);
        assert!(get_from_keyring("vpn").is_err());
    }

    #[test]
    fn the_default_length_setting_rejects_values_outside_the_limits() {
        let mut app = fresh_app();
        choose(&mut app, MenuItem::Settings);
        press(&mut app, KeyCode::Enter); // Edit "length"
        press_mod(&mut app, KeyCode::Char('u'), KeyModifiers::CONTROL);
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

    const ALL_MODES: &[Mode] = &[
        Mode::Menu,
        Mode::Create,
        Mode::Generator,
        Mode::List,
        Mode::View,
        Mode::Export,
        Mode::Import,
        Mode::Settings,
        Mode::Details,
        Mode::History,
        Mode::Trash,
        Mode::Unlock,
        Mode::MasterPassword,
        Mode::RecoveryCodeShown,
        Mode::Recover,
        Mode::Doctor,
        #[cfg(feature = "console")]
        Mode::Audit,
        #[cfg(feature = "console")]
        Mode::Sync,
        Mode::Vaults,
        Mode::Secrets,
        Mode::Seed,
        Mode::Rename,
        Mode::GuidedLogin,
        Mode::ReplacePassword,
        Mode::MoveEntry,
        #[cfg(feature = "console")]
        Mode::Qr,
        #[cfg(feature = "console")]
        Mode::SshKey,
    ];

    #[test]
    fn every_screen_can_be_drawn_on_large_and_tiny_terminals() {
        use ratatui::{backend::TestBackend, Terminal};
        for editing in [false, true] {
            for (width, height) in [(110, 40), (40, 12), (10, 4), (1, 1)] {
                for &mode in ALL_MODES {
                    let mut app = app_with_three_entries();
                    app.mode = mode;
                    app.is_editing = editing;
                    app.viewed = Some(Zeroizing::new("viewed-password".to_string()));
                    app.viewed_record = Some(Record::new("a", Kind::Custom));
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
        choose(&mut app, MenuItem::List);

        assert_eq!(app.password_list[0].summary, app.password_list[1].summary);
        let narrow = screen_of(&app, 80, 24);
        let row_narrow = |name: &str| {
            narrow
                .iter()
                .find(|row| row.contains(name))
                .unwrap()
                .split_once(name)
                .unwrap()
                .1
                .trim_matches([' ', '│'])
                .len()
        };
        assert_eq!(row_narrow("short-one"), row_narrow("long-one"));

        let wide = screen(&app);
        assert!(!wide.iter().any(|row| row.contains("12345") || row.contains(&"x".repeat(30))));
    }

    pub(super) fn shows(app: &App, text: &str) -> bool {
        screen(app).iter().any(|row| row.contains(text))
    }

    /// A vault with one custom password, opened at the given menu item.
    fn app_with_bank_password(item: MenuItem) -> App {
        let mut app = fresh_app();
        crate::app::keyring::save_password("bank", "Sup3rS3cretBank", Kind::Custom).unwrap();
        choose(&mut app, item);
        app
    }

    #[test]
    fn a_password_being_typed_is_masked_until_the_user_asks_to_see_it() {
        let mut app = fresh_app();
        open_create_kind(&mut app, create::CreateKind::Custom);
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
        let app = app_with_bank_password(MenuItem::List);

        assert!(!app.password_list.is_empty());
        assert!(!format!("{:?}", app.password_list).contains("Sup3rS3cretBank"));
        assert_eq!(app.password_input.value, "");
        assert!(app.viewed.is_none());
        assert!(!shows(&app, "Sup3rS3cretBank"), "even split-pane preview never loads the password");
    }

    #[test]
    fn a_viewed_password_stays_hidden_until_asked_and_is_forgotten_on_leaving() {
        let mut app = app_with_bank_password(MenuItem::List);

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
        let mut app = app_with_bank_password(MenuItem::List);

        press(&mut app, KeyCode::Char('c'));

        assert_eq!(crate::app::clipboard::last_copied().as_deref(), Some("Sup3rS3cretBank"));
        assert!(app.status_message.contains("clipboard"), "status: {}", app.status_message);
        assert!(!shows(&app, "Sup3rS3cretBank"));
        assert!(app.viewed.is_none());
    }

    #[test]
    fn a_new_temporary_password_is_copied_instead_of_being_left_in_the_status_bar() {
        let mut app = fresh_app();
        open_create_kind(&mut app, create::CreateKind::Temporary);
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
        choose(&mut app, MenuItem::Create);
        type_text(&mut app, "gmail");

        press(&mut app, KeyCode::Enter);

        assert_eq!(crate::app::clipboard::last_copied(), Some(get_from_keyring("gmail").unwrap()));
        assert!(app.status_message.contains("clipboard"), "status: {}", app.status_message);
    }

    #[test]
    fn replacing_a_custom_password_from_view_never_shows_or_preloads_old_secret() {
        let mut app = app_with_bank_password(MenuItem::List);
        press(&mut app, KeyCode::Enter); // view "bank"
        press(&mut app, KeyCode::Char('p')); // Mode::ReplacePassword
        assert_eq!(app.mode, Mode::ReplacePassword);
        assert_eq!(app.password_input.value, "");

        type_text(&mut app, "NewCustomSecret99");
        assert!(!shows(&app, "NewCustomSecret99"));
        press(&mut app, KeyCode::Enter);

        assert_eq!(app.mode, Mode::View);
        assert_eq!(get_from_keyring("bank").unwrap(), "NewCustomSecret99");
        assert_eq!(previous_password("bank", 1).unwrap(), "Sup3rS3cretBank");
    }

    #[test]
    fn the_debug_form_of_an_input_field_does_not_contain_what_was_typed() {
        let field = typed("s3cret-typed");

        assert!(!format!("{field:?}").contains("s3cret-typed"));
    }

    // --- Nothing is destroyed without a confirmation ---------------------------------------

    /// Opens the list on a vault with two custom and one generated password.
    fn app_with_three_entries() -> App {
        let mut app = fresh_app();
        crate::app::keyring::save_password("a", "password-of-A", Kind::Custom).unwrap();
        crate::app::keyring::save_password("b", "password-of-B", Kind::Custom).unwrap();
        crate::app::keyring::save_password("generated", "ORIGINAL-IN-USE", Kind::Auto).unwrap();
        choose(&mut app, MenuItem::List);
        app
    }

    #[test]
    fn deleting_asks_first_and_any_other_key_cancels() {
        let mut app = app_with_three_entries();

        press(&mut app, KeyCode::Char('d'));
        assert!(get_from_keyring("a").is_ok(), "one key press must not delete: {}", app.status_message);
        assert!(app.status_message.contains("Delete 'a'?"), "status: {}", app.status_message);

        press(&mut app, KeyCode::Char('n'));
        assert!(get_from_keyring("a").is_ok());
        assert!(app.status_message.contains("Cancelled"), "status: {}", app.status_message);

        press(&mut app, KeyCode::Char('y'));
        assert!(get_from_keyring("a").is_ok());
    }

    #[test]
    fn deleting_happens_once_confirmed_with_y() {
        let mut app = app_with_three_entries();

        press(&mut app, KeyCode::Char('d'));
        press(&mut app, KeyCode::Char('y'));

        assert!(get_from_keyring("a").is_err());
        assert!(get_from_keyring("b").is_ok(), "only the selected entry is deleted");
    }

    #[test]
    fn regenerating_asks_first_and_keeps_the_password_it_replaces() {
        let mut app = app_with_three_entries();
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Down); // "generated"
        press(&mut app, KeyCode::Enter); // Mode::View

        press(&mut app, KeyCode::Char('g'));
        assert_eq!(get_from_keyring("generated").unwrap(), "ORIGINAL-IN-USE", "status: {}", app.status_message);
        assert!(app.status_message.contains("Press y to confirm"), "status: {}", app.status_message);

        press(&mut app, KeyCode::Esc);
        assert_eq!(get_from_keyring("generated").unwrap(), "ORIGINAL-IN-USE");

        press(&mut app, KeyCode::Char('g'));
        press(&mut app, KeyCode::Char('y'));
        assert_ne!(get_from_keyring("generated").unwrap(), "ORIGINAL-IN-USE");
        assert_eq!(previous_password("generated", 1).unwrap(), "ORIGINAL-IN-USE", "it can be brought back");
    }

    #[test]
    fn renaming_onto_an_existing_application_is_refused_and_both_keep_their_passwords() {
        let mut app = app_with_three_entries();

        press(&mut app, KeyCode::Enter); // view "a"
        press(&mut app, KeyCode::Char('n')); // Mode::Rename
        press(&mut app, KeyCode::Backspace);
        type_text(&mut app, "b");
        press(&mut app, KeyCode::Enter);

        assert!(app.status_message.contains("already exists"), "status: {}", app.status_message);
        assert_eq!(get_from_keyring("a").unwrap(), "password-of-A");
        assert_eq!(get_from_keyring("b").unwrap(), "password-of-B");
    }

    #[test]
    fn a_rename_that_cannot_be_saved_does_not_lose_the_original() {
        let mut app = app_with_three_entries();

        press(&mut app, KeyCode::Enter); // view "a"
        press(&mut app, KeyCode::Char('n'));
        type_text(&mut app, " "); // trailing space is invalid
        press(&mut app, KeyCode::Enter);

        assert!(app.status_message.starts_with('✗'), "status: {}", app.status_message);
        assert_eq!(get_from_keyring("a").unwrap(), "password-of-A", "the original must still be there");
    }

    #[test]
    fn renaming_moves_the_password_to_the_new_name() {
        let mut app = app_with_three_entries();

        press(&mut app, KeyCode::Enter); // view "a"
        press(&mut app, KeyCode::Char('n'));
        type_text(&mut app, "-renamed");
        press(&mut app, KeyCode::Enter);

        assert_eq!(get_from_keyring("a-renamed").unwrap(), "password-of-A", "status: {}", app.status_message);
        assert!(get_from_keyring("a").is_err());
    }

    #[test]
    fn creating_a_custom_password_never_replaces_an_existing_application() {
        let mut app = app_with_three_entries();
        press(&mut app, KeyCode::Esc);
        open_create_kind(&mut app, create::CreateKind::Custom);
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
        assert_eq!(typed("abc").cursor_line_and_display_col().1, 3);
        assert_eq!(typed("añ").cursor_line_and_display_col().1, 2, "ñ is two bytes and one cell");
        assert_eq!(typed("日本").cursor_line_and_display_col().1, 4, "each of these is three bytes and two cells");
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
        open_create_kind(&mut app, create::CreateKind::Custom);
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
        choose(&mut app, MenuItem::List);
        press(&mut app, KeyCode::Enter); // view "señal"
        press(&mut app, KeyCode::Char('n')); // rename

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
        choose(&mut app, MenuItem::List);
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

    fn select_setting(app: &mut App, wanted: Setting) {
        choose(app, MenuItem::Settings);
        let pos = Setting::ALL.iter().position(|s| *s == wanted).unwrap();
        app.selected_setting = pos;
    }

    #[test]
    fn the_idle_time_is_set_from_the_settings_and_remembered() {
        let mut app = fresh_app();
        select_setting(&mut app, Setting::AutoLock);
        press(&mut app, KeyCode::Enter);
        press_mod(&mut app, KeyCode::Char('u'), KeyModifiers::CONTROL);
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
        select_setting(&mut app, Setting::AutoLock);
        press(&mut app, KeyCode::Enter);
        press_mod(&mut app, KeyCode::Char('u'), KeyModifiers::CONTROL);
        type_text(&mut app, "5");

        press(&mut app, KeyCode::Enter);

        assert!(app.is_editing && app.mode == Mode::Settings, "stays editing: {}", app.status_message);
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
        choose(&mut app, MenuItem::List);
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
        choose(&mut app, MenuItem::List);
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
        app.view_again(&name);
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
        let mut app = app_with_bank_password(MenuItem::List);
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
        let mut app = app_with_three_entries();
        press(&mut app, KeyCode::Char('d'));
        press(&mut app, KeyCode::Char('y'));
        press(&mut app, KeyCode::Esc);
        choose(&mut app, MenuItem::Trash);
        app
    }

    #[test]
    fn deleting_from_the_interface_moves_the_entry_to_the_trash() {
        let mut app = app_with_three_entries();

        press(&mut app, KeyCode::Char('d'));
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
        choose(&mut app, MenuItem::Trash);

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

    fn app_in_the_create_screen() -> App {
        let mut app = fresh_app();
        app.default_password_length = 128;
        choose(&mut app, MenuItem::Create);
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
        let mut app = app_with_three_entries();
        app.default_password_length = 128;
        app.with_symbols = true;

        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Down); // "generated"
        press(&mut app, KeyCode::Enter); // Mode::View
        press(&mut app, KeyCode::Char('g')); // Regenerate
        press(&mut app, KeyCode::Char('y'));

        let password = get_from_keyring("generated").unwrap();
        assert!(password.chars().any(|c| c.is_ascii_punctuation()), "{password}");
    }

    // --- Exporting and importing with a passphrase -------------------------------------------

    use crate::app::teststore::TempPath;

    const PASSPHRASE: &str = "correct horse battery";

    fn export_from_the_interface(file: &TempPath, passphrase: &str) -> App {
        let mut app = app_with_bank_password(MenuItem::Export);
        type_text(&mut app, file.as_str());
        press(&mut app, KeyCode::Tab);
        type_text(&mut app, passphrase);
        press(&mut app, KeyCode::Enter);
        app
    }

    fn import_from_the_interface(file: &TempPath, passphrase: &str) -> App {
        crate::app::teststore::memory::fresh();
        let mut app = App::new();
        choose(&mut app, MenuItem::Import);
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
        let mut app = app_with_bank_password(MenuItem::Export);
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

    fn app_with_sixty_entries() -> App {
        let mut app = fresh_app();
        for number in 0..60 {
            crate::app::keyring::save_password(&format!("entry-{number:02}"), "x", Kind::Auto).unwrap();
        }
        choose(&mut app, MenuItem::List);
        app
    }

    #[test]
    fn the_selected_entry_of_a_long_list_is_always_on_the_screen() {
        let mut app = app_with_sixty_entries();
        assert!(on_a_small_screen(&app, "entry-00"));

        for _ in 0..45 {
            press(&mut app, KeyCode::Down);
            on_a_small_screen(&app, "");
        }

        assert!(on_a_small_screen(&app, "entry-45"), "the selection went off the screen");
        assert!(!on_a_small_screen(&app, "entry-00"), "the list did not scroll");
    }

    #[test]
    fn going_back_up_a_long_list_scrolls_it_back() {
        let mut app = app_with_sixty_entries();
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
        let mut app = app_with_sixty_entries();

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
            screen_of(&app, 80, 10);
        }

        assert!(screen_of(&app, 80, 10).iter().any(|row| row.contains("Exit")));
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
        for &mode in ALL_MODES {
            for editing in [false, true] {
                let mut app = app_with_three_entries();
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
            #[cfg(feature = "console")]
            (Mode::Audit, Pending::LookForLeaks),
            (Mode::Seed, Pending::DestroySeed("gmail".into())),
            (Mode::Secrets, Pending::DestroySecret { name: "gmail".into(), secret: "x".repeat(64) }),
            (Mode::List, Pending::Delete("x".repeat(128))),
            (Mode::MasterPassword, Pending::RemoveMasterPassword),
            (Mode::Vaults, Pending::DestroyVault { name: "work".into(), entries: 4 }),
            (
                Mode::MoveEntry,
                Pending::MoveToUnprotectedVault { name: "gmail".into(), target: "work".into(), keep: false },
            ),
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
    fn the_auto_lock_setting_says_all_that_it_has_to_say() {
        let mut app = fresh_app();
        select_setting(&mut app, Setting::AutoLock);

        assert!(is_read(&app, "master password it locks"));
    }

    // --- Searching a list ------------------------------------------------------------------------

    fn app_listing_three_entries() -> App {
        let mut app = fresh_app();
        let details = crate::app::details::Details {
            username: "octocat".into(),
            tags: vec!["work".into()],
            ..crate::app::details::Details::default()
        };
        crate::app::keyring::create_password_with_details("github", "pw-github", Kind::Auto, details).unwrap();
        crate::app::keyring::save_password("gmail", "pw-gmail", Kind::Auto).unwrap();
        crate::app::keyring::save_password("bank", "pw-bank", Kind::Auto).unwrap();
        choose(&mut app, MenuItem::List);
        app
    }

    fn listed_names(app: &App) -> Vec<&str> {
        app.password_list.iter().map(|entry| entry.app_name.as_str()).collect()
    }

    #[test]
    fn typing_after_a_slash_narrows_the_list_to_what_matches() {
        let mut app = app_listing_three_entries();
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
        let mut app = app_listing_three_entries();
        assert!(shows(&app, "octocat"), "the list shows who signs in");

        press(&mut app, KeyCode::Char('/'));
        type_text(&mut app, "WORK");

        assert_eq!(listed_names(&app), ["github"]);
    }

    #[test]
    fn the_letters_of_a_search_are_text_not_commands() {
        let mut app = app_listing_three_entries();

        press(&mut app, KeyCode::Char('/'));
        type_text(&mut app, "c"); // "c" copies when it is not being typed into the search

        assert_eq!(crate::app::clipboard::last_copied(), None);
        assert_eq!(listed_names(&app), ["github"], "only github has a c: in who signs in");
    }

    #[test]
    fn enter_ends_the_typing_and_the_keys_act_on_the_narrowed_list() {
        let mut app = app_listing_three_entries();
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
        let mut app = app_listing_three_entries();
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
        let mut app = app_listing_three_entries();

        press(&mut app, KeyCode::Char('/'));
        type_text(&mut app, "nothing-like-this");

        assert!(listed_names(&app).is_empty());
        assert!(shows(&app, "Nothing matches"));
        assert!(!shows(&app, "No passwords stored"));
    }

    #[test]
    fn deleting_from_a_narrowed_list_deletes_the_entry_that_is_selected_in_it() {
        let mut app = app_listing_three_entries();
        press(&mut app, KeyCode::Char('/'));
        type_text(&mut app, "gmail");
        press(&mut app, KeyCode::Enter); // done typing

        press(&mut app, KeyCode::Char('d')); // delete selected entry
        press(&mut app, KeyCode::Char('y'));

        assert!(get_from_keyring("gmail").is_err());
        assert!(get_from_keyring("bank").is_ok() && get_from_keyring("github").is_ok());
    }

    #[test]
    fn a_new_visit_to_a_list_starts_without_the_previous_search() {
        let mut app = app_listing_three_entries();
        press(&mut app, KeyCode::Char('/'));
        type_text(&mut app, "git");
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Esc); // back in the menu

        choose(&mut app, MenuItem::List); // the list again

        assert_eq!(listed_names(&app).len(), 3);
    }

    // --- What happened is said where it happened ----------------------------------------------

    #[test]
    fn copying_from_the_list_says_so_on_the_list() {
        let mut app = app_with_bank_password(MenuItem::List);

        press(&mut app, KeyCode::Char('c'));

        assert!(shows(&app, "clipboard"), "the status is drawn in the list screen");
    }

    #[test]
    fn opening_passwords_on_an_empty_vault_shows_an_empty_list_ready_to_create() {
        let mut app = fresh_app();
        choose(&mut app, MenuItem::List);

        assert_eq!(app.mode, Mode::List);
        assert!(shows(&app, "Press 'a' to create one"));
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
        choose(&mut app, MenuItem::List);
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
        choose(&mut app, MenuItem::List);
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
        assert!(app.status_message.contains("F7"), "{}", app.status_message);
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

    fn typing_a_master_password(app: &mut App, new: &str, again: &str) {
        choose(app, MenuItem::MasterPassword);
        assert_eq!(app.mode, Mode::MasterPassword);
        type_text(app, new);
        press(app, KeyCode::Tab);
        type_text(app, again);
        press(app, KeyCode::Enter);
    }

    #[test]
    fn a_master_password_is_set_from_the_menu() {
        let mut app = app_with_bank_password(MenuItem::Create);
        press(&mut app, KeyCode::Esc);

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

    fn changing_the_master_password(app: &mut App, current: &str, new: &str) {
        choose(app, MenuItem::MasterPassword);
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
        choose(&mut app, MenuItem::MasterPassword);

        press(&mut app, KeyCode::F(8));

        assert!(app.pending.is_none(), "it went on to ask for a confirmation");
        assert!(app.status_message.starts_with('✗'), "{}", app.status_message);
        press(&mut app, KeyCode::Char('y'));
        assert!(lock::is_protected().unwrap());
    }

    #[test]
    fn the_master_password_screen_asks_for_the_current_one_only_when_there_is_one() {
        let mut app = unlocked_app();
        choose(&mut app, MenuItem::MasterPassword);
        assert!(shows(&app, "Current master password"));

        let mut app = fresh_app();
        choose(&mut app, MenuItem::MasterPassword);
        assert!(!shows(&app, "Current master password"));
    }

    #[test]
    fn the_settings_of_a_protected_vault_are_read_once_it_is_unlocked() {
        crate::app::teststore::memory::fresh();
        lock::protect(MASTER).unwrap();
        Setting::Length.set("40").unwrap();
        Setting::AutoLock.set("120").unwrap();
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
        choose(&mut app, MenuItem::MasterPassword);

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
        choose(&mut app, MenuItem::Create);
        type_text(&mut app, "gmail");

        press(&mut app, KeyCode::Enter);

        assert!(app.status_message.contains("already exists"), "status: {}", app.status_message);
    }

    // --- New tests for all 15 TUI improvements -----------------------------------------------

    #[test]
    fn input_field_supports_advanced_editing_and_bracketed_paste() {
        let mut field = InputField::new();
        field.paste("hello\nworld\x1b[2J!", false);
        assert_eq!(field.value, "hello world[2J!");

        field.edit(KeyEvent::new(KeyCode::Home, KeyModifiers::NONE));
        field.edit(KeyEvent::new(KeyCode::Delete, KeyModifiers::NONE));
        assert_eq!(field.value, "ello world[2J!");

        field.edit(KeyEvent::new(KeyCode::End, KeyModifiers::NONE));
        field.edit(KeyEvent::new(KeyCode::Char('w'), KeyModifiers::CONTROL));
        assert_eq!(field.value, "ello ");

        field.edit(KeyEvent::new(KeyCode::Char('a'), KeyModifiers::CONTROL));
        field.edit(KeyEvent::new(KeyCode::Right, KeyModifiers::CONTROL));
        assert_eq!(field.cursor_position, 5);
        field.edit(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        assert_eq!(field.value, "");

        let mut notes = InputField::new();
        notes.paste("line 1\r\nline 2", true);
        assert_eq!(notes.value, "line 1\nline 2");
        assert_eq!(notes.cursor_line_and_col(), (1, 6));
        assert!(notes.move_line_up());
        assert_eq!(notes.cursor_line_and_col(), (0, 6));
        assert!(!notes.move_line_up());
    }

    #[test]
    fn unified_create_saves_optional_details_and_custom_length_in_one_step() {
        let mut app = fresh_app();
        choose(&mut app, MenuItem::Create);
        type_text(&mut app, "gitlab");
        press(&mut app, KeyCode::Tab);
        type_text(&mut app, "20");
        press(&mut app, KeyCode::Tab);
        type_text(&mut app, "dev@example.com");
        press(&mut app, KeyCode::Tab);
        type_text(&mut app, "https://gitlab.com");
        press(&mut app, KeyCode::Tab);
        type_text(&mut app, "work, git");

        press(&mut app, KeyCode::Enter);

        let pw = get_from_keyring("gitlab").unwrap();
        assert_eq!(pw.len(), 20);
        let rec = record_for("gitlab").unwrap();
        assert_eq!(rec.details.username, "dev@example.com");
        assert_eq!(rec.details.url, "https://gitlab.com");
        assert_eq!(rec.details.tags, ["work", "git"]);
    }

    #[test]
    fn scratchpad_generator_does_not_save_and_wipes_on_auto_lock() {
        let mut app = fresh_app();
        choose(&mut app, MenuItem::Generator);
        assert_eq!(app.mode, Mode::Generator);
        let initial = app.scratch_password.as_ref().unwrap().as_str().to_string();
        assert!(!shows(&app, &initial), "scratchpad starts masked");

        press(&mut app, KeyCode::Char('s'));
        assert!(shows(&app, &initial));
        press(&mut app, KeyCode::F(5)); // switch to memorizable Diceware
        assert!(app.scratch_passphrase);
        let phrase = app.scratch_password.as_ref().unwrap().as_str().to_string();
        assert_ne!(phrase, initial);
        press(&mut app, KeyCode::Char('c'));
        assert_eq!(crate::app::clipboard::last_copied().as_deref(), Some(phrase.as_str()));
        assert!(records().unwrap().is_empty(), "generator never writes to vault");

        idle_for(&mut app, 300);
        assert!(app.scratch_password.is_none());
    }

    #[test]
    fn list_filters_sorts_fuzzy_search_and_split_pane_work_without_reading_passwords() {
        let mut app = fresh_app();
        crate::app::keyring::save_password("alpha", "pw-alpha", Kind::Auto).unwrap();
        let details = crate::app::details::Details {
            username: "zeta-user".into(),
            notes: "Split pane note".into(),
            ..Default::default()
        };
        crate::app::keyring::create_password_with_details("gmail", "pw-gmail", Kind::Custom, details).unwrap();
        crate::app::totp::set("gmail", "GEZDGNBVGY3TQOJQ").unwrap();

        choose(&mut app, MenuItem::List);
        // Split-pane shows metadata of selected entry ("alpha"), then "gmail" after Down.
        press(&mut app, KeyCode::Down);
        assert!(shows(&app, "zeta-user") && shows(&app, "Split pane note"));
        assert!(!shows(&app, "pw-gmail"));

        // Copy username directly from list.
        press(&mut app, KeyCode::Char('u'));
        assert_eq!(crate::app::clipboard::last_copied().as_deref(), Some("zeta-user"));

        // Filter to 2FA only.
        press(&mut app, KeyCode::Char('f')); // Due
        assert!(listed_names(&app).is_empty());
        press(&mut app, KeyCode::Char('f')); // 2FA
        assert_eq!(listed_names(&app), ["gmail"]);
        press(&mut app, KeyCode::Esc); // reset filter back to All
        assert_eq!(listed_names(&app).len(), 2);

        // Fuzzy search on mistyped query ("gmial" -> "gmail").
        #[cfg(feature = "console")]
        {
            press(&mut app, KeyCode::Char('/'));
            type_text(&mut app, "gmial");
            assert_eq!(listed_names(&app), ["gmail"]);
            assert!(app.search_is_fuzzy);
        }
    }

    #[test]
    fn guided_login_steps_through_username_password_and_totp_without_holding_password() {
        let mut app = app_viewing_gmail();
        crate::app::totp::set("gmail", "GEZDGNBVGY3TQOJQ").unwrap();
        press(&mut app, KeyCode::Char('l'));

        assert_eq!(app.mode, Mode::GuidedLogin);
        assert_eq!(crate::app::clipboard::last_copied().as_deref(), Some("me@example.com"));
        assert!(!format!("{:?}", app.guided_login.as_ref().map(|g| &g.app_name)).contains("s3cret"));

        press(&mut app, KeyCode::Enter);
        assert_eq!(crate::app::clipboard::last_copied().as_deref(), Some("s3cret-password"));

        press(&mut app, KeyCode::Enter);
        let code = crate::app::clipboard::last_copied().unwrap();
        assert_eq!(code.len(), 6);
        assert!(shows(&app, &code));

        press(&mut app, KeyCode::Enter);
        assert_eq!(app.mode, Mode::View);
    }

    #[cfg(feature = "console")]
    #[test]
    fn qr_modal_renders_password_and_wifi_and_wipes_on_close_or_idle() {
        let mut app = app_viewing_gmail();
        change_details(
            "gmail",
            crate::app::details::DetailsChange { tags: Some(vec!["wifi".into()]), ..Default::default() },
        )
        .unwrap();
        app.view_again("gmail");

        press(&mut app, KeyCode::Char('q'));
        assert_eq!(app.mode, Mode::Qr);
        assert!(app.qr_title.contains("Wi-Fi"));
        assert!(shows(&app, "█"));
        assert!(!shows(&app, "s3cret-password"));

        // Tiny terminal shows warning instead of clipped QR.
        let tiny_text: String = screen_of(&app, 18, 10)
            .into_iter()
            .map(|r| r.trim_matches(['│', ' ']).to_string())
            .collect::<Vec<_>>()
            .join(" ");
        assert!(tiny_text.contains("Terminal too small"), "{tiny_text}");

        idle_for(&mut app, 300);
        assert!(app.qr_drawing.is_none());
    }

    #[cfg(feature = "console")]
    #[test]
    fn ssh_key_can_be_generated_copied_and_removed_from_view() {
        let mut app = app_viewing_gmail();
        press(&mut app, KeyCode::Char('S'));
        assert_eq!(app.mode, Mode::SshKey);
        type_text(&mut app, "me@work");
        press(&mut app, KeyCode::Enter);

        assert!(app.status_message.starts_with('✓'));
        let pub_line = crate::app::ssh::public("gmail").unwrap();
        assert!(pub_line.starts_with("ssh-ed25519 ") && pub_line.ends_with(" me@work"));
        assert_eq!(crate::app::clipboard::last_copied().as_deref(), Some(pub_line.as_str()));

        press(&mut app, KeyCode::Char('x'));
        press(&mut app, KeyCode::Char('y'));
        assert!(!crate::app::ssh::has_one("gmail").unwrap());
    }

    #[test]
    fn entry_can_be_moved_and_copied_between_vaults_and_vault_can_be_deleted() {
        let mut app = unlocked_app();
        crate::app::vaults::create("work").unwrap();
        choose(&mut app, MenuItem::List);
        press(&mut app, KeyCode::Enter); // view "bank" (in protected default vault)

        press(&mut app, KeyCode::Char('m'));
        assert_eq!(app.mode, Mode::MoveEntry);
        press(&mut app, KeyCode::Enter); // Moving to unprotected "work" asks confirmation!
        assert!(matches!(app.pending, Some(Pending::MoveToUnprotectedVault { .. })));
        press(&mut app, KeyCode::Char('y'));

        assert!(app.status_message.starts_with('✓'), "{}", app.status_message);
        assert!(get_from_keyring("bank").is_err(), "moved out of default");

        // Switch to "work", verify entry arrived, then delete "work" vault.
        press(&mut app, KeyCode::Esc); // Menu
        choose(&mut app, MenuItem::Vaults);
        press(&mut app, KeyCode::Down); // "work"
        press(&mut app, KeyCode::Enter); // open "work"
        assert_eq!(get_from_keyring("bank").unwrap(), "Sup3rS3cretBank");

        choose(&mut app, MenuItem::Vaults);
        press(&mut app, KeyCode::Char('x'));
        assert!(matches!(app.pending, Some(Pending::DestroyVault { .. })));
        press(&mut app, KeyCode::Char('y'));

        assert_eq!(crate::app::vaults::current(), None);
        assert!(crate::app::vaults::names().unwrap().is_empty());
    }

    #[test]
    fn recovery_code_can_be_created_shown_and_used_to_recover_locked_vault() {
        let mut app = unlocked_app();
        choose(&mut app, MenuItem::MasterPassword);
        type_text(&mut app, MASTER);
        press(&mut app, KeyCode::F(5));

        assert_eq!(app.mode, Mode::RecoveryCodeShown);
        let code = app.recovery_shown.as_ref().unwrap().as_str().to_string();
        assert!(shows(&app, &code));
        press(&mut app, KeyCode::Enter);
        assert!(app.recovery_shown.is_none());

        // Lock, then recover with the code via F7.
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Char('l'));
        assert_eq!(app.mode, Mode::Unlock);
        press(&mut app, KeyCode::F(7));
        assert_eq!(app.mode, Mode::Recover);

        type_text(&mut app, &code);
        press(&mut app, KeyCode::Tab);
        type_text(&mut app, "brand new master pw");
        press(&mut app, KeyCode::Tab);
        type_text(&mut app, "brand new master pw");
        press(&mut app, KeyCode::Enter);

        assert_eq!(app.mode, Mode::Menu, "{}", app.status_message);
        assert_eq!(get_from_keyring("bank").unwrap(), "Sup3rS3cretBank");
    }

    #[test]
    fn doctor_diagnoses_repairs_missing_and_adopts_unlisted_credentials() {
        let mut app = fresh_app();
        save_to_keyring("healthy", "pw1").unwrap();
        save_to_keyring("ghost", "pw2").unwrap();
        crate::app::store::entry(crate::app::SECRET_SERVICE, "ghost").unwrap().delete_credential().unwrap();
        crate::app::store::entry(crate::app::SECRET_SERVICE, "orphan").unwrap().set_password("pw3").unwrap();

        choose(&mut app, MenuItem::MasterPassword);
        press(&mut app, KeyCode::F(7));
        assert_eq!(app.mode, Mode::Doctor);
        assert!(shows(&app, "missing password"));

        press(&mut app, KeyCode::Char('r'));
        press(&mut app, KeyCode::Char('y'));
        assert!(record_for("ghost").is_err());

        press(&mut app, KeyCode::Char('a'));
        type_text(&mut app, "orphan");
        press(&mut app, KeyCode::Enter);
        assert_eq!(get_from_keyring("orphan").unwrap(), "pw3");
    }

    #[test]
    fn import_dry_run_and_conflict_modes_work_and_ctrl_l_clears_clipboard() {
        let file = TempPath::new("ui-import-conflict.csv");
        std::fs::write(file.as_str(), "application,password\r\nbank,from-file\r\ngmail,new-pw\r\n").unwrap();
        let mut app = app_with_bank_password(MenuItem::List);
        press(&mut app, KeyCode::Char('c'));
        assert_eq!(crate::app::clipboard::last_copied().as_deref(), Some("Sup3rS3cretBank"));

        press_mod(&mut app, KeyCode::Char('l'), KeyModifiers::CONTROL);
        assert_eq!(crate::app::clipboard::last_copied(), None);
        assert!(app.status_message.contains("Clipboard cleared"));

        press(&mut app, KeyCode::Esc);
        choose(&mut app, MenuItem::Import);
        type_text(&mut app, file.as_str());
        press(&mut app, KeyCode::F(5)); // Dry-run
        assert!(shows(&app, "New entries (1): gmail") && shows(&app, "Already in vault (1): bank"));
        assert!(get_from_keyring("gmail").is_err());

        press(&mut app, KeyCode::F(6)); // OnConflict::Skip
        press(&mut app, KeyCode::Enter);
        assert_eq!(get_from_keyring("bank").unwrap(), "Sup3rS3cretBank");
        assert_eq!(get_from_keyring("gmail").unwrap(), "new-pw");
    }

    #[test]
    fn help_overlay_opens_with_question_mark_and_closes_with_esc() {
        let mut app = fresh_app();
        press(&mut app, KeyCode::Char('?'));
        assert!(app.show_help);
        assert!(shows(&app, "Keyboard Shortcuts"));

        press(&mut app, KeyCode::Esc);
        assert!(!app.show_help);
    }

    #[cfg(feature = "console")]
    #[test]
    fn sync_can_read_passphrase_from_a_vault_entry() {
        let file = TempPath::new("ui-sync-entry-pw");
        let mut app = fresh_app();
        create_password("sync-key", "a-long-sync-passphrase", Kind::Custom).unwrap();
        create_password("gmail", "mail-secret", Kind::Custom).unwrap();

        choose(&mut app, MenuItem::Sync);
        type_text(&mut app, file.as_str());
        press(&mut app, KeyCode::Tab);
        press(&mut app, KeyCode::F(6)); // use vault entry
        type_text(&mut app, "sync-key");
        press(&mut app, KeyCode::Enter);

        assert!(app.status_message.starts_with('✓'), "{}", app.status_message);
        assert!(std::path::Path::new(file.as_str()).exists());
    }

    #[cfg(feature = "console")]
    #[test]
    fn audit_adjusts_old_days_and_regenerates_weak_password_directly() {
        let mut app = fresh_app();
        create_password("weak-site", "password1", Kind::Custom).unwrap();
        choose(&mut app, MenuItem::Audit);
        assert_eq!(app.audit_old_days, 365);

        press(&mut app, KeyCode::Char('['));
        assert_eq!(app.audit_old_days, 180);

        press(&mut app, KeyCode::Char('g'));
        press(&mut app, KeyCode::Char('y'));
        assert_ne!(get_from_keyring("weak-site").unwrap(), "password1");
    }

    #[test]
    fn settings_screen_edits_toggles_resets_and_runs_manual_backup() {
        let mut app = fresh_app();
        let backup_dir = TempPath::new("ui-backup-dir");
        std::fs::create_dir_all(backup_dir.as_str()).unwrap();
        create_password("backup-key", "correct horse battery backup", Kind::Custom).unwrap();

        // Quick-toggle NoAmbiguous via Space and reset via 'r'.
        select_setting(&mut app, Setting::NoAmbiguous);
        press(&mut app, KeyCode::Char(' '));
        assert_eq!(Setting::NoAmbiguous.value(), "on");
        press(&mut app, KeyCode::Char('r'));
        assert_eq!(Setting::NoAmbiguous.value(), "off");

        #[cfg(feature = "console")]
        {
            select_setting(&mut app, Setting::BackupFolder);
            press(&mut app, KeyCode::Enter);
            press_mod(&mut app, KeyCode::Char('u'), KeyModifiers::CONTROL);
            type_text(&mut app, backup_dir.as_str());
            press(&mut app, KeyCode::Enter);

            select_setting(&mut app, Setting::BackupPassphrase);
            press(&mut app, KeyCode::Enter);
            press_mod(&mut app, KeyCode::Char('u'), KeyModifiers::CONTROL);
            type_text(&mut app, "backup-key");
            press(&mut app, KeyCode::Enter);

            press(&mut app, KeyCode::Char('b'));
            assert!(app.status_message.starts_with('✓'), "{}", app.status_message);
            let files: Vec<_> = std::fs::read_dir(backup_dir.as_str()).unwrap().collect();
            assert_eq!(files.len(), 1);
            let _ = std::fs::remove_dir_all(backup_dir.as_str());
        }
    }

    #[test]
    fn handle_paste_strength_meter_and_header_timers_work_safely() {
        let mut app = app_viewing_gmail();
        press(&mut app, KeyCode::Char('e')); // Mode::Details
        for _ in 0..3 {
            press(&mut app, KeyCode::Tab);
        }
        assert_eq!(app.active_input, NOTES_FIELD);
        app.handle_paste("\nline A\nline B");
        assert!(app.detail_inputs[NOTES_FIELD].value.contains("line A\nline B"));

        // Live header countdown when clipboard was recently copied and auto-lock <= 15s left.
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Char('c'));
        app.auto_lock = Some(Duration::from_secs(300));
        app.last_activity = Instant::now() - Duration::from_secs(290);
        let header_row = screen(&app)[1].clone();
        assert!(header_row.contains("Ctrl+L: clear") && header_row.contains("Lock in"), "{header_row}");

        // Strength meter evaluates weak vs strong passwords without leaking the input.
        let weak = strength::evaluate("password1", &["gmail"]).unwrap();
        let strong = strength::evaluate("x9$Tq-vL2#mWz8!Rk4@p", &["gmail"]).unwrap();
        assert!(weak.score < strong.score);
        assert!(!weak.summary.contains("password1"));
        assert!(!strong.summary.contains("x9$Tq"));
    }

    #[test]
    fn list_sorting_and_live_temporary_badges_work() {
        let mut app = fresh_app();
        save_to_keyring("zeta", "pw-z").unwrap();
        save_temporary("temp-vpn", "pw-t", crate::app::keyring::now() + 90).unwrap();
        choose(&mut app, MenuItem::List);

        assert!(shows(&app, "[temp:"));
        assert_eq!(listed_names(&app), ["temp-vpn", "zeta"]);

        // Cycle sort order (`s`).
        press(&mut app, KeyCode::Char('s'));
        assert_eq!(app.list_sort, ListSort::RecentlyChanged);
        press(&mut app, KeyCode::Char('s'));
        assert_eq!(app.list_sort, ListSort::OldestChanged);
        press(&mut app, KeyCode::Char('s'));
        assert_eq!(app.list_sort, ListSort::NameAsc);
    }
}
