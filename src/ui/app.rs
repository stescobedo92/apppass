use crate::app::keyring::{delete_from_keyring, get_from_keyring, save_to_keyring, set_password_type, has_auto_passwords, has_custom_passwords, get_password_type};
use crossterm::event::{KeyCode, KeyEvent};
use std::io;
use std::time::{Duration, Instant};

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
}

/// Input field for forms
#[derive(Debug, Clone)]
pub struct InputField {
    pub value: String,
    pub cursor_position: usize,
}

impl InputField {
    pub fn new() -> Self {
        Self {
            value: String::new(),
            cursor_position: 0,
        }
    }

    pub fn insert_char(&mut self, c: char) {
        self.value.insert(self.cursor_position, c);
        self.cursor_position += 1;
    }

    pub fn delete_char(&mut self) {
        if self.cursor_position > 0 {
            self.value.remove(self.cursor_position - 1);
            self.cursor_position -= 1;
        }
    }

    pub fn clear(&mut self) {
        self.value.clear();
        self.cursor_position = 0;
    }

    pub fn move_cursor_left(&mut self) {
        if self.cursor_position > 0 {
            self.cursor_position -= 1;
        }
    }

    pub fn move_cursor_right(&mut self) {
        if self.cursor_position < self.value.len() {
            self.cursor_position += 1;
        }
    }
}

/// Password entry
#[derive(Debug, Clone)]
pub struct PasswordEntry {
    pub app_name: String,
    pub password: String,
    #[allow(dead_code)]
    pub password_type: String, // "auto" or "custom"
}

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
    /// List of passwords
    pub password_list: Vec<PasswordEntry>,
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
}

impl App {
    /// Creates a new App instance
    pub fn new() -> Self {
        // Load default password length from keyring (persistent setting)
        let default_password_length = crate::app::limits::configured_length();

        Self {
            mode: Mode::Menu,
            should_quit: false,
            selected_menu: 0,
            app_name_input: InputField::new(),
            password_input: InputField::new(),
            length_input: InputField::new(),
            password_list: Vec::new(),
            selected_list_item: 0,
            default_password_length,
            status_message: String::new(),
            active_input: 0,
            is_editing: false,
            next_sweep: Instant::now(),
        }
    }

    /// Called on every pass of the event loop. Temporary passwords expire while the TUI is
    /// open, so they are removed here instead of only at start-up.
    pub fn tick(&mut self) {
        if Instant::now() < self.next_sweep {
            return;
        }
        self.next_sweep = Instant::now() + SWEEP_INTERVAL;

        let removed = crate::app::keyring::purge_expired();
        if removed > 0 && matches!(self.mode, Mode::List | Mode::Delete) {
            self.load_passwords();
        }
    }

    /// Save password length setting to keyring
    fn save_password_length_setting(length: usize) -> crate::app::error::AppResult<()> {
        save_to_keyring(crate::app::PASSWORD_LENGTH_KEY, &length.to_string())
    }

    /// Delete password length setting from keyring (resets to default)
    /// Note: Currently unused - user can change value instead of deleting.
    /// Kept for potential future use (e.g., explicit "Reset to Default" option).
    #[allow(dead_code)]
    fn delete_password_length_setting() -> crate::app::error::AppResult<()> {
        delete_from_keyring(crate::app::PASSWORD_LENGTH_KEY)
    }

    /// Handles keyboard input
    pub fn handle_key(&mut self, key: KeyEvent) -> io::Result<()> {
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
        }
    }

    /// Handles keys in menu mode
    fn handle_menu_key(&mut self, key: KeyEvent) -> io::Result<()> {
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => {
                self.should_quit = true;
            }
            KeyCode::Up => {
                if self.selected_menu > 0 {
                    self.selected_menu -= 1;
                }
            }
            KeyCode::Down => {
                if self.selected_menu < 12 {  // Updated for 13 menu items (0-12)
                    self.selected_menu += 1;
                }
            }
            KeyCode::Enter => {
                self.status_message.clear();
                let has_passwords = self.has_passwords();
                let has_auto = has_auto_passwords();
                let has_custom = has_custom_passwords();
                
                match self.selected_menu {
                    0 => {
                        // Create New Password (auto-generated)
                        self.mode = Mode::Create;
                        self.app_name_input.clear();
                        self.length_input.clear();
                        self.active_input = 0;
                    }
                    1 => {
                        // Create Custom Password
                        self.mode = Mode::CreateCustom;
                        self.app_name_input.clear();
                        self.password_input.clear();
                        self.active_input = 0;
                    }
                    2 => {
                        // List All Passwords
                        if !has_passwords {
                            self.status_message = "✗ No passwords to list".to_string();
                            return Ok(());
                        }
                        self.mode = Mode::List;
                        self.load_passwords();
                    }
                    3 => {
                        // Update Auto-generated Password
                        if !has_auto {
                            self.status_message = "✗ No auto-generated passwords to update".to_string();
                            return Ok(());
                        }
                        self.mode = Mode::UpdateAuto;
                        self.app_name_input.clear();
                        self.is_editing = false;
                        self.load_passwords_by_type("auto");  // Load only auto passwords
                        self.selected_list_item = 0;
                    }
                    4 => {
                        // Update Custom Password
                        if !has_custom {
                            self.status_message = "✗ No custom passwords to update".to_string();
                            return Ok(());
                        }
                        self.mode = Mode::UpdateCustom;
                        self.app_name_input.clear();
                        self.password_input.clear();
                        self.is_editing = false;
                        self.load_passwords_by_type("custom");  // Load only custom passwords
                        self.selected_list_item = 0;
                        self.active_input = 0;
                    }
                    5 => {
                        // Delete Password
                        if !has_passwords {
                            self.status_message = "✗ No passwords to delete".to_string();
                            return Ok(());
                        }
                        self.mode = Mode::Delete;
                        self.app_name_input.clear();
                        self.load_passwords();  // Load passwords for selection
                        self.selected_list_item = 0;
                    }
                    6 => {
                        // Generate OTP: creates a new entry, so it never needs existing ones
                        self.mode = Mode::GenerateOTP;
                        self.app_name_input.clear();
                        self.length_input.clear();  // Use for TTL
                        self.active_input = 0;
                    }
                    7 => {
                        // Generate Memorizable Password: creates a new entry too
                        self.mode = Mode::Memorizable;
                        self.app_name_input.clear();
                    }
                    8 => {
                        // Export Passwords
                        if !has_passwords {
                            self.status_message = "✗ No passwords to export".to_string();
                            return Ok(());
                        }
                        self.mode = Mode::Export;
                        self.app_name_input.clear();  // Use for file path
                    }
                    9 => {
                        // Import Passwords
                        self.mode = Mode::Import;
                        self.app_name_input.clear();  // Use for file path
                    }
                    10 => {
                        // Settings (Password Length)
                        self.mode = Mode::Settings;
                        self.length_input.clear();
                        self.length_input.value = self.default_password_length.to_string();
                        self.length_input.cursor_position = self.length_input.value.len();
                    }
                    11 => {
                        // Set Auto-Lock
                        self.status_message = "Auto-lock not implemented in UI yet".to_string();
                    }
                    12 => {
                        // Exit
                        self.should_quit = true;
                    }
                    _ => {}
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
                    match crate::app::password::generate_save_safety_password(
                        &self.app_name_input.value,
                        Some(self.default_password_length),
                    ) {
                        Ok(_) => {
                            self.status_message = format!(
                                "✓ Password auto-generated ({} chars) for '{}'",
                                self.default_password_length,
                                self.app_name_input.value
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

    /// Handles keys in create custom mode (user-specified password)
    fn handle_create_custom_key(&mut self, key: KeyEvent) -> io::Result<()> {
        match key.code {
            KeyCode::Esc => {
                self.mode = Mode::Menu;
            }
            KeyCode::Tab => {
                self.active_input = (self.active_input + 1) % 2;
            }
            KeyCode::Enter => {
                if !self.app_name_input.value.is_empty() && !self.password_input.value.is_empty() {
                    match save_to_keyring(
                        &self.app_name_input.value,
                        &self.password_input.value,
                    ) {
                        Ok(_) => {
                            // Mark as custom password
                            if let Err(e) = set_password_type(&self.app_name_input.value, "custom") {
                                self.status_message = format!("✗ Error setting type: {}", e);
                            } else {
                                self.status_message = format!(
                                    "✓ Custom password saved for '{}'",
                                    self.app_name_input.value
                                );
                                self.app_name_input.clear();
                                self.password_input.clear();
                                self.active_input = 0;
                            }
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

    /// Loads all passwords from keyring
    fn load_passwords(&mut self) {
        self.password_list.clear();
        self.selected_list_item = 0;

        if let Ok(entry) = crate::app::store::entry(crate::app::APP_SERVICE, crate::app::APP_INDEX) {
            if let Ok(data) = entry.get_password() {
                let app_names: Vec<&str> = data.split(',').filter(|s| !s.is_empty()).collect();
                for app_name in app_names {
                    // Skip password_length, _type metadata, and internal index - they're settings/metadata, not real passwords
                    if app_name == crate::app::PASSWORD_LENGTH_KEY 
                        || app_name.ends_with(crate::app::PASSWORD_TYPE_SUFFIX)
                        || app_name == crate::app::APP_INDEX {
                        continue;
                    }
                    if let Ok(password) = get_from_keyring(app_name) {
                        let pw_type = get_password_type(app_name).unwrap_or_else(|| "auto".to_string());
                        self.password_list.push(PasswordEntry {
                            app_name: app_name.to_string(),
                            password,
                            password_type: pw_type,
                        });
                    }
                }
            } else {
                self.status_message = "No passwords found in keyring".to_string();
            }
        } else {
            self.status_message = "Failed to access keyring".to_string();
        }
    }

    /// Loads passwords filtered by type ("auto" or "custom")
    fn load_passwords_by_type(&mut self, filter_type: &str) {
        self.password_list.clear();
        self.selected_list_item = 0;

        if let Ok(entry) = crate::app::store::entry(crate::app::APP_SERVICE, crate::app::APP_INDEX) {
            if let Ok(data) = entry.get_password() {
                let app_names: Vec<&str> = data.split(',').filter(|s| !s.is_empty()).collect();
                for app_name in app_names {
                    // Skip password_length, _type metadata, and internal index
                    if app_name == crate::app::PASSWORD_LENGTH_KEY 
                        || app_name.ends_with(crate::app::PASSWORD_TYPE_SUFFIX)
                        || app_name == crate::app::APP_INDEX {
                        continue;
                    }
                    if let Ok(password) = get_from_keyring(app_name) {
                        let pw_type = get_password_type(app_name).unwrap_or_else(|| "auto".to_string());
                        // Filter by type
                        if pw_type == filter_type {
                            self.password_list.push(PasswordEntry {
                                app_name: app_name.to_string(),
                                password,
                                password_type: pw_type,
                            });
                        }
                    }
                }
            } else {
                self.status_message = format!("No {} passwords found", filter_type);
            }
        } else {
            self.status_message = "Failed to access keyring".to_string();
        }
    }

    /// Check if there are any real passwords (excluding password_length setting, _type metadata, and internal index)
    pub fn has_passwords(&self) -> bool {
        if let Ok(entry) = crate::app::store::entry(crate::app::APP_SERVICE, crate::app::APP_INDEX) {
            if let Ok(data) = entry.get_password() {
                let app_names: Vec<&str> = data.split(',')
                    .filter(|s| !s.is_empty() 
                        && *s != crate::app::PASSWORD_LENGTH_KEY
                        && !s.ends_with(crate::app::PASSWORD_TYPE_SUFFIX)
                        && *s != crate::app::APP_INDEX)
                    .collect();
                return !app_names.is_empty();
            }
        }
        false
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
                if !self.password_list.is_empty()
                    && self.selected_list_item < self.password_list.len() - 1
                {
                    self.selected_list_item += 1;
                }
            }
            KeyCode::Enter => {
                if !self.password_list.is_empty()
                    && self.selected_list_item < self.password_list.len()
                {
                    self.mode = Mode::View;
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

    /// Handles keys in view mode
    fn handle_view_key(&mut self, key: KeyEvent) -> io::Result<()> {
        match key.code {
            KeyCode::Esc | KeyCode::Enter => {
                self.mode = Mode::List;
            }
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
                        self.app_name_input.value = old_app_name.clone();
                        self.app_name_input.cursor_position = self.app_name_input.value.len();
                        self.status_message = "Edit app name and press Enter to save (or Esc to cancel)".to_string();
                    } else {
                        // Second Enter: save with new app name
                        let new_app_name = self.app_name_input.value.clone();
                        
                        if new_app_name.is_empty() {
                            self.status_message = "✗ App name cannot be empty".to_string();
                            return Ok(());
                        }
                        
                        // Generate new password with current default length
                        let new_password = crate::app::password::random_alphanumeric(self.default_password_length);
                        
                        // If name changed, delete old entry
                        if new_app_name != old_app_name {
                            let _ = delete_from_keyring(&old_app_name);
                        }
                        
                        // Save with new name and new password
                        match save_to_keyring(&new_app_name, &new_password) {
                            Ok(_) => {
                                // Mark as auto-generated
                                let _ = set_password_type(&new_app_name, "auto");
                                self.status_message = format!(
                                    "✓ Password updated for '{}' (regenerated with {} chars)",
                                    new_app_name,
                                    self.default_password_length
                                );
                                self.is_editing = false;
                                self.app_name_input.clear();
                                self.load_passwords_by_type("auto");  // Reload only auto passwords
                                self.selected_list_item = 0;
                            }
                            Err(e) => {
                                self.status_message = format!("✗ Error: {}", e);
                            }
                        }
                    }
                }
            }
            KeyCode::Char('r') => {
                if !self.is_editing {
                    self.load_passwords_by_type("auto");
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
            KeyCode::Right => {
                if self.is_editing {
                    self.app_name_input.move_cursor_right();
                }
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
                    self.app_name_input.clear();
                    self.password_input.clear();
                    self.active_input = 0;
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
            KeyCode::Tab => {
                if self.is_editing {
                    self.active_input = (self.active_input + 1) % 2;
                }
            }
            KeyCode::Enter => {
                if !self.is_editing {
                    // First Enter: Load selected password for editing
                    if !self.password_list.is_empty() && self.selected_list_item < self.password_list.len() {
                        let entry = &self.password_list[self.selected_list_item];
                        self.is_editing = true;
                        self.app_name_input.value = entry.app_name.clone();
                        self.app_name_input.cursor_position = self.app_name_input.value.len();
                        self.password_input.value = entry.password.clone();
                        self.password_input.cursor_position = self.password_input.value.len();
                        self.active_input = 0;
                        self.status_message = "Edit app name/password, press Enter to save (Tab to switch fields, Esc to cancel)".to_string();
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
                    let new_password = self.password_input.value.clone();
                    
                    // If name changed, delete old entry
                    if new_app_name != old_app_name {
                        let _ = delete_from_keyring(&old_app_name);
                    }
                    
                    // Save with new values
                    match save_to_keyring(&new_app_name, &new_password) {
                        Ok(_) => {
                            // Mark as custom password
                            let _ = set_password_type(&new_app_name, "custom");
                            self.status_message = format!("✓ Custom password updated for '{}'", new_app_name);
                            self.is_editing = false;
                            self.app_name_input.clear();
                            self.password_input.clear();
                            self.active_input = 0;
                            self.load_passwords_by_type("custom");  // Reload only custom passwords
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
                    self.load_passwords_by_type("custom");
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
            KeyCode::Right => {
                if self.is_editing {
                    if self.active_input == 0 {
                        self.app_name_input.move_cursor_right();
                    } else {
                        self.password_input.move_cursor_right();
                    }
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
                    match delete_from_keyring(&app_name) {
                        Ok(_) => {
                            self.status_message = format!("✓ Password deleted for '{}'", app_name);
                            self.load_passwords();  // Reload the list
                            if self.selected_list_item >= self.password_list.len() && self.selected_list_item > 0 {
                                self.selected_list_item -= 1;
                            }
                        }
                        Err(e) => {
                            self.status_message = format!("✗ Error: {}", e);
                        }
                    }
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
                    match crate::app::otp::generate_otp(&self.app_name_input.value, ttl, self.default_password_length) {
                        Ok(otp) => {
                            self.status_message = format!(
                                "✓ Temporary password saved for '{}' (expires in {} seconds): {}",
                                self.app_name_input.value, ttl, otp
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
                        Ok(bits) => {
                            self.status_message = format!(
                                "✓ Memorizable password generated for '{}' ({} words, about {:.0} bits)",
                                self.app_name_input.value,
                                crate::app::passphrase::DEFAULT_WORDS,
                                bits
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
        match key.code {
            KeyCode::Esc => {
                self.mode = Mode::Menu;
            }
            KeyCode::Enter => {
                if !self.app_name_input.value.is_empty() {
                    match crate::app::password::export_passwords(&self.app_name_input.value) {
                        Ok(_) => {
                            self.status_message = format!(
                                "✓ Passwords exported to '{}'",
                                self.app_name_input.value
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

    /// Handles keys for import passwords
    fn handle_import_key(&mut self, key: KeyEvent) -> io::Result<()> {
        match key.code {
            KeyCode::Esc => {
                self.mode = Mode::Menu;
            }
            KeyCode::Enter => {
                if !self.app_name_input.value.is_empty() {
                    match crate::app::password::import_passwords(&self.app_name_input.value) {
                        Ok(_) => {
                            self.status_message = format!(
                                "✓ Passwords imported from '{}'",
                                self.app_name_input.value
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
                            self.status_message = format!("✓ Default password length set to {} characters (saved)", length);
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
    use crossterm::event::KeyModifiers;

    fn fresh_app() -> App {
        crate::app::teststore::memory::fresh();
        App::new()
    }

    fn press(app: &mut App, code: KeyCode) {
        app.handle_key(KeyEvent::new(code, KeyModifiers::NONE)).unwrap();
    }

    fn type_text(app: &mut App, text: &str) {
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
        crate::app::otp::generate_otp("vpn", 60, 10).unwrap();
        crate::app::keyring::set_expiry("vpn", 1).unwrap();

        app.tick();

        let raw = crate::app::store::entry(crate::app::APP_SERVICE, "vpn").unwrap().get_password();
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
