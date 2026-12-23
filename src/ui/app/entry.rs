//! What can be done with the entry being viewed, besides seeing it: its other secrets, the seed
//! of its one-time codes, its name and its page.

use super::{strength, vaults, App, Mode, Pending};
use crate::app::display::printable;
use crate::app::error::{AppError, AppResult};
use crate::app::index::Kind;
use crate::app::keyring::{copy_of, create_many, has_password, move_to_trash, record_for, rename, replace_password};
use crate::app::vaults::{names as vault_names, select as select_vault};
use crate::app::{browser, fields, lock, session, totp};
use crate::ui::ui_render::{render_input_field, render_scrolling, PASSWORD_MASK};
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    widgets::{Block, Borders, List, ListItem, Paragraph, Wrap},
    Frame,
};
use std::io;
use zeroize::Zeroizing;

/// The seed in what was typed: the key or the link that the site gives, or a picture with it.
fn seed_in(typed: &str) -> AppResult<Zeroizing<String>> {
    #[cfg(feature = "console")]
    {
        // No key has a dot.
        let path = typed.trim().trim_matches('"');
        if path.contains('.') && !path.to_ascii_lowercase().starts_with("otpauth:") {
            return crate::app::qr::link_in_picture(path);
        }
    }
    Ok(Zeroizing::new(typed.to_string()))
}

impl App {
    /// The name of the entry being viewed.
    pub fn viewed_name(&self) -> Option<String> {
        self.viewed_record.as_ref().map(|record| record.name.clone())
    }

    /// Reads again what is recorded about the entry being viewed, after changing it.
    pub(super) fn view_again(&mut self, name: &str) {
        match record_for(name) {
            Ok(record) => {
                self.viewed_totp = totp::of_record(&record).ok().flatten();
                self.viewed_record = Some(record);
            }
            Err(e) => self.status_message = format!("✗ Error: {e}"),
        }
    }

    pub(super) fn open_secrets(&mut self) {
        self.selected_secret = 0;
        self.stop_editing_a_secret();
        self.mode = Mode::Secrets;
    }

    fn stop_editing_a_secret(&mut self) {
        self.leave_file_form_fields();
        self.is_editing = false;
        self.changing = None;
        self.shown_secret = None;
        self.status_message.clear();
    }

    fn selected_secret_name(&self) -> Option<String> {
        let record = self.viewed_record.as_ref()?;
        record.fields.get(self.selected_secret).map(|field| field.name.clone())
    }

    pub(super) fn handle_secrets_key(&mut self, key: KeyEvent) -> io::Result<()> {
        let Some(name) = self.viewed_name() else {
            self.mode = Mode::Menu;
            return Ok(());
        };
        if self.is_editing {
            match key.code {
                KeyCode::Esc => self.stop_editing_a_secret(),
                KeyCode::Tab | KeyCode::BackTab if self.changing.is_none() => {
                    self.active_input = (self.active_input + 1) % 2;
                }
                KeyCode::F(2) => self.reveal = !self.reveal,
                KeyCode::Enter => self.save_secret(&name),
                _ if self.active_input == 0 => self.app_name_input.edit(key),
                _ => self.password_input.edit(key),
            }
            return Ok(());
        }
        let secrets = self.viewed_record.as_ref().map_or(0, |record| record.fields.len());
        match (key.code, self.selected_secret_name()) {
            (KeyCode::Esc, _) => {
                self.stop_editing_a_secret();
                self.mode = Mode::View;
            }
            (KeyCode::Up, _) | (KeyCode::Char('k'), _) => {
                self.shown_secret = None;
                self.selected_secret = self.selected_secret.saturating_sub(1);
            }
            (KeyCode::Down, _) | (KeyCode::Char('j'), _) => {
                self.shown_secret = None;
                self.selected_secret = (self.selected_secret + 1).min(secrets.saturating_sub(1));
            }
            (KeyCode::Char('a'), _) => {
                self.stop_editing_a_secret();
                self.is_editing = true;
            }
            (KeyCode::Char('e'), Some(secret)) => {
                self.stop_editing_a_secret();
                self.app_name_input.set(secret.clone());
                self.changing = Some(secret);
                self.active_input = 1;
                self.is_editing = true;
            }
            (KeyCode::Char('x'), Some(secret)) => self.ask(Pending::DestroySecret { name, secret }),
            (KeyCode::Char('s'), Some(_)) if self.shown_secret.is_some() => self.shown_secret = None,
            (KeyCode::Char('s'), Some(secret)) => match fields::get(&name, &secret) {
                Ok(value) => self.shown_secret = Some(Zeroizing::new(value)),
                Err(e) => self.status_message = format!("✗ Error: {e}"),
            },
            (KeyCode::Char('c') | KeyCode::Enter, Some(secret)) => {
                self.status_message = match fields::get(&name, &secret).map(Zeroizing::new) {
                    Ok(value) => format!("✓ '{}' of '{}'. {}", printable(&secret), printable(&name), self.copy(&value)),
                    Err(e) => format!("✗ Error: {e}"),
                };
            }
            #[cfg(feature = "console")]
            (KeyCode::Char('q'), Some(secret)) => self.open_qr_for_secret(&name, &secret),
            _ => {}
        }
        Ok(())
    }

    /// Stores the secret that was typed for the entry `name`.
    fn save_secret(&mut self, name: &str) {
        let has = |secret: &str| {
            self.viewed_record.as_ref().is_some_and(|record| record.fields.iter().any(|field| field.name == secret))
        };
        let saved = fields::valid_name(&self.app_name_input.value).and_then(|secret| {
            if self.changing.is_none() && has(&secret) {
                return Err(AppError::InvalidInput(format!(
                    "there is already one called '{}': to change it, select it and press e",
                    printable(&secret)
                )));
            }
            fields::set(name, &secret, &self.password_input.value).map(|()| secret)
        });
        match saved {
            Ok(secret) => {
                self.stop_editing_a_secret();
                self.status_message = format!("✓ '{}' of '{}' was saved", printable(&secret), printable(name));
                self.view_again(name);
                let fields = self.viewed_record.as_ref().map_or(&[][..], |record| &record.fields);
                self.selected_secret = fields.iter().position(|field| field.name == secret).unwrap_or(0);
            }
            Err(e) => self.status_message = format!("✗ Error: {e}"),
        }
    }

    pub(super) fn destroy_secret(&mut self, name: &str, secret: &str) {
        self.shown_secret = None;
        self.status_message = match fields::remove(name, secret) {
            Ok(()) => format!("✓ '{}' of '{}' was destroyed", printable(secret), printable(name)),
            Err(e) => format!("✗ Error: {e}"),
        };
        #[cfg(feature = "console")]
        if self.mode == Mode::SshKey && secret == crate::app::ssh::FIELD {
            self.ssh_public = None;
            self.ssh_import_mode = false;
        }
        self.view_again(name);
        self.selected_secret = self.selected_secret.saturating_sub(1);
    }

    pub(super) fn open_seed(&mut self) {
        self.leave_seed();
        // Whether it has one is what the screen is about, and it may have been given since.
        if let Some(name) = self.viewed_name() {
            self.view_again(&name);
        }
        self.mode = Mode::Seed;
    }

    fn leave_seed(&mut self) {
        self.leave_file_form_fields();
        self.status_message.clear();
        self.mode = Mode::View;
    }

    pub(super) fn handle_seed_key(&mut self, key: KeyEvent) -> io::Result<()> {
        let Some(name) = self.viewed_name() else {
            self.mode = Mode::Menu;
            return Ok(());
        };
        match key.code {
            KeyCode::Esc => self.leave_seed(),
            KeyCode::F(2) => self.reveal = !self.reveal,
            KeyCode::F(8) => {
                if self.viewed_record.as_ref().is_some_and(|record| record.totp.is_some()) {
                    self.ask(Pending::DestroySeed(name));
                } else {
                    self.status_message = "It has no one-time codes to remove".to_string();
                }
            }
            KeyCode::Enter if !self.password_input.value.is_empty() => {
                let kept = seed_in(&self.password_input.value)
                    .and_then(|seed| totp::set(&name, &seed))
                    .and_then(|()| totp::code_of(&name));
                match kept {
                    Ok(code) => {
                        self.leave_file_form_fields();
                        self.mode = Mode::View;
                        // The site asks for one, to see that both have the same seed.
                        self.status_message = format!(
                            "✓ The seed is kept. The code now is {}, good for {} more seconds",
                            code.digits, code.seconds_left
                        );
                        self.view_again(&name);
                    }
                    Err(e) => self.status_message = format!("✗ Error: {e}"),
                }
            }
            _ => self.password_input.edit(key),
        }
        Ok(())
    }

    pub(super) fn destroy_seed(&mut self, name: &str) {
        match totp::remove(name) {
            Ok(()) => {
                self.leave_file_form_fields();
                self.mode = Mode::View;
                self.status_message = format!("✓ '{}' has no one-time codes any more", printable(name));
                self.view_again(name);
            }
            Err(e) => self.status_message = format!("✗ Error: {e}"),
        }
    }

    pub(super) fn open_rename(&mut self) {
        if let Some(name) = self.viewed_name() {
            self.app_name_input.set(name);
            self.status_message.clear();
            self.mode = Mode::Rename;
        }
    }

    pub(super) fn handle_rename_key(&mut self, key: KeyEvent) -> io::Result<()> {
        let (old, new) = (self.viewed_name().unwrap_or_default(), self.app_name_input.value.clone());
        match key.code {
            KeyCode::Esc => {
                self.app_name_input.clear();
                self.status_message.clear();
                self.mode = Mode::View;
            }
            KeyCode::Enter => match rename(&old, &new) {
                Ok(()) => {
                    self.app_name_input.clear();
                    self.mode = Mode::View;
                    self.view_again(&new);
                    // Where it was opened from still calls it as before.
                    self.load_passwords();
                    self.selected_list_item =
                        self.password_list.iter().position(|entry| entry.app_name == new).unwrap_or(0);
                    #[cfg(feature = "console")]
                    {
                        self.audited = None;
                    }
                    self.status_message = format!("✓ '{}' is called '{}' now", printable(&old), printable(&new));
                }
                Err(e) => self.status_message = format!("✗ Error: {e}"),
            },
            _ => self.app_name_input.edit(key),
        }
        Ok(())
    }

    /// Opens the page of the entry being viewed in the browser.
    pub(super) fn open_page(&mut self) {
        let address = self.viewed_record.as_ref().map_or("", |record| record.details.url.as_str());
        self.status_message = if address.is_empty() {
            "It has no address: press e to record one".to_string()
        } else {
            match browser::page(address).map(|page| browser::open(&page)) {
                Some(Ok(())) => "✓ Its page was opened in the browser".to_string(),
                Some(Err(e)) => format!("✗ Error: {e}"),
                None => format!("✗ '{}' is not a web page, so it was not opened", printable(address)),
            }
        };
    }

    // --- Replace Custom Password (Mode::ReplacePassword) ------------------------------------

    pub(super) fn open_replace_password(&mut self) {
        if self.viewed_record.is_none() {
            return;
        }
        self.password_input.clear();
        self.reveal = false;
        self.status_message.clear();
        self.mode = Mode::ReplacePassword;
    }

    pub(super) fn handle_replace_password_key(&mut self, key: KeyEvent) -> io::Result<()> {
        let Some(name) = self.viewed_name() else {
            self.mode = Mode::Menu;
            return Ok(());
        };
        match key.code {
            KeyCode::Esc => {
                self.password_input.clear();
                self.reveal = false;
                self.status_message.clear();
                self.mode = Mode::View;
            }
            KeyCode::F(2) => self.reveal = !self.reveal,
            KeyCode::Enter => {
                let new_password = Zeroizing::new(self.password_input.value.clone());
                match replace_password(&name, &new_password, Kind::Custom) {
                    Ok(()) => {
                        self.password_input.clear();
                        self.reveal = false;
                        self.viewed = Some(new_password);
                        self.view_again(&name);
                        self.load_passwords();
                        #[cfg(feature = "console")]
                        {
                            self.audited = None;
                        }
                        self.status_message = format!("✓ Custom password updated for '{}'", printable(&name));
                        self.mode = Mode::View;
                    }
                    Err(e) => self.status_message = format!("✗ Error: {e}"),
                }
            }
            _ => self.password_input.edit(key),
        }
        Ok(())
    }

    // --- Move / Copy Entry to Another Vault (Mode::MoveEntry) --------------------------------

    pub(super) fn open_move_entry(&mut self) {
        let Some(_name) = self.viewed_name() else {
            return;
        };
        let current = vaults::in_use();
        let names = match vault_names() {
            Ok(names) => names,
            Err(e) => {
                self.status_message = format!("✗ Error: {e}");
                return;
            }
        };
        self.vault_list = std::iter::once(crate::app::vaults::DEFAULT.to_string())
            .chain(names)
            .filter(|vault| *vault != current)
            .collect();
        if self.vault_list.is_empty() {
            self.status_message = "No other vaults exist yet: create one under Vaults in the main menu".to_string();
            return;
        }
        self.selected_vault = 0;
        self.move_keep_copy = false;
        self.password_input.clear();
        self.reveal = false;
        self.active_input = 0;
        self.status_message.clear();
        self.mode = Mode::MoveEntry;
    }

    pub(super) fn handle_move_entry_key(&mut self, key: KeyEvent) -> io::Result<()> {
        let Some(name) = self.viewed_name() else {
            self.mode = Mode::Menu;
            return Ok(());
        };
        match key.code {
            KeyCode::Esc => {
                self.password_input.clear();
                self.reveal = false;
                self.vault_list.clear();
                self.status_message.clear();
                self.mode = Mode::View;
            }
            KeyCode::Tab | KeyCode::BackTab => {
                self.active_input = (self.active_input + 1) % 2;
            }
            KeyCode::F(2) => self.reveal = !self.reveal,
            KeyCode::F(5) => self.move_keep_copy = !self.move_keep_copy,
            KeyCode::Up if self.active_input == 0 => {
                self.selected_vault = self.selected_vault.saturating_sub(1);
            }
            KeyCode::Down if self.active_input == 0 && self.selected_vault + 1 < self.vault_list.len() => {
                self.selected_vault += 1;
            }
            KeyCode::Enter => {
                if let Some(target) = self.vault_list.get(self.selected_vault).cloned() {
                    self.transfer_entry_to_vault(&name, &target, self.move_keep_copy, false);
                }
            }
            _ if self.active_input == 1 => self.password_input.edit(key),
            _ => {}
        }
        Ok(())
    }

    pub(super) fn transfer_entry_to_vault(
        &mut self,
        name: &str,
        target: &str,
        keep: bool,
        confirmed_unprotected: bool,
    ) {
        let from = vaults::in_use();
        let copy = match copy_of(name) {
            Ok(copy) => copy,
            Err(e) => {
                self.status_message = format!("✗ Error: {e}");
                return;
            }
        };
        let source_protected = match lock::is_protected() {
            Ok(protected) => protected,
            Err(e) => {
                self.status_message = format!("✗ Error: {e}");
                return;
            }
        };
        let source_key = if source_protected {
            match lock::unlocked_key() {
                Ok(key) => Some(key),
                Err(e) => {
                    self.status_message = format!("✗ Error: {e}");
                    return;
                }
            }
        } else {
            None
        };

        let restore_source = |source_key: &Option<(crate::app::seal::Key, String)>| {
            let _ = select_vault(&from);
            if let Some((key, id)) = source_key {
                let _ = lock::unlock_with_key(key.clone(), id);
            }
        };

        if let Err(e) = select_vault(target) {
            restore_source(&source_key);
            self.status_message = format!("✗ Error: {e}");
            return;
        }

        match lock::is_locked() {
            Ok(true) => {
                let attached = session::attach().ok().flatten().is_some();
                if !attached {
                    if self.password_input.value.is_empty() {
                        restore_source(&source_key);
                        self.active_input = 1;
                        self.status_message = format!(
                            "✗ Vault '{}' is locked: type its master password below (Tab) and press Enter",
                            printable(target)
                        );
                        return;
                    }
                    if let Err(e) = lock::unlock(&self.password_input.value) {
                        restore_source(&source_key);
                        self.password_input.clear();
                        self.active_input = 1;
                        self.status_message = format!("✗ Error unlocking '{}': {e}", printable(target));
                        return;
                    }
                }
            }
            Ok(false) => {}
            Err(e) => {
                restore_source(&source_key);
                self.status_message = format!("✗ Error: {e}");
                return;
            }
        }

        if source_protected && !lock::is_protected().unwrap_or(true) && !confirmed_unprotected {
            restore_source(&source_key);
            self.ask(Pending::MoveToUnprotectedVault { name: name.to_string(), target: target.to_string(), keep });
            return;
        }

        let target_result = (|| -> AppResult<()> {
            if has_password(name)? {
                return Err(AppError::AlreadyExists(name.to_string()));
            }
            if let Some((_, error)) = create_many(vec![copy])?.into_iter().next() {
                return Err(error);
            }
            Ok(())
        })();

        restore_source(&source_key);
        if let Err(e) = target_result {
            self.status_message = format!("✗ Error: {e}");
            return;
        }

        self.password_input.clear();
        self.reveal = false;
        self.vault_list.clear();

        if keep {
            self.mode = Mode::View;
            self.status_message = format!("✓ '{}' copied to vault '{}'", printable(name), printable(target));
            return;
        }

        match move_to_trash(name) {
            Ok(_) => {
                self.viewed = None;
                self.viewed_record = None;
                self.viewed_totp = None;
                self.load_passwords();
                #[cfg(feature = "console")]
                {
                    self.audited = None;
                }
                self.mode = self.back;
                self.status_message =
                    format!("✓ '{}' moved to vault '{}' (original sent to trash)", printable(name), printable(target));
            }
            Err(e) => {
                self.mode = Mode::View;
                self.status_message =
                    format!("! Copied to '{}', but could not move original to trash: {e}", printable(target));
            }
        }
    }

    // --- QR Code Modal (Mode::Qr) ------------------------------------------------------------

    #[cfg(feature = "console")]
    pub(super) fn open_qr_for_entry(&mut self) {
        let Some(record) = &self.viewed_record else {
            return;
        };
        let name = record.name.clone();
        let password = match &self.viewed {
            Some(pw) => Zeroizing::new(pw.to_string()),
            None => match crate::app::keyring::get_from_keyring(&name) {
                Ok(pw) => Zeroizing::new(pw),
                Err(e) => {
                    self.status_message = format!("✗ Error: {e}");
                    return;
                }
            },
        };
        let is_wifi = record.details.tags.iter().any(|tag| tag.eq_ignore_ascii_case("wifi"));
        let (payload, title) = if is_wifi {
            let ssid = if record.details.username.is_empty() { name.trim() } else { record.details.username.as_str() };
            (crate::app::qr::wifi(ssid, &password), format!("Wi-Fi QR Code for '{}'", printable(ssid)))
        } else {
            (password, format!("QR Code for '{}'", printable(&name)))
        };
        match crate::app::qr::drawn(&payload, false) {
            Ok(drawing) => {
                self.qr_drawing = Some(drawing);
                self.qr_title = title;
                self.qr_back = Mode::View;
                self.status_message.clear();
                self.mode = Mode::Qr;
            }
            Err(e) => self.status_message = format!("✗ Error: {e}"),
        }
    }

    #[cfg(feature = "console")]
    pub(super) fn open_qr_for_secret(&mut self, name: &str, secret: &str) {
        let value = match fields::get(name, secret) {
            Ok(v) => Zeroizing::new(v),
            Err(e) => {
                self.status_message = format!("✗ Error: {e}");
                return;
            }
        };
        match crate::app::qr::drawn(&value, false) {
            Ok(drawing) => {
                self.qr_drawing = Some(drawing);
                self.qr_title = format!("QR Code for '{}' of '{}'", printable(secret), printable(name));
                self.qr_back = Mode::Secrets;
                self.status_message.clear();
                self.mode = Mode::Qr;
            }
            Err(e) => self.status_message = format!("✗ Error: {e}"),
        }
    }

    #[cfg(feature = "console")]
    pub(super) fn handle_qr_key(&mut self, key: KeyEvent) -> io::Result<()> {
        if matches!(key.code, KeyCode::Esc | KeyCode::Enter | KeyCode::Char('q')) {
            self.qr_drawing = None;
            self.qr_title.clear();
            self.mode = self.qr_back;
        }
        Ok(())
    }

    // --- SSH Key Management (Mode::SshKey) ---------------------------------------------------

    #[cfg(feature = "console")]
    pub(super) fn open_ssh_key(&mut self) {
        let Some(name) = self.viewed_name() else {
            return;
        };
        self.app_name_input.clear();
        self.password_input.clear();
        self.reveal = false;
        self.active_input = 0;
        self.ssh_import_mode = false;
        self.ssh_public = None;
        self.status_message.clear();
        match crate::app::ssh::has_one(&name) {
            Ok(true) => match crate::app::ssh::public(&name) {
                Ok(public_line) => self.ssh_public = Some(public_line),
                Err(e) => self.status_message = format!("✗ Error: {e}"),
            },
            Ok(false) => {}
            Err(e) => self.status_message = format!("✗ Error: {e}"),
        }
        self.mode = Mode::SshKey;
    }

    #[cfg(feature = "console")]
    pub(super) fn handle_ssh_key_key(&mut self, key: KeyEvent) -> io::Result<()> {
        let Some(name) = self.viewed_name() else {
            self.mode = Mode::Menu;
            return Ok(());
        };
        if let Some(public_line) = self.ssh_public.clone() {
            match key.code {
                KeyCode::Esc => {
                    self.ssh_public = None;
                    self.status_message.clear();
                    self.mode = Mode::View;
                }
                KeyCode::Char('c') | KeyCode::Enter => {
                    self.status_message = format!("✓ Public SSH key copied. {}", self.copy(&public_line));
                }
                KeyCode::Char('x') => {
                    self.ask(Pending::DestroySecret { name, secret: crate::app::ssh::FIELD.to_string() });
                }
                _ => {}
            }
            return Ok(());
        }

        match key.code {
            KeyCode::Esc => {
                self.leave_file_form_fields();
                self.ssh_import_mode = false;
                self.status_message.clear();
                self.mode = Mode::View;
            }
            KeyCode::F(5) => {
                self.ssh_import_mode = !self.ssh_import_mode;
                self.leave_file_form_fields();
                self.status_message.clear();
            }
            KeyCode::F(2) if self.ssh_import_mode => self.reveal = !self.reveal,
            KeyCode::Tab | KeyCode::BackTab if self.ssh_import_mode => {
                self.active_input = (self.active_input + 1) % 2;
            }
            KeyCode::Enter => {
                if self.ssh_import_mode {
                    let path = self.app_name_input.value.trim().trim_matches('"').to_string();
                    if path.is_empty() {
                        self.status_message = "✗ Type the path to an Ed25519 private key file".to_string();
                        return Ok(());
                    }
                    let text = match std::fs::read_to_string(&path) {
                        Ok(text) => Zeroizing::new(text),
                        Err(e) => {
                            self.status_message = format!("✗ Error reading '{}': {e}", printable(&path));
                            return Ok(());
                        }
                    };
                    let passphrase = Zeroizing::new(self.password_input.value.clone());
                    match crate::app::ssh::add(&name, &text, || Ok(passphrase.clone())) {
                        Ok(public_line) => {
                            self.leave_file_form_fields();
                            self.ssh_public = Some(public_line.clone());
                            self.view_again(&name);
                            self.status_message =
                                format!("✓ SSH key imported. Public half copied. {}", self.copy(&public_line));
                        }
                        Err(e) => self.status_message = format!("✗ Error: {e}"),
                    }
                } else {
                    let comment = self.app_name_input.value.trim().to_string();
                    let comment = (!comment.is_empty()).then_some(comment.as_str());
                    match crate::app::ssh::create(&name, comment) {
                        Ok(public_line) => {
                            self.leave_file_form_fields();
                            self.ssh_public = Some(public_line.clone());
                            self.view_again(&name);
                            self.status_message =
                                format!("✓ Ed25519 SSH key created. Public half copied. {}", self.copy(&public_line));
                        }
                        Err(e) => self.status_message = format!("✗ Error: {e}"),
                    }
                }
            }
            _ => {
                if self.ssh_import_mode && self.active_input == 1 {
                    self.password_input.edit(key);
                } else {
                    self.app_name_input.edit(key);
                }
            }
        }
        Ok(())
    }
}

pub fn render_secrets(f: &mut Frame, area: Rect, app: &App) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Min(3),
            Constraint::Length(3),
            Constraint::Length(if app.is_editing { 3 } else { 0 }),
        ])
        .split(area);

    let record = app.viewed_record.as_ref();
    let (name, secrets) = record.map_or(("", &[][..]), |record| (record.name.as_str(), &record.fields[..]));
    let block = Block::default().title(format!("Other secrets of '{}'", printable(name))).borders(Borders::ALL);
    if secrets.is_empty() {
        let nothing = "It has none. Press a to add one: a PIN, a recovery code, the answer to a question...";
        let nothing = Paragraph::new(nothing).style(Style::default().fg(Color::Yellow)).block(block);
        f.render_widget(nothing.wrap(Wrap { trim: false }), rows[0]);
    } else {
        let items = secrets.iter().enumerate().map(|(row, secret)| {
            let style = if row == app.selected_secret {
                Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::White)
            };
            ListItem::new(format!("  {}  ", printable(&secret.name))).style(style)
        });
        render_scrolling(f, rows[0], List::new(items).block(block), app.selected_secret, app);
    }

    if app.is_editing {
        let title = if app.changing.is_some() { "What it is" } else { "What it is, such as PIN" };
        render_input_field(f, rows[1], &app.app_name_input, title, app.active_input == 0, true);
        render_input_field(
            f,
            rows[2],
            &app.password_input,
            "The secret (F2: show/hide)",
            app.active_input == 1,
            app.reveal,
        );
    } else if !secrets.is_empty() {
        let shown = app.shown_secret.as_ref().map_or(PASSWORD_MASK, |secret| secret.as_str());
        let value = Paragraph::new(shown)
            .style(Style::default().fg(Color::Green).add_modifier(Modifier::BOLD))
            .block(Block::default().title("The selected one (s: show/hide)").borders(Borders::ALL));
        f.render_widget(value, rows[1]);
    }
}

pub fn render_seed(f: &mut Frame, area: Rect, app: &App) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(3)])
        .split(area);
    render_input_field(f, rows[0], &app.password_input, "Key (F2: show/hide)", true, app.reveal);

    let has_one = app.viewed_record.as_ref().is_some_and(|record| record.totp.is_some());
    let mut text = "Where the site sets up the two-step sign-in, it gives a key or a QR code. Type the key, or the \
                    otpauth:// link."
        .to_string();
    if cfg!(feature = "console") {
        text.push_str(" Or save a picture of the QR code and type its path, as in C:\\Users\\me\\qr.png.");
    }
    text.push_str(if has_one {
        "\n\nIt has one already: another takes its place, and the codes of the one before are lost."
    } else {
        "\n\nThen t copies the code of the moment."
    });
    let info = Paragraph::new(text)
        .style(Style::default().fg(Color::Cyan))
        .block(Block::default().borders(Borders::ALL).title("One-time codes"))
        .wrap(Wrap { trim: false });
    f.render_widget(info, rows[1]);
}

pub fn render_rename(f: &mut Frame, area: Rect, app: &App) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(3)])
        .split(area);
    render_input_field(f, rows[0], &app.app_name_input, "New name", true, true);
    let info = Paragraph::new("Its password, its history and everything else that it has stay the same.")
        .style(Style::default().fg(Color::Cyan))
        .block(Block::default().borders(Borders::ALL).title("Info"))
        .wrap(Wrap { trim: false });
    f.render_widget(info, rows[1]);
}

pub fn render_replace_password(f: &mut Frame, area: Rect, app: &App) {
    let name = app.viewed_name().unwrap_or_default();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Length(3), Constraint::Min(3)])
        .margin(1)
        .split(area);

    render_input_field(
        f,
        chunks[0],
        &app.password_input,
        &format!("New custom password for '{}' (F2: show/hide)", printable(&name)),
        true,
        app.reveal,
    );
    strength::render_bar(f, chunks[1], &app.password_input.value, &[&name]);

    let info = Paragraph::new(
        "ℹ️  The previous password is kept in history so you can roll back if needed.\nPress Enter to save or Esc to cancel.",
    )
    .style(Style::default().fg(Color::Cyan))
    .block(Block::default().title("Info").borders(Borders::ALL))
    .wrap(Wrap { trim: false });
    f.render_widget(info, chunks[2]);
}

pub fn render_move_entry(f: &mut Frame, area: Rect, app: &App) {
    let name = app.viewed_name().unwrap_or_default();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(4), Constraint::Length(3), Constraint::Length(4)])
        .margin(1)
        .split(area);

    let action = if app.move_keep_copy { "Copy (keep in both vaults)" } else { "Move (send original to trash)" };
    let items = app.vault_list.iter().enumerate().map(|(row, vault)| {
        let style = if row == app.selected_vault {
            Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::White)
        };
        ListItem::new(format!("  {}  ", printable(vault))).style(style)
    });
    let list = List::new(items).block(
        Block::default()
            .title(format!(
                "{} '{}' to vault (F5: switch Move/Copy): {action}",
                if app.move_keep_copy { "Copy" } else { "Move" },
                printable(&name)
            ))
            .borders(Borders::ALL),
    );
    render_scrolling(f, chunks[0], list, app.selected_vault, app);

    render_input_field(
        f,
        chunks[1],
        &app.password_input,
        "Target vault master password, if locked (Tab | F2: show/hide)",
        app.active_input == 1,
        app.reveal,
    );

    let info = Paragraph::new("Transfers the password, details, other secrets, one-time codes, and password history.")
        .style(Style::default().fg(Color::Cyan))
        .block(Block::default().title("Info").borders(Borders::ALL))
        .wrap(Wrap { trim: false });
    f.render_widget(info, chunks[2]);
}

#[cfg(feature = "console")]
pub fn render_qr(f: &mut Frame, area: Rect, app: &App) {
    let block = Block::default()
        .title(format!("{} (Esc / q: close)", app.qr_title))
        .borders(Borders::ALL)
        .style(Style::default().fg(Color::White));
    let Some(drawing) = &app.qr_drawing else {
        f.render_widget(block, area);
        return;
    };
    let lines: Vec<&str> = drawing.lines().collect();
    let qr_height = lines.len();
    let qr_width = lines.iter().map(|line| line.chars().count()).max().unwrap_or(0);
    let inner_w = usize::from(area.width.saturating_sub(2));
    let inner_h = usize::from(area.height.saturating_sub(2));
    if inner_w < qr_width || inner_h < qr_height {
        let msg = format!(
            "Terminal too small for this QR code.\nNeeds at least {}x{} cells (currently {}x{}).\nEnlarge the window or press Esc to close.",
            qr_width + 2,
            qr_height + 2,
            area.width,
            area.height
        );
        let warning = Paragraph::new(msg)
            .style(Style::default().fg(Color::Yellow))
            .alignment(ratatui::layout::Alignment::Center)
            .wrap(Wrap { trim: false })
            .block(block);
        f.render_widget(warning, area);
        return;
    }
    let widget = Paragraph::new(drawing.as_str()).alignment(ratatui::layout::Alignment::Center).block(block);
    f.render_widget(widget, area);
}

#[cfg(feature = "console")]
pub fn render_ssh_key(f: &mut Frame, area: Rect, app: &App) {
    let name = app.viewed_name().unwrap_or_default();
    if let Some(public_line) = &app.ssh_public {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(4), Constraint::Length(5)])
            .margin(1)
            .split(area);
        let key_box = Paragraph::new(public_line.as_str())
            .style(Style::default().fg(Color::Green).add_modifier(Modifier::BOLD))
            .block(Block::default().title(format!("Public SSH Key of '{}'", printable(&name))).borders(Borders::ALL))
            .wrap(Wrap { trim: false });
        f.render_widget(key_box, chunks[0]);
        let info = Paragraph::new(
            "The private half is stored safely inside the vault (secret 'ssh key').\n\
             Press c or Enter to copy the public line above, x to remove the key, or Esc to go back.",
        )
        .style(Style::default().fg(Color::Cyan))
        .block(Block::default().title("SSH Agent Usage").borders(Borders::ALL))
        .wrap(Wrap { trim: false });
        f.render_widget(info, chunks[1]);
        return;
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(if app.ssh_import_mode { 3 } else { 0 }),
            Constraint::Min(4),
        ])
        .margin(1)
        .split(area);

    if app.ssh_import_mode {
        render_input_field(
            f,
            chunks[0],
            &app.app_name_input,
            "Path to OpenSSH Ed25519 private key file (e.g. ~/.ssh/id_ed25519)",
            app.active_input == 0,
            true,
        );
        render_input_field(
            f,
            chunks[1],
            &app.password_input,
            "Passphrase of the key file, if encrypted (F2: show/hide)",
            app.active_input == 1,
            app.reveal,
        );
    } else {
        render_input_field(
            f,
            chunks[0],
            &app.app_name_input,
            &format!("Comment for new Ed25519 key (optional, default: {})", printable(&name)),
            true,
            true,
        );
    }

    let mode_desc = if app.ssh_import_mode {
        "Mode: Import existing Ed25519 key file (F5: switch to Generate new key)"
    } else {
        "Mode: Generate new Ed25519 key (F5: switch to Import key file)"
    };
    let info = Paragraph::new(format!(
        "{mode_desc}\n\nOnly Ed25519 keys are stored. Use `apppass ssh-agent --key {} -- ssh ...` to sign with it.",
        printable(&name)
    ))
    .style(Style::default().fg(Color::Cyan))
    .block(Block::default().title(format!("SSH Key for '{}'", printable(&name))).borders(Borders::ALL))
    .wrap(Wrap { trim: false });
    f.render_widget(info, chunks[2]);
}

#[cfg(test)]
mod tests {
    use super::super::tests::{app_viewing_gmail, idle_for, press, shows, type_text};
    use super::super::{App, Mode};
    use crate::app::keyring::{change_details, create_password, get_from_keyring, record_for};
    use crate::app::{fields, totp};
    use crossterm::event::KeyCode;

    /// The seed of the test vectors of RFC 6238.
    const SEED: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    fn app_with_a_pin() -> App {
        let mut app = app_viewing_gmail();
        press(&mut app, KeyCode::Char('f'));
        assert_eq!(app.mode, Mode::Secrets);
        press(&mut app, KeyCode::Char('a'));
        type_text(&mut app, "pin");
        press(&mut app, KeyCode::Tab);
        type_text(&mut app, "4821-9");
        app
    }

    #[test]
    fn another_secret_is_added_and_shown_only_when_asked() {
        let mut app = app_with_a_pin();
        assert!(!shows(&app, "4821-9"), "it is masked as it is typed");

        press(&mut app, KeyCode::Enter);
        assert!(app.status_message.starts_with('✓'), "{}", app.status_message);
        assert_eq!(fields::get("gmail", "pin").unwrap(), "4821-9");
        assert!(shows(&app, "pin") && !shows(&app, "4821-9"));

        press(&mut app, KeyCode::Char('s'));
        assert!(shows(&app, "4821-9"));
        press(&mut app, KeyCode::Char('s'));
        assert!(!shows(&app, "4821-9"));
        press(&mut app, KeyCode::Char('c'));
        assert!(app.status_message.contains("pin"), "{}", app.status_message);
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.mode, Mode::View);
        assert!(shows(&app, "pin"), "the entry says that it has it now");
    }

    #[test]
    fn adding_does_not_replace_a_secret_and_changing_does() {
        let mut app = app_with_a_pin();
        press(&mut app, KeyCode::Enter);

        press(&mut app, KeyCode::Char('a'));
        type_text(&mut app, "pin");
        press(&mut app, KeyCode::Tab);
        type_text(&mut app, "0000");
        press(&mut app, KeyCode::Enter);
        assert!(app.status_message.starts_with('✗'), "{}", app.status_message);
        assert_eq!(fields::get("gmail", "pin").unwrap(), "4821-9");
        press(&mut app, KeyCode::Esc);

        press(&mut app, KeyCode::Char('e'));
        type_text(&mut app, "7777");
        press(&mut app, KeyCode::Enter);
        assert_eq!(fields::get("gmail", "pin").unwrap(), "7777", "{}", app.status_message);
    }

    #[test]
    fn destroying_a_secret_asks_first() {
        let mut app = app_with_a_pin();
        press(&mut app, KeyCode::Enter);

        press(&mut app, KeyCode::Char('x'));
        press(&mut app, KeyCode::Char('n'));
        assert_eq!(fields::get("gmail", "pin").unwrap(), "4821-9");
        press(&mut app, KeyCode::Char('x'));
        press(&mut app, KeyCode::Char('y'));

        assert!(fields::get("gmail", "pin").is_err());
        assert_eq!(app.mode, Mode::Secrets);
        assert!(record_for("gmail").unwrap().fields.is_empty());
    }

    #[test]
    fn a_secret_on_the_screen_is_forgotten_when_the_interface_is_left_alone() {
        let mut app = app_with_a_pin();
        idle_for(&mut app, 300);
        assert!(app.password_input.value.is_empty() && app.app_name_input.value.is_empty());

        let mut app = app_with_a_pin();
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Char('s'));
        idle_for(&mut app, 300);
        assert!(app.shown_secret.is_none());
    }

    #[test]
    fn the_seed_that_a_site_gives_is_kept_and_its_first_code_is_said() {
        let mut app = app_viewing_gmail();

        press(&mut app, KeyCode::Char('k'));
        assert_eq!(app.mode, Mode::Seed);
        type_text(&mut app, "not a seed!");
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.mode, Mode::Seed);
        assert!(app.status_message.starts_with('✗'), "{}", app.status_message);
        press(&mut app, KeyCode::Esc);
        press(&mut app, KeyCode::Char('k'));
        type_text(&mut app, SEED);
        assert!(!shows(&app, SEED), "it is masked");
        press(&mut app, KeyCode::Enter);

        assert_eq!(app.mode, Mode::View, "{}", app.status_message);
        let code = totp::code_of("gmail").unwrap().digits.to_string();
        assert!(app.status_message.contains(&code), "to type it on the site: {}", app.status_message);
        assert!(app.password_input.value.is_empty());
    }

    #[test]
    fn the_seed_is_destroyed_once_confirmed() {
        let mut app = app_viewing_gmail();
        press(&mut app, KeyCode::Char('k'));
        press(&mut app, KeyCode::F(8));
        assert!(app.pending.is_none(), "there is nothing to destroy");
        press(&mut app, KeyCode::Esc);
        totp::set("gmail", SEED).unwrap();

        press(&mut app, KeyCode::Char('k'));
        press(&mut app, KeyCode::F(8));
        press(&mut app, KeyCode::Char('n'));
        assert!(totp::code_of("gmail").is_ok());
        press(&mut app, KeyCode::F(8));
        press(&mut app, KeyCode::Char('y'));

        assert!(totp::code_of("gmail").is_err());
        assert_eq!(app.mode, Mode::View);
    }

    #[cfg(feature = "console")]
    #[test]
    fn a_picture_with_the_seed_is_read() {
        let mut app = app_viewing_gmail();
        press(&mut app, KeyCode::Char('k'));

        type_text(&mut app, "no-such-picture.png");
        press(&mut app, KeyCode::Enter);

        assert!(app.status_message.contains("no-such-picture.png"), "{}", app.status_message);
    }

    #[test]
    fn an_entry_is_given_another_name_and_keeps_the_rest() {
        let mut app = app_viewing_gmail();
        create_password("taken", "another-one", crate::app::index::Kind::Custom).unwrap();

        press(&mut app, KeyCode::Char('n'));
        assert_eq!((app.mode, app.app_name_input.value.as_str()), (Mode::Rename, "gmail"));
        for _ in 0..5 {
            press(&mut app, KeyCode::Backspace);
        }
        type_text(&mut app, "taken");
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.mode, Mode::Rename);
        assert!(app.status_message.contains("already exists"), "{}", app.status_message);
        type_text(&mut app, "-not");
        press(&mut app, KeyCode::Enter);

        assert_eq!(app.mode, Mode::View, "{}", app.status_message);
        assert!(shows(&app, "taken-not"));
        assert_eq!(get_from_keyring("taken-not").unwrap(), "s3cret-password");
        assert_eq!(record_for("taken-not").unwrap().details.username, "me@example.com");
        assert!(get_from_keyring("gmail").is_err());
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.mode, Mode::List);
        let listed: Vec<&str> = app.password_list.iter().map(|entry| entry.app_name.as_str()).collect();
        assert_eq!(listed, ["taken", "taken-not"]);
    }

    #[test]
    fn only_a_web_page_is_opened() {
        let mut app = app_viewing_gmail();
        press(&mut app, KeyCode::Char('o'));
        // The tests have no browser, and what is missing is only that.
        assert!(app.status_message.contains("the browser"), "{}", app.status_message);

        for (address, answer) in [("file:///etc/passwd", "is not a web page"), ("", "no address")] {
            let change = crate::app::details::DetailsChange { url: Some(address.into()), ..Default::default() };
            app.viewed_record = Some(change_details("gmail", change).unwrap());
            press(&mut app, KeyCode::Char('o'));
            assert!(app.status_message.contains(answer), "{}", app.status_message);
        }
    }
}
