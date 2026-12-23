//! Security Hub (`Mode::MasterPassword`, `Mode::RecoveryCodeShown`, `Mode::Recover`)
//! and Vault Doctor (`Mode::Doctor`).

use super::{strength, App, Mode, Pending};
use crate::app::biometric;
use crate::app::display::printable;
use crate::app::keyring::{adopt, diagnose, record_for, repair, Health};
use crate::app::lock;
use crate::app::recovery;
use crate::app::seal;
use crate::ui::ui_render::{render_input_field, render_scrolling};
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    widgets::{Block, Borders, List, ListItem, Paragraph, Wrap},
    Frame,
};
use std::io;

impl App {
    pub(super) fn open_master_password(&mut self) {
        self.current_master_input.clear();
        self.leave_file_form_fields();
        self.status_message.clear();
        self.mode = Mode::MasterPassword;
    }

    /// Handles keys in the security hub (master password, recovery code, biometrics, doctor).
    pub(super) fn handle_master_password_key(&mut self, key: KeyEvent) -> io::Result<()> {
        let protected = lock::is_protected().unwrap_or(false);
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
            KeyCode::F(5) => {
                if !protected {
                    self.status_message = "Set a master password first before generating a recovery code".to_string();
                } else if self.current_master_is_right() {
                    let code = recovery::new_code();
                    match lock::set_recovery_code(&code) {
                        Ok(()) => {
                            self.current_master_input.clear();
                            self.leave_file_form_fields();
                            self.recovery_shown = Some(code);
                            self.status_message = "✓ Recovery code created — write it down on paper now".to_string();
                            self.mode = Mode::RecoveryCodeShown;
                        }
                        Err(e) => self.status_message = format!("✗ Error: {e}"),
                    }
                }
            }
            KeyCode::F(6) => {
                if !protected {
                    self.status_message = "Set a master password first before enabling Windows Hello".to_string();
                } else if self.current_master_is_right() {
                    if lock::has_biometrics().unwrap_or(false) {
                        self.ask(Pending::RemoveBiometrics);
                    } else {
                        match lock::set_biometrics() {
                            Ok(()) => {
                                self.current_master_input.clear();
                                self.status_message = format!("✓ {} now opens this vault", biometric::CALLED);
                            }
                            Err(e) => self.status_message = format!("✗ Error: {e}"),
                        }
                    }
                }
            }
            KeyCode::F(7) => {
                self.current_master_input.clear();
                self.leave_file_form_fields();
                self.open_doctor(Mode::MasterPassword);
            }
            KeyCode::F(8) => {
                if !protected {
                    self.status_message = "The vault has no master password to remove".to_string();
                } else if self.current_master_is_right() {
                    self.ask(Pending::RemoveMasterPassword);
                }
            }
            KeyCode::F(9) => {
                if !protected {
                    self.status_message = "The vault has no master password or recovery code".to_string();
                } else if !lock::has_recovery_code().unwrap_or(false) {
                    self.status_message = "The vault has no recovery code to remove".to_string();
                } else if self.current_master_is_right() {
                    self.ask(Pending::RemoveRecoveryCode);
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
                    lock::change_master_password(&self.password_input.value)
                } else {
                    lock::protect(&self.password_input.value)
                };
                match done {
                    Ok(()) => {
                        self.current_master_input.clear();
                        self.leave_file_form_fields();
                        self.status_message = if protected {
                            "✓ The master password was changed".to_string()
                        } else {
                            "✓ The vault has a master password now, and everything in it is stored encrypted. Press \
                             F5 to create a recovery code, or run `apppass master-password recovery-code`"
                                .to_string()
                        };
                    }
                    Err(e) => self.status_message = format!("✗ Error: {}", e),
                }
            }
            _ => field.edit(key),
        }
        Ok(())
    }

    /// Whether the current master password was typed in its field. Says so if it was not.
    pub(super) fn current_master_is_right(&mut self) -> bool {
        match lock::verify(&self.current_master_input.value) {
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

    // --- Recovery Code Display (Mode::RecoveryCodeShown) --------------------------------------

    pub(super) fn handle_recovery_code_shown_key(&mut self, key: KeyEvent) -> io::Result<()> {
        match key.code {
            KeyCode::Esc | KeyCode::Enter => {
                self.recovery_shown = None;
                self.status_message.clear();
                self.mode = Mode::MasterPassword;
            }
            KeyCode::Char('c') => {
                if let Some(code) = self.recovery_shown.take() {
                    let note = self.copy(&code);
                    self.status_message = format!("✓ Recovery code copied. {note}");
                    self.recovery_shown = Some(code);
                }
            }
            _ => {}
        }
        Ok(())
    }

    // --- Recover Locked Vault (Mode::Recover) -------------------------------------------------

    pub(super) fn open_recover(&mut self) {
        self.current_master_input.clear();
        self.leave_file_form_fields();
        self.status_message.clear();
        self.mode = Mode::Recover;
    }

    pub(super) fn handle_recover_key(&mut self, key: KeyEvent) -> io::Result<()> {
        let field = match self.active_input {
            0 => &mut self.current_master_input,
            1 => &mut self.password_input,
            _ => &mut self.app_name_input,
        };
        match key.code {
            KeyCode::Esc => {
                self.current_master_input.clear();
                self.leave_file_form_fields();
                self.mode = Mode::Unlock;
            }
            KeyCode::Tab | KeyCode::BackTab => {
                let delta = if key.code == KeyCode::BackTab { 2 } else { 1 };
                self.active_input = (self.active_input + delta) % 3;
            }
            KeyCode::F(2) => self.reveal = !self.reveal,
            KeyCode::Enter => {
                if self.password_input.value != self.app_name_input.value {
                    self.status_message = "✗ The two new master password fields do not match".to_string();
                    return Ok(());
                }
                if let Err(e) = seal::check_new_password("master password", &self.password_input.value) {
                    self.status_message = format!("✗ Error: {e}");
                    return Ok(());
                }
                let code = match recovery::typed(&self.current_master_input.value) {
                    Ok(code) => code,
                    Err(e) => {
                        self.status_message = format!("✗ Error: {e}");
                        return Ok(());
                    }
                };
                if let Err(e) = lock::unlock_with_recovery_code(&code) {
                    self.status_message = format!("✗ Error: {e}");
                    return Ok(());
                }
                match lock::change_master_password_after_recovery(&self.password_input.value) {
                    Ok(()) => {
                        self.current_master_input.clear();
                        self.leave_file_form_fields();
                        self.prepare();
                        self.selected_menu = 0;
                        self.mode = Mode::Menu;
                        self.status_message = "✓ Vault recovered and master password replaced".to_string();
                    }
                    Err(e) => {
                        lock::lock();
                        self.status_message = format!("✗ Error: {e}");
                    }
                }
            }
            _ => field.edit(key),
        }
        Ok(())
    }

    // --- Vault Doctor (Mode::Doctor) ----------------------------------------------------------

    pub(super) fn open_doctor(&mut self, back: Mode) {
        self.back = back;
        self.is_editing = false;
        self.app_name_input.clear();
        self.load_doctor();
        self.mode = Mode::Doctor;
    }

    pub(super) fn load_doctor(&mut self) {
        match diagnose() {
            Ok(results) => {
                self.doctor_rows = results
                    .into_iter()
                    .map(|(name, health)| {
                        let (desc, ok) = describe_health(&health);
                        (name, desc, ok)
                    })
                    .collect();
                self.selected_doctor = self.selected_doctor.min(self.doctor_rows.len().saturating_sub(1));
            }
            Err(e) => {
                self.doctor_rows.clear();
                self.selected_doctor = 0;
                self.status_message = format!("✗ Error: {e}");
            }
        }
    }

    pub(super) fn run_doctor_repair(&mut self) {
        match repair() {
            Ok(removed) => {
                let count = removed.len();
                self.load_doctor();
                self.status_message = if count == 0 {
                    "✓ Nothing missing to repair".to_string()
                } else {
                    format!("✓ Removed {count} missing entries from the vault list")
                };
            }
            Err(e) => self.status_message = format!("✗ Error: {e}"),
        }
    }

    pub(super) fn handle_doctor_key(&mut self, key: KeyEvent) -> io::Result<()> {
        if self.is_editing {
            match key.code {
                KeyCode::Esc => {
                    self.is_editing = false;
                    self.app_name_input.clear();
                    self.status_message.clear();
                }
                KeyCode::Enter => {
                    let name = self.app_name_input.value.clone();
                    match adopt(&name) {
                        Ok(()) => {
                            self.is_editing = false;
                            self.app_name_input.clear();
                            self.load_doctor();
                            self.status_message = format!("✓ '{}' was adopted into the vault list", printable(&name));
                        }
                        Err(e) => self.status_message = format!("✗ Error: {e}"),
                    }
                }
                _ => self.app_name_input.edit(key),
            }
            return Ok(());
        }

        match key.code {
            KeyCode::Esc => {
                self.doctor_rows.clear();
                self.status_message.clear();
                self.mode = self.back;
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.selected_doctor = self.selected_doctor.saturating_sub(1);
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if self.selected_doctor + 1 < self.doctor_rows.len() {
                    self.selected_doctor += 1;
                }
            }
            KeyCode::Enter => {
                if let Some((name, _, _)) = self.doctor_rows.get(self.selected_doctor).cloned() {
                    if record_for(&name).is_ok() {
                        self.view(&name, Mode::Doctor);
                    }
                }
            }
            KeyCode::Char('r') => {
                if self.doctor_rows.iter().any(|(_, desc, ok)| !ok && desc.contains("missing")) {
                    self.ask(Pending::RepairVault);
                } else {
                    self.status_message = "No missing entries to remove".to_string();
                }
            }
            KeyCode::Char('a') => {
                self.app_name_input.clear();
                self.is_editing = true;
                self.status_message = "Type the name of an unlisted entry in the credential store to adopt".to_string();
            }
            _ => {}
        }
        Ok(())
    }
}

fn describe_health(health: &Health) -> (String, bool) {
    match health {
        Health::Ok => ("ok".to_string(), true),
        Health::Weak(why) => (format!("weak ({why})"), false),
        Health::Missing => ("missing password in credential store (r: repair)".to_string(), false),
        Health::Recoverable(n) => (format!("missing password, {n} previous passwords kept"), false),
        Health::KeepsSecrets(n) => (format!("missing password, {n} secrets kept"), false),
        Health::LostSecrets(names) => (format!("missing secrets: {}", names.join(", ")), false),
        Health::Unreadable(err) => (format!("unreadable: {err}"), false),
    }
}

pub fn render_master_password(f: &mut Frame, area: Rect, app: &App) {
    let protected = lock::is_protected().unwrap_or(false);
    let mut fields: Vec<(&super::InputField, &str)> = Vec::new();
    if protected {
        fields.push((&app.current_master_input, "Current master password (needed for any change)"));
    }
    fields.push((&app.password_input, "New master password (F2: show/hide)"));
    fields.push((&app.app_name_input, "The same again"));

    let mut constraints = vec![Constraint::Length(3); fields.len()];
    constraints.extend([Constraint::Length(3), Constraint::Min(3)]);
    let chunks = Layout::default().direction(Direction::Vertical).constraints(constraints).margin(1).split(area);

    for (number, (input, title)) in fields.iter().enumerate() {
        render_input_field(f, chunks[number], input, title, app.active_input == number, app.reveal);
    }

    strength::render_bar(f, chunks[fields.len()], &app.password_input.value, &[]);

    let has_recovery = protected && lock::has_recovery_code().unwrap_or(false);
    let has_bio = protected && lock::has_biometrics().unwrap_or(false);
    let bio_status = if has_bio {
        "Enabled (F6: remove)"
    } else if biometric::is_available() {
        "Available (F6: enable)"
    } else {
        "Not available on this system"
    };
    let info_text = if protected {
        format!(
            "ℹ️  Security Hub (Vault is PROTECTED)\n\
             Recovery code: {} | {}: {}\n\
             Type current password in field 1 + new one twice to change, or:\n\
             F5: generate recovery code | F9: remove recovery code | F8: remove master password | F7: Doctor",
            if has_recovery { "Set (F5: replace)" } else { "Not set (F5: create)" },
            biometric::CALLED,
            bio_status
        )
    } else {
        "ℹ️  Security Hub (Vault has NO master password)\n\
         Without one, whatever runs as you can read the credential store.\n\
         Type a master password (at least 8 chars) twice to encrypt everything.\n\
         F7: open Vault Doctor (check credential store health & adopt unlisted entries)."
            .to_string()
    };
    let info = Paragraph::new(info_text)
        .style(Style::default().fg(Color::Cyan))
        .block(Block::default().borders(Borders::ALL).title("Info"))
        .wrap(Wrap { trim: false });
    f.render_widget(info, chunks[fields.len() + 1]);
}

pub fn render_recovery_code_shown(f: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(5), Constraint::Min(3)])
        .margin(1)
        .split(area);

    let code = app.recovery_shown.as_ref().map_or("", |c| c.as_str());
    let code_box = Paragraph::new(format!("\n{code}"))
        .style(Style::default().fg(Color::Green).add_modifier(Modifier::BOLD))
        .alignment(Alignment::Center)
        .block(Block::default().title("Vault Recovery Code").borders(Borders::ALL));
    f.render_widget(code_box, chunks[0]);

    let info = Paragraph::new(
        "Write this recovery code on paper and store it somewhere safe.\n\
         It opens the vault if you forget the master password, and it will NOT be shown again.\n\
         Press c to copy it, or Enter / Esc once you have written it down.",
    )
    .style(Style::default().fg(Color::Cyan))
    .block(Block::default().title("Important").borders(Borders::ALL))
    .wrap(Wrap { trim: false });
    f.render_widget(info, chunks[1]);
}

pub fn render_recover(f: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Min(0),
        ])
        .margin(1)
        .split(area);

    render_input_field(
        f,
        chunks[0],
        &app.current_master_input,
        "Recovery code (30 chars, e.g. 7K3QD-0XV9M-...)",
        app.active_input == 0,
        app.reveal,
    );
    render_input_field(
        f,
        chunks[1],
        &app.password_input,
        "New master password (F2: show/hide)",
        app.active_input == 1,
        app.reveal,
    );
    render_input_field(f, chunks[2], &app.app_name_input, "The same again", app.active_input == 2, app.reveal);
    strength::render_bar(f, chunks[3], &app.password_input.value, &[]);

    let info = Paragraph::new(
        "ℹ️  Recover Vault\n\
         Type your 30-character recovery code and choose a new master password.",
    )
    .style(Style::default().fg(Color::Cyan))
    .block(Block::default().title("Info").borders(Borders::ALL))
    .wrap(Wrap { trim: false });
    f.render_widget(info, chunks[4]);
}

pub fn render_doctor(f: &mut Frame, area: Rect, app: &App) {
    let adopt_height = if app.is_editing { 3 } else { 0 };
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(3), Constraint::Length(adopt_height), Constraint::Length(4)])
        .margin(1)
        .split(area);

    let issues = app.doctor_rows.iter().filter(|(_, _, ok)| !ok).count();
    let title = format!("Vault Doctor ({} checked, {} issues)", app.doctor_rows.len(), issues);
    let block = Block::default().title(title).borders(Borders::ALL);

    if app.doctor_rows.is_empty() {
        let empty = Paragraph::new("No entries listed in the vault. Press a to adopt an unlisted credential.")
            .style(Style::default().fg(Color::Yellow))
            .alignment(Alignment::Center)
            .block(block);
        f.render_widget(empty, chunks[0]);
    } else {
        let items = app.doctor_rows.iter().enumerate().map(|(row, (name, desc, ok))| {
            let style = if row == app.selected_doctor {
                Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD)
            } else if *ok {
                Style::default().fg(Color::Green)
            } else {
                Style::default().fg(Color::Yellow)
            };
            let icon = if *ok { "✓" } else { "!" };
            ListItem::new(format!("  {icon} {} — {desc}", printable(name))).style(style)
        });
        render_scrolling(f, chunks[0], List::new(items).block(block), app.selected_doctor, app);
    }

    if app.is_editing {
        render_input_field(f, chunks[1], &app.app_name_input, "Name of unlisted credential to adopt", true, true);
    }

    let info = Paragraph::new("Enter: open entry | r: remove confirmed missing entries | a: adopt unlisted credential")
        .style(Style::default().fg(Color::Gray))
        .block(Block::default().title("Info").borders(Borders::ALL))
        .wrap(Wrap { trim: false });
    f.render_widget(info, chunks[2]);
}
