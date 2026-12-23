//! Settings & automatic backup configuration screen (`Mode::Settings`).

use super::{App, Mode};
use crate::app::settings::Setting;
use crate::ui::ui_render::{render_input_field, render_scrolling};
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    widgets::{Block, Borders, List, ListItem, Paragraph, Wrap},
    Frame,
};
use std::io;

impl App {
    pub(super) fn open_settings(&mut self) {
        self.app_name_input.clear();
        self.is_editing = false;
        self.selected_setting = self.selected_setting.min(Setting::ALL.len() - 1);
        self.status_message.clear();
        self.mode = Mode::Settings;
    }

    fn selected_setting_item(&self) -> Setting {
        Setting::ALL[self.selected_setting.min(Setting::ALL.len() - 1)]
    }

    pub(super) fn handle_settings_key(&mut self, key: KeyEvent) -> io::Result<()> {
        if self.is_editing {
            match key.code {
                KeyCode::Esc => {
                    self.is_editing = false;
                    self.app_name_input.clear();
                    self.status_message = "Cancelled: setting unchanged".to_string();
                }
                KeyCode::Enter => {
                    let setting = self.selected_setting_item();
                    let typed = self.app_name_input.value.trim().to_string();
                    let result = if typed.is_empty() {
                        setting.reset().map(|()| setting.default_value())
                    } else {
                        setting.set(&typed)
                    };
                    match result {
                        Ok(value) => {
                            self.load_settings();
                            self.is_editing = false;
                            self.app_name_input.clear();
                            self.status_message = if typed.is_empty() {
                                format!("✓ '{}' reset to default ({value})", setting.name())
                            } else {
                                format!("✓ {} = {value} (saved)", setting.name())
                            };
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
                self.status_message.clear();
                self.mode = Mode::Menu;
            }
            KeyCode::Up | KeyCode::Char('k') => {
                self.selected_setting = self.selected_setting.saturating_sub(1);
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if self.selected_setting + 1 < Setting::ALL.len() {
                    self.selected_setting += 1;
                }
            }
            KeyCode::Home => self.selected_setting = 0,
            KeyCode::End => self.selected_setting = Setting::ALL.len() - 1,
            KeyCode::Enter | KeyCode::Char('e') => {
                let setting = self.selected_setting_item();
                self.app_name_input.set(setting.value());
                self.is_editing = true;
                self.status_message =
                    format!("Editing '{}'. Leave empty to reset to default, or Esc to cancel", setting.name());
            }
            KeyCode::Char(' ') => {
                let setting = self.selected_setting_item();
                if matches!(setting, Setting::Symbols | Setting::NoAmbiguous) {
                    let next = if setting.value() == "off" { "on" } else { "off" };
                    match setting.set(next) {
                        Ok(value) => {
                            self.load_settings();
                            self.status_message = format!("✓ {} = {value}", setting.name());
                        }
                        Err(e) => self.status_message = format!("✗ Error: {e}"),
                    }
                }
            }
            KeyCode::Char('r') | KeyCode::F(8) => {
                let setting = self.selected_setting_item();
                match setting.reset() {
                    Ok(()) => {
                        self.load_settings();
                        self.status_message =
                            format!("✓ '{}' reset to default ({})", setting.name(), setting.default_value());
                    }
                    Err(e) => self.status_message = format!("✗ Error: {e}"),
                }
            }
            #[cfg(feature = "console")]
            KeyCode::Char('b') | KeyCode::F(5) => self.run_backup_now(),
            _ => {}
        }
        Ok(())
    }

    #[cfg(feature = "console")]
    fn run_backup_now(&mut self) {
        use crate::app::backup::{self, Outcome};
        use crate::app::display::printable;
        use crate::app::password::get_password_for_specify_app;
        use crate::app::settings::{backup_folder, backup_keep, backup_passphrase};
        use zeroize::Zeroizing;

        let Some(folder) = backup_folder() else {
            self.status_message =
                "✗ Set 'backup-folder' first (choose backup-folder below and press Enter)".to_string();
            return;
        };
        let Some(entry) = backup_passphrase() else {
            self.status_message =
                "✗ Set 'backup-passphrase' first (the entry whose password encrypts copies)".to_string();
            return;
        };
        let passphrase = match get_password_for_specify_app(&entry) {
            Ok(pw) => Zeroizing::new(pw),
            Err(e) => {
                self.status_message = format!("✗ Error reading '{}': {e}", printable(&entry));
                return;
            }
        };
        self.status_message = match backup::make(&folder, &passphrase, backup_keep()) {
            Ok(Outcome::Empty) => "Nothing to copy: the vault has no permanent passwords".to_string(),
            Ok(Outcome::Unchanged(path)) => {
                format!("✓ Vault unchanged since the last copy '{}'", printable(&path))
            }
            Ok(Outcome::Made { path, summary, deleted, .. }) => format!(
                "✓ {} passwords backed up to '{}' (old copies deleted: {})",
                summary.exported,
                printable(&path),
                deleted
            ),
            Err(e) => format!("✗ Error: {e}"),
        };
    }
}

pub fn render(f: &mut Frame, area: Rect, app: &App) {
    let edit_height = if app.is_editing { 3 } else { 0 };
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(5), Constraint::Length(edit_height), Constraint::Length(6)])
        .margin(1)
        .split(area);

    let items: Vec<ListItem> = Setting::ALL
        .iter()
        .enumerate()
        .map(|(idx, setting)| {
            let value = setting.value();
            let marker = if value == setting.default_value() { "  (default)" } else { "" };
            let style = if idx == app.selected_setting {
                Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::White)
            };
            ListItem::new(format!("  {:<19} = {}{}", setting.name(), value, marker)).style(style)
        })
        .collect();

    let list = List::new(items).block(
        Block::default()
            .title("Settings (Enter: edit | Space: toggle switch | r/F8: reset)")
            .borders(Borders::ALL)
            .style(Style::default().fg(Color::White)),
    );
    render_scrolling(f, chunks[0], list, app.selected_setting, app);

    let selected = app.selected_setting_item();
    if app.is_editing {
        let title = format!("New value for '{}' (empty resets to default)", selected.name());
        render_input_field(f, chunks[1], &app.app_name_input, &title, true, true);
    }

    let mut info_text =
        format!("ℹ️  {}: {}\nDefault: {}", selected.name(), selected.describe(), selected.default_value());
    if selected == Setting::AutoLock {
        info_text.push_str(
            "\nIn a vault with a master password it locks and asks for it; without one the interface closes.",
        );
    }
    #[cfg(feature = "console")]
    if matches!(
        selected,
        Setting::BackupFolder | Setting::BackupPassphrase | Setting::BackupEvery | Setting::BackupKeep
    ) {
        info_text.push_str("\nPress b or F5 to save an encrypted backup right now.");
    }
    let info = Paragraph::new(info_text)
        .style(Style::default().fg(Color::Cyan))
        .block(Block::default().title("Setting Info").borders(Borders::ALL))
        .wrap(Wrap { trim: false });
    f.render_widget(info, chunks[2]);
}
