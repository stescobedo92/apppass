//! The synchronisation screen: the vault and a file are brought to the same state.

use super::{App, Mode};
use crate::app::display::printable;
use crate::app::error::{AppError, AppResult};
use crate::app::keyring::get_from_keyring;
use crate::app::sync::{is_there, synchronise, Report};
use crate::ui::ui_render::{render_input_field, render_scrolling, wrapped};
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    widgets::{Block, Borders, List, ListItem, Paragraph, Wrap},
    Frame,
};
use std::io;
use zeroize::Zeroizing;

impl App {
    pub(super) fn open_sync(&mut self) {
        self.leave_sync();
        self.sync_passphrase_from_entry = false;
        self.mode = Mode::Sync;
    }

    fn leave_sync(&mut self) {
        self.leave_file_form_fields();
        self.current_master_input.clear();
        self.synced.clear();
        self.selected_line = 0;
        self.status_message.clear();
    }

    pub(super) fn handle_sync_key(&mut self, key: KeyEvent) -> io::Result<()> {
        let field_count = if self.sync_passphrase_from_entry { 2 } else { 3 };
        match key.code {
            KeyCode::Esc => {
                self.leave_sync();
                self.mode = Mode::Menu;
            }
            KeyCode::Tab => self.active_input = (self.active_input + 1) % field_count,
            KeyCode::BackTab => self.active_input = (self.active_input + field_count - 1) % field_count,
            KeyCode::Up => self.selected_line = self.selected_line.saturating_sub(1),
            KeyCode::Down if self.selected_line + 1 < self.synced.len() => self.selected_line += 1,
            KeyCode::F(2) if !self.sync_passphrase_from_entry => self.reveal = !self.reveal,
            KeyCode::F(6) => {
                self.sync_passphrase_from_entry = !self.sync_passphrase_from_entry;
                self.password_input.clear();
                self.current_master_input.clear();
                self.reveal = false;
                if self.active_input >= 2 {
                    self.active_input = 1;
                }
                self.status_message.clear();
            }
            KeyCode::F(5) => self.synchronise(true),
            KeyCode::Enter => self.synchronise(false),
            _ => {
                let field = match self.active_input {
                    0 => &mut self.app_name_input,
                    1 => &mut self.password_input,
                    _ => &mut self.current_master_input,
                };
                field.edit(key);
            }
        }
        Ok(())
    }

    fn synchronise(&mut self, dry_run: bool) {
        let path = self.app_name_input.value.clone();
        if path.is_empty() {
            self.status_message = "✗ Type the path of the file".to_string();
            return;
        }
        self.synced.clear();
        self.selected_line = 0;
        self.status_message = match self.report_of(&path, dry_run) {
            Ok(report) => {
                self.synced = lines_of(&report);
                if !dry_run {
                    // What it was for is done.
                    self.password_input.clear();
                    self.current_master_input.clear();
                }
                summary_of(&report, &path, dry_run)
            }
            Err(e) => format!("✗ Error: {e}"),
        };
    }

    fn report_of(&self, path: &str, dry_run: bool) -> AppResult<Report> {
        let passphrase = if self.sync_passphrase_from_entry {
            let entry = self.password_input.value.trim();
            if entry.is_empty() {
                return Err(AppError::InvalidInput("type the vault entry holding the passphrase".to_string()));
            }
            Zeroizing::new(get_from_keyring(entry)?)
        } else {
            let typed = Zeroizing::new(self.password_input.value.clone());
            // A mistake in the passphrase of a new file would lock the others out of it.
            if !is_there(path)? && !dry_run && *typed != self.current_master_input.value {
                return Err(AppError::InvalidInput(
                    "there is no such file yet, and the passphrase for it is not the same in both fields".to_string(),
                ));
            }
            typed
        };
        synchronise(path, &passphrase, dry_run)
    }
}

fn lines_of(report: &Report) -> Vec<String> {
    let done = report.outcomes.iter().map(|(name, outcome)| {
        let (what, detail) = outcome.describe();
        format!("  {what:<11}{}{detail}", printable(name))
    });
    let left_out = report.left_out.iter().map(|(name, why)| format!("  left out   {}  ({why})", printable(name)));
    done.chain(left_out).collect()
}

fn summary_of(report: &Report, path: &str, dry_run: bool) -> String {
    let mut summary = match (dry_run, report.outcomes.is_empty()) {
        (true, true) => "Nothing was changed: there is nothing to do".to_string(),
        (true, false) => "Nothing was changed. That is what it would do".to_string(),
        (false, _) if !report.left_out.is_empty() => format!(
            "! {} of the entries of the file could not be stored here, and stay in the file",
            report.left_out.len()
        ),
        (false, _) => format!("✓ The vault and '{}' are the same", printable(path)),
    };
    if report.diverged {
        summary.push_str(
            ". The file does not come from the last one that was used here, so nothing was deleted because of it",
        );
    }
    summary
}

pub fn render(f: &mut Frame, area: Rect, app: &App) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Length(3), Constraint::Min(3)])
        .split(area);
    let second_row = if app.sync_passphrase_from_entry {
        vec![rows[1]]
    } else {
        Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(rows[1])
            .to_vec()
    };

    render_input_field(
        f,
        rows[0],
        &app.app_name_input,
        "File, in a folder that your computers share",
        app.active_input == 0,
        true,
    );
    if app.sync_passphrase_from_entry {
        render_input_field(
            f,
            second_row[0],
            &app.password_input,
            "Vault entry holding the passphrase (F6: type passphrase instead)",
            app.active_input == 1,
            true,
        );
    } else {
        render_input_field(
            f,
            second_row[0],
            &app.password_input,
            "Its passphrase (F2: show/hide | F6: use vault entry)",
            app.active_input == 1,
            app.reveal,
        );
        render_input_field(
            f,
            second_row[1],
            &app.current_master_input,
            "The same again, if the file is new",
            app.active_input == 2,
            app.reveal,
        );
    }

    if app.synced.is_empty() {
        let info = Paragraph::new(
            "What is new or changed on each side goes to the other, and what was deleted on one goes to the trash of \
             the other. The file is encrypted with the passphrase, which is the same on all your computers. \
             F5 only says what it would do; F6 switches between typing a passphrase and reading it from a vault entry.",
        )
        .style(Style::default().fg(Color::Cyan))
        .block(Block::default().borders(Borders::ALL).title("Info"))
        .wrap(Wrap { trim: false });
        f.render_widget(info, rows[2]);
    } else {
        let items = app.synced.iter().enumerate().map(|(row, line)| {
            let style = Style::default().fg(Color::White);
            let style = if row == app.selected_line { style.add_modifier(Modifier::BOLD) } else { style };
            ListItem::new(wrapped(line, usize::from(area.width).saturating_sub(2)).join("\n")).style(style)
        });
        let list = List::new(items).block(Block::default().borders(Borders::ALL).title("What it did (↑↓)"));
        render_scrolling(f, rows[2], list, app.selected_line, app);
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{choose, fresh_app, idle_for, press, shows, type_text};
    use super::super::{App, MenuItem, Mode};
    use crate::app::index::Kind;
    use crate::app::keyring::{create_password, get_from_keyring};
    use crate::app::teststore::TempPath;
    use crossterm::event::KeyCode;

    const PASSPHRASE: &str = "a passphrase for the file";

    fn typed(app: &mut App, file: &TempPath, passphrase: &str, again: &str) {
        choose(app, MenuItem::Sync);
        assert_eq!(app.mode, Mode::Sync);
        type_text(app, file.as_str());
        press(app, KeyCode::Tab);
        type_text(app, passphrase);
        press(app, KeyCode::Tab);
        type_text(app, again);
    }

    #[test]
    fn two_vaults_have_the_same_after_synchronising_with_a_file() {
        let file = TempPath::new("ui-sync");
        let mut app = fresh_app();
        create_password("gmail", "s3cret-password", Kind::Custom).unwrap();
        typed(&mut app, &file, PASSPHRASE, PASSPHRASE);
        press(&mut app, KeyCode::Enter);
        assert!(app.status_message.starts_with('✓'), "{}", app.status_message);
        assert!(shows(&app, "sent") && shows(&app, "gmail") && !shows(&app, "s3cret-password"));

        // Another computer.
        let mut app = fresh_app();
        typed(&mut app, &file, PASSPHRASE, "");
        press(&mut app, KeyCode::Enter);

        assert!(app.status_message.starts_with('✓'), "{}", app.status_message);
        assert!(shows(&app, "received"));
        assert_eq!(get_from_keyring("gmail").unwrap(), "s3cret-password");
    }

    #[test]
    fn a_new_file_is_not_made_with_a_passphrase_that_was_typed_once() {
        let file = TempPath::new("ui-sync-once");
        let mut app = fresh_app();
        create_password("gmail", "s3cret-password", Kind::Custom).unwrap();

        typed(&mut app, &file, PASSPHRASE, "a passphrase for the fiel");
        press(&mut app, KeyCode::Enter);

        assert!(app.status_message.starts_with('✗'), "{}", app.status_message);
        assert!(!std::path::Path::new(file.as_str()).exists());
        assert!(!shows(&app, PASSPHRASE), "it is masked");
    }

    #[test]
    fn what_it_would_do_can_be_seen_before() {
        let file = TempPath::new("ui-sync-dry");
        let mut app = fresh_app();
        create_password("gmail", "s3cret-password", Kind::Custom).unwrap();

        typed(&mut app, &file, PASSPHRASE, "");
        press(&mut app, KeyCode::F(5));

        assert!(shows(&app, "gmail") && app.status_message.contains("Nothing was changed"), "{}", app.status_message);
        assert!(!std::path::Path::new(file.as_str()).exists());
    }

    #[test]
    fn a_file_of_something_else_is_not_written_over() {
        let file = TempPath::new("ui-sync-other");
        std::fs::write(file.as_str(), "a letter").unwrap();
        let mut app = fresh_app();
        create_password("gmail", "s3cret-password", Kind::Custom).unwrap();

        typed(&mut app, &file, PASSPHRASE, PASSPHRASE);
        press(&mut app, KeyCode::Enter);

        assert!(app.status_message.starts_with('✗'), "{}", app.status_message);
        assert_eq!(std::fs::read(file.as_str()).unwrap(), b"a letter");
    }

    #[test]
    fn what_was_typed_is_forgotten_on_leaving_and_when_left_alone() {
        let file = TempPath::new("ui-sync-left");
        let mut app = fresh_app();
        typed(&mut app, &file, PASSPHRASE, PASSPHRASE);
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.mode, Mode::Menu);
        assert!(app.password_input.value.is_empty() && app.current_master_input.value.is_empty());

        typed(&mut app, &file, PASSPHRASE, PASSPHRASE);
        idle_for(&mut app, 300);
        assert!(app.password_input.value.is_empty() && app.current_master_input.value.is_empty());
    }
}
