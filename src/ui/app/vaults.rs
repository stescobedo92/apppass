//! The vaults screen: to work in another one, create it, or delete it.

use super::{App, Mode, Pending};
use crate::app::{keyring, lock, vaults};
use crate::ui::ui_render::{render_input_field, render_scrolling};
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    widgets::{Block, Borders, List, ListItem},
    Frame,
};
use std::io;

pub(super) fn in_use() -> String {
    vaults::current().unwrap_or_else(|| vaults::DEFAULT.to_string())
}

impl App {
    /// Opens the list of vaults, from the menu or because the one in use is locked.
    pub(super) fn open_vaults(&mut self) {
        self.leave_file_form_fields();
        self.is_editing = false;
        self.status_message.clear();
        match vaults::names() {
            Ok(names) => {
                self.vault_list = std::iter::once(vaults::DEFAULT.to_string()).chain(names).collect();
                self.select_vault(&in_use());
                self.mode = Mode::Vaults;
            }
            Err(e) => self.status_message = format!("✗ Error: {e}"),
        }
    }

    fn select_vault(&mut self, name: &str) {
        self.selected_vault = self.vault_list.iter().position(|known| known == name).unwrap_or(0);
    }

    pub(super) fn handle_vaults_key(&mut self, key: KeyEvent) -> io::Result<()> {
        if self.is_editing {
            match key.code {
                KeyCode::Esc => self.open_vaults(),
                KeyCode::Enter => self.create_vault(),
                _ => self.app_name_input.edit(key),
            }
            return Ok(());
        }
        match key.code {
            KeyCode::Esc => self.leave_vaults(),
            KeyCode::Up | KeyCode::Char('k') => self.selected_vault = self.selected_vault.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') if self.selected_vault + 1 < self.vault_list.len() => {
                self.selected_vault += 1;
            }
            KeyCode::Char('n') => {
                self.app_name_input.clear();
                self.status_message.clear();
                self.is_editing = true;
            }
            KeyCode::Char('x') | KeyCode::Delete => {
                if let Some(target) = self.vault_list.get(self.selected_vault).cloned() {
                    if target == vaults::DEFAULT {
                        self.status_message = "✗ The default vault cannot be deleted".to_string();
                    } else if target != in_use() || lock::is_locked().unwrap_or(true) {
                        self.status_message = format!("Open and unlock '{target}' first (Enter) before deleting it");
                    } else {
                        let entries = keyring::records().map_or(0, |records| records.len());
                        self.ask(Pending::DestroyVault { name: target, entries });
                    }
                }
            }
            KeyCode::Enter => {
                if let Some(name) = self.vault_list.get(self.selected_vault).cloned() {
                    self.work_in(&name);
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn leave_vaults(&mut self) {
        self.status_message.clear();
        self.mode = if lock::is_locked().unwrap_or(true) { Mode::Unlock } else { Mode::Menu };
    }

    fn create_vault(&mut self) {
        let name = self.app_name_input.value.clone();
        match vaults::create(&name) {
            Ok(had_something) => {
                self.open_vaults();
                self.select_vault(&name);
                self.status_message = format!("✓ The vault '{name}' was created. Enter goes to it");
                if had_something {
                    self.status_message.push_str(". There was already something stored for it, and it has it again");
                }
            }
            Err(e) => self.status_message = format!("✗ Error: {e}"),
        }
    }

    /// Goes to the vault `name`, as if the interface had been started on it. Nothing of the one
    /// before stays in memory, its key included.
    fn work_in(&mut self, name: &str) {
        if in_use() == name {
            return self.leave_vaults();
        }
        match vaults::select(name) {
            Ok(()) => {
                self.forget_secrets();
                self.selected_menu = 0;
                (self.mode, self.status_message) = super::first_screen();
                if self.mode == Mode::Menu {
                    self.prepare();
                    self.status_message = format!("✓ This is the vault '{name}'");
                }
            }
            Err(e) => self.status_message = format!("✗ Error: {e}"),
        }
    }
}

pub fn render(f: &mut Frame, area: Rect, app: &App) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(3), Constraint::Length(if app.is_editing { 3 } else { 0 })])
        .split(area);
    let current = in_use();
    let items = app.vault_list.iter().enumerate().map(|(row, name)| {
        let style = if row == app.selected_vault {
            Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::White)
        };
        ListItem::new(format!("  {name}{}  ", if *name == current { "  (in use)" } else { "" })).style(style)
    });
    let title = "Vaults: each has its own passwords, settings and master password";
    let list = List::new(items).block(Block::default().title(title).borders(Borders::ALL));
    render_scrolling(f, rows[0], list, app.selected_vault, app);
    if app.is_editing {
        let title = "Name of the new vault (small letters, digits, - and _)";
        render_input_field(f, rows[1], &app.app_name_input, title, true, true);
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{choose, fresh_app, press, shows, type_text, unlocked_app, MASTER};
    use super::super::{App, MenuItem, Mode};
    use crate::app::index::Kind;
    use crate::app::keyring::{create_password, get_from_keyring};
    use crate::app::settings::Setting;
    use crate::app::{lock, vaults};
    use crossterm::event::KeyCode;

    /// The interface on the default vault, with another one called "work" that has "vpn" in it.
    fn app_with_two_vaults() -> App {
        let app = fresh_app();
        create_password("gmail", "personal-one", Kind::Custom).unwrap();
        vaults::create("work").unwrap();
        vaults::select("work").unwrap();
        create_password("vpn", "work-one", Kind::Custom).unwrap();
        Setting::Length.set("40").unwrap();
        app
    }

    fn go_to_work(app: &mut App) {
        choose(app, MenuItem::Vaults);
        press(app, KeyCode::Down);
        press(app, KeyCode::Enter);
    }

    #[test]
    fn another_vault_is_chosen_from_the_list_of_them() {
        let mut app = app_with_two_vaults();
        vaults::select(vaults::DEFAULT).unwrap();
        choose(&mut app, MenuItem::Vaults);
        assert_eq!(app.mode, Mode::Vaults);
        assert!(shows(&app, "default") && shows(&app, "work"));
        press(&mut app, KeyCode::Esc);

        go_to_work(&mut app);

        assert_eq!((app.mode, vaults::current().as_deref()), (Mode::Menu, Some("work")));
        assert_eq!(app.default_password_length, 40, "each vault has its own settings");
        choose(&mut app, MenuItem::List);
        assert!(shows(&app, "vpn") && !shows(&app, "gmail"));
    }

    #[test]
    fn a_vault_with_a_master_password_asks_for_it_when_it_is_chosen() {
        let mut app = app_with_two_vaults();
        lock::protect(MASTER).unwrap();
        vaults::select(vaults::DEFAULT).unwrap();

        go_to_work(&mut app);
        assert_eq!(app.mode, Mode::Unlock);
        assert!(shows(&app, "work"), "it says which one");
        type_text(&mut app, MASTER);
        press(&mut app, KeyCode::Enter);

        assert_eq!(app.mode, Mode::Menu);
        assert_eq!(get_from_keyring("vpn").unwrap(), "work-one");
    }

    #[test]
    fn from_a_locked_vault_there_is_a_way_to_another() {
        let mut app = app_with_two_vaults();
        lock::protect(MASTER).unwrap();
        vaults::select(vaults::DEFAULT).unwrap();
        go_to_work(&mut app);

        press(&mut app, KeyCode::F(6));
        assert_eq!(app.mode, Mode::Vaults);
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.mode, Mode::Unlock, "leaving the list does not open anything");
        press(&mut app, KeyCode::F(6));
        press(&mut app, KeyCode::Up);
        press(&mut app, KeyCode::Enter);

        assert_eq!((app.mode, vaults::current()), (Mode::Menu, None));
        assert_eq!(get_from_keyring("gmail").unwrap(), "personal-one");
    }

    #[test]
    fn choosing_the_vault_in_use_does_not_lock_it() {
        let mut app = unlocked_app();

        choose(&mut app, MenuItem::Vaults);
        press(&mut app, KeyCode::Enter);

        assert_eq!(app.mode, Mode::Menu);
        assert!(!lock::is_locked().unwrap());
    }

    #[test]
    fn leaving_a_vault_forgets_its_key_and_what_was_on_the_screen() {
        let mut app = unlocked_app();
        vaults::create("work").unwrap();
        choose(&mut app, MenuItem::List);
        press(&mut app, KeyCode::Esc);

        go_to_work(&mut app);

        assert!(app.password_list.is_empty());
        vaults::select(vaults::DEFAULT).unwrap();
        assert!(lock::is_locked().unwrap());
    }

    #[test]
    fn a_vault_is_created_from_the_list() {
        let mut app = fresh_app();
        choose(&mut app, MenuItem::Vaults);

        press(&mut app, KeyCode::Char('n'));
        type_text(&mut app, "My vault");
        press(&mut app, KeyCode::Enter);
        assert!(app.status_message.starts_with('✗'), "{}", app.status_message);
        for _ in 0..8 {
            press(&mut app, KeyCode::Backspace);
        }
        type_text(&mut app, "side-project");
        press(&mut app, KeyCode::Enter);

        assert!(app.status_message.starts_with('✓'), "{}", app.status_message);
        assert_eq!(vaults::names().unwrap(), ["side-project"]);
        assert_eq!(vaults::current(), None, "the one in use stays");
        press(&mut app, KeyCode::Enter);
        assert_eq!(vaults::current().as_deref(), Some("side-project"), "the new one is selected");
    }
}
