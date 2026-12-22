//! What can be done with the entry being viewed, besides seeing it: its other secrets, the seed
//! of its one-time codes, its name and its page.

use super::{App, Mode, Pending};
use crate::app::display::printable;
use crate::app::error::{AppError, AppResult};
use crate::app::keyring::{record_for, rename};
use crate::app::{browser, fields, totp};
use crate::ui::ui_render::{input_field, masked, put_cursor_in, render_scrolling, PASSWORD_MASK};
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
    fn view_again(&mut self, name: &str) {
        match record_for(name) {
            Ok(record) => self.viewed_record = Some(record),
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
            (KeyCode::Up, _) => {
                self.shown_secret = None;
                self.selected_secret = self.selected_secret.saturating_sub(1);
            }
            (KeyCode::Down, _) => {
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
        input_field(f, rows[1], &app.app_name_input.value, title, app.active_input == 0);
        let value = masked(&app.password_input.value, app.reveal);
        input_field(f, rows[2], &value, "The secret (F2: show/hide)", app.active_input == 1);
        if app.active_input == 0 {
            put_cursor_in(f, rows[1], &app.app_name_input, true);
        } else {
            put_cursor_in(f, rows[2], &app.password_input, app.reveal);
        }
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
    input_field(f, rows[0], &masked(&app.password_input.value, app.reveal), "Key (F2: show/hide)", true);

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
    put_cursor_in(f, rows[0], &app.password_input, app.reveal);
}

pub fn render_rename(f: &mut Frame, area: Rect, app: &App) {
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(3)])
        .split(area);
    input_field(f, rows[0], &app.app_name_input.value, "New name", true);
    let info = Paragraph::new("Its password, its history and everything else that it has stay the same.")
        .style(Style::default().fg(Color::Cyan))
        .block(Block::default().borders(Borders::ALL).title("Info"))
        .wrap(Wrap { trim: false });
    f.render_widget(info, rows[1]);
    put_cursor_in(f, rows[0], &app.app_name_input, true);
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
