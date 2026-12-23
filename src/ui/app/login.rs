//! Guided sign-in inside the TUI: opens the page and copies username, password, and
//! one-time code one step at a time.

use super::{App, Mode};
use crate::app::browser;
use crate::app::display::printable;
use crate::app::keyring::{get_from_keyring, now, record_for};
use crate::app::totp::{self, Totp};
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    widgets::{Block, Borders, List, ListItem, Paragraph, Wrap},
    Frame,
};
use std::io;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginStep {
    UserName,
    Password,
    Totp,
}

impl LoginStep {
    pub fn label(self) -> &'static str {
        match self {
            LoginStep::UserName => "User name",
            LoginStep::Password => "Password",
            LoginStep::Totp => "One-time code (2FA)",
        }
    }
}

/// Active guided login state. Never stores the entry's password in memory.
pub struct GuidedLoginState {
    pub app_name: String,
    pub username: String,
    pub url: String,
    pub steps: Vec<LoginStep>,
    pub current: usize,
    pub totp: Option<Totp>,
    pub back: Mode,
}

impl App {
    /// Starts a guided login wizard for `name`, returning to `back` when done or cancelled.
    pub(super) fn open_guided_login(&mut self, name: &str, back: Mode) {
        let record = match record_for(name) {
            Ok(record) => record,
            Err(e) => {
                self.status_message = format!("✗ Error: {e}");
                return;
            }
        };
        // Verify password exists before opening, without keeping it in state.
        if let Err(e) = get_from_keyring(name) {
            self.status_message = format!("✗ Error: {e}");
            return;
        }
        let parsed_totp = match totp::of_record(&record) {
            Ok(parsed) => parsed,
            Err(e) => {
                self.status_message = format!("✗ Error: {e}");
                return;
            }
        };

        let mut steps = Vec::new();
        if !record.details.username.is_empty() {
            steps.push(LoginStep::UserName);
        }
        steps.push(LoginStep::Password);
        if parsed_totp.is_some() {
            steps.push(LoginStep::Totp);
        }

        let url = record.details.url.clone();
        self.guided_login = Some(GuidedLoginState {
            app_name: record.name,
            username: record.details.username,
            url: url.clone(),
            steps,
            current: 0,
            totp: parsed_totp,
            back,
        });
        self.mode = Mode::GuidedLogin;
        self.copy_current_login_step();

        if !url.is_empty() {
            if let Some(page) = browser::page(&url) {
                match browser::open(&page) {
                    Ok(()) => self.status_message.push_str(&format!(" Opening {}", printable(&page))),
                    Err(e) => self.status_message.push_str(&format!(" (Browser not opened: {e})")),
                }
            }
        }
    }

    fn copy_current_login_step(&mut self) {
        let Some(state) = &self.guided_login else {
            return;
        };
        let Some(&step) = state.steps.get(state.current) else {
            return;
        };
        match step {
            LoginStep::UserName => {
                let note = self.copy(&state.username);
                self.status_message = format!("✓ User name '{}' copied. {note}", printable(&state.username));
            }
            LoginStep::Password => match get_from_keyring(&state.app_name) {
                Ok(pw) => {
                    let pw = Zeroizing::new(pw);
                    let note = self.copy(&pw);
                    self.status_message = format!("✓ Password for '{}' copied. {note}", printable(&state.app_name));
                }
                Err(e) => self.status_message = format!("✗ Error: {e}"),
            },
            LoginStep::Totp => {
                if let Some(totp) = &state.totp {
                    let code = totp.code_at(now());
                    let note = self.copy(&code.digits);
                    self.status_message =
                        format!("✓ One-time code {} (good for {}s) copied. {note}", code.digits, code.seconds_left);
                }
            }
        }
    }

    pub(super) fn handle_guided_login_key(&mut self, key: KeyEvent) -> io::Result<()> {
        let Some(state) = &mut self.guided_login else {
            self.mode = Mode::Menu;
            return Ok(());
        };
        let last = state.steps.len().saturating_sub(1);
        match key.code {
            KeyCode::Esc => {
                let back = state.back;
                self.guided_login = None;
                self.status_message.clear();
                self.mode = back;
            }
            KeyCode::Enter | KeyCode::Char('n') | KeyCode::Down => {
                if state.current < last {
                    state.current += 1;
                    self.copy_current_login_step();
                } else {
                    let back = state.back;
                    let name = state.app_name.clone();
                    self.guided_login = None;
                    self.status_message = format!("✓ Finished guided sign-in for '{}'", printable(&name));
                    self.mode = back;
                }
            }
            KeyCode::Char('b') | KeyCode::Up if state.current > 0 => {
                state.current -= 1;
                self.copy_current_login_step();
            }
            KeyCode::Char('c') => self.copy_current_login_step(),
            KeyCode::Char('o') => {
                let url = state.url.clone();
                if url.is_empty() {
                    self.status_message = "No web address is recorded for this entry".to_string();
                } else {
                    self.status_message = match browser::page(&url).map(|page| browser::open(&page)) {
                        Some(Ok(())) => "✓ Its page was opened in the browser".to_string(),
                        Some(Err(e)) => format!("✗ Error: {e}"),
                        None => format!("✗ '{}' is not a web page, so it was not opened", printable(&url)),
                    };
                }
            }
            _ => {}
        }
        Ok(())
    }
}

pub fn render(f: &mut Frame, area: Rect, app: &App) {
    let Some(state) = &app.guided_login else {
        return;
    };
    let totp_height = if state.totp.is_some() { 3 } else { 0 };
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(3),
            Constraint::Length(totp_height),
            Constraint::Length(4),
        ])
        .margin(1)
        .split(area);

    let url_display = if state.url.is_empty() { "(no address recorded)" } else { state.url.as_str() };
    let header =
        Paragraph::new(format!("Page: {}", printable(url_display))).style(Style::default().fg(Color::Cyan)).block(
            Block::default().title(format!("Guided Sign-In: '{}'", printable(&state.app_name))).borders(Borders::ALL),
        );
    f.render_widget(header, chunks[0]);

    let items: Vec<ListItem> = state
        .steps
        .iter()
        .enumerate()
        .map(|(idx, step)| {
            let marker = if idx < state.current {
                "✓"
            } else if idx == state.current {
                "▶"
            } else {
                "·"
            };
            let detail = match step {
                LoginStep::UserName => format!(" ({})", printable(&state.username)),
                LoginStep::Password => " (copied silently, never shown)".to_string(),
                LoginStep::Totp => " (live 2FA code)".to_string(),
            };
            let style = if idx == state.current {
                Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD)
            } else if idx < state.current {
                Style::default().fg(Color::Green)
            } else {
                Style::default().fg(Color::White)
            };
            ListItem::new(format!("  {marker} Step {}: {}{detail}", idx + 1, step.label())).style(style)
        })
        .collect();
    let list = List::new(items).block(Block::default().title("Sign-In Steps").borders(Borders::ALL));
    f.render_widget(list, chunks[1]);

    if let Some(totp) = &state.totp {
        let code = totp.code_at(now());
        let color = if code.seconds_left <= 5 {
            Color::Red
        } else if code.seconds_left <= 10 {
            Color::Yellow
        } else {
            Color::Green
        };
        let widget = Paragraph::new(format!("  {}  ({}s remaining)", code.digits, code.seconds_left))
            .style(Style::default().fg(color).add_modifier(Modifier::BOLD))
            .block(Block::default().title("Live One-Time Code").borders(Borders::ALL));
        f.render_widget(widget, chunks[2]);
    }

    let next_hint = if state.current + 1 < state.steps.len() {
        "Press Enter for the next step"
    } else {
        "Last step copied — press Enter to finish"
    };
    let info = Paragraph::new(format!("{next_hint} | c: copy again | b: previous | o: open page | Esc: cancel"))
        .style(Style::default().fg(Color::Gray))
        .block(Block::default().title("Info").borders(Borders::ALL))
        .wrap(Wrap { trim: false });
    f.render_widget(info, chunks[3]);
}
