//! The audit screen: which passwords should be changed, and why.

use super::{App, Mode, Pending};
use crate::app::audit::audit;
use crate::app::display::printable;
use crate::app::error::AppResult;
use crate::app::keyring::now;
use crate::app::leaks;
use crate::ui::ui_render::{render_scrolling, wrapped};
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{
    layout::Rect,
    style::{Color, Modifier, Style},
    text::{Line, Text},
    widgets::{Block, Borders, List, ListItem, Paragraph, Wrap},
    Frame,
};
use std::io;
use std::sync::mpsc::Receiver;

/// From how many days on a password is old: what `apppass audit` takes if it is not told.
pub(super) const OLD_DAYS: u32 = 365;
const AGE_PRESETS: [u32; 5] = [30, 90, 180, 365, 730];

impl App {
    pub(super) fn open_audit(&mut self) {
        self.audited = None;
        self.audit_leaks_rx = None;
        self.selected_line = 0;
        self.mode = Mode::Audit;
        self.look_at_the_passwords(false);
    }

    /// Audits the passwords, and looks for them in the leaks if `leaked`. If it cannot be done,
    /// what was known stays.
    pub(super) fn look_at_the_passwords(&mut self, leaked: bool) {
        self.status_message = match audit(self.audit_old_days, now(), leaked.then_some(&leaks::times_seen)) {
            Ok(found) => {
                self.selected_line = self.selected_line.min(found.findings.len().saturating_sub(1));
                self.audited = Some(found);
                if leaked { "✓ The leaks were looked at too" } else { "" }.to_string()
            }
            Err(e) => format!("✗ Error: {e}"),
        };
    }

    #[cfg(not(test))]
    pub(super) fn start_leak_check(&mut self) {
        let entries = match crate::app::keyring::records_with_passwords() {
            Ok(entries) => entries,
            Err(e) => {
                self.status_message = format!("✗ Error: {e}");
                return;
            }
        };
        let passwords: Vec<zeroize::Zeroizing<String>> = entries
            .into_iter()
            .filter(|(record, _)| record.kind != crate::app::index::Kind::Temporary)
            .filter_map(|(_, pw)| pw.map(zeroize::Zeroizing::new))
            .collect();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let refs: Vec<&str> = passwords.iter().map(|p| p.as_str()).collect();
            let result = leaks::times_seen(&refs);
            let _ = tx.send(result);
        });
        self.audit_leaks_rx = Some(rx);
        self.status_message = "Checking Have I Been Pwned... (Esc cancels)".to_string();
    }

    #[cfg(test)]
    pub(super) fn start_leak_check(&mut self) {
        self.look_at_the_passwords(true);
    }

    pub(super) fn poll_audit_leaks(&mut self) {
        let result: Option<AppResult<Vec<u64>>> = match &self.audit_leaks_rx {
            Some(rx) => match rx.try_recv() {
                Ok(res) => Some(res),
                Err(std::sync::mpsc::TryRecvError::Empty) => None,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.audit_leaks_rx = None;
                    self.status_message = "✗ Leak check stopped unexpectedly".to_string();
                    None
                }
            },
            None => None,
        };
        if let Some(counts) = result {
            self.audit_leaks_rx = None;
            match counts {
                Ok(counts) => {
                    let provider = |_: &[&str]| Ok(counts.clone());
                    self.status_message = match audit(self.audit_old_days, now(), Some(&provider)) {
                        Ok(found) => {
                            self.selected_line = self.selected_line.min(found.findings.len().saturating_sub(1));
                            self.audited = Some(found);
                            "✓ The leaks were looked at too".to_string()
                        }
                        Err(e) => format!("✗ Error: {e}"),
                    };
                }
                Err(e) => self.status_message = format!("✗ Error: {e}"),
            }
        }
    }

    pub(super) fn handle_audit_key(&mut self, key: KeyEvent) -> io::Result<()> {
        let findings = self.audited.as_ref().map_or(&[][..], |found| &found.findings);
        match key.code {
            KeyCode::Esc => {
                self.audit_leaks_rx = None;
                self.audited = None;
                self.status_message.clear();
                self.mode = Mode::Menu;
            }
            KeyCode::Up | KeyCode::Char('k') => self.selected_line = self.selected_line.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') if self.selected_line + 1 < findings.len() => self.selected_line += 1,
            KeyCode::Enter => {
                if let Some(name) = findings.get(self.selected_line).map(|finding| finding.name.clone()) {
                    self.view(&name, Mode::Audit);
                }
            }
            KeyCode::Char('g') => {
                if let Some(name) = findings.get(self.selected_line).map(|finding| finding.name.clone()) {
                    self.ask(Pending::Regenerate { from: name.clone(), to: name });
                }
            }
            KeyCode::Char('[' | '-') => {
                if let Some(prev) = AGE_PRESETS.iter().rev().find(|d| **d < self.audit_old_days) {
                    self.audit_old_days = *prev;
                    self.look_at_the_passwords(false);
                }
            }
            KeyCode::Char(']' | '+' | '=') => {
                if let Some(next) = AGE_PRESETS.iter().find(|d| **d > self.audit_old_days) {
                    self.audit_old_days = *next;
                    self.look_at_the_passwords(false);
                }
            }
            KeyCode::Char('l') if self.audit_leaks_rx.is_none() => self.ask(Pending::LookForLeaks),
            _ => {}
        }
        Ok(())
    }
}

pub type LeaksReceiver = Receiver<AppResult<Vec<u64>>>;

pub fn render(f: &mut Frame, area: Rect, app: &App) {
    let Some(found) = &app.audited else {
        return;
    };
    let mut title = format!(
        "Audit: {} of {} passwords should be changed (old >= {}d, [ / ] adjusts)",
        found.findings.len(),
        found.checked,
        app.audit_old_days
    );
    if found.of_unknown_age > 0 {
        title.push_str(&format!(" ({} of unknown age)", found.of_unknown_age));
    }
    let block = Block::default().title(title).borders(Borders::ALL).style(Style::default().fg(Color::White));
    if found.findings.is_empty() {
        let text = format!(
            "{} passwords checked: nothing to improve.\nPress l to look for them in what was stolen from sites.",
            found.checked
        );
        let nothing = Paragraph::new(text).style(Style::default().fg(Color::Green)).block(block);
        f.render_widget(nothing.wrap(Wrap { trim: false }), area);
        return;
    }
    let items = found.findings.iter().enumerate().map(|(row, finding)| {
        let style = if row == app.selected_line {
            Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::White)
        };
        let mut lines = vec![Line::styled(format!("  {}  ", printable(&finding.name)), style)];
        for problem in &finding.problems {
            let said = wrapped(&problem.describe(), usize::from(area.width).saturating_sub(8));
            let style = Style::default().fg(Color::Yellow);
            lines.extend(said.iter().map(|line| Line::styled(format!("      {line}"), style)));
        }
        ListItem::new(Text::from(lines))
    });
    render_scrolling(f, area, List::new(items).block(block), app.selected_line, app);
}

#[cfg(test)]
mod tests {
    use super::super::tests::{choose, fresh_app, idle_for, is_read, press, shows, type_text};
    use super::super::{App, MenuItem, Mode};
    use crate::app::index::Kind;
    use crate::app::keyring::create_password;
    use crossterm::event::KeyCode;

    const STRONG: &str = "x9$Tq-vL2#mWz8!Rk4@p";

    fn app_with_a_bad_password() -> App {
        let mut app = fresh_app();
        create_password("bank", STRONG, Kind::Custom).unwrap();
        create_password("forum", "password1", Kind::Custom).unwrap();
        create_password("shop", "password1", Kind::Custom).unwrap();
        choose(&mut app, MenuItem::Audit);
        app
    }

    #[test]
    fn the_audit_says_which_passwords_to_change_and_why_without_showing_them() {
        let app = app_with_a_bad_password();

        assert_eq!(app.mode, Mode::Audit);
        for expected in ["forum", "shop", "used also for shop", "weak"] {
            assert!(shows(&app, expected), "'{expected}' is not on the screen");
        }
        assert!(is_read(&app, "very common password"), "the reason is not cut short");
        assert!(!shows(&app, "bank"), "there is nothing to say about it");
        assert!(!shows(&app, "password1"));
    }

    #[test]
    fn with_nothing_to_improve_it_says_so() {
        let mut app = fresh_app();
        create_password("bank", STRONG, Kind::Custom).unwrap();

        choose(&mut app, MenuItem::Audit);

        assert!(shows(&app, "nothing to improve"));
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.mode, Mode::Audit, "there is nothing to open");
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.mode, Mode::Menu);
    }

    #[test]
    fn what_the_audit_found_is_opened_from_it_and_leads_back_to_it() {
        let mut app = app_with_a_bad_password();

        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Enter);
        assert_eq!(app.mode, Mode::View);
        assert!(shows(&app, "shop") && !shows(&app, "password1"));

        press(&mut app, KeyCode::Esc);
        assert_eq!(app.mode, Mode::Audit);
        assert!(app.viewed.is_none());
        press(&mut app, KeyCode::Esc);
        choose(&mut app, MenuItem::List);
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Esc);
        assert_eq!(app.mode, Mode::List, "from the list it leads back to the list");
    }

    #[test]
    fn a_name_given_from_the_audit_is_the_one_that_it_shows() {
        let mut app = app_with_a_bad_password();

        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Char('n'));
        type_text(&mut app, "-old");
        press(&mut app, KeyCode::Enter);
        press(&mut app, KeyCode::Esc);

        assert_eq!(app.mode, Mode::Audit);
        assert!(shows(&app, "forum-old") && shows(&app, "used also for forum-old"));
    }

    #[test]
    fn nobody_is_asked_about_leaks_before_the_user_agrees() {
        let mut app = app_with_a_bad_password();

        press(&mut app, KeyCode::Char('l'));
        assert!(app.status_message.contains("api.pwnedpasswords.com"), "{}", app.status_message);
        press(&mut app, KeyCode::Char('n'));
        assert!(app.status_message.starts_with("Cancelled"), "{}", app.status_message);

        press(&mut app, KeyCode::Char('l'));
        press(&mut app, KeyCode::Char('y'));
        // In the tests there is nobody to ask, and it is not passed over as if nothing had leaked.
        assert!(app.status_message.starts_with('✗'), "{}", app.status_message);
        assert!(shows(&app, "used also for shop"), "what was known is still there");
    }

    #[test]
    fn what_it_found_is_forgotten_when_the_interface_is_left_alone() {
        let mut app = app_with_a_bad_password();

        idle_for(&mut app, 300);

        assert!(app.audited.is_none());
    }
}
