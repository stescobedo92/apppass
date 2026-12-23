//! Unified entry creation (`Mode::Create`) and scratchpad generator (`Mode::Generator`).

use super::{strength, App, Mode};
use crate::app::details::{parse_tags, Details, DetailsChange};
use crate::app::display::printable;
use crate::app::error::AppResult;
use crate::app::index::Kind;
use crate::app::keyring::{change_details, create_password_with_details};
use crate::app::limits::{
    check_length, parse_length, parse_ttl, DEFAULT_TTL_SECONDS, MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH,
};
use crate::app::passphrase::{self, parse_words, Passphrase, DEFAULT_WORDS, MAX_WORDS, MIN_WORDS};
use crate::ui::ui_render::{render_input_field, PASSWORD_MASK};
use crossterm::event::{KeyCode, KeyEvent};
use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    widgets::{Block, Borders, Paragraph, Wrap},
    Frame,
};
use std::io;
use zeroize::Zeroizing;

/// Kind of password created in [`Mode::Create`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreateKind {
    Auto,
    Custom,
    Memorizable,
    Temporary,
}

impl CreateKind {
    pub fn next(self) -> Self {
        match self {
            CreateKind::Auto => CreateKind::Custom,
            CreateKind::Custom => CreateKind::Memorizable,
            CreateKind::Memorizable => CreateKind::Temporary,
            CreateKind::Temporary => CreateKind::Auto,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            CreateKind::Auto => "Generated",
            CreateKind::Custom => "Custom",
            CreateKind::Memorizable => "Memorizable",
            CreateKind::Temporary => "Temporary",
        }
    }
}

const CREATE_FIELDS: usize = 5;

impl App {
    /// Opens the unified creation screen for `kind`, returning to `back` on Esc.
    pub(super) fn open_create(&mut self, kind: CreateKind, back: Mode) {
        self.clear_create_fields();
        self.create_kind = kind;
        self.back = back;
        self.status_message.clear();
        self.mode = Mode::Create;
    }

    fn clear_create_fields(&mut self) {
        self.app_name_input.clear();
        self.password_input.clear();
        self.length_input.clear();
        self.detail_inputs[0].clear();
        self.detail_inputs[1].clear();
        self.detail_inputs[2].clear();
        self.reveal = false;
        self.active_input = 0;
    }

    pub(super) fn handle_create_key(&mut self, key: KeyEvent) -> io::Result<()> {
        match key.code {
            KeyCode::Esc => {
                self.clear_create_fields();
                self.status_message.clear();
                self.mode = self.back;
            }
            KeyCode::F(2) if self.create_kind == CreateKind::Custom => {
                self.reveal = !self.reveal;
            }
            KeyCode::F(3) if matches!(self.create_kind, CreateKind::Auto | CreateKind::Temporary) => {
                self.with_symbols = !self.with_symbols;
            }
            KeyCode::F(4) if matches!(self.create_kind, CreateKind::Auto | CreateKind::Temporary) => {
                self.no_ambiguous = !self.no_ambiguous;
            }
            KeyCode::F(5) => {
                self.create_kind = self.create_kind.next();
                self.password_input.clear();
                self.length_input.clear();
                self.reveal = false;
                self.status_message.clear();
            }
            KeyCode::Tab | KeyCode::Down => {
                self.active_input = (self.active_input + 1) % CREATE_FIELDS;
            }
            KeyCode::BackTab | KeyCode::Up => {
                self.active_input = (self.active_input + CREATE_FIELDS - 1) % CREATE_FIELDS;
            }
            KeyCode::Enter => self.submit_create(),
            _ => match self.active_input {
                0 => self.app_name_input.edit(key),
                1 if self.create_kind == CreateKind::Custom => self.password_input.edit(key),
                1 => {
                    if let KeyCode::Char(c) = key.code {
                        if c.is_ascii_digit() {
                            self.length_input.edit(key);
                        }
                    } else {
                        self.length_input.edit(key);
                    }
                }
                2 => self.detail_inputs[0].edit(key),
                3 => self.detail_inputs[1].edit(key),
                4 => self.detail_inputs[2].edit(key),
                _ => {}
            },
        }
        Ok(())
    }

    fn submit_create(&mut self) {
        let name = self.app_name_input.value.clone();
        if name.is_empty() {
            return;
        }
        let details = Details {
            username: self.detail_inputs[0].value.clone(),
            url: self.detail_inputs[1].value.clone(),
            notes: String::new(),
            tags: parse_tags(&self.detail_inputs[2].value),
            rotate_every: None,
        };
        let details = match details.validated() {
            Ok(details) => details,
            Err(e) => {
                self.status_message = format!("✗ Error: {e}");
                return;
            }
        };

        let result: AppResult<String> = match self.create_kind {
            CreateKind::Auto => self.create_auto_entry(&name, &details),
            CreateKind::Custom => self.create_custom_entry(&name, details),
            CreateKind::Memorizable => self.create_memorizable_entry(&name, &details),
            CreateKind::Temporary => self.create_temporary_entry(&name, &details),
        };

        match result {
            Ok(status) => {
                self.clear_create_fields();
                self.status_message = status;
                if self.back == Mode::List {
                    self.load_passwords();
                    self.selected_list_item =
                        self.password_list.iter().position(|entry| entry.app_name == name).unwrap_or(0);
                    self.mode = Mode::List;
                }
            }
            Err(e) => {
                self.status_message = format!("✗ Error: {e}");
            }
        }
    }

    fn apply_optional_details(name: &str, details: &Details) -> AppResult<()> {
        if details.is_empty() {
            return Ok(());
        }
        let change = DetailsChange {
            username: (!details.username.is_empty()).then(|| details.username.clone()),
            url: (!details.url.is_empty()).then(|| details.url.clone()),
            notes: None,
            tags: (!details.tags.is_empty()).then(|| details.tags.clone()),
            rotate_every: None,
        };
        change_details(name, change).map(drop)
    }

    fn create_auto_entry(&self, name: &str, details: &Details) -> AppResult<String> {
        let length = if self.length_input.value.is_empty() {
            self.default_password_length
        } else {
            parse_length(&self.length_input.value)?
        };
        let (password, bits) = crate::app::password::create_generated(name, Some(length), &self.recipe())?;
        let password = Zeroizing::new(password);
        Self::apply_optional_details(name, details)?;
        Ok(format!(
            "✓ Password auto-generated ({} chars, about {} bits) for '{}'. {}",
            length,
            bits.floor(),
            printable(name),
            self.copy(&password)
        ))
    }

    fn create_custom_entry(&self, name: &str, details: Details) -> AppResult<String> {
        if self.password_input.value.is_empty() {
            return Err(crate::app::error::AppError::InvalidInput("the password cannot be empty".to_string()));
        }
        create_password_with_details(name, &self.password_input.value, Kind::Custom, details)?;
        Ok(format!("✓ Custom password saved for '{}'", printable(name)))
    }

    fn create_memorizable_entry(&self, name: &str, details: &Details) -> AppResult<String> {
        let words =
            if self.length_input.value.is_empty() { DEFAULT_WORDS } else { parse_words(&self.length_input.value)? };
        let (password, bits) = crate::app::password::generate_memorizable_password(name, Some(words))?;
        let password = Zeroizing::new(password);
        Self::apply_optional_details(name, details)?;
        Ok(format!(
            "✓ Memorizable password generated for '{}' ({} words, about {:.0} bits). {}",
            printable(name),
            words,
            bits,
            self.copy(&password)
        ))
    }

    fn create_temporary_entry(&self, name: &str, details: &Details) -> AppResult<String> {
        let ttl =
            if self.length_input.value.is_empty() { DEFAULT_TTL_SECONDS } else { parse_ttl(&self.length_input.value)? };
        let otp = Zeroizing::new(crate::app::otp::generate_temporary(
            name,
            ttl,
            self.default_password_length,
            &self.recipe(),
        )?);
        Self::apply_optional_details(name, details)?;
        Ok(format!(
            "✓ Temporary password saved for '{}' (expires in {} seconds). {}",
            printable(name),
            ttl,
            self.copy(&otp)
        ))
    }

    // --- Scratchpad Generator (Mode::Generator) ------------------------------------------------

    pub(super) fn open_generator(&mut self) {
        self.scratch_length = self.default_password_length;
        self.scratch_words = DEFAULT_WORDS;
        self.reveal = false;
        self.status_message.clear();
        self.mode = Mode::Generator;
        self.regenerate_scratch();
    }

    fn regenerate_scratch(&mut self) {
        if self.scratch_passphrase {
            if let Ok(passphrase) = Passphrase::generate(self.scratch_words) {
                self.scratch_password = Some(Zeroizing::new(passphrase.to_string()));
            }
        } else {
            let length = check_length(self.scratch_length).unwrap_or(self.default_password_length);
            self.scratch_password = Some(Zeroizing::new(self.recipe().generate(length)));
        }
    }

    pub(super) fn handle_generator_key(&mut self, key: KeyEvent) -> io::Result<()> {
        match key.code {
            KeyCode::Esc => {
                self.scratch_password = None;
                self.reveal = false;
                self.status_message.clear();
                self.mode = Mode::Menu;
            }
            KeyCode::Char('s') | KeyCode::F(2) => self.reveal = !self.reveal,
            KeyCode::Char('r') | KeyCode::Enter => {
                self.regenerate_scratch();
                self.status_message = "✓ Generated a new candidate (not saved)".to_string();
            }
            KeyCode::Char('c') => {
                if let Some(pw) = self.scratch_password.take() {
                    let note = self.copy(&pw);
                    self.status_message = format!("✓ {note} (Not saved in the vault)");
                    self.scratch_password = Some(pw);
                }
            }
            KeyCode::F(5) => {
                self.scratch_passphrase = !self.scratch_passphrase;
                self.regenerate_scratch();
            }
            KeyCode::F(3) if !self.scratch_passphrase => {
                self.with_symbols = !self.with_symbols;
                self.regenerate_scratch();
            }
            KeyCode::F(4) if !self.scratch_passphrase => {
                self.no_ambiguous = !self.no_ambiguous;
                self.regenerate_scratch();
            }
            KeyCode::Left | KeyCode::Char('-') => {
                if self.scratch_passphrase {
                    if self.scratch_words > MIN_WORDS {
                        self.scratch_words -= 1;
                        self.regenerate_scratch();
                    }
                } else if self.scratch_length > MIN_PASSWORD_LENGTH {
                    self.scratch_length -= 1;
                    self.regenerate_scratch();
                }
            }
            KeyCode::Right | KeyCode::Char('+' | '=') => {
                if self.scratch_passphrase {
                    if self.scratch_words < MAX_WORDS {
                        self.scratch_words += 1;
                        self.regenerate_scratch();
                    }
                } else if self.scratch_length < MAX_PASSWORD_LENGTH {
                    self.scratch_length += 1;
                    self.regenerate_scratch();
                }
            }
            _ => {}
        }
        Ok(())
    }
}

pub fn render_create(f: &mut Frame, area: Rect, app: &App) {
    let tabs = CreateKind::ALL
        .iter()
        .map(|kind| if *kind == app.create_kind { format!("[{}]", kind.label()) } else { kind.label().to_string() })
        .collect::<Vec<_>>()
        .join("  ");
    let header_title = format!("Create Entry — Type (F5): {tabs}");

    let strength_height = if app.create_kind == CreateKind::Custom { 3 } else { 0 };
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Length(strength_height),
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Min(0),
        ])
        .margin(1)
        .split(area);
    let details_row = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(chunks[3]);

    let outer = Block::default().title(header_title).borders(Borders::ALL).style(Style::default().fg(Color::White));
    f.render_widget(outer, area);

    render_input_field(f, chunks[0], &app.app_name_input, "Application Name", app.active_input == 0, true);

    match app.create_kind {
        CreateKind::Auto => {
            let title = format!(
                "Length ({MIN_PASSWORD_LENGTH}-{MAX_PASSWORD_LENGTH}, default: {})",
                app.default_password_length
            );
            render_input_field(f, chunks[1], &app.length_input, &title, app.active_input == 1, true);
        }
        CreateKind::Custom => {
            render_input_field(
                f,
                chunks[1],
                &app.password_input,
                "Custom Password (F2: show/hide)",
                app.active_input == 1,
                app.reveal,
            );
            strength::render_bar(
                f,
                chunks[2],
                &app.password_input.value,
                &[&app.app_name_input.value, &app.detail_inputs[0].value, &app.detail_inputs[1].value],
            );
        }
        CreateKind::Memorizable => {
            let title = format!("Words ({MIN_WORDS}-{MAX_WORDS}, default: {DEFAULT_WORDS})");
            render_input_field(f, chunks[1], &app.length_input, &title, app.active_input == 1, true);
        }
        CreateKind::Temporary => {
            let title = format!("TTL in seconds (default: {DEFAULT_TTL_SECONDS})");
            render_input_field(f, chunks[1], &app.length_input, &title, app.active_input == 1, true);
        }
    }

    render_input_field(f, details_row[0], &app.detail_inputs[0], "User name (optional)", app.active_input == 2, true);
    render_input_field(
        f,
        details_row[1],
        &app.detail_inputs[1],
        "Address / URL (optional)",
        app.active_input == 3,
        true,
    );
    render_input_field(
        f,
        chunks[4],
        &app.detail_inputs[2],
        "Tags, separated by commas (optional)",
        app.active_input == 4,
        true,
    );

    let info_text = match app.create_kind {
        CreateKind::Auto => {
            let len = app
                .length_input
                .value
                .parse::<usize>()
                .ok()
                .filter(|l| check_length(*l).is_ok())
                .unwrap_or(app.default_password_length);
            let recipe = app.recipe();
            format!(
                "ℹ️  Auto-generated ({len} chars): {}, about {} bits of entropy.\n\
                 F3: symbols {} | F4: look-alikes {}",
                recipe.describe(),
                recipe.entropy_bits(len).floor(),
                if app.with_symbols { "ON" } else { "off" },
                if app.no_ambiguous { "LEFT OUT" } else { "allowed" }
            )
        }
        CreateKind::Custom => {
            "ℹ️  Save your own password of any length (optional details can be filled now).".to_string()
        }
        CreateKind::Memorizable => {
            let words = app
                .length_input
                .value
                .parse::<usize>()
                .ok()
                .filter(|w| passphrase::check_words(*w).is_ok())
                .unwrap_or(DEFAULT_WORDS);
            format!(
                "ℹ️  Diceware passphrase of {words} words + 2 digits (about {:.0} bits of entropy).",
                passphrase::entropy_bits(words)
            )
        }
        CreateKind::Temporary => format!(
            "ℹ️  Random {}-char temporary password that expires after TTL (F3: symbols {}, F4: look-alikes {}).",
            app.default_password_length,
            if app.with_symbols { "ON" } else { "off" },
            if app.no_ambiguous { "LEFT OUT" } else { "allowed" }
        ),
    };
    let info = Paragraph::new(info_text)
        .style(Style::default().fg(Color::Cyan))
        .block(Block::default().borders(Borders::ALL).title("Info"))
        .wrap(Wrap { trim: false });
    f.render_widget(info, chunks[5]);
}

impl CreateKind {
    const ALL: [CreateKind; 4] = [CreateKind::Auto, CreateKind::Custom, CreateKind::Memorizable, CreateKind::Temporary];
}

pub fn render_generator(f: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Length(3), Constraint::Min(3)])
        .margin(1)
        .split(area);

    let shown = match (&app.scratch_password, app.reveal) {
        (Some(pw), true) => pw.as_str(),
        _ => PASSWORD_MASK,
    };
    let mode_label = if app.scratch_passphrase { "Memorizable Diceware" } else { "Random Characters" };
    let candidate = Paragraph::new(shown).style(Style::default().fg(Color::Green).add_modifier(Modifier::BOLD)).block(
        Block::default()
            .title(format!("Password Generator [{mode_label}] (s: show/hide | c: copy)"))
            .borders(Borders::ALL),
    );
    f.render_widget(candidate, chunks[0]);

    let pw = app.scratch_password.as_ref().map_or("", |s| s.as_str());
    strength::render_bar(f, chunks[1], pw, &[]);

    let info_text = if app.scratch_passphrase {
        format!(
            "ℹ️  Scratchpad Generator (nothing is saved to the vault)\n\
             Words: {} ({}-{}, adjust with ← / → or - / +)\n\
             Entropy: about {:.0} bits\n\
             F5: switch to random characters | r/Enter: new candidate | c: copy",
            app.scratch_words,
            MIN_WORDS,
            MAX_WORDS,
            passphrase::entropy_bits(app.scratch_words)
        )
    } else {
        let recipe = app.recipe();
        format!(
            "ℹ️  Scratchpad Generator (nothing is saved to the vault)\n\
             Length: {} ({}-{}, adjust with ← / → or - / +) — {}\n\
             Entropy: about {} bits\n\
             F3: symbols {} | F4: look-alikes {} | F5: switch to memorizable | r/Enter: regenerate | c: copy",
            app.scratch_length,
            MIN_PASSWORD_LENGTH,
            MAX_PASSWORD_LENGTH,
            recipe.describe(),
            recipe.entropy_bits(app.scratch_length).floor(),
            if app.with_symbols { "ON" } else { "off" },
            if app.no_ambiguous { "LEFT OUT" } else { "allowed" }
        )
    };
    let info = Paragraph::new(info_text)
        .style(Style::default().fg(Color::Cyan))
        .block(Block::default().borders(Borders::ALL).title("Options"))
        .wrap(Wrap { trim: false });
    f.render_widget(info, chunks[2]);
}
