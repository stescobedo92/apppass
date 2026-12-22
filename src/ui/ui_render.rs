use crate::app::display::{date_utc, printable};
use crate::app::keyring::{has_auto_passwords, has_custom_passwords};
use crate::app::settings::{trash_days, trash_retention_seconds};
use crate::ui::app::{self, the_computer_can_open_it, App, MenuItem, Mode, DETAIL_FIELDS, MENU, NOTES_FIELD};
use ratatui::{
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap},
    Frame,
};

/// Shown in place of a password. Its length says nothing about the password.
pub(super) const PASSWORD_MASK: &str = "********";

/// A password being typed, as it is drawn: one dot per character unless the user asked to
/// see it. The dots let the user follow what they type; the text itself stays off the screen.
pub(super) fn typed_password(app: &App) -> String {
    if app.reveal {
        app.password_input.value.clone()
    } else {
        "•".repeat(app.password_input.value.chars().count())
    }
}

/// Column of the cursor in the password field: every dot is one cell wide.
pub(super) fn typed_password_cursor(app: &App) -> u16 {
    if app.reveal {
        app.password_input.cursor_column()
    } else {
        app.password_input.cursor_position.min(u16::MAX as usize) as u16
    }
}

/// Draws `list` so that row `selected` is on the screen, however long the list is. The first
/// row drawn is remembered between two draws, so the list moves only when the selection
/// would leave it, in either direction.
pub(super) fn render_scrolling(f: &mut Frame, area: Rect, list: List, selected: usize, app: &App) {
    let mut state = ListState::default().with_offset(app.list_offset.get()).with_selected(Some(selected));
    f.render_stateful_widget(list, area, &mut state);
    app.list_offset.set(state.offset());
}

/// What a list of applications is being searched for, for its title. Empty without a search.
fn search_in_title(app: &App) -> String {
    match (app.searching, app.search.value.is_empty()) {
        (true, _) => format!(" | Search: {}_", app.search.value),
        (false, false) => format!(" | Search: {} (Esc clears it)", app.search.value),
        (false, true) => String::new(),
    }
}

/// What to say in place of a list of applications that has nothing to show.
fn nothing_to_list(app: &App, when_the_vault_is_empty: &str) -> String {
    if app.search.value.is_empty() {
        when_the_vault_is_empty.to_string()
    } else {
        format!("Nothing matches '{}'.\nEsc clears the search.", app.search.value)
    }
}

/// An application as a row of a list: its name and, when recorded, who signs in and its tags.
fn row_of(entry: &crate::ui::app::PasswordEntry) -> String {
    if entry.summary.is_empty() {
        format!("  {}  ", entry.app_name)
    } else {
        format!("  {}  -  {}  ", entry.app_name, entry.summary)
    }
}

/// Draws a field of a form with `text` in it, marked if it is the one being typed in.
pub(super) fn input_field(f: &mut Frame, area: Rect, text: &str, title: &str, active: bool) {
    let style = if active {
        Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::White)
    };
    f.render_widget(Paragraph::new(text).style(style).block(Block::default().title(title).borders(Borders::ALL)), area);
}

/// Puts the cursor where the next character goes in `input`, drawn in `area`, as it is or, if
/// not `reveal`, as dots.
pub(super) fn put_cursor_in(f: &mut Frame, area: Rect, input: &app::InputField, reveal: bool) {
    let column = if reveal { input.cursor_column() } else { input.cursor_position.min(u16::MAX as usize) as u16 };
    f.set_cursor_position((area.x + column.min(area.width.saturating_sub(2)) + 1, area.y + 1));
}

/// `text` in lines of at most `width` columns, cut between words.
pub(super) fn wrapped(text: &str, width: usize) -> Vec<String> {
    let columns = |text: &str| ratatui::text::Line::from(text).width();
    let mut lines = vec![String::new()];
    for word in text.split(' ') {
        let line = lines.last_mut().expect("there is always one");
        if !line.is_empty() && columns(line) + 1 + columns(word) > width {
            lines.push(String::new());
        } else if !line.is_empty() {
            line.push(' ');
        }
        for c in word.chars() {
            // A word that does not fit in a line goes on in the next one.
            if columns(lines.last().expect("there is always one")) >= width.max(1) {
                lines.push(String::new());
            }
            lines.last_mut().expect("there is always one").push(c);
        }
    }
    lines
}

/// Draws the status message, if there is one, at the foot of `area`, with all the rows that it
/// needs: it may be a question, and what to press comes at its end. Returns the rest of `area`.
fn render_status(f: &mut Frame, area: Rect, app: &App) -> Rect {
    if app.status_message.is_empty() {
        return area;
    }
    let lines = wrapped(&app.status_message, area.width.saturating_sub(2).into());
    let rows = u16::try_from(lines.len()).unwrap_or(u16::MAX).saturating_add(2);
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(0), Constraint::Length(rows)])
        .split(area);
    let color = match app.status_message.chars().next() {
        Some('✓') => Color::Green,
        Some('✗') => Color::Red,
        _ => Color::Yellow,
    };
    let status = Paragraph::new(lines.join("\n"))
        .style(Style::default().fg(color))
        .block(Block::default().borders(Borders::ALL).title("Status"));
    f.render_widget(status, chunks[1]);
    chunks[0]
}

/// Main render function
pub fn render(f: &mut Frame, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(0), Constraint::Length(3)])
        .split(f.area());

    render_header(f, chunks[0]);
    let area = render_status(f, chunks[1], app);

    match app.mode {
        Mode::Menu => render_menu(f, area, app),
        Mode::Create => render_create(f, area, app),
        Mode::CreateCustom => render_create_custom(f, area, app),
        Mode::List => render_list(f, area, app),
        Mode::UpdateAuto => render_update_auto(f, area, app),
        Mode::UpdateCustom => render_update_custom(f, area, app),
        Mode::Delete => render_delete(f, area, app),
        Mode::View => render_view(f, area, app),
        Mode::GenerateOTP => render_generate_otp(f, area, app),
        Mode::Memorizable => render_memorizable(f, area, app),
        Mode::Export => render_export(f, area, app),
        Mode::Import => render_import(f, area, app),
        Mode::Settings => render_settings(f, area, app),
        Mode::AutoLock => render_auto_lock(f, area, app),
        Mode::Details => render_details(f, area, app),
        Mode::History => render_history(f, area, app),
        Mode::Trash => render_trash(f, area, app),
        Mode::Unlock => render_unlock(f, area, app),
        Mode::MasterPassword => render_master_password(f, area, app),
        #[cfg(feature = "console")]
        Mode::Audit => app::audit::render(f, area, app),
        #[cfg(feature = "console")]
        Mode::Sync => app::sync::render(f, area, app),
        Mode::Vaults => app::vaults::render(f, area, app),
        Mode::Secrets => app::entry::render_secrets(f, area, app),
        Mode::Seed => app::entry::render_seed(f, area, app),
        Mode::Rename => app::entry::render_rename(f, area, app),
    }

    render_footer(f, chunks[2], app);
}

/// Renders the header
fn render_header(f: &mut Frame, area: Rect) {
    // Which vault it is, when it is not the one that is always there.
    let title = match crate::app::vaults::current() {
        Some(vault) => format!("🔒 AppPass - vault: {vault}"),
        None => "🔒 AppPass - Interactive Password Manager".to_string(),
    };
    let title = Paragraph::new(title)
        .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))
        .alignment(Alignment::Center)
        .block(Block::default().borders(Borders::ALL).style(Style::default().fg(Color::White)));
    f.render_widget(title, area);
}

/// Renders the footer with help text
fn render_footer(f: &mut Frame, area: Rect, app: &App) {
    let help_text = match app.mode {
        Mode::Menu => "↑↓: Navigate | Enter: Select | l: Lock | q/Esc: Quit",
        Mode::Create => "Enter: Create | F3: Symbols | F4: Look-alikes | Esc: Back",
        Mode::CreateCustom => "Tab: Switch Field | F2: Show/Hide | Enter: Create | Esc: Back",
        Mode::List if app.searching => "Type to search | Enter: Done | Esc: Clear the search",
        Mode::List => "↑↓: Navigate | /: Search | Enter: View | c: Copy | r: Refresh | Esc: Back",
        Mode::View => "s: Show/Hide | c: Copy | t: One-time code | Enter/Esc: Back",
        Mode::UpdateAuto | Mode::UpdateCustom | Mode::Delete if app.searching => {
            "Type to search | Enter: Done | Esc: Clear the search"
        }
        Mode::UpdateAuto => "↑↓: Navigate | /: Search | Enter: Select/Save | r: Refresh | Esc: Back",
        Mode::UpdateCustom if app.is_editing => "Tab: Switch Field | F2: Show/Hide | Enter: Save | Esc: Cancel",
        Mode::UpdateCustom => "↑↓: Navigate | /: Search | Enter: Select | r: Refresh | Esc: Back",
        Mode::Delete => "↑↓: Navigate | /: Search | Enter: Delete | r: Refresh | Esc: Back",
        Mode::GenerateOTP => "Tab: Switch Field | Enter: Generate | Esc: Back",
        Mode::Memorizable => "Enter: Generate | Esc: Back",
        Mode::Export => "Tab: Switch Field | F2: Show/Hide | Enter: Export | Esc: Back",
        Mode::Import => "Tab: Switch Field | F2: Show/Hide | Enter: Import | Esc: Back",
        Mode::Settings => "Enter: Save | Esc: Cancel",
        Mode::AutoLock => "Enter: Save | Esc: Cancel",
        Mode::Details => "Tab/↑↓: Switch Field | F3: Line break in notes | Enter: Save | Esc: Cancel",
        Mode::History => "↑↓: Navigate | c/Enter: Copy | r: Roll back | Esc: Back",
        Mode::Trash => "↑↓: Navigate | Enter: Restore | x: Empty the trash | Esc: Back",
        Mode::Unlock if the_computer_can_open_it() => {
            "Enter: Unlock | F2: Show/Hide | F3: Windows Hello | F6: Vaults | Esc: Quit"
        }
        Mode::Unlock => "Enter: Unlock | F2: Show/Hide | F6: Vaults | Esc: Quit",
        Mode::MasterPassword => "Tab: Switch Field | F2: Show/Hide | Enter: Save | F8: Remove it | Esc: Back",
        #[cfg(feature = "console")]
        Mode::Audit => "↑↓: Navigate | Enter: Open | l: Look for leaks | Esc: Back",
        #[cfg(feature = "console")]
        Mode::Sync => "Tab: Field | F2: Show/Hide | F5: Dry run | Enter: Synchronise | Esc: Back",
        Mode::Vaults if app.is_editing => "Enter: Create | Esc: Cancel",
        Mode::Vaults => "↑↓: Navigate | Enter: Use it | n: New vault | Esc: Back",
        Mode::Secrets if app.is_editing => "Tab: Switch Field | F2: Show/Hide | Enter: Save | Esc: Cancel",
        Mode::Secrets => "↑↓ | c: Copy | s: Show/Hide | a: Add | e: Change | x: Destroy | Esc: Back",
        Mode::Seed => "F2: Show/Hide | Enter: Save | F8: Remove it | Esc: Cancel",
        Mode::Rename => "Enter: Save | Esc: Cancel",
    };

    let footer = Paragraph::new(help_text)
        .style(Style::default().fg(Color::Gray))
        .alignment(Alignment::Center)
        .block(Block::default().borders(Borders::ALL));
    f.render_widget(footer, area);
}

/// Renders the auto-lock form (idle time after which the interface closes)
fn render_auto_lock(f: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Length(9), Constraint::Min(0)])
        .margin(2)
        .split(area);

    let input = Paragraph::new(app.length_input.value.as_str())
        .style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))
        .block(
            Block::default().title("Seconds without input before locking or closing (0 = never)").borders(Borders::ALL),
        );
    f.render_widget(input, chunks[0]);

    let current = match app.auto_lock {
        Some(limit) => format!("{} seconds", limit.as_secs()),
        None => "off".to_string(),
    };
    let info_text = format!(
        "ℹ️  Auto-Lock\n\
         When no key is pressed for this long, the interface forgets every\n\
         password it is holding, so that nothing stays on screen. In a vault\n\
         with a master password it locks and asks for it, and otherwise it closes.\n\
         Current: {}\n\
         Range: 10-86400 seconds, or 0 to turn it off.",
        current
    );
    let info = Paragraph::new(info_text)
        .style(Style::default().fg(Color::Cyan))
        .block(Block::default().borders(Borders::ALL).title("Info"))
        .wrap(Wrap { trim: false });
    f.render_widget(info, chunks[1]);

    let cursor_x = chunks[0].x + app.length_input.cursor_column().min(chunks[0].width.saturating_sub(2)) + 1;
    let cursor_y = chunks[0].y + 1;
    f.set_cursor_position((cursor_x, cursor_y));
}

/// Renders the settings form (password length configuration)
fn render_settings(f: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Length(8), Constraint::Min(0)])
        .margin(2)
        .split(area);

    // Password length input
    let length_input = Paragraph::new(app.length_input.value.as_str())
        .style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))
        .block(Block::default().title("Default Password Length (8-128 characters)").borders(Borders::ALL));
    f.render_widget(length_input, chunks[0]);

    // Info section
    let info_text = format!(
        "ℹ️  Settings - Password Length Configuration\n\
         \n\
         Set the default length for auto-generated passwords.\n\
         Current: {} characters\n\
         Range: 8-128 characters\n\
         \n\
         This setting is persistent and saved to keyring.\n\
         It will be remembered across app restarts.\n\
         \n\
         Affects: Create New Password, Update Auto-generated Password, Generate Temporary Password",
        app.default_password_length
    );
    let info = Paragraph::new(info_text)
        .style(Style::default().fg(Color::Cyan))
        .block(Block::default().borders(Borders::ALL).title("Info"))
        .wrap(Wrap { trim: false });
    f.render_widget(info, chunks[1]);

    // Set cursor position
    let cursor_x = chunks[0].x + app.length_input.cursor_column().min(chunks[0].width.saturating_sub(2)) + 1;
    let cursor_y = chunks[0].y + 1;
    f.set_cursor_position((cursor_x, cursor_y));
}

/// Renders the main menu
fn render_menu(f: &mut Frame, area: Rect, app: &App) {
    let has_passwords = app.has_passwords();
    let has_auto = has_auto_passwords();
    let has_custom = has_custom_passwords();

    let items: Vec<ListItem> = MENU
        .iter()
        .enumerate()
        .map(|(i, item)| {
            // What it is called and, if there is nothing to do with it now, why.
            let (item, missing) = match item {
                MenuItem::Create => ("Create New Password (Auto-generated)", None),
                MenuItem::CreateCustom => ("Create Custom Password", None),
                MenuItem::List => ("List All Passwords", (!has_passwords).then_some("(No passwords)")),
                MenuItem::UpdateAuto => {
                    ("Update Auto-generated Password", (!has_auto).then_some("(No auto passwords)"))
                }
                MenuItem::UpdateCustom => ("Update Custom Password", (!has_custom).then_some("(No custom passwords)")),
                MenuItem::Delete => ("Delete Password", (!has_passwords).then_some("(No passwords)")),
                MenuItem::Temporary => ("Generate Temporary Password", None),
                MenuItem::Memorizable => ("Generate Memorizable Password", None),
                MenuItem::Export => ("Export Passwords to CSV", (!has_passwords).then_some("(No passwords)")),
                MenuItem::Import => ("Import Passwords from CSV", None),
                MenuItem::Length => ("Settings (Password Length)", None),
                MenuItem::AutoLock => ("Auto-Lock (lock or close when idle)", None),
                MenuItem::Trash => ("Trash (restore deleted passwords)", None),
                MenuItem::MasterPassword => ("Master Password (encrypt the vault)", None),
                #[cfg(feature = "console")]
                MenuItem::Audit => {
                    ("Audit Passwords (weak, reused, old)", (!has_passwords).then_some("(No passwords)"))
                }
                #[cfg(feature = "console")]
                MenuItem::Sync => ("Synchronise with a File", None),
                MenuItem::Vaults => ("Vaults (choose or create one)", None),
                MenuItem::Exit => ("Exit", None),
            };
            let enabled = missing.is_none();
            let text = match missing {
                None => format!("  {item}  "),
                Some(missing) => format!("  {item} {missing}  "),
            };

            let style = if i == app.selected_menu {
                if enabled {
                    Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(Color::DarkGray).bg(Color::Gray)
                }
            } else if enabled {
                Style::default().fg(Color::White)
            } else {
                Style::default().fg(Color::DarkGray)
            };
            ListItem::new(text).style(style)
        })
        .collect();

    let menu = List::new(items)
        .block(Block::default().title("Main Menu").borders(Borders::ALL).style(Style::default().fg(Color::White)))
        .highlight_style(Style::default().add_modifier(Modifier::BOLD));

    render_scrolling(f, area, menu, app.selected_menu, app);
}

/// Renders the create password form (auto-generated)
fn render_create(f: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Length(7), Constraint::Min(0)])
        .margin(2)
        .split(area);

    // App name input
    let app_name_input = Paragraph::new(app.app_name_input.value.as_str())
        .style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))
        .block(Block::default().title("Application Name").borders(Borders::ALL));
    f.render_widget(app_name_input, chunks[0]);

    // Info section: what the password will be made of, and how strong that is
    let recipe = app.recipe();
    let info_text = format!(
        "ℹ️  Create New Password (Auto-generated)\n\
         {} characters: {}.\n\
         About {} bits of entropy.\n\
         F3: symbols {} | F4: characters that look alike {}\n\
         Example: Enter 'gmail' to create a password for Gmail.",
        app.default_password_length,
        recipe.describe(),
        recipe.entropy_bits(app.default_password_length).floor(),
        if app.with_symbols { "ON" } else { "off" },
        if app.no_ambiguous { "LEFT OUT" } else { "allowed" },
    );
    let info = Paragraph::new(info_text)
        .style(Style::default().fg(Color::Cyan))
        .block(Block::default().borders(Borders::ALL).title("Info"))
        .wrap(Wrap { trim: false });
    f.render_widget(info, chunks[1]);

    // Set cursor position
    let cursor_x = chunks[0].x + app.app_name_input.cursor_column().min(chunks[0].width.saturating_sub(2)) + 1;
    let cursor_y = chunks[0].y + 1;
    f.set_cursor_position((cursor_x, cursor_y));
}

/// Renders the create custom password form
fn render_create_custom(f: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Length(3), Constraint::Length(5), Constraint::Min(0)])
        .margin(2)
        .split(area);

    // App name input
    let app_name_style = if app.active_input == 0 {
        Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::White)
    };

    let app_name_input = Paragraph::new(app.app_name_input.value.as_str())
        .style(app_name_style)
        .block(Block::default().title("Application Name").borders(Borders::ALL));
    f.render_widget(app_name_input, chunks[0]);

    // Password input
    let password_style = if app.active_input == 1 {
        Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::White)
    };

    let password_input = Paragraph::new(typed_password(app))
        .style(password_style)
        .block(Block::default().title("Custom Password (F2: show/hide)").borders(Borders::ALL));
    f.render_widget(password_input, chunks[1]);

    // Info section
    let info_text = "ℹ️  Create Custom Password\n\
                     Save your own password of any length to the keyring.\n\
                     Example: Enter 'github' and your custom password.";
    let info = Paragraph::new(info_text)
        .style(Style::default().fg(Color::Cyan))
        .block(Block::default().borders(Borders::ALL).title("Info"))
        .wrap(Wrap { trim: false });
    f.render_widget(info, chunks[2]);

    // Set cursor position
    if app.active_input == 0 {
        let cursor_x = chunks[0].x + app.app_name_input.cursor_column().min(chunks[0].width.saturating_sub(2)) + 1;
        let cursor_y = chunks[0].y + 1;
        f.set_cursor_position((cursor_x, cursor_y));
    } else {
        let cursor_x = chunks[1].x + typed_password_cursor(app).min(chunks[1].width.saturating_sub(2)) + 1;
        let cursor_y = chunks[1].y + 1;
        f.set_cursor_position((cursor_x, cursor_y));
    }
}

/// Renders the password list
fn render_list(f: &mut Frame, area: Rect, app: &App) {
    let title = format!("Password List ({} entries){}", app.password_list.len(), search_in_title(app));

    if app.password_list.is_empty() {
        let empty_msg =
            Paragraph::new(nothing_to_list(app, "No passwords stored yet.\nCreate one from the main menu!"))
                .style(Style::default().fg(Color::Yellow))
                .alignment(Alignment::Center)
                .block(Block::default().title(title).borders(Borders::ALL));
        f.render_widget(empty_msg, area);
        return;
    }

    let items: Vec<ListItem> = app
        .password_list
        .iter()
        .enumerate()
        .map(|(i, entry)| {
            let style = if i == app.selected_list_item {
                Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::White)
            };
            // Never anything about the password: not even a mask as long as it is, which
            // would tell an onlooker which passwords are short.
            ListItem::new(row_of(entry)).style(style)
        })
        .collect();

    let list = List::new(items)
        .block(Block::default().title(title).borders(Borders::ALL).style(Style::default().fg(Color::White)))
        .highlight_style(Style::default().add_modifier(Modifier::BOLD));

    render_scrolling(f, area, list, app.selected_list_item, app);
}

/// Renders the view single password
fn render_view(f: &mut Frame, area: Rect, app: &App) {
    let name = app.viewed_name().unwrap_or_default();

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(3), Constraint::Length(4)])
        .split(area);

    // The password was read when this screen was opened and is forgotten when it closes. It
    // is drawn only if the user asks.
    let shown = match (&app.viewed, app.reveal) {
        (Some(password), true) => password.as_str(),
        _ => PASSWORD_MASK,
    };
    let password = Paragraph::new(shown)
        .style(Style::default().fg(Color::Green).add_modifier(Modifier::BOLD))
        .block(Block::default().title(format!("Password of '{}'", printable(&name))).borders(Borders::ALL))
        .wrap(Wrap { trim: false });
    f.render_widget(password, chunks[0]);

    let help =
        "e: edit the details | n: rename | o: open its page | f: other secrets | k: key of the one-time codes | \
         h: history";
    let info = Paragraph::new(help)
        .style(Style::default().fg(Color::Gray))
        .alignment(Alignment::Center)
        .block(Block::default().borders(Borders::ALL).title("Info"))
        .wrap(Wrap { trim: false });
    f.render_widget(info, chunks[2]);

    let details = Paragraph::new(recorded_about_the_viewed_entry(app))
        .style(Style::default().fg(Color::White))
        .block(Block::default().title("Details (e: edit)").borders(Borders::ALL))
        .wrap(Wrap { trim: false });
    f.render_widget(details, chunks[1]);
}

/// What is recorded about the entry on the view screen, one fact per line.
fn recorded_about_the_viewed_entry(app: &App) -> String {
    let Some(record) = &app.viewed_record else {
        return String::new();
    };
    let details = &record.details;
    let mut lines = Vec::new();
    if !details.username.is_empty() {
        lines.push(format!("User name: {}", details.username));
    }
    if !details.url.is_empty() {
        lines.push(format!("Address:   {}", details.url));
    }
    if !details.tags.is_empty() {
        lines.push(format!("Tags:      {}", details.tags.join(", ")));
    }
    for (number, line) in details.notes.lines().enumerate() {
        lines.push(format!("{} {}", if number == 0 { "Notes:    " } else { "          " }, line));
    }
    if details.is_empty() {
        lines.push("Nothing else is recorded. Press e to add a user name, an address, tags or notes.".to_string());
    }
    if let (Some(days), Some(due)) =
        (details.rotate_every, crate::app::rotation::due(record, crate::app::keyring::now()))
    {
        lines.push(format!("Change it every {days} days: {}", due.describe()));
    }
    let date = |seconds: Option<u64>| seconds.map_or("unknown".to_string(), date_utc);
    lines.push(format!("Created: {}   Password changed: {}   (UTC)", date(record.created_at), date(record.changed_at)));
    if !record.fields.is_empty() {
        let names: Vec<&str> = record.fields.iter().map(|field| field.name.as_str()).collect();
        lines.push(format!("Secrets:   {}   (f: open them)", names.join(", ")));
    }
    if record.totp.is_some() {
        lines.push("One-time codes: yes   (t: copy the current one)".to_string());
    }
    if !record.history.is_empty() {
        lines.push(format!("Previous passwords: {}   (h: open the history)", record.history.len()));
    }
    lines.join("\n")
}

/// A text that is being typed and must not be read over a shoulder: one dot per character
/// unless the user asked to see it.
pub(super) fn masked(text: &str, reveal: bool) -> String {
    if reveal {
        text.to_string()
    } else {
        "•".repeat(text.chars().count())
    }
}

/// Renders the unlock screen: the vault has a master password and nothing can be done
/// before it is given.
fn render_unlock(f: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(5), Constraint::Length(3), Constraint::Min(0)])
        .margin(2)
        .split(area);

    let info = Paragraph::new(
        "🔒 The vault is locked.\n\
         Everything in it is encrypted with its master password. Type it to open the vault.",
    )
    .style(Style::default().fg(Color::Cyan))
    .block(Block::default().borders(Borders::ALL).title("Locked"))
    .wrap(Wrap { trim: false });
    f.render_widget(info, chunks[0]);

    let input = Paragraph::new(typed_password(app))
        .style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))
        .block(Block::default().title("Master password (F2: show/hide)").borders(Borders::ALL));
    f.render_widget(input, chunks[1]);

    let column = typed_password_cursor(app).min(chunks[1].width.saturating_sub(2));
    f.set_cursor_position((chunks[1].x + column + 1, chunks[1].y + 1));
}

/// Renders the master password screen: a new one typed twice, and what it does.
fn render_master_password(f: &mut Frame, area: Rect, app: &App) {
    let protected = crate::app::lock::is_protected().unwrap_or(false);
    // With a master password, the current one is asked for first.
    let mut fields: Vec<(&crate::ui::app::InputField, &str)> = Vec::new();
    if protected {
        fields.push((&app.current_master_input, "Current master password"));
    }
    fields.push((&app.password_input, "New master password (F2: show/hide)"));
    fields.push((&app.app_name_input, "The same again"));

    let mut constraints = vec![Constraint::Length(3); fields.len()];
    constraints.extend([Constraint::Length(8), Constraint::Min(0)]);
    let chunks = Layout::default().direction(Direction::Vertical).constraints(constraints).margin(1).split(area);
    let style_of = |field: usize| {
        if app.active_input == field {
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::White)
        }
    };
    for (number, (input, title)) in fields.iter().enumerate() {
        let field = Paragraph::new(masked(&input.value, app.reveal))
            .style(style_of(number))
            .block(Block::default().title(*title).borders(Borders::ALL));
        f.render_widget(field, chunks[number]);
    }

    let info_text = if protected {
        "ℹ️  Master Password\n\
         The vault has a master password: everything in it is stored encrypted.\n\
         Type the current one, and a new one twice to change it. F8 removes it, and\n\
         everything is then stored unencrypted again, protected by the credential store\n\
         of your system alone."
    } else {
        "ℹ️  Master Password\n\
         The vault has no master password: whatever runs as you can read it.\n\
         With one, every password, name and note is encrypted before it is stored, and\n\
         this interface asks for it when it starts and after it has been idle.\n\
         At least 8 characters. If you forget it, only a recovery code opens the vault."
    };
    let info = Paragraph::new(info_text)
        .style(Style::default().fg(Color::Cyan))
        .block(Block::default().borders(Borders::ALL).title("Info"))
        .wrap(Wrap { trim: false });
    f.render_widget(info, chunks[fields.len()]);

    let active = app.active_input.min(fields.len() - 1);
    let (field, input) = (chunks[active], fields[active].0);
    let column = if app.reveal { input.cursor_column() } else { input.cursor_position.min(u16::MAX as usize) as u16 };
    f.set_cursor_position((field.x + column.min(field.width.saturating_sub(2)) + 1, field.y + 1));
}

/// Renders the trash: the deleted entries that can still be restored, never their passwords.
fn render_trash(f: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(3), Constraint::Length(4)])
        .margin(1)
        .split(area);

    let title = format!("Trash ({} entries, each kept for {} days)", app.trash_list.len(), trash_days());
    if app.trash_list.is_empty() {
        let empty = Paragraph::new("The trash is empty.")
            .style(Style::default().fg(Color::Yellow))
            .alignment(Alignment::Center)
            .block(Block::default().title(title).borders(Borders::ALL));
        f.render_widget(empty, chunks[0]);
    } else {
        let items: Vec<ListItem> = app
            .trash_list
            .iter()
            .enumerate()
            .map(|(row, deleted)| {
                let style = if row == app.selected_trash {
                    Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(Color::White)
                };
                let text = format!(
                    "  {}  deleted {} (UTC), kept until {}",
                    deleted.record.name,
                    date_utc(deleted.deleted_at),
                    date_utc(deleted.deleted_at.saturating_add(trash_retention_seconds()))
                );
                ListItem::new(text).style(style)
            })
            .collect();
        let list = List::new(items)
            .block(Block::default().title(title).borders(Borders::ALL).style(Style::default().fg(Color::White)));
        render_scrolling(f, chunks[0], list, app.selected_trash, app);
    }

    let info = Paragraph::new("Enter restores the selected entry as it was; x destroys everything in the trash.")
        .style(Style::default().fg(Color::Gray))
        .block(Block::default().borders(Borders::ALL).title("Info"))
        .wrap(Wrap { trim: false });
    f.render_widget(info, chunks[1]);
}

/// Renders the previous passwords of the entry being viewed: when each was replaced, never
/// the passwords themselves.
fn render_history(f: &mut Frame, area: Rect, app: &App) {
    let Some(record) = &app.viewed_record else {
        return;
    };
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(3), Constraint::Length(4)])
        .margin(1)
        .split(area);

    // The most recent first, which is how they are numbered.
    let items: Vec<ListItem> = record
        .history
        .iter()
        .rev()
        .enumerate()
        .map(|(row, version)| {
            let style = if row == app.selected_version {
                Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::White)
            };
            let kind = match version.kind {
                crate::app::index::Kind::Auto => "generated",
                crate::app::index::Kind::Custom => "custom",
                crate::app::index::Kind::Temporary => "temporary",
            };
            let text =
                format!("  {}  replaced {} (UTC)  {}  {}", row + 1, date_utc(version.replaced_at), kind, PASSWORD_MASK);
            ListItem::new(text).style(style)
        })
        .collect();
    let list = List::new(items).block(
        Block::default()
            .title(format!("Previous passwords of '{}'", record.name))
            .borders(Borders::ALL)
            .style(Style::default().fg(Color::White)),
    );
    render_scrolling(f, chunks[0], list, app.selected_version, app);

    let info = Paragraph::new("c or Enter copies the selected one; r brings it back as the current password.")
        .style(Style::default().fg(Color::Gray))
        .block(Block::default().borders(Borders::ALL).title("Info"))
        .wrap(Wrap { trim: false });
    f.render_widget(info, chunks[1]);
}

/// A field of the details form as it is drawn: a line break in the notes is shown as a mark,
/// because the field is one line high.
fn shown_in_details_form(text: &str) -> String {
    text.replace('\n', "⏎")
}

/// Renders the form that edits what is recorded about an entry
fn render_details(f: &mut Frame, area: Rect, app: &App) {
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

    // The last two share a row: with one each, a terminal of 24 rows would have no room to say
    // what is wrong.
    let shared = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(10), Constraint::Length(34)])
        .split(chunks[NOTES_FIELD]);
    let places = [chunks[0], chunks[1], chunks[2], shared[0], shared[1]];
    for (number, (input, title)) in app.detail_inputs.iter().zip(DETAIL_FIELDS).enumerate() {
        let style = if app.active_input == number {
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::White)
        };
        let field = Paragraph::new(shown_in_details_form(&input.value))
            .style(style)
            .block(Block::default().title(title).borders(Borders::ALL));
        f.render_widget(field, places[number]);
    }

    let name = app.viewed_record.as_ref().map_or("", |record| record.name.as_str());
    let status = Paragraph::new(format!("What is recorded about '{name}'. Leave a field empty to clear it."))
        .style(Style::default().fg(Color::Cyan))
        .block(Block::default().borders(Borders::ALL).title("Info"))
        .wrap(Wrap { trim: false });
    f.render_widget(status, chunks[4]);

    let active = app.active_input.min(places.len() - 1);
    let before = shown_in_details_form(app.detail_inputs[active].before_cursor());
    let column = ratatui::text::Line::from(before).width().min(u16::MAX as usize) as u16;
    let cursor_x = places[active].x + column.min(places[active].width.saturating_sub(2)) + 1;
    f.set_cursor_position((cursor_x, places[active].y + 1));
}

/// Renders the update password form
/// Renders the update auto-generated password form (list selection + name change)
fn render_update_auto(f: &mut Frame, area: Rect, app: &App) {
    if app.password_list.is_empty() {
        let empty_msg = Paragraph::new(nothing_to_list(app, "No passwords stored yet.\nCreate some passwords first!"))
            .style(Style::default().fg(Color::Yellow))
            .alignment(Alignment::Center)
            .block(Block::default().borders(Borders::ALL).title("Update Auto-generated Password"));
        f.render_widget(empty_msg, area);
        return;
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(5), Constraint::Length(5)])
        .margin(2)
        .split(area);

    // If editing app name, show input field
    if app.is_editing {
        let app_name_input = Paragraph::new(app.app_name_input.value.as_str())
            .style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))
            .block(
                Block::default().title("Edit Application Name (Enter to save, Esc to cancel)").borders(Borders::ALL),
            );
        f.render_widget(app_name_input, chunks[0]);

        let cursor_x = chunks[0].x + app.app_name_input.cursor_column().min(chunks[0].width.saturating_sub(2)) + 1;
        let cursor_y = chunks[0].y + 1;
        f.set_cursor_position((cursor_x, cursor_y));
    } else {
        // Show list for selection
        let items: Vec<ListItem> = app
            .password_list
            .iter()
            .enumerate()
            .map(|(i, entry)| {
                let content = row_of(entry);
                let style = if i == app.selected_list_item {
                    Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(Color::White)
                };
                ListItem::new(content).style(style)
            })
            .collect();

        let list = List::new(items)
            .block(
                Block::default()
                    .title(format!(
                        "Select Password to Update ({} total){}",
                        app.password_list.len(),
                        search_in_title(app)
                    ))
                    .borders(Borders::ALL),
            )
            .highlight_style(Style::default().add_modifier(Modifier::BOLD));

        render_scrolling(f, chunks[0], list, app.selected_list_item, app);
    }

    // Info section
    let info_text = format!(
        "ℹ️  Update Auto-generated Password\n\
        Select an application, change its name if needed, and a new {}-character password will be generated.\n\
        Example: Select 'gmail', press Enter, change name to 'gmail-work', press Enter again.",
        app.default_password_length
    );
    let info = Paragraph::new(info_text)
        .style(Style::default().fg(Color::Cyan))
        .block(Block::default().borders(Borders::ALL).title("Info"))
        .wrap(Wrap { trim: false });
    f.render_widget(info, chunks[1]);
}

/// Renders the update custom password form (list selection + name and/or password change)
fn render_update_custom(f: &mut Frame, area: Rect, app: &App) {
    if app.password_list.is_empty() {
        let empty_msg = Paragraph::new(nothing_to_list(app, "No passwords stored yet.\nCreate some passwords first!"))
            .style(Style::default().fg(Color::Yellow))
            .alignment(Alignment::Center)
            .block(Block::default().borders(Borders::ALL).title("Update Custom Password"));
        f.render_widget(empty_msg, area);
        return;
    }

    // If editing, show input fields
    if app.is_editing {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(3), Constraint::Length(3), Constraint::Length(5), Constraint::Min(0)])
            .margin(2)
            .split(area);

        // App name input
        let app_name_style = if app.active_input == 0 {
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::White)
        };

        let app_name_input = Paragraph::new(app.app_name_input.value.as_str())
            .style(app_name_style)
            .block(Block::default().title("Application Name").borders(Borders::ALL));
        f.render_widget(app_name_input, chunks[0]);

        // Password input
        let password_style = if app.active_input == 1 {
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::White)
        };

        let password_input = Paragraph::new(typed_password(app))
            .style(password_style)
            .block(Block::default().title("Password (F2: show/hide)").borders(Borders::ALL));
        f.render_widget(password_input, chunks[1]);

        // Info section
        let info_text = "ℹ️  Update Custom Password\n\
                         Edit the application name and/or password, then press Enter to save.\n\
                         Example: Change 'gmail' to 'gmail-work' or update the password value.";
        let info = Paragraph::new(info_text)
            .style(Style::default().fg(Color::Cyan))
            .block(Block::default().borders(Borders::ALL).title("Info"))
            .wrap(Wrap { trim: false });
        f.render_widget(info, chunks[2]);

        // Set cursor position
        if app.active_input == 0 {
            let cursor_x = chunks[0].x + app.app_name_input.cursor_column().min(chunks[0].width.saturating_sub(2)) + 1;
            let cursor_y = chunks[0].y + 1;
            f.set_cursor_position((cursor_x, cursor_y));
        } else {
            let cursor_x = chunks[1].x + typed_password_cursor(app).min(chunks[1].width.saturating_sub(2)) + 1;
            let cursor_y = chunks[1].y + 1;
            f.set_cursor_position((cursor_x, cursor_y));
        }
    } else {
        // Show list for selection
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(5), Constraint::Length(5)])
            .margin(2)
            .split(area);

        let items: Vec<ListItem> = app
            .password_list
            .iter()
            .enumerate()
            .map(|(i, entry)| {
                let content = row_of(entry);
                let style = if i == app.selected_list_item {
                    Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(Color::White)
                };
                ListItem::new(content).style(style)
            })
            .collect();

        let list = List::new(items)
            .block(
                Block::default()
                    .title(format!(
                        "Select Password to Update ({} total){}",
                        app.password_list.len(),
                        search_in_title(app)
                    ))
                    .borders(Borders::ALL),
            )
            .highlight_style(Style::default().add_modifier(Modifier::BOLD));

        render_scrolling(f, chunks[0], list, app.selected_list_item, app);

        // Info section
        let info_text = "ℹ️  Update Custom Password\n\
                         Select an application to edit both its name and password.\n\
                         Example: Select 'gmail', then edit the name and/or password values.";
        let info = Paragraph::new(info_text)
            .style(Style::default().fg(Color::Cyan))
            .block(Block::default().borders(Borders::ALL).title("Info"))
            .wrap(Wrap { trim: false });
        f.render_widget(info, chunks[1]);
    }
}

/// Renders the delete password form
fn render_delete(f: &mut Frame, area: Rect, app: &App) {
    if app.password_list.is_empty() {
        let empty_msg = Paragraph::new(nothing_to_list(app, "No passwords stored yet.\nNothing to delete!"))
            .style(Style::default().fg(Color::Yellow))
            .alignment(Alignment::Center)
            .block(Block::default().borders(Borders::ALL).title("Delete Password"));
        f.render_widget(empty_msg, area);
        return;
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(8), Constraint::Length(5)])
        .margin(2)
        .split(area);

    // Password list for selection - matching menu style
    let items: Vec<ListItem> = app
        .password_list
        .iter()
        .enumerate()
        .map(|(i, entry)| {
            let style = if i == app.selected_list_item {
                Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::White)
            };
            ListItem::new(row_of(entry)).style(style)
        })
        .collect();

    let list = List::new(items)
        .block(
            Block::default()
                .title(format!("Select Application to Delete{}", search_in_title(app)))
                .borders(Borders::ALL)
                .style(Style::default().fg(Color::White)),
        )
        .highlight_style(Style::default().add_modifier(Modifier::BOLD));

    render_scrolling(f, chunks[0], list, app.selected_list_item, app);

    // Info section
    let info_text = "ℹ️  Delete Password\n\
                     Select an application and press Enter to delete.\n\
                     Use ↑↓ to navigate, 'r' to refresh, Esc to cancel.";
    let info = Paragraph::new(info_text)
        .style(Style::default().fg(Color::Cyan))
        .block(Block::default().borders(Borders::ALL).title("Info"))
        .wrap(Wrap { trim: false });
    f.render_widget(info, chunks[1]);
}

/// Renders the OTP generation form
fn render_generate_otp(f: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Length(3), Constraint::Length(5), Constraint::Min(0)])
        .margin(2)
        .split(area);

    // App name input
    let app_name_style = if app.active_input == 0 {
        Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::White)
    };

    let app_name_input = Paragraph::new(app.app_name_input.value.as_str())
        .style(app_name_style)
        .block(Block::default().title("Application Name").borders(Borders::ALL));
    f.render_widget(app_name_input, chunks[0]);

    // TTL input
    let ttl_style = if app.active_input == 1 {
        Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::White)
    };

    let ttl_input = Paragraph::new(app.length_input.value.as_str())
        .style(ttl_style)
        .block(Block::default().title("TTL in seconds (default: 300 seconds = 5 minutes)").borders(Borders::ALL));
    f.render_widget(ttl_input, chunks[1]);

    // Info section
    let info_text = format!(
        "ℹ️  Generate Temporary Password\n\
         Creates a random {}-character password that expires after the TTL.\n\
         Once expired it can no longer be read and it is removed from the keyring.\n\
         It is a random password with a deadline, not a TOTP/2FA code.",
        app.default_password_length
    );
    let info = Paragraph::new(info_text)
        .style(Style::default().fg(Color::Cyan))
        .block(Block::default().borders(Borders::ALL).title("Info"))
        .wrap(Wrap { trim: false });
    f.render_widget(info, chunks[2]);

    // Set cursor position
    if app.active_input == 0 {
        let cursor_x = chunks[0].x + app.app_name_input.cursor_column().min(chunks[0].width.saturating_sub(2)) + 1;
        let cursor_y = chunks[0].y + 1;
        f.set_cursor_position((cursor_x, cursor_y));
    } else {
        let cursor_x = chunks[1].x + app.length_input.cursor_column().min(chunks[1].width.saturating_sub(2)) + 1;
        let cursor_y = chunks[1].y + 1;
        f.set_cursor_position((cursor_x, cursor_y));
    }
}

/// Renders the memorizable password generation form
fn render_memorizable(f: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Length(5), Constraint::Min(0)])
        .margin(2)
        .split(area);

    let app_name_input = Paragraph::new(app.app_name_input.value.as_str())
        .style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))
        .block(Block::default().title("Application Name").borders(Borders::ALL));
    f.render_widget(app_name_input, chunks[0]);

    // Info section
    let info_text = "ℹ️  Generate Memorizable Password\n\
                     Creates a passphrase of six random words and a number (about 84 bits),\n\
                     for example Abacus-Velvet-Mosaic-Thimble-Granola-Uptown-42.";
    let info = Paragraph::new(info_text)
        .style(Style::default().fg(Color::Cyan))
        .block(Block::default().borders(Borders::ALL).title("Info"))
        .wrap(Wrap { trim: false });
    f.render_widget(info, chunks[1]);

    // Set cursor position
    let cursor_x = chunks[0].x + app.app_name_input.cursor_column().min(chunks[0].width.saturating_sub(2)) + 1;
    let cursor_y = chunks[0].y + 1;
    f.set_cursor_position((cursor_x, cursor_y));
}

/// Renders the export passwords form
fn render_export(f: &mut Frame, area: Rect, app: &App) {
    render_file_form(
        f,
        area,
        app,
        "Passphrase (leave it empty for a plain-text file; F2: show/hide)",
        "ℹ️  Export Passwords\n\
         Writes every permanent password to a new file, which must not exist yet.\n\
         With a passphrase the file is encrypted; without one it is CSV in PLAIN TEXT:\n\
         keep that one safe and delete it afterwards.",
    );
}

/// Renders the import passwords form
fn render_import(f: &mut Frame, area: Rect, app: &App) {
    render_file_form(
        f,
        area,
        app,
        "Passphrase (only for an encrypted file; F2: show/hide)",
        "ℹ️  Import Passwords\n\
         Reads a file exported by apppass, plain or encrypted, or by another password\n\
         manager or browser. Applications that already exist are never replaced from here.",
    );
}

/// Renders what the export and import forms share: the path of the file, a passphrase that
/// is masked as it is typed, an explanation and the status.
fn render_file_form(f: &mut Frame, area: Rect, app: &App, passphrase_title: &str, info_text: &str) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Length(3), Constraint::Length(6), Constraint::Min(0)])
        .margin(1)
        .split(area);
    let style_of = |field: usize| {
        if app.active_input == field {
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::White)
        }
    };

    let file_path_input = Paragraph::new(app.app_name_input.value.as_str())
        .style(style_of(0))
        .block(Block::default().title("File Path (e.g., passwords.csv)").borders(Borders::ALL));
    f.render_widget(file_path_input, chunks[0]);

    let passphrase_input = Paragraph::new(typed_password(app))
        .style(style_of(1))
        .block(Block::default().title(passphrase_title).borders(Borders::ALL));
    f.render_widget(passphrase_input, chunks[1]);

    let info = Paragraph::new(info_text)
        .style(Style::default().fg(Color::Cyan))
        .block(Block::default().borders(Borders::ALL).title("Info"))
        .wrap(Wrap { trim: false });
    f.render_widget(info, chunks[2]);

    let (field, column) = if app.active_input == 1 {
        (chunks[1], typed_password_cursor(app))
    } else {
        (chunks[0], app.app_name_input.cursor_column())
    };
    f.set_cursor_position((field.x + column.min(field.width.saturating_sub(2)) + 1, field.y + 1));
}
