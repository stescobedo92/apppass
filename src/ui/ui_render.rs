use crate::app::display::date_utc;
use crate::app::keyring::{has_auto_passwords, has_custom_passwords};
use crate::app::settings::{trash_days, trash_retention_seconds};
use crate::ui::app::{App, Mode, DETAIL_FIELDS, NOTES_FIELD};
use ratatui::{
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap},
    Frame,
};

/// Shown in place of a password. Its length says nothing about the password.
const PASSWORD_MASK: &str = "********";

/// A password being typed, as it is drawn: one dot per character unless the user asked to
/// see it. The dots let the user follow what they type; the text itself stays off the screen.
fn typed_password(app: &App) -> String {
    if app.reveal {
        app.password_input.value.clone()
    } else {
        "•".repeat(app.password_input.value.chars().count())
    }
}

/// Column of the cursor in the password field: every dot is one cell wide.
fn typed_password_cursor(app: &App) -> u16 {
    if app.reveal {
        app.password_input.cursor_column()
    } else {
        app.password_input.cursor_position.min(u16::MAX as usize) as u16
    }
}

/// Draws `list` so that row `selected` is on the screen, however long the list is. The first
/// row drawn is remembered between two draws, so the list moves only when the selection
/// would leave it, in either direction.
fn render_scrolling(f: &mut Frame, area: Rect, list: List, selected: usize, app: &App) {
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

/// Draws the status message, if there is one, in `area`.
fn render_status(f: &mut Frame, area: Rect, app: &App) {
    if app.status_message.is_empty() {
        return;
    }
    let color = if app.status_message.starts_with('✓') { Color::Green } else { Color::Yellow };
    let status = Paragraph::new(app.status_message.as_str())
        .style(Style::default().fg(color))
        .block(Block::default().borders(Borders::ALL).title("Status"))
        .wrap(Wrap { trim: false });
    f.render_widget(status, area);
}

/// `area` split into the room for a list and, below it, for the status when there is one.
fn list_and_status(area: Rect, app: &App) -> (Rect, Rect) {
    let status_rows = if app.status_message.is_empty() { 0 } else { 4 };
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(3), Constraint::Length(status_rows)])
        .split(area);
    (chunks[0], chunks[1])
}

/// Main render function
pub fn render(f: &mut Frame, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(0), Constraint::Length(3)])
        .split(f.area());

    render_header(f, chunks[0]);

    match app.mode {
        Mode::Menu => render_menu(f, chunks[1], app),
        Mode::Create => render_create(f, chunks[1], app),
        Mode::CreateCustom => render_create_custom(f, chunks[1], app),
        Mode::List => render_list(f, chunks[1], app),
        Mode::UpdateAuto => render_update_auto(f, chunks[1], app),
        Mode::UpdateCustom => render_update_custom(f, chunks[1], app),
        Mode::Delete => render_delete(f, chunks[1], app),
        Mode::View => render_view(f, chunks[1], app),
        Mode::GenerateOTP => render_generate_otp(f, chunks[1], app),
        Mode::Memorizable => render_memorizable(f, chunks[1], app),
        Mode::Export => render_export(f, chunks[1], app),
        Mode::Import => render_import(f, chunks[1], app),
        Mode::Settings => render_settings(f, chunks[1], app),
        Mode::AutoLock => render_auto_lock(f, chunks[1], app),
        Mode::Details => render_details(f, chunks[1], app),
        Mode::History => render_history(f, chunks[1], app),
        Mode::Trash => render_trash(f, chunks[1], app),
        Mode::Unlock => render_unlock(f, chunks[1], app),
        Mode::MasterPassword => render_master_password(f, chunks[1], app),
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
        Mode::List => "↑↓ PgUp PgDn: Navigate | /: Search | Enter: View | c: Copy | r: Refresh | Esc: Back",
        Mode::View => "s: Show/Hide | c: Copy | t: One-time code | e: Edit details | h: History | Enter/Esc: Back",
        Mode::UpdateAuto | Mode::UpdateCustom | Mode::Delete if app.searching => {
            "Type to search | Enter: Done | Esc: Clear the search"
        }
        Mode::UpdateAuto => "↑↓: Navigate | /: Search | Enter: Select/Save | r: Refresh | Esc: Back",
        Mode::UpdateCustom => {
            "↑↓: Navigate | /: Search | Enter: Select | Tab: Switch Field | F2: Show/Hide | Esc: Back"
        }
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
        Mode::Unlock => "Enter: Unlock | F2: Show/Hide | Esc: Quit",
        Mode::MasterPassword => "Tab: Switch Field | F2: Show/Hide | Enter: Save | F8: Remove it | Esc: Back",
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
        .constraints([Constraint::Length(3), Constraint::Length(9), Constraint::Length(3), Constraint::Min(0)])
        .margin(2)
        .split(area);

    let input = Paragraph::new(app.length_input.value.as_str())
        .style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD))
        .block(Block::default().title("Seconds without input before closing (0 = never)").borders(Borders::ALL));
    f.render_widget(input, chunks[0]);

    let current = match app.auto_lock {
        Some(limit) => format!("{} seconds", limit.as_secs()),
        None => "off".to_string(),
    };
    let info_text = format!(
        "ℹ️  Auto-Lock\n\
         \n\
         When no key is pressed for this long, the interface forgets every\n\
         password it is holding and closes, so that nothing stays on screen.\n\
         Current: {}\n\
         Range: 10-86400 seconds, or 0 to turn it off.\n\
         \n\
         It closes rather than asking for a password: apppass has no master password.",
        current
    );
    let info = Paragraph::new(info_text)
        .style(Style::default().fg(Color::Cyan))
        .block(Block::default().borders(Borders::ALL).title("Info"))
        .wrap(Wrap { trim: false });
    f.render_widget(info, chunks[1]);

    if !app.status_message.is_empty() {
        let status_color = if app.status_message.starts_with('✓') { Color::Green } else { Color::Red };
        let status = Paragraph::new(app.status_message.as_str())
            .style(Style::default().fg(status_color))
            .block(Block::default().borders(Borders::ALL).title("Status"));
        f.render_widget(status, chunks[2]);
    }

    let cursor_x = chunks[0].x + app.length_input.cursor_column().min(chunks[0].width.saturating_sub(2)) + 1;
    let cursor_y = chunks[0].y + 1;
    f.set_cursor_position((cursor_x, cursor_y));
}

/// Renders the settings form (password length configuration)
fn render_settings(f: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Length(8), Constraint::Length(3), Constraint::Min(0)])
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

    // Status message
    if !app.status_message.is_empty() {
        let status_color = if app.status_message.starts_with('✓') { Color::Green } else { Color::Red };
        let status = Paragraph::new(app.status_message.as_str())
            .style(Style::default().fg(status_color))
            .block(Block::default().borders(Borders::ALL).title("Status"));
        f.render_widget(status, chunks[2]);
    }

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

    let menu_items = vec![
        ("Create New Password (Auto-generated)", true),
        ("Create Custom Password", true),
        ("List All Passwords", has_passwords),
        ("Update Auto-generated Password", has_auto),
        ("Update Custom Password", has_custom),
        ("Delete Password", has_passwords),
        ("Generate Temporary Password", true),
        ("Generate Memorizable Password", true),
        ("Export Passwords to CSV", has_passwords),
        ("Import Passwords from CSV", true),
        ("Settings (Password Length)", true),
        ("Auto-Lock (close when idle)", true),
        ("Trash (restore deleted passwords)", true),
        ("Master Password (encrypt the vault)", true),
        ("Exit", true),
    ];

    let items: Vec<ListItem> = menu_items
        .iter()
        .enumerate()
        .map(|(i, (item, enabled))| {
            let text = if *enabled {
                format!("  {}  ", item)
            } else {
                // Customize message based on menu item
                let suffix = match i {
                    2 => "(No passwords)",        // List All Passwords
                    3 => "(No auto passwords)",   // Update Auto-generated Password
                    4 => "(No custom passwords)", // Update Custom Password
                    5 => "(No passwords)",        // Delete Password
                    8 => "(No passwords)",        // Export Passwords to CSV
                    _ => "(Unavailable)",
                };
                // Format disabled item text - keep it concise
                format!("  {} {}  ", item, suffix)
            };

            let style = if i == app.selected_menu {
                if *enabled {
                    Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(Color::DarkGray).bg(Color::Gray)
                }
            } else if *enabled {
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

    // What an entry answered ("No passwords to list") is said here, where it was chosen.
    let (menu_area, status_area) = list_and_status(area, app);
    render_scrolling(f, menu_area, menu, app.selected_menu, app);
    render_status(f, status_area, app);
}

/// Renders the create password form (auto-generated)
fn render_create(f: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Length(7), Constraint::Length(3), Constraint::Min(0)])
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

    // Status message
    if !app.status_message.is_empty() {
        let status_color = if app.status_message.starts_with('✓') { Color::Green } else { Color::Red };
        let status = Paragraph::new(app.status_message.as_str())
            .style(Style::default().fg(status_color))
            .block(Block::default().borders(Borders::ALL).title("Status"));
        f.render_widget(status, chunks[2]);
    }

    // Set cursor position
    let cursor_x = chunks[0].x + app.app_name_input.cursor_column().min(chunks[0].width.saturating_sub(2)) + 1;
    let cursor_y = chunks[0].y + 1;
    f.set_cursor_position((cursor_x, cursor_y));
}

/// Renders the create custom password form
fn render_create_custom(f: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Length(5),
            Constraint::Length(3),
            Constraint::Min(0),
        ])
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

    // Status message
    if !app.status_message.is_empty() {
        let status_color = if app.status_message.starts_with('✓') { Color::Green } else { Color::Red };
        let status = Paragraph::new(app.status_message.as_str())
            .style(Style::default().fg(status_color))
            .block(Block::default().borders(Borders::ALL).title("Status"));
        f.render_widget(status, chunks[3]);
    }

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
    let (list_area, status_area) = list_and_status(area, app);
    render_status(f, status_area, app);

    if app.password_list.is_empty() {
        let empty_msg =
            Paragraph::new(nothing_to_list(app, "No passwords stored yet.\nCreate one from the main menu!"))
                .style(Style::default().fg(Color::Yellow))
                .alignment(Alignment::Center)
                .block(Block::default().title(title).borders(Borders::ALL));
        f.render_widget(empty_msg, list_area);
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

    render_scrolling(f, list_area, list, app.selected_list_item, app);
}

/// Renders the view single password
fn render_view(f: &mut Frame, area: Rect, app: &App) {
    if app.password_list.is_empty() || app.selected_list_item >= app.password_list.len() {
        return;
    }

    let entry = &app.password_list[app.selected_list_item];

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Length(3), Constraint::Min(3), Constraint::Length(4)])
        .margin(1)
        .split(area);

    let app_name = Paragraph::new(entry.app_name.as_str())
        .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))
        .block(Block::default().title("Application Name").borders(Borders::ALL))
        .wrap(Wrap { trim: false });
    f.render_widget(app_name, chunks[0]);

    // The password was read when this screen was opened and is forgotten when it closes. It
    // is drawn only if the user asks.
    let shown = match (&app.viewed, app.reveal) {
        (Some(password), true) => password.as_str(),
        _ => PASSWORD_MASK,
    };
    let password = Paragraph::new(shown)
        .style(Style::default().fg(Color::Green).add_modifier(Modifier::BOLD))
        .block(Block::default().title("Password").borders(Borders::ALL))
        .wrap(Wrap { trim: false });
    f.render_widget(password, chunks[1]);

    let help = if app.status_message.is_empty() {
        "s: show or hide the password | c: copy it to the clipboard | Enter or Esc: back to the list".to_string()
    } else {
        app.status_message.clone()
    };
    let info = Paragraph::new(help)
        .style(Style::default().fg(Color::Gray))
        .alignment(Alignment::Center)
        .block(Block::default().borders(Borders::ALL).title("Info"))
        .wrap(Wrap { trim: false });
    f.render_widget(info, chunks[3]);

    let details = Paragraph::new(recorded_about_the_viewed_entry(app))
        .style(Style::default().fg(Color::White))
        .block(Block::default().title("Details (e: edit)").borders(Borders::ALL))
        .wrap(Wrap { trim: false });
    f.render_widget(details, chunks[2]);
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
        lines.push(format!("Secrets:   {}   (apppass get NAME --field SECRET)", names.join(", ")));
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
fn masked(text: &str, reveal: bool) -> String {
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
        .constraints([Constraint::Length(5), Constraint::Length(3), Constraint::Length(4), Constraint::Min(0)])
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
    render_status(f, chunks[2], app);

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
    constraints.extend([Constraint::Length(8), Constraint::Length(4), Constraint::Min(0)]);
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
    render_status(f, chunks[fields.len() + 1], app);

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

    let (text, color) = if app.status_message.is_empty() {
        ("Enter restores the selected entry as it was; x destroys everything in the trash.".to_string(), Color::Gray)
    } else if app.status_message.starts_with('✓') {
        (app.status_message.clone(), Color::Green)
    } else {
        (app.status_message.clone(), Color::Yellow)
    };
    let info = Paragraph::new(text)
        .style(Style::default().fg(color))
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

    let (text, color) = if app.status_message.is_empty() {
        ("c or Enter copies the selected one; r brings it back as the current password.".to_string(), Color::Gray)
    } else if app.status_message.starts_with('✓') {
        (app.status_message.clone(), Color::Green)
    } else {
        (app.status_message.clone(), Color::Yellow)
    };
    let info = Paragraph::new(text)
        .style(Style::default().fg(color))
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

    for (number, (input, title)) in app.detail_inputs.iter().zip(DETAIL_FIELDS).enumerate() {
        let style = if app.active_input == number {
            Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(Color::White)
        };
        let field = Paragraph::new(shown_in_details_form(&input.value))
            .style(style)
            .block(Block::default().title(title).borders(Borders::ALL));
        f.render_widget(field, chunks[number]);
    }

    let name = app.viewed_record.as_ref().map_or("", |record| record.name.as_str());
    let (text, color) = if app.status_message.is_empty() {
        (format!("What is recorded about '{name}'. Leave a field empty to clear it."), Color::Cyan)
    } else if app.status_message.starts_with('✓') {
        (app.status_message.clone(), Color::Green)
    } else {
        (app.status_message.clone(), Color::Red)
    };
    let status = Paragraph::new(text)
        .style(Style::default().fg(color))
        .block(Block::default().borders(Borders::ALL).title("Info"))
        .wrap(Wrap { trim: false });
    f.render_widget(status, chunks[4]);

    let active = app.active_input.min(NOTES_FIELD);
    let before = shown_in_details_form(app.detail_inputs[active].before_cursor());
    let column = ratatui::text::Line::from(before).width().min(u16::MAX as usize) as u16;
    let cursor_x = chunks[active].x + column.min(chunks[active].width.saturating_sub(2)) + 1;
    f.set_cursor_position((cursor_x, chunks[active].y + 1));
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
        .constraints([Constraint::Min(5), Constraint::Length(5), Constraint::Length(3)])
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

    // Status message
    if !app.status_message.is_empty() {
        let status_color = if app.status_message.starts_with('✓') { Color::Green } else { Color::Red };
        let status = Paragraph::new(app.status_message.as_str())
            .style(Style::default().fg(status_color))
            .block(Block::default().borders(Borders::ALL).title("Status"));
        f.render_widget(status, chunks[2]);
    }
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
            .constraints([Constraint::Length(3), Constraint::Length(3), Constraint::Length(5), Constraint::Length(3)])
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

        // Status message
        if !app.status_message.is_empty() {
            let status_color = if app.status_message.starts_with('✓') { Color::Green } else { Color::Red };
            let status = Paragraph::new(app.status_message.as_str())
                .style(Style::default().fg(status_color))
                .block(Block::default().borders(Borders::ALL).title("Status"));
            f.render_widget(status, chunks[3]);
        }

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
            .constraints([Constraint::Min(5), Constraint::Length(5), Constraint::Length(3)])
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

        // Status message
        if !app.status_message.is_empty() {
            let status_color = if app.status_message.starts_with('✓') { Color::Green } else { Color::Red };
            let status = Paragraph::new(app.status_message.as_str())
                .style(Style::default().fg(status_color))
                .block(Block::default().borders(Borders::ALL).title("Status"));
            f.render_widget(status, chunks[2]);
        }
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
        .constraints([Constraint::Min(8), Constraint::Length(5), Constraint::Length(3)])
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

    // Status message
    if !app.status_message.is_empty() {
        let status_color = if app.status_message.starts_with('✓') { Color::Green } else { Color::Red };
        let status = Paragraph::new(app.status_message.as_str())
            .style(Style::default().fg(status_color))
            .block(Block::default().borders(Borders::ALL).title("Status"));
        f.render_widget(status, chunks[2]);
    }
}

/// Renders the OTP generation form
fn render_generate_otp(f: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Length(5),
            Constraint::Length(3),
            Constraint::Min(0),
        ])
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

    // Status message
    if !app.status_message.is_empty() {
        let status_color = if app.status_message.starts_with('✓') { Color::Green } else { Color::Red };
        let status = Paragraph::new(app.status_message.as_str())
            .style(Style::default().fg(status_color))
            .block(Block::default().borders(Borders::ALL).title("Status"));
        f.render_widget(status, chunks[3]);
    }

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
        .constraints([Constraint::Length(3), Constraint::Length(5), Constraint::Length(3), Constraint::Min(0)])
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

    // Status message
    if !app.status_message.is_empty() {
        let status_color = if app.status_message.starts_with('✓') { Color::Green } else { Color::Red };
        let status = Paragraph::new(app.status_message.as_str())
            .style(Style::default().fg(status_color))
            .block(Block::default().borders(Borders::ALL).title("Status"));
        f.render_widget(status, chunks[2]);
    }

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
        .constraints([
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Length(6),
            Constraint::Length(4),
            Constraint::Min(0),
        ])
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

    if !app.status_message.is_empty() {
        let status_color = if app.status_message.starts_with('✓') { Color::Green } else { Color::Red };
        let status = Paragraph::new(app.status_message.as_str())
            .style(Style::default().fg(status_color))
            .block(Block::default().borders(Borders::ALL).title("Status"))
            .wrap(Wrap { trim: false });
        f.render_widget(status, chunks[3]);
    }

    let (field, column) = if app.active_input == 1 {
        (chunks[1], typed_password_cursor(app))
    } else {
        (chunks[0], app.app_name_input.cursor_column())
    };
    f.set_cursor_position((field.x + column.min(field.width.saturating_sub(2)) + 1, field.y + 1));
}
