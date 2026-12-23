use crate::app::display::{date_utc, printable};
use crate::app::index::{Kind, Record};
use crate::app::keyring::now;
use crate::app::rotation;
use crate::app::settings::{trash_days, trash_retention_seconds};
use crate::app::transfer::OnConflict;
use crate::ui::app::{
    self, the_computer_can_open_it, App, ListFilter, ListSort, MenuItem, Mode, DETAIL_FIELDS, MENU, NOTES_FIELD,
};
use ratatui::{
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap},
    Frame,
};

/// Shown in place of a password. Its length says nothing about the password.
pub(super) const PASSWORD_MASK: &str = "********";

/// Sets the terminal cursor only when `(x, y)` lies strictly inside `f.area()`.
pub(super) fn set_cursor_safe(f: &mut Frame, x: u16, y: u16) {
    let area = f.area();
    if x < area.right() && y < area.bottom() {
        f.set_cursor_position((x, y));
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

/// Renders a single-line input field with horizontal scrolling so long values or paths stay
/// readable and the cursor always remains inside the box.
pub(super) fn render_input_field(
    f: &mut Frame,
    area: Rect,
    input: &app::InputField,
    title: &str,
    active: bool,
    reveal: bool,
) {
    let style = if active {
        Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::White)
    };
    let inner_w = usize::from(area.width.saturating_sub(2));
    let (visible, cursor_col) = visible_single_line(input, inner_w, reveal);
    let widget = Paragraph::new(visible).style(style).block(Block::default().title(title).borders(Borders::ALL));
    f.render_widget(widget, area);
    if active && area.width >= 3 && area.height >= 3 {
        let col = cursor_col.min(area.width.saturating_sub(2));
        set_cursor_safe(f, area.x + col + 1, area.y + 1);
    }
}

fn visible_single_line(input: &app::InputField, inner_w: usize, reveal: bool) -> (String, u16) {
    if inner_w == 0 {
        return (String::new(), 0);
    }
    if !reveal {
        let total = input.value.chars().count();
        let cursor = input.cursor_position.min(total);
        let start = (cursor + 1).saturating_sub(inner_w);
        let visible_len = total.saturating_sub(start).min(inner_w);
        let col = cursor.saturating_sub(start).min(u16::MAX as usize) as u16;
        return ("•".repeat(visible_len), col);
    }
    let before = input.before_cursor();
    let mut start_byte = 0;
    if Line::from(before).width() >= inner_w {
        start_byte = before.len();
        for (idx, _) in before.char_indices() {
            if Line::from(&before[idx..]).width() < inner_w {
                start_byte = idx;
                break;
            }
        }
    }
    let col = Line::from(&before[start_byte..]).width().min(u16::MAX as usize) as u16;
    let tail = &input.value[start_byte..];
    let mut shown = String::new();
    for ch in tail.chars() {
        shown.push(ch);
        if Line::from(shown.as_str()).width() > inner_w {
            shown.pop();
            break;
        }
    }
    (shown, col)
}

/// What a list of applications is being searched for, for its title. Empty without a search.
fn search_in_title(app: &App) -> String {
    match (app.searching, app.search.value.is_empty(), app.search_is_fuzzy) {
        (true, _, _) => format!(" | Search: {}_", app.search.value),
        (false, false, true) => format!(" | Similar to: {} (Esc clears)", app.search.value),
        (false, false, false) => format!(" | Search: {} (Esc clears)", app.search.value),
        (false, true, _) => String::new(),
    }
}

/// What to say in place of a list of applications that has nothing to show.
fn nothing_to_list(app: &App, when_the_vault_is_empty: &str) -> String {
    if !app.search.value.is_empty() {
        format!("Nothing matches '{}'.\nEsc clears the search.", app.search.value)
    } else if app.list_filter != ListFilter::All {
        format!("No entries match the filter [{}].\nPress f to switch filter or Esc to clear.", app.list_filter.label())
    } else {
        when_the_vault_is_empty.to_string()
    }
}

/// An application as a row of a list: its name and, when recorded, metadata badges.
fn row_of(entry: &crate::ui::app::PasswordEntry) -> String {
    if entry.summary.is_empty() {
        format!("  {}  ", entry.app_name)
    } else {
        format!("  {}  -  {}  ", entry.app_name, entry.summary)
    }
}

/// `text` in lines of at most `width` columns, cut between words.
pub(super) fn wrapped(text: &str, width: usize) -> Vec<String> {
    let columns = |text: &str| Line::from(text).width();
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

/// Draws the status message, if there is one (and no confirmation modal is active), at the foot
/// of `area`. Returns the remaining `area`.
fn render_status(f: &mut Frame, area: Rect, app: &App) -> Rect {
    if app.status_message.is_empty() || app.pending.is_some() {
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

/// Draws a full-width centered modal asking the user to confirm a destructive action.
fn render_confirmation_modal(f: &mut Frame, app: &App) {
    let area = f.area();
    if area.width < 4 || area.height < 3 {
        return;
    }
    let lines = wrapped(&app.status_message, area.width.saturating_sub(2).into());
    let modal_h = u16::try_from(lines.len()).unwrap_or(u16::MAX).saturating_add(2).min(area.height).max(3);
    let y = area.y + area.height.saturating_sub(modal_h) / 2;
    let modal_area = Rect { x: area.x, y, width: area.width, height: modal_h };
    f.render_widget(Clear, modal_area);
    let modal =
        Paragraph::new(lines.join("\n")).style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)).block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Confirm Action (y: confirm | any other key: cancel) ")
                .border_style(Style::default().fg(Color::Yellow)),
        );
    f.render_widget(modal, modal_area);
}

/// Draws the contextual keyboard shortcut overlay (`?` / `F1`).
fn render_help_modal(f: &mut Frame, app: &App) {
    let area = f.area();
    if area.width < 12 || area.height < 6 {
        return;
    }
    let mut lines: Vec<&str> = match app.mode {
        Mode::Menu => vec![
            "↑/↓ or j/k    Move selection",
            "Enter           Open selected screen",
            "l               Lock vault immediately (if protected)",
            "q / Esc         Quit AppPass",
        ],
        Mode::List => vec![
            "↑/↓ or j/k    Move selection   |  PgUp/PgDn/Home/End: Jump",
            "/               Search names, users, URLs, tags, notes (+ fuzzy)",
            "Enter           Open entry details & live 2FA view",
            "c / u / t       Copy password / user name / 2FA code",
            "l / o           Guided Sign-In / Open web page in browser",
            "a / d           Add new entry / Delete selected entry",
            "f / s / r       Cycle filter / Cycle sort / Refresh list",
        ],
        Mode::View => vec![
            "s               Show or hide password",
            "c / u / t       Copy password / user name / live 2FA code",
            "l / o           Guided Sign-In / Open web page in browser",
            "g / p           Regenerate random password / Set custom password",
            "e / n / m / d   Edit details / Rename / Move to vault / Delete",
            "f / k / h       Other secrets / 2FA seed / Password history",
            "q / S           Show QR code (incl. Wi-Fi) / Manage SSH key",
        ],
        Mode::Create => vec![
            "F5              Switch entry type (Auto/Custom/Memorizable/Temp)",
            "Tab / ↑ / ↓     Move between fields",
            "F2              Show/hide custom password",
            "F3 / F4         Toggle symbols / exclude look-alike characters",
            "Enter           Create entry (and copy generated password)",
        ],
        Mode::Generator => vec![
            "r / Enter       Generate a new candidate",
            "s / F2          Show or hide candidate",
            "c               Copy candidate to clipboard",
            "F5              Switch Random Characters / Memorizable Diceware",
            "←/→ or -/+      Adjust length or word count",
            "F3 / F4         Toggle symbols / look-alikes (random mode)",
        ],
        Mode::Details => vec![
            "Tab / BackTab   Move between fields",
            "F3 / Alt+Enter  Insert line break inside Notes",
            "↑ / ↓           Move lines in Notes or switch fields",
            "Enter           Save all details",
        ],
        Mode::Settings => vec![
            "↑/↓ or j/k    Select setting",
            "Enter / e       Edit value (empty resets to default)",
            "Space           Toggle on/off switches (symbols, no-ambiguous)",
            "r / F8          Reset selected setting to default",
            "b / F5          Save encrypted automatic backup now",
        ],
        Mode::MasterPassword => vec![
            "Tab / F2        Switch field / Show or hide typed passwords",
            "Enter           Set or change master password",
            "F5 / F9         Create / Remove 30-char recovery code",
            "F6 / F7 / F8    Toggle Windows Hello / Open Doctor / Remove master pw",
        ],
        #[cfg(feature = "console")]
        Mode::Audit => vec![
            "↑/↓ or j/k    Navigate findings",
            "Enter / g       Open entry / Regenerate weak password directly",
            "[ / ]           Decrease / Increase age threshold (days)",
            "l               Check passwords against Have I Been Pwned",
        ],
        Mode::Secrets => vec![
            "↑/↓ / c / s     Navigate / Copy / Show-hide selected secret",
            "a / e / x / q   Add / Change / Destroy / QR code of secret",
        ],
        _ => vec![
            "Tab / BackTab   Switch input fields",
            "F2              Show or hide masked fields",
            "Enter           Confirm / Submit",
            "Esc             Go back / Cancel",
        ],
    };
    lines.push("");
    lines.push("Global shortcuts:");
    lines.push("  Ctrl+L        Clear clipboard immediately");
    lines.push("  Ctrl+W/U/K    Delete word / clear field / delete to end");
    lines.push("  Ctrl+A / E    Jump to start / end of field");
    lines.push("  ? / F1        Close this help window");

    let w = area.width.min(76);
    let h = u16::try_from(lines.len() + 2).unwrap_or(u16::MAX).min(area.height);
    let modal_area = Rect {
        x: area.x + area.width.saturating_sub(w) / 2,
        y: area.y + area.height.saturating_sub(h) / 2,
        width: w,
        height: h,
    };
    f.render_widget(Clear, modal_area);
    let help = Paragraph::new(lines.join("\n"))
        .style(Style::default().fg(Color::White))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Keyboard Shortcuts (Esc / ? / F1: close) ")
                .border_style(Style::default().fg(Color::Cyan)),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(help, modal_area);
}

/// Main render function
pub fn render(f: &mut Frame, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(0), Constraint::Length(3)])
        .split(f.area());

    render_header(f, chunks[0], app);
    let area = render_status(f, chunks[1], app);

    match app.mode {
        Mode::Menu => render_menu(f, area, app),
        Mode::Create => app::create::render_create(f, area, app),
        Mode::Generator => app::create::render_generator(f, area, app),
        Mode::List => render_list(f, area, app),
        Mode::View => render_view(f, area, app),
        Mode::Export => render_export(f, area, app),
        Mode::Import => render_import(f, area, app),
        Mode::Settings => app::settings_ui::render(f, area, app),
        Mode::Details => render_details(f, area, app),
        Mode::History => render_history(f, area, app),
        Mode::Trash => render_trash(f, area, app),
        Mode::Unlock => render_unlock(f, area, app),
        Mode::MasterPassword => app::security::render_master_password(f, area, app),
        Mode::RecoveryCodeShown => app::security::render_recovery_code_shown(f, area, app),
        Mode::Recover => app::security::render_recover(f, area, app),
        Mode::Doctor => app::security::render_doctor(f, area, app),
        #[cfg(feature = "console")]
        Mode::Audit => app::audit::render(f, area, app),
        #[cfg(feature = "console")]
        Mode::Sync => app::sync::render(f, area, app),
        Mode::Vaults => app::vaults::render(f, area, app),
        Mode::Secrets => app::entry::render_secrets(f, area, app),
        Mode::Seed => app::entry::render_seed(f, area, app),
        Mode::Rename => app::entry::render_rename(f, area, app),
        Mode::GuidedLogin => app::login::render(f, area, app),
        Mode::ReplacePassword => app::entry::render_replace_password(f, area, app),
        Mode::MoveEntry => app::entry::render_move_entry(f, area, app),
        #[cfg(feature = "console")]
        Mode::Qr => app::entry::render_qr(f, area, app),
        #[cfg(feature = "console")]
        Mode::SshKey => app::entry::render_ssh_key(f, area, app),
    }

    render_footer(f, chunks[2], app);

    if app.pending.is_some() && !app.status_message.is_empty() {
        render_confirmation_modal(f, app);
    } else if app.show_help {
        render_help_modal(f, app);
    }
}

/// Renders the header with vault name and live clipboard / auto-lock countdowns.
fn render_header(f: &mut Frame, area: Rect, app: &App) {
    let mut title = match crate::app::vaults::current() {
        Some(vault) => format!("🔒 AppPass - vault: {vault}"),
        None => "🔒 AppPass - Interactive Password Manager".to_string(),
    };
    let moment = std::time::Instant::now();
    if let Some(until) = app.clipboard_until.get() {
        let secs = until.saturating_duration_since(moment).as_secs();
        if secs > 0 {
            title.push_str(&format!("  |  📋 {secs}s (Ctrl+L: clear)"));
        }
    }
    if app.mode != Mode::Unlock {
        if let Some(limit) = app.auto_lock {
            let idle = moment.saturating_duration_since(app.last_activity);
            let rem = limit.saturating_sub(idle).as_secs();
            if rem <= 15 {
                title.push_str(&format!("  |  ⏳ Lock in {rem}s"));
            }
        }
    }
    let widget = Paragraph::new(title)
        .style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD))
        .alignment(Alignment::Center)
        .block(Block::default().borders(Borders::ALL).style(Style::default().fg(Color::White)));
    f.render_widget(widget, area);
}

/// Renders the footer with concise help text that always fits on an 80-column terminal.
fn render_footer(f: &mut Frame, area: Rect, app: &App) {
    let help_text = match app.mode {
        Mode::Menu => "↑↓/jk: Move | Enter: Select | l: Lock | ?: Help | q/Esc: Quit",
        Mode::Create => match app.create_kind {
            app::create::CreateKind::Custom => "Tab: Field | F5: Type | F2: Show/Hide | Enter: Save | Esc: Back",
            app::create::CreateKind::Memorizable => "Tab: Field | F5: Type | Enter: Save | Esc: Back",
            _ => "Tab: Field | F5: Type | F3/F4: Options | Enter: Save | Esc: Back",
        },
        Mode::Generator => "r/Enter: New | s/F2: Show | c: Copy | F5: Mode | ←→: Size | Esc: Back",
        Mode::List if app.searching => "Type to search | Enter: Done | Esc: Cancel",
        Mode::List => "/: Search | Enter: View | c: Copy | l: Login | a: Add | ?: Help | Esc: Back",
        Mode::View => "s: Show | c: Copy | t: 2FA | g: Regen | e: Edit | ?: Help | Esc: Back",
        Mode::Export => "Tab: Field | F2: Show/Hide | Enter: Export | Esc: Back",
        Mode::Import => "Tab: Field | F2: Show | F5: Dry-run | F6: Conflict | Enter: Go | Esc: Back",
        Mode::Settings if app.is_editing => "Enter: Save (empty resets) | Esc: Cancel",
        Mode::Settings => "↑↓: Select | Enter: Edit | Space: Toggle | r: Reset | b: Backup | Esc: Back",
        Mode::Details => "Tab: Field | ↑↓: Move | F3/Alt+Enter: Newline | Enter: Save | Esc: Cancel",
        Mode::History => "↑↓: Navigate | c/Enter: Copy | r: Roll back | Esc: Back",
        Mode::Trash => "↑↓: Navigate | Enter: Restore | x: Empty trash | Esc: Back",
        Mode::Unlock => match (the_computer_can_open_it(), crate::app::lock::has_recovery_code().unwrap_or(false)) {
            (true, true) => "Enter: Unlock | F2: Show | F3: Hello | F7: Recover | F6: Vaults | Esc: Quit",
            (true, false) => "Enter: Unlock | F2: Show | F3: Windows Hello | F6: Vaults | Esc: Quit",
            (false, true) => "Enter: Unlock | F2: Show | F7: Recover | F6: Vaults | Esc: Quit",
            (false, false) => "Enter: Unlock | F2: Show/Hide | F6: Vaults | Esc: Quit",
        },
        Mode::MasterPassword => "Tab: Field | F2: Show | F5: Recov | F6: Hello | F7: Doctor | Esc: Back",
        Mode::RecoveryCodeShown => "c: Copy recovery code | Enter/Esc: Back",
        Mode::Recover => "Tab: Field | F2: Show/Hide | Enter: Reset Password | Esc: Cancel",
        Mode::Doctor if app.is_editing => "Type unlisted credential name | Enter: Adopt | Esc: Cancel",
        Mode::Doctor => "↑↓: Navigate | Enter: Open | r: Repair | a: Adopt | Esc: Back",
        #[cfg(feature = "console")]
        Mode::Audit => "↑↓: Move | Enter: Open | g: Regen | [ ]: Age | l: Leaks | Esc: Back",
        #[cfg(feature = "console")]
        Mode::Sync => "Tab: Field | F2: Show | F5: Dry-run | F6: Entry | Enter: Sync | Esc: Back",
        Mode::Vaults if app.is_editing => "Enter: Create | Esc: Cancel",
        Mode::Vaults => "↑↓: Move | Enter: Use | n: New | x: Delete | Esc: Back",
        Mode::Secrets if app.is_editing => "Tab: Field | F2: Show/Hide | Enter: Save | Esc: Cancel",
        Mode::Secrets => "↑↓ | c: Copy | s: Show | a: Add | e: Edit | x: Del | q: QR | Esc: Back",
        Mode::Seed => "F2: Show/Hide | Enter: Save | F8: Remove it | Esc: Cancel",
        Mode::Rename => "Enter: Save | Esc: Cancel",
        Mode::GuidedLogin => "Enter/n: Next | b: Prev | c: Copy | o: Open page | Esc: Cancel",
        Mode::ReplacePassword => "F2: Show/Hide | Enter: Save | Esc: Cancel",
        Mode::MoveEntry => "↑↓: Vault | Tab: Password | F5: Move/Copy | Enter: Go | Esc: Cancel",
        #[cfg(feature = "console")]
        Mode::Qr => "q / Enter / Esc: Back",
        #[cfg(feature = "console")]
        Mode::SshKey if app.ssh_public.is_some() => "c/Enter: Copy public key | x: Remove key | Esc: Back",
        #[cfg(feature = "console")]
        Mode::SshKey => "Tab: Field | F2: Show | F5: Generate/Import | Enter: Save | Esc: Cancel",
    };

    let footer = Paragraph::new(help_text)
        .style(Style::default().fg(Color::Gray))
        .alignment(Alignment::Center)
        .block(Block::default().borders(Borders::ALL));
    f.render_widget(footer, area);
}

/// Renders the streamlined main menu
fn render_menu(f: &mut Frame, area: Rect, app: &App) {
    let has_passwords = app.has_passwords();

    let items: Vec<ListItem> = MENU
        .iter()
        .enumerate()
        .map(|(i, item)| {
            let (label, missing) = match item {
                MenuItem::List => ("Passwords (list, search, view & manage)", None),
                MenuItem::Create => ("Create Entry (generated, custom, passphrase, temporary)", None),
                MenuItem::Generator => ("Password Generator (scratchpad, without saving)", None),
                #[cfg(feature = "console")]
                MenuItem::Audit => {
                    ("Audit Passwords (weak, reused, old, leaked)", (!has_passwords).then_some("(No passwords)"))
                }
                #[cfg(feature = "console")]
                MenuItem::Sync => ("Synchronise with a File", None),
                MenuItem::Export => ("Export Passwords", (!has_passwords).then_some("(No passwords)")),
                MenuItem::Import => ("Import Passwords", None),
                MenuItem::Trash => ("Trash (restore deleted passwords)", None),
                MenuItem::Vaults => ("Vaults (switch, create or delete)", None),
                MenuItem::Settings => ("Settings & Automatic Backups", None),
                MenuItem::MasterPassword => ("Security & Doctor (Master Password, Recovery, Hello)", None),
                MenuItem::Exit => ("Exit", None),
            };
            let enabled = missing.is_none();
            let text = match missing {
                None => format!("  {label}  "),
                Some(missing) => format!("  {label} {missing}  "),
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

/// Renders the password list with optional filter/sort status and responsive split-pane preview.
fn render_list(f: &mut Frame, area: Rect, app: &App) {
    let mut title = format!("Passwords ({}){}", app.password_list.len(), search_in_title(app));
    if app.list_filter != ListFilter::All {
        title.push_str(&format!(" | Filter: {}", app.list_filter.label()));
    }
    if app.list_sort != ListSort::NameAsc {
        title.push_str(&format!(" | Sort: {}", app.list_sort.label()));
    }

    if app.password_list.is_empty() {
        let empty_msg = Paragraph::new(nothing_to_list(app, "No passwords stored yet.\nPress 'a' to create one!"))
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

    if area.width >= 88 {
        let panes = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(52), Constraint::Percentage(48)])
            .split(area);
        render_scrolling(f, panes[0], list, app.selected_list_item, app);
        render_list_preview(f, panes[1], app);
    } else {
        render_scrolling(f, area, list, app.selected_list_item, app);
    }
}

/// Renders the metadata-only preview pane in `Mode::List`. Never reads passwords.
fn render_list_preview(f: &mut Frame, area: Rect, app: &App) {
    let record = app.password_list.get(app.selected_list_item).and_then(|entry| app.record_in_loaded(&entry.app_name));
    let Some(record) = record else {
        return;
    };
    let title = format!("Preview: {} (metadata only)", printable(&record.name));
    let preview = Paragraph::new(record_summary_lines(record).join("\n"))
        .style(Style::default().fg(Color::White))
        .block(Block::default().title(title).borders(Borders::ALL))
        .wrap(Wrap { trim: false });
    f.render_widget(preview, area);
}

/// Formats metadata lines of `record` without reading any secret from the credential store.
fn record_summary_lines(record: &Record) -> Vec<String> {
    let details = &record.details;
    let mut lines = Vec::new();
    let kind_text = match record.kind {
        Kind::Auto => "generated",
        Kind::Custom => "custom",
        Kind::Temporary => "temporary",
    };
    if record.kind == Kind::Temporary {
        let left = record.expires_at.unwrap_or(0).saturating_sub(now());
        lines.push(format!("Kind:      {kind_text} ({left}s left)"));
    } else {
        lines.push(format!("Kind:      {kind_text}"));
    }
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
        lines.push("No details recorded yet.".to_string());
    }
    if let (Some(days), Some(due)) = (details.rotate_every, rotation::due(record, now())) {
        lines.push(format!("Rotate:    every {days}d ({})", due.describe()));
    }
    let date = |seconds: Option<u64>| seconds.map_or("unknown".to_string(), date_utc);
    lines.push(format!("Created:   {}   Changed: {} (UTC)", date(record.created_at), date(record.changed_at)));
    if !record.fields.is_empty() {
        let names: Vec<&str> = record.fields.iter().map(|field| field.name.as_str()).collect();
        lines.push(format!("Secrets:   {}", names.join(", ")));
    }
    if record.totp.is_some() {
        lines.push("One-time codes: yes (t: copy code)".to_string());
    }
    if !record.history.is_empty() {
        lines.push(format!("Previous passwords: {}", record.history.len()));
    }
    lines
}

/// Renders the single entry view with live TOTP countdown and complete action shortcuts.
fn render_view(f: &mut Frame, area: Rect, app: &App) {
    let name = app.viewed_name().unwrap_or_default();

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(3), Constraint::Length(4)])
        .split(area);

    let shown = match (&app.viewed, app.reveal) {
        (Some(password), true) => password.as_str(),
        _ => PASSWORD_MASK,
    };
    let password = Paragraph::new(shown)
        .style(Style::default().fg(Color::Green).add_modifier(Modifier::BOLD))
        .block(Block::default().title(format!("Password of '{}'", printable(&name))).borders(Borders::ALL))
        .wrap(Wrap { trim: false });

    if let Some(totp) = &app.viewed_totp {
        let top = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(52), Constraint::Percentage(48)])
            .split(chunks[0]);
        f.render_widget(password, top[0]);

        let code = totp.code_at(now());
        let period = totp.period().max(1);
        let filled = ((code.seconds_left * 12).div_ceil(period) as usize).min(12);
        let bar = format!("{}{}", "█".repeat(filled), "░".repeat(12 - filled));
        let color = if code.seconds_left <= 5 {
            Color::Red
        } else if code.seconds_left <= 10 {
            Color::Yellow
        } else {
            Color::Green
        };
        let line = Line::from(vec![
            Span::styled(format!(" {} ", code.digits), Style::default().fg(color).add_modifier(Modifier::BOLD)),
            Span::styled(format!("[{bar}] {}s", code.seconds_left), Style::default().fg(color)),
        ]);
        let totp_box =
            Paragraph::new(line).block(Block::default().title("2FA Code (t: copy | k: key)").borders(Borders::ALL));
        f.render_widget(totp_box, top[1]);
    } else {
        f.render_widget(password, chunks[0]);
    }

    let details = Paragraph::new(recorded_about_the_viewed_entry(app))
        .style(Style::default().fg(Color::White))
        .block(Block::default().title("Details (e: edit)").borders(Borders::ALL))
        .wrap(Wrap { trim: false });
    f.render_widget(details, chunks[1]);

    let help = if cfg!(feature = "console") {
        "g: regen | p: password | d: delete | m: move | l: login | q: QR | S: SSH\n\
         e: edit details | n: rename | o: open page | f: secrets | k: 2FA | h: history"
    } else {
        "g: regen | p: password | d: delete | m: move | l: login\n\
         e: edit details | n: rename | o: open page | f: secrets | k: 2FA | h: history"
    };
    let info = Paragraph::new(help)
        .style(Style::default().fg(Color::Gray))
        .alignment(Alignment::Center)
        .block(Block::default().borders(Borders::ALL).title("Actions"))
        .wrap(Wrap { trim: false });
    f.render_widget(info, chunks[2]);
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
    if let (Some(days), Some(due)) = (details.rotate_every, rotation::due(record, now())) {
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

    render_input_field(f, chunks[1], &app.password_input, "Master password (F2: show/hide)", true, app.reveal);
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
                Kind::Auto => "generated",
                Kind::Custom => "custom",
                Kind::Temporary => "temporary",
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

/// Renders the form that edits what is recorded about an entry, with real multi-line notes.
fn render_details(f: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Min(4),
            Constraint::Length(3),
            Constraint::Length(3),
        ])
        .margin(1)
        .split(area);
    let addr_tags = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(chunks[1]);

    render_input_field(f, chunks[0], &app.detail_inputs[0], DETAIL_FIELDS[0], app.active_input == 0, true);
    render_input_field(f, addr_tags[0], &app.detail_inputs[1], DETAIL_FIELDS[1], app.active_input == 1, true);
    render_input_field(f, addr_tags[1], &app.detail_inputs[2], DETAIL_FIELDS[2], app.active_input == 2, true);
    render_multiline_notes(f, chunks[2], &app.detail_inputs[NOTES_FIELD], app.active_input == NOTES_FIELD);
    render_input_field(f, chunks[3], &app.detail_inputs[4], DETAIL_FIELDS[4], app.active_input == 4, true);

    let name = app.viewed_record.as_ref().map_or("", |record| record.name.as_str());
    let status = Paragraph::new(format!("What is recorded about '{name}'. Leave a field empty to clear it."))
        .style(Style::default().fg(Color::Cyan))
        .block(Block::default().borders(Borders::ALL).title("Info"))
        .wrap(Wrap { trim: false });
    f.render_widget(status, chunks[4]);
}

fn render_multiline_notes(f: &mut Frame, area: Rect, input: &app::InputField, active: bool) {
    let style = if active {
        Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::White)
    };
    let inner_w = usize::from(area.width.saturating_sub(2));
    let inner_h = usize::from(area.height.saturating_sub(2));
    if inner_w == 0 || inner_h == 0 {
        f.render_widget(
            Paragraph::new("")
                .style(style)
                .block(Block::default().title(DETAIL_FIELDS[NOTES_FIELD]).borders(Borders::ALL)),
            area,
        );
        return;
    }

    let (cursor_line, cursor_col) = input.cursor_line_and_display_col();
    let v_scroll = (cursor_line + 1).saturating_sub(inner_h);
    let h_scroll = if usize::from(cursor_col) >= inner_w { usize::from(cursor_col) + 1 - inner_w } else { 0 };

    let all_lines: Vec<&str> = input.value.split('\n').collect();
    let visible_lines: Vec<String> = all_lines
        .iter()
        .skip(v_scroll)
        .take(inner_h)
        .map(|line| slice_display_window(line, h_scroll, inner_w))
        .collect();

    let widget = Paragraph::new(visible_lines.join("\n"))
        .style(style)
        .block(Block::default().title(DETAIL_FIELDS[NOTES_FIELD]).borders(Borders::ALL));
    f.render_widget(widget, area);

    if active && area.width >= 3 && area.height >= 3 {
        let vis_row = cursor_line.saturating_sub(v_scroll).min(inner_h.saturating_sub(1)) as u16;
        let vis_col = usize::from(cursor_col).saturating_sub(h_scroll).min(inner_w.saturating_sub(1)) as u16;
        set_cursor_safe(f, area.x + 1 + vis_col, area.y + 1 + vis_row);
    }
}

/// Slices a line horizontally starting at display column `skip_cols` up to `max_cols`.
fn slice_display_window(line: &str, skip_cols: usize, max_cols: usize) -> String {
    let mut skipped = 0usize;
    let mut out = String::new();
    let mut out_w = 0usize;
    let mut buf = [0u8; 4];
    for ch in line.chars() {
        let ch_w = Line::from(ch.encode_utf8(&mut buf) as &str).width();
        if skipped < skip_cols {
            skipped += ch_w;
            continue;
        }
        if out_w + ch_w > max_cols {
            break;
        }
        out.push(ch);
        out_w += ch_w;
    }
    out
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

/// Renders the import passwords form with conflict strategy and optional dry-run preview.
fn render_import(f: &mut Frame, area: Rect, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Length(3), Constraint::Min(4)])
        .margin(1)
        .split(area);

    render_input_field(
        f,
        chunks[0],
        &app.app_name_input,
        "File Path (e.g., passwords.csv or backup.apppass)",
        app.active_input == 0,
        true,
    );
    let conflict_label = match app.import_on_conflict {
        OnConflict::Fail => "fail (abort on existing)",
        OnConflict::Skip => "skip existing",
        OnConflict::Overwrite => "overwrite existing",
    };
    render_input_field(
        f,
        chunks[1],
        &app.password_input,
        &format!("Passphrase (if encrypted; F2: show) | Conflict (F6): {conflict_label}"),
        app.active_input == 1,
        app.reveal,
    );

    if app.import_preview.is_empty() {
        let info = Paragraph::new(
            "ℹ️  Import Passwords\n\
             Reads a file exported by apppass (plain or encrypted) or by another password manager/browser.\n\
             F5: Dry-run (preview what would be created/replaced without changing the vault)\n\
             F6: Conflict policy (fail / skip / overwrite)",
        )
        .style(Style::default().fg(Color::Cyan))
        .block(Block::default().borders(Borders::ALL).title("Info"))
        .wrap(Wrap { trim: false });
        f.render_widget(info, chunks[2]);
    } else {
        let items: Vec<ListItem> = app
            .import_preview
            .iter()
            .enumerate()
            .map(|(row, line)| {
                let style = if row == app.selected_import_line {
                    Style::default().fg(Color::Black).bg(Color::Cyan).add_modifier(Modifier::BOLD)
                } else {
                    Style::default().fg(Color::White)
                };
                ListItem::new(format!("  {line}")).style(style)
            })
            .collect();
        let list = List::new(items)
            .block(Block::default().borders(Borders::ALL).title("Dry-Run Preview (↑↓ scroll | Enter: import now)"));
        render_scrolling(f, chunks[2], list, app.selected_import_line, app);
    }
}

/// Renders what the export form uses: file path, passphrase, and explanation.
fn render_file_form(f: &mut Frame, area: Rect, app: &App, passphrase_title: &str, info_text: &str) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Length(3), Constraint::Length(6), Constraint::Min(0)])
        .margin(1)
        .split(area);

    render_input_field(
        f,
        chunks[0],
        &app.app_name_input,
        "File Path (e.g., passwords.csv)",
        app.active_input == 0,
        true,
    );
    render_input_field(f, chunks[1], &app.password_input, passphrase_title, app.active_input == 1, app.reveal);

    let info = Paragraph::new(info_text)
        .style(Style::default().fg(Color::Cyan))
        .block(Block::default().borders(Borders::ALL).title("Info"))
        .wrap(Wrap { trim: false });
    f.render_widget(info, chunks[2]);
}
