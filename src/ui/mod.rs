#![cfg(feature = "tui")]

mod app;
mod event;
#[cfg(feature = "console")]
mod pick;
mod ui_render;

pub use app::App;
pub use event::{Event, EventHandler};
#[cfg(feature = "console")]
pub use pick::{pick, Ending};

use crossterm::{
    event::{DisableBracketedPaste, EnableBracketedPaste},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{backend::CrosstermBackend, Terminal};
use std::io;

/// Puts the terminal back the way the interface found it: out of raw mode, off the alternate
/// screen, with the cursor visible. Safe to call more than once.
fn restore_terminal() {
    let _ = disable_raw_mode();
    let _ = execute!(io::stdout(), DisableBracketedPaste, LeaveAlternateScreen, crossterm::cursor::Show);
}

/// Restores the terminal when the interface ends, however it ends: normally, through an
/// error returned half way, or by a panic that unwinds.
struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        restore_terminal();
    }
}

/// Makes a panic restore the terminal before its message is printed. Without this the
/// message would be written on the alternate screen and lost, and the shell would be left
/// in raw mode, where typed characters are not echoed.
fn restore_terminal_on_panic() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        restore_terminal();
        previous(info);
    }));
}

/// Runs the interactive TUI application
pub fn run_tui() -> io::Result<()> {
    // As for a command: a master password given in the environment says that the vault has
    // one, and the interface does not open on a vault that says it has none.
    crate::app::lock::check_what_the_environment_says().map_err(|error| io::Error::other(error.to_string()))?;

    restore_terminal_on_panic();

    // Setup terminal. From here on the guard restores it on every way out.
    enable_raw_mode()?;
    let _guard = TerminalGuard;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableBracketedPaste)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    // Create app state
    let mut app = App::new();
    let event_handler = EventHandler::new(250);

    // Main loop
    let res = run_app(&mut terminal, &mut app, event_handler);

    // Restore the terminal before printing anything meant to stay on screen
    drop(terminal);
    restore_terminal();

    if let Err(err) = res {
        eprintln!("Error: {:?}", err);
    }
    if app.closed_for_inactivity {
        eprintln!(
            "apppass closed after {} seconds without input (auto-lock).",
            app.auto_lock.map_or(0, |limit| limit.as_secs())
        );
    }

    Ok(())
}

/// Main application loop
fn run_app(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut App,
    mut event_handler: EventHandler,
) -> io::Result<()> {
    loop {
        terminal.draw(|f| ui_render::render(f, app))?;

        match event_handler.next()? {
            Some(Event::Key(key)) => app.handle_key(key)?,
            Some(Event::Paste(text)) => app.handle_paste(&text),
            _ => {}
        }
        app.tick();

        if app.should_quit {
            return Ok(());
        }
    }
}
