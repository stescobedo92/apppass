//! Copying a secret to the clipboard, and taking it back off afterwards.
//!
//! A command-line process ends as soon as it has answered, so it cannot clear the clipboard
//! later by itself. On Linux it could not even keep the secret available: there the
//! clipboard belongs to the process that filled it and empties when that process exits.
//! Copying is therefore handed to a short-lived helper: a second `apppass` process that
//! receives the secret through a pipe (never on its command line), puts it on the clipboard,
//! waits, and removes it if it is still there.

use crate::app::display::printable;
use crate::app::error::{AppError, AppResult};
use std::io::{Read, Write};
use std::time::Duration;
use zeroize::Zeroizing;

/// First argument of the helper process. Its second argument is the time to wait in seconds.
pub const HELPER_FLAG: &str = "--clipboard-helper";

/// Seconds a secret stays on the clipboard when the user has not chosen.
pub const DEFAULT_CLEAR_AFTER: u64 = 45;
/// Shortest time a secret can be left on the clipboard, in seconds.
pub const MIN_CLEAR_AFTER: u64 = 1;
/// Longest time a secret can be left on the clipboard, in seconds.
pub const MAX_CLEAR_AFTER: u64 = 600;

/// What the helper answers once the secret is on the clipboard.
const READY: &str = "ready";

/// Parses the number of seconds given to `--clipboard-timeout`.
pub fn parse_clear_after(text: &str) -> AppResult<u64> {
    match text.parse::<u64>() {
        Ok(seconds) if (MIN_CLEAR_AFTER..=MAX_CLEAR_AFTER).contains(&seconds) => Ok(seconds),
        _ => Err(AppError::InvalidInput(format!(
            "'{}' is not a valid clipboard timeout: expected a number of seconds between \
             {MIN_CLEAR_AFTER} and {MAX_CLEAR_AFTER}",
            printable(text)
        ))),
    }
}

/// Copies `secret` to the clipboard and arranges for it to be removed after `clear_after`
/// seconds, unless something else has been copied by then.
///
/// # Errors
///
/// [`AppError::Clipboard`] if there is no clipboard to copy to (a session without a display,
/// for example). Nothing has been printed or copied in that case.
#[cfg(not(test))]
pub fn copy_secret(secret: &str, clear_after: u64) -> AppResult<()> {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};

    let unavailable = |reason: String| AppError::Clipboard(reason);

    let program = std::env::current_exe().map_err(|error| unavailable(error.to_string()))?;
    let mut command = Command::new(program);
    command
        .arg(HELPER_FLAG)
        .arg(clear_after.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    crate::app::lock::keep_from(&mut command);
    detach(&mut command);
    #[cfg(windows)]
    keep_standard_streams_out_of_children();

    let mut helper = command.spawn().map_err(|error| unavailable(error.to_string()))?;
    // The pipe is the only place the secret travels through. Closing it tells the helper that
    // the secret is complete.
    let delivered = helper
        .stdin
        .take()
        .map(|mut pipe| pipe.write_all(secret.as_bytes()))
        .unwrap_or_else(|| Err(std::io::Error::other("no pipe to the helper")));

    let mut answer = String::new();
    if let Some(pipe) = helper.stdout.take() {
        let _ = BufReader::new(pipe).read_line(&mut answer);
    }
    match (delivered, answer.trim()) {
        // From here on the helper is on its own; it must outlive this process.
        (Ok(()), READY) => Ok(()),
        (Err(error), _) => Err(unavailable(error.to_string())),
        (Ok(()), "") => Err(unavailable("the clipboard helper did not start".to_string())),
        (Ok(()), reason) => Err(unavailable(reason.to_string())),
    }
}

/// In unit tests nothing is copied and no process is started: the secret is only remembered
/// so that a test can ask what would have been copied.
#[cfg(test)]
pub fn copy_secret(secret: &str, _clear_after: u64) -> AppResult<()> {
    COPIED.with(|copied| *copied.borrow_mut() = Some(secret.to_string()));
    Ok(())
}

#[cfg(test)]
thread_local! {
    static COPIED: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// What the code under test last asked to copy, in this thread.
#[cfg(test)]
pub fn last_copied() -> Option<String> {
    COPIED.with(|copied| copied.borrow().clone())
}

/// Empties the clipboard immediately.
#[cfg_attr(not(feature = "tui"), allow(dead_code))]
pub fn clear_now() -> AppResult<()> {
    #[cfg(not(test))]
    {
        let mut clipboard = backend::open().map_err(AppError::Clipboard)?;
        clipboard.clear();
        Ok(())
    }
    #[cfg(test)]
    {
        COPIED.with(|copied| *copied.borrow_mut() = None);
        Ok(())
    }
}

/// Keeps the helper running after this process has ended and its terminal has closed.
#[cfg(not(test))]
pub fn detach(command: &mut std::process::Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // No console of its own and none inherited: it survives the parent's console and
        // never flashes a window.
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Its own process group: Ctrl-C and the hang-up sent to the terminal's foreground
        // group when the terminal closes do not reach it.
        command.process_group(0);
    }
}

/// Stops child processes from inheriting this process's standard streams.
///
/// On Windows a child receives every inheritable handle of its parent, not just the ones it is
/// given as its own standard streams. The helper would therefore keep this process's output
/// open until it exits, and whoever is reading that output (a script, an editor, a test) would
/// wait all that time for it to end. The standard library can only switch this off through an
/// unstable API, so the inheritance flag of the three standard handles is cleared directly.
/// The helper is unaffected: it gets its own pipes.
///
/// This and one call in `app::run` are the only `unsafe` code in the application.
#[cfg(all(windows, not(test)))]
#[allow(unsafe_code)]
pub fn keep_standard_streams_out_of_children() {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{SetHandleInformation, HANDLE_FLAG_INHERIT};

    let streams =
        [std::io::stdin().as_raw_handle(), std::io::stdout().as_raw_handle(), std::io::stderr().as_raw_handle()];
    for handle in streams {
        if !handle.is_null() {
            // SAFETY: `handle` is one of this process's standard handles, which stay open for
            // as long as the process runs. The call only changes a flag of that handle; it
            // reads and writes no memory of ours, and a handle it cannot change (a detached
            // process has none) makes it return an error that is safe to ignore.
            unsafe {
                SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0);
            }
        }
    }
}

/// Body of the helper process: reads the secret from standard input, copies it, answers on
/// standard output, waits `clear_after` seconds and clears the clipboard if it still holds
/// the secret. Returns the process exit code.
pub fn run_helper(clear_after: u64) -> i32 {
    // Wiped when the helper ends, so the secret does not linger in freed memory.
    let mut secret = Zeroizing::new(String::new());
    if std::io::stdin().read_to_string(&mut secret).is_err() || secret.is_empty() {
        println!("no secret was received");
        return 1;
    }

    let mut clipboard = match backend::open() {
        Ok(clipboard) => clipboard,
        Err(reason) => {
            println!("{}", printable(&reason));
            return 1;
        }
    };
    if let Err(reason) = clipboard.set(&secret) {
        println!("{}", printable(&reason));
        return 1;
    }
    println!("{READY}");
    let _ = std::io::stdout().flush();

    // On Linux the clipboard is served by this process, so it has to stay alive (and keep
    // the clipboard open) for as long as the secret should be available.
    std::thread::sleep(Duration::from_secs(clear_after));
    clear_if_unchanged(clipboard.as_mut(), &secret);
    0
}

/// A clipboard reduced to what the helper needs.
pub trait Clipboard {
    fn set(&mut self, secret: &str) -> Result<(), String>;
    /// The text on the clipboard, `None` if it is empty or does not hold text.
    fn text(&mut self) -> Option<String>;
    fn clear(&mut self);
}

/// Empties the clipboard only if it still holds `secret`: whatever the user copied in the
/// meantime is theirs and stays.
pub fn clear_if_unchanged(clipboard: &mut dyn Clipboard, secret: &str) {
    if clipboard.text().as_deref() == Some(secret) {
        clipboard.clear();
    }
}

/// The system clipboard.
#[cfg(not(any(test, feature = "test-store")))]
mod backend {
    use super::Clipboard;

    struct System(arboard::Clipboard);

    pub fn open() -> Result<Box<dyn Clipboard>, String> {
        arboard::Clipboard::new()
            .map(|clipboard| Box::new(System(clipboard)) as Box<dyn Clipboard>)
            .map_err(|error| error.to_string())
    }

    impl Clipboard for System {
        fn set(&mut self, secret: &str) -> Result<(), String> {
            let set = self.0.set();
            // Ask clipboard histories and cloud synchronisation to leave the secret out.
            #[cfg(windows)]
            let set = {
                use arboard::SetExtWindows;
                set.exclude_from_history().exclude_from_cloud()
            };
            #[cfg(target_os = "macos")]
            let set = {
                use arboard::SetExtApple;
                set.exclude_from_history()
            };
            #[cfg(all(unix, not(target_os = "macos")))]
            let set = {
                use arboard::SetExtLinux;
                set.exclude_from_history()
            };
            set.text(secret).map_err(|error| error.to_string())
        }

        fn text(&mut self) -> Option<String> {
            self.0.get_text().ok()
        }

        fn clear(&mut self) {
            let _ = self.0.clear();
        }
    }
}

/// A file standing in for the clipboard, so that the test-suite never touches the real one.
/// Like the test credential store, it must be named explicitly.
#[cfg(all(feature = "test-store", not(test)))]
mod backend {
    use super::Clipboard;
    use std::path::PathBuf;

    pub const CLIPBOARD_FILE_VAR: &str = "APPPASS_TEST_CLIPBOARD";

    struct FileClipboard(PathBuf);

    pub fn open() -> Result<Box<dyn Clipboard>, String> {
        std::env::var_os(CLIPBOARD_FILE_VAR)
            .filter(|path| !path.is_empty())
            .map(|path| Box::new(FileClipboard(PathBuf::from(path))) as Box<dyn Clipboard>)
            .ok_or_else(|| format!("this test build has no clipboard: {CLIPBOARD_FILE_VAR} is not set"))
    }

    impl Clipboard for FileClipboard {
        fn set(&mut self, secret: &str) -> Result<(), String> {
            std::fs::write(&self.0, secret).map_err(|error| error.to_string())
        }

        fn text(&mut self) -> Option<String> {
            std::fs::read_to_string(&self.0).ok().filter(|text| !text.is_empty())
        }

        fn clear(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
}

// Test builds replace the system clipboard, so they do not otherwise mention the crate that
// talks to it. Naming it here keeps "unused dependency" reports about real problems.
#[cfg(any(test, feature = "test-store"))]
use arboard as _;

/// Unit tests never copy anything: the helper is a separate process.
#[cfg(test)]
mod backend {
    use super::Clipboard;

    pub fn open() -> Result<Box<dyn Clipboard>, String> {
        Err("unit tests have no clipboard".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct FakeClipboard {
        content: Option<String>,
    }

    impl Clipboard for FakeClipboard {
        fn set(&mut self, secret: &str) -> Result<(), String> {
            self.content = Some(secret.to_string());
            Ok(())
        }

        fn text(&mut self) -> Option<String> {
            self.content.clone()
        }

        fn clear(&mut self) {
            self.content = None;
        }
    }

    #[test]
    fn a_secret_still_on_the_clipboard_is_removed() {
        let mut clipboard = FakeClipboard::default();
        clipboard.set("s3cret").unwrap();

        clear_if_unchanged(&mut clipboard, "s3cret");

        assert_eq!(clipboard.content, None);
    }

    #[test]
    fn something_else_copied_in_the_meantime_is_left_alone() {
        let mut clipboard = FakeClipboard::default();
        clipboard.set("s3cret").unwrap();
        clipboard.set("copied by the user later").unwrap();

        clear_if_unchanged(&mut clipboard, "s3cret");

        assert_eq!(clipboard.content.as_deref(), Some("copied by the user later"));
    }

    #[test]
    fn an_already_empty_clipboard_stays_empty() {
        let mut clipboard = FakeClipboard::default();

        clear_if_unchanged(&mut clipboard, "s3cret");

        assert_eq!(clipboard.content, None);
    }

    #[test]
    fn the_timeout_must_be_a_number_of_seconds_within_limits() {
        assert_eq!(parse_clear_after("45").unwrap(), 45);
        assert_eq!(parse_clear_after("1").unwrap(), MIN_CLEAR_AFTER);
        assert_eq!(parse_clear_after("600").unwrap(), MAX_CLEAR_AFTER);
        for text in ["0", "601", "soon", "", "-5", "1.5"] {
            assert!(matches!(parse_clear_after(text), Err(AppError::InvalidInput(_))), "{text:?}");
        }
    }
}
