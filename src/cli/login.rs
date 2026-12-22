//! `apppass login`: what is needed to sign in, one thing after another.

use super::output::{at_a_terminal, someone_can_answer, Delivery};
use crate::app::browser;
use crate::app::clipboard::copy_secret;
use crate::app::display::printable;
use crate::app::error::{AppError, AppResult};
use crate::app::keyring::record_for;
use crate::app::limits::configured_auto_lock;
use crate::app::lock;
use crate::app::password::get_password_for_specify_app;
use crate::app::totp;
use std::io::BufRead;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;
use zeroize::Zeroizing;

/// What is copied in each step.
#[derive(Clone, Copy)]
enum Step {
    UserName,
    Password,
    Code,
}

/// Whether there is somebody to sign in. Without a terminal the steps would follow each other
/// with nobody to use what each one copies.
pub(super) fn check_that_someone_is_there() -> AppResult<()> {
    if someone_can_answer() && at_a_terminal() {
        return Ok(());
    }
    Err(AppError::InvalidInput(
        "signing in goes step by step and needs somebody at a terminal; a script can use `apppass get` and \
         `apppass code`"
            .to_string(),
    ))
}

/// Copies the user name, the password and the one-time code of `name`, the ones it has, each
/// when Enter is pressed, and opens its page if `open`.
pub(super) fn sign_in(name: &str, open: bool, delivery: &Delivery) -> AppResult<()> {
    let record = record_for(name)?;
    let clear_after = delivery.clear_after();
    let mut steps = vec![Step::Password];
    if !record.details.username.is_empty() {
        steps.insert(0, Step::UserName);
    }
    if record.totp.is_some() {
        steps.push(Step::Code);
    }

    for (number, step) in steps.into_iter().enumerate() {
        if number > 0 && !go_on(step)? {
            break;
        }
        match step {
            Step::UserName => {
                copy_secret(&record.details.username, clear_after)?;
                println!("The user name, '{}', is on the clipboard.", printable(&record.details.username));
            }
            Step::Password => {
                copy_secret(&Zeroizing::new(get_password_for_specify_app(name)?), clear_after)?;
                println!("The password is on the clipboard.");
            }
            Step::Code => {
                let code = totp::code_of(name)?;
                copy_secret(&code.digits, clear_after)?;
                println!("The one-time code is on the clipboard. It is good for {} more seconds.", code.seconds_left);
            }
        }
        // Not before: if there is no clipboard, the page would be opened for nothing.
        if number == 0 && open {
            open_the_page(&record.details.url);
        }
    }
    println!("The clipboard will be cleared in {clear_after} seconds.");
    Ok(())
}

/// Opens the address of an entry. Without it the user can still sign in, so what goes wrong is
/// only said.
fn open_the_page(address: &str) {
    if address.is_empty() {
        eprintln!("Note: no address is recorded for it. `apppass edit NAME --url ADDRESS` records one, to open it.");
        return;
    }
    let Some(page) = browser::page(address) else {
        eprintln!("Note: its address, '{}', is not a web page, so it was not opened.", printable(address));
        return;
    };
    match browser::open(&page) {
        Ok(()) => println!("Opening {}", printable(&page)),
        Err(error) => eprintln!("Note: {error}. The address is {}", printable(&page)),
    }
}

/// Waits for Enter before `step`. `false` if there will not be any: the input has ended.
fn go_on(step: Step) -> AppResult<bool> {
    let what = match step {
        Step::UserName => "user name",
        Step::Password => "password",
        Step::Code => "one-time code",
    };
    println!("Press Enter for the {what}, or Ctrl-C to stop.");
    line_within(configured_auto_lock(), || {
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line).map(|length| length > 0)
    })
}

/// What `read` says, if it says it before `limit` goes by. The next step hands over a password
/// to whoever presses Enter, so it does not wait forever for the one who started.
fn line_within(
    limit: Option<Duration>,
    read: impl FnOnce() -> std::io::Result<bool> + Send + 'static,
) -> AppResult<bool> {
    let (sender, receiver) = mpsc::channel();
    // If the time is up it is left reading: the program ends without waiting for it.
    std::thread::spawn(move || sender.send(read()));
    let answer = match limit {
        Some(limit) => receiver.recv_timeout(limit),
        None => receiver.recv().map_err(|_| RecvTimeoutError::Disconnected),
    };
    match answer {
        Ok(read) => read.map_err(|error| AppError::file("standard input", error)),
        Err(_) => {
            lock::forget();
            Err(AppError::InvalidInput("nobody pressed Enter for a while, so it stopped there (auto-lock)".to_string()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_does_not_wait_for_enter_longer_than_the_auto_lock_time() {
        let late = line_within(Some(Duration::from_millis(20)), || {
            std::thread::sleep(Duration::from_secs(5));
            Ok(true)
        });
        assert!(matches!(late, Err(AppError::InvalidInput(_))), "{late:?}");

        assert!(line_within(Some(Duration::from_secs(5)), || Ok(true)).unwrap());
        assert!(!line_within(None, || Ok(false)).unwrap());
    }
}
