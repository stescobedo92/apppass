//! How the command line hands things over: secrets, prompts and summaries.

use crate::app::audit::Problem;
use crate::app::clipboard::{copy_secret, parse_clear_after};
use crate::app::display::{date_utc, printable};
use crate::app::error::{AppError, AppResult};
use crate::app::index::{Kind, Record, Trashed, Version};
use crate::app::keyring::now;
use crate::app::rotation::due;
use crate::app::settings::{configured_clear_after, trash_retention_seconds};
use crate::app::totp::Code;
use crate::app::transfer::{ExportSummary, ImportSummary};

/// Whether standard output is a terminal, where someone can read it and where it stays in the
/// scroll-back.
pub(super) fn at_a_terminal() -> bool {
    use std::io::IsTerminal;
    // The test-suite captures the output of the binary, so it says when to behave as if it
    // were not captured.
    #[cfg(feature = "test-store")]
    if std::env::var_os("APPPASS_TEST_TTY").is_some() {
        return true;
    }
    std::io::stdout().is_terminal()
}

/// How a command hands over a secret.
///
/// A secret is never put on a terminal unless `--show` asks for it: it is copied to the
/// clipboard, which is cleared afterwards. When the output is captured by a program, a
/// requested secret is written to it exactly, and nothing else is.
pub(super) struct Delivery {
    pub(super) show: bool,
    /// Drawn for the camera of a phone.
    qr: bool,
    /// What `--clipboard-timeout` said, if it was given.
    clear_after_requested: Option<u64>,
}

impl Delivery {
    pub(super) fn from(arguments: &clap::ArgMatches) -> AppResult<Self> {
        Ok(Self {
            // A command that never shows anything does not have the option.
            show: arguments.try_get_one::<bool>("show").ok().flatten().is_some_and(|show| *show),
            qr: arguments.try_get_one::<bool>("qr").ok().flatten().is_some_and(|qr| *qr),
            clear_after_requested: arguments
                .get_one::<String>("clipboard-timeout")
                .map(|seconds| parse_clear_after(seconds))
                .transpose()?,
        })
    }

    /// Whether what is asked for is shown as a QR code.
    pub(super) fn shows_a_qr(&self) -> bool {
        self.qr
    }

    /// How long a copied password stays on the clipboard: what the command said, or the
    /// setting. The setting is read only here, when something is about to be copied, so that
    /// a command that copies nothing does not reach the credential store for it.
    pub(super) fn clear_after(&self) -> u64 {
        self.clear_after_requested.unwrap_or_else(configured_clear_after)
    }

    /// Hands over the password the user asked for with `--get`.
    pub(super) fn requested(&self, name: &str, secret: &str) -> AppResult<()> {
        self.asked_for("Password", name, secret)
    }

    /// Hands over a one-time code. Unlike a password it can be shown: it is worth nothing in
    /// a moment, and the user may have to type it on another device.
    pub(super) fn code(&self, name: &str, code: &Code) -> AppResult<()> {
        if !at_a_terminal() {
            println!("{}", code.digits);
            return Ok(());
        }
        println!("{}  (for '{}', good for {} more seconds)", code.digits, printable(name), code.seconds_left);
        if !self.show {
            copy_and_report(&code.digits, self.clear_after());
        }
        Ok(())
    }

    /// Hands over something secret of `name` that the user asked for; `what` is what to call
    /// it, with a capital letter.
    pub(super) fn asked_for(&self, what: &str, name: &str, secret: &str) -> AppResult<()> {
        if self.qr {
            show_qr(what, name, secret)?;
        } else if !at_a_terminal() {
            println!("{secret}");
        } else if self.show {
            println!("Application Name: {}", printable(name));
            // It can have several lines, like recovery codes.
            println!("{}: {}", printable(what), secret.split('\n').map(printable).collect::<Vec<_>>().join("\n"));
        } else {
            let clear_after = self.clear_after();
            copy_secret(secret, clear_after)?;
            println!(
                "{} for '{}' copied to the clipboard. It will be cleared in {} seconds.",
                printable(what),
                printable(name),
                clear_after
            );
        }
        Ok(())
    }

    /// Hands over a password that was generated and not saved. Without a clipboard that is a
    /// failure: there would be no other way to get it.
    pub(super) fn generated(&self, secret: &str, bits: f64) -> AppResult<()> {
        if !at_a_terminal() {
            println!("{secret}");
            return Ok(());
        }
        let made = format!("A password of {} characters, {}.", secret.chars().count(), strength(bits));
        if self.show {
            println!("{made} It was not saved.");
            println!("Password: {}", printable(secret));
        } else {
            let clear_after = self.clear_after();
            copy_secret(secret, clear_after)?;
            println!(
                "{made} It is on the clipboard, which will be cleared in {} seconds. It was not saved.",
                clear_after
            );
        }
        Ok(())
    }

    /// Reports that a password was created or replaced (`done` says which) and hands it over.
    /// The password is already saved, so a missing clipboard is a note, not a failure.
    pub(super) fn produced(&self, secret: &str, done: &str) {
        if !at_a_terminal() {
            if self.show {
                // The program reading the output asked for the password: it gets only that.
                eprintln!("{done}");
                println!("{secret}");
            } else {
                println!("{done}");
            }
        } else if self.show {
            println!("{done}");
            println!("Password: {}", printable(secret));
        } else {
            println!("{done}");
            copy_and_report(secret, self.clear_after());
        }
    }
}

/// How strong a generated password is, for a message. Rounded down: it is a promise.
pub(super) fn strength(bits: f64) -> String {
    format!("about {} bits of entropy", bits.floor())
}

/// Copies `secret` and says so. Without a clipboard it says how to see the password instead.
pub(super) fn copy_and_report(secret: &str, clear_after: u64) {
    match copy_secret(secret, clear_after) {
        Ok(()) => println!("It is on the clipboard, which will be cleared in {clear_after} seconds."),
        Err(error) => eprintln!("Note: {error}"),
    }
}

/// Reads a password chosen by the user without it ever being visible: at a hidden prompt
/// (asked twice, because a typing mistake cannot be seen), or from standard input when that
/// is not a terminal.
pub(super) fn read_new_password(prompt: &str) -> AppResult<String> {
    use std::io::{BufRead, IsTerminal};
    let terminal_error = |error: std::io::Error| AppError::file("the terminal", error);

    if std::io::stdin().is_terminal() {
        let first = rpassword::prompt_password(format!("{prompt}: ")).map_err(terminal_error)?;
        let second = rpassword::prompt_password("Type it again: ").map_err(terminal_error)?;
        if first != second {
            return Err(AppError::InvalidInput("the two passwords are different; nothing was changed".to_string()));
        }
        Ok(first)
    } else {
        let mut line = String::new();
        std::io::stdin().lock().read_line(&mut line).map_err(|error| AppError::file("standard input", error))?;
        // Only the line break is removed: spaces are part of the password.
        let password = line.strip_suffix('\n').unwrap_or(&line);
        Ok(password.strip_suffix('\r').unwrap_or(password).to_string())
    }
}

/// Reads a secret that is not a password. Like [`read_new_password`], but standard input is
/// read whole: recovery codes come one on each line.
pub(super) fn read_secret(prompt: &str) -> AppResult<zeroize::Zeroizing<String>> {
    use std::io::{IsTerminal, Read};
    if std::io::stdin().is_terminal() {
        return read_new_password(prompt).map(zeroize::Zeroizing::new);
    }
    let mut text = zeroize::Zeroizing::new(String::new());
    std::io::stdin().read_to_string(&mut text).map_err(|error| AppError::file("standard input", error))?;
    // Only the last line break is removed: the rest is part of it.
    let secret = text.strip_suffix('\n').unwrap_or(&text);
    Ok(zeroize::Zeroizing::new(secret.strip_suffix('\r').unwrap_or(secret).replace("\r\n", "\n")))
}

/// Something that could be better about a password, in a line.
pub(super) fn describe_problem(problem: &Problem) -> String {
    match problem {
        Problem::Leaked(times) => {
            let times = if *times == 1 { "once".to_string() } else { format!("{times} times") };
            format!("leaked, seen {times} in what was stolen from sites: change it first")
        }
        Problem::Reused(others) => {
            format!("used also for {}", others.iter().map(|name| printable(name)).collect::<Vec<_>>().join(", "))
        }
        Problem::Weak { guessed_in, why } => {
            let why = why.as_ref().map_or(String::new(), |why| format!(": {}", why.trim_end_matches('.')));
            format!("weak, it could be guessed in {guessed_in}{why}")
        }
        Problem::Old(days) => format!("old, the same for {days} days"),
        Problem::Due(due) => due.describe(),
    }
}

/// The words used for each kind of password when listing.
pub(super) fn describe_kind(record: &Record) -> String {
    match (record.kind, record.expires_at) {
        (Kind::Auto, _) => "generated".to_string(),
        (Kind::Custom, _) => "custom".to_string(),
        (Kind::Temporary, Some(expires_at)) => {
            format!("temporary, expires in {} seconds", expires_at.saturating_sub(crate::app::keyring::now()))
        }
        (Kind::Temporary, None) => "temporary".to_string(),
    }
}

/// Whether a person is there to answer a question: standard input is a terminal.
pub(super) fn someone_can_answer() -> bool {
    use std::io::IsTerminal;
    // The test-suite feeds the answers through a pipe, and says so.
    #[cfg(feature = "test-store")]
    if std::env::var_os("APPPASS_TEST_TTY").is_some() {
        return true;
    }
    std::io::stdin().is_terminal()
}

/// Asks `question` before something is destroyed or left unprotected and returns whether the answer was yes.
/// Anything else, including just pressing Enter, is a no.
///
/// `assume_yes` is the `--yes` of the command line: the question is not asked. Without it a
/// script gets an error instead of a question nobody would answer, so that nothing is ever
/// destroyed by a command that was not explicit about it.
pub(super) fn confirmed(question: &str, assume_yes: bool) -> AppResult<bool> {
    use std::io::{BufRead, Write};
    if assume_yes {
        return Ok(true);
    }
    if !someone_can_answer() {
        return Err(AppError::InvalidInput(
            "this has to be confirmed, and nobody is at a terminal to do it: add --yes to go ahead without asking"
                .to_string(),
        ));
    }
    // The question goes to standard error: standard output may be captured.
    eprint!("{question} [y/N] ");
    std::io::stderr().flush().ok();
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer).map_err(|error| AppError::file("standard input", error))?;
    Ok(matches!(answer.trim().to_lowercase().as_str(), "y" | "yes"))
}

/// What is in the trash (see `keyring::trash`), one deleted entry per line. Never a password.
pub(super) fn describe_trash(deleted: &[Trashed]) -> String {
    if deleted.is_empty() {
        return "The trash is empty.".to_string();
    }
    let mut lines = vec!["In the trash, the most recently deleted first:".to_string()];
    for entry in deleted {
        lines.push(format!(
            "  {}  deleted {} (UTC), kept until {}",
            printable(&entry.record.name),
            date_utc(entry.deleted_at),
            date_utc(entry.deleted_at.saturating_add(trash_retention_seconds()))
        ));
    }
    lines.push(
        "Bring one back with `apppass --restore NAME`, or destroy them all with `apppass --empty-trash`.".to_string(),
    );
    lines.join("\n")
}

/// The word for a kind of password.
fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::Auto => "generated",
        Kind::Custom => "custom",
        Kind::Temporary => "temporary",
    }
}

/// The previous passwords of `name` (see `keyring::history_of`), one per line with the number
/// that reads or restores each. The passwords themselves are never part of it.
pub(super) fn describe_history(name: &str, versions: &[Version]) -> String {
    let name = printable(name);
    if versions.is_empty() {
        return format!("'{name}' has no previous passwords: its password was never replaced.");
    }
    let mut lines = vec![format!("Previous passwords of '{name}', the most recent first:")];
    for (number, version) in versions.iter().enumerate() {
        lines.push(format!(
            "  {}  replaced {} (UTC)  {}",
            number + 1,
            date_utc(version.replaced_at),
            kind_name(version.kind)
        ));
    }
    // Commands are suggested with a placeholder for the name: a name can hold anything a
    // shell would act on, and a suggestion is something people paste.
    lines.push(
        "Read one with `apppass --get NAME --previous NUMBER`, or bring it back with \
         `apppass --rollback NAME --previous NUMBER`."
            .to_string(),
    );
    lines.join("\n")
}

/// Who signs in and the tags of an application, as shown next to its name in a list. Empty
/// when neither was recorded.
pub(super) fn describe_details_briefly(record: &Record) -> String {
    let mut shown = String::new();
    if !record.details.username.is_empty() {
        shown.push_str(&format!("  {}", printable(&record.details.username)));
    }
    if !record.details.tags.is_empty() {
        shown.push_str(&format!("  [{}]", printable(&record.details.tags.join(", "))));
    }
    if let Some(due) = due(record, now()).filter(|due| due.is_now()) {
        shown.push_str(&format!("  ({})", due.describe()));
    }
    shown
}

/// Everything the vault records about an application, one fact per line. The password is not
/// part of a record, so it cannot appear here.
pub(super) fn describe_record(record: &Record) -> String {
    let details = &record.details;
    let mut lines =
        vec![format!("Application: {}", printable(&record.name)), format!("Kind: {}", describe_kind(record))];
    if !details.username.is_empty() {
        lines.push(format!("Username: {}", printable(&details.username)));
    }
    if !details.url.is_empty() {
        lines.push(format!("URL: {}", printable(&details.url)));
    }
    if !details.tags.is_empty() {
        lines.push(format!("Tags: {}", printable(&details.tags.join(", "))));
    }
    if !details.notes.is_empty() {
        lines.push("Notes:".to_string());
        lines.extend(details.notes.lines().map(|line| format!("  {}", printable(line))));
    }
    if !record.fields.is_empty() {
        let names: Vec<_> = record.fields.iter().map(|field| printable(&field.name)).collect();
        lines.push(format!("Secrets: {} (read one with `apppass get NAME --field SECRET`)", names.join(", ")));
    }
    if record.totp.is_some() {
        lines.push("One-time codes: yes (get the current one with `apppass code NAME`)".to_string());
    }
    if let Some(created_at) = record.created_at {
        lines.push(format!("Created: {} (UTC)", date_utc(created_at)));
    }
    if let Some(changed_at) = record.changed_at {
        lines.push(format!("Password changed: {} (UTC)", date_utc(changed_at)));
    }
    if let (Some(days), Some(due)) = (details.rotate_every, due(record, now())) {
        lines.push(format!("Change it every: {days} days ({})", due.describe()));
    }
    if !record.history.is_empty() {
        lines.push(format!("Previous passwords: {}", record.history.len()));
    }
    lines.join("\n")
}

/// What to keep in mind about a file that was just exported: who can read it, which
/// depends on how it was written and on whether it could be made private.
pub(super) fn export_warning(summary: &ExportSummary) -> &'static str {
    match (summary.encrypted, summary.private) {
        (true, _) => {
            "The file is encrypted with your passphrase. Without the passphrase it cannot be read by anyone, \
             you included: there is no way to recover it."
        }
        (false, true) => {
            "Warning: the exported file holds your passwords in plain text. It was created readable only by \
             you; keep it that way and delete it when you no longer need it. `--encrypt` writes it encrypted."
        }
        (false, false) => {
            "Warning: the exported file holds your passwords in plain text, and it could not be made readable \
             only by you: it has the permissions of the folder it was written to, so everyone who can read \
             that folder can read your passwords. Move it somewhere only you can open and delete it when you \
             no longer need it. `--encrypt` writes it encrypted."
        }
    }
}

/// Where a script puts the master password of the vault.
pub(super) use crate::app::lock::MASTER_PASSWORD_VARIABLE;

/// A length of time for a person: the two largest units that say something.
pub(super) fn describe_time(seconds: u64) -> String {
    let units = [(86_400, "day"), (3600, "hour"), (60, "minute"), (1, "second")];
    let mut left = seconds;
    let mut said = Vec::new();
    for (size, unit) in units {
        let count = left / size;
        left %= size;
        if count > 0 {
            said.push(format!("{count} {unit}{}", if count == 1 { "" } else { "s" }));
        }
        // Seconds say nothing once there are hours.
        if said.len() == 2 || (unit == "minute" && said.len() == 1 && seconds >= 600) {
            break;
        }
    }
    if said.is_empty() {
        return "0 seconds".to_string();
    }
    said.join(" and ")
}

/// The master password of the vault: from the environment if a script put it there, else
/// asked for at a hidden prompt when there is a terminal to ask at.
///
/// # Errors
///
/// [`AppError::Locked`] when there is neither: the command must not sit waiting for an
/// answer that nobody can give.
pub(super) fn read_master_password() -> AppResult<zeroize::Zeroizing<String>> {
    use std::io::IsTerminal;
    if let Ok(from_the_environment) = std::env::var(MASTER_PASSWORD_VARIABLE) {
        return Ok(zeroize::Zeroizing::new(from_the_environment));
    }
    if !std::io::stdin().is_terminal() {
        return Err(AppError::Locked);
    }
    // When there are two of them in a command, it says which.
    let prompt = match crate::app::vaults::current() {
        Some(vault) => format!("Master password of the vault '{vault}': "),
        None => "Master password: ".to_string(),
    };
    rpassword::prompt_password(prompt)
        .map(zeroize::Zeroizing::new)
        .map_err(|error| AppError::file("the terminal", error))
}

/// Reads the passphrase of a file that is being imported: at a hidden prompt, or from
/// standard input when that is not a terminal.
pub(super) fn read_passphrase(prompt: &str) -> AppResult<String> {
    use std::io::{BufRead, IsTerminal};
    if std::io::stdin().is_terminal() {
        return rpassword::prompt_password(format!("{prompt}: "))
            .map_err(|error| AppError::file("the terminal", error));
    }
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line).map_err(|error| AppError::file("standard input", error))?;
    let passphrase = line.strip_suffix('\n').unwrap_or(&line);
    Ok(passphrase.strip_suffix('\r').unwrap_or(passphrase).to_string())
}

/// Shows a secret as a QR code. A program that captures the output gets only the drawing.
fn show_qr(what: &str, name: &str, secret: &str) -> AppResult<()> {
    let at_a_terminal = at_a_terminal();
    let drawing = crate::app::qr::drawn(secret, at_a_terminal && understands_colours())?;
    print!("{}", *drawing);
    if at_a_terminal {
        println!("{} for '{}': point the camera of the phone at it.", printable(what), printable(name));
        eprintln!(
            "Note: it stays on the screen, and any camera that sees it can read it. Clear the screen afterwards."
        );
    }
    Ok(())
}

/// Whether the terminal takes the codes that change its colours. An old Windows console has to
/// be told to.
fn understands_colours() -> bool {
    #[cfg(all(windows, feature = "tui"))]
    return crossterm::ansi_support::supports_ansi();
    #[cfg(all(windows, not(feature = "tui")))]
    return std::env::var_os("WT_SESSION").is_some();
    #[cfg(not(windows))]
    return std::env::var_os("TERM").is_some_and(|terminal| terminal != "dumb");
}

/// Reads the recovery code, which was written on paper. It is long, and is copied with the eyes
/// going back and forth: what is typed is shown.
pub(super) fn read_recovery_code() -> AppResult<zeroize::Zeroizing<String>> {
    use std::io::{BufRead, Write};
    if someone_can_answer() {
        eprint!("Recovery code: ");
        std::io::stderr().flush().ok();
    }
    let mut line = zeroize::Zeroizing::new(String::new());
    std::io::stdin().lock().read_line(&mut line).map_err(|error| AppError::file("standard input", error))?;
    crate::app::recovery::typed(&line)
}

/// Prints a recovery code that was just made. A program that captures the output gets only the
/// code.
pub(super) fn print_recovery_code(code: &str) {
    if at_a_terminal() {
        println!("The recovery code of the vault:\n\n    {code}\n");
    } else {
        println!("{code}");
    }
    eprintln!(
        "Write it on paper and keep it where you keep what matters: it is not shown again. If you forget the master \
         password, `apppass master-password recover` asks for this code and lets you set another one. Whoever has \
         the code and can use your account on this computer can do the same."
    );
}

/// Says what an export did, including when it wrote no file.
pub(super) fn describe_export(path: &str, summary: &ExportSummary) -> String {
    let left_out = match summary.temporary_left_out {
        0 => String::new(),
        n => format!(" ({n} temporary left out)"),
    };
    if summary.exported == 0 {
        format!("Nothing to export{left_out}: no file was written.")
    } else {
        format!(
            "{} passwords exported to '{}'{}{left_out}.",
            summary.exported,
            printable(path),
            if summary.encrypted { ", encrypted" } else { "" }
        )
    }
}

/// "2 created, 1 replaced, 0 skipped"
pub(super) fn describe_import(summary: &ImportSummary) -> String {
    let mut described =
        format!("{} created, {} replaced, {} skipped", summary.created, summary.replaced, summary.skipped);
    if summary.without_password > 0 {
        described.push_str(&format!(" ({} without a password left out)", summary.without_password));
    }
    described
}

#[cfg(test)]
mod tests {
    use super::describe_time;

    #[test]
    fn a_length_of_time_is_said_with_what_matters_of_it() {
        for (seconds, said) in [
            (0, "0 seconds"),
            (1, "1 second"),
            (125, "2 minutes and 5 seconds"),
            (899, "14 minutes"),
            (900, "15 minutes"),
            (5400, "1 hour and 30 minutes"),
            (43_200, "12 hours"),
            (90_000, "1 day and 1 hour"),
        ] {
            assert_eq!(describe_time(seconds), said);
        }
    }
}
