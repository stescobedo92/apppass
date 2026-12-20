// A password manager has no business doing pointer arithmetic. Unsafe code is refused by the
// compiler everywhere except in the one reviewed function that carries its own exemption
// (`app::clipboard::keep_standard_streams_out_of_children`). A test counts the exemptions.
#![deny(unsafe_code)]

// `app` is shared by the command line and the TUI. A build with only one of them uses only
// part of it, which is not a defect worth a warning.
#[cfg_attr(not(all(feature = "console", feature = "tui")), allow(dead_code))]
mod app;

#[cfg(feature = "tui")]
mod ui;

#[cfg(feature = "console")]
use clap::{Arg, ArgAction, Command};

#[cfg(feature = "console")]
use crate::app::display::{printable, secret_for_output};
#[cfg(feature = "console")]
use crate::app::error::{AppError, AppResult};
#[cfg(feature = "console")]
use crate::app::clipboard::{copy_secret, parse_clear_after, DEFAULT_CLEAR_AFTER};
#[cfg(feature = "console")]
use crate::app::index::{Kind, Record};
#[cfg(feature = "console")]
use crate::app::keyring::{adopt, diagnose, list_applications, repair, Health};
#[cfg(feature = "console")]
use crate::app::limits::{configured_length, parse_length, parse_ttl, DEFAULT_TTL_SECONDS};
#[cfg(feature = "console")]
use crate::app::otp::generate_otp;
#[cfg(feature = "console")]
use crate::app::passphrase::{parse_words, DEFAULT_WORDS};
#[cfg(feature = "console")]
use crate::app::password::{delete_password, generate_memorizable_password,
                           generate_save_safety_password, get_password_for_specify_app,
                           update_password, update_password_regenerate};
#[cfg(feature = "console")]
use crate::app::transfer::{export_passwords, import_passwords, plan_import, ExportSummary, ImportSummary, OnConflict};

/// Shown at the end of `--help`.
#[cfg(feature = "console")]
const EXIT_CODES_HELP: &str = "Exit codes:\n  \
    0  success\n  \
    1  the credential store failed\n  \
    2  invalid command line\n  \
    3  no password is stored for that application\n  \
    4  a password already exists for that application\n  \
    5  invalid value\n  \
    6  a file could not be read or written";

fn main() {
    std::process::exit(run());
}

/// Runs the application and returns the process exit code.
fn run() -> i32 {
    // The clipboard helper is this same program started with an internal flag. It is
    // recognised before anything else and never touches the vault.
    let mut arguments = std::env::args().skip(1);
    if arguments.next().as_deref() == Some(app::clipboard::HELPER_FLAG) {
        let clear_after = arguments
            .next()
            .and_then(|seconds| seconds.parse().ok())
            .unwrap_or(app::clipboard::DEFAULT_CLEAR_AFTER);
        return app::clipboard::run_helper(clear_after);
    }

    #[cfg(feature = "console")]
    {
        run_cli()
    }

    #[cfg(all(not(feature = "console"), feature = "tui"))]
    {
        match ui::run_tui() {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("Error running UI: {}", e);
                1
            }
        }
    }

    #[cfg(all(not(feature = "console"), not(feature = "tui")))]
    {
        eprintln!("No features enabled. Please enable 'console' or 'tui' feature.");
        1
    }
}

#[cfg(feature = "console")]
fn run_cli() -> i32 {
    let apppass = Command::new("apppass")
        .version(env!("CARGO_PKG_VERSION"))
        .author("Sergio Triana Escobedo")
        .about("Generate secure passwords for your applications.")
        .after_help(EXIT_CODES_HELP)
        .arg(
            Arg::new("app")
                .short('a')
                .long("app")
                .action(ArgAction::Set)
                .help("Generate a password for an application"),
        )
        .arg(
            Arg::new("length")
                .short('n')
                .long("length")
                .action(ArgAction::Set)
                .help("Password length, from 8 to 128 characters (default: 30, or the length saved in the settings)"),
        )
        .arg(
            Arg::new("list")
                .short('l')
                .long("list")
                .action(ArgAction::SetTrue)
                .help("List all applications (names only; add --show to include the passwords)"),
        )
        .arg(
            Arg::new("get")
                .short('g')
                .long("get")
                .action(ArgAction::Set)
                .help("Get the password of an application: copied to the clipboard at a terminal, printed when the output is captured"),
        )
        .arg(
            Arg::new("delete")
                .short('d')
                .long("delete")
                .action(ArgAction::Set)
                .help("Delete an application"),
        )
        .arg(
            Arg::new("update")
                .short('u')
                .long("update")
                .action(ArgAction::Set)
                .help("Update password for an application (regenerates a new secure password)"),
        )
        .arg(
            Arg::new("update-custom")
                .long("update-custom")
                .action(ArgAction::Set)
                .help("Replace the password of an application with one you choose, typed at a hidden prompt or read from standard input"),
        )
        .arg(
            // No longer accepted: see `refuse_password_argument`. It is still parsed so that
            // the refusal can explain why, instead of clap reporting an unknown argument.
            Arg::new("password")
                .short('p')
                .long("password")
                .action(ArgAction::Set)
                .hide(true),
        )
        .arg(
            Arg::new("show")
                .long("show")
                .action(ArgAction::SetTrue)
                .help("Print passwords instead of copying them to the clipboard; with --list, include the passwords"),
        )
        .arg(
            Arg::new("clipboard-timeout")
                .long("clipboard-timeout")
                .action(ArgAction::Set)
                .value_name("SECONDS")
                .help("Seconds a copied password stays on the clipboard, from 1 to 600 (default: 45)"),
        )
        .arg(
            Arg::new("export")
                .long("export")
                .action(ArgAction::Set)
                .help("Export passwords to a CSV file, in plain text"),
        )
        .arg(
            Arg::new("force")
                .long("force")
                .action(ArgAction::SetTrue)
                .requires("export")
                .help("With --export: replace the file if it already exists"),
        )
        .arg(
            Arg::new("import")
                .long("import")
                .action(ArgAction::Set)
                .help("Import passwords from CSV"),
        )
        .arg(
            Arg::new("on-conflict")
                .long("on-conflict")
                .action(ArgAction::Set)
                .requires("import")
                .value_name("fail|skip|overwrite")
                .help("With --import: what to do with applications that already have a password (default: fail, which imports nothing)"),
        )
        .arg(
            Arg::new("dry-run")
                .long("dry-run")
                .action(ArgAction::SetTrue)
                .requires("import")
                .help("With --import: check the file and show what would be imported, without changing anything"),
        )
        .arg(
            Arg::new("otp")
                .long("temporary")
                .visible_alias("otp")
                .action(ArgAction::Set)
                .help("Generate a temporary password that expires after --ttl seconds (a random password, not a TOTP/2FA code)"),
        )
        .arg(
            Arg::new("ttl")
                .long("ttl")
                .action(ArgAction::Set)
                .help("Time-to-live of a temporary password in seconds, from 1 to 31536000 (default: 300)"),
        )
        .arg(
            Arg::new("memorizable")
                .long("memorizable")
                .action(ArgAction::Set)
                .help("Generate a memorizable password (a diceware passphrase) for an application"),
        )
        .arg(
            Arg::new("words")
                .long("words")
                .action(ArgAction::Set)
                .help("Number of words of a memorizable password, from 5 to 12 (default: 6)"),
        )
        .arg(
            // Removed: see `refuse_lock_argument`. Still parsed so that the refusal can explain.
            Arg::new("lock").long("lock").action(ArgAction::Set).hide(true),
        )
        .arg(
            Arg::new("doctor")
                .long("doctor")
                .action(ArgAction::SetTrue)
                .help("Check that every listed application still has its password in the credential store"),
        )
        .arg(
            Arg::new("repair")
                .long("repair")
                .action(ArgAction::SetTrue)
                .requires("doctor")
                .help("With --doctor: remove from the list the applications whose password no longer exists"),
        )
        .arg(
            Arg::new("adopt")
                .long("adopt")
                .action(ArgAction::Set)
                .help("List a password that is in the credential store but that apppass does not list"),
        )
        .arg(
            Arg::new("interactive")
                .short('i')
                .long("interactive")
                .action(ArgAction::SetTrue)
                .help("Launch interactive console menu mode"),
        );
    
    #[cfg(feature = "tui")]
    let apppass = apppass.arg(
        Arg::new("ui")
            .long("ui")
            .action(ArgAction::SetTrue)
            .help("Launch interactive UI mode (TUI)"),
    );
    
    let apppass = apppass.get_matches();

    // The command line is fully parsed before anything reaches the credential store:
    // `--help`, `--version` and usage errors never read or modify it.

    // If interactive flag is set, launch the interactive console menu
    if *apppass.get_one::<bool>("interactive").unwrap_or(&false) {
        prepare_vault();
        run_interactive_console();
        return 0;
    }

    // If UI flag is set, launch the interactive TUI
    #[cfg(feature = "tui")]
    if *apppass.get_one::<bool>("ui").unwrap_or(&false) {
        return match ui::run_tui() {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("Error running UI: {}", e);
                1
            }
        };
    }

    match execute(&apppass) {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("Error: {error}");
            error.exit_code()
        }
    }
}

/// Arguments that read or modify the vault.
#[cfg(feature = "console")]
const VAULT_ACTIONS: [&str; 12] = [
    "app", "list", "get", "delete", "update", "update-custom", "export", "import", "otp", "memorizable",
    "doctor", "adopt",
];

/// Housekeeping done once before a command works with the vault.
#[cfg(feature = "console")]
fn prepare_vault() {
    crate::app::keyring::purge_expired();
}

/// Whether standard output is a terminal, where someone can read it and where it stays in the
/// scroll-back.
#[cfg(feature = "console")]
fn at_a_terminal() -> bool {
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
#[cfg(feature = "console")]
struct Delivery {
    show: bool,
    clear_after: u64,
}

#[cfg(feature = "console")]
impl Delivery {
    fn from(arguments: &clap::ArgMatches) -> AppResult<Self> {
        Ok(Self {
            show: *arguments.get_one::<bool>("show").unwrap_or(&false),
            clear_after: match arguments.get_one::<String>("clipboard-timeout") {
                Some(seconds) => parse_clear_after(seconds)?,
                None => DEFAULT_CLEAR_AFTER,
            },
        })
    }

    /// Hands over the password the user asked for with `--get`.
    fn requested(&self, name: &str, secret: &str) -> AppResult<()> {
        if !at_a_terminal() {
            println!("{secret}");
        } else if self.show {
            println!("Application Name: {}", printable(name));
            println!("Password: {}", printable(secret));
        } else {
            copy_secret(secret, self.clear_after)?;
            println!(
                "Password for '{}' copied to the clipboard. It will be cleared in {} seconds.",
                printable(name),
                self.clear_after
            );
        }
        Ok(())
    }

    /// Reports that a password was created or replaced (`done` says which) and hands it over.
    /// The password is already saved, so a missing clipboard is a note, not a failure.
    fn produced(&self, secret: &str, done: &str) {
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
            copy_and_report(secret, self.clear_after);
        }
    }
}

/// Copies `secret` and says so. Without a clipboard it says how to see the password instead.
#[cfg(feature = "console")]
fn copy_and_report(secret: &str, clear_after: u64) {
    match copy_secret(secret, clear_after) {
        Ok(()) => println!("It is on the clipboard, which will be cleared in {clear_after} seconds."),
        Err(error) => eprintln!("Note: {error}"),
    }
}

/// Reads a password chosen by the user without it ever being visible: at a hidden prompt
/// (asked twice, because a typing mistake cannot be seen), or from standard input when that
/// is not a terminal.
#[cfg(feature = "console")]
fn read_new_password(prompt: &str) -> AppResult<String> {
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

/// `--password VALUE` used to carry the new password. It is refused: by the time apppass
/// sees it, the value is already in the shell history and was visible in the process list.
#[cfg(feature = "console")]
fn refuse_password_argument(arguments: &clap::ArgMatches) -> AppResult<()> {
    if arguments.get_one::<String>("password").is_none() {
        return Ok(());
    }
    Err(AppError::InvalidInput(
        "a password is no longer accepted on the command line, where other programs can see it and \
         the shell history keeps it. Run `apppass --update-custom NAME` and type it at the prompt, \
         or send it through standard input"
            .to_string(),
    ))
}

/// `--lock SECONDS` printed "Auto-lock set" and did nothing: a command ends as soon as it has
/// answered, so there is nothing left to lock. It is refused rather than silently accepted.
#[cfg(feature = "console")]
fn refuse_lock_argument(arguments: &clap::ArgMatches) -> AppResult<()> {
    if arguments.get_one::<String>("lock").is_none() {
        return Ok(());
    }
    Err(AppError::InvalidInput(
        "--lock was removed because it never locked anything: a command ends as soon as it has answered. \
         Auto-lock belongs to the interactive interface (`apppass --ui`), which closes itself after a \
         time without input; set that time from its \"Auto-Lock\" menu entry"
            .to_string(),
    ))
}

/// The words used for each kind of password when listing.
#[cfg(feature = "console")]
fn describe_kind(record: &Record) -> String {
    match (record.kind, record.expires_at) {
        (Kind::Auto, _) => "generated".to_string(),
        (Kind::Custom, _) => "custom".to_string(),
        (Kind::Temporary, Some(expires_at)) => {
            format!("temporary, expires in {} seconds", expires_at.saturating_sub(crate::app::keyring::now()))
        }
        (Kind::Temporary, None) => "temporary".to_string(),
    }
}

/// Prints the applications in the vault. Their passwords are included only when asked for.
#[cfg(feature = "console")]
fn print_applications(show: bool) -> AppResult<()> {
    let applications = list_applications()?;
    if applications.is_empty() {
        // A program reading the list must get an empty list, not a sentence.
        if at_a_terminal() {
            println!("No applications stored.");
        } else {
            eprintln!("No applications stored.");
        }
        return Ok(());
    }

    for (record, password) in applications {
        if show {
            println!("Application Name: {}", printable(&record.name));
            match password {
                Some(password) => println!("Password: {}", secret_for_output(&password, at_a_terminal())),
                None => println!("Password: (missing from the credential store; run `apppass --doctor`)"),
            }
            println!();
        } else if at_a_terminal() {
            let missing = if password.is_none() { ", MISSING: run `apppass --doctor`" } else { "" };
            println!("  {}  ({}{})", printable(&record.name), describe_kind(&record), missing);
        } else {
            println!("{}", printable(&record.name));
        }
    }
    Ok(())
}

/// Checks the index against the credential store and reports every disagreement. Nothing is
/// modified unless `repair_requested`, and even then only entries whose password is confirmed
/// to be absent are removed from the index.
#[cfg(feature = "console")]
fn run_doctor(repair_requested: bool) -> AppResult<()> {
    if repair_requested {
        for name in repair()? {
            println!("Removed '{}' from the list: no password was stored for it.", printable(&name));
        }
    }

    let report = diagnose()?;
    if report.is_empty() {
        println!("No applications stored.");
        return Ok(());
    }

    let (mut missing, mut unreadable, mut weak) = (0, 0, 0);
    for (name, health) in &report {
        match health {
            Health::Ok => println!("  ok          {}", printable(name)),
            Health::Weak(reason) => {
                weak += 1;
                println!("  weak        {}  ({})", printable(name), reason);
            }
            Health::Missing => {
                missing += 1;
                println!("  missing     {}  (listed, but no password is stored)", printable(name));
            }
            Health::Unreadable(error) => {
                unreadable += 1;
                println!("  unreadable  {}  ({})", printable(name), error);
            }
        }
    }
    println!(
        "{} applications: {} ok, {} weak, {} missing, {} unreadable.",
        report.len(),
        report.len() - weak - missing - unreadable,
        weak,
        missing,
        unreadable
    );
    if weak > 0 {
        println!("Replace each weak password with `apppass --update <name>` and change it on the site.");
    }
    if missing > 0 {
        println!("Run `apppass --doctor --repair` to remove the missing ones from the list.");
    }
    if weak + missing + unreadable > 0 {
        return Err(AppError::Inconsistent(format!(
            "the vault needs attention: {weak} weak, {missing} missing, {unreadable} unreadable"
        )));
    }
    Ok(())
}

/// Runs the actions requested on the command line, stopping at the first one that fails.
/// Results go to standard output; the caller reports the error on standard error.
#[cfg(feature = "console")]
fn execute(apppass: &clap::ArgMatches) -> AppResult<()> {
    let given = |id: &str| apppass.value_source(id) == Some(clap::parser::ValueSource::CommandLine);
    if VAULT_ACTIONS.iter().any(|id| given(id)) {
        prepare_vault();
    }

    refuse_password_argument(apppass)?;
    refuse_lock_argument(apppass)?;
    let length = apppass.get_one::<String>("length").map(|l| parse_length(l)).transpose()?;
    let delivery = Delivery::from(apppass)?;

    if let Some(name) = apppass.get_one::<String>("app") {
        let password = generate_save_safety_password(name, length)?;
        delivery.produced(&password, &format!("Password saved securely for '{}'.", printable(name)));
    }

    if *apppass.get_one::<bool>("list").unwrap_or(&false) {
        print_applications(delivery.show)?;
    }

    if let Some(name) = apppass.get_one::<String>("adopt") {
        adopt(name)?;
        println!("'{}' is now listed.", printable(name));
    }

    if *apppass.get_one::<bool>("doctor").unwrap_or(&false) {
        run_doctor(*apppass.get_one::<bool>("repair").unwrap_or(&false))?;
    }

    if let Some(name) = apppass.get_one::<String>("get") {
        let password = get_password_for_specify_app(name)?;
        delivery.requested(name, &password)?;
    }

    if let Some(name) = apppass.get_one::<String>("delete") {
        delete_password(name)?;
        println!("Password for '{}' deleted successfully.", printable(name));
    }

    // Update command - regenerates a new secure password
    if let Some(name) = apppass.get_one::<String>("update") {
        let new_password = update_password_regenerate(name, length)?;
        delivery.produced(&new_password, &format!("Password updated successfully for '{}'.", printable(name)));
    }

    // Update custom command - the new password is typed at a hidden prompt or piped in
    if let Some(name) = apppass.get_one::<String>("update-custom") {
        let new_password = read_new_password(&format!("New password for '{}'", printable(name)))?;
        update_password(name, &new_password)?;
        println!("Password updated successfully for '{}'.", printable(name));
    }

    if let Some(path) = apppass.get_one::<String>("export") {
        let summary = export_passwords(path, *apppass.get_one::<bool>("force").unwrap_or(&false))?;
        println!("{}", describe_export(path, &summary));
        if summary.exported > 0 {
            eprintln!("{}", PLAIN_TEXT_WARNING);
        }
    }

    if let Some(path) = apppass.get_one::<String>("import") {
        let on_conflict = match apppass.get_one::<String>("on-conflict") {
            Some(policy) => OnConflict::parse(policy)?,
            None => OnConflict::Fail,
        };
        if *apppass.get_one::<bool>("dry-run").unwrap_or(&false) {
            let plan = plan_import(path)?;
            let (new, conflicting) = (plan.new_names(), plan.conflicting_names());
            println!("'{}' is valid. Nothing was changed.", printable(path));
            println!("  {} new: {}", new.len(), new.join(", "));
            println!("  {} already in the vault: {}", conflicting.len(), conflicting.join(", "));
        } else {
            let summary = import_passwords(path, on_conflict)?;
            println!("Passwords imported from '{}': {}.", printable(path), describe_import(&summary));
        }
    }

    if let Some(name) = apppass.get_one::<String>("otp") {
        let ttl = match apppass.get_one::<String>("ttl") {
            Some(ttl) => parse_ttl(ttl)?,
            None => DEFAULT_TTL_SECONDS,
        };

        let otp = generate_otp(name, ttl, length.unwrap_or_else(configured_length))?;
        delivery.produced(
            &otp,
            &format!(
                "Temporary password saved for '{}'. It expires in {} seconds; after that apppass no longer \
                 returns it, and removes it from the credential store the next time it runs.",
                printable(name),
                ttl
            ),
        );
    }

    if let Some(name) = apppass.get_one::<String>("memorizable") {
        let words = apppass.get_one::<String>("words").map(|w| parse_words(w)).transpose()?;
        let (password, bits) = generate_memorizable_password(name, words)?;
        delivery.produced(
            &password,
            &format!(
                "Memorizable password saved for '{}' ({} words, about {:.0} bits of entropy).",
                printable(name),
                words.unwrap_or(DEFAULT_WORDS),
                bits
            ),
        );
    }

    Ok(())
}

/// Helper function to read a line from stdin
#[cfg(feature = "console")]
fn read_line() -> String {
    use std::io::{self, BufRead, Write};
    io::stdout().flush().ok();
    
    let stdin = io::stdin();
    let mut line = String::new();
    
    match stdin.lock().read_line(&mut line) {
        Ok(_) => line.trim().to_string(),
        Err(_) => String::new(),
    }
}

/// Helper function to prompt and read input
#[cfg(feature = "console")]
fn prompt(message: &str) -> String {
    use std::io::{self, Write};
    print!("{}", message);
    io::stdout().flush().ok();
    read_line()
}

/// Shown after every export that wrote a file. It says who can read the file, which depends on
/// the platform: only Unix lets the file be created private regardless of where it is.
#[cfg(all(feature = "console", unix))]
const PLAIN_TEXT_WARNING: &str = "Warning: the exported file holds your passwords in plain text. It was created \
                                  readable only by you; keep it that way and delete it when you no longer need it.";
#[cfg(all(feature = "console", not(unix)))]
const PLAIN_TEXT_WARNING: &str = "Warning: the exported file holds your passwords in plain text. It has the \
                                  permissions of the folder it was written to, so everyone who can read that folder \
                                  can read your passwords. Keep it in a folder only you can open and delete it when \
                                  you no longer need it.";

/// Says what an export did, including when it wrote no file.
#[cfg(feature = "console")]
fn describe_export(path: &str, summary: &ExportSummary) -> String {
    let left_out = match summary.temporary_left_out {
        0 => String::new(),
        n => format!(" ({n} temporary left out)"),
    };
    if summary.exported == 0 {
        format!("Nothing to export{left_out}: no file was written.")
    } else {
        format!("{} passwords exported to '{}'{left_out}.", summary.exported, printable(path))
    }
}

/// "2 created, 1 replaced, 0 skipped"
#[cfg(feature = "console")]
fn describe_import(summary: &ImportSummary) -> String {
    format!("{} created, {} replaced, {} skipped", summary.created, summary.replaced, summary.skipped)
}

/// Parses an answer that may be left empty to accept the default.
#[cfg(feature = "console")]
fn read_optional<T>(answer: &str, parse: fn(&str) -> AppResult<T>) -> AppResult<Option<T>> {
    if answer.is_empty() {
        Ok(None)
    } else {
        parse(answer).map(Some)
    }
}

/// Interactive console menu mode
#[cfg(feature = "console")]
fn run_interactive_console() {
    println!("\n╔══════════════════════════════════════════╗");
    println!("║         APPPASS - Password Manager       ║");
    println!("║         Interactive Console Mode         ║");
    println!("╚══════════════════════════════════════════╝");
    
    loop {
        // Check password availability for menu display
        let has_passwords = crate::app::keyring::has_any_passwords();
        let has_auto = crate::app::keyring::has_auto_passwords();
        let has_custom = crate::app::keyring::has_custom_passwords();
        
        println!("\n┌──────────────────────────────────────────┐");
        println!("│              MAIN MENU                   │");
        println!("├──────────────────────────────────────────┤");
        println!("│  1. Create Password (Auto-generated)     │");
        println!("│  2. Create Password (Custom)             │");
        if has_passwords {
            println!("│  3. List All Passwords                   │");
        } else {
            println!("│  3. List All Passwords (No passwords)    │");
        }
        if has_passwords {
            println!("│  4. Get Password                         │");
        } else {
            println!("│  4. Get Password (No passwords)          │");
        }
        if has_auto {
            println!("│  5. Update Password (Regenerate)         │");
        } else {
            println!("│  5. Update Password (Regenerate) (No auto)│");
        }
        if has_custom {
            println!("│  6. Update Password (Custom)             │");
        } else {
            println!("│  6. Update Password (Custom) (No custom) │");
        }
        if has_passwords {
            println!("│  7. Delete Password                      │");
        } else {
            println!("│  7. Delete Password (No passwords)       │");
        }
        println!("│  8. Generate Temporary Password          │");
        println!("│  9. Generate Memorizable Password        │");
        if has_passwords {
            println!("│ 10. Export to CSV                        │");
        } else {
            println!("│ 10. Export to CSV (No passwords)        │");
        }
        println!("│ 11. Import from CSV                      │");
        println!("│  0. Exit                                 │");
        println!("└──────────────────────────────────────────┘");
        
        let choice = prompt("\nSelect option: ");
        
        match choice.as_str() {
            "1" => {
                let app_name = prompt("Application name: ");
                if app_name.is_empty() {
                    println!("✗ Application name cannot be empty");
                    continue;
                }
                
                let length_str = prompt(&format!("Password length [{}]: ", configured_length()));
                let length = match read_optional(&length_str, parse_length) {
                    Ok(length) => length,
                    Err(e) => {
                        println!("✗ Error: {}", e);
                        continue;
                    }
                };

                match generate_save_safety_password(&app_name, length) {
                    Ok(password) => {
                        println!("✓ Password saved for '{}'", printable(&app_name));
                        copy_and_report(&password, DEFAULT_CLEAR_AFTER);
                    }
                    Err(e) => println!("✗ Error: {}", e),
                }
            }
            "2" => {
                let app_name = prompt("Application name: ");
                if app_name.is_empty() {
                    println!("✗ Application name cannot be empty");
                    continue;
                }
                
                // Typed without echo, and never over an existing application.
                let saved = read_new_password("Custom password")
                    .and_then(|password| crate::app::keyring::create_password(&app_name, &password, Kind::Custom));
                match saved {
                    Ok(_) => println!("✓ Custom password saved for '{}'", printable(&app_name)),
                    Err(e) => println!("✗ Error: {}", e),
                }
            }
            "3" => {
                if !crate::app::keyring::has_any_passwords() {
                    println!("✗ No passwords to list");
                    continue;
                }
                println!("\n--- Stored Applications ---");
                if let Err(e) = print_applications(false) {
                    println!("✗ Error: {}", e);
                }
            }
            "4" => {
                if !crate::app::keyring::has_any_passwords() {
                    println!("✗ No passwords to get");
                    continue;
                }
                let app_name = prompt("Application name: ");
                match get_password_for_specify_app(&app_name) {
                    Ok(password) => match copy_secret(&password, DEFAULT_CLEAR_AFTER) {
                        Ok(()) => println!(
                            "✓ Password for '{}' copied to the clipboard. It will be cleared in {} seconds.",
                            printable(&app_name),
                            DEFAULT_CLEAR_AFTER
                        ),
                        Err(e) => println!("✗ Error: {}", e),
                    },
                    Err(e) => println!("✗ Error: {}", e),
                }
            }
            "5" => {
                if !crate::app::keyring::has_auto_passwords() {
                    println!("✗ No auto-generated passwords to update");
                    continue;
                }
                let app_name = prompt("Application name: ");
                let length_str = prompt(&format!("New password length [{}]: ", configured_length()));
                let length = match read_optional(&length_str, parse_length) {
                    Ok(length) => length,
                    Err(e) => {
                        println!("✗ Error: {}", e);
                        continue;
                    }
                };

                match update_password_regenerate(&app_name, length) {
                    Ok(new_password) => {
                        println!("✓ Password updated for '{}'", printable(&app_name));
                        copy_and_report(&new_password, DEFAULT_CLEAR_AFTER);
                    }
                    Err(e) => println!("✗ Error: {}", e),
                }
            }
            "6" => {
                if !crate::app::keyring::has_custom_passwords() {
                    println!("✗ No custom passwords to update");
                    continue;
                }
                let app_name = prompt("Application name: ");
                let updated =
                    read_new_password("New password").and_then(|password| update_password(&app_name, &password));
                match updated {
                    Ok(_) => println!("✓ Password updated for '{}'", printable(&app_name)),
                    Err(e) => println!("✗ Error: {}", e),
                }
            }
            "7" => {
                if !crate::app::keyring::has_any_passwords() {
                    println!("✗ No passwords to delete");
                    continue;
                }
                let app_name = prompt("Application name to delete: ");
                let confirm = prompt(&format!("Delete '{}'? (y/N): ", printable(&app_name)));
                
                if confirm.to_lowercase() == "y" {
                    match delete_password(&app_name) {
                        Ok(_) => println!("✓ Password deleted for '{}'", printable(&app_name)),
                        Err(e) => println!("✗ Error: {}", e),
                    }
                } else {
                    println!("Cancelled.");
                }
            }
            "8" => {
                let app_name = prompt("Application name for the temporary password: ");
                let ttl_str = prompt(&format!("TTL in seconds [{}]: ", DEFAULT_TTL_SECONDS));
                let ttl = match read_optional(&ttl_str, parse_ttl) {
                    Ok(ttl) => ttl.unwrap_or(DEFAULT_TTL_SECONDS),
                    Err(e) => {
                        println!("✗ Error: {}", e);
                        continue;
                    }
                };

                match generate_otp(&app_name, ttl, configured_length()) {
                    Ok(otp) => {
                        println!("✓ Temporary password saved for '{}'. It expires in {} seconds.", printable(&app_name), ttl);
                        copy_and_report(&otp, DEFAULT_CLEAR_AFTER);
                    }
                    Err(e) => println!("✗ Error: {}", e),
                }
            }
            "9" => {
                let app_name = prompt("Application name: ");
                match generate_memorizable_password(&app_name, None) {
                    Ok((password, bits)) => {
                        println!(
                            "✓ Memorizable password saved for '{}' ({} words, about {:.0} bits of entropy)",
                            printable(&app_name), DEFAULT_WORDS, bits
                        );
                        copy_and_report(&password, DEFAULT_CLEAR_AFTER);
                    }
                    Err(e) => println!("✗ Error: {}", e),
                }
            }
            "10" => {
                if !crate::app::keyring::has_any_passwords() {
                    println!("✗ No passwords to export");
                    continue;
                }
                let path = prompt("Export file path: ");
                match export_passwords(&path, false) {
                    Ok(summary) => {
                        println!("✓ {}", describe_export(&path, &summary));
                        if summary.exported > 0 {
                            println!("{}", PLAIN_TEXT_WARNING);
                        }
                    }
                    Err(e) => println!("✗ Error: {}", e),
                }
            }
            "11" => {
                let path = prompt("Import file path: ");
                match import_passwords(&path, OnConflict::Fail) {
                    Ok(summary) => println!("✓ Imported from '{}': {}", printable(&path), describe_import(&summary)),
                    Err(e) => println!("✗ Error: {}", e),
                }
            }
            "0" | "q" | "exit" => {
                println!("Goodbye!");
                break;
            }
            "" => {
                // Empty input, just show menu again
                continue;
            }
            _ => {
                println!("Invalid option");
            }
        }    }
}