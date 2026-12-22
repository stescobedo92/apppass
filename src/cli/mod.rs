//! The command line: parsing, running the requested actions and reporting the result.

mod args;
mod commands;
mod complete;
mod copies;
mod json;
mod login;
mod output;
mod ssh;

use crate::app::audit::audit;
use crate::app::biometric;
use crate::app::details::{parse_tags, DetailsChange};
use crate::app::display::{printable, secret_for_output};
use crate::app::error::{AppError, AppResult};
use crate::app::fields;
use crate::app::generator::Recipe;
use crate::app::git;
use crate::app::index::Kind;
use crate::app::keyring::{
    adopt, change_details, copy_of, create_many, create_password_with_details, delete_from_keyring, diagnose,
    empty_trash, has_password, history_of, list_applications, move_to_trash, now, previous_password, record_for,
    rename, repair, restore, roll_back, trash, Disposal, Health,
};
use crate::app::limits::{configured_length, parse_length, parse_session, parse_ttl, DEFAULT_TTL_SECONDS};
use crate::app::lock;
use crate::app::otp::generate_temporary;
use crate::app::passphrase::{parse_words, DEFAULT_WORDS};
use crate::app::password::{
    create_generated, generate, generate_memorizable_password, get_password_for_specify_app, regenerate,
    update_password,
};
use crate::app::rotation::{due, parse_interval, Due};
use crate::app::run;
use crate::app::search::closest;
use crate::app::session;
use crate::app::settings::{configured_no_ambiguous, configured_symbols, trash_days, Setting};
use crate::app::sync::{self, Outcome};
use crate::app::totp;
use crate::app::transfer::{export_passwords, import_passwords, is_encrypted, plan_import, OnConflict};
use crate::app::vaults;
use output::{
    at_a_terminal, confirmed, describe_details_briefly, describe_export, describe_history, describe_import,
    describe_kind, describe_problem, describe_record, describe_time, describe_trash, export_warning,
    print_recovery_code, read_master_password, read_new_password, read_passphrase, read_recovery_code, read_secret,
    someone_can_answer, strength, Delivery,
};

/// Parses the command line, runs what it asks for and returns the process exit code.
pub fn run() -> i32 {
    // The completion scripts ask with the words being typed, which are not a command line yet.
    let mut words = std::env::args().skip(1);
    if words.next().as_deref() == Some(complete::WORD) {
        return complete::answer(&words.collect::<Vec<_>>());
    }

    let mut apppass = commands::parse();
    if let Err(error) = vaults::select_asked(apppass.get_one::<String>("vault").map(String::as_str)) {
        // The commands on vaults do not work in one: a vault in the environment that is
        // gone must not keep them from saying which there are.
        if apppass.subcommand_name() != Some("vault") {
            return finish(Err(error));
        }
    }
    if let Some((name, given)) = apppass.remove_subcommand() {
        let chosen = match commands::lacks_its_application(&name, &given).then(|| choose_application(&name)) {
            Some(Ok(chosen)) => Some(chosen),
            Some(Err(error)) => return finish(Err(error)),
            None => None,
        };
        match commands::as_options(&name, &given, chosen.as_ref()) {
            // Most commands are another way to write an option, and run as that option.
            Some(options) => apppass = options,
            None => return finish(and_copy_the_vault(run_command(&name, &given))),
        }
    }

    // The command line is fully parsed before anything reaches the credential store:
    // `--help`, `--version` and usage errors never read or modify it.

    // If UI flag is set, launch the interactive TUI
    #[cfg(feature = "tui")]
    if *apppass.get_one::<bool>("ui").unwrap_or(&false) {
        return run_interface();
    }

    finish(and_copy_the_vault(execute(&apppass)))
}

/// Whether the command opened the vault to work with what is in it.
static VAULT_IS_OPEN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// After a command that worked, saves the copy of the vault that the settings ask for, if it
/// is time. A command that did not need the vault does not open it for this.
fn and_copy_the_vault(outcome: AppResult<()>) -> AppResult<()> {
    if outcome.is_ok() && VAULT_IS_OPEN.load(std::sync::atomic::Ordering::Relaxed) {
        copies::back_up_if_due();
    }
    outcome
}

/// The exit code for how a command ended, after saying what went wrong if something did.
fn finish(outcome: AppResult<()>) -> i32 {
    match outcome {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("Error: {error}");
            if let Some(names) = meant(&error) {
                eprintln!("Did you mean {names}?");
            }
            if matches!(error, AppError::WrongMasterPassword) && lock::has_recovery_code().unwrap_or(false) {
                eprintln!("If you have forgotten it, `apppass master-password recover` sets another one with the recovery code.");
            }
            error.exit_code()
        }
    }
}

/// The names in the vault that look like the one that `error` says is not there. A vault that
/// is locked says nothing.
fn meant(error: &AppError) -> Option<String> {
    let index = match error {
        AppError::NotFound(_) | AppError::NotInTrash(_) => crate::app::index::peek()?,
        _ => return None,
    };
    let close = match error {
        AppError::NotFound(name) => {
            let alive = index.records().iter().filter(|record| !record.is_expired(now()));
            closest(alive.map(|record| record.name.as_str()), name)
        }
        AppError::NotInTrash(name) => closest(index.trash().iter().map(|deleted| deleted.record.name.as_str()), name),
        _ => return None,
    };
    let quoted: Vec<String> = close.iter().map(|name| format!("'{}'", printable(name))).collect();
    match quoted.split_last()? {
        (only, []) => Some(only.clone()),
        (last, others) => Some(format!("{} or {last}", others.join(", "))),
    }
}

/// Lets the user choose which application the command `name` is about.
#[cfg(feature = "tui")]
fn choose_application(name: &str) -> AppResult<String> {
    use std::io::IsTerminal;
    // Standard output can be captured: `mysql -p"$(apppass get)"`.
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        commands::refuse_without_application(name);
    }
    unlock_vault()?;
    prepare_vault();
    let records = crate::app::keyring::records()?;
    if records.is_empty() {
        return Err(AppError::InvalidInput("there is nothing in the vault to choose from".to_string()));
    }
    let limit = crate::app::limits::configured_auto_lock();
    match crate::ui::pick(records, limit).map_err(|error| AppError::file("the terminal", error))? {
        crate::ui::Ending::Chosen(name) => Ok(name),
        crate::ui::Ending::GaveUp => Err(AppError::InvalidInput("no application was chosen".to_string())),
        crate::ui::Ending::LeftAlone => {
            lock::forget();
            Err(AppError::InvalidInput(
                "the list was closed because no key was pressed for a while (auto-lock)".to_string(),
            ))
        }
    }
}

/// Without the interface there is no list to choose from, and the name has to be given.
#[cfg(not(feature = "tui"))]
fn choose_application(name: &str) -> AppResult<String> {
    commands::refuse_without_application(name)
}

/// Runs the interactive interface until it is closed.
#[cfg(feature = "tui")]
fn run_interface() -> i32 {
    match crate::ui::run_tui() {
        Ok(()) => {
            // If it closed because nobody was there, the vault is locked and stays so.
            if lock::is_locked().is_ok_and(|locked| !locked) {
                copies::back_up_if_due();
            }
            0
        }
        Err(e) => {
            eprintln!("Error running UI: {}", e);
            1
        }
    }
}

/// Runs a command that no option stands for.
fn run_command(name: &str, given: &clap::ArgMatches) -> AppResult<()> {
    let text = |id: &str| given.get_one::<String>(id).map(String::as_str);
    match name {
        #[cfg(feature = "tui")]
        "ui" => std::process::exit(run_interface()),
        "completions" => {
            print!("{}", complete::script(text("shell").unwrap_or_default()));
            Ok(())
        }
        "man" => write_the_manual(text("dir")),
        "vault" => manage_vaults(given),
        "login" => {
            let name = match text("name") {
                Some(name) => name.to_string(),
                None => choose_application("login")?,
            };
            login::check_that_someone_is_there()?;
            let delivery = Delivery::from(given)?;
            unlock_vault()?;
            prepare_vault();
            login::sign_in(&name, !given.get_flag("no-open"), &delivery)
        }
        "rename" => {
            let (old, new) = (text("old").unwrap_or_default(), text("new").unwrap_or_default());
            unlock_vault()?;
            prepare_vault();
            rename(old, new)?;
            println!("'{}' is called '{}' now.", printable(old), printable(new));
            Ok(())
        }
        "move" => {
            let names: Vec<&String> = given.get_many("names").into_iter().flatten().collect();
            move_to_vault(&names, text("to").unwrap_or_default(), given.get_flag("keep"), given.get_flag("yes"))
        }
        "run" => run_program(given),
        "ssh-key" => {
            let (action, given) = given.subcommand().expect("clap requires it");
            // Each action has only some of them.
            let text = |id: &str| given.try_get_one::<String>(id).ok().flatten().map(String::as_str);
            unlock_vault()?;
            prepare_vault();
            let assume_yes = given.try_get_one::<bool>("yes").ok().flatten().copied().unwrap_or(false);
            ssh::manage_key(action, text("entry").unwrap_or_default(), text("comment"), text("file"), assume_yes)
        }
        "ssh-agent" => {
            let names: Vec<String> = given.get_many("key").into_iter().flatten().cloned().collect();
            let limit = text("for").map(parse_session).transpose()?.map(std::time::Duration::from_secs);
            let program: Vec<std::ffi::OsString> = given.get_many("program").into_iter().flatten().cloned().collect();
            unlock_vault()?;
            std::process::exit(ssh::attend(&names, limit, &program)?)
        }
        "sync" => {
            synchronise_with(text("file").unwrap_or_default(), text("passphrase-from"), given.get_flag("dry-run"))
        }
        "backup" => {
            unlock_vault()?;
            prepare_vault();
            copies::back_up(text("dir"), text("keep"), text("passphrase-from"))
        }
        "git-credential" => answer_to_git(text("operation").unwrap_or_default()),
        "audit" => {
            // `never` leaves only what a reminder says.
            let old = parse_interval(text("older-than").unwrap_or_default())?.unwrap_or(u32::MAX);
            unlock_vault()?;
            prepare_vault();
            run_audit(old, given.get_flag("leaked"), given.get_flag("json"))
        }
        "unlock" => open_session(parse_session(text("for").unwrap_or_default())?, given.get_flag("biometric")),
        "lock" => close_session(),
        other => Err(AppError::InvalidInput(format!("'{}' is not a command", printable(other)))),
    }
}

/// `apppass sync`: brings the vault and a file to the same state.
fn synchronise_with(path: &str, passphrase_from: Option<&str>, dry_run: bool) -> AppResult<()> {
    let is_there = sync::is_there(path)?;
    unlock_vault()?;
    prepare_vault();
    let passphrase = zeroize::Zeroizing::new(match passphrase_from {
        Some(entry) => get_password_for_specify_app(entry)?,
        // One that is chosen now is typed twice: a mistake would lock the others out.
        None if !is_there => read_new_password("Passphrase to encrypt the file with")?,
        None => read_passphrase("Passphrase of the file")?,
    });
    let report = sync::synchronise(path, &passphrase, dry_run)?;

    if report.diverged {
        eprintln!(
            "Note: the file does not come from the last one that was used here, as when an old copy is brought back \
             or two computers write it at the same time. Nothing was deleted because of it."
        );
    }
    for (name, outcome) in &report.outcomes {
        let what = match outcome {
            Outcome::Received => "received   ",
            Outcome::Sent => "sent       ",
            Outcome::Trashed => "to trash   ",
            Outcome::Removed => "removed    ",
            Outcome::ConflictReceived | Outcome::ConflictSent => "conflict   ",
        };
        let detail = match outcome {
            Outcome::Trashed => "  (deleted on another computer)",
            Outcome::Removed => "  (deleted here, and now also in the file)",
            Outcome::ConflictReceived => {
                "  (changed in both places: the one in the file is more recent, and the one here is in its history)"
            }
            Outcome::ConflictSent => {
                "  (changed in both places: the one here is more recent, and the one in the file is in its history)"
            }
            Outcome::Received | Outcome::Sent => "",
        };
        println!("  {what}{}{detail}", printable(name));
    }
    for (name, why) in &report.left_out {
        println!("  left out   {}  ({why})", printable(name));
    }
    let done = match (dry_run, report.outcomes.is_empty()) {
        (true, true) => "There is nothing to do.".to_string(),
        (true, false) => "Nothing was changed.".to_string(),
        (false, true) if !report.created => format!("The vault and '{}' are the same.", printable(path)),
        (false, _) => format!("The vault and '{}' are the same now.", printable(path)),
    };
    println!("{done}");
    if report.left_out.is_empty() {
        return Ok(());
    }
    Err(AppError::Inconsistent(format!(
        "{} of the entries of the file could not be stored here, and stay in the file",
        report.left_out.len()
    )))
}

/// `apppass git-credential`: does what Git asks a credential helper to do.
fn answer_to_git(operation: &str) -> AppResult<()> {
    // Git may come to ask for other things, and says that they are to be ignored.
    if !["get", "store", "erase"].contains(&operation) {
        return Ok(());
    }
    let request = git::Request::read(std::io::stdin())?;
    if lock::is_locked()? && std::env::var_os(lock::MASTER_PASSWORD_VARIABLE).is_none() && session::attach()?.is_none()
    {
        // Git goes on without this helper, and asks the user. It cannot be asked for here:
        // standard input is what Git has to say.
        return Err(AppError::Inconsistent(
            "apppass has nothing to give to Git because the vault is locked: `apppass unlock` opens it for a while"
                .to_string(),
        ));
    }
    unlock_vault()?;
    match operation {
        "get" => {
            if let Some(answer) = git::get(&request)? {
                print!("{}", answer.as_str());
            }
        }
        "store" => {
            if let Some(name) = git::store(&request)? {
                eprintln!("apppass saved it for Git in '{}'.", printable(&name));
            }
        }
        _ => {
            if let Some(name) = git::erase(&request)? {
                eprintln!(
                    "apppass moved '{}' to the trash because the server refused it. `apppass restore NAME` brings it \
                     back.",
                    printable(&name)
                );
            }
        }
    }
    Ok(())
}

/// `apppass run`: runs a program with secrets of the vault in its environment, and ends with
/// its exit code.
fn run_program(given: &clap::ArgMatches) -> AppResult<()> {
    let mut wanted = Vec::new();
    for file in given.get_many::<String>("env-file").into_iter().flatten() {
        wanted.extend(run::read_file(file)?);
    }
    // After the files: what is said in the command wins.
    for text in given.get_many::<String>("env").into_iter().flatten() {
        wanted.push(run::parse_wanted(text)?);
    }
    let mut words = given.get_many::<std::ffi::OsString>("program").into_iter().flatten().cloned();
    let program = words.next().expect("clap requires it");

    unlock_vault()?;
    prepare_vault();
    let values = run::values_of(&wanted)?;
    // A file may have been written by someone else, and it decides what the program gets.
    if wanted.iter().any(|wanted| wanted.line.is_some()) && std::io::IsTerminal::is_terminal(&std::io::stderr()) {
        let given = wanted.iter().map(|wanted| format!("{} ({})", wanted.variable, printable(&wanted.source)));
        eprintln!("Giving to {}: {}", printable(&program.to_string_lossy()), given.collect::<Vec<_>>().join(", "));
    }
    let command = run::command(&program, &words.collect::<Vec<_>>(), &values)?;
    drop(values);
    std::process::exit(run::run(command)?)
}

/// `apppass audit`: says what could be better about the passwords.
///
/// # Errors
///
/// [`AppError::NeedsAttention`] if there is something, so that a script finds out without
/// reading the report.
fn run_audit(old_days: u32, leaked: bool, as_json: bool) -> AppResult<()> {
    use crate::app::leaks;
    if leaked && at_a_terminal() {
        eprintln!(
            "Asking {} about the leaks. It is told the first 5 of the 40 characters of the hash of each password, \
             and neither the passwords nor what they are of.",
            leaks::SERVICE
        );
    }
    let found = audit(old_days, now(), leaked.then_some(&leaks::times_seen))?;
    if as_json {
        json::print(&json::audit(&found))?;
    } else {
        for finding in &found.findings {
            println!("  {}", printable(&finding.name));
            for problem in &finding.problems {
                println!("      {}", describe_problem(problem));
            }
        }
        if found.of_unknown_age > 0 {
            println!(
                "It is not known since when {} of the passwords are the same: they were stored before that was recorded.",
                found.of_unknown_age
            );
        }
    }
    if found.findings.is_empty() {
        if !as_json {
            println!("{} passwords checked: nothing to improve.", found.checked);
        }
        return Ok(());
    }
    Err(AppError::NeedsAttention(format!(
        "{} of {} passwords should be changed: `apppass update NAME` makes a new one, to be set on the site too",
        found.findings.len(),
        found.checked
    )))
}

/// `apppass vault`: lists the vaults, creates one or destroys one.
fn manage_vaults(given: &clap::ArgMatches) -> AppResult<()> {
    let (action, given) = given.subcommand().unwrap_or(("list", given));
    if action == "list" {
        let current = vaults::current();
        let default = (vaults::DEFAULT.to_string(), current.is_none());
        let others = vaults::names()?.into_iter().map(|name| (name.clone(), current.as_ref() == Some(&name)));
        for (name, in_use) in std::iter::once(default).chain(others) {
            if at_a_terminal() {
                println!("{} {name}", if in_use { "*" } else { " " });
            } else {
                println!("{name}");
            }
        }
        return Ok(());
    }

    let name = given.get_one::<String>("name").expect("clap requires it");
    if action == "create" {
        if vaults::create(name)? {
            println!("There was already something stored for a vault called '{name}', and it has it again.");
        }
        println!(
            "The vault '{name}' was created. Use it with `apppass --vault {name}`, or for a whole session by \
             putting its name in the {} environment variable.",
            vaults::VAULT_VARIABLE
        );
        return Ok(());
    }
    vaults::select(name)?;
    unlock_with_the_master_password()?;
    let applications = list_applications()?.len();
    let question = format!(
        "Destroy the vault '{}' and the {applications} {} in it, with its trash and its settings? This cannot be undone.",
        printable(name),
        if applications == 1 { "application" } else { "applications" }
    );
    if !confirmed(&question, given.get_flag("yes"))? {
        println!("Nothing was deleted.");
        return Ok(());
    }
    vaults::destroy()?;
    println!("The vault '{}' was destroyed.", printable(name));
    Ok(())
}

/// `apppass move`: takes applications to the vault `to`, with everything they have, and out of
/// this one unless `keep`. If one of them cannot go, none does.
fn move_to_vault(names: &[&String], to: &str, keep: bool, assume_yes: bool) -> AppResult<()> {
    let from = vaults::current().unwrap_or_else(|| vaults::DEFAULT.to_string());
    if from == to {
        return Err(AppError::InvalidInput(format!("that is the vault they are in, '{}'", printable(to))));
    }
    unlock_vault()?;
    prepare_vault();
    let names: std::collections::BTreeSet<&str> = names.iter().map(|name| name.as_str()).collect();
    let copies = names.iter().map(|name| copy_of(name)).collect::<AppResult<Vec<_>>>()?;
    let key = if lock::is_protected()? { Some(lock::unlocked_key()?) } else { None };

    vaults::select(to)?;
    // What the environment says about a master password is said of the vault that the command
    // works in. The other one may have none.
    if lock::is_locked()? && session::attach()?.is_none() {
        lock::unlock(&read_master_password()?)?;
    }
    if key.is_some() && !lock::is_protected()? {
        // Whatever can write to the credential store can make a vault look like this one does.
        let question = format!(
            "The vault '{}' has no master password: what goes there is stored without being encrypted. Move it anyway?",
            printable(to)
        );
        if !confirmed(&question, assume_yes)? {
            println!("Nothing was moved.");
            return Ok(());
        }
    }
    prepare_vault();
    for name in &names {
        if has_password(name)? {
            return Err(AppError::AlreadyExists(name.to_string()));
        }
    }
    if let Some((_, error)) = create_many(copies)?.into_iter().next() {
        // Another process took the name just now.
        return Err(error);
    }
    if keep {
        println!("{} in the vault '{}' too.", describe_names(&names), printable(to));
        return Ok(());
    }

    vaults::select(&from)?;
    if let Some((key, id)) = key {
        lock::unlock_with_key(key, &id)?;
    }
    for name in &names {
        move_to_trash(name)?;
    }
    println!("{} in the vault '{}' now.", describe_names(&names), printable(to));
    if trash_days() > 0 {
        println!("What there was here went to the trash, from where `apppass restore NAME` brings it back.");
    }
    Ok(())
}

/// The names of some applications as the subject of a sentence, with its verb.
fn describe_names(names: &std::collections::BTreeSet<&str>) -> String {
    let listed = names.iter().map(|name| format!("'{}'", printable(name))).collect::<Vec<_>>().join(", ");
    format!("{listed} {}", if names.len() == 1 { "is" } else { "are" })
}

/// `apppass man`: prints the manual page, or writes a page for every command to `directory`.
fn write_the_manual(directory: Option<&str>) -> AppResult<()> {
    let mut command = commands::command();
    let Some(directory) = directory else {
        return clap_mangen::Man::new(command)
            .render(&mut std::io::stdout())
            .map_err(|error| AppError::file("the output", error));
    };
    command.build();
    clap_mangen::generate_to(command, directory).map_err(|error| AppError::file(directory, error))?;
    println!("The manual pages were written to '{}'. Read one with `man -l`.", printable(directory));
    Ok(())
}

/// Arguments that read or modify the vault.
const VAULT_ACTIONS: [&str; 21] = [
    "code",
    "app",
    "app-custom",
    "list",
    "get",
    "delete",
    "update",
    "update-custom",
    "export",
    "import",
    "otp",
    "memorizable",
    "doctor",
    "adopt",
    "edit",
    "info",
    "history",
    "rollback",
    "trash",
    "restore",
    "empty-trash",
];

/// The previous password asked for with `--previous`, counting from 1 for the most recent.
/// It is an error without one of the commands that use it.
fn previous_requested(arguments: &clap::ArgMatches) -> AppResult<Option<usize>> {
    let Some(text) = arguments.get_one::<String>("previous") else {
        return Ok(None);
    };
    if arguments.get_one::<String>("get").is_none() && arguments.get_one::<String>("rollback").is_none() {
        return Err(AppError::InvalidInput(
            "--previous says which previous password to use: add --get to read it or --rollback to bring it back"
                .to_string(),
        ));
    }
    match text.parse::<usize>() {
        Ok(number) if number > 0 => Ok(Some(number)),
        _ => Err(AppError::InvalidInput(format!(
            "'{}' is not the number of a previous password: use 1 for the most recent one",
            printable(text)
        ))),
    }
}

/// Actions that create or change one application, which is the one that `--username`, `--url`,
/// `--notes` and `--tags` describe.
const DETAIL_TARGETS: [&str; 7] = ["app", "app-custom", "update", "update-custom", "otp", "memorizable", "edit"];

/// The details given on the command line, checked. They are an error unless the command
/// names exactly one application for them.
fn details_requested(arguments: &clap::ArgMatches) -> AppResult<DetailsChange> {
    let text = |id: &str| arguments.get_one::<String>(id).cloned();
    let given = |id: &&str| arguments.value_source(id) == Some(clap::parser::ValueSource::CommandLine);
    let change = DetailsChange {
        username: text("username"),
        url: text("url"),
        notes: text("notes"),
        tags: text("tags").map(|tags| parse_tags(&tags)),
        rotate_every: text("rotate-every").map(|every| parse_interval(&every)).transpose()?,
    }
    .validated()?;

    let targets = DETAIL_TARGETS.iter().filter(|id| arguments.get_one::<String>(id).is_some()).count();
    let problem = match (change.is_empty(), targets) {
        (true, _) if ["secret", "remove-secret", "totp", "remove-totp"].iter().any(given) => return Ok(change),
        (true, _) if arguments.get_one::<String>("edit").is_some() => {
            "--edit needs something to change: add --username, --url, --notes or --tags \
             (an empty value clears what was recorded), --secret or --totp"
        }
        (true, _) | (false, 1) => return Ok(change),
        (false, 0) => {
            "--username, --url, --notes, --tags and --rotate-every describe an application: use them with --app, \
             --memorizable, --temporary, --update, --update-custom or --edit"
        }
        (false, _) => {
            "--username, --url, --notes, --tags and --rotate-every can describe only one application in a command"
        }
    };
    Err(AppError::InvalidInput(problem.to_string()))
}

/// Records `details` about `name`, if any were given.
fn record_details(name: &str, details: &DetailsChange) -> AppResult<()> {
    if !details.is_empty() {
        change_details(name, details.clone())?;
    }
    Ok(())
}

/// Housekeeping done once before a command works with the vault.
fn prepare_vault() {
    VAULT_IS_OPEN.store(true, std::sync::atomic::Ordering::Relaxed);
    crate::app::keyring::purge_expired();
    crate::app::keyring::purge_old_trash();
}

/// Unlocks the vault if it has a master password and this process has not unlocked it yet:
/// with the one that a script gives, with the session that `apppass unlock` opened or, if
/// there is neither, asking for it.
///
/// A script that gives a master password says that the vault has one. If the vault says
/// that it has none, what the credential store kept about it is gone: the command stops
/// rather than read and write things unencrypted with nobody there to notice.
fn unlock_vault() -> AppResult<()> {
    if lock::is_locked()? && std::env::var_os(lock::MASTER_PASSWORD_VARIABLE).is_none() {
        if let Some(seconds) = session::attach()? {
            // Whoever did not open a session must not go without noticing that there is one.
            if at_a_terminal() {
                eprintln!("(unlocked for {} more; `apppass lock` ends it)", describe_time(seconds));
            }
            return Ok(());
        }
    }
    unlock_as_the_user_prefers()
}

/// Unlocks the vault with the computer, if it was set up to and its user is there to be
/// recognised, or else with the master password.
fn unlock_as_the_user_prefers() -> AppResult<()> {
    let given = std::env::var_os(lock::MASTER_PASSWORD_VARIABLE).is_some();
    // From another computer the question would be on a screen that nobody is looking at.
    let is_there = someone_can_answer() && std::env::var_os("SSH_CONNECTION").is_none();
    // What cannot be read about it is not a reason to stop: the master password is.
    if !given && is_there && lock::is_locked()? && lock::has_biometrics().unwrap_or(false) {
        match unlock_with_the_computer() {
            Ok(()) => return Ok(()),
            Err(error) => eprintln!("{error}."),
        }
    }
    unlock_with_the_master_password()
}

fn unlock_with_the_computer() -> AppResult<()> {
    eprintln!("Waiting for {}. Its window may be behind this one.", biometric::CALLED);
    lock::unlock_with_biometrics()
}

/// Unlocks the vault with its master password, even if there is a session: for what whoever
/// finds a session open must not be able to do, such as locking its owner out.
fn unlock_with_the_master_password() -> AppResult<()> {
    if lock::is_locked()? {
        lock::unlock(&read_master_password()?)?;
    }
    lock::check_what_the_environment_says()
}

/// `apppass unlock`: keeps the vault unlocked for `seconds`.
/// With `biometric`, only if the computer recognises its user, and without asking for the master
/// password.
fn open_session(seconds: u64, biometric: bool) -> AppResult<()> {
    if !lock::is_protected()? {
        return Err(AppError::InvalidInput(
            "the vault has no master password, so there is nothing to unlock".to_string(),
        ));
    }
    if biometric {
        unlock_with_the_computer()?;
    } else {
        unlock_as_the_user_prefers()?;
    }
    session::start(seconds)?;
    println!("The vault is unlocked for {}. `apppass lock` locks it before.", describe_time(seconds));
    Ok(())
}

/// `apppass lock`: ends the session of the vault.
fn close_session() -> AppResult<()> {
    match session::end()? {
        true => println!("The vault is locked."),
        false if lock::is_protected()? => println!("The vault was already locked."),
        false => println!("The vault has no master password, so it cannot be locked."),
    }
    Ok(())
}

/// What can be done with the master password.
const MASTER_PASSWORD_ACTIONS: [&str; 10] = [
    "set",
    "change",
    "remove",
    "status",
    "repair",
    "recovery-code",
    "recover",
    "remove-recovery-code",
    "biometric",
    "remove-biometric",
];

/// An older code opens what someone copied when it was good, and says so nowhere else.
fn say_what_the_old_code_still_opens() {
    eprintln!(
        "The vault is still encrypted with the same key. If someone may have had the code from before together with \
         a copy of your credential store, this is not enough: see \"If you forget it\" in the README."
    );
}

/// What the wireless network that `name` has the password of is called, if its tags say that it
/// is of one: the user name if there is one, which such a password does not have.
fn wireless_network(name: &str) -> AppResult<Option<String>> {
    let details = record_for(name)?.details;
    let is_wireless = details.tags.iter().any(|tag| tag.eq_ignore_ascii_case("wifi"));
    let called = if details.username.is_empty() { name.trim().to_string() } else { details.username };
    Ok(is_wireless.then_some(called))
}

/// `--master-password`: sets, changes or removes the master password, says whether the vault
/// has one, or finishes encrypting a vault where setting it was interrupted.
fn manage_master_password(action: &str, assume_yes: bool) -> AppResult<()> {
    match action {
        "status" => {
            if lock::is_protected()? {
                println!("The vault has a master password: everything in it is stored encrypted.");
                if let Some(seconds) = session::seconds_left()? {
                    println!("It is unlocked for {} more; `apppass lock` ends it.", describe_time(seconds));
                }
                if lock::has_biometrics()? {
                    println!("{} opens it too.", biometric::CALLED);
                }
                if lock::has_recovery_code()? {
                    println!("It has a recovery code, for the day that the master password is forgotten.");
                } else {
                    println!(
                        "If the master password is forgotten there is no way to open it: \
                         `apppass master-password recovery-code` prints a code for that day."
                    );
                }
            } else {
                println!(
                    "The vault has no master password: it is protected by the credential store of your system \
                     alone. `apppass --master-password set` gives it one."
                );
            }
        }
        "set" => {
            if lock::is_protected()? {
                return Err(AppError::InvalidInput(
                    "the vault already has a master password: use `--master-password change` to replace it".to_string(),
                ));
            }
            let new = zeroize::Zeroizing::new(read_new_password("New master password")?);
            lock::protect(&new)?;
            println!("The vault has a master password now, and everything in it is stored encrypted.");
            eprintln!(
                "Do not lose it: without it nothing in the vault can be read. `apppass master-password \
                 recovery-code` prints a code to write on paper that opens the vault if you forget it; without \
                 that code, an export (`apppass --export`) is the only copy that does not depend on it."
            );
        }
        "change" => {
            unlock_with_the_master_password()?;
            let new = zeroize::Zeroizing::new(read_new_password("New master password")?);
            lock::change_master_password(&new)?;
            println!("The master password was changed. The old one no longer opens the vault.");
            eprintln!(
                "The vault is still encrypted with the same key. If someone may have had the old master \
                 password together with a copy of your credential store, changing it is not enough: see \
                 \"Master Password\" in the README."
            );
        }
        "recovery-code" => {
            unlock_with_the_master_password()?;
            if !lock::is_protected()? {
                return Err(AppError::InvalidInput(
                    "the vault has no master password, so there is nothing to recover".to_string(),
                ));
            }
            let question = "Make another recovery code? The one that there is will not open the vault any more.";
            let had_one = lock::has_recovery_code()?;
            if had_one && !confirmed(question, assume_yes)? {
                println!("Nothing was changed.");
                return Ok(());
            }
            let code = crate::app::recovery::new_code();
            lock::set_recovery_code(&code)?;
            print_recovery_code(&code);
            if had_one {
                say_what_the_old_code_still_opens();
            }
        }
        "remove-recovery-code" => {
            unlock_with_the_master_password()?;
            let had_one = lock::has_recovery_code()?;
            lock::remove_recovery_code()?;
            if had_one {
                println!("The recovery code does not open the vault any more.");
                say_what_the_old_code_still_opens();
            } else {
                println!("The vault had no recovery code.");
            }
        }
        "biometric" => {
            unlock_with_the_master_password()?;
            eprintln!(
                "{} asks twice: to make a key for the vault and to use it. Its window may be behind this one.",
                biometric::CALLED
            );
            lock::set_biometrics()?;
            println!("{} opens the vault now. The master password still does.", biometric::CALLED);
            eprintln!(
                "Any program that runs as you can ask {} the same, and you would open the vault to it: refuse when \
                 you have not just run apppass.",
                biometric::CALLED
            );
        }
        "remove-biometric" => {
            unlock_with_the_master_password()?;
            let had_it = lock::has_biometrics()?;
            lock::remove_biometrics()?;
            if had_it {
                println!("{} does not open the vault any more.", biometric::CALLED);
            } else {
                println!("{} did not open the vault.", biometric::CALLED);
            }
        }
        "recover" => {
            if !lock::has_recovery_code()? {
                return Err(AppError::InvalidInput("the vault has no recovery code".to_string()));
            }
            lock::unlock_with_recovery_code(&read_recovery_code()?)?;
            let new = zeroize::Zeroizing::new(read_new_password("New master password")?);
            lock::change_master_password_after_recovery(&new)?;
            println!("The vault has another master password now. The recovery code is still good.");
            eprintln!(
                "If someone else may have seen the code, `apppass master-password recovery-code` makes another one."
            );
        }
        "remove" => {
            unlock_with_the_master_password()?;
            let question = "Remove the master password? Everything in the vault will be stored unencrypted, \
                            protected by the credential store of your system alone.";
            if !confirmed(question, assume_yes)? {
                println!("Nothing was changed.");
                return Ok(());
            }
            lock::unprotect()?;
            println!("The vault has no master password any more.");
        }
        "repair" => {
            unlock_with_the_master_password()?;
            let question = "Encrypt whatever in the vault is not encrypted? Do it only if setting the master \
                            password was interrupted: what is found unencrypted is taken as yours, and apppass \
                            cannot tell whether it is.";
            if !confirmed(question, assume_yes)? {
                println!("Nothing was changed.");
                return Ok(());
            }
            let repaired = lock::finish_protecting()?;
            match repaired.encrypted {
                0 => println!("Everything in the vault was already encrypted."),
                1 => println!("1 value that was not encrypted is encrypted now."),
                n => println!("{n} values that were not encrypted are encrypted now."),
            }
            if repaired.list_started_again {
                eprintln!(
                    "The vault had no list, and an empty one was started. What it held is still in the \
                     credential store, encrypted, and nothing lists it: `apppass --adopt NAME` lists an entry \
                     again. Do that before you ever remove the master password, which throws away the key \
                     of whatever is not listed."
                );
            }
        }
        other => {
            return Err(AppError::InvalidInput(format!(
                "'{}' is not something to do with the master password: use {}",
                printable(other),
                MASTER_PASSWORD_ACTIONS.join(", ")
            )))
        }
    }
    Ok(())
}

/// Deletes `name` after the user has confirmed it: into the trash, or for good when
/// `permanent`. A name that is not there is reported before anything is asked.
fn delete(name: &str, permanent: bool, assume_yes: bool) -> AppResult<()> {
    let temporary = record_for(name)?.kind == crate::app::index::Kind::Temporary;
    let question = if permanent || temporary || trash_days() == 0 {
        format!("Delete '{}' permanently? It cannot be recovered.", printable(name))
    } else {
        format!(
            "Delete '{}'? It goes to the trash, from where it can be restored for {} days.",
            printable(name),
            trash_days()
        )
    };
    if !confirmed(&question, assume_yes)? {
        println!("Nothing was deleted.");
        return Ok(());
    }

    if permanent {
        delete_from_keyring(name)?;
        println!("'{}' was deleted permanently.", printable(name));
        return Ok(());
    }
    match move_to_trash(name)? {
        Disposal::Trashed => println!(
            "'{}' was moved to the trash, where it stays for {} days. `apppass --restore NAME` brings it back.",
            printable(name),
            trash_days()
        ),
        Disposal::Destroyed => println!("'{}' was deleted permanently.", printable(name)),
    }
    Ok(())
}

/// Destroys everything in the trash after the user has confirmed it.
fn destroy_the_trash(assume_yes: bool) -> AppResult<()> {
    let entries = trash()?.len();
    if entries == 0 {
        println!("The trash is empty.");
        return Ok(());
    }
    let question = format!(
        "Destroy the {entries} {} in the trash? This cannot be undone.",
        if entries == 1 { "entry" } else { "entries" }
    );
    if !confirmed(&question, assume_yes)? {
        println!("Nothing was deleted.");
        return Ok(());
    }
    let destroyed = empty_trash()?;
    println!("{destroyed} {} destroyed.", if destroyed == 1 { "entry was" } else { "entries were" });
    Ok(())
}

/// `--password VALUE` used to carry the new password. It is refused: by the time apppass
/// sees it, the value is already in the shell history and was visible in the process list.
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
fn refuse_lock_argument(arguments: &clap::ArgMatches) -> AppResult<()> {
    if arguments.get_one::<String>("lock").is_none() {
        return Ok(());
    }
    Err(AppError::InvalidInput(
        "--lock was removed because it never locked anything: a command ends as soon as it has answered. \
         Auto-lock belongs to the interactive interface (`apppass --ui`), which closes itself after a \
         time without input; set that time from its \"Auto-Lock\" menu entry. `apppass lock` ends what \
         `apppass unlock` started"
            .to_string(),
    ))
}

/// `-i` / `--interactive` opened a numbered menu that did the same as the terminal interface
/// with fewer safeguards. It was retired; the option is refused so that a script or a habit
/// that still uses it gets an answer instead of an unknown-argument error.
fn refuse_interactive_argument(arguments: &clap::ArgMatches) -> AppResult<()> {
    if !*arguments.get_one::<bool>("interactive").unwrap_or(&false) {
        return Ok(());
    }
    Err(AppError::InvalidInput(
        "the console menu (-i, --interactive) was removed: it duplicated the terminal interface. \
         Run `apppass --ui` for the interactive interface, or `apppass --help` for the commands"
            .to_string(),
    ))
}

/// Commands that generate a password, which is what `--symbols` and `--no-ambiguous` shape.
const GENERATING: [&str; 4] = ["app", "update", "otp", "generate"];

/// What the passwords generated by this command are made of. Saying it without a command
/// that generates one is an error.
fn recipe_requested(arguments: &clap::ArgMatches) -> AppResult<Recipe> {
    let given = |id: &&str| arguments.value_source(id) == Some(clap::parser::ValueSource::CommandLine);
    let said = ["symbols", "no-symbols", "no-ambiguous", "ambiguous"].iter().any(given);
    if said && !GENERATING.iter().any(given) {
        return Err(AppError::InvalidInput(
            "--symbols, --no-symbols, --no-ambiguous and --ambiguous say what a generated password is made of: \
             use them with --app, --update, --temporary or --generate"
                .to_string(),
        ));
    }
    // A command that generates nothing needs no recipe, and must not read the settings
    // from the credential store to make one.
    if !GENERATING.iter().any(given) {
        return Ok(Recipe::default());
    }
    let flag = |id: &str| *arguments.get_one::<bool>(id).unwrap_or(&false);

    // What the command says wins; what it does not say comes from the settings.
    let symbols = match arguments.get_one::<String>("symbols") {
        Some(set) => Some(set.clone()),
        None if flag("no-symbols") => None,
        None => configured_symbols(),
    };
    let no_ambiguous = flag("no-ambiguous") || (!flag("ambiguous") && configured_no_ambiguous());
    Recipe::new(symbols.as_deref(), no_ambiguous)
}

/// `--config`: shows the settings, shows one, changes one or puts its default back.
fn configure(request: &str, as_json: bool) -> AppResult<()> {
    match request.split_once('=') {
        Some((name, "")) => {
            let setting = Setting::named(name.trim())?;
            setting.reset()?;
            if !as_json {
                println!("{} is back to its default, {}.", setting.name(), setting.value());
            }
        }
        Some((name, value)) => {
            let setting = Setting::named(name.trim())?;
            let before = crate::app::settings::backup_passphrase();
            let stored = setting.set(value)?;
            if !as_json {
                println!("{} is now {}.", setting.name(), printable(&stored));
            }
            if let Some(entry) = before.filter(|entry| setting == Setting::BackupPassphrase && *entry != stored) {
                eprintln!("Note: the copies that there are already open with the password of '{}'.", printable(&entry));
            }
        }
        None if request.trim().is_empty() => {
            if !as_json {
                print_settings();
            }
        }
        // One setting, for a program: just its value.
        None => {
            let setting = Setting::named(request.trim())?;
            if !as_json {
                println!("{}", printable(&setting.value()));
            }
        }
    }
    if as_json {
        json::print(&json::settings())?;
    }
    Ok(())
}

/// Every setting with its value and, for a person, what it is and how to change it.
fn print_settings() {
    for setting in Setting::ALL {
        let line = format!("{} = {}", setting.name(), printable(&setting.value()));
        if at_a_terminal() {
            println!("{line:<26}  {}", setting.describe());
        } else {
            println!("{line}");
        }
    }
    if at_a_terminal() {
        println!("Change one with `apppass --config NAME=VALUE`; `apppass --config NAME=` puts its default back.");
    }
}

/// Commands that have a JSON form.
const JSON_FORMS: [&str; 6] = ["list", "info", "history", "trash", "doctor", "config"];

/// Whether `--json` was given. It is an error without a command that has a JSON form: a
/// program that asked for JSON must not be handed something else.
fn json_requested(arguments: &clap::ArgMatches) -> AppResult<bool> {
    if !*arguments.get_one::<bool>("json").unwrap_or(&false) {
        return Ok(false);
    }
    let given = |id: &&str| arguments.value_source(id) == Some(clap::parser::ValueSource::CommandLine);
    if !JSON_FORMS.iter().any(given) {
        return Err(AppError::InvalidInput(
            "--json goes with a command that reports something: --list, --info, --history, --trash, --doctor \
             or --config"
                .to_string(),
        ));
    }
    Ok(true)
}

/// Prints the applications in the vault that `text` finds (all of them when it is empty).
/// Their passwords are included only when asked for.
fn print_applications(show: bool, text: &str, only_due: bool, as_json: bool) -> AppResult<()> {
    let mut applications = list_applications()?;
    applications.retain(|(record, _)| crate::app::search::matches(record, text));
    if only_due {
        applications.retain(|(record, _)| due(record, now()).is_some_and(Due::is_now));
    }

    if as_json {
        let entries: Vec<json::Entry> = applications
            .iter()
            .map(|(record, password)| json::Entry::listed(record, password.as_deref(), show))
            .collect();
        return json::print(&entries);
    }
    if applications.is_empty() {
        let nothing = if only_due {
            "It is not time to change any password.".to_string()
        } else if text.trim().is_empty() {
            "No applications stored.".to_string()
        } else {
            format!("No application has '{}' in what is recorded about it.", printable(text))
        };
        // A program reading the list must get an empty list, not a sentence.
        if at_a_terminal() {
            println!("{nothing}");
        } else if !only_due {
            // Nothing to change is the usual answer, and a scheduled task takes whatever is
            // said for something to tell.
            eprintln!("{nothing}");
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
            println!(
                "  {}  ({}{}){}",
                printable(&record.name),
                describe_kind(&record),
                missing,
                describe_details_briefly(&record)
            );
        } else {
            println!("{}", printable(&record.name));
        }
    }
    Ok(())
}

/// Checks the index against the credential store and reports every disagreement. Nothing is
/// modified unless `repair_requested`, and even then only entries whose password is confirmed
/// to be absent are removed from the index.
fn run_doctor(repair_requested: bool, as_json: bool) -> AppResult<()> {
    if repair_requested {
        for name in repair()? {
            let removed = format!("Removed '{}' from the list: no password was stored for it.", printable(&name));
            // Standard output is the report alone when a program reads it.
            if as_json {
                eprintln!("{removed}");
            } else {
                println!("{removed}");
            }
        }
    }

    let report = diagnose()?;
    if as_json {
        json::print(&json::report(&report))?;
        let needs_attention = report.iter().filter(|(_, health)| !matches!(health, Health::Ok)).count();
        return match needs_attention {
            0 => Ok(()),
            entries => Err(AppError::Inconsistent(format!("the vault needs attention: {entries} of its entries"))),
        };
    }
    if report.is_empty() {
        println!("No applications stored.");
        return Ok(());
    }

    let (mut missing, mut unreadable, mut weak, mut recoverable, mut incomplete) = (0, 0, 0, 0, 0);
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
            Health::Recoverable(previous) => {
                missing += 1;
                recoverable += 1;
                println!(
                    "  missing     {}  (no password is stored, but {} previous {} kept: \
                     `apppass --rollback NAME` brings the most recent back)",
                    printable(name),
                    previous,
                    if *previous == 1 { "password is" } else { "passwords are" }
                );
            }
            Health::KeepsSecrets(secrets) => {
                missing += 1;
                recoverable += 1;
                println!(
                    "  missing     {}  (no password is stored, but it still has {} {})",
                    printable(name),
                    secrets,
                    if *secrets == 1 { "secret" } else { "secrets" }
                );
            }
            Health::LostSecrets(names) => {
                incomplete += 1;
                println!(
                    "  incomplete  {}  (listed, but not stored: {}; `apppass edit NAME --remove-secret SECRET` \
                     removes one from the list)",
                    printable(name),
                    names.iter().map(|name| printable(name)).collect::<Vec<_>>().join(", ")
                );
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
        report.len() - weak - missing - unreadable - incomplete,
        weak,
        missing,
        unreadable
    );
    if weak > 0 {
        println!("Replace each weak password with `apppass --update <name>` and change it on the site.");
    }
    if missing > recoverable {
        println!("Run `apppass --doctor --repair` to remove from the list the ones that nothing can bring back.");
    }
    if recoverable > 0 {
        println!(
            "An entry with previous passwords or other secrets is never removed by --repair: roll it back, or \
             delete it."
        );
    }
    if weak + missing + unreadable + incomplete > 0 {
        let incomplete = if incomplete > 0 { format!(", {incomplete} incomplete") } else { String::new() };
        return Err(AppError::Inconsistent(format!(
            "the vault needs attention: {weak} weak, {missing} missing, {unreadable} unreadable{incomplete}"
        )));
    }
    Ok(())
}

/// Runs the actions requested on the command line, stopping at the first one that fails.
/// Results go to standard output; the caller reports the error on standard error.
fn execute(apppass: &clap::ArgMatches) -> AppResult<()> {
    let given = |id: &str| apppass.value_source(id) == Some(clap::parser::ValueSource::CommandLine);

    refuse_password_argument(apppass)?;
    refuse_lock_argument(apppass)?;
    refuse_interactive_argument(apppass)?;
    let length = apppass.get_one::<String>("length").map(|l| parse_length(l)).transpose()?;
    let delivery = Delivery::from(apppass)?;
    // Checked before anything is created, so that a detail that is not valid creates nothing.
    let details = details_requested(apppass)?;
    let previous = previous_requested(apppass)?;
    let as_json = json_requested(apppass)?;

    let assume_yes = *apppass.get_one::<bool>("yes").unwrap_or(&false);
    if let Some(action) = apppass.get_one::<String>("master-password") {
        manage_master_password(action, assume_yes)?;
    }

    // Everything the command says has been checked. Now, and only for a command that works
    // with the vault, the vault is unlocked if it has a master password. The settings are
    // part of what it protects: a command that shows them, or that reads them to generate a
    // password, needs it open too.
    let works_with_the_vault = VAULT_ACTIONS.iter().any(|id| given(id));
    if works_with_the_vault || given("config") || given("generate") {
        unlock_vault()?;
    }
    if works_with_the_vault {
        prepare_vault();
    }
    let recipe = recipe_requested(apppass)?;

    if let Some(request) = apppass.get_one::<String>("config") {
        configure(request, as_json)?;
    }

    if *apppass.get_one::<bool>("generate").unwrap_or(&false) {
        let (password, bits) = generate(length, &recipe)?;
        delivery.generated(&password, bits)?;
    }

    if let Some(name) = apppass.get_one::<String>("app") {
        let (password, bits) = create_generated(name, length, &recipe)?;
        record_details(name, &details)?;
        delivery.produced(
            &password,
            &format!(
                "Password saved securely for '{}' ({} characters, {}).",
                printable(name),
                password.chars().count(),
                strength(bits)
            ),
        );
    }

    if let Some(name) = apppass.get_one::<String>("app-custom") {
        // Said before anything is typed, and checked again when the password is stored.
        if record_for(name).is_ok() {
            return Err(AppError::AlreadyExists(name.clone()));
        }
        let password = zeroize::Zeroizing::new(read_new_password(&format!("Password for '{}'", printable(name)))?);
        create_password_with_details(name, &password, Kind::Custom, details.clone().into_details())?;
        println!("Password saved securely for '{}'.", printable(name));
    }

    if let Some(name) = apppass.get_one::<String>("edit") {
        if !details.is_empty() {
            change_details(name, details.clone())?;
            println!("What is recorded about '{}' was updated.", printable(name));
        }
        if let Some(field) = apppass.get_one::<String>("secret") {
            let field = fields::valid_name(field)?;
            // Said before anything is typed.
            record_for(name)?;
            let value = read_secret(&format!("Secret '{}' of '{}'", printable(&field), printable(name)))?;
            fields::set(name, &field, &value)?;
            println!("The secret '{}' of '{}' was saved.", printable(&field), printable(name));
        }
        if given("totp") {
            // Said before anything is typed.
            record_for(name)?;
            let picture = apppass.get_one::<String>("image");
            let seed = match picture {
                Some(path) => crate::app::qr::link_in_picture(path)?,
                None => read_secret(&format!("Seed of the one-time codes of '{}'", printable(name)))?,
            };
            totp::set(name, &seed)?;
            println!(
                "The one-time codes of '{}' were set up. To finish, the site asks for one: `apppass code NAME`.",
                printable(name)
            );
            if picture.is_some() {
                eprintln!("Delete the picture now: whoever has it can make the same codes.");
            }
        }
        if given("remove-totp") {
            totp::remove(name)?;
            println!("The seed of the one-time codes of '{}' was destroyed.", printable(name));
        }
        if let Some(field) = apppass.get_one::<String>("remove-secret") {
            fields::remove(name, field)?;
            println!("The secret '{}' of '{}' was destroyed.", printable(field), printable(name));
        }
    }

    if let Some(name) = apppass.get_one::<String>("info") {
        let record = record_for(name)?;
        if as_json {
            json::print(&json::Entry::of(&record))?;
        } else {
            println!("{}", describe_record(&record));
        }
    }

    if let Some(text) = apppass.get_one::<String>("list") {
        print_applications(delivery.show, text, given("due"), as_json)?;
    }

    if let Some(name) = apppass.get_one::<String>("adopt") {
        adopt(name)?;
        println!("'{}' is now listed.", printable(name));
    }

    if *apppass.get_one::<bool>("doctor").unwrap_or(&false) {
        run_doctor(*apppass.get_one::<bool>("repair").unwrap_or(&false), as_json)?;
    }

    if let Some(name) = apppass.get_one::<String>("get") {
        if let Some(field) = apppass.get_one::<String>("field") {
            let value = zeroize::Zeroizing::new(fields::get(name, field)?);
            delivery.asked_for(&format!("'{field}'"), name, &value)?;
        } else {
            let password = match previous {
                Some(number) => previous_password(name, number)?,
                None => get_password_for_specify_app(name)?,
            };
            match delivery.shows_a_qr().then(|| wireless_network(name)).transpose()?.flatten() {
                Some(network) => {
                    let what = format!("Password of the network '{}'", printable(&network));
                    delivery.asked_for(&what, name, &crate::app::qr::wifi(&network, &password))?;
                }
                None => delivery.requested(name, &password)?,
            }
            // Said where it can be acted on, and never to a program that reads the password.
            if previous.is_none() && at_a_terminal() {
                if let Some(due) = due(&record_for(name)?, now()).filter(|due| due.is_now()) {
                    eprintln!("Note: this password is {}.", due.describe());
                }
            }
        }
    }

    if let Some(name) = apppass.get_one::<String>("code") {
        delivery.code(name, &totp::code_of(name)?)?;
    }

    if let Some(name) = apppass.get_one::<String>("history") {
        let versions = history_of(name)?;
        if as_json {
            json::print(&json::history(&versions))?;
        } else {
            println!("{}", describe_history(name, &versions));
        }
    }

    if let Some(name) = apppass.get_one::<String>("rollback") {
        roll_back(name, previous.unwrap_or(1))?;
        println!(
            "'{}' has a previous password again. The one it replaced is kept: \
             `apppass --rollback NAME` with the same name undoes this.",
            printable(name)
        );
    }

    if let Some(name) = apppass.get_one::<String>("delete") {
        delete(name, *apppass.get_one::<bool>("permanent").unwrap_or(&false), assume_yes)?;
    }

    if let Some(name) = apppass.get_one::<String>("restore") {
        restore(name)?;
        println!("'{}' was restored from the trash.", printable(name));
    }

    if *apppass.get_one::<bool>("trash").unwrap_or(&false) {
        let deleted = trash()?;
        if as_json {
            json::print(&json::trash(&deleted))?;
        } else {
            println!("{}", describe_trash(&deleted));
        }
    }

    if *apppass.get_one::<bool>("empty-trash").unwrap_or(&false) {
        destroy_the_trash(assume_yes)?;
    }

    // Update command - regenerates a new secure password
    if let Some(name) = apppass.get_one::<String>("update") {
        let (new_password, bits) = regenerate(name, length, &recipe)?;
        record_details(name, &details)?;
        delivery.produced(
            &new_password,
            &format!(
                "Password updated successfully for '{}' ({} characters, {}).",
                printable(name),
                new_password.chars().count(),
                strength(bits)
            ),
        );
    }

    // Update custom command - the new password is typed at a hidden prompt or piped in
    if let Some(name) = apppass.get_one::<String>("update-custom") {
        let new_password = read_new_password(&format!("New password for '{}'", printable(name)))?;
        update_password(name, &new_password)?;
        record_details(name, &details)?;
        println!("Password updated successfully for '{}'.", printable(name));
    }

    if let Some(path) = apppass.get_one::<String>("export") {
        let passphrase = match *apppass.get_one::<bool>("encrypt").unwrap_or(&false) {
            true => Some(zeroize::Zeroizing::new(read_new_password("Passphrase to encrypt the file with")?)),
            false => None,
        };
        let force = *apppass.get_one::<bool>("force").unwrap_or(&false);
        let summary = export_passwords(path, force, passphrase.as_ref().map(|passphrase| passphrase.as_str()))?;
        println!("{}", describe_export(path, &summary));
        if summary.exported > 0 {
            eprintln!("{}", export_warning(&summary));
        }
    }

    if let Some(path) = apppass.get_one::<String>("import") {
        let on_conflict = match apppass.get_one::<String>("on-conflict") {
            Some(policy) => OnConflict::parse(policy)?,
            None => OnConflict::Fail,
        };
        // An encrypted file is read with its passphrase, which is asked for only then, or
        // when the command demands an encrypted file: a plain one is refused in that case.
        let demanded = *apppass.get_one::<bool>("encrypted").unwrap_or(&false);
        let passphrase = match demanded || is_encrypted(path)? {
            true => Some(zeroize::Zeroizing::new(read_passphrase("Passphrase of the file")?)),
            false => None,
        };
        let not_encrypted = |encrypted: bool| {
            if !encrypted {
                println!(
                    "  The file was not encrypted, so anyone could have written it. `--encrypted` refuses \
                     such a file."
                );
            }
        };
        let passphrase = passphrase.as_ref().map(|passphrase| passphrase.as_str());
        let recognised = |columns: &Option<String>| {
            if let Some(columns) = columns {
                println!("  Written by another program; the columns used are: {columns}.");
            }
        };
        if *apppass.get_one::<bool>("dry-run").unwrap_or(&false) {
            let plan = plan_import(path, passphrase)?;
            let (new, conflicting) = (plan.new_names(), plan.conflicting_names());
            let printed = |names: Vec<&str>| names.iter().map(|name| printable(name)).collect::<Vec<_>>().join(", ");
            println!("'{}' is valid. Nothing was changed.", printable(path));
            recognised(&plan.recognised);
            not_encrypted(plan.encrypted);
            println!("  {} new: {}", new.len(), printed(new));
            println!("  {} already in the vault: {}", conflicting.len(), printed(conflicting));
            if plan.seeds_left_out > 0 {
                println!("  {} with a seed of one-time codes that is not understood", plan.seeds_left_out);
            }
            if plan.without_password > 0 {
                println!("  {} without a password, which would be left out", plan.without_password);
            }
        } else {
            let summary = import_passwords(path, on_conflict, passphrase)?;
            println!("Passwords imported from '{}': {}.", printable(path), describe_import(&summary));
            recognised(&summary.recognised);
            not_encrypted(summary.encrypted);
            if summary.seeds_left_out > 0 {
                eprintln!(
                    "Warning: {} of the entries had a seed of one-time codes that is not understood, and were \
                     imported without it. Do not delete the file before you have seen to them.",
                    summary.seeds_left_out
                );
            }
        }
    }

    if let Some(name) = apppass.get_one::<String>("otp") {
        let ttl = match apppass.get_one::<String>("ttl") {
            Some(ttl) => parse_ttl(ttl)?,
            None => DEFAULT_TTL_SECONDS,
        };

        let otp = generate_temporary(name, ttl, length.unwrap_or_else(configured_length), &recipe)?;
        record_details(name, &details)?;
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
        record_details(name, &details)?;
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
