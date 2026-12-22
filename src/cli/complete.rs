//! Completion: what the shell offers when Tab is pressed.
//!
//! `apppass completions SHELL` prints a short script for the shell. The script knows nothing
//! about apppass: each time Tab is pressed it runs `apppass __complete` with the words typed
//! so far and offers what that prints. The commands and options come from the definition of
//! the command line, so they cannot be out of date, and the names from the vault.
//!
//! Completing never asks for anything and never changes anything. A vault that is locked has
//! no names to offer.
//!
//! What is offered ends up on a command line that is about to be run, and a name can hold
//! anything a file someone else wrote gave it: `$(…)`, for instance. Each script quotes what
//! it inserts the way its shell does, so that a name is only ever a name.

use crate::app::{names, vaults};
use clap::{Arg, Command};

/// The word that asks for completions. The scripts are the only ones to use it.
pub const WORD: &str = "__complete";

/// The shells there is a script for.
pub const SHELLS: [&str; 4] = ["bash", "zsh", "fish", "powershell"];

/// Printed instead of candidates where a file is expected: the shell completes those itself.
const FILES: &str = ":files";

/// The script for `shell`, which is one of [`SHELLS`].
pub fn script(shell: &str) -> &'static str {
    match shell {
        "bash" => include_str!("completions/apppass.bash"),
        "zsh" => include_str!("completions/apppass.zsh"),
        "fish" => include_str!("completions/apppass.fish"),
        _ => include_str!("completions/apppass.ps1"),
    }
}

/// Where names come from. The tests put their own here.
pub trait Names {
    /// The applications in the vault.
    fn applications(&self) -> Vec<String>;
    /// The applications in the trash.
    fn trashed(&self) -> Vec<String>;
    /// The settings.
    fn settings(&self) -> Vec<String>;
    /// The vaults.
    fn vaults(&self) -> Vec<String>;
}

/// The vault, read without unlocking it and without changing it.
struct Vault;

impl Names for Vault {
    fn applications(&self) -> Vec<String> {
        crate::app::index::peek()
            .map_or_else(Vec::new, |index| index.records().iter().map(|r| r.name.clone()).collect())
    }

    fn trashed(&self) -> Vec<String> {
        crate::app::index::peek()
            .map_or_else(Vec::new, |index| index.trash().iter().map(|t| t.record.name.clone()).collect())
    }

    fn settings(&self) -> Vec<String> {
        crate::app::settings::Setting::ALL.iter().map(|setting| setting.name().to_string()).collect()
    }

    fn vaults(&self) -> Vec<String> {
        let mut names = vaults::names().unwrap_or_default();
        names.push(vaults::DEFAULT.to_string());
        names
    }
}

/// The vault that a line being typed is about, if it says so.
fn vault_in(before: &[String]) -> Option<&str> {
    let after = before.iter().skip_while(|word| *word != "--vault").nth(1).map(String::as_str);
    after.or_else(|| before.iter().find_map(|word| word.strip_prefix("--vault=")))
}

/// Answers a script: prints one candidate per line.
///
/// The first of `words` is the one being completed, after a colon, so that it is never an
/// empty argument, which some shells drop. The rest are the ones before it.
pub fn answer(words: &[String]) -> i32 {
    let (current, before) = match words.split_first() {
        Some((current, before)) => (current.strip_prefix(':').unwrap_or(current), before),
        None => ("", words),
    };
    if vaults::select_asked(vault_in(before)).is_err() {
        return 0; // a vault that does not exist has nothing to offer
    }
    // A vault that `apppass unlock` left open has names to offer.
    if crate::app::lock::is_locked().unwrap_or(false) {
        let _ = crate::app::session::attach();
    }
    for candidate in candidates(&super::commands::command(), before, current, &Vault) {
        println!("{candidate}");
    }
    0
}

/// What can come where `current` is being typed, after the words `before`.
fn candidates(root: &Command, before: &[String], current: &str, names: &dyn Names) -> Vec<String> {
    let mut command = root;
    let mut expecting: Option<&Arg> = None; // an option whose value comes next
    let mut subjects = 0; // arguments given that are not options
    let mut only_arguments = false; // after `--`
    for word in before {
        if expecting.take().is_some() {
            continue;
        }
        if !only_arguments && word == "--" {
            only_arguments = true;
        } else if !only_arguments && word.starts_with('-') && word.len() > 1 {
            expecting = option_named(command, word).filter(|arg| takes_a_value(arg) && !word.contains('='));
        } else if let Some(next) = command.find_subcommand(word).filter(|_| subjects == 0 && !only_arguments) {
            command = next;
        } else {
            subjects += 1;
        }
    }

    // `--option=val`: only the value is completed, and it is offered with what precedes it.
    if let (None, false, Some((name, _))) = (expecting, only_arguments, current.split_once('=')) {
        if let Some(arg) = option_named(command, name).filter(|_| name.starts_with("--")) {
            let offered =
                values_of(command.get_name(), arg, names).into_iter().map(|value| format!("{name}={value}")).collect();
            return starting_with(offered, current);
        }
    }
    if let Some(arg) = expecting {
        // The value of `--list` or `--symbols` can be left out: something else may come.
        return starting_with(values_of(command.get_name(), arg, names), current);
    }
    if current.starts_with('-') && !only_arguments {
        let options = command
            .get_arguments()
            .filter(|arg| !arg.is_hide_set())
            .filter_map(|arg| arg.get_long().map(|long| format!("--{long}")))
            .chain(["--help".to_string()]);
        return starting_with(options.collect(), current);
    }

    let subcommands = command.get_subcommands().filter(|sub| !sub.is_hide_set() && subjects == 0 && !only_arguments);
    let mut offered: Vec<String> = subcommands.map(|sub| sub.get_name().to_string()).collect();
    let takes_more = |arg: &&Arg| arg.get_num_args().is_some_and(|count| count.max_values() > 1);
    if let Some(arg) = command.get_positionals().nth(subjects).or(command.get_positionals().last().filter(takes_more)) {
        offered.extend(values_of(command.get_name(), arg, names));
    }
    starting_with(offered, current)
}

/// The option that `word` names, in its long or its short form.
fn option_named<'a>(command: &'a Command, word: &str) -> Option<&'a Arg> {
    let name = word.split_once('=').map_or(word, |(name, _)| name);
    command.get_arguments().find(|arg| match name.strip_prefix("--") {
        Some(long) => arg.get_long() == Some(long) || arg.get_all_aliases().is_some_and(|all| all.contains(&long)),
        None => arg.get_short().is_some_and(|short| name.strip_prefix('-') == Some(short.to_string().as_str())),
    })
}

fn takes_a_value(arg: &Arg) -> bool {
    arg.get_action().takes_values() && arg.get_num_args().is_none_or(|count| count.min_values() > 0)
}

/// What `arg` can be given, as far as it is known: a list of its own, a name, a file.
fn values_of(within: &str, arg: &Arg, names: &dyn Names) -> Vec<String> {
    let listed: Vec<String> = arg.get_possible_values().iter().map(|value| value.get_name().to_string()).collect();
    if !listed.is_empty() {
        return listed;
    }
    match arg.get_id().as_str() {
        "get" | "code" | "info" | "edit" | "update" | "update-custom" | "delete" | "history" | "rollback" => {
            names.applications()
        }
        "restore" => names.trashed(),
        "passphrase-from" | "old" | "names" | "entry" | "key" => names.applications(),
        "vault" | "to" => names.vaults(),
        "name" if within == "login" => names.applications(),
        "name" if within == "delete" => names.vaults().into_iter().filter(|name| name != vaults::DEFAULT).collect(),
        "config" => names.settings(),
        "on-conflict" => ["fail", "skip", "overwrite"].map(String::from).to_vec(),
        "master-password" => super::MASTER_PASSWORD_ACTIONS.map(String::from).to_vec(),
        "export" | "import" | "dir" | "env-file" | "program" | "file" | "image" => vec![FILES.to_string()],
        _ => Vec::new(),
    }
}

/// The ones that go on from what was typed. A name that is not one apppass would accept is
/// left out: a line break in it would make two candidates of it.
fn starting_with(offered: Vec<String>, current: &str) -> Vec<String> {
    let typed = unquoted(current);
    let mut kept: Vec<String> = offered
        .into_iter()
        .filter(|candidate| candidate == FILES || (candidate.starts_with(&typed) && names::validate(candidate).is_ok()))
        .collect();
    kept.sort();
    kept.dedup();
    kept
}

/// `word` as the shell would understand it: bash hands over what was typed with its
/// backslashes and quotes.
fn unquoted(word: &str) -> String {
    let mut plain = String::new();
    let mut characters = word.chars();
    while let Some(character) = characters.next() {
        match character {
            '\\' => plain.extend(characters.next()),
            '\'' | '"' => {}
            other => plain.push(other),
        }
    }
    plain
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed;

    impl Names for Fixed {
        fn applications(&self) -> Vec<String> {
            ["gmail", "github", "my bank", "$(touch pwned)", "bad\nname"].map(String::from).to_vec()
        }
        fn trashed(&self) -> Vec<String> {
            vec!["old".to_string()]
        }
        fn vaults(&self) -> Vec<String> {
            ["work", "default"].map(String::from).to_vec()
        }
        fn settings(&self) -> Vec<String> {
            ["length", "symbols"].map(String::from).to_vec()
        }
    }

    /// What is offered for a line, whose last word is the one being completed.
    fn offered(line: &[&str]) -> Vec<String> {
        let (current, before) = line.split_last().unwrap();
        let before: Vec<String> = before.iter().map(|word| word.to_string()).collect();
        candidates(&crate::cli::commands::command(), &before, current, &Fixed)
    }

    #[test]
    fn names_are_offered_where_a_name_goes() {
        assert_eq!(offered(&["get", "g"]), ["github", "gmail"]);
        assert_eq!(offered(&["get", "gm"]), ["gmail"]);
        assert_eq!(offered(&["rm", "--yes", "gm"]), ["gmail"], "by another name of the command, after an option");
        assert_eq!(offered(&["--get", "gm"]), ["gmail"], "and with the option that does the same");
        assert_eq!(offered(&["--get=gm"]), ["--get=gmail"]);
        assert_eq!(offered(&["restore", ""]), ["old"]);
        assert_eq!(offered(&["config", "l"]), ["length"]);
        assert_eq!(offered(&["get", "--", "gm"]), ["gmail"]);
        assert_eq!(offered(&["--vault", ""]), ["default", "work"]);
        assert_eq!(offered(&["--vault", "work", "get", "gm"]), ["gmail"]);
        assert_eq!(offered(&["vault", "delete", ""]), ["work"]);
        assert_eq!(offered(&["vault", "c"]), ["create"]);
        assert_eq!(offered(&["move", "gmail", "gm"]), ["gmail"], "it takes several");
        assert_eq!(offered(&["move", "gmail", "--to", "w"]), ["work"]);
        assert_eq!(offered(&["backup", "--to", "w"]), [FILES], "here it is a folder");
        assert_eq!(offered(&["backup", "--passphrase-from", "gm"]), ["gmail"]);
        assert_eq!(offered(&["rename", "gm"]), ["gmail"]);
        assert_eq!(offered(&["ssh-key", "public", "gm"]), ["gmail"]);
        assert_eq!(offered(&["ssh-agent", "--key", "gm"]), ["gmail"]);
        assert_eq!(offered(&["ssh-agent", "--key", "gmail", "--", ""]), [FILES]);
        assert_eq!(offered(&["login", "gm"]), ["gmail"]);
        assert!(offered(&["rename", "gmail", "g"]).is_empty(), "the new name is new");
    }

    #[test]
    fn a_name_is_offered_once_and_not_for_what_takes_none() {
        assert!(offered(&["get", "gmail", ""]).is_empty(), "get takes one name");
        assert!(offered(&["add", "g"]).is_empty(), "a new application has a new name");
        assert!(offered(&["doctor", ""]).is_empty());
    }

    #[test]
    fn commands_options_and_their_values_are_offered() {
        assert_eq!(offered(&["res"]), ["restore"]);
        assert!(offered(&[""]).contains(&"get".to_string()));
        assert_eq!(offered(&["get", "--sh"]), ["--show"]);
        assert_eq!(offered(&["master-password", "s"]), ["set", "status"]);
        assert_eq!(offered(&["master-password", "rec"]), ["recover", "recovery-code"]);
        assert_eq!(offered(&["completions", "p"]), ["powershell"]);
        assert_eq!(offered(&["import", "file", "--on-conflict", "s"]), ["skip"]);
        assert!(offered(&["--inter"]).is_empty(), "a retired option is not offered");
    }

    #[test]
    fn a_file_is_left_to_the_shell() {
        assert_eq!(offered(&["export", "ba"]), [FILES]);
        assert_eq!(offered(&["--import", ""]), [FILES]);
    }

    #[test]
    fn what_was_typed_with_quotes_is_understood_and_a_name_with_a_line_break_is_left_out() {
        assert_eq!(offered(&["get", "my\\ b"]), ["my bank"]);
        assert_eq!(offered(&["get", "'my b"]), ["my bank"]);
        assert!(offered(&["get", "bad"]).is_empty());
    }
}
