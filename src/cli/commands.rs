//! The subcommands: `apppass get gmail` for `apppass --get gmail`.
//!
//! Most of them are another way to write an option that apppass already had, and they are
//! nothing more than that: a subcommand is turned into the option it stands for, and that is
//! parsed and run as if it had been typed. The arguments are the same definitions, so the two
//! ways cannot come to differ, and a script written with options keeps working.
//!
//! What a subcommand adds is that it does one thing. The options can be combined in ways that
//! mean nothing (`--get a --delete b`); a subcommand only takes the ones that belong to it.

use super::args;
use clap::parser::ValueSource;
use clap::{Arg, ArgAction, ArgMatches, Command};

/// What a subcommand is about: its first argument.
#[derive(Clone, Copy)]
enum Subject {
    /// It takes none.
    None,
    /// It must be given: the name shown for it, and its help.
    Required(&'static str, &'static str),
    /// It can be left out.
    Optional(&'static str, &'static str),
    /// One of the applications in the vault. If it is left out, it is chosen from a list.
    Application,
}

const AN_APPLICATION: Subject = Subject::Required("NAME", "The name of the application");

/// A subcommand that stands for an option.
struct Alias {
    name: &'static str,
    aliases: &'static [&'static str],
    about: &'static str,
    /// The option it stands for. Its value is the subject.
    option: &'static str,
    subject: Subject,
    /// The other options it takes.
    takes: &'static [&'static str],
    /// Flags that make it stand for another option.
    variants: &'static [Variant],
}

/// A flag of a subcommand that makes it stand for another option: `add NAME --temporary` is
/// `--temporary NAME`.
struct Variant {
    flag: &'static str,
    about: &'static str,
    option: &'static str,
    /// Options of the subcommand that mean nothing with this flag.
    excludes: &'static [&'static str],
}

const ALIASES: [Alias; 19] = [
    Alias {
        name: "add",
        aliases: &["new"],
        about: "Create an application with a generated password",
        option: "app",
        subject: AN_APPLICATION,
        takes: &[
            "length",
            "symbols",
            "no-symbols",
            "no-ambiguous",
            "ambiguous",
            "words",
            "ttl",
            "username",
            "url",
            "notes",
            "tags",
            "rotate-every",
            "show",
            "clipboard-timeout",
        ],
        variants: &[
            Variant {
                flag: "memorizable",
                about: "Generate a passphrase of random words instead",
                option: "memorizable",
                excludes: &["length", "symbols", "no-symbols", "no-ambiguous", "ambiguous", "temporary", "custom"],
            },
            Variant {
                flag: "temporary",
                about: "Generate a password that expires after --ttl seconds",
                option: "otp",
                excludes: &["custom"],
            },
            Variant {
                flag: "custom",
                about: "Type the password at a hidden prompt, or send it through standard input",
                option: "app-custom",
                excludes: &[
                    "length",
                    "symbols",
                    "no-symbols",
                    "no-ambiguous",
                    "ambiguous",
                    "show",
                    "clipboard-timeout",
                ],
            },
        ],
    },
    Alias {
        name: "get",
        aliases: &[],
        about: "Get a password: copied to the clipboard at a terminal, printed when the output is captured",
        option: "get",
        subject: Subject::Application,
        takes: &["field", "previous", "show", "qr", "clipboard-timeout"],
        variants: &[],
    },
    Alias {
        name: "code",
        aliases: &[],
        about: "Get the current one-time code (TOTP, 2FA) of an application",
        option: "code",
        subject: Subject::Application,
        takes: &["show", "clipboard-timeout"],
        variants: &[],
    },
    Alias {
        name: "list",
        aliases: &["ls"],
        about: "List the applications, or only those with TEXT in what is recorded about them",
        option: "list",
        subject: Subject::Optional("TEXT", "What to look for in names, user names, addresses, tags and notes"),
        takes: &["due", "show", "json"],
        variants: &[],
    },
    Alias {
        name: "info",
        aliases: &[],
        about: "Show what is recorded about an application: never its password",
        option: "info",
        subject: Subject::Application,
        takes: &["json"],
        variants: &[],
    },
    Alias {
        name: "edit",
        aliases: &[],
        about: "Change what is recorded about an application, without touching its password",
        option: "edit",
        subject: Subject::Application,
        takes: &[
            "username",
            "url",
            "notes",
            "tags",
            "rotate-every",
            "secret",
            "remove-secret",
            "totp",
            "image",
            "remove-totp",
        ],
        variants: &[],
    },
    Alias {
        name: "update",
        aliases: &[],
        about: "Replace a password with a new generated one, or with one you type (--custom)",
        option: "update",
        subject: Subject::Application,
        takes: &[
            "length",
            "symbols",
            "no-symbols",
            "no-ambiguous",
            "ambiguous",
            "username",
            "url",
            "notes",
            "tags",
            "rotate-every",
            "show",
            "clipboard-timeout",
        ],
        variants: &[Variant {
            flag: "custom",
            about: "Type the new password at a hidden prompt, or send it through standard input",
            option: "update-custom",
            excludes: &["length", "symbols", "no-symbols", "no-ambiguous", "ambiguous", "show", "clipboard-timeout"],
        }],
    },
    Alias {
        name: "delete",
        aliases: &["rm"],
        about: "Move an application to the trash. Asks first; a script must add --yes",
        option: "delete",
        subject: Subject::Application,
        takes: &["permanent", "yes"],
        variants: &[],
    },
    Alias {
        name: "trash",
        aliases: &[],
        about: "List the deleted applications that can be restored, or destroy them (--empty)",
        option: "trash",
        subject: Subject::None,
        takes: &["json", "yes"],
        variants: &[Variant {
            flag: "empty",
            about: "Destroy everything in the trash. Asks first; a script must add --yes",
            option: "empty-trash",
            excludes: &["json"],
        }],
    },
    Alias {
        name: "restore",
        aliases: &[],
        about: "Bring a deleted application back from the trash, as it was",
        option: "restore",
        subject: AN_APPLICATION,
        takes: &[],
        variants: &[],
    },
    Alias {
        name: "history",
        aliases: &[],
        about: "List the passwords an application had before: never the passwords themselves",
        option: "history",
        subject: Subject::Application,
        takes: &["json"],
        variants: &[],
    },
    Alias {
        name: "rollback",
        aliases: &[],
        about: "Make a previous password the current one again",
        option: "rollback",
        subject: Subject::Application,
        takes: &["previous"],
        variants: &[],
    },
    Alias {
        name: "generate",
        aliases: &[],
        about: "Generate a password without saving it",
        option: "generate",
        subject: Subject::None,
        takes: &["length", "symbols", "no-symbols", "no-ambiguous", "ambiguous", "show", "clipboard-timeout"],
        variants: &[],
    },
    Alias {
        name: "config",
        aliases: &[],
        about: "Show the settings, show one, change one (NAME=VALUE) or put its default back (NAME=)",
        option: "config",
        subject: Subject::Optional("SETTING", "NAME, NAME=VALUE or NAME="),
        takes: &["json"],
        variants: &[],
    },
    Alias {
        name: "export",
        aliases: &[],
        about: "Export the passwords to a file: in plain text, or encrypted with --encrypt",
        option: "export",
        subject: Subject::Required("FILE", "The file to write"),
        takes: &["encrypt", "force"],
        variants: &[],
    },
    Alias {
        name: "import",
        aliases: &[],
        about: "Import passwords from a file of apppass, of another password manager or of a browser",
        option: "import",
        subject: Subject::Required("FILE", "The file to read"),
        takes: &["encrypted", "on-conflict", "dry-run"],
        variants: &[],
    },
    Alias {
        name: "master-password",
        aliases: &[],
        about: "Set, change or remove the master password, or prepare for the day it is forgotten",
        option: "master-password",
        subject: Subject::Required("ACTION", "What to do with it"),
        takes: &["yes"],
        variants: &[],
    },
    Alias {
        name: "doctor",
        aliases: &[],
        about: "Check that every listed application still has its password in the credential store",
        option: "doctor",
        subject: Subject::None,
        takes: &["repair", "json"],
        variants: &[],
    },
    Alias {
        name: "adopt",
        aliases: &[],
        about: "List a password that is in the credential store but that apppass does not list",
        option: "adopt",
        subject: AN_APPLICATION,
        takes: &[],
        variants: &[],
    },
];

/// Everything the program accepts: the subcommands, and the options that came before them.
pub fn command() -> Command {
    let options = args::command();
    let mut command = args::command().subcommand_help_heading("Commands");
    // The options are the same actions written the way they were before there were commands.
    command = command.mut_args(|arg| if arg.is_hide_set() { arg } else { arg.help_heading("The same, as options") });
    command = command.arg(
        Arg::new("vault")
            .long("vault")
            .value_name("VAULT")
            .global(true)
            .help("Work with that vault instead of the default one, or the one in APPPASS_VAULT"),
    );
    for alias in &ALIASES {
        command = command.subcommand(alias.command(&options));
    }
    command = command.subcommand(
        Command::new("login")
            .about("Open the page of an application and copy its user name, password and one-time code, one at a time")
            .arg(application("name"))
            .arg(Arg::new("no-open").long("no-open").action(ArgAction::SetTrue).help("Do not open the page"))
            .arg(option(&options, "clipboard-timeout")),
    );
    command = command.subcommand(
        Command::new("sync")
            .about("Bring the vault and an encrypted file to the same state, to have the same passwords on several computers")
            .arg(
                Arg::new("file")
                    .value_name("FILE")
                    .required(true)
                    .help("The file, in a folder that the computers share. It is created if it is not there"),
            )
            .arg(
                Arg::new("dry-run")
                    .long("dry-run")
                    .action(ArgAction::SetTrue)
                    .help("Say what would be done, without changing anything"),
            )
            .arg(
                Arg::new("passphrase-from")
                    .long("passphrase-from")
                    .value_name("ENTRY")
                    .help("Take the passphrase of the file from the password of that entry, instead of asking for it"),
            ),
    );
    command = command.subcommand(
        Command::new("backup")
            .about("Save an encrypted copy of the vault in a folder, and delete the oldest ones")
            .long_about(
                "Save an encrypted copy of the vault in a folder, and delete the oldest ones. `apppass import` brings \
                 it back.\n\n\
                 To have it done by itself, set these once with `apppass config`: backup-folder, backup-passphrase and \
                 backup-every",
            )
            .arg(
                Arg::new("dir")
                    .long("to")
                    .value_name("DIRECTORY")
                    .help("The folder, instead of the one in the setting backup-folder"),
            )
            .arg(
                Arg::new("keep")
                    .long("keep")
                    .value_name("COPIES")
                    .help("How many copies to leave there, instead of what the setting backup-keep says"),
            )
            .arg(Arg::new("passphrase-from").long("passphrase-from").value_name("ENTRY").help(
                "Encrypt it with the password of that entry, instead of the one in the setting backup-passphrase",
            )),
    );
    command = command.subcommand(
        Command::new("git-credential")
            .about("Answer to Git as a credential helper, with the entries that have the tag 'git'")
            .long_about(
                "Answer to Git as a credential helper, with the entries that have the tag 'git'.\n\n\
                 It is Git that runs it, once it is told to:\n\n    \
                 git config --global credential.helper '!apppass git-credential'",
            )
            .arg(
                Arg::new("operation")
                    .value_name("OPERATION")
                    .required(true)
                    .help("What Git wants: get, store or erase"),
            ),
    );
    command = command.subcommand(
        Command::new("run")
            .about("Run a program with secrets from the vault in its environment")
            .arg(
                Arg::new("env")
                    .short('e')
                    .long("env")
                    .value_name("VARIABLE=ENTRY")
                    .action(ArgAction::Append)
                    .required_unless_present("env-file")
                    .help(
                        "Give the program the password of ENTRY in VARIABLE, or one of its secrets with ENTRY#SECRET",
                    ),
            )
            .arg(
                Arg::new("env-file")
                    .long("env-file")
                    .value_name("FILE")
                    .action(ArgAction::Append)
                    .help("Read VARIABLE=ENTRY from the lines of FILE, which holds no secrets"),
            )
            .arg(
                Arg::new("program")
                    .value_name("PROGRAM")
                    .required(true)
                    .num_args(1..)
                    .trailing_var_arg(true)
                    .allow_hyphen_values(true)
                    .value_parser(clap::value_parser!(std::ffi::OsString))
                    .help("The program and its arguments, after --"),
            ),
    );
    command = command.subcommand(
        Command::new("audit")
            .about(
                "Find the passwords that are used twice, that can be guessed, that are old or, if you ask, that were leaked",
            )
            .arg(
                Arg::new("older-than")
                    .long("older-than")
                    .value_name("TIME")
                    .default_value("1y")
                    .help("From when on a password is old: a number followed by d, w or y, or never"),
            )
            .arg(
                Arg::new("leaked").long("leaked").action(ArgAction::SetTrue).help(
                    "Look for them also in what was stolen from sites, asking Have I Been Pwned with a part of the \
                     hash of each password: it learns neither the passwords nor whether they were there",
                ),
            )
            .arg(option(&options, "json").help("Print the result as JSON, for programs")),
    );
    command = command
        .subcommand(
            Command::new("unlock")
                .about(
                    "Keep a vault with a master password unlocked for a while, so that it is not asked for each time",
                )
                .arg(
                    Arg::new("for")
                        .long("for")
                        .value_name("TIME")
                        .default_value("15m")
                        .help("How long: a number followed by s, m or h, up to 12h"),
                )
                .arg(
                    Arg::new("biometric")
                        .long("biometric")
                        .action(ArgAction::SetTrue)
                        .help("Unlock it with Windows Hello and nothing else, after `master-password biometric`"),
                ),
        )
        .subcommand(Command::new("lock").about("Lock the vault again before the time given to unlock is up"));
    command = command
        .subcommand(
            Command::new("rename")
                .about("Give an application another name")
                .arg(Arg::new("old").value_name("NAME").required(true).help("The name it has"))
                .arg(Arg::new("new").value_name("NEW-NAME").required(true).help("The name it is to have")),
        )
        .subcommand(
            Command::new("move")
                .about("Move applications to another vault, with everything they have")
                .arg(
                    Arg::new("names")
                        .value_name("NAME")
                        .required(true)
                        .num_args(1..)
                        .help("The names of the applications"),
                )
                .arg(
                    Arg::new("to")
                        .long("to")
                        .value_name("VAULT")
                        .required(true)
                        .help("The vault to move them to, or 'default'"),
                )
                .arg(Arg::new("keep").long("keep").action(ArgAction::SetTrue).help("Keep them in this vault too"))
                .arg(option(&options, "yes").help("Do not ask before taking them out of what is encrypted")),
        );
    let named = |help: &'static str| Arg::new("name").value_name("NAME").required(true).help(help);
    command = command.subcommand(
        Command::new("vault")
            .about("List, create or delete separate vaults, each with its own passwords and settings")
            .subcommand(Command::new("list").about("List the vaults; the one in use has a mark"))
            .subcommand(Command::new("create").about("Create a vault").arg(named("What to call it")))
            .subcommand(
                Command::new("delete")
                    .about("Destroy a vault and everything in it. Asks first; a script must add --yes")
                    .arg(named("The vault to destroy"))
                    .arg(option(&options, "yes").help("Do not ask before destroying it")),
            ),
    );
    let of = || Arg::new("entry").value_name("NAME").required(true).help("The application that the key is of");
    command =
        command.subcommand(
            Command::new("ssh-key")
                .about("Keep the SSH key of an application, for `apppass ssh-agent` to sign with")
                .subcommand_required(true)
                .arg_required_else_help(true)
                .subcommand(
                    Command::new("new").about("Make a new Ed25519 key and print its public half").arg(of()).arg(
                        Arg::new("comment")
                            .long("comment")
                            .value_name("TEXT")
                            .help("What the public half ends with, to know it by; the name if nothing is said"),
                    ),
                )
                .subcommand(
                    Command::new("add")
                        .about("Keep an Ed25519 key that there is in a file")
                        .arg(of())
                        .arg(
                            Arg::new("file").long("file").value_name("FILE").required(true).help(
                                "The private key, as ssh-keygen wrote it. If it has a passphrase, it is asked for",
                            ),
                        )
                        .arg(option(&options, "yes").help(
                            "Do not ask before a key with a passphrase goes to a vault without a master password",
                        )),
                )
                .subcommand(
                    Command::new("public")
                        .about("Print the public half of a key, which is what a server or a site wants")
                        .arg(of()),
                ),
        );
    command = command.subcommand(
        Command::new("ssh-agent")
            .about("Run a program, such as ssh or git, that signs in with the SSH keys of the vault")
            .arg(
                Arg::new("key")
                    .long("key")
                    .value_name("NAME")
                    .action(ArgAction::Append)
                    .help("Sign only with the key of NAME. It can be given several times; without it, all of them"),
            )
            .arg(Arg::new("for").long("for").value_name("TIME").help(
                "Forget the keys when nothing was signed for this long, as in 8h; without it, the auto-lock time",
            ))
            .arg(
                Arg::new("program")
                    .value_name("PROGRAM")
                    .num_args(1..)
                    .last(true)
                    .value_parser(clap::value_parser!(std::ffi::OsString))
                    .help("The program and its arguments, after --. Without it, the address of the agent is printed"),
            ),
    );
    #[cfg(feature = "tui")]
    let command = command.subcommand(Command::new("ui").about("Launch the interactive interface"));
    command
        .subcommand(
            Command::new("completions")
                .about("Print the script that completes commands and names when you press Tab")
                .arg(
                    Arg::new("shell")
                        .value_name("SHELL")
                        .required(true)
                        .value_parser(super::complete::SHELLS)
                        .help("The shell to print it for"),
                ),
        )
        .subcommand(
            Command::new("man").about("Print the manual page, or write one for each command to a directory").arg(
                Arg::new("dir")
                    .long("dir")
                    .value_name("DIRECTORY")
                    .help("Write apppass.1 and a page for each command there, instead of printing the main one"),
            ),
        )
}

/// The option called `id` among `options`.
fn option(options: &Command, id: &str) -> Arg {
    options
        .get_arguments()
        .find(|arg| arg.get_id() == id)
        .expect("every subcommand is made of options that exist")
        .clone()
}

impl Alias {
    /// The definition of the subcommand, made of the definitions of the options it stands for.
    fn command(&self, options: &Command) -> Command {
        let mut command = Command::new(self.name).about(self.about).visible_aliases(self.aliases);
        let subject = |name: &'static str, help: &'static str| {
            // Called like the option it is the value of, which others say they require.
            let subject = Arg::new(self.option).value_name(name).help(help);
            match self.name {
                "master-password" => subject.value_parser(super::MASTER_PASSWORD_ACTIONS),
                _ => subject,
            }
        };
        command = match self.subject {
            Subject::None => command,
            Subject::Required(name, help) => command.arg(subject(name, help).required(true)),
            Subject::Optional(name, help) => command.arg(subject(name, help)),
            Subject::Application => command.arg(application(self.option)),
        };
        for id in self.takes {
            let mut arg = option(options, id);
            // They only mean something with the flag that asks for that kind of password.
            match *id {
                "words" => arg = arg.requires("memorizable"),
                "ttl" => arg = arg.requires("temporary"),
                // As options they require `--doctor` and `--list`, which here are the command.
                "repair" | "due" => {
                    let help = arg.get_help().cloned().unwrap_or_default();
                    arg = Arg::new(*id).long(*id).action(ArgAction::SetTrue).help(help);
                }
                _ => {}
            }
            command = command.arg(arg);
        }
        for variant in self.variants {
            command = command.arg(
                Arg::new(variant.flag)
                    .long(variant.flag)
                    .action(ArgAction::SetTrue)
                    .conflicts_with_all(variant.excludes)
                    .help(variant.about),
            );
        }
        command
    }

    /// The options that `given` stands for, as they would be typed. `chosen` is the application
    /// that was chosen from a list, if `given` does not name any.
    fn as_options(&self, options: &Command, given: &ArgMatches, chosen: Option<&String>) -> Vec<String> {
        let said = |id: &str| given.value_source(id) == Some(ValueSource::CommandLine);
        let main =
            self.variants.iter().find(|variant| said(variant.flag)).map_or(self.option, |variant| variant.option);
        let written = |id: &str, value: Option<&String>| {
            let long = option(options, id).get_long().expect("every option has a long form").to_string();
            match value {
                // In one piece: a value that starts with a dash is still a value.
                Some(value) => format!("--{long}={value}"),
                None => format!("--{long}"),
            }
        };
        let takes_a_value = |id: &str| option(options, id).get_action().takes_values();

        let subject = match self.subject {
            Subject::None => None,
            _ => given.get_one::<String>(self.option).or(chosen),
        };
        let mut typed = vec!["apppass".to_string(), written(main, subject)];
        for id in self.takes.iter().filter(|id| said(id)) {
            typed.push(written(id, takes_a_value(id).then(|| given.get_one::<String>(id)).flatten()));
        }
        typed
    }
}

/// Parses the command line of this process. What is not valid ends it with an explanation.
pub fn parse() -> ArgMatches {
    let mut command = command();
    let matches = command.get_matches_mut();
    if let Some(problem) = mixed(&command, &matches) {
        command.error(clap::error::ErrorKind::ArgumentConflict, problem).exit();
    }
    matches
}

/// What is wrong with a line that has both a command and an option that is an action. Only
/// `--vault` goes with everything. (clap can refuse the mix by itself, but that one too.)
fn mixed(command: &Command, given: &ArgMatches) -> Option<String> {
    let (name, _) = given.subcommand()?;
    let option = command.get_arguments().find(|arg| {
        arg.get_id() != "vault" && given.value_source(arg.get_id().as_str()) == Some(ValueSource::CommandLine)
    })?;
    Some(format!(
        "'--{}' cannot be used before the command '{name}': write what belongs to the command after it",
        option.get_long().unwrap_or_default()
    ))
}

/// The argument that names an application of the vault, which is called `id`. Without the
/// interface there is no list to choose it from, and it has to be given.
fn application(id: &'static str) -> Arg {
    let argument = Arg::new(id).value_name("NAME");
    if cfg!(feature = "tui") {
        argument.help("The name of the application. Leave it out to choose it from a list")
    } else {
        argument.required(true).help("The name of the application")
    }
}

/// Whether the subcommand `name` works on an application and `given` does not say which.
pub fn lacks_its_application(name: &str, given: &ArgMatches) -> bool {
    let alias = ALIASES.iter().find(|alias| alias.name == name);
    alias.is_some_and(|alias| {
        matches!(alias.subject, Subject::Application) && given.get_one::<String>(alias.option).is_none()
    })
}

/// Ends the program as if the subcommand `name` had been written without its application, which
/// is what happens when nobody is there to choose one.
pub fn refuse_without_application(name: &str) -> ! {
    let mut command = command();
    command.build();
    let command = command.find_subcommand_mut(name).expect("it was just parsed");
    command
        .error(
            clap::error::ErrorKind::MissingRequiredArgument,
            "the name of the application is missing, and nobody is at a terminal to choose it",
        )
        .exit()
}

/// The options that the subcommand `name` stands for, parsed. `None` if it is not one of
/// those: it does something that no option does. `chosen` is the application to use if
/// `given` does not name any.
pub fn as_options(name: &str, given: &ArgMatches, chosen: Option<&String>) -> Option<ArgMatches> {
    let alias = ALIASES.iter().find(|alias| alias.name == name)?;
    let options = args::command();
    let typed = alias.as_options(&options, given, chosen);
    Some(options.try_get_matches_from(typed).unwrap_or_else(|error| error.exit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_definition_of_the_commands_is_consistent() {
        command().debug_assert();
    }

    /// The page of the crate on docs.rs is written by hand: this is what keeps it complete.
    #[test]
    fn the_page_of_the_crate_has_every_command_and_every_exit_code() {
        let page: String = include_str!("../lib.rs")
            .lines()
            .filter_map(|line| line.strip_prefix("//!"))
            .map(|line| format!("{}\n", line.trim()))
            .collect();

        for command in command().get_subcommands() {
            let name = command.get_name();
            assert!(page.contains(&format!("| `{name}")), "the page does not say what `apppass {name}` does");
        }
        let help = args::command().get_after_help().unwrap().to_string();
        let codes: Vec<_> = help.lines().filter_map(|line| line.trim().split_once("  ")).collect();
        assert_eq!(codes.len(), 9, "{help}");
        for (code, _) in codes {
            assert!(page.contains(&format!("\n| {code} |")), "the page does not say what exit code {code} is");
        }
    }

    /// What `typed` stands for.
    fn options_for(typed: &[&str]) -> Vec<String> {
        let matches = command().try_get_matches_from([&["apppass"], typed].concat()).unwrap();
        let (name, given) = matches.subcommand().unwrap();
        let alias = ALIASES.iter().find(|alias| alias.name == name).unwrap();
        alias.as_options(&args::command(), given, None).split_off(1)
    }

    #[test]
    fn a_command_stands_for_the_option_that_does_the_same() {
        for (typed, options) in [
            (vec!["get", "gmail"], vec!["--get=gmail"]),
            (vec!["get", "gmail", "--previous", "2", "--show"], vec!["--get=gmail", "--previous=2", "--show"]),
            (vec!["add", "gmail", "-n", "40"], vec!["--app=gmail", "--length=40"]),
            (vec!["add", "gmail", "--memorizable", "--words", "7"], vec!["--memorizable=gmail", "--words=7"]),
            (vec!["add", "gmail", "--temporary", "--ttl", "60"], vec!["--temporary=gmail", "--ttl=60"]),
            (vec!["add", "gmail", "--custom"], vec!["--app-custom=gmail"]),
            (vec!["update", "gmail", "--custom"], vec!["--update-custom=gmail"]),
            (vec!["get", "bank", "--field", "pin"], vec!["--get=bank", "--field=pin"]),
            (vec!["edit", "bank", "--secret", "pin"], vec!["--edit=bank", "--secret=pin"]),
            (vec!["add", "bank", "--rotate-every", "90d"], vec!["--app=bank", "--rotate-every=90d"]),
            (vec!["list", "--due"], vec!["--list", "--due"]),
            (vec!["list"], vec!["--list"]),
            (vec!["ls", "work"], vec!["--list=work"]),
            (vec!["rm", "gmail", "--yes"], vec!["--delete=gmail", "--yes"]),
            (vec!["trash"], vec!["--trash"]),
            (vec!["trash", "--empty", "--yes"], vec!["--empty-trash", "--yes"]),
            (vec!["config", "length=24"], vec!["--config=length=24"]),
            (vec!["master-password", "status"], vec!["--master-password=status"]),
        ] {
            assert_eq!(options_for(&typed), options, "{typed:?}");
        }
    }

    #[cfg(feature = "tui")]
    #[test]
    fn an_application_that_was_chosen_is_used_only_if_none_was_named() {
        let chosen = "my bank".to_string();
        for (typed, lacks, options) in [
            (vec!["apppass", "get", "--show"], true, vec!["--get=my bank", "--show"]),
            (vec!["apppass", "get", "gmail"], false, vec!["--get=gmail"]),
        ] {
            let matches = command().try_get_matches_from(typed).unwrap();
            let (name, given) = matches.subcommand().unwrap();
            let alias = ALIASES.iter().find(|alias| alias.name == name).unwrap();
            assert_eq!(lacks_its_application(name, given), lacks);
            assert_eq!(alias.as_options(&args::command(), given, Some(&chosen)).split_off(1), options);
        }
    }

    #[test]
    fn a_name_or_a_value_that_starts_with_a_dash_is_taken_for_what_it_is() {
        assert_eq!(options_for(&["get", "--", "--delete"]), ["--get=--delete"]);
        assert_eq!(options_for(&["generate", "--symbols=-_"]), ["--generate", "--symbols=-_"]);
    }

    #[test]
    fn a_command_does_not_take_what_belongs_to_another() {
        for typed in [
            vec!["get", "gmail", "--length", "40"],
            vec!["add", "gmail", "--memorizable", "--length", "40"],
            vec!["add", "gmail", "--memorizable", "--temporary"],
            vec!["add", "gmail", "--ttl", "60"],
            vec!["add", "gmail", "--words", "7"],
            vec!["add"],
            vec!["get", "gmail", "bank"],
            vec!["master-password", "forget"],
        ] {
            let parsed = command().try_get_matches_from([&["apppass"], &typed[..]].concat());
            assert!(parsed.is_err(), "{typed:?} was accepted");
        }
    }

    #[test]
    fn a_command_is_not_mixed_with_an_option_but_the_vault_goes_with_everything() {
        let problem_with = |typed: &[&str]| {
            let mut command = command();
            let matches = command.try_get_matches_from_mut([&["apppass"], typed].concat()).unwrap();
            mixed(&command, &matches)
        };

        assert!(problem_with(&["--get", "gmail", "list"]).unwrap().contains("--get"));
        assert!(problem_with(&["--show", "list"]).is_some());
        for typed in [["--vault", "work", "list"], ["list", "--vault", "work"], ["--vault", "work", "--list"]] {
            assert_eq!(problem_with(&typed), None, "{typed:?}");
        }
    }

    #[test]
    fn every_action_that_is_an_option_is_also_a_command() {
        // What has to be left out: refused options, and the ones that only shape another.
        let shaping = ["app-custom", "password", "lock", "interactive", "ui"];
        let reachable: Vec<&str> = ALIASES
            .iter()
            .flat_map(|alias| {
                alias
                    .takes
                    .iter()
                    .copied()
                    .chain([alias.option])
                    .chain(alias.variants.iter().map(|variant| variant.option))
            })
            .collect();
        for arg in args::command().get_arguments() {
            let id = arg.get_id().as_str();
            assert!(reachable.contains(&id) || shaping.contains(&id), "--{id} has no command");
        }
    }
}
