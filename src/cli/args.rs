//! The command line that `apppass` accepts.

use clap::{Arg, ArgAction, Command};

/// Shown at the end of `--help`.
const EXIT_CODES_HELP: &str = "Exit codes:\n  \
    0  success\n  \
    1  the credential store failed\n  \
    2  invalid command line\n  \
    3  no password is stored for that application\n  \
    4  a password already exists for that application\n  \
    5  invalid value\n  \
    6  a file could not be read or written\n  \
    7  the vault is locked, or the master password is wrong\n  \
    8  `apppass audit` found passwords to improve";

/// Every option of the command line. Parsing it never reaches the credential store.
pub fn command() -> Command {
    let command = Command::new("apppass")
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
            // What `apppass add NAME --custom` stands for.
            Arg::new("app-custom").long("app-custom").action(ArgAction::Set).hide(true),
        )
        .arg(
            Arg::new("length")
                .short('n')
                .long("length")
                .action(ArgAction::Set)
                .help("Password length, from 8 to 128 characters (default: 30, or the length saved in the settings)"),
        )
        .arg(
            Arg::new("symbols")
                .long("symbols")
                .action(ArgAction::Set)
                .num_args(0..=1)
                .default_missing_value(crate::app::generator::DEFAULT_SYMBOLS)
                .value_name("SET")
                .help("Use symbols in the generated password: !@#$%^&*-_=+? or the ones in SET (written as --symbols=SET when it starts with a dash)"),
        )
        .arg(
            Arg::new("no-ambiguous")
                .long("no-ambiguous")
                .action(ArgAction::SetTrue)
                .help("Leave out of the generated password the characters that look alike: 0 O o 1 l I |"),
        )
        .arg(
            Arg::new("no-symbols")
                .long("no-symbols")
                .action(ArgAction::SetTrue)
                .conflicts_with("symbols")
                .help("Use no symbols in the generated password, whatever the settings say"),
        )
        .arg(
            Arg::new("ambiguous")
                .long("ambiguous")
                .action(ArgAction::SetTrue)
                .conflicts_with("no-ambiguous")
                .help("Allow the characters that look alike in the generated password, whatever the settings say"),
        )
        .arg(
            Arg::new("config")
                .long("config")
                .action(ArgAction::Set)
                .num_args(0..=1)
                .default_missing_value("")
                .value_name("NAME[=VALUE]")
                .help("Show the settings, show one (NAME), change one (NAME=VALUE) or put its default back (NAME=)"),
        )
        .arg(
            Arg::new("master-password")
                .long("master-password")
                .action(ArgAction::Set)
                .value_name("ACTION")
                .help("Protect the vault with a master password that encrypts everything in it (set), replace it (change), go back to no master password (remove), say whether it has one (status), finish encrypting after an interrupted set (repair), print a code to write on paper that opens the vault if it is forgotten (recovery-code), use that code to set another one (recover), make the vault stop opening with it (remove-recovery-code), open it also with Windows Hello (biometric), or no longer (remove-biometric)"),
        )
        .arg(
            Arg::new("generate")
                .long("generate")
                .action(ArgAction::SetTrue)
                .help("Generate a password without saving it: copied to the clipboard at a terminal, printed when the output is captured"),
        )
        .arg(
            Arg::new("list")
                .short('l')
                .long("list")
                .action(ArgAction::Set)
                .num_args(0..=1)
                .default_missing_value("")
                .value_name("TEXT")
                .help("List the applications, or only those with TEXT in their name, user name, address, tags or notes (names only; add --show to include the passwords)"),
        )
        .arg(
            Arg::new("json")
                .long("json")
                .action(ArgAction::SetTrue)
                .help("Print the result as JSON, for programs (with --list, --info, --history, --trash and --doctor)"),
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
                .help("Delete an application: it goes to the trash, from where --restore brings it back. Asks first; a script must add --yes"),
        )
        .arg(
            Arg::new("yes")
                .short('y')
                .long("yes")
                .action(ArgAction::SetTrue)
                .help("Do not ask before deleting (--delete, --empty-trash)"),
        )
        .arg(
            Arg::new("permanent")
                .long("permanent")
                .action(ArgAction::SetTrue)
                .requires("delete")
                .help("With --delete: destroy the application instead of moving it to the trash"),
        )
        .arg(
            Arg::new("trash")
                .long("trash")
                .action(ArgAction::SetTrue)
                .help("List the deleted applications that can still be restored: never their passwords"),
        )
        .arg(
            Arg::new("restore")
                .long("restore")
                .action(ArgAction::Set)
                .value_name("APP")
                .help("Bring a deleted application back from the trash, as it was"),
        )
        .arg(
            Arg::new("empty-trash")
                .long("empty-trash")
                .action(ArgAction::SetTrue)
                .help("Destroy everything in the trash. Asks first; a script must add --yes"),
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
            Arg::new("qr")
                .long("qr")
                .action(ArgAction::SetTrue)
                .requires("get")
                .conflicts_with_all(["show", "clipboard-timeout"])
                .help("With --get: show it as a QR code for the camera of a phone. With the tag 'wifi' on the application, the code joins that wireless network"),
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
                .help("Export passwords to a CSV file: in plain text, or encrypted with --encrypt"),
        )
        .arg(
            Arg::new("force")
                .long("force")
                .action(ArgAction::SetTrue)
                .requires("export")
                .help("With --export: replace the file if it already exists"),
        )
        .arg(
            Arg::new("encrypt")
                .long("encrypt")
                .action(ArgAction::SetTrue)
                .requires("export")
                .help("With --export: encrypt the file with a passphrase, typed at a hidden prompt or read from standard input"),
        )
        .arg(
            Arg::new("encrypted")
                .long("encrypted")
                .action(ArgAction::SetTrue)
                .requires("import")
                .help("With --import: refuse a file that is not encrypted, so that only one written with the passphrase is accepted"),
        )
        .arg(
            Arg::new("import")
                .long("import")
                .action(ArgAction::Set)
                .help("Import passwords from a file exported by apppass (plain or encrypted) or by another password manager or browser"),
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
            Arg::new("username")
                .long("username")
                .action(ArgAction::Set)
                .allow_hyphen_values(true)
                .value_name("TEXT")
                .help("Record who signs in with the password. With --app, --memorizable, --temporary, --update, --update-custom or --edit; an empty value clears it"),
        )
        .arg(
            Arg::new("url")
                .long("url")
                .action(ArgAction::Set)
                .allow_hyphen_values(true)
                .value_name("ADDRESS")
                .help("Record where the password is used (same rules as --username)"),
        )
        .arg(
            Arg::new("notes")
                .long("notes")
                .action(ArgAction::Set)
                .allow_hyphen_values(true)
                .value_name("TEXT")
                .help("Record notes about the application (same rules as --username)"),
        )
        .arg(
            Arg::new("tags")
                .long("tags")
                .action(ArgAction::Set)
                .allow_hyphen_values(true)
                .value_name("TAG,TAG")
                .help("Record tags to find the application by, separated by commas (same rules as --username)"),
        )
        .arg(
            Arg::new("edit")
                .long("edit")
                .action(ArgAction::Set)
                .value_name("APP")
                .help("Change what is recorded about an application (--username, --url, --notes, --tags) without touching its password"),
        )
        .arg(
            Arg::new("rotate-every")
                .long("rotate-every")
                .action(ArgAction::Set)
                .value_name("TIME")
                .help("Remind to change the password every so often: a number followed by d, w or y, as in 90d, or never (used like --username)"),
        )
        .arg(
            Arg::new("due")
                .long("due")
                .action(ArgAction::SetTrue)
                .requires("list")
                .help("With --list: only the applications whose password it is time to change"),
        )
        .arg(
            Arg::new("secret")
                .long("secret")
                .action(ArgAction::Set)
                .value_name("NAME")
                .requires("edit")
                .conflicts_with("remove-secret")
                .help("With --edit: keep another secret of the application under NAME (a PIN, an API key, recovery codes), typed at a hidden prompt or read from standard input"),
        )
        .arg(
            Arg::new("remove-secret")
                .long("remove-secret")
                .action(ArgAction::Set)
                .value_name("NAME")
                .requires("edit")
                .help("With --edit: destroy the secret called NAME"),
        )
        .arg(
            Arg::new("totp")
                .long("totp")
                .action(ArgAction::SetTrue)
                .requires("edit")
                .conflicts_with_all(["remove-totp", "secret"])
                .help("With --edit: keep the seed of its one-time codes (2FA), the text or the otpauth:// link that the site gives, typed at a hidden prompt or read from standard input"),
        )
        .arg(
            Arg::new("image")
                .long("image")
                .action(ArgAction::Set)
                .value_name("FILE")
                .requires("totp")
                .help("With --totp: take the seed from the QR code of the site, in a screenshot of it saved as a PNG file"),
        )
        .arg(
            Arg::new("remove-totp")
                .long("remove-totp")
                .action(ArgAction::SetTrue)
                .requires("edit")
                .help("With --edit: destroy the seed of its one-time codes"),
        )
        .arg(
            Arg::new("code")
                .long("code")
                .action(ArgAction::Set)
                .value_name("APP")
                .help("Get the current one-time code (TOTP, 2FA) of an application"),
        )
        .arg(
            Arg::new("field")
                .long("field")
                .action(ArgAction::Set)
                .value_name("NAME")
                .requires("get")
                .conflicts_with("previous")
                .help("With --get: get the secret called NAME instead of the password, or what is recorded as username, url or notes"),
        )
        .arg(
            Arg::new("info")
                .long("info")
                .action(ArgAction::Set)
                .value_name("APP")
                .help("Show what is recorded about an application: never its password"),
        )
        .arg(
            Arg::new("history")
                .long("history")
                .action(ArgAction::Set)
                .value_name("APP")
                .help("List the passwords an application had before the current one, the most recent first: never the passwords themselves"),
        )
        .arg(
            Arg::new("previous")
                .long("previous")
                .action(ArgAction::Set)
                .value_name("NUMBER")
                .help("With --get or --rollback: use that previous password, counting from 1 for the most recent"),
        )
        .arg(
            Arg::new("rollback")
                .long("rollback")
                .action(ArgAction::Set)
                .value_name("APP")
                .help("Make a previous password the current one again (the most recent unless --previous says otherwise); the one it replaces is kept"),
        )
        .arg(
            // Removed: see `refuse_interactive_argument`. Still parsed so that the refusal can
            // say what to use instead.
            Arg::new("interactive").short('i').long("interactive").action(ArgAction::SetTrue).hide(true),
        );

    #[cfg(feature = "tui")]
    let command =
        command.arg(Arg::new("ui").long("ui").action(ArgAction::SetTrue).help("Launch interactive UI mode (TUI)"));

    command
}

#[cfg(test)]
mod tests {
    /// clap checks the definition (ids referred to by `requires`, duplicated flags, ...) when
    /// it is first used. Doing it here means a mistake fails a test instead of the program.
    #[test]
    fn the_command_line_definition_is_consistent() {
        super::command().debug_assert();
    }
}
