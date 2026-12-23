//! A password manager for the terminal that keeps your passwords in the credential store of your
//! system: the Credential Manager of Windows, the keychain of macOS or the Secret Service of
//! Linux. There is no server, no account and no database file.
//!
//! This crate is the `apppass` program: a command line for people and for scripts, and an
//! interactive interface. This page is a summary of what it does. For more, see:
//!
//! - the [documentation site](https://stescobedo92.github.io/apppass/), a guide with screenshots;
//! - the [README](https://github.com/stescobedo92/apppass#readme), which explains every option;
//! - the [changelog](https://github.com/stescobedo92/apppass/blob/main/CHANGELOG.md), with what is
//!   new and what to know before upgrading.
//!
//! # Installing
//!
//! ```sh
//! cargo install apppass --locked
//! ```
//!
//! It takes Rust 1.89 or newer. On Linux it also takes the D-Bus headers (`libdbus-1-dev` and
//! `pkg-config` on Debian and Ubuntu). The
//! [releases](https://github.com/stescobedo92/apppass/releases) have the program already built for
//! Linux (x86_64), macOS (Apple silicon) and Windows (x86_64).
//!
//! # First steps
//!
//! ```sh
//! apppass add github             # makes a password, keeps it and copies it to the clipboard
//! apppass get github             # copies it again; the clipboard is cleared after 45 seconds
//! apppass add bank --custom      # keeps one of yours, typed at a hidden prompt
//! apppass edit github --username octocat --url https://github.com/login --tags work,code
//! apppass list work              # finds entries by what is recorded about them
//! apppass master-password set    # from now on, what the vault holds is also encrypted
//! apppass ui                     # the same and more, in the interactive interface
//! ```
//!
//! A password is not printed unless you add `--show`, because what a terminal shows stays in its
//! scroll-back. `apppass help` lists the commands and `apppass help get` says what one takes.
//!
//! # Commands
//!
//! `NAME` is what you call an entry. If you leave it out where the table has it in brackets, you
//! choose it from a list that narrows as you type.
//!
//! ## Passwords
//!
//! | Command | What it does |
//! |---|---|
//! | `add NAME` | Creates an entry with a generated password, one that you type (`--custom`), a passphrase of random words (`--memorizable`) or one that expires (`--temporary`) |
//! | `get [NAME]` | Copies a password, or shows it with `--show` or as a QR code with `--qr`. `--field pin` gets another secret of the entry |
//! | `code [NAME]` | Copies the current one-time code (TOTP, 2FA) |
//! | `login [NAME]` | Opens the page of the entry and copies its user name, password and one-time code, one after another |
//! | `list [TEXT]` | Lists the entries, or those with `TEXT` in what is recorded about them. `--due` lists the ones whose password it is time to change |
//! | `info [NAME]` | Shows what is recorded about an entry, never its password |
//! | `edit [NAME]` | Changes the user name, address, tags and notes, other secrets (`--secret pin`), the key of the one-time codes (`--totp`) and the reminder to change the password (`--rotate-every 90d`) |
//! | `update [NAME]` | Replaces the password with a new generated one, or with one that you type (`--custom`) |
//! | `rename NAME NEW-NAME` | Gives an entry another name |
//! | `generate` | Generates a password without saving it |
//! | `audit` | Finds the passwords that are used twice, that can be guessed or that are old. `--leaked` also looks for them in Have I Been Pwned, which gets a part of their hash and never the password |
//!
//! ## Changing your mind
//!
//! | Command | What it does |
//! |---|---|
//! | `delete [NAME]` | Moves an entry to the trash, or destroys it with `--permanent` |
//! | `trash` | Lists what can be restored. `--empty` destroys it |
//! | `restore NAME` | Brings an entry back from the trash, as it was |
//! | `history [NAME]` | Lists when the password was changed, never the previous passwords themselves |
//! | `rollback [NAME]` | Makes a previous password the current one again |
//!
//! ## The vault
//!
//! | Command | What it does |
//! |---|---|
//! | `master-password ACTION` | Encrypts the vault with a master password (`set`), and changes or removes it. `recovery-code` prints a code for the day that you forget it, and `biometric` opens the vault with Windows Hello too |
//! | `unlock` | Keeps the vault open for a while, 15 minutes unless `--for` says otherwise |
//! | `lock` | Ends that before its time |
//! | `vault` | Lists, creates and deletes separate vaults. `--vault work` goes with any command |
//! | `move NAME --to VAULT` | Takes entries to another vault with everything they have |
//! | `config` | Shows and changes the settings: the length of new passwords, how long the clipboard keeps them, the auto-lock and others |
//! | `doctor` | Checks that every entry still has its password in the credential store |
//! | `adopt NAME` | Lists again a password that is in the credential store and not in the vault |
//!
//! ## Copies and other computers
//!
//! | Command | What it does |
//! |---|---|
//! | `export FILE` | Writes the passwords to a CSV file, encrypted with `--encrypt` |
//! | `import FILE` | Reads a file of `apppass`, of another password manager or of a browser. `--dry-run` only says what it would do |
//! | `backup` | Saves an encrypted copy of the vault in a folder and deletes the oldest ones |
//! | `sync FILE` | Keeps the same passwords on several computers through an encrypted file in a folder that they share |
//!
//! ## For developers
//!
//! | Command | What it does |
//! |---|---|
//! | `run` | Runs a program with secrets of the vault in its environment, instead of in a `.env` file |
//! | `git-credential` | Is a credential helper for Git, which then takes its tokens from the entries with the tag `git` |
//! | `ssh-key` | Keeps an Ed25519 key in an entry: a `new` one, or one that there is in a file (`add`) |
//! | `ssh-agent` | Runs a program, such as `ssh` or `git`, that signs in with those keys and never gets them |
//!
//! ## The program itself
//!
//! | Command | What it does |
//! |---|---|
//! | `ui` | Opens the interactive interface |
//! | `completions` | Prints the script that completes commands and names in bash, zsh, fish or PowerShell |
//! | `man` | Prints the manual page |
//!
//! Most commands can also be written as the option that came before them, as in
//! `apppass --get github`, and scripts that use those keep working.
//!
//! # In scripts and other programs
//!
//! When its output is captured, `get` prints the password and nothing else:
//!
//! ```sh
//! PGPASSWORD="$(apppass get postgres)" psql -U app
//! apppass run --env DB_PASS=postgres --env API_KEY="github#api key" -- npm start
//! apppass list --json | jq -r '.[].name'
//! ```
//!
//! That is also how to get one from a program in Rust:
//!
//! ```no_run
//! use std::process::Command;
//!
//! let output = Command::new("apppass").args(["get", "postgres"]).output()?;
//! if !output.status.success() {
//!     // Why, in words for a person. The exit code says it for the program.
//!     return Err(String::from_utf8_lossy(&output.stderr).into());
//! }
//! let password = String::from_utf8(output.stdout)?;
//! let password = password.trim_end_matches(['\r', '\n']);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! `--json` goes with `list`, `info`, `history`, `trash` and `doctor`.
//!
//! ## Exit codes
//!
//! | Code | Meaning |
//! |---|---|
//! | 0 | Success |
//! | 1 | The credential store failed, or the clipboard did |
//! | 2 | The command line is not valid |
//! | 3 | There is no entry, or no vault, with that name |
//! | 4 | There is already a password with that name |
//! | 5 | A value is not valid |
//! | 6 | A file could not be read or written |
//! | 7 | The vault is locked, or the master password is wrong |
//! | 8 | `audit` found passwords to improve |
//!
//! `run` and `ssh-agent` end with the exit code of the program that they run.
//!
//! ## Environment variables
//!
//! | Variable | What it does |
//! |---|---|
//! | `APPPASS_VAULT` | The vault to work in, if `--vault` does not say another |
//! | `APPPASS_MASTER_PASSWORD` | The master password, for a script that cannot be asked for it. It is taken out of what `run` gives to its program |
//!
//! # What protects your passwords
//!
//! By default, the credential store of your system does, and nothing else. That keeps them from
//! whoever gets your disk and from the other users of the computer, but **not from the programs
//! that run as you**, which can ask the store for them.
//!
//! A master password changes that. What the vault holds is then encrypted with XChaCha20-Poly1305
//! before it is stored, with a key that is kept wrapped with another that Argon2id derives from the
//! master password. It has two limits:
//!
//! - **The names of the entries are not encrypted**: they are the labels of the credential store.
//! - A program that watches you type the master password, or that reads the memory of `apppass`
//!   while the vault is open, is not stopped by it.
//!
//! `apppass` has no telemetry and does not look for updates. It connects to another computer only
//! for `audit --leaked`. The
//! [security model](https://github.com/stescobedo92/apppass#security-model) says all of
//! this in full, and [SECURITY.md](https://github.com/stescobedo92/apppass/blob/main/SECURITY.md)
//! how to report a problem.
//!
//! # Features
//!
//! | Feature | Default | What it adds |
//! |---|---|---|
//! | `console` | yes | The command line |
//! | `tui` | yes | The interactive interface |
//! | `test-store` | no | Keeps everything in plain files instead of in the credential store. It is for the tests of this project: **never use it with real passwords** |
//!
//! With only one of the first two the program is smaller:
//!
//! ```sh
//! cargo install apppass --locked --no-default-features --features console
//! ```
//!
//! # The library
//!
//! [`run`] is the only thing exported, and `src/main.rs` only calls it. The modules work on the
//! credential store of whoever runs them, so they are not offered as an API for other programs to
//! call: a program that wants a password runs `apppass`, as [above](#in-scripts-and-other-programs).
//!
//! To read the code, start with these three. All of them are private:
//!
//! | Module | What there is in it |
//! |---|---|
//! | `app` | The vault and what can be done with it. Only `app::store` reaches the credential store |
//! | `cli` | The command line. A command that has an option that does the same is turned into it |
//! | `ui` | The interactive interface |

// A password manager has no business doing pointer arithmetic. Unsafe code is refused by the
// compiler everywhere except in the two reviewed functions that carry their own exemption
// (`app::clipboard::keep_standard_streams_out_of_children` and
// `app::run::leave_interruptions_to_the_program`). A test counts the exemptions.
#![deny(unsafe_code)]

// `app` is shared by the command line and the TUI. A build with only one of them uses only
// part of it, which is not a defect worth a warning.
#[cfg_attr(not(all(feature = "console", feature = "tui")), allow(dead_code))]
mod app;

#[cfg(feature = "console")]
mod cli;

#[cfg(feature = "tui")]
mod ui;

/// Runs the program with the arguments of this process, and returns the exit code to end it with.
///
/// It is all that `main` has to do:
///
/// ```no_run
/// std::process::exit(apppass::run());
/// ```
///
/// What each code means is in [the page of the crate](crate#exit-codes).
///
/// It is written to be the whole of a program and not a part of one:
///
/// - It reads the arguments and the environment by itself, writes to standard output and standard
///   error, and may ask something at the terminal.
/// - It may end the process instead of returning, as it does after `--help` and after a command
///   line that is not valid.
/// - It works on the credential store of whoever runs it.
/// - It starts the executable of this process again to clear the clipboard and to keep a vault
///   unlocked, so it has to be called before anything else in `main`.
///
/// Without the `console` feature it opens the interactive interface, whatever the arguments are.
/// Without that one either there is nothing to run, and it returns 1.
pub fn run() -> i32 {
    // The clipboard helper is this same program started with an internal flag. It is
    // recognised before anything else and never touches the vault.
    let mut arguments = std::env::args().skip(1);
    if arguments.next().as_deref() == Some(app::clipboard::HELPER_FLAG) {
        let clear_after =
            arguments.next().and_then(|seconds| seconds.parse().ok()).unwrap_or(app::clipboard::DEFAULT_CLEAR_AFTER);
        return app::clipboard::run_helper(clear_after);
    }

    // The process that keeps a vault unlocked is also this same program.
    let mut arguments = std::env::args().skip(1);
    if arguments.next().as_deref() == Some(app::session::HELPER_FLAG) {
        return app::session::run_helper(arguments.next().and_then(|seconds| seconds.parse().ok()).unwrap_or(0));
    }

    #[cfg(feature = "console")]
    {
        cli::run()
    }

    #[cfg(all(not(feature = "console"), feature = "tui"))]
    {
        if let Err(error) = app::vaults::select_asked(None) {
            eprintln!("Error: {error}");
            return error.exit_code();
        }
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
