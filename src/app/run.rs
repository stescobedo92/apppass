//! Running another program with secrets in its environment: `apppass run --env NAME=ENTRY`.
//!
//! Programs take their secrets from environment variables, and the usual place to keep those
//! is a `.env` file in plain text next to the code. Here the file, if there is one, says
//! which entry each variable takes its value from, and can be shared. The values go from the
//! vault to the environment of the program that needs them, and nowhere else: not to a file,
//! nor to the command line, nor to the environment of the shell.
//!
//! The program gets the environment of this process without the master password that a script
//! may have put in it.

use crate::app::display::printable;
use crate::app::error::{AppError, AppResult};
use crate::app::{fields, index, password};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;
use zeroize::Zeroizing;

/// A variable for the program and where its value is: the password of an entry, or one of
/// its secrets if it is written `ENTRY#SECRET`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wanted {
    pub variable: String,
    pub source: String,
    /// The file and the line it was read from, if it was.
    pub line: Option<(String, usize)>,
}

/// Parses `VARIABLE=ENTRY`.
///
/// # Errors
///
/// [`AppError::InvalidInput`] if it is not that, or if the variable has a name that programs
/// could not read.
pub fn parse_wanted(text: &str) -> AppResult<Wanted> {
    let (variable, source) = text.split_once('=').ok_or_else(|| {
        AppError::InvalidInput(format!(
            "'{}' does not say where a variable takes its value from: write VARIABLE=ENTRY or VARIABLE=ENTRY#SECRET",
            printable(text)
        ))
    })?;
    let (variable, source) = (variable.trim(), source.trim());
    let mut letters = variable.chars();
    let valid = letters.next().is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && letters.all(|letter| letter.is_ascii_alphanumeric() || letter == '_');
    if !valid {
        return Err(AppError::InvalidInput(format!(
            "'{}' is not the name of an environment variable: use letters, digits and '_'",
            printable(variable)
        )));
    }
    if source.is_empty() {
        return Err(AppError::InvalidInput(format!("nothing is said about where '{variable}' takes its value from")));
    }
    Ok(Wanted { variable: variable.to_string(), source: source.to_string(), line: None })
}

/// Reads a file with a `VARIABLE=ENTRY` on each line. Empty lines and those that start with
/// `#` say nothing, and `export` before a variable is allowed, as in the files it replaces.
///
/// # Errors
///
/// [`AppError::File`] if it cannot be read; [`AppError::InvalidInput`] naming the first line
/// that is not valid.
pub fn read_file(path: &str) -> AppResult<Vec<Wanted>> {
    let text = std::fs::read_to_string(path).map_err(|error| AppError::file(path, error))?;
    let mut wanted = Vec::new();
    for (number, line) in text.trim_start_matches('\u{feff}').lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        // A file of the kind that this replaces has the secrets themselves in it: the line is
        // not repeated in the message.
        let parsed = parse_wanted(line).map_err(|_| {
            AppError::InvalidInput(format!(
                "line {} of '{}' is not VARIABLE=ENTRY or VARIABLE=ENTRY#SECRET",
                number + 1,
                printable(path)
            ))
        })?;
        wanted.push(Wanted { line: Some((path.to_string(), number + 1)), ..parsed });
    }
    Ok(wanted)
}

/// Reads from the vault the value of every variable. If a variable is asked for twice, the
/// last one counts.
///
/// # Errors
///
/// Those of reading an entry. Nothing is run with some of its secrets missing.
pub fn values_of(wanted: &[Wanted]) -> AppResult<Vec<(String, Zeroizing<String>)>> {
    let listed = index::load()?;
    let mut values: Vec<(String, Zeroizing<String>)> = Vec::new();
    for Wanted { variable, source, line } in wanted {
        // The name of an entry can have a '#' of its own, and then it is that entry.
        let value = match source.rsplit_once('#') {
            Some((name, field)) if listed.get(source).is_none() => fields::get(name, field),
            _ => password::get_password_for_specify_app(source),
        }
        .map(Zeroizing::new)
        .map_err(|error| match (line, error) {
            // `DB_PASS=hunter2` is also a line, of a file that has the secrets themselves: what
            // was not found is not repeated.
            (Some((file, number)), AppError::NotFound(_) | AppError::Unlisted(_) | AppError::InvalidInput(_)) => {
                AppError::NotForVariable { variable: variable.clone(), file: file.clone(), line: *number }
            }
            (_, error) => error,
        })?;
        if value.contains('\0') {
            return Err(AppError::InvalidInput(format!(
                "the value of '{variable}' cannot be put in an environment variable"
            )));
        }
        values.retain(|(known, _)| known != variable);
        values.push((variable.clone(), value));
    }
    Ok(values)
}

/// The command that runs `program` with `arguments` and with `values` in its environment.
///
/// # Errors
///
/// [`AppError::File`] if there is no such program.
pub fn command(
    program: &OsString,
    arguments: &[OsString],
    values: &[(String, Zeroizing<String>)],
) -> AppResult<Command> {
    command_found_in(std::env::var_os("PATH"), program, arguments, values)
}

/// Like [`command`], with the program looked for in the directories of `path`.
///
/// # Errors
///
/// [`AppError::File`] if there is no such program.
pub fn command_found_in(
    path: Option<OsString>,
    program: &OsString,
    arguments: &[OsString],
    values: &[(String, Zeroizing<String>)],
) -> AppResult<Command> {
    let found = find(program, path, std::env::var_os("PATHEXT")).ok_or_else(|| {
        AppError::file(
            &program.to_string_lossy(),
            std::io::Error::new(std::io::ErrorKind::NotFound, "there is no program called like that"),
        )
    })?;
    let mut command = Command::new(found);
    command.args(arguments).envs(values.iter().map(|(variable, value)| (variable, value.as_str())));
    // After the values: whatever was asked for, the master password does not go.
    crate::app::lock::keep_from(&mut command);
    Ok(command)
}

/// The file that `program` stands for.
///
/// On Windows the standard library finds `name.exe` and nothing else, while a shell also finds
/// `name.cmd` and the other endings in `PATHEXT`; `npm`, for one, is `npm.cmd`. A name with a
/// directory in it is looked for only there, and one without it never in the current
/// directory, where someone else may have left a program called like that.
#[cfg(windows)]
fn find(program: &OsString, path: Option<OsString>, endings: Option<OsString>) -> Option<PathBuf> {
    let asked = Path::new(program);
    let endings: Vec<String> = endings
        .and_then(|endings| endings.into_string().ok())
        .unwrap_or_else(|| ".COM;.EXE;.BAT;.CMD".to_string())
        .split(';')
        .filter(|ending| ending.starts_with('.'))
        // The others are run by another program, which the standard library does not look for.
        .filter(|ending| [".com", ".exe", ".bat", ".cmd"].iter().any(|known| ending.eq_ignore_ascii_case(known)))
        .map(String::from)
        .collect();
    let complete = |base: &Path| {
        let has_ending = base.extension().is_some_and(|ending| {
            endings.iter().any(|known| known[1..].eq_ignore_ascii_case(&ending.to_string_lossy()))
        });
        if has_ending && base.is_file() {
            return Some(base.to_path_buf());
        }
        endings
            .iter()
            .map(|ending| {
                let mut name = base.as_os_str().to_os_string();
                name.push(ending);
                PathBuf::from(name)
            })
            .find(|candidate| candidate.is_file())
    };
    if asked.components().count() > 1 || asked.is_absolute() {
        return complete(asked);
    }
    std::env::split_paths(&path?)
        .filter(|directory| directory.is_absolute())
        .find_map(|directory| complete(&directory.join(asked)))
}

/// Elsewhere the system finds programs the way a shell does.
#[cfg(not(windows))]
fn find(program: &OsString, _path: Option<OsString>, _endings: Option<OsString>) -> Option<PathBuf> {
    Some(Path::new(program).to_path_buf())
}

/// Runs `command` in the place of this process and returns the exit code to end with.
///
/// # Errors
///
/// [`AppError::File`] if it cannot be started.
#[cfg(unix)]
pub fn run(mut command: Command) -> AppResult<i32> {
    use std::os::unix::process::CommandExt;
    let program = command.get_program().to_string_lossy().into_owned();
    // The program takes the place of this one: signals, the terminal and the exit code are
    // its own, and nothing with the secrets stays behind.
    Err(AppError::file(&program, command.exec()))
}

/// Runs `command`, waits for it and returns the exit code to end with. Windows has no way of
/// one program taking the place of another.
///
/// # Errors
///
/// [`AppError::File`] if it cannot be started.
#[cfg(not(unix))]
pub fn run(command: Command) -> AppResult<i32> {
    run_beside(command)
}

/// Runs `command` while this process goes on doing something for it, waits for it and returns
/// the exit code to end with.
///
/// # Errors
///
/// [`AppError::File`] if it cannot be started.
pub fn run_beside(mut command: Command) -> AppResult<i32> {
    let program = command.get_program().to_string_lossy().into_owned();
    let mut child = command.spawn().map_err(|error| AppError::file(&program, error))?;
    leave_interruptions_to_the_program();
    let status = child.wait().map_err(|error| AppError::file(&program, error))?;
    // What a shell says of a program that a signal ended.
    #[cfg(unix)]
    let by_a_signal = std::os::unix::process::ExitStatusExt::signal(&status).map(|signal| 128 + signal);
    #[cfg(not(unix))]
    let by_a_signal = None;
    Ok(status.code().or(by_a_signal).unwrap_or(1))
}

/// Makes this process ignore Ctrl-C from now on.
///
/// The console tells every process in it about Ctrl-C. The program decides what to do with it:
/// it may ask something, or take a moment to stop. If this process ended at once, the shell
/// would go on while the program is still using the terminal. It is called once the program
/// has started, because a process that ignores Ctrl-C starts others that ignore it too.
#[cfg(all(windows, not(test)))]
#[allow(unsafe_code)]
fn leave_interruptions_to_the_program() {
    use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;

    // SAFETY: without a function to call, this only sets a flag of this process. It reads and
    // writes no memory of ours, and if it fails nothing changes.
    unsafe {
        SetConsoleCtrlHandler(None, 1);
    }
}

/// The terminal also tells every process in it, by means of signals. One that is attended to
/// does not end the process, and a program that starts from here does not inherit that.
#[cfg(all(unix, not(test)))]
fn leave_interruptions_to_the_program() {
    use signal_hook::consts::{SIGINT, SIGQUIT};
    for signal in [SIGINT, SIGQUIT] {
        let _ = signal_hook::flag::register(signal, Default::default());
    }
}

#[cfg(test)]
fn leave_interruptions_to_the_program() {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::index::Kind;
    use crate::app::keyring::create_password;
    use crate::app::teststore::{memory, TempPath};

    fn wanted(variable: &str, source: &str) -> Wanted {
        Wanted { variable: variable.into(), source: source.into(), line: None }
    }

    /// What a file asks for, without where each line is.
    fn read(file: &TempPath) -> Vec<Wanted> {
        read_file(file.as_str()).unwrap().into_iter().map(|wanted| Wanted { line: None, ..wanted }).collect()
    }

    #[test]
    fn a_variable_says_which_entry_its_value_comes_from() {
        assert_eq!(parse_wanted("DB_PASS=postgres").unwrap(), wanted("DB_PASS", "postgres"));
        assert_eq!(parse_wanted(" _x1 = my bank#pin ").unwrap(), wanted("_x1", "my bank#pin"));
        assert_eq!(parse_wanted("A=b=c").unwrap(), wanted("A", "b=c"), "the name of an entry can have one");
        for text in ["", "DB_PASS", "=postgres", "DB_PASS=", "1X=a", "A B=c", "A-B=c", "Ñ=c", "A\0=c"] {
            assert!(matches!(parse_wanted(text), Err(AppError::InvalidInput(_))), "'{text}' was accepted");
        }
    }

    #[test]
    fn a_file_has_one_on_each_line() {
        let file = TempPath::new("env");
        std::fs::write(file.as_str(), "\u{feff}# the database\r\nDB_PASS=postgres\r\n\r\nexport API=site#api key\r\n")
            .unwrap();
        assert_eq!(read(&file), [wanted("DB_PASS", "postgres"), wanted("API", "site#api key")]);

        std::fs::write(file.as_str(), "DB_PASS=postgres\nhunter2-is-the-password\n").unwrap();
        match read_file(file.as_str()) {
            Err(AppError::InvalidInput(why)) => {
                assert!(why.contains("line 2") && !why.contains("hunter2"), "it repeats what may be a secret: {why}")
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_file_with_the_secrets_themselves_is_not_repeated_when_it_is_used_by_mistake() {
        memory::fresh();
        create_password("site", "x-s3cret", Kind::Custom).unwrap();
        let file = TempPath::new("old-env");
        for line in ["DB_PASS=hunter2", "DB_PASS=hunter2#hunter2", "DB_PASS=site#hunter2"] {
            std::fs::write(file.as_str(), format!("\n{line}\n")).unwrap();

            let error = values_of(&read_file(file.as_str()).unwrap()).map(|_| ()).unwrap_err();

            assert_eq!(error.exit_code(), 3, "{line}");
            let said = error.to_string();
            assert!(said.contains("DB_PASS") && said.contains("line 2") && !said.contains("hunter2"), "{said}");
        }
    }

    #[test]
    fn the_values_come_from_passwords_and_from_secrets() {
        memory::fresh();
        create_password("postgres", "db-s3cret", Kind::Custom).unwrap();
        create_password("c#", "sharp-s3cret", Kind::Custom).unwrap();
        fields::set("postgres", "api key", "key-s3cret").unwrap();

        let values = values_of(&[
            wanted("A", "postgres"),
            wanted("B", "postgres#api key"),
            wanted("C", "c#"),
            wanted("A", "c#"),
        ])
        .unwrap();

        let values: Vec<(&str, &str)> = values.iter().map(|(name, value)| (name.as_str(), value.as_str())).collect();
        assert_eq!(values, [("B", "key-s3cret"), ("C", "sharp-s3cret"), ("A", "sharp-s3cret")]);
        assert!(matches!(values_of(&[wanted("A", "nothing")]), Err(AppError::NotFound(_))));
        assert!(matches!(values_of(&[wanted("A", "postgres#nothing")]), Err(AppError::InvalidInput(_))));
    }

    #[test]
    fn the_program_does_not_get_the_master_password_even_if_it_is_asked_for() {
        let program = std::env::current_exe().unwrap().into_os_string();
        let master = crate::app::lock::MASTER_PASSWORD_VARIABLE;

        let command = command(&program, &[], &[(master.to_string(), Zeroizing::new("x".to_string()))]).unwrap();

        assert!(command.get_envs().any(|(name, value)| name == master && value.is_none()));
    }

    #[cfg(windows)]
    #[test]
    fn a_program_is_found_the_way_a_shell_finds_it_but_never_where_it_is_run() {
        let folder = TempPath::new("programs");
        std::fs::create_dir(folder.as_str()).unwrap();
        let at = |name: &str| Path::new(folder.as_str()).join(name);
        for name in ["npm", "npm.cmd", "tool.exe", "script.ps1"] {
            std::fs::write(at(name), "").unwrap();
        }
        let look = |program: &str| {
            find(&program.into(), Some(folder.as_str().into()), Some(".COM;.EXE;.BAT;.CMD;.PS1".into()))
                .map(|found| found.file_name().unwrap().to_string_lossy().to_lowercase())
        };

        assert_eq!(look("npm").as_deref(), Some("npm.cmd"), "not the script for other systems next to it");
        assert_eq!(look("tool").as_deref(), Some("tool.exe"));
        assert_eq!(look("TOOL.EXE").as_deref(), Some("tool.exe"));
        assert_eq!(look("script"), None, "it is not a program by itself");
        assert_eq!(look("nothing"), None);
        // A relative directory in PATH depends on where the command is run.
        assert_eq!(find(&"npm".into(), Some(".".into()), None), None);
        assert!(find(&at("npm").into_os_string(), None, None).is_some(), "with its directory");
    }
}
