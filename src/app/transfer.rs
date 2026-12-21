//! Exporting passwords to a file and importing them back.
//!
//! The file is CSV as defined by RFC 4180.
//!
//! * The current format starts with the header row
//!   `application,password,username,url,notes,tags`. A value that a spreadsheet would run as
//!   a formula (it starts with `=`, `+`, `-`, `@`, a tab or a carriage return) is written
//!   with a leading apostrophe, and so is a value that itself starts with an apostrophe,
//!   which makes the mark unambiguous. Importing removes it. Tags share one cell, separated
//!   by commas, and notes keep their line breaks inside a quoted cell.
//! * A file that starts with `application,password` was written before entries had details.
//!   Its values are marked the same way.
//! * A file without a header is an export from 1.x, with two columns where every value is
//!   literal.
//!
//! An export is a plain-text copy of the vault. It never replaces an existing file unless
//! asked, and it is all or nothing: if any password cannot be read, no file is written.
//!
//! With a passphrase the same content is written encrypted (see [`crate::app::envelope`]),
//! and an import asks for the passphrase to read it back.
//!
//! Who can read the file depends on the platform. On Unix it is created with mode 0600,
//! readable only by its owner wherever it is. On Windows a file gets the permissions of the
//! folder it is created in, so they are cut down to its owner while the file is still empty;
//! where that cannot be done (a drive without permissions, for instance) the user is told
//! instead of being promised a privacy the file does not have.
//!
//! An import also reads what other password managers and browsers export (see
//! [`crate::app::foreign`]): the columns are recognised by their names.
//!
//! An import is planned before it is applied: the whole file is read and validated, and
//! every name is checked against the vault, before a single password is written. A file with
//! any problem imports nothing.

use crate::app::details::{parse_tags, DetailsChange};
use crate::app::display::printable;
use crate::app::error::{AppError, AppResult};
use crate::app::foreign::{self, Columns};
use crate::app::index::Kind;
use crate::app::{envelope, keyring, names, seal};
use std::collections::HashSet;
use zeroize::Zeroizing;

/// First row of a file in the current format.
pub const HEADER: [&str; 6] = ["application", "password", "username", "url", "notes", "tags"];

/// First row of a file written before entries had details.
const HEADER_WITHOUT_DETAILS: [&str; 2] = ["application", "password"];

/// How many problems of a file are spelled out before summarising the rest.
const PROBLEMS_SHOWN: usize = 8;

/// What to do with a row whose application already has a password in the vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnConflict {
    /// Import nothing at all and report the conflicts. The default.
    Fail,
    /// Keep the password in the vault and import the other rows.
    Skip,
    /// Replace the password in the vault with the one in the file.
    Overwrite,
}

impl OnConflict {
    /// Parses the value of `--on-conflict`.
    pub fn parse(text: &str) -> AppResult<Self> {
        match text {
            "fail" => Ok(OnConflict::Fail),
            "skip" => Ok(OnConflict::Skip),
            "overwrite" => Ok(OnConflict::Overwrite),
            other => Err(AppError::InvalidInput(format!(
                "'{}' is not a way to resolve conflicts: use fail, skip or overwrite",
                printable(other)
            ))),
        }
    }
}

struct Row {
    name: String,
    password: String,
    /// What the file says about the application. A cell that is empty, or a column the file
    /// does not have, leaves that detail as it is.
    details: DetailsChange,
    /// Whether the vault already has a password under this name.
    exists: bool,
}

/// A validated file, with every row classified against the vault. Nothing has been written.
pub struct ImportPlan {
    rows: Vec<Row>,
    /// Rows left out because they have no password: other managers export notes, cards and
    /// identities in the same file.
    pub without_password: usize,
    /// The columns that were recognised, when the file was written by another program.
    pub recognised: Option<String>,
    /// Whether the file was encrypted, and so could only have been written by someone who
    /// has its passphrase.
    pub encrypted: bool,
}

impl ImportPlan {
    /// Applications in the file that the vault does not have.
    pub fn new_names(&self) -> Vec<&str> {
        self.rows.iter().filter(|row| !row.exists).map(|row| row.name.as_str()).collect()
    }

    /// Applications in the file that already have a password in the vault.
    pub fn conflicting_names(&self) -> Vec<&str> {
        self.rows.iter().filter(|row| row.exists).map(|row| row.name.as_str()).collect()
    }
}

/// What an import did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ImportSummary {
    pub created: usize,
    pub replaced: usize,
    pub skipped: usize,
    /// Rows of the file that were left out because they have no password.
    pub without_password: usize,
    /// The columns that were recognised, when the file was written by another program.
    pub recognised: Option<String>,
    /// Whether the file was encrypted.
    pub encrypted: bool,
}

/// What an export did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ExportSummary {
    /// Passwords written to the file. Zero means the vault had nothing to export and no file
    /// was created.
    pub exported: usize,
    /// Temporary passwords, which are deliberately not exported: an import would turn them
    /// into permanent ones.
    pub temporary_left_out: usize,
    /// Whether the file is encrypted with a passphrase.
    pub encrypted: bool,
    /// Whether the file was left readable only by its owner.
    pub private: bool,
}

/// Puts an apostrophe before a value that a spreadsheet would run as a formula, or that
/// already starts with an apostrophe. [`restore`] undoes it.
fn protect(value: &str) -> std::borrow::Cow<'_, str> {
    if value.starts_with(['=', '+', '-', '@', '\t', '\r', '\'']) {
        format!("'{value}").into()
    } else {
        value.into()
    }
}

/// Exports every permanent password to `path`.
///
/// # Errors
///
/// [`AppError::Inconsistent`] if a listed application has no password in the credential
/// store, and [`AppError::Store`] if the store cannot be read: in both cases no file is
/// written, because a backup that silently lacks entries is worse than none.
/// [`AppError::File`] if `path` exists and `force` is false, or cannot be written.
/// [`AppError::InvalidInput`] if `passphrase` is too short to protect the file.
///
/// With a `passphrase` the file is encrypted with it; without one it is plain text.
pub fn export_passwords(path: &str, force: bool, passphrase: Option<&str>) -> AppResult<ExportSummary> {
    // Refused before the vault is read: a passphrase that protects nothing exports nothing.
    if let Some(passphrase) = passphrase {
        seal::check_new_password("passphrase", passphrase)?;
    }
    let mut summary = ExportSummary::default();
    let mut rows: Vec<[String; 6]> = Vec::new();
    let mut without_password: Vec<String> = Vec::new();

    keyring::purge_expired();
    for (record, password) in keyring::records_with_passwords()? {
        if record.kind == Kind::Temporary {
            summary.temporary_left_out += 1;
            continue;
        }
        match password {
            Some(password) => {
                let details = record.details;
                rows.push([record.name, password, details.username, details.url, details.notes, details.tags.join(",")])
            }
            None => without_password.push(record.name),
        }
    }
    if !without_password.is_empty() {
        return Err(AppError::Inconsistent(format!(
            "nothing was exported: these applications are listed but have no password in the \
             credential store: {}. Run `apppass --doctor` to see and repair them",
            without_password.iter().map(|name| printable(name)).collect::<Vec<_>>().join(", ")
        )));
    }
    if rows.is_empty() {
        return Ok(summary);
    }

    let mut writer = csv::WriterBuilder::new().terminator(csv::Terminator::CRLF).from_writer(Vec::new());
    let file_error = |error: std::io::Error| AppError::file(path, error);
    let csv_error = |error: csv::Error| AppError::file(path, std::io::Error::other(error));
    writer.write_record(HEADER).map_err(csv_error)?;
    for row in &rows {
        writer.write_record(row.iter().map(|value| protect(value).into_owned())).map_err(csv_error)?;
    }
    let content = Zeroizing::new(writer.into_inner().map_err(|error| file_error(error.into_error()))?);

    summary.private = match passphrase {
        Some(passphrase) => write_private(path, envelope::seal(&content, passphrase)?.as_bytes(), force),
        None => write_private(path, &content, force),
    }
    .map_err(file_error)?;
    summary.encrypted = passphrase.is_some();
    summary.exported = rows.len();
    Ok(summary)
}

/// Writes `content` to `path` as a file created by this call, and returns whether the file
/// was left readable only by its owner (see the module documentation).
///
/// The content is never written into a file that already existed. Without `replace`, an
/// existing path is an error. With `replace`, the content goes to a new file next to the
/// target, which is then renamed over it: a link at the path is replaced instead of followed,
/// and nobody can be holding the new file open from before.
fn write_private(path: &str, content: &[u8], replace: bool) -> std::io::Result<bool> {
    use std::path::Path;

    if !replace {
        return create_and_write(Path::new(path), content).map_err(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                std::io::Error::new(error.kind(), "the file already exists; use --force to replace it")
            } else {
                error
            }
        });
    }

    let target = Path::new(path);
    let directory = target.parent().filter(|dir| !dir.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let name = target
        .file_name()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "the path does not name a file"))?;
    // An unpredictable name, created exclusively: nothing can be waiting at that path.
    let suffix = crate::app::password::random_alphanumeric(16);
    let temporary = directory.join(format!(".{}.{suffix}.tmp", name.to_string_lossy()));

    // The renamed file keeps the permissions it was created with.
    let private = create_and_write(&temporary, content)?;
    std::fs::rename(&temporary, target).inspect_err(|_| {
        let _ = std::fs::remove_file(&temporary);
    })?;
    Ok(private)
}

/// Creates `path`, which must not exist, makes it private to its owner and writes `content`
/// to it. Returns whether it could be made private. A file that could not be written
/// completely is removed.
fn create_and_write(path: &std::path::Path, content: &[u8]) -> std::io::Result<bool> {
    use std::io::Write;

    let (mut file, private) = create_private(path)?;
    let written = file.write_all(content).and_then(|()| file.sync_all());
    if written.is_err() {
        drop(file);
        let _ = std::fs::remove_file(path);
    }
    written.map(|()| private)
}

/// Creates `path`, which must not exist, open for writing and private to its owner. Returns
/// the open file and whether it could be made private.
///
/// On Unix the file is created with mode 0600, so it is private from its first instant. On
/// Windows it is created with the permissions of its folder, which are cut down right after.
/// What would defeat that is a handle opened in between: it keeps the access it was opened
/// with, whatever the permissions become. So the file is opened without sharing, and until
/// the returned handle is closed nobody else can open it to read or to write.
fn create_private(path: &std::path::Path) -> std::io::Result<(std::fs::File, bool)> {
    let mut options = std::fs::OpenOptions::new();
    // `create_new` fails if anything is at the path, including a link.
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(0);
    }
    let file = options.open(path)?;
    let private = owner_only::restrict(path);
    Ok((file, private))
}

/// Leaving a file readable only by its owner.
#[cfg(unix)]
mod owner_only {
    /// The file was created with mode 0600, which is already that.
    pub fn restrict(_path: &std::path::Path) -> bool {
        true
    }
}

/// Leaving a file readable only by its owner.
#[cfg(not(any(unix, windows)))]
mod owner_only {
    /// Nothing is known about permissions here, so nothing is promised.
    pub fn restrict(_path: &std::path::Path) -> bool {
        false
    }
}

/// Leaving a file readable only by its owner, on Windows.
///
/// A new file has the permissions of its folder, and changing them is an operating-system
/// call that safe Rust does not offer. `icacls`, the tool that ships with Windows for this,
/// is run instead, by its full path in the system directory so that nothing in the current
/// directory or in `PATH` can take its place.
#[cfg(windows)]
mod owner_only {
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};

    /// "OWNER RIGHTS": whoever owns the file, which is who created it.
    const OWNER: &str = "*S-1-3-4";
    /// Most accounts that are removed from a file before giving up.
    const MOST_ACCOUNTS: usize = 16;

    fn icacls(path: &Path) -> Command {
        let system_root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .filter(|root| root.is_absolute())
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let mut command = Command::new(system_root.join("System32").join("icacls.exe"));
        command.arg(path).stdin(Stdio::null()).stderr(Stdio::null());
        crate::app::lock::keep_from(&mut command);
        command
    }

    fn done(command: &mut Command) -> bool {
        command.stdout(Stdio::null()).status().is_ok_and(|status| status.success())
    }

    /// Who has access to `path` and which, as `icacls` lists it: one entry per line, the
    /// first after the path, each ending in rights such as `(F)` or `(I)(RX)`. `None` if the
    /// listing could not be had or read.
    fn access(path: &Path) -> Option<Vec<(String, String)>> {
        let output = icacls(path).output().ok().filter(|output| output.status.success())?;
        let listing = String::from_utf8_lossy(&output.stdout);
        let shown_path = path.to_string_lossy();
        let mut entries = Vec::new();
        for (number, line) in listing.lines().enumerate() {
            let line = if number == 0 { line.strip_prefix(shown_path.as_ref())? } else { line };
            // The rights start at the last ":(" of the line; an account name has none.
            if let Some(at) = line.rfind(":(") {
                entries.push((line[..at].trim().to_string(), line[at + 1..].trim().to_string()));
            }
        }
        Some(entries)
    }

    /// Leaves `path` accessible to its owner alone, and returns whether that is how it is
    /// afterwards: the result is read back, not assumed.
    pub fn restrict(path: &Path) -> bool {
        // What the folder gives to others goes first.
        if !done(icacls(path).arg("/inheritance:r")) {
            return false;
        }
        // Then whatever was granted on the file itself, account by account.
        let Some(accounts) = access(path) else {
            return false;
        };
        for (account, _) in accounts.iter().take(MOST_ACCOUNTS) {
            // An account that could not be resolved is listed by its identifier, which is
            // written with an asterisk to be taken as one.
            let who = if account.starts_with("S-1-") { format!("*{account}") } else { account.clone() };
            if !done(icacls(path).args(["/remove", &who])) {
                return false;
            }
        }
        if !done(icacls(path).args(["/grant:r", &format!("{OWNER}:(F)")])) {
            return false;
        }
        access(path).is_some_and(|entries| entries.len() == 1 && entries[0].1 == "(F)")
    }
}

/// Removes the apostrophe the current format puts before a value that a spreadsheet would
/// otherwise run as a formula.
fn restore(value: &str) -> &str {
    value.strip_prefix('\'').unwrap_or(value)
}

/// The line of the file, counting from 1, on which the record that the reader places at
/// `byte` begins.
///
/// The reader's own line count is one short for every record after a CRLF: it notes where a
/// record starts before it has consumed the line feed that ended the previous one. Files
/// written by apppass end their rows with CRLF, so the count is done here instead.
fn line_of(content: &[u8], byte: u64) -> u64 {
    let reported = usize::try_from(byte).unwrap_or(content.len()).min(content.len());
    let line_breaks_left = content[reported..].iter().take_while(|byte| matches!(byte, b'\r' | b'\n')).count();
    let start = reported + line_breaks_left;
    1 + content[..start].iter().filter(|byte| **byte == b'\n').count() as u64
}

/// Whether `path` is an encrypted export, which needs its passphrase to be read.
///
/// # Errors
///
/// [`AppError::File`] if the file cannot be read.
pub fn is_encrypted(path: &str) -> AppResult<bool> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|error| AppError::file(path, error))?;
    let mut start = Vec::new();
    file.take(64).read_to_end(&mut start).map_err(|error| AppError::file(path, error))?;
    Ok(envelope::is_envelope(&start))
}

/// What the first row of a file says about the rest.
enum Layout {
    /// Written by apppass: this many columns, in the order of [`HEADER`], with the values
    /// marked against spreadsheet formulas.
    Own(usize),
    /// Written by apppass 1.x: no header, two columns, every value literal.
    Legacy,
    /// Written by another program: the columns are where its header says.
    Foreign(Columns),
}

/// Reads and validates `path` and classifies every row against the vault, without writing
/// anything. `passphrase` is what an encrypted file is read with; giving one is also a demand
/// that the file be encrypted.
///
/// # Errors
///
/// [`AppError::File`] if the file cannot be read; [`AppError::InvalidInput`] if it is
/// encrypted and the passphrase is missing or is not its own, or, naming every offending
/// line, if any row is malformed, has an invalid name or an empty password, or repeats a
/// name.
pub fn plan_import(path: &str, passphrase: Option<&str>) -> AppResult<ImportPlan> {
    let stored = std::fs::read(path).map_err(|error| AppError::file(path, error))?;
    let encrypted = envelope::is_envelope(&stored);
    let content = match (encrypted, passphrase) {
        (true, Some(passphrase)) => envelope::open(&stored, passphrase)?,
        (true, None) => {
            return Err(AppError::InvalidInput(format!(
                "'{}' is encrypted: its passphrase is needed to read it",
                printable(path)
            )))
        }
        // A passphrase says that the file is expected to be one that only its holder could
        // have written. A plain file in its place is not that, whatever it contains.
        (false, Some(_)) => {
            return Err(AppError::InvalidInput(format!(
                "'{}' is not encrypted, and an encrypted file was expected: anyone could have written it. \
                 Import it without a passphrase if that is what you mean to do",
                printable(path)
            )))
        }
        (false, None) => Zeroizing::new(stored),
    };
    let mut reader = csv::ReaderBuilder::new().has_headers(false).flexible(true).from_reader(content.as_slice());

    let mut rows: Vec<Row> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut problems: Vec<String> = Vec::new();
    let mut without_password = 0;
    let mut layout = Layout::Legacy;

    for (number, record) in reader.records().enumerate() {
        let record = match record {
            Ok(record) => record,
            Err(error) => {
                problems.push(format!("the file is not valid CSV: {error}"));
                break;
            }
        };
        let line = record.position().map_or(number as u64 + 1, |position| line_of(&content, position.byte()));

        if number == 0 {
            if record.iter().eq(HEADER) || record.iter().eq(HEADER_WITHOUT_DETAILS) {
                layout = Layout::Own(record.len());
                continue;
            }
            if let Some(columns) = Columns::recognise(record.iter()) {
                layout = Layout::Foreign(columns);
                continue;
            }
            // A header that cannot be used must not be imported as if it were an entry.
            if foreign::is_a_header(record.iter()) {
                problems.push(
                    "line 1 is a header, but it has no password column, or none to name each entry by \
                     (name, title or url)"
                        .to_string(),
                );
                break;
            }
        }

        let (name, password, details) = match &layout {
            Layout::Foreign(columns) => {
                let Some(entry) = columns.entry(record.iter()) else {
                    without_password += 1;
                    continue;
                };
                // Another program's file can repeat a name; apppass cannot.
                (foreign::tell_apart(&entry.name, &entry.username, &seen), entry.password, entry.details)
            }
            Layout::Own(_) | Layout::Legacy => {
                let (columns, marked) = match layout {
                    Layout::Own(columns) => (columns, true),
                    _ => (HEADER_WITHOUT_DETAILS.len(), false),
                };
                if record.len() != columns {
                    problems.push(format!(
                        "line {line}: expected {columns} fields ({}), found {}",
                        HEADER[..columns].join(","),
                        record.len()
                    ));
                    continue;
                }
                let cell = |column: usize| match record.get(column) {
                    Some(value) if marked => restore(value),
                    Some(value) => value,
                    None => "",
                };
                // An empty cell says nothing about that detail: it does not clear what the
                // vault has.
                let detail = |column: usize| Some(cell(column)).filter(|value| !value.is_empty()).map(String::from);
                let details = DetailsChange {
                    username: detail(2),
                    url: detail(3),
                    notes: detail(4),
                    tags: detail(5).map(|tags| parse_tags(&tags)),
                };
                (cell(0).to_string(), cell(1).to_string(), details)
            }
        };

        if let Err(error) = names::validate(&name) {
            problems.push(format!("line {line}: {error}"));
        } else if password.is_empty() {
            problems.push(format!("line {line}: the password of '{name}' is empty"));
        } else if !seen.insert(name.clone()) {
            problems.push(format!("line {line}: '{name}' appears more than once"));
        } else {
            match details.validated() {
                Ok(details) => rows.push(Row { name, password, details, exists: false }),
                Err(error) => problems.push(format!("line {line}: '{name}': {error}")),
            }
        }
    }

    if !problems.is_empty() {
        let mut message = format!("'{}' cannot be imported and nothing was changed:", printable(path));
        for problem in problems.iter().take(PROBLEMS_SHOWN) {
            message.push_str("\n  ");
            message.push_str(&printable(problem));
        }
        if problems.len() > PROBLEMS_SHOWN {
            message.push_str(&format!("\n  ... and {} more", problems.len() - PROBLEMS_SHOWN));
        }
        return Err(AppError::InvalidInput(message));
    }

    for row in &mut rows {
        row.exists = keyring::has_password(&row.name)?;
    }
    let recognised = match &layout {
        Layout::Foreign(columns) => Some(columns.describe()),
        _ => None,
    };
    Ok(ImportPlan { rows, without_password, recognised, encrypted })
}

/// Imports the passwords in `path` as custom passwords.
///
/// # Errors
///
/// Every error of [`plan_import`], and [`AppError::ImportConflicts`] when the file names
/// applications that already have a password and `on_conflict` is [`OnConflict::Fail`]. In
/// all of those cases nothing has been written. A credential store that fails half way is
/// reported as [`AppError::Inconsistent`], saying how far the import got.
pub fn import_passwords(path: &str, on_conflict: OnConflict, passphrase: Option<&str>) -> AppResult<ImportSummary> {
    let plan = plan_import(path, passphrase)?;
    if on_conflict == OnConflict::Fail && plan.rows.iter().any(|row| row.exists) {
        return Err(AppError::ImportConflicts(plan.conflicting_names().into_iter().map(String::from).collect()));
    }

    let total = plan.rows.len();
    let mut summary = ImportSummary {
        without_password: plan.without_password,
        recognised: plan.recognised.clone(),
        encrypted: plan.encrypted,
        ..ImportSummary::default()
    };
    for (done, row) in plan.rows.iter().enumerate() {
        let written = match (row.exists, on_conflict) {
            (true, OnConflict::Skip) => {
                summary.skipped += 1;
                continue;
            }
            (true, _) => keyring::save_password(&row.name, &row.password, Kind::Custom)
                .and_then(|()| match row.details.is_empty() {
                    true => Ok(()),
                    false => keyring::change_details(&row.name, row.details.clone()).map(|_| ()),
                })
                .map(|()| true),
            (false, _) => {
                let details = row.details.clone().into_details();
                keyring::create_password_with_details(&row.name, &row.password, Kind::Custom, details).map(|()| false)
            }
        };
        match written {
            Ok(true) => summary.replaced += 1,
            Ok(false) => summary.created += 1,
            Err(error) => {
                return Err(AppError::Inconsistent(format!(
                    "the import stopped at '{}' after {done} of {total} applications: {error}",
                    printable(&row.name)
                )))
            }
        }
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::details::Details;
    use crate::app::error::AppError;
    use crate::app::index::Kind;
    use crate::app::keyring::{get_from_keyring, purge_expired, record_of, records, save_password};
    use crate::app::teststore::{memory, TempPath};

    fn file_with(content: &str) -> TempPath {
        let file = TempPath::new("import.csv");
        std::fs::write(file.as_str(), content).unwrap();
        file
    }

    fn names() -> Vec<String> {
        records().unwrap().into_iter().map(|record| record.name).collect()
    }

    // --- Exporting ------------------------------------------------------------------------

    use crate::app::keyring::{delete_from_keyring, save_temporary};

    fn read(file: &TempPath) -> String {
        std::fs::read_to_string(file.as_str()).unwrap()
    }

    /// Values that broke the 1.x format, which wrote `name,password` without any quoting.
    const AWKWARD: [(&str, &str); 6] = [
        ("with comma", "pa,ss"),
        ("with quote", "pa\"ss\"word"),
        ("with spaces", "  spaced pass  "),
        ("with newline", "first line\nsecond line"),
        ("aws,prod", "comma-in-the-name"),
        ("apostrophe", "'starts with one"),
    ];

    #[test]
    fn an_export_followed_by_an_import_restores_every_password_exactly() {
        memory::fresh();
        for (name, password) in AWKWARD {
            save_password(name, password, Kind::Custom).unwrap();
        }
        let file = TempPath::new("roundtrip.csv");

        let summary = export_passwords(file.as_str(), false, None).unwrap();
        for (name, _) in AWKWARD {
            delete_from_keyring(name).unwrap();
        }
        import_passwords(file.as_str(), OnConflict::Fail, None).unwrap();

        assert_eq!(summary.exported, AWKWARD.len());
        for (name, password) in AWKWARD {
            assert_eq!(get_from_keyring(name).unwrap(), password, "{name}");
        }
    }

    #[test]
    fn line_numbers_are_right_whatever_ends_the_lines() {
        for line_break in ["\n", "\r\n"] {
            let content = ["one,1", "two,2", "", "four,4"].join(line_break);
            let mut reader = csv::ReaderBuilder::new().has_headers(false).from_reader(content.as_bytes());

            let lines: Vec<u64> = reader
                .records()
                .map(|record| line_of(content.as_bytes(), record.unwrap().position().unwrap().byte()))
                .collect();

            assert_eq!(lines, [1, 2, 4], "with {line_break:?}: an empty line is skipped but counted");
        }
    }

    #[test]
    fn the_export_starts_with_the_header_of_the_current_format() {
        memory::fresh();
        save_password("gmail", "s3cret", Kind::Auto).unwrap();
        let file = TempPath::new("header.csv");

        export_passwords(file.as_str(), false, None).unwrap();

        assert_eq!(read(&file), "application,password,username,url,notes,tags\r\ngmail,s3cret,,,,\r\n");
    }

    #[test]
    fn values_a_spreadsheet_would_run_as_formulas_are_neutralised_and_restored_on_import() {
        memory::fresh();
        let dangerous = [("=cmd|calc", "=1+1"), ("+plus", "+SUM(A1)"), ("-minus", "-2+3"), ("@at", "@import")];
        // The details are as much a way into a spreadsheet as the name and the password.
        let details = Details {
            username: "=HYPERLINK(1)".into(),
            url: "+1".into(),
            notes: "-1".into(),
            tags: vec!["@tag".into()],
        };
        for (name, password) in dangerous {
            keyring::create_password_with_details(name, password, Kind::Custom, details.clone()).unwrap();
        }
        let file = TempPath::new("formulas.csv");

        export_passwords(file.as_str(), false, None).unwrap();

        let exported = read(&file);
        for line in exported.lines().skip(1) {
            assert_eq!(line.split(',').count(), HEADER.len(), "{line}");
            for field in line.split(',') {
                let field = field.trim_matches('"');
                assert!(field.starts_with('\''), "a field that looks like a formula is not protected: {line}");
            }
        }
        for (name, _) in dangerous {
            delete_from_keyring(name).unwrap();
        }
        import_passwords(file.as_str(), OnConflict::Fail, None).unwrap();
        for (name, password) in dangerous {
            assert_eq!(get_from_keyring(name).unwrap(), password, "{name}");
            assert_eq!(record_of(name).unwrap().unwrap().details, details, "{name}");
        }
    }

    #[test]
    fn an_existing_file_is_not_replaced_unless_forced() {
        memory::fresh();
        save_password("gmail", "s3cret", Kind::Auto).unwrap();
        let file = TempPath::new("existing.csv");
        std::fs::write(file.as_str(), "something the user wants to keep").unwrap();

        let refused = export_passwords(file.as_str(), false, None);

        assert!(matches!(refused, Err(AppError::File { .. })), "{refused:?}");
        assert_eq!(read(&file), "something the user wants to keep");

        export_passwords(file.as_str(), true, None).unwrap();
        assert!(read(&file).contains("gmail,s3cret"));
    }

    #[test]
    fn an_empty_vault_exports_nothing_and_creates_no_file() {
        memory::fresh();
        let file = TempPath::new("empty.csv");

        let summary = export_passwords(file.as_str(), false, None).unwrap();

        assert_eq!(summary.exported, 0);
        assert!(!std::path::Path::new(file.as_str()).exists());
    }

    #[test]
    fn temporary_passwords_are_left_out_of_the_export() {
        memory::fresh();
        save_password("gmail", "permanent", Kind::Auto).unwrap();
        save_temporary("vpn", "temporary", crate::app::keyring::now() + 600).unwrap();
        let file = TempPath::new("temporary.csv");

        let summary = export_passwords(file.as_str(), false, None).unwrap();

        assert_eq!((summary.exported, summary.temporary_left_out), (1, 1));
        assert!(!read(&file).contains("vpn"));
    }

    #[test]
    fn an_export_that_would_be_incomplete_fails_and_creates_no_file() {
        memory::fresh();
        save_password("gmail", "s3cret", Kind::Auto).unwrap();
        save_password("ghost", "s3cret", Kind::Auto).unwrap();
        crate::app::store::entry(crate::app::SECRET_SERVICE, "ghost").unwrap().delete_credential().unwrap();
        let file = TempPath::new("incomplete.csv");

        let result = export_passwords(file.as_str(), false, None);

        assert!(matches!(result, Err(AppError::Inconsistent(ref why)) if why.contains("ghost")), "{result:?}");
        assert!(!std::path::Path::new(file.as_str()).exists());
    }

    #[test]
    fn forcing_an_export_replaces_the_file_and_leaves_nothing_else_behind() {
        memory::fresh();
        save_password("gmail", "s3cret", Kind::Auto).unwrap();
        let dir = TempPath::new("export-dir");
        std::fs::create_dir(dir.as_str()).unwrap();
        let file = format!("{}/vault.csv", dir.as_str());
        std::fs::write(&file, "an older export").unwrap();

        export_passwords(&file, true, None).unwrap();

        assert!(std::fs::read_to_string(&file).unwrap().contains("gmail,s3cret"));
        let left: Vec<_> = std::fs::read_dir(dir.as_str()).unwrap().map(|entry| entry.unwrap().file_name()).collect();
        assert_eq!(left, ["vault.csv"], "no temporary file may be left next to the export");
    }

    #[cfg(unix)]
    #[test]
    fn forcing_an_export_replaces_a_link_instead_of_writing_through_it() {
        use std::os::unix::fs::PermissionsExt;
        memory::fresh();
        save_password("gmail", "s3cret", Kind::Auto).unwrap();
        let dir = TempPath::new("export-link-dir");
        std::fs::create_dir(dir.as_str()).unwrap();
        let elsewhere = format!("{}/elsewhere.txt", dir.as_str());
        let file = format!("{}/vault.csv", dir.as_str());
        std::fs::write(&elsewhere, "someone else's file").unwrap();
        std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &file).unwrap();

        export_passwords(&file, true, None).unwrap();

        assert_eq!(std::fs::read_to_string(&elsewhere).unwrap(), "someone else's file");
        let exported = std::fs::symlink_metadata(&file).unwrap();
        assert!(exported.file_type().is_file(), "the link is replaced by a regular file");
        assert_eq!(exported.permissions().mode() & 0o777, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn forcing_an_export_over_a_world_readable_file_leaves_a_private_one() {
        use std::os::unix::fs::PermissionsExt;
        memory::fresh();
        save_password("gmail", "s3cret", Kind::Auto).unwrap();
        let file = TempPath::new("was-public.csv");
        std::fs::write(file.as_str(), "old").unwrap();
        std::fs::set_permissions(file.as_str(), std::fs::Permissions::from_mode(0o644)).unwrap();

        export_passwords(file.as_str(), true, None).unwrap();

        let mode = std::fs::metadata(file.as_str()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "mode is {mode:o}");
    }

    #[cfg(unix)]
    #[test]
    fn the_exported_file_is_readable_only_by_its_owner() {
        use std::os::unix::fs::PermissionsExt;
        memory::fresh();
        save_password("gmail", "s3cret", Kind::Auto).unwrap();
        let file = TempPath::new("private.csv");

        export_passwords(file.as_str(), false, None).unwrap();

        let mode = std::fs::metadata(file.as_str()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "mode is {mode:o}");
    }

    // --- Importing ------------------------------------------------------------------------

    #[test]
    fn rows_are_imported_as_custom_passwords() {
        memory::fresh();
        let file = file_with("gmail,first\ngithub,second\n");

        let summary = import_passwords(file.as_str(), OnConflict::Fail, None).unwrap();

        assert_eq!((summary.created, summary.replaced, summary.skipped), (2, 0, 0));
        assert_eq!(get_from_keyring("gmail").unwrap(), "first");
        assert_eq!(record_of("github").unwrap().unwrap().kind, Kind::Custom);
    }

    #[test]
    fn quoted_fields_keep_their_commas_quotes_and_spaces() {
        memory::fresh();
        let file = file_with("site1,\"pa,ss\"\"word\"\nsite2,\"  spaced pass  \"\n\"aws,prod\",x\n");

        import_passwords(file.as_str(), OnConflict::Fail, None).unwrap();

        assert_eq!(get_from_keyring("site1").unwrap(), "pa,ss\"word");
        assert_eq!(get_from_keyring("site2").unwrap(), "  spaced pass  ");
        assert_eq!(get_from_keyring("aws,prod").unwrap(), "x");
    }

    #[test]
    fn a_row_without_exactly_two_fields_stops_the_import_before_anything_is_written() {
        memory::fresh();
        let file = file_with("gmail,first\nsite1,pa,ss\nalone\n");

        let result = import_passwords(file.as_str(), OnConflict::Fail, None);

        let message = result.unwrap_err().to_string();
        assert!(message.contains("line 2") && message.contains("line 3"), "{message}");
        assert!(names().is_empty(), "a file with a bad row imports nothing: {:?}", names());
    }

    #[test]
    fn an_invalid_name_or_an_empty_password_stops_the_import() {
        for content in
            ["gmail,first\n,nameless\n", "gmail,first\nbank,\n", "gmail,first\n\"esc\x1b[2K\",x\n", " padded,x\n"]
        {
            memory::fresh();
            let file = file_with(content);

            let result = import_passwords(file.as_str(), OnConflict::Fail, None);

            assert!(matches!(result, Err(AppError::InvalidInput(_))), "{content:?}: {result:?}");
            assert!(names().is_empty(), "{content:?}");
        }
    }

    #[test]
    fn a_name_repeated_in_the_file_stops_the_import() {
        memory::fresh();
        let file = file_with("gmail,first\ngmail,second\n");

        let result = import_passwords(file.as_str(), OnConflict::Overwrite, None);

        assert!(matches!(result, Err(AppError::InvalidInput(_))), "{result:?}");
        assert!(names().is_empty());
    }

    #[test]
    fn existing_applications_are_not_overwritten_unless_asked() {
        memory::fresh();
        save_password("gmail", "in-use", Kind::Auto).unwrap();
        let file = file_with("gmail,attacker-chosen\nnew-site,x\n");

        let result = import_passwords(file.as_str(), OnConflict::Fail, None);

        assert!(matches!(result, Err(AppError::ImportConflicts(ref names)) if names == &["gmail"]), "{result:?}");
        assert_eq!(get_from_keyring("gmail").unwrap(), "in-use");
        assert_eq!(names(), ["gmail"], "nothing else is imported either");
    }

    #[test]
    fn conflicts_can_be_skipped() {
        memory::fresh();
        save_password("gmail", "in-use", Kind::Auto).unwrap();
        let file = file_with("gmail,from-the-file\nnew-site,x\n");

        let summary = import_passwords(file.as_str(), OnConflict::Skip, None).unwrap();

        assert_eq!((summary.created, summary.replaced, summary.skipped), (1, 0, 1));
        assert_eq!(get_from_keyring("gmail").unwrap(), "in-use");
        assert_eq!(record_of("gmail").unwrap().unwrap().kind, Kind::Auto);
    }

    #[test]
    fn conflicts_can_be_overwritten() {
        memory::fresh();
        save_password("gmail", "in-use", Kind::Auto).unwrap();
        let file = file_with("gmail,from-the-file\nnew-site,x\n");

        let summary = import_passwords(file.as_str(), OnConflict::Overwrite, None).unwrap();

        assert_eq!((summary.created, summary.replaced, summary.skipped), (1, 1, 0));
        assert_eq!(get_from_keyring("gmail").unwrap(), "from-the-file");
    }

    #[test]
    fn a_plan_says_what_an_import_would_do_without_doing_it() {
        memory::fresh();
        save_password("gmail", "in-use", Kind::Auto).unwrap();
        let file = file_with("gmail,from-the-file\nnew-site,x\nother,y\n");

        let plan = plan_import(file.as_str(), None).unwrap();

        assert_eq!(plan.new_names(), ["new-site", "other"]);
        assert_eq!(plan.conflicting_names(), ["gmail"]);
        assert_eq!(names(), ["gmail"]);
        assert_eq!(get_from_keyring("gmail").unwrap(), "in-use");
    }

    #[test]
    fn rows_named_like_old_bookkeeping_are_just_applications() {
        // In 1.x a row `github_otp_expiry,1` scheduled the deletion of github, and a row for
        // `apppass_index` replaced the whole list.
        memory::fresh();
        save_password("github", "in-use", Kind::Auto).unwrap();
        let file = file_with("github_otp_expiry,1\napppass_index,evil\ngithub_type,custom\n");

        import_passwords(file.as_str(), OnConflict::Fail, None).unwrap();
        purge_expired();

        assert_eq!(get_from_keyring("github").unwrap(), "in-use");
        assert_eq!(record_of("github").unwrap().unwrap().kind, Kind::Auto);
        assert_eq!(names(), ["apppass_index", "github", "github_otp_expiry", "github_type"]);
    }

    #[test]
    fn the_header_of_the_current_format_is_not_an_application() {
        memory::fresh();
        let file = file_with("application,password\ngmail,first\n");

        let summary = import_passwords(file.as_str(), OnConflict::Fail, None).unwrap();

        assert_eq!(summary.created, 1);
        assert_eq!(names(), ["gmail"]);
    }

    #[test]
    fn the_current_format_restores_values_that_were_protected_against_spreadsheets() {
        // The current export puts an apostrophe before a value a spreadsheet would run as a
        // formula, and before a value that already starts with an apostrophe.
        memory::fresh();
        let file = file_with("application,password\n'=cmd|calc,'+1+1\nplain,''quoted\n");

        import_passwords(file.as_str(), OnConflict::Fail, None).unwrap();

        assert_eq!(get_from_keyring("=cmd|calc").unwrap(), "+1+1");
        assert_eq!(get_from_keyring("plain").unwrap(), "'quoted");
    }

    #[test]
    fn a_file_without_the_header_is_a_1x_export_and_is_read_literally() {
        memory::fresh();
        let file = file_with("gmail,'starts-with-an-apostrophe\n");

        import_passwords(file.as_str(), OnConflict::Fail, None).unwrap();

        assert_eq!(get_from_keyring("gmail").unwrap(), "'starts-with-an-apostrophe");
    }

    #[test]
    fn an_empty_file_imports_nothing_and_says_so() {
        memory::fresh();
        let file = file_with("");

        let summary = import_passwords(file.as_str(), OnConflict::Fail, None).unwrap();

        assert_eq!((summary.created, summary.replaced, summary.skipped), (0, 0, 0));
    }

    #[test]
    fn a_file_that_cannot_be_read_is_a_file_error() {
        memory::fresh();

        let result = import_passwords("does/not/exist.csv", OnConflict::Fail, None);

        assert!(matches!(result, Err(AppError::File { .. })), "{result:?}");
    }

    // --- An exported file is private from the moment it exists -----------------------------

    #[cfg(windows)]
    #[test]
    fn while_a_file_is_being_written_nobody_else_can_open_it() {
        // Permissions are cut down just after the file is created. A handle opened in between
        // would keep whatever the folder allowed, so until the writer is done there must be
        // no way to get one.
        let file = TempPath::new("exclusive.csv");

        let (writer, private) = create_private(std::path::Path::new(file.as_str())).unwrap();

        let attempt = std::fs::File::open(file.as_str());
        assert!(attempt.is_err(), "the file could be opened while it was being written");
        assert!(private, "and by now it is its owner's alone");
        drop(writer);
        assert!(std::fs::File::open(file.as_str()).is_ok(), "its owner opens it once it is written");
    }

    // --- A passphrase is a demand that the file be encrypted --------------------------------

    #[test]
    fn a_plain_file_is_refused_when_a_passphrase_was_given_for_it() {
        // Whoever gives a passphrase expects a file that only its holder could have written.
        // A plain file in its place must not be taken as if it were that.
        memory::fresh();
        let file = TempPath::new("swapped.csv");
        std::fs::write(file.as_str(), "application,password\r\ngmail,planted\r\n").unwrap();

        let outcome = import_passwords(file.as_str(), OnConflict::Fail, Some("correct horse battery"));

        assert!(
            matches!(outcome, Err(AppError::InvalidInput(ref reason)) if reason.contains("not encrypted")),
            "{outcome:?}"
        );
        assert!(records().unwrap().is_empty(), "nothing was imported");
        assert!(import_passwords(file.as_str(), OnConflict::Fail, None).is_ok(), "without one it is a plain import");
    }

    #[test]
    fn an_import_says_whether_the_file_was_encrypted() {
        memory::fresh();
        save_password("gmail", "s3cret", Kind::Auto).unwrap();
        let (plain, encrypted) = (TempPath::new("said-plain.csv"), TempPath::new("said-encrypted.apppass"));
        export_passwords(plain.as_str(), false, None).unwrap();
        export_passwords(encrypted.as_str(), false, Some("correct horse battery")).unwrap();

        let from_plain = import_passwords(plain.as_str(), OnConflict::Skip, None).unwrap();
        let from_encrypted =
            import_passwords(encrypted.as_str(), OnConflict::Skip, Some("correct horse battery")).unwrap();

        assert!(!from_plain.encrypted && from_encrypted.encrypted);
    }
}
