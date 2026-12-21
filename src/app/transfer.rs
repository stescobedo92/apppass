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
//! Who can read the file depends on the platform. On Unix it is created with mode 0600,
//! readable only by its owner wherever it is. On Windows a file gets the permissions of the
//! folder it is created in, and restricting them further needs calls that are not available
//! in safe Rust; the user is told so instead of being promised a privacy that would only
//! hold inside their own profile.
//!
//! An import is planned before it is applied: the whole file is read and validated, and
//! every name is checked against the vault, before a single password is written. A file with
//! any problem imports nothing.

use crate::app::details::{parse_tags, DetailsChange};
use crate::app::display::printable;
use crate::app::error::{AppError, AppResult};
use crate::app::index::Kind;
use crate::app::{keyring, names};
use std::collections::HashSet;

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
pub fn export_passwords(path: &str, force: bool) -> AppResult<ExportSummary> {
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
    let content = writer.into_inner().map_err(|error| file_error(error.into_error()))?;

    write_private(path, &content, force).map_err(file_error)?;
    summary.exported = rows.len();
    Ok(summary)
}

/// Writes `content` to `path` as a file created by this call, which on Unix only its owner
/// can read (see the module documentation for other platforms).
///
/// The content is never written into a file that already existed. Without `replace`, an
/// existing path is an error. With `replace`, the content goes to a new file next to the
/// target, which is then renamed over it: a link at the path is replaced instead of followed,
/// and nobody can be holding the new file open from before.
fn write_private(path: &str, content: &[u8], replace: bool) -> std::io::Result<()> {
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

    create_and_write(&temporary, content)?;
    std::fs::rename(&temporary, target).inspect_err(|_| {
        let _ = std::fs::remove_file(&temporary);
    })
}

/// Creates `path`, which must not exist, private to its owner on Unix, and writes `content`
/// to it. A file that could not be written completely is removed.
fn create_and_write(path: &std::path::Path, content: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    let mut options = std::fs::OpenOptions::new();
    // `create_new` fails if anything is at the path, including a link.
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;

    let written = file.write_all(content).and_then(|()| file.sync_all());
    if written.is_err() {
        drop(file);
        let _ = std::fs::remove_file(path);
    }
    written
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

/// Reads and validates `path` and classifies every row against the vault, without writing
/// anything.
///
/// # Errors
///
/// [`AppError::File`] if the file cannot be read; [`AppError::InvalidInput`], naming every
/// offending line, if any row is malformed, has an invalid name or an empty password, or
/// repeats a name.
pub fn plan_import(path: &str) -> AppResult<ImportPlan> {
    let content = std::fs::read(path).map_err(|error| AppError::file(path, error))?;
    let mut reader = csv::ReaderBuilder::new().has_headers(false).flexible(true).from_reader(content.as_slice());

    let mut rows: Vec<Row> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut problems: Vec<String> = Vec::new();
    // What the first row says about the file: how many columns every row has, and whether
    // values carry the apostrophe mark. Without a header it is a 1.x export.
    let (mut columns, mut marked) = (HEADER_WITHOUT_DETAILS.len(), false);

    for (number, record) in reader.records().enumerate() {
        let record = match record {
            Ok(record) => record,
            Err(error) => {
                problems.push(format!("the file is not valid CSV: {error}"));
                break;
            }
        };
        let line = record.position().map_or(number as u64 + 1, |position| line_of(&content, position.byte()));

        if number == 0 && (record.iter().eq(HEADER) || record.iter().eq(HEADER_WITHOUT_DETAILS)) {
            (columns, marked) = (record.len(), true);
            continue;
        }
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
        let (name, password) = (cell(0), cell(1));
        // An empty cell says nothing about that detail: it does not clear what the vault has.
        let detail = |column: usize| Some(cell(column)).filter(|value| !value.is_empty()).map(String::from);
        let details = DetailsChange {
            username: detail(2),
            url: detail(3),
            notes: detail(4),
            tags: detail(5).map(|tags| parse_tags(&tags)),
        }
        .validated();

        if let Err(error) = names::validate(name) {
            problems.push(format!("line {line}: {error}"));
        } else if password.is_empty() {
            problems.push(format!("line {line}: the password of '{name}' is empty"));
        } else if !seen.insert(name.to_string()) {
            problems.push(format!("line {line}: '{name}' appears more than once"));
        } else {
            match details {
                Ok(details) => {
                    rows.push(Row { name: name.to_string(), password: password.to_string(), details, exists: false })
                }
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
    Ok(ImportPlan { rows })
}

/// Imports the passwords in `path` as custom passwords.
///
/// # Errors
///
/// Every error of [`plan_import`], and [`AppError::ImportConflicts`] when the file names
/// applications that already have a password and `on_conflict` is [`OnConflict::Fail`]. In
/// all of those cases nothing has been written. A credential store that fails half way is
/// reported as [`AppError::Inconsistent`], saying how far the import got.
pub fn import_passwords(path: &str, on_conflict: OnConflict) -> AppResult<ImportSummary> {
    let plan = plan_import(path)?;
    if on_conflict == OnConflict::Fail && plan.rows.iter().any(|row| row.exists) {
        return Err(AppError::ImportConflicts(plan.conflicting_names().into_iter().map(String::from).collect()));
    }

    let total = plan.rows.len();
    let mut summary = ImportSummary::default();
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

        let summary = export_passwords(file.as_str(), false).unwrap();
        for (name, _) in AWKWARD {
            delete_from_keyring(name).unwrap();
        }
        import_passwords(file.as_str(), OnConflict::Fail).unwrap();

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

        export_passwords(file.as_str(), false).unwrap();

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

        export_passwords(file.as_str(), false).unwrap();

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
        import_passwords(file.as_str(), OnConflict::Fail).unwrap();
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

        let refused = export_passwords(file.as_str(), false);

        assert!(matches!(refused, Err(AppError::File { .. })), "{refused:?}");
        assert_eq!(read(&file), "something the user wants to keep");

        export_passwords(file.as_str(), true).unwrap();
        assert!(read(&file).contains("gmail,s3cret"));
    }

    #[test]
    fn an_empty_vault_exports_nothing_and_creates_no_file() {
        memory::fresh();
        let file = TempPath::new("empty.csv");

        let summary = export_passwords(file.as_str(), false).unwrap();

        assert_eq!(summary.exported, 0);
        assert!(!std::path::Path::new(file.as_str()).exists());
    }

    #[test]
    fn temporary_passwords_are_left_out_of_the_export() {
        memory::fresh();
        save_password("gmail", "permanent", Kind::Auto).unwrap();
        save_temporary("vpn", "temporary", crate::app::keyring::now() + 600).unwrap();
        let file = TempPath::new("temporary.csv");

        let summary = export_passwords(file.as_str(), false).unwrap();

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

        let result = export_passwords(file.as_str(), false);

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

        export_passwords(&file, true).unwrap();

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

        export_passwords(&file, true).unwrap();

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

        export_passwords(file.as_str(), true).unwrap();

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

        export_passwords(file.as_str(), false).unwrap();

        let mode = std::fs::metadata(file.as_str()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "mode is {mode:o}");
    }

    // --- Importing ------------------------------------------------------------------------

    #[test]
    fn rows_are_imported_as_custom_passwords() {
        memory::fresh();
        let file = file_with("gmail,first\ngithub,second\n");

        let summary = import_passwords(file.as_str(), OnConflict::Fail).unwrap();

        assert_eq!((summary.created, summary.replaced, summary.skipped), (2, 0, 0));
        assert_eq!(get_from_keyring("gmail").unwrap(), "first");
        assert_eq!(record_of("github").unwrap().unwrap().kind, Kind::Custom);
    }

    #[test]
    fn quoted_fields_keep_their_commas_quotes_and_spaces() {
        memory::fresh();
        let file = file_with("site1,\"pa,ss\"\"word\"\nsite2,\"  spaced pass  \"\n\"aws,prod\",x\n");

        import_passwords(file.as_str(), OnConflict::Fail).unwrap();

        assert_eq!(get_from_keyring("site1").unwrap(), "pa,ss\"word");
        assert_eq!(get_from_keyring("site2").unwrap(), "  spaced pass  ");
        assert_eq!(get_from_keyring("aws,prod").unwrap(), "x");
    }

    #[test]
    fn a_row_without_exactly_two_fields_stops_the_import_before_anything_is_written() {
        memory::fresh();
        let file = file_with("gmail,first\nsite1,pa,ss\nalone\n");

        let result = import_passwords(file.as_str(), OnConflict::Fail);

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

            let result = import_passwords(file.as_str(), OnConflict::Fail);

            assert!(matches!(result, Err(AppError::InvalidInput(_))), "{content:?}: {result:?}");
            assert!(names().is_empty(), "{content:?}");
        }
    }

    #[test]
    fn a_name_repeated_in_the_file_stops_the_import() {
        memory::fresh();
        let file = file_with("gmail,first\ngmail,second\n");

        let result = import_passwords(file.as_str(), OnConflict::Overwrite);

        assert!(matches!(result, Err(AppError::InvalidInput(_))), "{result:?}");
        assert!(names().is_empty());
    }

    #[test]
    fn existing_applications_are_not_overwritten_unless_asked() {
        memory::fresh();
        save_password("gmail", "in-use", Kind::Auto).unwrap();
        let file = file_with("gmail,attacker-chosen\nnew-site,x\n");

        let result = import_passwords(file.as_str(), OnConflict::Fail);

        assert!(matches!(result, Err(AppError::ImportConflicts(ref names)) if names == &["gmail"]), "{result:?}");
        assert_eq!(get_from_keyring("gmail").unwrap(), "in-use");
        assert_eq!(names(), ["gmail"], "nothing else is imported either");
    }

    #[test]
    fn conflicts_can_be_skipped() {
        memory::fresh();
        save_password("gmail", "in-use", Kind::Auto).unwrap();
        let file = file_with("gmail,from-the-file\nnew-site,x\n");

        let summary = import_passwords(file.as_str(), OnConflict::Skip).unwrap();

        assert_eq!((summary.created, summary.replaced, summary.skipped), (1, 0, 1));
        assert_eq!(get_from_keyring("gmail").unwrap(), "in-use");
        assert_eq!(record_of("gmail").unwrap().unwrap().kind, Kind::Auto);
    }

    #[test]
    fn conflicts_can_be_overwritten() {
        memory::fresh();
        save_password("gmail", "in-use", Kind::Auto).unwrap();
        let file = file_with("gmail,from-the-file\nnew-site,x\n");

        let summary = import_passwords(file.as_str(), OnConflict::Overwrite).unwrap();

        assert_eq!((summary.created, summary.replaced, summary.skipped), (1, 1, 0));
        assert_eq!(get_from_keyring("gmail").unwrap(), "from-the-file");
    }

    #[test]
    fn a_plan_says_what_an_import_would_do_without_doing_it() {
        memory::fresh();
        save_password("gmail", "in-use", Kind::Auto).unwrap();
        let file = file_with("gmail,from-the-file\nnew-site,x\nother,y\n");

        let plan = plan_import(file.as_str()).unwrap();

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

        import_passwords(file.as_str(), OnConflict::Fail).unwrap();
        purge_expired();

        assert_eq!(get_from_keyring("github").unwrap(), "in-use");
        assert_eq!(record_of("github").unwrap().unwrap().kind, Kind::Auto);
        assert_eq!(names(), ["apppass_index", "github", "github_otp_expiry", "github_type"]);
    }

    #[test]
    fn the_header_of_the_current_format_is_not_an_application() {
        memory::fresh();
        let file = file_with("application,password\ngmail,first\n");

        let summary = import_passwords(file.as_str(), OnConflict::Fail).unwrap();

        assert_eq!(summary.created, 1);
        assert_eq!(names(), ["gmail"]);
    }

    #[test]
    fn the_current_format_restores_values_that_were_protected_against_spreadsheets() {
        // The current export puts an apostrophe before a value a spreadsheet would run as a
        // formula, and before a value that already starts with an apostrophe.
        memory::fresh();
        let file = file_with("application,password\n'=cmd|calc,'+1+1\nplain,''quoted\n");

        import_passwords(file.as_str(), OnConflict::Fail).unwrap();

        assert_eq!(get_from_keyring("=cmd|calc").unwrap(), "+1+1");
        assert_eq!(get_from_keyring("plain").unwrap(), "'quoted");
    }

    #[test]
    fn a_file_without_the_header_is_a_1x_export_and_is_read_literally() {
        memory::fresh();
        let file = file_with("gmail,'starts-with-an-apostrophe\n");

        import_passwords(file.as_str(), OnConflict::Fail).unwrap();

        assert_eq!(get_from_keyring("gmail").unwrap(), "'starts-with-an-apostrophe");
    }

    #[test]
    fn an_empty_file_imports_nothing_and_says_so() {
        memory::fresh();
        let file = file_with("");

        let summary = import_passwords(file.as_str(), OnConflict::Fail).unwrap();

        assert_eq!((summary.created, summary.replaced, summary.skipped), (0, 0, 0));
    }

    #[test]
    fn a_file_that_cannot_be_read_is_a_file_error() {
        memory::fresh();

        let result = import_passwords("does/not/exist.csv", OnConflict::Fail);

        assert!(matches!(result, Err(AppError::File { .. })), "{result:?}");
    }
}
