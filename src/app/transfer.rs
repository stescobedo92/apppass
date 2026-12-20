//! Importing passwords from a file.
//!
//! The file is CSV as defined by RFC 4180 with two columns: application name and password.
//!
//! * The current format starts with the header row `application,password`. Values that a
//!   spreadsheet would run as a formula were written with a leading apostrophe, which is
//!   removed here.
//! * A file without that header is an export from 1.x, where every value is literal.
//!
//! An import is planned before it is applied: the whole file is read and validated, and
//! every name is checked against the vault, before a single password is written. A file with
//! any problem imports nothing.

use crate::app::error::{AppError, AppResult};
use crate::app::index::Kind;
use crate::app::{keyring, names};
use std::collections::HashSet;

/// First row of a file in the current format.
pub const HEADER: [&str; 2] = ["application", "password"];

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
                "'{other}' is not a way to resolve conflicts: use fail, skip or overwrite"
            ))),
        }
    }
}

struct Row {
    name: String,
    password: String,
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

/// Removes the apostrophe the current format puts before a value that a spreadsheet would
/// otherwise run as a formula.
fn restore(value: &str) -> &str {
    value.strip_prefix('\'').unwrap_or(value)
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
    let mut current_format = false;

    for (number, record) in reader.records().enumerate() {
        let record = match record {
            Ok(record) => record,
            Err(error) => {
                problems.push(format!("the file is not valid CSV: {error}"));
                break;
            }
        };
        let line = record.position().map_or(number as u64 + 1, |position| position.line());

        if number == 0 && record.iter().eq(HEADER) {
            current_format = true;
            continue;
        }
        if record.len() != 2 {
            problems.push(format!("line {line}: expected 2 fields (application,password), found {}", record.len()));
            continue;
        }
        let (name, password) = if current_format {
            (restore(&record[0]), restore(&record[1]))
        } else {
            (&record[0], &record[1])
        };

        if let Err(error) = names::validate(name) {
            problems.push(format!("line {line}: {error}"));
        } else if password.is_empty() {
            problems.push(format!("line {line}: the password of '{name}' is empty"));
        } else if !seen.insert(name.to_string()) {
            problems.push(format!("line {line}: '{name}' appears more than once"));
        } else {
            rows.push(Row { name: name.to_string(), password: password.to_string(), exists: false });
        }
    }

    if !problems.is_empty() {
        let mut message = format!("'{path}' cannot be imported and nothing was changed:");
        for problem in problems.iter().take(PROBLEMS_SHOWN) {
            message.push_str("\n  ");
            message.push_str(problem);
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
            (true, _) => keyring::save_password(&row.name, &row.password, Kind::Custom).map(|()| true),
            (false, _) => keyring::create_password(&row.name, &row.password, Kind::Custom).map(|()| false),
        };
        match written {
            Ok(true) => summary.replaced += 1,
            Ok(false) => summary.created += 1,
            Err(error) => {
                return Err(AppError::Inconsistent(format!(
                    "the import stopped at '{}' after {done} of {total} applications: {error}",
                    row.name
                )))
            }
        }
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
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
        for content in ["gmail,first\n,nameless\n", "gmail,first\nbank,\n", "gmail,first\n\"esc\x1b[2K\",x\n", " padded,x\n"] {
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
