//! Integration tests for the `apppass` command line.
//!
//! They run the real binary, built with the `test-store` feature, against a throw-away
//! directory. The operating-system credential store is never touched, so the suite is safe to
//! run on a machine that holds a real vault and behaves the same on every platform.
//!
//! Run with: `cargo test --features test-store`
#![cfg(feature = "test-store")]

use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

/// A private credential store and scratch directory for one test.
struct Sandbox {
    dir: PathBuf,
}

impl Sandbox {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "apppass-it-{}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst),
            nanos
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self { dir }
    }

    /// A path inside the sandbox, for files the test asks the binary to read or write.
    fn file(&self, name: &str) -> String {
        self.dir.join(name).to_string_lossy().into_owned()
    }

    /// Runs `apppass` with the given arguments against this sandbox's store.
    fn run(&self, args: &[&str]) -> Output {
        self.run_with_env(&[], args)
    }

    /// Like [`Sandbox::run`], with extra environment variables (used to emulate store failures).
    fn run_with_env(&self, env: &[(&str, &str)], args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_apppass"))
            .args(args)
            .env("APPPASS_TEST_STORE", self.dir.join("store"))
            .envs(env.iter().copied())
            .output()
            .expect("failed to execute apppass")
    }

    /// Starts `apppass` without waiting for it, to run several at the same time.
    fn spawn(&self, args: &[&str]) -> std::process::Child {
        Command::new(env!("CARGO_BIN_EXE_apppass"))
            .args(args)
            .env("APPPASS_TEST_STORE", self.dir.join("store"))
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("failed to start apppass")
    }

    fn stdout(&self, args: &[&str]) -> String {
        String::from_utf8_lossy(&self.run(args).stdout).into_owned()
    }

    /// The password of `name` as a script gets it: `apppass --get name` with its output
    /// captured prints exactly the password. `None` if the command fails.
    fn password_of(&self, name: &str) -> Option<String> {
        let output = self.run(&["--get", name]);
        output.status.success().then(|| stdout_of(&output).trim_end_matches(['\r', '\n']).to_string())
    }

    /// Runs `apppass` as if its output were a terminal, with a file standing in for the
    /// system clipboard (see [`Sandbox::clipboard`]).
    fn at_a_terminal(&self, args: &[&str]) -> Output {
        let clipboard = self.file("clipboard");
        self.run_with_env(&[("APPPASS_TEST_TTY", "1"), ("APPPASS_TEST_CLIPBOARD", &clipboard)], args)
    }

    /// What is on the stand-in clipboard, `None` when it is empty.
    fn clipboard(&self) -> Option<String> {
        std::fs::read_to_string(self.file("clipboard")).ok().filter(|content| !content.is_empty())
    }

    /// Runs `apppass` as if at a terminal (see [`Sandbox::at_a_terminal`]) where the user types
    /// `input` when asked something.
    fn at_a_terminal_answering(&self, args: &[&str], input: &str) -> Output {
        use std::io::Write;
        let mut child = Command::new(env!("CARGO_BIN_EXE_apppass"))
            .args(args)
            .env("APPPASS_TEST_STORE", self.dir.join("store"))
            .env("APPPASS_TEST_TTY", "1")
            .env("APPPASS_TEST_CLIPBOARD", self.file("clipboard"))
            .env("APPPASS_TEST_BROWSER", self.file("browser"))
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("failed to start apppass");
        child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        child.wait_with_output().unwrap()
    }

    /// Runs `apppass` feeding `input` to its standard input.
    fn run_with_input(&self, args: &[&str], input: &str) -> Output {
        self.run_with_env_and_input(&[], args, input)
    }

    fn run_with_env_and_input(&self, env: &[(&str, &str)], args: &[&str], input: &str) -> Output {
        use std::io::Write;
        let mut child = Command::new(env!("CARGO_BIN_EXE_apppass"))
            .args(args)
            .env("APPPASS_TEST_STORE", self.dir.join("store"))
            .envs(env.iter().copied())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("failed to start apppass");
        child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        child.wait_with_output().unwrap()
    }

    /// Removes a credential straight from the store, behind the back of apppass.
    fn remove_directly(&self, service: &str, user: &str) {
        let hex = |text: &str| text.bytes().map(|byte| format!("{byte:02x}")).collect::<String>();
        std::fs::remove_file(self.dir.join("store").join(format!("{}.{}", hex(service), hex(user)))).unwrap();
    }

    /// Writes a credential straight into the store, the way another program (or apppass 1.x)
    /// would have left it. The test store keeps one file per credential, named after the
    /// service and the user in hexadecimal.
    fn store_directly(&self, service: &str, user: &str, value: &str) {
        let hex = |text: &str| text.bytes().map(|byte| format!("{byte:02x}")).collect::<String>();
        let store = self.dir.join("store");
        std::fs::create_dir_all(&store).unwrap();
        std::fs::write(store.join(format!("{}.{}", hex(service), hex(user))), value).unwrap();
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn stdout_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn test_integration_create_and_get_password() {
    let sandbox = Sandbox::new();

    assert!(sandbox.run(&["--app", "gmail"]).status.success(), "failed to create password");

    let password = sandbox.password_of("gmail");
    assert!(password.is_some_and(|p| p.len() == 30), "a 30 character password is returned");
}

#[test]
fn test_integration_create_with_custom_length() {
    let sandbox = Sandbox::new();

    assert!(sandbox.run(&["--app", "github", "--length", "15"]).status.success());

    let password = sandbox.password_of("github").unwrap();
    assert_eq!(password.len(), 15, "password should be 15 characters");
}

#[test]
fn test_integration_delete_password() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());

    let output = sandbox.run(&["--delete", "gmail", "--yes"]);
    assert!(output.status.success(), "failed to delete password");
    assert!(String::from_utf8_lossy(&output.stdout).contains("moved to the trash"));

    assert!(sandbox.password_of("gmail").is_none());
}

#[test]
fn test_integration_update_password_regenerate() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());
    let original = sandbox.password_of("gmail").unwrap();

    assert!(sandbox.run(&["--update", "gmail"]).status.success(), "failed to update password");

    let updated = sandbox.password_of("gmail").unwrap();
    assert_ne!(original, updated, "password should have changed after update");
}

#[test]
fn test_integration_update_password_custom() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());

    let output = sandbox.run_with_input(&["--update-custom", "gmail"], "my_custom_password_123\n");
    assert!(output.status.success(), "failed to update with custom password");

    let retrieved = sandbox.password_of("gmail").unwrap();
    assert_eq!(retrieved, "my_custom_password_123");
}

#[test]
fn test_integration_list_passwords() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());

    let output = sandbox.run(&["--list"]);
    assert!(output.status.success(), "failed to list passwords");
    assert!(String::from_utf8_lossy(&output.stdout).contains("gmail"));
}

#[test]
fn test_integration_memorizable_password() {
    let sandbox = Sandbox::new();

    let output = sandbox.run(&["--memorizable", "blog"]);
    assert!(output.status.success(), "stderr={}", stderr_of(&output));
    assert!(stdout_of(&output).contains("bits"), "the strength is shown: {}", stdout_of(&output));

    let password = sandbox.password_of("blog").unwrap();
    assert!(password.split('-').count() >= 7, "six words and a number: {password}");
}

#[test]
fn a_memorizable_password_accepts_a_number_of_words_within_limits() {
    let sandbox = Sandbox::new();

    assert!(sandbox.run(&["--memorizable", "long", "--words", "8"]).status.success());
    assert!(sandbox.password_of("long").unwrap().split('-').count() >= 9);

    assert_eq!(sandbox.run(&["--memorizable", "short", "--words", "2"]).status.code(), Some(5));
    assert_eq!(sandbox.run(&["--memorizable", "bad", "--words", "many"]).status.code(), Some(5));
    assert_eq!(sandbox.run(&["--get", "short"]).status.code(), Some(3));
}

#[test]
fn doctor_reports_passwords_made_by_the_old_memorizable_generator() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "legacy"]).status.success());
    assert!(sandbox.run_with_input(&["--update-custom", "legacy"], "Tiger-85-Cloud\n").status.success());

    let output = sandbox.run(&["--doctor"]);

    assert_eq!(output.status.code(), Some(1));
    assert!(stdout_of(&output).contains("weak"), "stdout={}", stdout_of(&output));
}

#[test]
fn test_integration_otp_generation() {
    let sandbox = Sandbox::new();

    assert!(sandbox.run(&["--otp", "vpn", "--ttl", "60"]).status.success(), "failed to generate OTP");

    let otp = sandbox.password_of("vpn");
    assert!(otp.is_some_and(|p| !p.is_empty()), "OTP should be retrievable before it expires");
}

#[test]
fn test_integration_duplicate_app_fails() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());

    let output = sandbox.run(&["--app", "gmail"]);

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("already exists"), "should report the duplicate: stderr={stderr}");
}

#[test]
fn test_integration_export_import_workflow() {
    let sandbox = Sandbox::new();
    let export_file = sandbox.file("export.csv");
    assert!(sandbox.run(&["--app", "gmail"]).status.success());
    let original = sandbox.password_of("gmail").unwrap();

    assert!(sandbox.run(&["--export", &export_file]).status.success(), "failed to export");
    assert!(sandbox.run(&["--delete", "gmail", "--yes"]).status.success());
    assert!(sandbox.run(&["--import", &export_file]).status.success(), "failed to import");

    let imported = sandbox.password_of("gmail").unwrap();
    assert_eq!(imported, original, "imported password should match the exported one");
}

#[test]
fn test_integration_version_flag() {
    let sandbox = Sandbox::new();

    let output = sandbox.run(&["--version"]);

    assert!(output.status.success(), "version flag should succeed");
    assert!(String::from_utf8_lossy(&output.stdout).contains("apppass"));
}

#[test]
fn test_integration_help_flag() {
    let sandbox = Sandbox::new();

    let output = sandbox.run(&["--help"]);

    assert!(output.status.success(), "help flag should succeed");
    assert!(String::from_utf8_lossy(&output.stdout).contains("Usage"));
}

#[test]
fn test_integration_multiple_passwords_workflow() {
    let sandbox = Sandbox::new();
    for app in ["alpha", "beta", "gamma"] {
        assert!(sandbox.run(&["--app", app]).status.success(), "failed to create {app}");
    }

    let listed = sandbox.stdout(&["--list"]);
    for app in ["alpha", "beta", "gamma"] {
        assert!(listed.contains(app), "list should contain {app}");
    }

    assert!(sandbox.run(&["--delete", "beta", "--yes"]).status.success());

    let listed = sandbox.stdout(&["--list"]);
    assert!(listed.contains("alpha"), "first app should still exist");
    assert!(!listed.contains("beta"), "deleted app should be gone");
    assert!(listed.contains("gamma"), "last app should still exist");
}

#[test]
fn test_integration_password_is_alphanumeric() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail", "--length", "50"]).status.success());

    let password = sandbox.password_of("gmail").unwrap();

    assert!(password.chars().all(|c| c.is_alphanumeric()));
}

#[test]
fn test_store_build_refuses_to_run_without_a_store_directory() {
    let output = Command::new(env!("CARGO_BIN_EXE_apppass"))
        .arg("--list")
        .env_remove("APPPASS_TEST_STORE")
        .output()
        .expect("failed to execute apppass");

    assert!(!output.status.success(), "a test-store build must never fall back to the real keyring");
    assert!(String::from_utf8_lossy(&output.stderr).contains("APPPASS_TEST_STORE"));
}

// --- Errors: exit codes, the error channel and truthful messages --------------------------

#[test]
fn getting_a_missing_entry_fails_on_stderr_with_the_not_found_code() {
    let sandbox = Sandbox::new();

    let output = sandbox.run(&["--get", "nope"]);

    assert_eq!(output.status.code(), Some(3));
    assert_eq!(stdout_of(&output), "", "nothing a script could mistake for a password");
    assert!(stderr_of(&output).contains("nope"));
}

#[test]
fn creating_a_duplicate_fails_with_the_already_exists_code() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());

    let output = sandbox.run(&["--app", "gmail"]);

    assert_eq!(output.status.code(), Some(4));
    assert!(stderr_of(&output).contains("already exists"));
}

#[test]
fn deleting_and_updating_a_missing_entry_fail_with_the_not_found_code() {
    let sandbox = Sandbox::new();

    assert_eq!(sandbox.run(&["--delete", "nope"]).status.code(), Some(3));
    assert_eq!(sandbox.run(&["--update", "nope"]).status.code(), Some(3));
}

#[test]
fn a_store_failure_is_reported_as_such_and_not_as_a_duplicate() {
    let sandbox = Sandbox::new();

    let output = sandbox.run_with_env(&[("APPPASS_TEST_DENY_READS_OF", "apppass")], &["--app", "gmail"]);

    assert_eq!(output.status.code(), Some(1));
    let stderr = stderr_of(&output);
    assert!(stderr.contains("credential store"), "stderr={stderr}");
    assert!(!stderr.contains("already exists"), "stderr={stderr}");
}

#[test]
fn exporting_to_an_unwritable_path_fails_with_the_file_code_and_names_the_path() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());
    let unwritable = sandbox.file("missing-dir/export.csv");

    let output = sandbox.run(&["--export", &unwritable]);

    assert_eq!(output.status.code(), Some(6));
    assert!(stderr_of(&output).contains("missing-dir"));
}

#[test]
fn importing_a_missing_file_fails_with_the_file_code() {
    let sandbox = Sandbox::new();

    let output = sandbox.run(&["--import", &sandbox.file("does-not-exist.csv")]);

    assert_eq!(output.status.code(), Some(6));
}

// --- The credential store is only reached by the commands that need it --------------------

/// Runs the binary with no store directory at all: a `test-store` build aborts on its first
/// access to the credential store, so success proves the store was never reached.
fn run_without_a_store(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_apppass"))
        .args(args)
        .env_remove("APPPASS_TEST_STORE")
        .output()
        .expect("failed to execute apppass")
}

#[test]
fn help_does_not_touch_the_credential_store() {
    let output = run_without_a_store(&["--help"]);

    assert!(output.status.success(), "stderr={}", stderr_of(&output));
}

#[test]
fn version_does_not_touch_the_credential_store() {
    let output = run_without_a_store(&["--version"]);

    assert!(output.status.success(), "stderr={}", stderr_of(&output));
}

#[test]
fn running_without_arguments_does_not_touch_the_credential_store() {
    let output = run_without_a_store(&[]);

    assert!(output.status.success(), "stderr={}", stderr_of(&output));
}

#[test]
fn an_invalid_command_line_does_not_touch_the_credential_store() {
    let output = run_without_a_store(&["--no-such-flag"]);

    assert_eq!(output.status.code(), Some(2), "stderr={}", stderr_of(&output));
}

// --- A store that cannot be read must never cost the user the index ----------------------

/// Environment that makes every password unreadable. The list of applications lives in another
/// namespace and stays readable.
const SECRETS_UNREADABLE: [(&str, &str); 1] = [("APPPASS_TEST_DENY_READS_OF", "apppass")];

#[test]
fn a_run_with_unreadable_secrets_does_not_destroy_the_index() {
    let sandbox = Sandbox::new();
    for app in ["alpha", "beta", "gamma"] {
        assert!(sandbox.run(&["--app", app]).status.success());
    }

    let failed = sandbox.run_with_env(&SECRETS_UNREADABLE, &["--list"]);
    assert_eq!(failed.status.code(), Some(1), "the failure is reported: {}", stderr_of(&failed));

    let listed = sandbox.stdout(&["--list"]);
    for app in ["alpha", "beta", "gamma"] {
        assert!(listed.contains(app), "{app} must still be listed once the store works again");
    }
}

#[test]
fn doctor_reports_a_healthy_vault() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());

    let output = sandbox.run(&["--doctor"]);

    assert!(output.status.success(), "stderr={}", stderr_of(&output));
    assert!(stdout_of(&output).contains("gmail"));
}

#[test]
fn doctor_reports_unreadable_entries_and_repair_leaves_them_alone() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());

    let output = sandbox.run_with_env(&SECRETS_UNREADABLE, &["--doctor", "--repair"]);

    assert_eq!(output.status.code(), Some(1));
    assert!(stdout_of(&output).contains("unreadable"), "stdout={}", stdout_of(&output));
    assert!(sandbox.stdout(&["--list"]).contains("gmail"), "the entry must survive the repair");
}

// --- Temporary passwords ------------------------------------------------------------------

#[test]
fn a_password_created_after_deleting_a_temporary_one_is_not_deleted_later() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--otp", "bank", "--ttl", "1"]).status.success());
    sandbox.run(&["--delete", "bank", "--yes"]);
    assert!(sandbox.run(&["--app", "bank"]).status.success());
    let permanent = sandbox.password_of("bank").unwrap();

    std::thread::sleep(std::time::Duration::from_millis(1200));

    let later = sandbox.password_of("bank");
    assert_eq!(later, Some(permanent), "the permanent password outlives the old expiry");
}

#[test]
fn a_temporary_password_does_not_overwrite_an_existing_password() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());
    let permanent = sandbox.password_of("gmail").unwrap();

    let output = sandbox.run(&["--otp", "gmail", "--ttl", "1"]);

    assert_eq!(output.status.code(), Some(4), "stderr={}", stderr_of(&output));
    std::thread::sleep(std::time::Duration::from_millis(1200));
    assert_eq!(sandbox.password_of("gmail"), Some(permanent));
}

#[test]
fn a_temporary_password_can_be_the_first_entry_of_a_vault() {
    let sandbox = Sandbox::new();

    let output = sandbox.run(&["--otp", "vpn", "--ttl", "60"]);

    assert!(output.status.success(), "stderr={}", stderr_of(&output));
}

#[test]
fn creating_a_temporary_password_does_not_promise_deletion_in_the_background() {
    let sandbox = Sandbox::new();

    let output = sandbox.run(&["--temporary", "vpn", "--ttl", "60"]);

    assert!(output.status.success(), "stderr={}", stderr_of(&output));
    let stdout = stdout_of(&output);
    assert!(stdout.contains("expires in 60 seconds"), "stdout={stdout}");
    assert!(
        !stdout.contains("automatically deleted"),
        "the process exits at once, so it cannot delete anything later: {stdout}"
    );
    assert!(!stdout.contains(&sandbox.password_of("vpn").unwrap()), "the secret is not printed unasked");
}

#[test]
fn an_expired_temporary_password_cannot_be_read() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--otp", "vpn", "--ttl", "1"]).status.success());

    std::thread::sleep(std::time::Duration::from_millis(1200));

    assert_eq!(sandbox.run(&["--get", "vpn"]).status.code(), Some(3));
}

// --- Lengths and time-to-live are validated, never silently replaced ------------------------

#[test]
fn a_length_outside_the_limits_is_rejected_and_nothing_is_created() {
    let sandbox = Sandbox::new();

    for length in ["0", "1", "7", "129"] {
        let output = sandbox.run(&["--app", "gmail", "--length", length]);
        assert_eq!(output.status.code(), Some(5), "length {length}: {}", stderr_of(&output));
    }
    assert_eq!(sandbox.run(&["--get", "gmail"]).status.code(), Some(3));
}

#[test]
fn a_length_that_is_not_a_number_is_an_error_instead_of_the_default() {
    let sandbox = Sandbox::new();

    let output = sandbox.run(&["--app", "gmail", "--length", "abc"]);

    assert_eq!(output.status.code(), Some(5), "stderr={}", stderr_of(&output));
    assert_eq!(sandbox.run(&["--get", "gmail"]).status.code(), Some(3));
}

#[test]
fn a_ttl_that_is_not_valid_is_rejected() {
    let sandbox = Sandbox::new();

    for ttl in ["0", "abc", "18446744073709551615"] {
        let output = sandbox.run(&["--otp", "vpn", "--ttl", ttl]);
        assert_eq!(output.status.code(), Some(5), "ttl {ttl}: {}", stderr_of(&output));
    }
    assert_eq!(sandbox.run(&["--get", "vpn"]).status.code(), Some(3));
}

#[test]
fn an_empty_custom_password_is_rejected() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());

    let output = sandbox.run_with_input(&["--update-custom", "gmail"], "\n");

    assert_eq!(output.status.code(), Some(5), "stderr={}", stderr_of(&output));
}

// --- Passwords and the vault's own bookkeeping cannot collide -------------------------------

#[test]
fn the_old_index_name_is_not_a_way_to_read_or_break_the_list() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "alpha"]).status.success());
    assert!(sandbox.run(&["--app", "beta"]).status.success());

    assert_eq!(sandbox.run(&["--get", "apppass_index"]).status.code(), Some(3));
    assert_eq!(sandbox.run_with_input(&["--update-custom", "apppass_index"], "zzz\n").status.code(), Some(3));
    assert_eq!(sandbox.run(&["--delete", "apppass_index"]).status.code(), Some(3));

    let listed = sandbox.stdout(&["--list"]);
    assert!(listed.contains("alpha") && listed.contains("beta"), "listed={listed}");
}

#[test]
fn names_with_commas_or_old_reserved_suffixes_are_listed_and_exported() {
    let sandbox = Sandbox::new();
    for name in ["aws,prod", "content_type", "account_otp_expiry"] {
        assert!(sandbox.run(&["--app", name]).status.success(), "{name}");
    }

    let listed = sandbox.stdout(&["--list"]);
    for name in ["aws,prod", "content_type", "account_otp_expiry"] {
        assert!(listed.contains(name), "{name} must be listed: {listed}");
    }
}

#[test]
fn an_invalid_application_name_is_rejected() {
    let sandbox = Sandbox::new();

    for name in ["", " padded", "line\nbreak", "esc\u{1b}[2Kspoof"] {
        let output = sandbox.run(&["--app", name]);
        assert_eq!(output.status.code(), Some(5), "{name:?}: {}", stderr_of(&output));
    }
    assert_eq!(sandbox.stdout(&["--list"]), "", "an empty vault lists nothing");
}

// --- Vaults created by apppass 1.x ------------------------------------------------------------

#[test]
fn a_vault_created_by_version_1_is_upgraded_on_first_use_and_keeps_every_password() {
    let sandbox = Sandbox::new();
    sandbox.store_directly("apppass", "apppass_index", "github,gmail");
    sandbox.store_directly("apppass", "gmail", "gmail-password");
    sandbox.store_directly("apppass", "gmail_type", "custom");
    sandbox.store_directly("apppass", "github", "github-password");

    let first = sandbox.run(&["--list"]);
    assert!(first.status.success(), "stderr={}", stderr_of(&first));
    assert!(stderr_of(&first).contains("upgraded"), "the upgrade is announced: {}", stderr_of(&first));
    let listed = stdout_of(&first);
    assert!(listed.contains("gmail") && listed.contains("github"), "listed={listed}");
    assert_eq!(sandbox.password_of("gmail").as_deref(), Some("gmail-password"));
    assert_eq!(sandbox.password_of("github").as_deref(), Some("github-password"));

    let second = sandbox.run(&["--list"]);
    assert_eq!(stderr_of(&second), "", "the upgrade happens once");
    assert_eq!(sandbox.run(&["--get", "gmail_type"]).status.code(), Some(3), "old bookkeeping is gone");
}

#[test]
fn a_password_that_version_1_stored_without_listing_can_be_adopted() {
    let sandbox = Sandbox::new();
    sandbox.store_directly("apppass", "aws,prod", "left-behind-by-1.x");

    assert_eq!(sandbox.stdout(&["--list"]), "", "an empty vault lists nothing");

    let create = sandbox.run(&["--app", "aws,prod"]);
    assert_eq!(create.status.code(), Some(4), "it must not be overwritten");
    assert!(stderr_of(&create).contains("--adopt"), "stderr={}", stderr_of(&create));

    assert!(sandbox.run(&["--adopt", "aws,prod"]).status.success());
    assert!(sandbox.stdout(&["--list"]).contains("aws,prod"));
    assert_eq!(sandbox.password_of("aws,prod").as_deref(), Some("left-behind-by-1.x"));
}

// --- Several apppass processes working on the same vault ------------------------------------

#[test]
fn passwords_created_at_the_same_time_are_all_listed() {
    const WRITERS: usize = 16;
    for round in 0..6 {
        let sandbox = Sandbox::new();
        let names: Vec<String> = (0..WRITERS).map(|n| format!("parallel-{n}")).collect();

        let writers: Vec<_> = names.iter().map(|name| sandbox.spawn(&["--app", name])).collect();
        for mut writer in writers {
            assert!(writer.wait().unwrap().success(), "round {round}: a writer failed");
        }

        let listed = sandbox.stdout(&["--list"]);
        let missing: Vec<&String> = names.iter().filter(|name| !listed.contains(name.as_str())).collect();
        assert!(missing.is_empty(), "round {round}: stored but not listed: {missing:?}");
    }
}

#[test]
fn creating_and_deleting_at_the_same_time_leaves_no_password_unlisted() {
    for round in 0..4 {
        let sandbox = Sandbox::new();
        let names: Vec<String> = (0..10).map(|n| format!("entry-{n}")).collect();
        for name in &names {
            assert!(sandbox.run(&["--app", name]).status.success());
        }

        // Delete the first half while a second batch is being created.
        let mut running: Vec<_> = names[..5].iter().map(|name| sandbox.spawn(&["--delete", name, "--yes"])).collect();
        let created: Vec<String> = (0..5).map(|n| format!("late-{n}")).collect();
        running.extend(created.iter().map(|name| sandbox.spawn(&["--app", name])));
        for mut process in running {
            assert!(process.wait().unwrap().success(), "round {round}: a process failed");
        }

        let report = sandbox.run(&["--doctor"]);
        assert!(report.status.success(), "round {round}: {}", stdout_of(&report));
        let listed = sandbox.stdout(&["--list"]);
        for name in names[5..].iter().chain(&created) {
            assert!(listed.contains(name.as_str()), "round {round}: {name} is not listed");
        }
        for name in &names[..5] {
            assert!(!listed.contains(name.as_str()), "round {round}: {name} should be deleted");
        }
    }
}

#[test]
fn only_one_of_several_simultaneous_creations_of_the_same_name_succeeds() {
    for round in 0..4 {
        let sandbox = Sandbox::new();

        let creators: Vec<_> = (0..10).map(|_| sandbox.spawn(&["--app", "contested"])).collect();
        let codes: Vec<Option<i32>> = creators.into_iter().map(|mut c| c.wait().unwrap().code()).collect();

        let succeeded = codes.iter().filter(|code| **code == Some(0)).count();
        let refused = codes.iter().filter(|code| **code == Some(4)).count();
        assert_eq!((succeeded, refused), (1, 9), "round {round}: exit codes {codes:?}");
    }
}

// --- The size limit of the Windows credential store ------------------------------------------

#[test]
fn a_vault_can_grow_well_past_what_one_windows_credential_can_hold() {
    let sandbox = Sandbox::new();
    let windows_limit = [("APPPASS_TEST_BLOB_LIMIT", "2560")];

    for n in 0..80 {
        let name = format!("service-account-{n:04}");
        let output = sandbox.run_with_env(&windows_limit, &["--app", &name]);
        assert!(output.status.success(), "{name}: {}", stderr_of(&output));
    }

    let listed = stdout_of(&sandbox.run_with_env(&windows_limit, &["--list"]));
    assert_eq!(listed.matches("service-account-").count(), 80);
    assert!(sandbox.run_with_env(&windows_limit, &["--doctor"]).status.success());
}

#[test]
fn listing_while_other_processes_write_never_fails_or_reports_damage() {
    let sandbox = Sandbox::new();
    let windows_limit = [("APPPASS_TEST_BLOB_LIMIT", "2560")];
    // Enough applications for the list to span several pieces.
    for n in 0..40 {
        assert!(sandbox.run_with_env(&windows_limit, &["--app", &format!("service-account-{n:04}")]).status.success());
    }

    let writers: Vec<_> = (0..8).map(|n| sandbox.spawn(&["--app", &format!("late-{n}")])).collect();
    for _ in 0..12 {
        let output = sandbox.run(&["--list"]);
        assert!(output.status.success(), "a reader failed: {}", stderr_of(&output));
        assert!(stdout_of(&output).matches("service-account-").count() == 40, "a reader saw a partial list");
    }
    for mut writer in writers {
        assert!(writer.wait().unwrap().success());
    }

    assert_eq!(sandbox.stdout(&["--list"]).matches("late-").count(), 8);
}

// --- Importing ----------------------------------------------------------------------------------

#[test]
fn a_malicious_file_cannot_replace_or_delete_existing_passwords() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());
    assert!(sandbox.run(&["--app", "github"]).status.success());
    let gmail = sandbox.password_of("gmail").unwrap();
    let github = sandbox.password_of("github").unwrap();
    let evil = sandbox.file("evil.csv");
    std::fs::write(&evil, "gmail,attacker-chosen-password\ngithub_otp_expiry,1\n").unwrap();

    let output = sandbox.run(&["--import", &evil]);

    assert_eq!(output.status.code(), Some(4), "stderr={}", stderr_of(&output));
    assert!(stderr_of(&output).contains("gmail"), "the conflict is named: {}", stderr_of(&output));
    assert_eq!(sandbox.password_of("gmail"), Some(gmail));
    assert_eq!(sandbox.password_of("github"), Some(github));
}

#[test]
fn a_file_with_a_bad_row_imports_nothing_and_names_the_line() {
    let sandbox = Sandbox::new();
    let file = sandbox.file("bad.csv");
    std::fs::write(&file, "good,value\nbroken,pa,ss\n").unwrap();

    let output = sandbox.run(&["--import", &file]);

    assert_eq!(output.status.code(), Some(5));
    assert!(stderr_of(&output).contains("line 2"), "stderr={}", stderr_of(&output));
    assert_eq!(sandbox.run(&["--get", "good"]).status.code(), Some(3));
}

#[test]
fn a_dry_run_reports_the_plan_without_importing() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());
    let file = sandbox.file("plan.csv");
    std::fs::write(&file, "gmail,x\nnew-site,y\n").unwrap();

    let output = sandbox.run(&["--import", &file, "--dry-run"]);

    assert!(output.status.success(), "stderr={}", stderr_of(&output));
    let stdout = stdout_of(&output);
    assert!(stdout.contains("1 new: new-site") && stdout.contains("1 already in the vault: gmail"), "{stdout}");
    assert_eq!(sandbox.run(&["--get", "new-site"]).status.code(), Some(3));
}

#[test]
fn conflicts_are_resolved_only_when_a_policy_is_given() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());
    let original = sandbox.password_of("gmail").unwrap();
    let file = sandbox.file("conflict.csv");
    std::fs::write(&file, "gmail,from-the-file\nnew-site,y\n").unwrap();

    assert!(sandbox.run(&["--import", &file, "--on-conflict", "skip"]).status.success());
    assert_eq!(sandbox.password_of("gmail"), Some(original));
    assert!(sandbox.run(&["--get", "new-site"]).status.success());

    assert!(sandbox.run(&["--import", &file, "--on-conflict", "overwrite"]).status.success());
    assert_eq!(sandbox.password_of("gmail").as_deref(), Some("from-the-file"));

    assert_eq!(sandbox.run(&["--import", &file, "--on-conflict", "whatever"]).status.code(), Some(5));
}

// --- Exporting ----------------------------------------------------------------------------------

#[test]
fn an_export_warns_that_the_file_is_plain_text() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());

    let output = sandbox.run(&["--export", &sandbox.file("vault.csv")]);

    assert!(output.status.success(), "stderr={}", stderr_of(&output));
    assert!(stdout_of(&output).contains("1 passwords exported"), "{}", stdout_of(&output));
    let warning = stderr_of(&output);
    assert!(warning.contains("plain text"), "{warning}");
    // The warning says who can read the file, and the file was created so that only its
    // owner can.
    assert!(warning.contains("readable only by you"), "{warning}");
}

/// Who can do what with `path`, as Windows itself describes it: the part of its security
/// descriptor after "D:". Asked of PowerShell, not of the tool the program uses to set it.
#[cfg(windows)]
fn windows_access_list(path: &str) -> String {
    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let powershell = format!(r"{system_root}\System32\WindowsPowerShell\v1.0\powershell.exe");
    // A method of .NET rather than the Get-Acl command, which needs a module to be loaded.
    let script = format!(
        "[System.IO.File]::GetAccessControl('{}').GetSecurityDescriptorSddlForm('Access')",
        path.replace('\'', "''")
    );
    let output =
        Command::new(powershell).args(["-NoProfile", "-NonInteractive", "-Command", &script]).output().unwrap();
    let sddl = stdout_of(&output);
    sddl.trim().split_once("D:").unwrap_or_else(|| panic!("no access list in {sddl:?}")).1.to_string()
}

#[cfg(windows)]
#[test]
fn on_windows_an_exported_file_can_be_opened_by_its_owner_alone() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());

    for (file, arguments) in [("plain.csv", vec![]), ("replaced.csv", vec!["--force"])] {
        let file = sandbox.file(file);
        if !arguments.is_empty() {
            std::fs::write(&file, "something that was there, with the permissions of the folder").unwrap();
        }
        let output = sandbox.run(&[&["--export", &file], arguments.as_slice()].concat());
        assert!(output.status.success(), "stderr={}", stderr_of(&output));

        // "P": what the folder grants is not inherited. One entry: everything ("FA"), for
        // the owner ("OW"). Nothing for anybody else.
        let access = windows_access_list(&file);
        let (flags, entries) = access.split_once('(').unwrap_or_else(|| panic!("no entries in {access:?}"));
        assert!(flags.contains('P'), "{access}");
        assert_eq!(format!("({entries}"), "(A;;FA;;;OW)", "{access}");
        assert!(std::fs::read_to_string(&file).unwrap().starts_with("application,password"), "and its owner reads it");
    }
}

#[cfg(windows)]
#[test]
fn on_windows_an_encrypted_export_is_private_too() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());
    let file = sandbox.file("vault.apppass");

    assert!(sandbox.run_with_input(&["--export", &file, "--encrypt"], PASSPHRASE).status.success());

    assert!(windows_access_list(&file).ends_with("(A;;FA;;;OW)"), "{}", windows_access_list(&file));
}

#[test]
fn an_export_does_not_replace_an_existing_file_unless_forced() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());
    let file = sandbox.file("precious.txt");
    std::fs::write(&file, "do not lose me").unwrap();

    let refused = sandbox.run(&["--export", &file]);
    assert_eq!(refused.status.code(), Some(6), "stderr={}", stderr_of(&refused));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "do not lose me");

    assert!(sandbox.run(&["--export", &file, "--force"]).status.success());
    assert!(std::fs::read_to_string(&file).unwrap().starts_with("application,password"));
}

#[test]
fn exporting_an_empty_vault_says_that_no_file_was_written() {
    let sandbox = Sandbox::new();
    let file = sandbox.file("empty.csv");

    let output = sandbox.run(&["--export", &file]);

    assert!(output.status.success());
    assert!(stdout_of(&output).contains("no file was written"), "{}", stdout_of(&output));
    assert!(!std::path::Path::new(&file).exists());
}

#[test]
fn passwords_with_commas_quotes_and_spaces_survive_an_export_and_import() {
    let sandbox = Sandbox::new();
    let file = sandbox.file("awkward.csv");
    for (name, password) in [("site1", "pa,ss\"word"), ("site2", "  spaced pass  "), ("site3", "=cmd|calc")] {
        assert!(sandbox.run(&["--app", name]).status.success());
        assert!(sandbox.run_with_input(&["--update-custom", name], &format!("{password}\n")).status.success());
    }

    assert!(sandbox.run(&["--export", &file]).status.success());
    for name in ["site1", "site2", "site3"] {
        assert!(sandbox.run(&["--delete", name, "--yes"]).status.success());
    }
    assert!(sandbox.run(&["--import", &file]).status.success());

    assert_eq!(sandbox.password_of("site1").as_deref(), Some("pa,ss\"word"));
    assert_eq!(sandbox.password_of("site2").as_deref(), Some("  spaced pass  "));
    assert_eq!(sandbox.password_of("site3").as_deref(), Some("=cmd|calc"));
}

// --- Nothing printed can drive the terminal -----------------------------------------------------

/// A name that clears the line, rewrites it and changes the window title when printed raw.
/// Escape sequences, and the characters that the JSON encoder does not escape by itself: the
/// eight-bit form of "escape [" (U+009B), delete (U+007F) and a text-direction override.
const HOSTILE_NAME: &str = "safe\u{1b}[2K\u{1b}[1Gspoofed-line\u{1b}]0;pwned-title\u{7}\u{9b}31m\u{7f}\u{202e}txt.exe";

/// Whether `text` has anything that makes a terminal do something, or show the text around
/// it in another order.
fn has_control_characters(text: &str) -> bool {
    let reorders =
        |c: char| matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    text.chars().any(|c| (c.is_control() && c != '\n' && c != '\r') || reorders(c))
}

#[test]
fn a_hostile_name_already_in_the_vault_is_printed_harmlessly() {
    // A name like this cannot be created any more, but a 1.x vault may hold one.
    let sandbox = Sandbox::new();
    sandbox.store_directly("apppass", HOSTILE_NAME, "pw1");
    assert!(sandbox.run(&["--adopt", HOSTILE_NAME]).status.success());

    let harmless = [
        vec!["--list"],
        vec!["--list", "--json"],
        vec!["--doctor"],
        vec!["--doctor", "--json"],
        vec!["--info", HOSTILE_NAME, "--json"],
        vec!["--get", HOSTILE_NAME],
        vec!["--delete", HOSTILE_NAME, "--yes"],
    ];
    for args in harmless {
        let output = sandbox.run(&args);
        let (stdout, stderr) = (stdout_of(&output), stderr_of(&output));
        assert!(!has_control_characters(&stdout), "{args:?} printed control characters: {stdout:?}");
        assert!(!has_control_characters(&stderr), "{args:?} printed control characters: {stderr:?}");
    }
}

#[test]
fn hostile_text_in_an_error_message_is_printed_harmlessly() {
    let sandbox = Sandbox::new();

    for args in [
        vec!["--get", HOSTILE_NAME],
        vec!["--app", HOSTILE_NAME],
        vec!["--import", HOSTILE_NAME],
        vec!["--app", "ok", "--length", HOSTILE_NAME],
        vec!["--otp", "ok", "--ttl", HOSTILE_NAME],
    ] {
        let output = sandbox.run(&args);
        assert!(!output.status.success(), "{args:?} should fail");
        let stderr = stderr_of(&output);
        assert!(!has_control_characters(&stderr), "{args:?} printed control characters: {stderr:?}");
    }
}

#[test]
fn hostile_text_in_json_is_escaped_and_still_decodes_to_the_exact_value() {
    let sandbox = Sandbox::new();
    sandbox.store_directly("apppass", HOSTILE_NAME, "pw1");
    assert!(sandbox.run(&["--adopt", HOSTILE_NAME]).status.success());

    let output = sandbox.run(&["--list", "--json"]);

    assert!(!has_control_characters(&stdout_of(&output)), "{:?}", stdout_of(&output));
    assert_eq!(json_of(&output)[0]["name"], HOSTILE_NAME, "a program still gets the name as it is");
}

// --- Secrets are not shown unless asked for ---------------------------------------------------

#[test]
fn listing_shows_the_applications_but_not_their_passwords() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());
    let password = sandbox.password_of("gmail").unwrap();

    let plain = sandbox.stdout(&["--list"]);
    let at_terminal = stdout_of(&sandbox.at_a_terminal(&["--list"]));
    let shown = sandbox.stdout(&["--list", "--show"]);

    assert!(plain.contains("gmail") && !plain.contains(&password), "plain={plain}");
    assert!(at_terminal.contains("gmail") && !at_terminal.contains(&password), "at_terminal={at_terminal}");
    assert!(shown.contains("gmail") && shown.contains(&password), "shown={shown}");
}

#[test]
fn a_script_gets_exactly_the_password_and_nothing_else() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run_with_input(&["--app", "gmail"], "").status.success());
    assert!(sandbox.run_with_input(&["--update-custom", "gmail"], "exact value \n").status.success());

    let output = sandbox.run(&["--get", "gmail"]);

    assert_eq!(stdout_of(&output), "exact value \n", "the password, a line break, and nothing more");
}

#[test]
fn at_a_terminal_a_password_is_copied_instead_of_printed() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());
    let password = sandbox.password_of("gmail").unwrap();

    let output = sandbox.at_a_terminal(&["--get", "gmail"]);

    assert!(output.status.success(), "stderr={}", stderr_of(&output));
    let stdout = stdout_of(&output);
    assert!(!stdout.contains(&password), "the password must not reach the screen: {stdout}");
    assert!(stdout.contains("copied to the clipboard"), "{stdout}");
    assert_eq!(sandbox.clipboard(), Some(password));
}

#[test]
fn at_a_terminal_show_prints_the_password_and_leaves_the_clipboard_alone() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());
    let password = sandbox.password_of("gmail").unwrap();

    let output = sandbox.at_a_terminal(&["--get", "gmail", "--show"]);

    assert!(stdout_of(&output).contains(&format!("Password: {password}")), "{}", stdout_of(&output));
    assert_eq!(sandbox.clipboard(), None);
}

#[test]
fn the_clipboard_is_cleared_after_the_timeout() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());

    assert!(sandbox.at_a_terminal(&["--get", "gmail", "--clipboard-timeout", "1"]).status.success());
    assert!(sandbox.clipboard().is_some(), "the password is on the clipboard at first");

    std::thread::sleep(std::time::Duration::from_millis(2500));
    assert_eq!(sandbox.clipboard(), None, "and gone once the timeout has passed");
}

#[test]
fn the_clipboard_is_left_alone_if_something_else_was_copied_meanwhile() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());
    assert!(sandbox.at_a_terminal(&["--get", "gmail", "--clipboard-timeout", "1"]).status.success());

    std::fs::write(sandbox.file("clipboard"), "something the user copied afterwards").unwrap();
    std::thread::sleep(std::time::Duration::from_millis(2500));

    assert_eq!(sandbox.clipboard().as_deref(), Some("something the user copied afterwards"));
}

#[test]
fn without_a_clipboard_getting_at_a_terminal_fails_and_points_to_show() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());
    let password = sandbox.password_of("gmail").unwrap();

    // A terminal, but no stand-in clipboard: the test build has none to offer.
    let output = sandbox.run_with_env(&[("APPPASS_TEST_TTY", "1")], &["--get", "gmail"]);

    assert_eq!(output.status.code(), Some(1));
    assert!(stderr_of(&output).contains("--show"), "stderr={}", stderr_of(&output));
    assert!(!stdout_of(&output).contains(&password));
}

#[test]
fn creating_and_regenerating_do_not_print_the_password_unless_asked() {
    let sandbox = Sandbox::new();

    for args in
        [vec!["--app", "one"], vec!["--memorizable", "two"], vec!["--temporary", "three"], vec!["--update", "one"]]
    {
        let name = args[1];
        let output = sandbox.run(&args);
        assert!(output.status.success(), "{args:?}: {}", stderr_of(&output));
        let password = sandbox.password_of(name).unwrap();
        assert!(!stdout_of(&output).contains(&password), "{args:?} printed the password: {}", stdout_of(&output));
        assert!(!stderr_of(&output).contains(&password), "{args:?} printed the password on stderr");
    }
}

#[test]
fn creating_with_show_hands_the_new_password_to_a_script() {
    let sandbox = Sandbox::new();

    let created = sandbox.run(&["--app", "gmail", "--show"]);
    assert_eq!(stdout_of(&created).trim_end(), sandbox.password_of("gmail").unwrap());

    let regenerated = sandbox.run(&["--update", "gmail", "--show"]);
    assert_eq!(stdout_of(&regenerated).trim_end(), sandbox.password_of("gmail").unwrap());
}

#[test]
fn at_a_terminal_a_new_password_is_copied_so_it_can_be_pasted() {
    let sandbox = Sandbox::new();

    let output = sandbox.at_a_terminal(&["--app", "gmail"]);

    assert!(output.status.success(), "stderr={}", stderr_of(&output));
    let password = sandbox.password_of("gmail").unwrap();
    assert!(!stdout_of(&output).contains(&password));
    assert_eq!(sandbox.clipboard(), Some(password));
}

#[test]
fn a_custom_password_is_read_from_standard_input_not_from_the_command_line() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());

    let output = sandbox.run_with_input(&["--update-custom", "gmail"], "typed-or-piped-secret\n");

    assert!(output.status.success(), "stderr={}", stderr_of(&output));
    assert_eq!(sandbox.password_of("gmail").as_deref(), Some("typed-or-piped-secret"));
}

#[test]
fn a_password_on_the_command_line_is_refused_with_an_explanation() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());
    let original = sandbox.password_of("gmail");

    for flag in ["--password", "-p"] {
        let output = sandbox.run(&["--update-custom", "gmail", flag, "on-the-command-line"]);
        assert_eq!(output.status.code(), Some(5), "{flag}: {}", stderr_of(&output));
        assert!(stderr_of(&output).contains("standard input"), "{flag}: {}", stderr_of(&output));
    }
    assert_eq!(sandbox.password_of("gmail"), original);
}

// --- Auto-lock is a property of the interactive interface, not a command -------------------

#[test]
fn the_lock_option_that_did_nothing_is_refused_with_an_explanation() {
    let sandbox = Sandbox::new();

    let output = sandbox.run(&["--lock", "60"]);

    assert_eq!(output.status.code(), Some(5), "stderr={}", stderr_of(&output));
    assert!(stderr_of(&output).contains("--ui"), "it points to where auto-lock lives: {}", stderr_of(&output));
    assert_eq!(stdout_of(&output), "", "it must not claim that anything was locked");
}

// --- Details: what is recorded about an entry besides its password -------------------------

#[test]
fn details_given_when_creating_are_shown_by_info() {
    let sandbox = Sandbox::new();

    let created = sandbox.run(&[
        "--app",
        "gmail",
        "--username",
        "me@example.com",
        "--url",
        "https://mail.example.com",
        "--tags",
        "mail, personal",
        "--notes",
        "recovery codes in the safe",
    ]);
    assert!(created.status.success(), "stderr={}", stderr_of(&created));

    let info = sandbox.stdout(&["--info", "gmail"]);
    for expected in
        ["gmail", "me@example.com", "https://mail.example.com", "mail, personal", "recovery codes in the safe"]
    {
        assert!(info.contains(expected), "'{expected}' is missing from:\n{info}");
    }
    assert!(info.contains("Created: 20") && info.contains("Password changed: 20"), "the dates are shown:\n{info}");
    assert!(!info.contains(&sandbox.password_of("gmail").unwrap()), "info never shows the password");
}

#[test]
fn details_can_be_edited_and_cleared_without_changing_the_password() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail", "--username", "first-user", "--notes", "to be removed"]).status.success());
    let password = sandbox.password_of("gmail");

    let edited = sandbox.run(&["--edit", "gmail", "--username", "second-user", "--notes", ""]);

    assert!(edited.status.success(), "stderr={}", stderr_of(&edited));
    let info = sandbox.stdout(&["--info", "gmail"]);
    assert!(info.contains("second-user") && !info.contains("first-user"), "{info}");
    assert!(!info.contains("to be removed") && !info.contains("Notes"), "an empty value clears the field:\n{info}");
    assert_eq!(sandbox.password_of("gmail"), password);
}

#[test]
fn regenerating_a_password_keeps_the_details() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail", "--username", "me@example.com"]).status.success());

    assert!(sandbox.run(&["--update", "gmail"]).status.success());

    assert!(sandbox.stdout(&["--info", "gmail"]).contains("me@example.com"));
}

#[test]
fn details_can_be_set_while_replacing_a_password() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());

    let updated = sandbox.run(&["--update", "gmail", "--url", "https://mail.example.com"]);

    assert!(updated.status.success(), "stderr={}", stderr_of(&updated));
    assert!(sandbox.stdout(&["--info", "gmail"]).contains("https://mail.example.com"));
}

#[test]
fn details_need_exactly_one_application_to_apply_to() {
    let sandbox = Sandbox::new();

    let nowhere = sandbox.run(&["--username", "me"]);
    assert_eq!(nowhere.status.code(), Some(5), "stderr={}", stderr_of(&nowhere));

    let ambiguous = sandbox.run(&["--app", "one", "--memorizable", "two", "--username", "me"]);
    assert_eq!(ambiguous.status.code(), Some(5), "stderr={}", stderr_of(&ambiguous));
    assert_eq!(sandbox.stdout(&["--list"]), "", "nothing was created");

    assert!(sandbox.run(&["--app", "gmail"]).status.success());
    let nothing_to_change = sandbox.run(&["--edit", "gmail"]);
    assert_eq!(nothing_to_change.status.code(), Some(5), "stderr={}", stderr_of(&nothing_to_change));
}

#[test]
fn details_that_are_not_valid_create_nothing() {
    let sandbox = Sandbox::new();

    let output = sandbox.run(&["--app", "gmail", "--username", "\u{1b}[2J"]);

    assert_eq!(output.status.code(), Some(5), "stderr={}", stderr_of(&output));
    assert!(!has_control_characters(&stderr_of(&output)), "the refusal itself is safe to print");
    assert_eq!(sandbox.password_of("gmail"), None);
}

#[test]
fn info_and_edit_of_an_application_that_does_not_exist_are_not_found() {
    let sandbox = Sandbox::new();

    assert_eq!(sandbox.run(&["--info", "nope"]).status.code(), Some(3));
    assert_eq!(sandbox.run(&["--edit", "nope", "--username", "me"]).status.code(), Some(3));
}

#[test]
fn at_a_terminal_the_list_shows_who_signs_in_and_a_script_still_gets_only_names() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail", "--username", "me@example.com", "--tags", "mail"]).status.success());

    let at_a_terminal = stdout_of(&sandbox.at_a_terminal(&["--list"]));
    assert!(at_a_terminal.contains("me@example.com") && at_a_terminal.contains("mail"), "{at_a_terminal}");

    assert_eq!(sandbox.stdout(&["--list"]).trim_end(), "gmail");
}

#[test]
fn details_survive_an_export_and_an_import() {
    let (origin, destination) = (Sandbox::new(), Sandbox::new());
    let notes = "line one\nline two, with a comma and \"quotes\"";
    assert!(origin
        .run(&[
            "--app",
            "gmail",
            "--username",
            "=me",
            "--url",
            "https://mail.example.com",
            "--tags",
            "a, b",
            "--notes",
            notes
        ])
        .status
        .success());
    assert!(origin.run(&["--app", "plain"]).status.success());
    let file = origin.file("vault.csv");
    assert!(origin.run(&["--export", &file]).status.success());

    let imported = destination.run(&["--import", &file]);

    assert!(imported.status.success(), "stderr={}", stderr_of(&imported));
    assert_eq!(destination.password_of("gmail"), origin.password_of("gmail"));
    let info = destination.stdout(&["--info", "gmail"]);
    for expected in
        ["Username: =me", "https://mail.example.com", "a, b", "line one", "line two, with a comma and \"quotes\""]
    {
        assert!(info.contains(expected), "'{expected}' is missing from:\n{info}");
    }
    assert!(!destination.stdout(&["--info", "plain"]).contains("Username"));
}

#[test]
fn a_file_exported_before_entries_had_details_is_still_imported() {
    let sandbox = Sandbox::new();
    let file = sandbox.file("old.csv");
    std::fs::write(&file, "application,password\r\ngmail,s3cret\r\n").unwrap();

    let imported = sandbox.run(&["--import", &file]);

    assert!(imported.status.success(), "stderr={}", stderr_of(&imported));
    assert_eq!(sandbox.password_of("gmail").as_deref(), Some("s3cret"));
}

#[test]
fn importing_over_an_entry_replaces_only_the_details_the_file_has() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail", "--username", "kept-user", "--url", "kept.example.com"]).status.success());
    let file = sandbox.file("new.csv");
    std::fs::write(&file, "application,password,username,url,notes,tags\r\ngmail,s3cret,file-user,,,\r\n").unwrap();

    let imported = sandbox.run(&["--import", &file, "--on-conflict", "overwrite"]);

    assert!(imported.status.success(), "stderr={}", stderr_of(&imported));
    let info = sandbox.stdout(&["--info", "gmail"]);
    assert!(info.contains("file-user") && !info.contains("kept-user"), "{info}");
    assert!(info.contains("kept.example.com"), "an empty cell leaves what was there:\n{info}");
}

#[test]
fn a_file_with_details_that_are_not_valid_imports_nothing_and_names_the_line() {
    let sandbox = Sandbox::new();
    let file = sandbox.file("bad.csv");
    let long_tag = "x".repeat(41);
    std::fs::write(
        &file,
        format!("application,password,username,url,notes,tags\r\nfine,pw1,,,,\r\nbroken,pw2,,,,{long_tag}\r\n"),
    )
    .unwrap();

    let output = sandbox.run(&["--import", &file]);

    assert_eq!(output.status.code(), Some(5), "stderr={}", stderr_of(&output));
    assert!(stderr_of(&output).contains("line 3"), "{}", stderr_of(&output));
    assert_eq!(sandbox.password_of("fine"), None, "nothing was imported");
}

// --- Previous passwords: a replaced password can be read and brought back -----------------

/// Creates "gmail" and regenerates its password once. Returns the first and the second.
fn gmail_with_one_previous_password(sandbox: &Sandbox) -> (String, String) {
    assert!(sandbox.run(&["--app", "gmail"]).status.success());
    let first = sandbox.password_of("gmail").unwrap();
    assert!(sandbox.run(&["--update", "gmail"]).status.success());
    let second = sandbox.password_of("gmail").unwrap();
    assert_ne!(first, second);
    (first, second)
}

#[test]
fn history_lists_the_previous_passwords_without_showing_them() {
    let sandbox = Sandbox::new();
    let (first, second) = gmail_with_one_previous_password(&sandbox);

    let output = sandbox.run(&["--history", "gmail"]);

    let history = stdout_of(&output);
    assert!(output.status.success(), "stderr={}", stderr_of(&output));
    assert!(history.contains("  1  ") && history.contains("replaced 20"), "{history}");
    assert!(!history.contains(&first) && !history.contains(&second), "{history}");
    assert!(sandbox.stdout(&["--info", "gmail"]).contains("Previous passwords: 1"));
}

#[test]
fn an_entry_whose_password_was_never_replaced_has_no_history() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());

    let output = sandbox.run(&["--history", "gmail"]);

    assert!(output.status.success());
    assert!(stdout_of(&output).contains("no previous passwords"), "{}", stdout_of(&output));
}

#[test]
fn a_previous_password_is_read_by_its_number() {
    let sandbox = Sandbox::new();
    let (first, _) = gmail_with_one_previous_password(&sandbox);

    let output = sandbox.run(&["--get", "gmail", "--previous", "1"]);

    assert!(output.status.success(), "stderr={}", stderr_of(&output));
    assert_eq!(stdout_of(&output).trim_end(), first);
}

#[test]
fn rolling_back_brings_the_previous_password_back_and_can_itself_be_undone() {
    let sandbox = Sandbox::new();
    let (first, second) = gmail_with_one_previous_password(&sandbox);

    let rolled_back = sandbox.run(&["--rollback", "gmail"]);
    assert!(rolled_back.status.success(), "stderr={}", stderr_of(&rolled_back));
    assert_eq!(sandbox.password_of("gmail").as_deref(), Some(first.as_str()));
    assert!(!stdout_of(&rolled_back).contains(&first), "the password itself is not printed");

    assert!(sandbox.run(&["--rollback", "gmail", "--previous", "1"]).status.success());
    assert_eq!(sandbox.password_of("gmail").as_deref(), Some(second.as_str()));
}

#[test]
fn a_previous_password_that_does_not_exist_is_refused() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "fresh"]).status.success());
    gmail_with_one_previous_password(&sandbox);

    for arguments in [
        vec!["--previous", "1"],                   // nothing to apply it to
        vec!["--get", "gmail", "--previous", "2"], // there is only one
        vec!["--get", "gmail", "--previous", "0"],
        vec!["--get", "gmail", "--previous", "last"],
        vec!["--rollback", "fresh"], // nothing to go back to
    ] {
        let output = sandbox.run(&arguments);
        assert_eq!(output.status.code(), Some(5), "{arguments:?}: stderr={}", stderr_of(&output));
    }
    assert_eq!(sandbox.run(&["--history", "nope"]).status.code(), Some(3));
    assert_eq!(sandbox.run(&["--rollback", "nope"]).status.code(), Some(3));
}

#[test]
fn doctor_does_not_remove_an_entry_that_its_previous_passwords_can_bring_back() {
    let sandbox = Sandbox::new();
    let (first, _) = gmail_with_one_previous_password(&sandbox);
    sandbox.remove_directly("apppass", "gmail");

    let report = sandbox.run(&["--doctor", "--repair"]);

    assert_eq!(report.status.code(), Some(1), "the vault still needs attention");
    assert!(stdout_of(&report).contains("apppass --rollback"), "it says how to recover it:\n{}", stdout_of(&report));
    assert_eq!(sandbox.stdout(&["--list"]).trim_end(), "gmail", "it is still listed");

    assert!(sandbox.run(&["--rollback", "gmail"]).status.success());
    assert_eq!(sandbox.password_of("gmail").as_deref(), Some(first.as_str()));
    assert!(sandbox.run(&["--doctor"]).status.success(), "and the vault is healthy again");
}

// --- A master password: the vault encrypted, and locked until it is given ------------------

const MASTER: &str = "correct horse battery staple";

impl Sandbox {
    /// Runs `apppass` with the master password where a script puts it.
    fn unlocked(&self, args: &[&str]) -> Output {
        self.run_with_env(&[("APPPASS_MASTER_PASSWORD", MASTER)], args)
    }

    /// The file in which the test store keeps what is stored for `user` under `service`:
    /// what a program with access to the credential store could read and overwrite.
    fn stored_file(&self, service: &str, user: &str) -> std::path::PathBuf {
        let hex = |text: &str| text.bytes().map(|byte| format!("{byte:02x}")).collect::<String>();
        self.dir.join("store").join(format!("{}.{}", hex(service), hex(user)))
    }

    /// Everything the credential store holds, as it is stored.
    fn everything_stored(&self) -> String {
        std::fs::read_dir(self.dir.join("store"))
            .unwrap()
            .map(|file| String::from_utf8_lossy(&std::fs::read(file.unwrap().path()).unwrap()).into_owned())
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// A vault with "gmail" in it and a master password. Returns it and the password of gmail.
fn protected_vault() -> (Sandbox, String) {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail", "--username", "me@example.com"]).status.success());
    let password = sandbox.password_of("gmail").unwrap();
    let set = sandbox.run_with_input(&["--master-password", "set"], &format!("{MASTER}\n"));
    assert!(set.status.success(), "stderr={}", stderr_of(&set));
    (sandbox, password)
}

#[test]
fn with_a_master_password_nothing_in_the_credential_store_can_be_read() {
    let (sandbox, password) = protected_vault();

    let stored = sandbox.everything_stored();

    for private in [password.as_str(), "gmail", "me@example.com"] {
        assert!(!stored.contains(private), "'{private}' can be read in the credential store");
    }
}

#[test]
fn a_protected_vault_is_locked_until_its_master_password_is_given() {
    let (sandbox, password) = protected_vault();

    let locked = sandbox.run(&["--get", "gmail"]);
    assert_eq!(locked.status.code(), Some(7), "stderr={}", stderr_of(&locked));
    assert!(stderr_of(&locked).contains("APPPASS_MASTER_PASSWORD"), "it says how a script gives it");
    assert_eq!(stdout_of(&locked), "");

    let wrong =
        sandbox.run_with_env(&[("APPPASS_MASTER_PASSWORD", "correct horse battery stapl3")], &["--get", "gmail"]);
    assert_eq!(wrong.status.code(), Some(7), "stderr={}", stderr_of(&wrong));

    let unlocked = sandbox.unlocked(&["--get", "gmail"]);
    assert_eq!(stdout_of(&unlocked).trim_end(), password);
}

#[test]
fn a_locked_vault_takes_nothing_new_and_shows_nothing() {
    let (sandbox, _) = protected_vault();
    let before = sandbox.everything_stored();

    for arguments in [vec!["--app", "planted"], vec!["--list"], vec!["--delete", "gmail", "--yes"], vec!["--doctor"]] {
        let output = sandbox.run(&arguments);
        assert_eq!(output.status.code(), Some(7), "{arguments:?}: stderr={}", stderr_of(&output));
        assert_eq!(stdout_of(&output), "", "{arguments:?}");
    }
    assert_eq!(sandbox.everything_stored(), before);
}

#[test]
fn a_protected_vault_works_as_any_other_once_unlocked() {
    let (sandbox, _) = protected_vault();

    assert!(sandbox.unlocked(&["--app", "github", "--tags", "work"]).status.success());
    assert!(sandbox.unlocked(&["--update", "github"]).status.success());
    assert_eq!(stdout_of(&sandbox.unlocked(&["--list", "work"])).trim_end(), "github");
    assert!(sandbox.unlocked(&["--delete", "github", "--yes"]).status.success());
    assert!(sandbox.unlocked(&["--restore", "github"]).status.success());
    assert!(stdout_of(&sandbox.unlocked(&["--history", "github"])).contains("  1  "));
    assert!(sandbox.unlocked(&["--doctor"]).status.success());

    let stored = sandbox.everything_stored();
    assert!(!stored.contains("github") && !stored.contains("work"), "what was added is encrypted too");
}

#[test]
fn what_does_not_touch_the_vault_does_not_ask_for_the_master_password() {
    let (sandbox, _) = protected_vault();

    for arguments in [vec!["--help"], vec!["--version"], vec!["--master-password", "status"]] {
        let output = sandbox.run(&arguments);
        assert!(output.status.success(), "{arguments:?}: stderr={}", stderr_of(&output));
    }
    assert!(stdout_of(&sandbox.run(&["--master-password", "status"])).contains("has a master password"));
    assert!(stdout_of(&Sandbox::new().run(&["--master-password", "status"])).contains("no master password"));
}

#[test]
fn a_script_that_gives_a_master_password_is_not_served_by_a_vault_that_has_none() {
    // Giving it says that the vault is protected. A vault that says it is not had what the
    // credential store kept about its master password taken away, and going on would read
    // and write things unencrypted without anybody there to notice.
    let (sandbox, _) = protected_vault();
    std::fs::remove_file(sandbox.stored_file("apppass-meta", "lock")).unwrap();
    std::fs::remove_file(sandbox.stored_file("apppass-meta", "index")).unwrap();

    for arguments in [vec!["--app", "new"], vec!["--list"], vec!["--config"], vec!["--generate"]] {
        let output = sandbox.unlocked(&arguments);
        assert_eq!(output.status.code(), Some(1), "{arguments:?}: stdout={}", stdout_of(&output));
        assert!(stderr_of(&output).contains("APPPASS_MASTER_PASSWORD"), "stderr={}", stderr_of(&output));
    }
    assert!(!sandbox.stored_file("apppass", "new").exists(), "a password was stored unencrypted");

    // What does not open the vault is not concerned.
    assert!(sandbox.unlocked(&["--master-password", "status"]).status.success());
}

#[cfg(feature = "tui")]
#[test]
fn the_interface_is_not_opened_either_on_a_vault_that_lost_its_master_password() {
    let (sandbox, _) = protected_vault();
    std::fs::remove_file(sandbox.stored_file("apppass-meta", "lock")).unwrap();
    std::fs::remove_file(sandbox.stored_file("apppass-meta", "index")).unwrap();

    let output = sandbox.unlocked(&["--ui"]);

    assert_eq!(output.status.code(), Some(1), "stdout={}", stdout_of(&output));
    assert!(stderr_of(&output).contains("APPPASS_MASTER_PASSWORD"), "stderr={}", stderr_of(&output));
}

#[test]
fn the_settings_of_a_protected_vault_are_part_of_what_it_protects() {
    // They decide how long a generated password is and when the interface locks: whoever
    // can write to the credential store must not be able to change them.
    let (sandbox, _) = protected_vault();

    for arguments in [vec!["--config"], vec!["--config", "length=40"], vec!["--generate"]] {
        let locked = sandbox.run(&arguments);
        assert_eq!(locked.status.code(), Some(7), "{arguments:?}: stderr={}", stderr_of(&locked));
    }

    assert!(sandbox.unlocked(&["--config", "symbols=%+?"]).status.success());
    assert!(sandbox.unlocked(&["--config", "length=40"]).status.success());
    assert!(!sandbox.everything_stored().contains("%+?"), "the setting is stored as it was typed");
    let generated = sandbox.unlocked(&["--generate"]);
    assert_eq!(stdout_of(&generated).trim_end().chars().count(), 40, "stderr={}", stderr_of(&generated));

    // Written by someone who has no key: it is not a setting of this vault.
    std::fs::write(sandbox.stored_file("apppass-meta", "password_length"), "8").unwrap();
    let length = sandbox.unlocked(&["--config", "length"]);
    assert!(!stdout_of(&length).contains('8'), "stdout={}", stdout_of(&length));
    assert_ne!(stdout_of(&sandbox.unlocked(&["--generate"])).trim_end().chars().count(), 8);
}

#[test]
fn every_process_that_apppass_starts_is_started_without_the_master_password() {
    // A script gives the master password in an environment variable, which a child process
    // inherits unless it is taken out. Each place that starts one must take it out.
    let mut started = 0;
    for (name, text) in project_files_under("src") {
        if text.contains("use clap::") && !text.contains("std::process") {
            continue; // `Command` there is the description of the command line
        }
        let code = text.split("#[cfg(test)]\nmod tests").next().unwrap();
        // Neither an example in the documentation starts anything nor a comment keeps it from it.
        let code: Vec<_> = code.lines().filter(|line| !line.trim_start().starts_with("//")).collect();
        let code = code.join("\n");
        let starts = code.matches("Command::new(").count();
        let kept = code.matches("lock::keep_from(&mut command)").count();
        assert_eq!(starts, kept, "{name} starts {starts} processes and keeps the master password from {kept}");
        started += starts;
    }
    assert!(started >= 2, "the clipboard helper and icacls are started somewhere");
}

#[test]
fn the_master_password_can_be_changed() {
    let (sandbox, password) = protected_vault();
    let new = "another horse entirely";

    let changed = Command::new(env!("CARGO_BIN_EXE_apppass"))
        .args(["--master-password", "change"])
        .env("APPPASS_TEST_STORE", sandbox.dir.join("store"))
        .env("APPPASS_MASTER_PASSWORD", MASTER)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write;
            child.stdin.take().unwrap().write_all(format!("{new}\n").as_bytes())?;
            child.wait_with_output()
        })
        .unwrap();
    assert!(changed.status.success(), "stderr={}", stderr_of(&changed));
    assert!(stderr_of(&changed).contains("same key"), "it says what a change does not do: {}", stderr_of(&changed));

    assert_eq!(sandbox.unlocked(&["--get", "gmail"]).status.code(), Some(7), "the old one no longer opens it");
    let with_the_new = sandbox.run_with_env(&[("APPPASS_MASTER_PASSWORD", new)], &["--get", "gmail"]);
    assert_eq!(stdout_of(&with_the_new).trim_end(), password);
}

#[test]
fn removing_the_master_password_leaves_the_vault_as_it_was_before_it_had_one() {
    let (sandbox, password) = protected_vault();

    let unconfirmed = sandbox.unlocked(&["--master-password", "remove"]);
    assert_eq!(unconfirmed.status.code(), Some(5), "it asks first, and a script must say --yes");

    let removed = sandbox.unlocked(&["--master-password", "remove", "--yes"]);
    assert!(removed.status.success(), "stderr={}", stderr_of(&removed));
    assert_eq!(sandbox.password_of("gmail").as_deref(), Some(password.as_str()), "no master password is asked for");
    assert!(sandbox.everything_stored().contains("gmail"));
}

#[test]
fn nothing_written_in_the_credential_store_makes_apppass_decrypt_the_vault() {
    // What the store keeps about the master password is not encrypted, so a program with
    // access to the store can add to it. Whatever it adds, giving the master password only
    // reads the vault.
    let (sandbox, password) = protected_vault();
    let descriptor = sandbox.stored_file("apppass-meta", "lock");
    let mut tampered: serde_json::Value = serde_json::from_slice(&std::fs::read(&descriptor).unwrap()).unwrap();
    tampered["pending"] = "unseal".into();
    std::fs::write(&descriptor, tampered.to_string()).unwrap();

    let read = sandbox.unlocked(&["--get", "gmail"]);

    assert!(read.status.success(), "stderr={}", stderr_of(&read));
    assert_eq!(stdout_of(&read).trim_end(), password);
    assert!(stdout_of(&sandbox.run(&["--master-password", "status"])).contains("has a master password"));
    let stored = sandbox.everything_stored();
    for private in [password.as_str(), "gmail", "me@example.com"] {
        assert!(!stored.contains(private), "'{private}' was decrypted into the credential store");
    }
}

#[test]
fn a_password_planted_in_a_protected_vault_is_refused() {
    let (sandbox, password) = protected_vault();
    std::fs::write(sandbox.stored_file("apppass", "gmail"), "chosen-by-someone-else").unwrap();

    let read = sandbox.unlocked(&["--get", "gmail"]);

    assert_eq!(read.status.code(), Some(1), "stderr={}", stderr_of(&read));
    assert!(!stdout_of(&read).contains("chosen-by-someone-else") && !stdout_of(&read).contains(&password));
    assert!(stderr_of(&read).contains("not encrypted"), "stderr={}", stderr_of(&read));
}

#[test]
fn an_interrupted_protection_is_finished_by_repair_and_only_when_asked() {
    // As if `--master-password set` had died before it reached gmail: the vault has its
    // master password and that password is still stored as it was.
    let (sandbox, password) = protected_vault();
    let secret = sandbox.stored_file("apppass", "gmail");
    std::fs::write(&secret, &password).unwrap();

    let refused = sandbox.unlocked(&["--get", "gmail"]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(stderr_of(&refused).contains("--master-password repair"), "stderr={}", stderr_of(&refused));
    assert_eq!(std::fs::read_to_string(&secret).unwrap(), password, "reading did not convert anything");

    let unconfirmed = sandbox.unlocked(&["--master-password", "repair"]);
    assert_eq!(unconfirmed.status.code(), Some(5), "it asks first, and a script must say --yes");
    assert_eq!(sandbox.run(&["--master-password", "repair", "--yes"]).status.code(), Some(7), "and it is locked");

    let repaired = sandbox.unlocked(&["--master-password", "repair", "--yes"]);
    assert!(repaired.status.success(), "stderr={}", stderr_of(&repaired));
    assert!(stdout_of(&repaired).contains("1 value"), "stdout={}", stdout_of(&repaired));
    assert!(!sandbox.everything_stored().contains(&password));
    assert_eq!(stdout_of(&sandbox.unlocked(&["--get", "gmail"])).trim_end(), password);

    let again = sandbox.unlocked(&["--master-password", "repair", "--yes"]);
    assert!(stdout_of(&again).contains("already encrypted"), "stdout={}", stdout_of(&again));
}

#[test]
fn a_protected_vault_whose_list_was_deleted_says_so_and_keeps_its_key() {
    // The list is the only thing that says what the vault holds. A program with access to
    // the credential store cannot read it, but it can delete it.
    let (sandbox, password) = protected_vault();
    std::fs::remove_file(sandbox.stored_file("apppass-meta", "index")).unwrap();

    let listed = sandbox.unlocked(&["--list"]);
    assert_eq!(listed.status.code(), Some(1), "it is not an empty vault: stdout={}", stdout_of(&listed));
    assert!(stderr_of(&listed).contains("its list is gone"), "stderr={}", stderr_of(&listed));
    assert_ne!(sandbox.unlocked(&["--app", "new"]).status.code(), Some(0), "and nothing is added to it");

    // Removing the master password would throw away the key of entries nothing names.
    let removed = sandbox.unlocked(&["--master-password", "remove", "--yes"]);
    assert_eq!(removed.status.code(), Some(1), "stderr={}", stderr_of(&removed));
    assert!(stdout_of(&sandbox.run(&["--master-password", "status"])).contains("has a master password"));

    // The way out that the message gives: an empty list, and the entries listed again.
    let repaired = sandbox.unlocked(&["--master-password", "repair", "--yes"]);
    assert!(repaired.status.success(), "stderr={}", stderr_of(&repaired));
    assert!(stderr_of(&repaired).contains("--adopt"), "it says that nothing lists what the vault held");
    let adopted = sandbox.unlocked(&["--adopt", "gmail"]);
    assert!(adopted.status.success(), "stderr={}", stderr_of(&adopted));
    assert_eq!(stdout_of(&sandbox.unlocked(&["--get", "gmail"])).trim_end(), password);
}

#[test]
fn a_vault_emptied_by_its_owner_is_still_an_encrypted_vault() {
    let (sandbox, _) = protected_vault();
    assert!(sandbox.unlocked(&["--delete", "gmail", "--permanent", "--yes"]).status.success());

    let listed = sandbox.unlocked(&["--list"]);

    assert!(listed.status.success(), "stderr={}", stderr_of(&listed));
    assert!(!stdout_of(&listed).contains("gmail"));
    assert!(sandbox.everything_stored().contains("apppass-sealed:1:"), "the empty list is stored encrypted");
    assert!(sandbox.unlocked(&["--app", "bank"]).status.success());
    assert!(stdout_of(&sandbox.unlocked(&["--list"])).contains("bank"));
}

#[test]
fn repair_has_nothing_to_do_in_a_vault_without_a_master_password() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());

    let repair = sandbox.run(&["--master-password", "repair", "--yes"]);

    assert_eq!(repair.status.code(), Some(5), "stderr={}", stderr_of(&repair));
    assert!(sandbox.password_of("gmail").is_some());
}

#[test]
fn a_master_password_is_not_set_twice_or_too_short_or_to_something_unknown() {
    let (sandbox, _) = protected_vault();

    let twice = sandbox.run_with_input(&["--master-password", "set"], "another horse entirely\n");
    assert_eq!(twice.status.code(), Some(5), "stderr={}", stderr_of(&twice));

    let fresh = Sandbox::new();
    assert_eq!(fresh.run_with_input(&["--master-password", "set"], "short\n").status.code(), Some(5));
    assert!(stdout_of(&fresh.run(&["--master-password", "status"])).contains("no master password"));
    assert_eq!(fresh.run(&["--master-password", "forget"]).status.code(), Some(5));
}

#[test]
fn an_export_of_a_protected_vault_needs_the_master_password_and_imports_elsewhere() {
    let (sandbox, password) = protected_vault();
    let file = sandbox.file("vault.csv");

    assert_eq!(sandbox.run(&["--export", &file]).status.code(), Some(7));
    assert!(sandbox.unlocked(&["--export", &file]).status.success());

    let destination = Sandbox::new();
    assert!(destination.run(&["--import", &file]).status.success());
    assert_eq!(destination.password_of("gmail").as_deref(), Some(password.as_str()));
}

// --- Encrypted exports ---------------------------------------------------------------------

const PASSPHRASE: &str = "correct horse battery\n";

/// A vault with "gmail" in it, exported encrypted. Returns the sandbox, the file and the password.
fn vault_exported_encrypted() -> (Sandbox, String, String) {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail", "--username", "me@example.com"]).status.success());
    let password = sandbox.password_of("gmail").unwrap();
    let file = sandbox.file("vault.apppass");
    let exported = sandbox.run_with_input(&["--export", &file, "--encrypt"], PASSPHRASE);
    assert!(exported.status.success(), "stderr={}", stderr_of(&exported));
    (sandbox, file, password)
}

#[test]
fn an_encrypted_export_shows_nothing_of_the_vault_and_imports_back_with_its_passphrase() {
    let (_origin, file, password) = vault_exported_encrypted();
    let destination = Sandbox::new();

    let content = std::fs::read_to_string(&file).unwrap();
    assert!(content.starts_with("apppass encrypted export 1\n"), "{content}");
    for secret in [password.as_str(), "gmail", "me@example.com"] {
        assert!(!content.contains(secret), "'{secret}' can be read in the file");
    }

    let imported = destination.run_with_input(&["--import", &file], PASSPHRASE);

    assert!(imported.status.success(), "stderr={}", stderr_of(&imported));
    assert_eq!(destination.password_of("gmail").as_deref(), Some(password.as_str()));
    assert!(destination.stdout(&["--info", "gmail"]).contains("me@example.com"));
}

#[test]
fn an_encrypted_export_says_that_it_is_encrypted_instead_of_warning_about_plain_text() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());

    let encrypted = sandbox.run_with_input(&["--export", &sandbox.file("a"), "--encrypt"], PASSPHRASE);
    let plain = sandbox.run(&["--export", &sandbox.file("b")]);

    assert!(stdout_of(&encrypted).contains("encrypted") && !stderr_of(&encrypted).contains("plain text"));
    assert!(stderr_of(&plain).contains("plain text"));
}

#[test]
fn an_encrypted_export_does_not_open_with_another_passphrase() {
    let (_origin, file, _) = vault_exported_encrypted();
    let destination = Sandbox::new();

    let refused = destination.run_with_input(&["--import", &file], "another horse battery\n");

    assert_eq!(refused.status.code(), Some(5), "stderr={}", stderr_of(&refused));
    assert!(stderr_of(&refused).contains("passphrase"), "{}", stderr_of(&refused));
    assert_eq!(destination.stdout(&["--list"]), "", "nothing was imported");
}

#[test]
fn an_encrypted_export_that_was_changed_is_refused() {
    let (_origin, file, _) = vault_exported_encrypted();
    let content = std::fs::read_to_string(&file).unwrap();
    let body_starts = content.find("\n\n").unwrap() + 2;
    let mut changed = content.into_bytes();
    changed[body_starts + 40] = if changed[body_starts + 40] == b'A' { b'B' } else { b'A' };
    std::fs::write(&file, changed).unwrap();
    let destination = Sandbox::new();

    let refused = destination.run_with_input(&["--import", &file], PASSPHRASE);

    assert_eq!(refused.status.code(), Some(5), "stderr={}", stderr_of(&refused));
    assert_eq!(destination.stdout(&["--list"]), "");
}

#[test]
fn a_passphrase_too_short_to_protect_an_export_is_refused_and_no_file_is_written() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());
    let file = sandbox.file("vault.apppass");

    let refused = sandbox.run_with_input(&["--export", &file, "--encrypt"], "short\n");

    assert_eq!(refused.status.code(), Some(5), "stderr={}", stderr_of(&refused));
    assert!(!std::path::Path::new(&file).exists());
}

#[test]
fn a_dry_run_reads_an_encrypted_file_too() {
    let (_origin, file, _) = vault_exported_encrypted();
    let destination = Sandbox::new();

    let planned = destination.run_with_input(&["--import", &file, "--dry-run"], PASSPHRASE);

    assert!(planned.status.success(), "stderr={}", stderr_of(&planned));
    assert!(stdout_of(&planned).contains("1 new: gmail"), "{}", stdout_of(&planned));
    assert_eq!(destination.stdout(&["--list"]), "");
}

#[test]
fn an_import_can_demand_an_encrypted_file() {
    let (_origin, encrypted, password) = vault_exported_encrypted();
    let destination = Sandbox::new();
    let plain = destination.file("planted.csv");
    std::fs::write(&plain, "application,password\r\ngmail,planted\r\n").unwrap();

    // A plain file where an encrypted one was expected: refused, whatever passphrase comes with it.
    let refused = destination.run_with_input(&["--import", &plain, "--encrypted"], PASSPHRASE);
    assert_eq!(refused.status.code(), Some(5), "stderr={}", stderr_of(&refused));
    assert!(stderr_of(&refused).contains("not encrypted"), "{}", stderr_of(&refused));
    assert_eq!(destination.stdout(&["--list"]), "", "nothing was imported");

    let accepted = destination.run_with_input(&["--import", &encrypted, "--encrypted"], PASSPHRASE);
    assert!(accepted.status.success(), "stderr={}", stderr_of(&accepted));
    assert_eq!(destination.password_of("gmail").as_deref(), Some(password.as_str()));
}

#[test]
fn an_import_of_a_plain_file_says_that_it_was_not_encrypted() {
    let sandbox = Sandbox::new();
    let plain = sandbox.file("plain.csv");
    std::fs::write(&plain, "application,password\r\ngmail,s3cret\r\n").unwrap();

    let imported = sandbox.run(&["--import", &plain]);

    assert!(imported.status.success(), "stderr={}", stderr_of(&imported));
    assert!(stdout_of(&imported).contains("not encrypted"), "{}", stdout_of(&imported));
}

// --- Importing what other password managers export ----------------------------------------

/// Imports `content` as a file into a new vault and returns the vault and what was printed.
fn imported(content: &str) -> (Sandbox, String) {
    let sandbox = Sandbox::new();
    let file = sandbox.file("export.csv");
    std::fs::write(&file, content).unwrap();
    let output = sandbox.run(&["--import", &file]);
    assert!(output.status.success(), "stderr={}", stderr_of(&output));
    (sandbox, stdout_of(&output))
}

fn listed(sandbox: &Sandbox) -> Vec<String> {
    sandbox.stdout(&["--list"]).lines().map(String::from).collect()
}

#[test]
fn a_bitwarden_export_is_imported_with_its_details_and_without_its_notes_only_items() {
    let (sandbox, said) = imported(concat!(
        "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n",
        "Work,,login,GitHub,2FA is on the phone,,0,https://github.com/login,octocat,gh-s3cret,\n",
        ",,note,Wifi at home,just a note,,0,,,,\n",
    ));

    assert_eq!(listed(&sandbox), ["GitHub"]);
    assert_eq!(sandbox.password_of("GitHub").as_deref(), Some("gh-s3cret"));
    let info = sandbox.stdout(&["--info", "GitHub"]);
    for expected in ["octocat", "https://github.com/login", "2FA is on the phone", "Work"] {
        assert!(info.contains(expected), "'{expected}' is missing from:\n{info}");
    }
    assert!(said.contains("1 without a password"), "it says what it left out: {said}");
}

#[test]
fn a_browser_export_is_imported() {
    let (sandbox, _) =
        imported("name,url,username,password,note\nexample.com,https://example.com/,me,pw-1,from Chrome\n");

    assert_eq!(sandbox.password_of("example.com").as_deref(), Some("pw-1"));
    let info = sandbox.stdout(&["--info", "example.com"]);
    assert!(info.contains("Username: me") && info.contains("from Chrome"), "{info}");
}

#[test]
fn a_firefox_export_has_no_names_so_each_entry_is_named_after_its_site() {
    let (sandbox, _) = imported(concat!(
        "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"\n",
        "\"https://www.example.com\",\"alice\",\"pw-a\",,\"https://www.example.com\",\"{1}\",\"1\",\"2\",\"3\"\n",
        "\"https://www.example.com\",\"bob\",\"pw-b\",,\"https://www.example.com\",\"{2}\",\"1\",\"2\",\"3\"\n",
        "\"https://mail.example.org:8443/login?x=1\",\"carol\",\"pw-c\",,\"\",\"{3}\",\"1\",\"2\",\"3\"\n",
    ));

    assert_eq!(listed(&sandbox), ["example.com", "example.com (bob)", "mail.example.org"]);
    assert_eq!(sandbox.password_of("example.com").as_deref(), Some("pw-a"));
    assert_eq!(sandbox.password_of("example.com (bob)").as_deref(), Some("pw-b"));
}

#[test]
fn keepass_one_password_and_lastpass_exports_are_imported() {
    let keepassxc = concat!(
        "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\",\"Icon\",\"Last Modified\",\"Created\"\n",
        "\"Root/Internet\",\"Forum\",\"me\",\"pw-k\",\"https://forum.example\",\"\",\"\",\"0\",\"2026-01-01T00:00:00Z\",\"2026-01-01T00:00:00Z\"\n",
    );
    let (sandbox, _) = imported(keepassxc);
    assert_eq!(sandbox.password_of("Forum").as_deref(), Some("pw-k"));
    assert!(sandbox.stdout(&["--info", "Forum"]).contains("Root/Internet"), "the group becomes a tag");

    let keepass = "\"Account\",\"Login Name\",\"Password\",\"Web Site\",\"Comments\"\n\"Bank\",\"me\",\"pw-b\",\"https://bank.example\",\"pin elsewhere\"\n";
    let (sandbox, _) = imported(keepass);
    assert_eq!(sandbox.password_of("Bank").as_deref(), Some("pw-b"));
    assert!(sandbox.stdout(&["--info", "Bank"]).contains("pin elsewhere"));

    let one_password = "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\nShop,https://shop.example,me,pw-1,,false,false,personal,gift card\n";
    let (sandbox, _) = imported(one_password);
    assert_eq!(sandbox.password_of("Shop").as_deref(), Some("pw-1"));
    assert!(sandbox.stdout(&["--info", "Shop"]).contains("personal"));

    let lastpass =
        "url,username,password,totp,extra,name,grouping,fav\nhttps://news.example,me,pw-l,,a note,News,Reading,0\n";
    let (sandbox, _) = imported(lastpass);
    assert_eq!(sandbox.password_of("News").as_deref(), Some("pw-l"));
    let info = sandbox.stdout(&["--info", "News"]);
    assert!(info.contains("a note") && info.contains("Reading"), "{info}");
}

#[test]
fn entries_with_the_same_name_in_another_managers_file_are_told_apart() {
    let (sandbox, _) = imported("name,url,username,password\nGoogle,https://google.com,work,pw-1\nGoogle,https://google.com,home,pw-2\nGoogle,https://google.com,home,pw-3\n");

    assert_eq!(listed(&sandbox), ["Google", "Google (home)", "Google (home) 2"]);
}

#[test]
fn text_that_could_drive_a_terminal_is_removed_from_what_another_manager_exported() {
    let (sandbox, _) =
        imported("name,url,username,password,note\nBad\u{1b}[2JName,https://x.example,me\u{202e},pw\u{1b}kept,note\n");

    assert_eq!(listed(&sandbox), ["Bad[2JName"]);
    assert_eq!(sandbox.password_of("Bad[2JName").as_deref(), Some("pw\u{1b}kept"), "a password is never altered");
    assert!(sandbox.stdout(&["--info", "Bad[2JName"]).contains("Username: me\n"));
}

#[test]
fn a_header_that_cannot_be_used_is_not_imported_as_if_it_were_an_entry() {
    let sandbox = Sandbox::new();
    let file = sandbox.file("logins.csv");
    std::fs::write(&file, "username,password\nme,pw-1\n").unwrap();

    let output = sandbox.run(&["--import", &file]);

    assert_eq!(output.status.code(), Some(5), "stderr={}", stderr_of(&output));
    assert!(stderr_of(&output).contains("header"), "{}", stderr_of(&output));
    assert_eq!(sandbox.stdout(&["--list"]), "", "nothing was imported, not even a 'username'");
}

#[test]
fn a_dry_run_of_another_managers_file_shows_the_names_it_would_use() {
    let sandbox = Sandbox::new();
    let file = sandbox.file("logins.csv");
    std::fs::write(&file, "\"url\",\"username\",\"password\"\n\"https://www.example.com\",\"alice\",\"pw-a\"\n")
        .unwrap();

    let planned = sandbox.run(&["--import", &file, "--dry-run"]);

    assert!(stdout_of(&planned).contains("1 new: example.com"), "{}", stdout_of(&planned));
    assert_eq!(sandbox.stdout(&["--list"]), "");
}

// --- Settings: what is chosen once instead of in every command ------------------------------

/// The value of one setting, as `apppass --config NAME` prints it for a program.
fn setting(sandbox: &Sandbox, name: &str) -> String {
    let output = sandbox.run(&["--config", name]);
    assert!(output.status.success(), "{name}: stderr={}", stderr_of(&output));
    stdout_of(&output).trim_end().to_string()
}

fn set(sandbox: &Sandbox, assignment: &str) {
    let output = sandbox.run(&["--config", assignment]);
    assert!(output.status.success(), "{assignment}: stderr={}", stderr_of(&output));
}

#[test]
fn config_lists_every_setting_with_its_default() {
    let listed = Sandbox::new().stdout(&["--config"]);

    let expected = [
        "length = 30",
        "symbols = off",
        "no-ambiguous = off",
        "clipboard-timeout = 45",
        "auto-lock = 300",
        "history = 5",
        "trash-days = 30",
        "backup-folder = none",
        "backup-passphrase = none",
        "backup-every = never",
        "backup-keep = 10",
    ];
    assert_eq!(listed.lines().collect::<Vec<_>>(), expected);
}

#[test]
fn a_setting_is_changed_remembered_and_put_back() {
    let sandbox = Sandbox::new();

    set(&sandbox, "length=12");
    assert_eq!(setting(&sandbox, "length"), "12");
    assert!(sandbox.run(&["--app", "gmail"]).status.success());
    assert_eq!(sandbox.password_of("gmail").unwrap().len(), 12);

    set(&sandbox, "length=");
    assert_eq!(setting(&sandbox, "length"), "30", "an empty value puts the default back");
}

#[test]
fn a_value_that_is_not_valid_or_a_setting_that_does_not_exist_is_refused() {
    let sandbox = Sandbox::new();

    for assignment in [
        "length=4",
        "length=many",
        "auto-lock=5",
        "history=99",
        "trash-days=-1",
        "clipboard-timeout=0",
        "symbols=abc",
        "no-ambiguous=maybe",
        "colour=blue",
        "colour",
    ] {
        let output = sandbox.run(&["--config", assignment]);
        assert_eq!(output.status.code(), Some(5), "{assignment}: stderr={}", stderr_of(&output));
    }
    assert_eq!(sandbox.stdout(&["--config"]), Sandbox::new().stdout(&["--config"]), "nothing was changed");
}

#[test]
fn the_symbols_setting_shapes_generated_passwords_and_a_command_can_override_it() {
    let sandbox = Sandbox::new();
    let has_symbol = |password: &String| password.chars().any(|c| c.is_ascii_punctuation());

    set(&sandbox, "symbols=on");
    assert!(generated(&sandbox, &["--length", "8"], 10).iter().all(has_symbol));
    assert!(!generated(&sandbox, &["--length", "8", "--no-symbols"], 10).iter().any(has_symbol));

    set(&sandbox, "symbols=#");
    assert!(generated(&sandbox, &["--length", "8"], 10).iter().all(|password| password.contains('#')));
    assert_eq!(setting(&sandbox, "symbols"), "#");

    set(&sandbox, "symbols=off");
    assert!(!generated(&sandbox, &["--length", "8"], 10).iter().any(has_symbol));
}

#[test]
fn the_no_ambiguous_setting_shapes_generated_passwords_and_a_command_can_override_it() {
    let sandbox = Sandbox::new();
    let ambiguous = |password: &String| password.contains(|c| AMBIGUOUS.contains(c));

    set(&sandbox, "no-ambiguous=on");
    assert!(!generated(&sandbox, &["--length", "128"], 5).iter().any(ambiguous));
    assert!(generated(&sandbox, &["--length", "128", "--ambiguous"], 5).iter().any(ambiguous));
}

#[test]
fn the_history_setting_limits_the_previous_passwords_that_are_kept() {
    let sandbox = Sandbox::new();
    let previous =
        |sandbox: &Sandbox| json_of(&sandbox.run(&["--history", "gmail", "--json"])).as_array().unwrap().len();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());

    set(&sandbox, "history=2");
    for _ in 0..4 {
        assert!(sandbox.run(&["--update", "gmail"]).status.success());
    }
    assert_eq!(previous(&sandbox), 2);

    set(&sandbox, "history=0");
    assert!(sandbox.run(&["--update", "gmail"]).status.success());
    assert_eq!(previous(&sandbox), 0, "nothing is kept, and what was kept is dropped");
}

#[test]
fn with_no_days_in_the_trash_a_deleted_entry_is_destroyed() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());

    set(&sandbox, "trash-days=0");
    let deleted = sandbox.run(&["--delete", "gmail", "--yes"]);

    assert!(stdout_of(&deleted).contains("permanently"), "{}", stdout_of(&deleted));
    assert!(sandbox.stdout(&["--trash"]).contains("The trash is empty"));
}

#[test]
fn the_days_in_the_trash_are_those_of_the_setting() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());

    set(&sandbox, "trash-days=7");
    assert!(stdout_of(&sandbox.run(&["--delete", "gmail", "--yes"])).contains("7 days"));

    let trash = json_of(&sandbox.run(&["--trash", "--json"]));
    let kept = trash[0]["kept_until"].as_u64().unwrap() - trash[0]["deleted_at"].as_u64().unwrap();
    assert_eq!(kept, 7 * 24 * 60 * 60);
}

#[test]
fn the_clipboard_timeout_setting_is_used_unless_the_command_says_otherwise() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());

    set(&sandbox, "clipboard-timeout=7");

    assert!(stdout_of(&sandbox.at_a_terminal(&["--get", "gmail"])).contains("7 seconds"));
    let overridden = sandbox.at_a_terminal(&["--get", "gmail", "--clipboard-timeout", "9"]);
    assert!(stdout_of(&overridden).contains("9 seconds"));
}

#[test]
fn the_settings_have_a_json_form() {
    let sandbox = Sandbox::new();
    set(&sandbox, "symbols=on");

    let settings = json_of(&sandbox.run(&["--config", "--json"]));

    assert_eq!(settings["length"], 30);
    assert_eq!(settings["symbols"], "on");
    assert_eq!(settings["no-ambiguous"], false);
    assert_eq!(settings["trash-days"], 30);
}

#[test]
fn at_a_terminal_the_settings_are_explained() {
    let explained = stdout_of(&Sandbox::new().at_a_terminal(&["--config"]));

    assert!(explained.contains("length = 30") && explained.contains("from 8 to 128"), "{explained}");
    assert!(explained.contains("--config NAME=VALUE"), "it says how to change one: {explained}");
}

// --- What a generated password is made of ---------------------------------------------------

const AMBIGUOUS: &str = "0Oo1lI|";

/// Generates `samples` passwords with `options` and returns them.
fn generated(sandbox: &Sandbox, options: &[&str], samples: usize) -> Vec<String> {
    (0..samples)
        .map(|_| {
            let output = sandbox.run(&[&["--generate"], options].concat());
            assert!(output.status.success(), "{options:?}: stderr={}", stderr_of(&output));
            stdout_of(&output).trim_end_matches(['\r', '\n']).to_string()
        })
        .collect()
}

#[test]
fn generate_prints_a_password_to_a_script_and_stores_nothing() {
    let sandbox = Sandbox::new();

    let passwords = generated(&sandbox, &[], 3);

    assert!(passwords.iter().all(|password| password.len() == 30), "{passwords:?}");
    assert_ne!(passwords[0], passwords[1]);
    assert_eq!(sandbox.stdout(&["--list"]), "", "nothing was saved");
}

#[test]
fn a_generated_password_always_has_a_lower_case_letter_an_upper_case_one_and_a_digit() {
    let sandbox = Sandbox::new();

    for password in generated(&sandbox, &["--length", "8"], 40) {
        assert_eq!(password.len(), 8);
        assert!(password.chars().all(|c| c.is_ascii_alphanumeric()), "{password}");
        assert!(password.chars().any(|c| c.is_ascii_lowercase()), "{password}");
        assert!(password.chars().any(|c| c.is_ascii_uppercase()), "{password}");
        assert!(password.chars().any(|c| c.is_ascii_digit()), "{password}");
    }
}

#[test]
fn symbols_are_included_when_asked_for() {
    let sandbox = Sandbox::new();

    for password in generated(&sandbox, &["--length", "8", "--symbols"], 30) {
        assert!(password.chars().any(|c| c.is_ascii_punctuation()), "no symbol in {password}");
        assert!(password.chars().all(|c| c.is_ascii_alphanumeric() || c.is_ascii_punctuation()), "{password}");
    }
}

#[test]
fn the_symbols_can_be_chosen_for_sites_that_accept_only_some() {
    let sandbox = Sandbox::new();

    for password in generated(&sandbox, &["--length", "10", "--symbols", "#-"], 30) {
        assert!(password.contains(['#', '-']), "none of the chosen symbols in {password}");
        assert!(password.chars().all(|c| c.is_ascii_alphanumeric() || "#-".contains(c)), "{password}");
    }
}

#[test]
fn characters_that_look_alike_are_left_out_when_asked() {
    let sandbox = Sandbox::new();

    for password in generated(&sandbox, &["--length", "64", "--no-ambiguous", "--symbols"], 20) {
        assert!(!password.contains(|c| AMBIGUOUS.contains(c)), "{password}");
    }
}

#[test]
fn a_set_of_symbols_that_is_not_made_of_symbols_is_refused() {
    let sandbox = Sandbox::new();

    for set in ["abc", "# -", "", "é"] {
        let output = sandbox.run(&["--generate", "--symbols", set]);
        assert_eq!(output.status.code(), Some(5), "{set:?}: stderr={}", stderr_of(&output));
        assert_eq!(stdout_of(&output), "", "{set:?}");
    }
}

#[test]
fn the_same_options_shape_the_passwords_that_are_saved() {
    let sandbox = Sandbox::new();

    assert!(sandbox.run(&["--app", "gmail", "--symbols", "#", "--length", "12"]).status.success());
    assert!(sandbox.password_of("gmail").unwrap().contains('#'));

    assert!(sandbox.run(&["--update", "gmail", "--no-ambiguous", "--length", "64"]).status.success());
    let regenerated = sandbox.password_of("gmail").unwrap();
    assert!(!regenerated.contains('#'), "the options are those of each command: {regenerated}");
    assert!(!regenerated.contains(|c| AMBIGUOUS.contains(c)), "{regenerated}");

    assert!(sandbox.run(&["--temporary", "vpn", "--symbols", "#", "--length", "12"]).status.success());
    assert!(sandbox.password_of("vpn").unwrap().contains('#'));
}

#[test]
fn a_new_password_comes_with_its_strength_in_bits() {
    let sandbox = Sandbox::new();

    let created = sandbox.run(&["--app", "gmail"]);
    assert!(stdout_of(&created).contains("178 bits"), "30 letters and digits: {}", stdout_of(&created));

    let at_a_terminal = sandbox.at_a_terminal(&["--generate", "--length", "20", "--symbols"]);
    let said = stdout_of(&at_a_terminal);
    assert!(said.contains("bits") && said.contains("clipboard"), "{said}");
    assert_eq!(sandbox.clipboard().map(|copied| copied.len()), Some(20), "it is copied, not printed");
    assert!(!said.contains(&sandbox.clipboard().unwrap()));
}

#[test]
fn what_a_password_is_made_of_needs_a_command_that_generates_one() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());

    for arguments in [vec!["--symbols"], vec!["--no-ambiguous", "--get", "gmail"]] {
        let output = sandbox.run(&arguments);
        assert_eq!(output.status.code(), Some(5), "{arguments:?}: stderr={}", stderr_of(&output));
    }
}

// --- Finding entries, and output that a program can read -----------------------------------

/// "github", "gmail" and "bank", the first two with details.
fn vault_with_three_entries() -> Sandbox {
    let sandbox = Sandbox::new();
    let github =
        ["--app", "github", "--username", "octocat", "--url", "https://github.com/login", "--tags", "work, code"];
    let gmail = ["--app", "gmail", "--username", "me@example.com", "--tags", "personal", "--notes", "Recovery codes"];
    assert!(sandbox.run(&github).status.success());
    assert!(sandbox.run(&gmail).status.success());
    assert!(sandbox.run(&["--app", "bank"]).status.success());
    sandbox
}

/// The names printed by `apppass --list TEXT` when a program reads them.
fn found(sandbox: &Sandbox, text: &str) -> Vec<String> {
    let output = sandbox.run(&["--list", text]);
    assert!(output.status.success(), "{text}: stderr={}", stderr_of(&output));
    stdout_of(&output).lines().map(String::from).collect()
}

fn json_of(output: &Output) -> serde_json::Value {
    assert!(output.status.success() || output.status.code() == Some(1), "stderr={}", stderr_of(output));
    serde_json::from_str(&stdout_of(output))
        .unwrap_or_else(|error| panic!("not JSON ({error}):\n{}", stdout_of(output)))
}

#[test]
fn listing_with_a_text_shows_the_entries_that_have_it_anywhere() {
    let sandbox = vault_with_three_entries();

    assert_eq!(found(&sandbox, "git"), ["github"], "in the name");
    assert_eq!(found(&sandbox, "EXAMPLE.com"), ["gmail"], "in the user name, whatever the case");
    assert_eq!(found(&sandbox, "login"), ["github"], "in the address");
    assert_eq!(found(&sandbox, "work"), ["github"], "in a tag");
    assert_eq!(found(&sandbox, "recovery"), ["gmail"], "in the notes");
    assert_eq!(found(&sandbox, "g"), ["github", "gmail"]);
    assert!(found(&sandbox, "nothing-like-this").is_empty());
}

#[test]
fn every_word_of_the_text_must_be_found() {
    let sandbox = vault_with_three_entries();

    assert_eq!(found(&sandbox, "personal me@"), ["gmail"]);
    assert!(found(&sandbox, "personal octocat").is_empty(), "no entry has both");
}

#[test]
fn a_list_without_a_text_is_still_everything() {
    let sandbox = vault_with_three_entries();

    assert_eq!(sandbox.stdout(&["--list"]).lines().collect::<Vec<_>>(), ["bank", "github", "gmail"]);
    assert_eq!(sandbox.stdout(&["-l"]).lines().count(), 3);
    assert_eq!(sandbox.stdout(&["--list", "--show"]).matches("Password:").count(), 3, "--show is not a text");
}

#[test]
fn listing_as_json_gives_what_is_recorded_and_no_password() {
    let sandbox = vault_with_three_entries();
    let password = sandbox.password_of("github").unwrap();

    let output = sandbox.run(&["--list", "--json"]);
    let listed = json_of(&output);

    let entries = listed.as_array().expect("an array");
    let names: Vec<&str> = entries.iter().map(|entry| entry["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["bank", "github", "gmail"]);
    let github = &entries[1];
    assert_eq!(github["kind"], "generated");
    assert_eq!(github["username"], "octocat");
    assert_eq!(github["url"], "https://github.com/login");
    assert_eq!(github["tags"], serde_json::json!(["work", "code"]));
    assert!(github["created_at"].is_u64() && github["changed_at"].is_u64(), "{github}");
    assert_eq!(github["previous_passwords"], 0);
    assert_eq!(github["password_stored"], true);
    assert!(github.get("password").is_none(), "{github}");
    assert_eq!(entries[0]["username"], "", "a field with nothing recorded is there, and empty");
    assert!(!stdout_of(&output).contains(&password));
}

#[test]
fn listing_as_json_includes_the_passwords_only_with_show() {
    let sandbox = vault_with_three_entries();
    let password = sandbox.password_of("bank").unwrap();

    let listed = json_of(&sandbox.run(&["--list", "bank", "--json", "--show"]));

    assert_eq!(listed.as_array().unwrap().len(), 1, "the text narrows the JSON list too");
    assert_eq!(listed[0]["password"], password.as_str());
}

#[test]
fn an_empty_vault_lists_as_an_empty_json_array() {
    let output = Sandbox::new().run(&["--list", "--json"]);

    assert_eq!(json_of(&output), serde_json::json!([]));
    assert_eq!(stderr_of(&output), "", "nothing else is said to a program");
}

#[test]
fn info_history_and_trash_have_json_forms() {
    let sandbox = vault_with_three_entries();
    assert!(sandbox.run(&["--update", "github"]).status.success());
    assert!(sandbox.run(&["--delete", "bank", "--yes"]).status.success());

    let info = json_of(&sandbox.run(&["--info", "github", "--json"]));
    assert_eq!((info["name"].as_str(), info["username"].as_str()), (Some("github"), Some("octocat")));
    assert_eq!(info["previous_passwords"], 1);
    assert!(info.get("password").is_none());

    let history = json_of(&sandbox.run(&["--history", "github", "--json"]));
    assert_eq!(history.as_array().unwrap().len(), 1);
    assert_eq!((history[0]["number"].as_u64(), history[0]["kind"].as_str()), (Some(1), Some("generated")));
    assert!(history[0]["replaced_at"].is_u64());

    let trash = json_of(&sandbox.run(&["--trash", "--json"]));
    assert_eq!(trash[0]["name"], "bank");
    assert!(trash[0]["deleted_at"].as_u64() < trash[0]["kept_until"].as_u64());
}

#[test]
fn the_doctor_reports_as_json_and_keeps_its_exit_code() {
    let sandbox = vault_with_three_entries();
    sandbox.remove_directly("apppass", "bank");

    let output = sandbox.run(&["--doctor", "--json"]);
    let report = json_of(&output);

    assert_eq!(output.status.code(), Some(1), "a vault that needs attention is still an error");
    assert_eq!((report["ok"].as_u64(), report["missing"].as_u64()), (Some(2), Some(1)));
    let entries = report["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!((entries[0]["name"].as_str(), entries[0]["status"].as_str()), (Some("bank"), Some("missing")));
    assert_eq!(entries[1]["status"], "ok");
}

#[test]
fn json_is_refused_by_a_command_that_has_no_json_form() {
    let sandbox = Sandbox::new();

    let output = sandbox.run(&["--app", "gmail", "--json"]);

    assert_eq!(output.status.code(), Some(5), "stderr={}", stderr_of(&output));
    assert_eq!(sandbox.password_of("gmail"), None, "nothing was created");
}

// --- Deleting: a confirmation first, and a trash to restore from ---------------------------

#[test]
fn deleting_from_a_script_needs_an_explicit_yes() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());

    let refused = sandbox.run(&["--delete", "gmail"]);

    assert_eq!(refused.status.code(), Some(5), "stderr={}", stderr_of(&refused));
    assert!(stderr_of(&refused).contains("--yes"), "it says how to confirm: {}", stderr_of(&refused));
    assert!(sandbox.password_of("gmail").is_some(), "nothing was deleted");

    assert!(sandbox.run(&["--delete", "gmail", "--yes"]).status.success());
    assert_eq!(sandbox.password_of("gmail"), None);
}

#[test]
fn at_a_terminal_deleting_asks_and_only_a_yes_deletes() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());

    for answer in ["n\n", "\n", "maybe\n", ""] {
        let kept = sandbox.at_a_terminal_answering(&["--delete", "gmail"], answer);
        assert!(kept.status.success(), "{answer:?}: stderr={}", stderr_of(&kept));
        assert!(stdout_of(&kept).contains("Nothing was deleted"), "{answer:?}: {}", stdout_of(&kept));
        assert!(sandbox.password_of("gmail").is_some(), "{answer:?}");
    }

    let deleted = sandbox.at_a_terminal_answering(&["--delete", "gmail"], "y\n");
    assert!(deleted.status.success(), "stderr={}", stderr_of(&deleted));
    assert!(stderr_of(&deleted).contains("Delete 'gmail'?"), "the question is asked: {}", stderr_of(&deleted));
    assert_eq!(sandbox.password_of("gmail"), None);
}

#[test]
fn a_deleted_entry_is_listed_in_the_trash_and_can_be_restored() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail", "--username", "me@example.com"]).status.success());
    let password = sandbox.password_of("gmail").unwrap();

    let deleted = sandbox.run(&["--delete", "gmail", "--yes"]);
    assert!(stdout_of(&deleted).contains("trash"), "it says where it went: {}", stdout_of(&deleted));
    let trash = sandbox.stdout(&["--trash"]);
    assert!(trash.contains("gmail") && trash.contains("deleted 20") && trash.contains("kept until 20"), "{trash}");
    assert!(!trash.contains(&password), "the trash never shows a password");
    assert_eq!(sandbox.stdout(&["--list"]), "");

    let restored = sandbox.run(&["--restore", "gmail"]);

    assert!(restored.status.success(), "stderr={}", stderr_of(&restored));
    assert_eq!(sandbox.password_of("gmail").as_deref(), Some(password.as_str()));
    assert!(sandbox.stdout(&["--info", "gmail"]).contains("me@example.com"));
    assert!(sandbox.stdout(&["--trash"]).contains("The trash is empty"));
}

#[test]
fn restoring_is_refused_while_the_name_is_in_use_and_for_what_is_not_in_the_trash() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());
    assert!(sandbox.run(&["--delete", "gmail", "--yes"]).status.success());
    assert!(sandbox.run(&["--app", "gmail"]).status.success());
    let current = sandbox.password_of("gmail");

    assert_eq!(sandbox.run(&["--restore", "gmail"]).status.code(), Some(4));
    assert_eq!(sandbox.password_of("gmail"), current);
    assert_eq!(sandbox.run(&["--restore", "nope"]).status.code(), Some(3));
}

#[test]
fn deleting_permanently_skips_the_trash() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());

    assert!(sandbox.run(&["--delete", "gmail", "--permanent", "--yes"]).status.success());

    assert!(sandbox.stdout(&["--trash"]).contains("The trash is empty"));
    assert_eq!(sandbox.run(&["--restore", "gmail"]).status.code(), Some(3));
}

#[test]
fn emptying_the_trash_needs_a_confirmation_and_destroys_what_is_in_it() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());
    assert!(sandbox.run(&["--delete", "gmail", "--yes"]).status.success());

    let refused = sandbox.run(&["--empty-trash"]);
    assert_eq!(refused.status.code(), Some(5), "stderr={}", stderr_of(&refused));
    assert!(sandbox.stdout(&["--trash"]).contains("gmail"));

    let emptied = sandbox.run(&["--empty-trash", "--yes"]);
    assert!(emptied.status.success(), "stderr={}", stderr_of(&emptied));
    assert!(sandbox.stdout(&["--trash"]).contains("The trash is empty"));
    assert_eq!(sandbox.run(&["--restore", "gmail"]).status.code(), Some(3));
}

#[test]
fn a_temporary_password_is_destroyed_when_deleted_instead_of_trashed() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--temporary", "vpn"]).status.success());

    let deleted = sandbox.run(&["--delete", "vpn", "--yes"]);

    assert!(deleted.status.success(), "stderr={}", stderr_of(&deleted));
    assert!(sandbox.stdout(&["--trash"]).contains("The trash is empty"));
}

#[test]
fn deleting_something_that_does_not_exist_is_not_found_before_any_question() {
    let sandbox = Sandbox::new();

    assert_eq!(sandbox.run(&["--delete", "nope"]).status.code(), Some(3));
    assert_eq!(sandbox.at_a_terminal_answering(&["--delete", "nope"], "y\n").status.code(), Some(3));
}

// --- A command that apppass suggests is safe to copy and paste -----------------------------

/// The part of `text` between backticks that mentions `needle`, if there is one. That is
/// how apppass writes the commands it suggests.
fn suggested_command_with<'a>(text: &'a str, needle: &str) -> Option<&'a str> {
    text.split('`').skip(1).step_by(2).find(|command| command.contains(needle))
}

#[test]
fn a_suggested_command_never_contains_a_name_taken_from_the_vault() {
    // A name can hold anything a shell would act on, and it can arrive in an imported file.
    // Pasting a suggestion that included it would run whatever the name says.
    let sandbox = Sandbox::new();
    let hostile = "$(reboot); echo x";
    assert!(sandbox.run(&["--app", hostile]).status.success());
    assert!(sandbox.run(&["--update", hostile]).status.success());
    sandbox.store_directly("apppass", "$(reboot) unlisted", "a password that nothing lists");

    let mut printed = String::new();
    for arguments in [
        vec!["--history", hostile],
        vec!["--rollback", hostile],
        vec!["--info", hostile],
        vec!["--app", "$(reboot) unlisted"], // refused: it is in the store but not listed
    ] {
        let output = sandbox.run(&arguments);
        printed.push_str(&stdout_of(&output));
        printed.push_str(&stderr_of(&output));
    }
    sandbox.remove_directly("apppass", hostile);
    let doctor = sandbox.run(&["--doctor"]);
    printed.push_str(&stdout_of(&doctor));
    printed.push_str(&stderr_of(&doctor));

    assert!(printed.contains("apppass --rollback") && printed.contains("apppass --adopt"), "{printed}");
    assert_eq!(suggested_command_with(&printed, "reboot"), None, "in:\n{printed}");
}

// --- The console menu duplicated the terminal interface and was retired --------------------

#[test]
fn the_console_menu_is_retired_and_points_to_the_terminal_interface() {
    let sandbox = Sandbox::new();

    for flag in ["-i", "--interactive"] {
        // "0" is what used to leave the menu: if it were still there, the run would succeed.
        let output = sandbox.run_with_input(&[flag], "0\n");

        assert_eq!(output.status.code(), Some(5), "{flag}: stderr={}", stderr_of(&output));
        assert!(stderr_of(&output).contains("--ui"), "{flag}: it says what to use instead: {}", stderr_of(&output));
        assert_eq!(stdout_of(&output), "", "{flag}: no menu is drawn");
    }
}

#[test]
fn the_console_menu_is_not_offered_in_the_help() {
    let help = Sandbox::new().stdout(&["--help"]);

    assert!(!help.contains("--interactive"), "{help}");
}

// ---------------------------------------------------------------------------------------
// The project agrees with itself: one licence, one version, no template leftovers.
// ---------------------------------------------------------------------------------------

/// The text of a file of the project, by its path from the project root.
fn project_file(relative: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

/// Every file below a directory of the project, as (path from the project root, text).
fn project_files_under(relative: &str) -> Vec<(String, String)> {
    fn walk(dir: &std::path::Path, root: &std::path::Path, found: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, root, found);
            } else {
                let name = path.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/");
                found.push((name, std::fs::read_to_string(&path).unwrap_or_default()));
            }
        }
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut found = Vec::new();
    walk(&root.join(relative), root, &mut found);
    found.sort(); // each system lists a directory in an order of its own
    found
}

/// The first `major.minor.patch` that follows `marker` in `text`.
fn version_after(text: &str, marker: &str) -> (u64, u64, u64) {
    let rest = &text[text.find(marker).unwrap_or_else(|| panic!("no {marker:?} found")) + marker.len()..];
    let version: String = rest
        .trim_start_matches(|c: char| !c.is_ascii_digit())
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let mut parts = version.split('.').map(|part| part.parse::<u64>().unwrap());
    (parts.next().unwrap(), parts.next().unwrap(), parts.next().unwrap())
}

#[test]
fn every_manifest_declares_the_licence_of_the_licence_file() {
    let licence = project_file("LICENSE");
    assert!(licence.contains("GNU GENERAL PUBLIC LICENSE") && licence.contains("Version 3, 29 June 2007"));

    let declared = [
        ("Cargo.toml", "license = \"GPL-3.0-only\""),
        ("packaging/winget/apppass.yaml", "License: GPL-3.0-only"),
        ("packaging/homebrew/apppass.rb", "license \"GPL-3.0-only\""),
        ("packaging/scoop/apppass.json", "\"license\": \"GPL-3.0-only\""),
        ("packaging/chocolatey/apppass/apppass.nuspec", "/blob/main/LICENSE</licenseUrl>"),
    ];
    for (file, expected) in declared {
        let text = project_file(file);
        assert!(text.contains(expected), "{file} should contain {expected:?}");
        assert!(!text.contains("MIT") && !text.contains("Apache"), "{file} still names another licence");
    }
}

#[test]
fn the_version_is_written_once_and_is_not_behind_what_is_published() {
    // The program reports the version of the manifest, which is the only place it is written.
    let sandbox = Sandbox::new();
    let output = sandbox.run(&["--version"]);
    let reported = String::from_utf8_lossy(&output.stdout).trim().to_string();
    assert_eq!(reported, format!("apppass {}", env!("CARGO_PKG_VERSION")));

    // The package manifests describe the last published release. The code can be ahead of it,
    // never behind: that would mean the manifest was not updated when a release was made.
    let ours = version_after(&project_file("Cargo.toml"), "\nversion = ");
    let published = [
        ("packaging/winget/apppass.yaml", "PackageVersion:"),
        ("packaging/scoop/apppass.json", "\"version\":"),
        ("packaging/chocolatey/apppass/apppass.nuspec", "<version>"),
        ("packaging/homebrew/apppass.rb", "/archive/refs/tags/v"),
    ];
    for (file, marker) in published {
        let theirs = version_after(&project_file(file), marker);
        assert!(ours >= theirs, "Cargo.toml says {ours:?} but {file} already publishes {theirs:?}");
    }
}

#[test]
fn no_template_placeholders_are_left_in_the_project() {
    let leftovers = ["<Insert", "<insert", "===DELETE ABOVE", "<Include details", "your-username", "__REPLACE"];

    let mut files = project_files_under("packaging");
    files.push(("README.md".to_string(), project_file("README.md")));
    for (name, text) in &files {
        for leftover in leftovers {
            assert!(!text.contains(leftover), "{name} still contains the placeholder {leftover:?}");
        }
        assert!(!name.ends_with("_TODO.txt"), "{name} is a template file that should not be shipped");
    }
}

// ---------------------------------------------------------------------------------------
// The package manifests are written from a published release, not by hand.
// `packaging/update-manifests.sh` is a shell script: these run where there is a shell, which
// includes the two kinds of `sed` it must work with (GNU on Linux, BSD on macOS).
// ---------------------------------------------------------------------------------------

#[cfg(unix)]
mod manifests {
    use super::{project_files_under, Sandbox};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};

    const WINDOWS_ARCHIVE: &str = "apppass-x86_64-pc-windows-msvc.zip";
    const WINDOWS_SHA: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const SOURCE_SHA: &str = "2222222222222222222222222222222222222222222222222222222222222222";

    /// A copy of `packaging/` in a directory of its own, for the script to rewrite.
    fn copy_of_packaging(sandbox: &Sandbox) -> PathBuf {
        let copy = sandbox.dir.join("packaging");
        for (name, _) in project_files_under("packaging") {
            let from = Path::new(env!("CARGO_MANIFEST_DIR")).join(&name);
            let to = sandbox.dir.join(&name);
            std::fs::create_dir_all(to.parent().unwrap()).unwrap();
            std::fs::copy(from, to).unwrap();
        }
        copy
    }

    /// The `sha256sums.txt` of a release, as the workflow writes it: one line per archive.
    /// The runner of the Windows build marks its file as binary with an asterisk.
    fn checksums(sandbox: &Sandbox, lines: &[(&str, &str)]) -> String {
        let text: String = lines.iter().map(|(sum, name)| format!("{sum}  {name}\n")).collect();
        let path = sandbox.dir.join("sha256sums.txt");
        std::fs::write(&path, text).unwrap();
        path.to_string_lossy().into_owned()
    }

    fn a_release(sandbox: &Sandbox) -> String {
        checksums(
            sandbox,
            &[
                (
                    "3333333333333333333333333333333333333333333333333333333333333333",
                    "apppass-aarch64-apple-darwin.tar.gz",
                ),
                (WINDOWS_SHA, &format!("*{WINDOWS_ARCHIVE}")),
                (
                    "4444444444444444444444444444444444444444444444444444444444444444",
                    "apppass-x86_64-unknown-linux-gnu.tar.gz",
                ),
            ],
        )
    }

    fn update(packaging: &Path, arguments: &[&str]) -> Output {
        Command::new("sh").arg(packaging.join("update-manifests.sh")).args(arguments).output().unwrap()
    }

    fn read(packaging: &Path, file: &str) -> String {
        std::fs::read_to_string(packaging.join(file)).unwrap()
    }

    /// Every file of the copy, to tell whether anything was touched.
    fn snapshot(packaging: &Path) -> Vec<(PathBuf, Vec<u8>)> {
        fn walk(dir: &Path, found: &mut Vec<(PathBuf, Vec<u8>)>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    walk(&path, found);
                } else {
                    found.push((path.clone(), std::fs::read(&path).unwrap()));
                }
            }
        }
        let mut found = Vec::new();
        walk(packaging, &mut found);
        found.sort();
        found
    }

    #[test]
    fn the_manifests_are_written_for_a_release_from_its_checksums() {
        let sandbox = Sandbox::new();
        let packaging = copy_of_packaging(&sandbox);
        let lines_before: Vec<usize> =
            snapshot(&packaging).iter().map(|(_, bytes)| bytes.split(|b| *b == b'\n').count()).collect();

        let output = update(&packaging, &["9.8.7", &a_release(&sandbox), SOURCE_SHA]);
        assert!(output.status.success(), "stderr={}", String::from_utf8_lossy(&output.stderr));

        let download = format!("/releases/download/v9.8.7/{WINDOWS_ARCHIVE}");
        let winget = read(&packaging, "winget/apppass.yaml");
        assert!(winget.contains("PackageVersion: 9.8.7"), "{winget}");
        assert!(winget.contains(&download), "{winget}");
        assert!(winget.contains(&format!("InstallerSha256: {WINDOWS_SHA}")), "{winget}");

        let scoop = read(&packaging, "scoop/apppass.json");
        assert!(scoop.contains("\"version\": \"9.8.7\""), "{scoop}");
        assert!(scoop.contains(&download), "{scoop}");
        assert!(scoop.contains(&format!("\"hash\": \"sha256:{WINDOWS_SHA}\"")), "{scoop}");
        assert!(
            scoop.contains("/releases/download/v$version/"),
            "the address that Scoop fills in was rewritten: {scoop}"
        );

        let nuspec = read(&packaging, "chocolatey/apppass/apppass.nuspec");
        assert!(nuspec.contains("<version>9.8.7</version>"), "{nuspec}");
        assert!(nuspec.contains("/releases/tag/v9.8.7</releaseNotes>"), "{nuspec}");

        let install = read(&packaging, "chocolatey/apppass/tools/chocolateyinstall.ps1");
        assert!(install.contains(&download), "{install}");
        assert!(install.contains(&format!("'{WINDOWS_SHA}'")), "{install}");

        let formula = read(&packaging, "homebrew/apppass.rb");
        assert!(formula.contains("/archive/refs/tags/v9.8.7.tar.gz"), "{formula}");
        assert!(formula.contains(&format!("sha256 \"{SOURCE_SHA}\"")), "{formula}");

        // Nothing of the release they described before is left, and nothing else moved.
        let after = snapshot(&packaging);
        for (path, bytes) in &after {
            let text = String::from_utf8_lossy(bytes);
            if path.extension().is_some_and(|extension| extension == "sh" || extension == "md") {
                continue;
            }
            for old in [
                "f086e11f6ad4b3460f35d9c54d13aa42299abd7622b10d4dc739d16a77015c34",
                "ddeef950f2e12fc83e3d1633ff911ff5db2e768e1c2d7fa44097520f0a9fe0b0",
            ] {
                assert!(!text.contains(old), "{} still has a checksum of the release before", path.display());
            }
        }
        let lines_after: Vec<usize> = after.iter().map(|(_, bytes)| bytes.split(|b| *b == b'\n').count()).collect();
        assert_eq!(lines_after, lines_before, "lines were added or removed");
    }

    #[test]
    fn writing_them_again_for_the_same_release_changes_nothing() {
        let sandbox = Sandbox::new();
        let packaging = copy_of_packaging(&sandbox);
        let release = a_release(&sandbox);
        assert!(update(&packaging, &["9.8.7", &release, SOURCE_SHA]).status.success());
        let once = snapshot(&packaging);

        assert!(update(&packaging, &["9.8.7", &release, SOURCE_SHA]).status.success());

        assert!(snapshot(&packaging) == once);
    }

    #[test]
    fn a_release_without_the_windows_archive_leaves_the_manifests_as_they_were() {
        let sandbox = Sandbox::new();
        let packaging = copy_of_packaging(&sandbox);
        let before = snapshot(&packaging);
        let release = checksums(&sandbox, &[(WINDOWS_SHA, "apppass-x86_64-unknown-linux-gnu.tar.gz")]);

        let output = update(&packaging, &["9.8.7", &release, SOURCE_SHA]);

        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains(WINDOWS_ARCHIVE));
        assert!(snapshot(&packaging) == before, "something was rewritten");
    }

    #[test]
    fn what_is_not_a_version_or_a_checksum_is_refused_and_nothing_is_rewritten() {
        let sandbox = Sandbox::new();
        let packaging = copy_of_packaging(&sandbox);
        let before = snapshot(&packaging);
        let release = a_release(&sandbox);
        let not_a_file = sandbox.file("no-such-file.txt");

        let refused: [[&str; 3]; 7] = [
            ["v9.8.7", &release, SOURCE_SHA],
            ["9.8", &release, SOURCE_SHA],
            ["latest", &release, SOURCE_SHA],
            ["9.8.7|e touch x|", &release, SOURCE_SHA],
            ["9.8.7\n1.0.0", &release, SOURCE_SHA],
            ["9.8.7", &release, "abc123"],
            ["9.8.7", &not_a_file, SOURCE_SHA],
        ];
        for arguments in refused {
            let output = update(&packaging, &arguments);
            assert!(!output.status.success(), "{arguments:?} was accepted");
            assert!(snapshot(&packaging) == before, "{arguments:?} rewrote something");
        }

        // A checksum in the list that is not one is no better than none.
        let damaged = checksums(&sandbox, &[("not-a-checksum", WINDOWS_ARCHIVE)]);
        assert!(!update(&packaging, &["9.8.7", &damaged, SOURCE_SHA]).status.success());
        assert!(snapshot(&packaging) == before);
        // Neither is one that is there twice.
        let twice = checksums(&sandbox, &[(WINDOWS_SHA, WINDOWS_ARCHIVE), (SOURCE_SHA, WINDOWS_ARCHIVE)]);
        assert!(!update(&packaging, &["9.8.7", &twice, SOURCE_SHA]).status.success());
        assert!(snapshot(&packaging) == before);
    }

    #[test]
    fn it_says_how_it_is_used_when_the_arguments_are_not_what_it_takes() {
        let sandbox = Sandbox::new();
        let packaging = copy_of_packaging(&sandbox);

        for arguments in [vec![], vec!["9.8.7", "only-two"]] {
            let output = update(&packaging, &arguments);
            assert!(!output.status.success());
            assert!(String::from_utf8_lossy(&output.stderr).contains("Usage"), "{arguments:?}");
        }
    }
}

// ---------------------------------------------------------------------------------------
// Build hardening that nothing else would notice being removed.
// ---------------------------------------------------------------------------------------

/// The lines of the `[profile.release]` table of the manifest.
fn release_profile() -> Vec<String> {
    project_file("Cargo.toml")
        .lines()
        .skip_while(|line| line.trim() != "[profile.release]")
        .skip(1)
        .take_while(|line| !line.trim_start().starts_with('['))
        .map(|line| line.split('#').next().unwrap().split_whitespace().collect::<Vec<_>>().join(" "))
        .collect()
}

#[test]
fn release_builds_stop_on_arithmetic_overflow_like_the_tested_builds_do() {
    // Tests run with overflow checks. Without this setting a release build would instead wrap
    // around silently, for example when adding a time-to-live to the current time.
    assert!(release_profile().contains(&"overflow-checks = true".to_string()));
}

#[test]
fn release_builds_unwind_so_that_secrets_are_wiped_and_the_terminal_restored() {
    // Both happen in destructors, which `panic = "abort"` would skip.
    assert!(!release_profile().iter().any(|line| line.starts_with("panic") && line.contains("abort")));
}

#[test]
fn unsafe_code_is_denied_with_exactly_two_reviewed_exceptions() {
    // The library holds all of the code and the binary is its entry point: both are crates.
    for root in ["src/lib.rs", "src/main.rs"] {
        assert!(
            project_file(root).lines().any(|line| line.trim() == "#![deny(unsafe_code)]"),
            "{root} must deny unsafe code"
        );
    }

    // The compiler enforces the denial but not how many exemptions are granted.
    let exemptions: Vec<String> = project_files_under("src")
        .into_iter()
        .filter(|(name, _)| name.ends_with(".rs"))
        .flat_map(|(name, text)| {
            text.lines()
                .filter(|line| line.trim_start().starts_with("#[allow(unsafe_code)]"))
                .map(|_| name.clone())
                .collect::<Vec<_>>()
        })
        .collect();
    assert_eq!(exemptions, ["src/app/clipboard.rs", "src/app/run.rs"], "every new exemption needs a review");

    let mutable_statics =
        project_files_under("src").into_iter().filter(|(_, text)| text.contains("static mut ")).count();
    assert_eq!(mutable_statics, 0, "mutable statics are shared state without synchronisation");
}

// ---------------------------------------------------------------------------------------
// Commands: `apppass get gmail` for `apppass --get gmail`.
// ---------------------------------------------------------------------------------------

#[test]
fn the_commands_do_what_the_options_do() {
    let sandbox = Sandbox::new();

    assert!(sandbox.run(&["add", "gmail", "--username", "me@example.com", "--length", "40"]).status.success());
    let password = sandbox.stdout(&["get", "gmail"]);
    assert_eq!(password.trim_end().chars().count(), 40);
    assert_eq!(password, sandbox.stdout(&["--get", "gmail"]), "both ways give the same");
    assert_eq!(sandbox.stdout(&["ls"]), "gmail\n");
    assert!(sandbox.stdout(&["info", "gmail"]).contains("me@example.com"));

    assert!(sandbox.run(&["update", "gmail"]).status.success());
    assert_ne!(sandbox.stdout(&["get", "gmail"]), password);
    assert_eq!(sandbox.stdout(&["get", "gmail", "--previous", "1"]), password);
    assert!(sandbox.run(&["rollback", "gmail"]).status.success());
    assert_eq!(sandbox.stdout(&["get", "gmail"]), password);

    assert_eq!(sandbox.run(&["rm", "gmail"]).status.code(), Some(5), "a script must say --yes");
    assert!(sandbox.run(&["rm", "gmail", "--yes"]).status.success());
    assert_eq!(sandbox.run(&["get", "gmail"]).status.code(), Some(3));
    assert!(sandbox.stdout(&["trash"]).contains("gmail"));
    assert!(sandbox.run(&["restore", "gmail"]).status.success());
    assert!(sandbox.run(&["doctor"]).status.success());
}

#[test]
fn a_password_of_ones_own_is_added_from_standard_input() {
    let sandbox = Sandbox::new();

    let added = sandbox.run_with_input(&["add", "bank", "--custom", "--tags", "money"], "My-Own-Passw0rd\n");

    assert!(added.status.success(), "stderr={}", stderr_of(&added));
    assert!(!stdout_of(&added).contains("My-Own-Passw0rd") && !stderr_of(&added).contains("My-Own-Passw0rd"));
    assert_eq!(sandbox.password_of("bank").as_deref(), Some("My-Own-Passw0rd"));
    assert!(sandbox.stdout(&["info", "bank"]).contains("money"));

    let again = sandbox.run_with_input(&["add", "bank", "--custom"], "Another-Passw0rd\n");
    assert_eq!(again.status.code(), Some(4), "it never replaces one that is there");
    assert_eq!(sandbox.password_of("bank").as_deref(), Some("My-Own-Passw0rd"));
}

#[test]
fn a_command_and_an_option_are_not_mixed() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["add", "gmail"]).status.success());

    let mixed = sandbox.run(&["--delete", "gmail", "--yes", "list"]);

    assert_eq!(mixed.status.code(), Some(2), "stdout={}", stdout_of(&mixed));
    assert!(sandbox.password_of("gmail").is_some(), "and nothing of it was done");
}

#[test]
fn completing_offers_the_names_in_the_vault_and_never_opens_a_locked_one() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["add", "gmail"]).status.success());
    assert!(sandbox.run(&["add", "github"]).status.success());

    assert_eq!(sandbox.stdout(&["__complete", ":g", "get"]), "github\ngmail\n");
    assert_eq!(sandbox.stdout(&["__complete", ":--pre", "get", "gmail"]), "--previous\n");

    let (locked, _) = protected_vault();
    let asked = locked.run(&["__complete", ":", "get"]);
    assert!(asked.status.success());
    assert_eq!((stdout_of(&asked), stderr_of(&asked)), (String::new(), String::new()));
}

#[test]
fn completing_does_not_convert_a_vault_of_version_1() {
    let sandbox = Sandbox::new();
    std::fs::create_dir_all(sandbox.dir.join("store")).unwrap();
    std::fs::write(sandbox.stored_file("apppass", "apppass_index"), "gmail").unwrap();
    std::fs::write(sandbox.stored_file("apppass", "gmail"), "s3cret").unwrap();

    sandbox.run(&["__complete", ":g", "get"]);

    assert!(sandbox.stored_file("apppass", "apppass_index").exists(), "pressing Tab changed the vault");
    assert!(!sandbox.stored_file("apppass-meta", "index").exists());
}

#[test]
fn there_is_a_completion_script_for_each_shell_and_a_manual() {
    for shell in ["bash", "zsh", "fish", "powershell"] {
        let script = run_without_a_store(&["completions", shell]);
        assert!(script.status.success(), "{shell}: {}", stderr_of(&script));
        assert!(stdout_of(&script).contains("__complete"), "{shell}");
        assert!(!stdout_of(&script).contains('\r'), "{shell}: a shell reads a return as part of the line");
    }
    let page = run_without_a_store(&["man"]);
    assert!(page.status.success());
    assert!(stdout_of(&page).contains(".TH apppass 1") || stdout_of(&page).contains(".TH APPPASS 1"));

    let sandbox = Sandbox::new();
    let written = sandbox.run(&["man", "--dir", &sandbox.file("")]);
    assert!(written.status.success(), "stderr={}", stderr_of(&written));
    assert!(sandbox.dir.join("apppass-get.1").exists() && sandbox.dir.join("apppass.1").exists());
}

/// Presses Tab in bash after `typed`, with the script that apppass prints, and returns what
/// bash would run if the line were then accepted: the arguments that apppass would get.
#[cfg(unix)]
fn completed_in_bash(sandbox: &Sandbox, typed: &str) -> String {
    let program = std::path::Path::new(env!("CARGO_BIN_EXE_apppass")).parent().unwrap();
    // COMP_WORDS holds the words as they were typed, quotes included.
    let script = r#"cd "$APPPASS_TEST_STORE" && eval "$(apppass completions bash)" || exit 1
        COMP_WORDS=(apppass get "$TYPED"); COMP_CWORD=2; _apppass
        for reply in "${COMPREPLY[@]}"; do
            open=""; case $TYPED in \'*) open="'";; \"*) open='"';; esac
            eval "printf '%s\n' $open$reply$open"
        done"#;
    let output = Command::new("bash")
        .args(["--norc", "-c", script])
        .env("PATH", format!("{}:{}", program.display(), std::env::var("PATH").unwrap()))
        .env("APPPASS_TEST_STORE", sandbox.dir.join("store"))
        .env("TYPED", typed)
        .env("LC_ALL", "C") // where bash cannot print a letter it writes it as $'\303\251'
        .output()
        .unwrap();
    assert!(output.status.success(), "stderr={}", stderr_of(&output));
    stdout_of(&output)
}

#[cfg(unix)]
#[test]
fn a_name_completed_in_bash_is_text_whatever_it_holds() {
    let sandbox = Sandbox::new();
    for name in ["gmail", "my bank", "it's", "x$(touch pwned)", "x`touch pwned`", "x\u{e9}$(touch pwned)"] {
        assert!(sandbox.run(&["add", name]).status.success(), "{name}");
    }

    assert_eq!(completed_in_bash(&sandbox, "gm"), "gmail\n");
    assert_eq!(completed_in_bash(&sandbox, "my"), "my bank\n");
    assert_eq!(completed_in_bash(&sandbox, "it"), "it's\n");
    assert!(completed_in_bash(&sandbox, "x").contains("x$(touch pwned)\n"));
    // After an open quote.
    assert_eq!(completed_in_bash(&sandbox, "\"gm"), "gmail\n");
    for typed in ["\"x", "'x", "\"my", "'it"] {
        assert_eq!(completed_in_bash(&sandbox, typed), "", "{typed}");
    }
    assert!(!sandbox.dir.join("store").join("pwned").exists(), "completing or accepting a name ran a command");
}

// ---------------------------------------------------------------------------------------
// Separate vaults.
// ---------------------------------------------------------------------------------------

#[test]
fn a_vault_is_created_used_and_destroyed() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["add", "gmail"]).status.success());

    let unknown = sandbox.run(&["--vault", "work", "list"]);
    assert_eq!(unknown.status.code(), Some(3), "a vault is not created by naming it");
    assert!(stderr_of(&unknown).contains("vault create"), "stderr={}", stderr_of(&unknown));

    assert!(sandbox.run(&["vault", "create", "work"]).status.success());
    assert!(sandbox.run(&["--vault", "work", "add", "vpn"]).status.success());
    assert_eq!(sandbox.stdout(&["--vault", "work", "list"]), "vpn\n");
    assert_eq!(sandbox.stdout(&["--vault", "work", "--list"]), "vpn\n", "with the option too");
    assert_eq!(sandbox.stdout(&["list", "--vault=work"]), "vpn\n");
    assert_eq!(sandbox.stdout(&["list"]), "gmail\n");
    assert_eq!(sandbox.stdout(&["vault"]), "default\nwork\n");

    let in_the_environment = sandbox.run_with_env(&[("APPPASS_VAULT", "work")], &["list"]);
    assert_eq!(stdout_of(&in_the_environment), "vpn\n");
    let said = sandbox.run_with_env(&[("APPPASS_VAULT", "work")], &["--vault", "default", "list"]);
    assert_eq!(stdout_of(&said), "gmail\n", "what the command line says wins");

    assert_eq!(sandbox.run(&["vault", "delete", "work"]).status.code(), Some(5), "a script must say --yes");
    assert!(sandbox.run(&["vault", "delete", "work", "--yes"]).status.success());
    assert_eq!(sandbox.stdout(&["vault", "list"]), "default\n");
    assert_eq!(sandbox.stdout(&["list"]), "gmail\n");
    let gone = sandbox.run_with_env(&[("APPPASS_VAULT", "work")], &["vault", "list"]);
    assert!(gone.status.success(), "a vault that is gone does not keep this from saying which there are");
}

#[test]
fn completing_looks_in_the_vault_that_the_line_names() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["vault", "create", "work"]).status.success());
    assert!(sandbox.run(&["--vault", "work", "add", "vpn"]).status.success());

    assert_eq!(sandbox.stdout(&["__complete", ":", "get"]), "");
    assert_eq!(sandbox.stdout(&["__complete", ":", "--vault", "work", "get"]), "vpn\n");
}

// ---------------------------------------------------------------------------------------
// A session: a vault with a master password that stays unlocked for a while.
// ---------------------------------------------------------------------------------------

/// A protected vault that `unlock` opened for `time`.
fn vault_with_a_session(time: &str) -> (Sandbox, String) {
    let (sandbox, password) = protected_vault();
    let opened = sandbox.unlocked(&["unlock", "--for", time]);
    assert!(opened.status.success(), "stderr={}", stderr_of(&opened));
    (sandbox, password)
}

#[test]
fn while_a_session_lasts_the_master_password_is_not_asked_for() {
    let (sandbox, password) = vault_with_a_session("30s");

    assert_eq!(sandbox.password_of("gmail").as_deref(), Some(password.as_str()));
    assert!(sandbox.run(&["add", "bank"]).status.success(), "and it can be written to");
    assert_eq!(sandbox.stdout(&["list"]), "bank\ngmail\n");
    assert_eq!(sandbox.stdout(&["__complete", ":g", "get"]), "gmail\n", "and its names completed");
    assert!(sandbox.stdout(&["master-password", "status"]).contains("unlocked for"));

    let locked = sandbox.run(&["lock"]);
    assert!(locked.status.success(), "stderr={}", stderr_of(&locked));
    assert_eq!(sandbox.run(&["get", "gmail"]).status.code(), Some(7), "it is locked again");
    assert!(stdout_of(&sandbox.run(&["lock"])).contains("already locked"));
}

#[test]
fn a_session_ends_when_its_time_is_up() {
    let (sandbox, _) = vault_with_a_session("2s");
    assert!(sandbox.run(&["list"]).status.success());

    std::thread::sleep(std::time::Duration::from_millis(3200));

    assert_eq!(sandbox.run(&["list"]).status.code(), Some(7));
    assert!(!sandbox.stored_file("apppass-meta", "session").exists(), "what was recorded of it is gone too");
}

#[test]
fn the_key_of_a_session_is_written_nowhere() {
    let (sandbox, password) = vault_with_a_session("30s");

    let stored = sandbox.everything_stored();
    sandbox.run(&["lock"]);

    assert!(!stored.contains(&password) && !stored.contains(MASTER));
    let record: serde_json::Value =
        serde_json::from_str(stored.lines().find(|line| line.contains("\"token\"")).expect("the session is recorded"))
            .unwrap();
    let fields: Vec<&String> = record.as_object().unwrap().keys().collect();
    assert_eq!(fields, ["id", "port", "token", "until", "version"], "and nothing else about it");
}

#[test]
fn whoever_finds_a_session_open_cannot_change_or_remove_the_master_password() {
    let (sandbox, _) = vault_with_a_session("30s");

    for action in ["change", "remove", "repair"] {
        let output = sandbox.run_with_input(&["master-password", action], "another horse entirely\n");
        assert_eq!(output.status.code(), Some(7), "{action}: stderr={}", stderr_of(&output));
    }

    assert!(sandbox.unlocked(&["master-password", "remove", "--yes"]).status.success(), "its owner can");
    assert!(!sandbox.stored_file("apppass-meta", "session").exists(), "and the session goes with it");
    assert!(sandbox.run(&["list"]).status.success());
}

#[test]
fn a_session_needs_a_master_password_and_the_right_one() {
    let unprotected = Sandbox::new();
    assert_eq!(unprotected.run(&["unlock"]).status.code(), Some(5));
    assert!(stdout_of(&unprotected.run(&["lock"])).contains("no master password"));

    let (sandbox, _) = protected_vault();
    let wrong = sandbox.run_with_env(&[("APPPASS_MASTER_PASSWORD", "correct horse battery stapl3")], &["unlock"]);
    assert_eq!(wrong.status.code(), Some(7));
    assert_eq!(sandbox.unlocked(&["unlock", "--for", "13h"]).status.code(), Some(5));
    assert_eq!(sandbox.run(&["list"]).status.code(), Some(7), "nothing was opened");
}

#[test]
fn a_session_is_of_one_vault() {
    let sandbox = Sandbox::new();
    for vault in ["one", "two"] {
        assert!(sandbox.run(&["vault", "create", vault]).status.success());
        let set = sandbox.run_with_input(&["--vault", vault, "master-password", "set"], &format!("{MASTER}\n"));
        assert!(set.status.success(), "stderr={}", stderr_of(&set));
    }

    assert!(sandbox.unlocked(&["--vault", "one", "unlock", "--for", "30s"]).status.success());

    assert!(sandbox.run(&["--vault", "one", "list"]).status.success());
    assert_eq!(sandbox.run(&["--vault", "two", "list"]).status.code(), Some(7));
    assert!(sandbox.run(&["--vault", "one", "lock"]).status.success());
}

// ---------------------------------------------------------------------------------------
// Secrets of an entry besides its password.
// ---------------------------------------------------------------------------------------

#[test]
fn an_entry_keeps_other_secrets_that_are_never_shown_unless_asked_for() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["add", "bank", "--username", "me@example.com"]).status.success());

    let saved = sandbox.run_with_input(&["edit", "bank", "--secret", "pin"], "4321\n");
    assert!(saved.status.success(), "stderr={}", stderr_of(&saved));
    let codes = sandbox.run_with_input(&["edit", "bank", "--secret", "recovery codes"], "aaaa-1111\r\nbbbb-2222\r\n");
    assert!(codes.status.success(), "stderr={}", stderr_of(&codes));

    assert_eq!(sandbox.stdout(&["get", "bank", "--field", "pin"]), "4321\n");
    assert_eq!(sandbox.stdout(&["get", "bank", "--field", "recovery codes"]), "aaaa-1111\nbbbb-2222\n");
    assert_eq!(sandbox.stdout(&["get", "bank", "--field", "username"]), "me@example.com\n");
    for shown in [sandbox.stdout(&["info", "bank"]), sandbox.stdout(&["info", "bank", "--json"])] {
        assert!(shown.contains("pin") && !shown.contains("4321"), "{shown}");
    }
    assert!(!sandbox.stdout(&["list", "--show"]).contains("4321"));

    assert_eq!(sandbox.run(&["get", "bank", "--field", "nothing"]).status.code(), Some(5));
    assert!(sandbox.run(&["edit", "bank", "--remove-secret", "pin"]).status.success());
    assert_eq!(sandbox.run(&["get", "bank", "--field", "pin"]).status.code(), Some(5));
    assert!(sandbox.run(&["doctor"]).status.success());
}

// ---------------------------------------------------------------------------------------
// One-time codes.
// ---------------------------------------------------------------------------------------

#[test]
fn an_entry_gives_its_one_time_codes() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["add", "github"]).status.success());
    assert_eq!(sandbox.run(&["code", "github"]).status.code(), Some(5), "it has none yet");

    let wrong = sandbox.run_with_input(&["edit", "github", "--totp"], "not a seed!\n");
    assert_eq!(wrong.status.code(), Some(5));
    assert!(!stderr_of(&wrong).contains("not a seed!"), "what was typed is a secret: {}", stderr_of(&wrong));

    let set = sandbox.run_with_input(&["edit", "github", "--totp"], "GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ\n");
    assert!(set.status.success(), "stderr={}", stderr_of(&set));

    let code = sandbox.stdout(&["code", "github"]);
    assert!(code.trim_end().len() == 6 && code.trim_end().bytes().all(|digit| digit.is_ascii_digit()), "{code}");
    let info = sandbox.stdout(&["info", "github"]);
    assert!(info.contains("One-time codes") && !info.contains("GEZD"), "{info}");
    assert!(!sandbox.stdout(&["info", "github", "--json"]).contains("GEZD"));

    assert!(sandbox.run(&["edit", "github", "--remove-totp"]).status.success());
    assert_eq!(sandbox.run(&["code", "github"]).status.code(), Some(5));
}

// ---------------------------------------------------------------------------------------
// Reminders to change a password.
// ---------------------------------------------------------------------------------------

#[test]
fn it_is_said_when_it_is_time_to_change_a_password() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["add", "bank", "--rotate-every", "90d"]).status.success());
    assert!(sandbox.run(&["add", "mail"]).status.success());
    let nothing = sandbox.run(&["list", "--due"]);
    assert_eq!((stdout_of(&nothing), stderr_of(&nothing)), (String::new(), String::new()), "it was just set");
    assert!(sandbox.stdout(&["info", "bank"]).contains("to be changed in 90 days"));
    assert_eq!(sandbox.run(&["edit", "bank", "--rotate-every", "sometimes"]).status.code(), Some(5));

    // As if it had been set a hundred days ago.
    let piece = sandbox.stored_file("apppass-meta", "index.b.0");
    let piece = if piece.exists() { piece } else { sandbox.stored_file("apppass-meta", "index.a.0") };
    let mut index: serde_json::Value = serde_json::from_slice(&std::fs::read(&piece).unwrap()).unwrap();
    let changed_at = index["entries"][0]["changed_at"].as_u64().unwrap();
    index["entries"][0]["changed_at"] = (changed_at - 100 * 24 * 60 * 60).into();
    std::fs::write(&piece, index.to_string()).unwrap();

    assert_eq!(sandbox.stdout(&["list", "--due"]), "bank\n");
    let listed: serde_json::Value = serde_json::from_str(&sandbox.stdout(&["list", "--json"])).unwrap();
    assert_eq!((&listed[0]["due"], &listed[1]["due"]), (&true.into(), &false.into()));
    let read = sandbox.run(&["get", "bank"]);
    assert_eq!(stderr_of(&read), "", "a program that reads the password is not told anything else");

    assert!(sandbox.run(&["update", "bank"]).status.success());
    assert_eq!(sandbox.stdout(&["list", "--due"]), "", "it was changed");
    assert!(sandbox.run(&["edit", "bank", "--rotate-every", "never"]).status.success());
    assert!(!sandbox.stdout(&["info", "bank"]).contains("Change it every"));
}

// ---------------------------------------------------------------------------------------
// The audit.
// ---------------------------------------------------------------------------------------

#[test]
fn the_audit_says_what_to_change_and_never_what_the_passwords_are() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["add", "gmail"]).status.success());
    let good = sandbox.run(&["audit"]);
    assert_eq!(good.status.code(), Some(0), "stderr={}", stderr_of(&good));
    assert!(stdout_of(&good).contains("nothing to improve"));

    for name in ["forum", "shop"] {
        assert!(sandbox.run_with_input(&["add", name, "--custom"], "Summer2024!\n").status.success());
    }
    let found = sandbox.run(&["audit"]);
    assert_eq!(found.status.code(), Some(8));
    let report = stdout_of(&found);
    assert!(report.contains("used also for shop") && report.contains("weak"), "{report}");
    assert!(!report.contains("gmail") && !report.contains("Summer2024!"), "{report}");
    assert!(stderr_of(&found).contains("2 of 3"));

    let json: serde_json::Value = serde_json::from_str(&sandbox.stdout(&["audit", "--json"])).unwrap();
    assert_eq!(json["checked"], 3);
    assert_eq!(json["findings"][0]["name"], "forum");
    assert_eq!(json["findings"][0]["reused_with"][0], "shop");
    assert_eq!(sandbox.run(&["audit", "--older-than", "soon"]).status.code(), Some(5));
}

// ---------------------------------------------------------------------------------------
// Running a program with secrets.
// ---------------------------------------------------------------------------------------

/// The words that run a line of the shell of the system.
#[cfg(windows)]
const SHELL: [&str; 2] = ["cmd", "/c"];
#[cfg(unix)]
const SHELL: [&str; 2] = ["sh", "-c"];

/// How that shell writes the value of a variable.
fn variable(name: &str) -> String {
    if cfg!(windows) {
        format!("%{name}%")
    } else {
        format!("${name}")
    }
}

#[test]
fn a_program_gets_its_secrets_in_the_environment() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run_with_input(&["add", "postgres", "--custom"], "db-Passw0rd\n").status.success());
    assert!(sandbox.run_with_input(&["edit", "postgres", "--secret", "api key"], "key-1234\n").status.success());
    let line = format!("echo {} {}", variable("DB_PASS"), variable("API_KEY"));

    let output = sandbox.run(
        &[&["run", "-e", "DB_PASS=postgres", "--env", "API_KEY=postgres#api key", "--"][..], &SHELL, &[&line]].concat(),
    );

    assert!(output.status.success(), "stderr={}", stderr_of(&output));
    assert_eq!(stdout_of(&output).trim(), "db-Passw0rd key-1234");
    assert_eq!(stderr_of(&output), "");
}

#[test]
fn a_file_says_where_the_secrets_come_from_and_the_command_wins() {
    let sandbox = Sandbox::new();
    for (name, password) in [("one", "first-Passw0rd\n"), ("two", "second-Passw0rd\n")] {
        assert!(sandbox.run_with_input(&["add", name, "--custom"], password).status.success());
    }
    let file = sandbox.file("env.txt");
    std::fs::write(&file, "# secrets\nA=one\nB=one\n").unwrap();
    let line = format!("echo {} {}", variable("A"), variable("B"));

    let output = sandbox.run(&[&["run", "--env-file", &file, "--env", "B=two", "--"][..], &SHELL, &[&line]].concat());

    assert_eq!(stdout_of(&output).trim(), "first-Passw0rd second-Passw0rd", "stderr={}", stderr_of(&output));
}

#[test]
fn the_exit_code_is_that_of_the_program_and_nothing_is_run_if_a_secret_is_missing() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["add", "postgres"]).status.success());

    let ended = sandbox.run(&[&["run", "-e", "A=postgres", "--"][..], &SHELL, &["exit 42"]].concat());
    assert_eq!(ended.status.code(), Some(42));

    let mark = sandbox.file("it-was-run");
    let line = format!("echo x > \"{mark}\"");
    let missing = sandbox.run(&[&["run", "-e", "A=postgres", "-e", "B=nothing", "--"][..], &SHELL, &[&line]].concat());
    assert_eq!(missing.status.code(), Some(3));
    assert!(!std::path::Path::new(&mark).exists(), "it was run without one of its secrets");

    let unknown = sandbox.run(&["run", "-e", "A=postgres", "--", "no-such-program-at-all"]);
    assert_eq!(unknown.status.code(), Some(6), "stderr={}", stderr_of(&unknown));
    assert_eq!(sandbox.run(&["run", "--", "x"]).status.code(), Some(2), "it has to be said which secrets");
}

#[test]
fn a_program_does_not_get_the_master_password() {
    let (sandbox, password) = protected_vault();
    let line = format!("echo [{}] [{}]", variable("A"), variable("APPPASS_MASTER_PASSWORD"));

    let output = sandbox.unlocked(&[&["run", "-e", "A=gmail", "--"][..], &SHELL, &[&line]].concat());

    let said = stdout_of(&output);
    assert!(said.contains(&password) && !said.contains(MASTER), "{said}");
}

#[cfg(windows)]
#[test]
fn a_program_that_is_a_script_of_the_shell_is_found_like_one() {
    // `npm`, `yarn` and many others are `.cmd` files, which only a shell finds by their name.
    let sandbox = Sandbox::new();
    assert!(sandbox.run_with_input(&["add", "postgres", "--custom"], "db-Passw0rd\n").status.success());
    std::fs::write(sandbox.dir.join("mytool.cmd"), "@echo %DB_PASS% %1 %2\r\n").unwrap();
    let path = format!("{};{}", sandbox.dir.display(), std::env::var("PATH").unwrap());

    let output = sandbox.run_with_env(
        &[("PATH", &path)],
        &["run", "-e", "DB_PASS=postgres", "--", "mytool", "with spaces & more", "last"],
    );

    assert_eq!(stdout_of(&output).trim(), "db-Passw0rd \"with spaces & more\" last", "stderr={}", stderr_of(&output));
}

// ---------------------------------------------------------------------------------------
// The credential helper for Git, asked by Git itself.
// ---------------------------------------------------------------------------------------

/// Runs `git credential OPERATION`, with apppass as its only helper, and says `input`.
fn git_credential(sandbox: &Sandbox, operation: &str, input: &str) -> Output {
    use std::io::Write;
    let program = env!("CARGO_BIN_EXE_apppass").replace('\\', "/");
    let nowhere = sandbox.file("no-configuration");
    let mut git = Command::new("git")
        .args(["-c", "credential.helper=", "-c", &format!("credential.helper=!'{program}' git-credential")])
        .args(["credential", operation])
        .env("APPPASS_TEST_STORE", sandbox.dir.join("store"))
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ASKPASS", "")
        .env("SSH_ASKPASS", "")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", nowhere)
        .current_dir(&sandbox.dir)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("these tests need git");
    git.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
    git.wait_with_output().unwrap()
}

#[test]
fn git_stores_uses_and_erases_its_tokens_in_the_vault() {
    let sandbox = Sandbox::new();
    let server = "protocol=https\nhost=git.example.com\n";

    let accepted = git_credential(&sandbox, "approve", &format!("{server}username=octocat\npassword=tok-1234\n\n"));
    assert!(accepted.status.success(), "stderr={}", stderr_of(&accepted));
    assert_eq!(sandbox.password_of("git.example.com").as_deref(), Some("tok-1234"));

    let filled = git_credential(&sandbox, "fill", &format!("{server}\n"));
    assert!(stdout_of(&filled).contains("username=octocat\npassword=tok-1234\n"), "{}", stdout_of(&filled));

    let refused = git_credential(&sandbox, "reject", &format!("{server}username=octocat\npassword=tok-1234\n\n"));
    assert!(refused.status.success(), "stderr={}", stderr_of(&refused));
    assert_eq!(sandbox.password_of("git.example.com"), None);
    assert!(sandbox.stdout(&["trash"]).contains("git.example.com"));
}

#[test]
fn git_is_told_why_a_locked_vault_gives_nothing() {
    let (sandbox, password) = protected_vault();

    let filled = git_credential(&sandbox, "fill", "protocol=https\nhost=git.example.com\n\n");

    assert!(!stdout_of(&filled).contains(&password));
    assert!(stderr_of(&filled).contains("apppass unlock"), "stderr={}", stderr_of(&filled));
}

// ---------------------------------------------------------------------------------------
// Synchronising through a file.
// ---------------------------------------------------------------------------------------

#[test]
fn two_computers_have_the_same_passwords_through_a_file() {
    let (home, office) = (Sandbox::new(), Sandbox::new());
    let file = home.file("shared.apppass");
    let sync = |computer: &Sandbox| {
        let output = computer.run_with_input(&["sync", &file], "a passphrase to share\n");
        assert!(output.status.success(), "stderr={}", stderr_of(&output));
        stdout_of(&output)
    };
    assert!(home.run(&["add", "gmail"]).status.success());
    assert!(office.run(&["add", "vpn"]).status.success());

    assert!(sync(&home).contains("sent       gmail"));
    let first = sync(&office);
    assert!(first.contains("received   gmail") && first.contains("sent       vpn"), "{first}");
    assert!(sync(&home).contains("received   vpn"));
    for name in ["gmail", "vpn"] {
        assert_eq!(home.password_of(name), office.password_of(name), "{name}");
    }

    assert!(office.run(&["rm", "vpn", "--yes"]).status.success());
    assert!(home.run(&["update", "gmail"]).status.success());
    sync(&office);
    let then = sync(&home);
    assert!(then.contains("to trash   vpn") && then.contains("sent       gmail"), "{then}");
    sync(&office);
    assert_eq!(home.password_of("gmail"), office.password_of("gmail"));
    assert_eq!(home.stdout(&["list"]), "gmail\n");
    assert!(sync(&home).contains("are the same."));

    let content = String::from_utf8(std::fs::read(&file).unwrap()).unwrap();
    assert!(!content.contains("gmail") && !content.contains(&home.password_of("gmail").unwrap()));
    let imported = office.run(&["import", &file]);
    assert!(stderr_of(&imported).contains("apppass sync"), "it says what the file is: {}", stderr_of(&imported));
}

#[test]
fn the_passphrase_of_the_file_can_be_in_the_vault_and_a_wrong_one_changes_nothing() {
    let sandbox = Sandbox::new();
    let file = sandbox.file("shared.apppass");
    assert!(sandbox.run_with_input(&["add", "sync", "--custom"], "a passphrase to share\n").status.success());

    assert!(sandbox.run(&["sync", &file, "--passphrase-from", "sync"]).status.success());
    let content = std::fs::read(&file).unwrap();
    assert!(sandbox.run(&["add", "gmail"]).status.success());
    let dry = sandbox.stdout(&["sync", &file, "--passphrase-from", "sync", "--dry-run"]);
    assert!(dry.contains("sent       gmail") && dry.contains("Nothing was changed"), "{dry}");
    let wrong = sandbox.run_with_input(&["sync", &file], "another passphrase\n");

    assert_eq!(wrong.status.code(), Some(5));
    assert_eq!(std::fs::read(&file).unwrap(), content);
}

#[test]
fn an_application_is_renamed_with_everything_it_has() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["add", "gmail", "--username", "me"]).status.success());
    assert!(sandbox.run(&["add", "bank"]).status.success());
    let password = sandbox.password_of("gmail").unwrap();

    let output = sandbox.run(&["rename", "gmail", "google mail"]);

    assert!(output.status.success(), "stderr={}", stderr_of(&output));
    assert_eq!(sandbox.stdout(&["list"]).lines().collect::<Vec<_>>(), ["bank", "google mail"]);
    assert_eq!(sandbox.password_of("google mail").unwrap(), password);
    assert!(sandbox.stdout(&["info", "google mail"]).contains("Username: me"));
    assert_eq!(sandbox.run(&["rename", "google mail", "bank"]).status.code(), Some(4));
    assert_eq!(sandbox.run(&["rename", "gmail", "other"]).status.code(), Some(3));
}

/// A vault with an entry that has something of everything, and another vault, `work`.
fn two_vaults() -> (Sandbox, String) {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["add", "vpn", "--username", "me", "--tags", "office"]).status.success());
    assert!(sandbox.run(&["update", "vpn"]).status.success());
    assert!(sandbox.run_with_input(&["edit", "vpn", "--secret", "pin"], "1234").status.success());
    assert!(sandbox.run_with_input(&["edit", "vpn", "--totp"], "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").status.success());
    assert!(sandbox.run(&["vault", "create", "work"]).status.success());
    let password = sandbox.password_of("vpn").unwrap();
    (sandbox, password)
}

#[test]
fn an_application_moves_to_another_vault_with_everything_it_has() {
    let (sandbox, password) = two_vaults();
    let previous = sandbox.stdout(&["get", "vpn", "--previous", "1"]);

    let output = sandbox.run(&["move", "vpn", "--to", "work"]);

    assert!(output.status.success(), "stderr={}", stderr_of(&output));
    let there = |args: &[&str]| sandbox.stdout(&[&["--vault", "work"], args].concat());
    assert_eq!(there(&["get", "vpn"]).trim_end(), password);
    assert_eq!(there(&["get", "vpn", "--previous", "1"]), previous);
    assert_eq!(there(&["get", "vpn", "--field", "pin"]).trim_end(), "1234");
    assert_eq!(there(&["code", "vpn"]).trim_end().len(), 6);
    assert!(there(&["info", "vpn"]).contains("Tags: office"));
    assert_eq!(sandbox.run(&["get", "vpn"]).status.code(), Some(3), "it is not here any more");
    assert!(sandbox.stdout(&["trash"]).contains("vpn"), "and can be brought back");

    assert!(sandbox.run(&["restore", "vpn"]).status.success());
    assert_eq!(sandbox.stdout(&["get", "vpn", "--field", "pin"]).trim_end(), "1234");
    assert_eq!(there(&["get", "vpn", "--field", "pin"]).trim_end(), "1234", "they share nothing");
}

#[test]
fn an_application_can_be_kept_in_both_vaults() {
    let (sandbox, password) = two_vaults();

    assert!(sandbox.run(&["move", "vpn", "--to", "work", "--keep"]).status.success());

    assert_eq!(sandbox.password_of("vpn").unwrap(), password);
    assert_eq!(sandbox.stdout(&["--vault", "work", "get", "vpn"]).trim_end(), password);
}

#[test]
fn a_move_that_cannot_be_done_changes_nothing_in_either_vault() {
    let (sandbox, password) = two_vaults();
    assert!(sandbox.run(&["add", "jira"]).status.success());
    assert!(sandbox.run(&["--vault", "work", "add", "jira"]).status.success());

    for (args, code) in [
        (vec!["move", "vpn", "jira", "--to", "work"], 4), // one of the two is there already
        (vec!["move", "vpn", "nope", "--to", "work"], 3),
        (vec!["move", "vpn", "--to", "wrok"], 3),
        (vec!["move", "vpn", "--to", "default"], 5), // it is where it already is
        (vec!["move", "vpn"], 2),
    ] {
        let output = sandbox.run(&args);
        assert_eq!(output.status.code(), Some(code), "{args:?}: {}", stderr_of(&output));
    }

    assert_eq!(sandbox.password_of("vpn").unwrap(), password);
    assert_eq!(sandbox.stdout(&["--vault", "work", "list"]).trim_end(), "jira");
}

#[test]
fn moving_needs_both_vaults_open_and_says_when_the_other_does_not_encrypt() {
    let (sandbox, password) = two_vaults();
    assert!(sandbox
        .run_with_input(&["--vault", "work", "master-password", "set"], &format!("{MASTER}\n"))
        .status
        .success());

    let locked = sandbox.run(&["move", "vpn", "--to", "work"]);
    assert_eq!(locked.status.code(), Some(7), "stderr={}", stderr_of(&locked));
    assert_eq!(sandbox.password_of("vpn").unwrap(), password);

    let given = [("APPPASS_MASTER_PASSWORD", MASTER)];
    let opened = sandbox.run_with_env(&given, &["--vault", "work", "unlock", "--for", "60s"]);
    assert!(opened.status.success(), "stderr={}", stderr_of(&opened));
    let moved = sandbox.run(&["move", "vpn", "--to", "work"]);
    assert!(moved.status.success(), "stderr={}", stderr_of(&moved));
    assert_eq!(stdout_of(&sandbox.run(&["--vault", "work", "get", "vpn"])).trim_end(), password);

    // Out of what is encrypted only if it is said: the other vault may have had a master
    // password that something took away.
    let back = ["--vault", "work", "move", "vpn", "--to", "default"];
    let refused = sandbox.run_with_env(&given, &back);
    assert_eq!(refused.status.code(), Some(5), "stderr={}", stderr_of(&refused));
    assert!(sandbox.password_of("vpn").is_none(), "nothing was written there");
    let moved = sandbox.run_with_env(&given, &[&back[..], &["--yes"]].concat());
    assert!(moved.status.success(), "stderr={}", stderr_of(&moved));
    assert_eq!(sandbox.password_of("vpn").unwrap(), password);
    assert!(sandbox.run(&["--vault", "work", "lock"]).status.success());
}

#[test]
fn a_mistyped_name_is_answered_with_the_ones_that_look_like_it() {
    let sandbox = Sandbox::new();
    for name in ["gmail", "github", "bank"] {
        assert!(sandbox.run(&["add", name]).status.success());
    }
    assert!(sandbox.run(&["delete", "bank", "--yes"]).status.success());

    let output = sandbox.run(&["get", "gmial"]);
    assert_eq!(output.status.code(), Some(3), "it is only a suggestion");
    assert!(stderr_of(&output).contains("Did you mean 'gmail'?"), "stderr={}", stderr_of(&output));
    assert_eq!(stdout_of(&output), "", "a script gets nothing");

    assert!(stderr_of(&sandbox.run(&["--delete", "gihtub", "--yes"])).contains("Did you mean 'github'?"));
    assert!(stderr_of(&sandbox.run(&["restore", "bnak"])).contains("Did you mean 'bank'?"));
    assert!(!stderr_of(&sandbox.run(&["get", "amazon"])).contains("Did you mean"));
}

#[test]
fn a_locked_vault_does_not_say_which_names_it_has() {
    let (sandbox, _) = protected_vault();

    let output = sandbox.run(&["get", "gmial"]);

    assert_eq!(output.status.code(), Some(7));
    assert!(!stderr_of(&output).contains("gmail"), "stderr={}", stderr_of(&output));
}

#[test]
fn a_command_without_the_name_of_the_application_is_an_error_when_nobody_can_choose_it() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["add", "gmail"]).status.success());

    for command in ["get", "code", "info", "edit", "update", "delete", "history", "rollback"] {
        let output = sandbox.run(&[command]);
        assert_eq!(output.status.code(), Some(2), "{command}: {}", stderr_of(&output));
        assert_eq!(stdout_of(&output), "");
    }
    assert_eq!(sandbox.stdout(&["list"]).trim_end(), "gmail");
}

/// A vault with what is needed to sign in to a site with a second factor.
fn vault_to_sign_in() -> (Sandbox, String) {
    let sandbox = Sandbox::new();
    let address = "https://github.com/login";
    assert!(sandbox.run(&["add", "github", "--username", "octocat", "--url", address]).status.success());
    let seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    assert!(sandbox.run_with_input(&["edit", "github", "--totp"], seed).status.success());
    let password = sandbox.password_of("github").unwrap();
    (sandbox, password)
}

#[test]
fn signing_in_opens_the_page_and_copies_one_thing_after_another() {
    let (sandbox, password) = vault_to_sign_in();
    let clipboard_after = |answers: &str| {
        let output = sandbox.at_a_terminal_answering(&["login", "github"], answers);
        assert!(output.status.success(), "stderr={}", stderr_of(&output));
        assert!(!stdout_of(&output).contains(&password), "a password is never put on the screen");
        sandbox.clipboard().unwrap()
    };

    assert_eq!(clipboard_after(""), "octocat");
    assert_eq!(std::fs::read_to_string(sandbox.file("browser")).unwrap(), "https://github.com/login");
    assert_eq!(clipboard_after("\n"), password);
    let code = clipboard_after("\n\n");
    assert!(code.len() == 6 && code.chars().all(|digit| digit.is_ascii_digit()), "{code}");
}

#[test]
fn signing_in_goes_straight_to_what_there_is_and_opens_nothing_if_it_is_told_so() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["add", "vpn", "--url", "vpn.example.com"]).status.success());

    let output = sandbox.at_a_terminal_answering(&["login", "vpn", "--no-open"], "");

    assert!(output.status.success(), "stderr={}", stderr_of(&output));
    assert_eq!(sandbox.clipboard(), sandbox.password_of("vpn"));
    assert!(!std::path::Path::new(&sandbox.file("browser")).exists());
}

#[test]
fn signing_in_opens_only_web_pages() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["add", "odd", "--url", "file:///C:/Windows/System32/calc.exe"]).status.success());

    let output = sandbox.at_a_terminal_answering(&["login", "odd"], "");

    assert!(output.status.success(), "the password is still there to be used: {}", stderr_of(&output));
    assert!(stderr_of(&output).contains("not a web page"), "stderr={}", stderr_of(&output));
    assert!(!std::path::Path::new(&sandbox.file("browser")).exists());
}

#[test]
fn signing_in_step_by_step_needs_somebody_there() {
    let (sandbox, password) = vault_to_sign_in();

    let output = sandbox.run(&["login", "github"]);

    assert_eq!(output.status.code(), Some(5), "stderr={}", stderr_of(&output));
    assert!(!stdout_of(&output).contains(&password));
    assert_eq!(sandbox.run(&["login"]).status.code(), Some(2));
    assert_eq!(sandbox.at_a_terminal_answering(&["login", "gihtub"], "").status.code(), Some(3));
}

/// A vault with two entries, `gmail` and `backup`, and an empty folder for its copies.
fn vault_to_copy() -> (Sandbox, String) {
    let sandbox = Sandbox::new();
    let folder = sandbox.file("copies");
    std::fs::create_dir(&folder).unwrap();
    for name in ["gmail", "backup"] {
        assert!(sandbox.run(&["add", name]).status.success());
    }
    (sandbox, folder)
}

fn files_in(folder: &str) -> Vec<String> {
    let mut files: Vec<String> =
        std::fs::read_dir(folder).unwrap().map(|file| file.unwrap().file_name().into_string().unwrap()).collect();
    files.sort();
    files
}

#[test]
fn a_copy_is_encrypted_with_the_password_of_an_entry_and_can_be_imported_elsewhere() {
    let (sandbox, folder) = vault_to_copy();

    let output = sandbox.run(&["backup", "--to", &folder, "--passphrase-from", "backup"]);

    assert!(output.status.success(), "stderr={}", stderr_of(&output));
    let [file] = &files_in(&folder)[..] else { panic!("{:?}", files_in(&folder)) };
    let copy = format!("{folder}/{file}");
    let elsewhere = Sandbox::new();
    let passphrase = sandbox.password_of("backup").unwrap();
    let imported = elsewhere.run_with_input(&["import", &copy], &format!("{passphrase}\n"));
    assert!(imported.status.success(), "stderr={}", stderr_of(&imported));
    assert_eq!(elsewhere.password_of("gmail"), sandbox.password_of("gmail"));

    let again = sandbox.run(&["backup", "--to", &folder, "--passphrase-from", "backup"]);
    assert!(again.status.success());
    assert!(stdout_of(&again).contains("has not changed"), "{}", stdout_of(&again));
    assert_eq!(files_in(&folder).len(), 1);
}

#[test]
fn the_copies_are_made_by_themselves_when_it_is_time() {
    let (sandbox, folder) = vault_to_copy();
    set(&sandbox, &format!("backup-folder={folder}"));
    set(&sandbox, "backup-passphrase=backup");
    set(&sandbox, "backup-keep=2");
    assert!(sandbox.run(&["list"]).status.success());
    assert!(files_in(&folder).is_empty(), "not until it is told how often");

    set(&sandbox, "backup-every=1w");
    let listed = sandbox.run(&["list"]);
    assert_eq!(stdout_of(&listed).lines().collect::<Vec<_>>(), ["backup", "gmail"], "the output is the same");
    assert_eq!(files_in(&folder).len(), 1);

    for name in ["a", "b", "c"] {
        assert!(sandbox.run(&["add", name]).status.success());
        assert_eq!(files_in(&folder).len(), 1, "there is one of this week");
    }
    for (name, days) in [("d", "8"), ("e", "16"), ("f", "24")] {
        assert!(sandbox.run_with_env(&[("APPPASS_TEST_DAYS_LATER", days)], &["add", name]).status.success());
    }
    assert_eq!(files_in(&folder).len(), 2, "{:?}", files_in(&folder));
}

#[test]
fn a_file_that_only_looks_like_a_copy_is_said_and_left_alone() {
    let (sandbox, folder) = vault_to_copy();
    let backup = ["backup", "--to", &folder, "--passphrase-from", "backup", "--keep", "1"];
    assert!(sandbox.run(&backup).status.success());
    let copy = format!("{folder}/{}", files_in(&folder)[0]);
    let mut contents = std::fs::read_to_string(&copy).unwrap();
    contents.push('\n');
    std::fs::write(&copy, contents).unwrap();

    let output = sandbox.run(&backup);

    assert!(output.status.success());
    assert!(stderr_of(&output).contains("did not make, or that were changed"), "stderr={}", stderr_of(&output));
    assert_eq!(files_in(&folder).len(), 2);
}

#[test]
fn a_copy_that_cannot_be_made_is_said_and_the_command_does_what_it_does() {
    let (sandbox, folder) = vault_to_copy();
    for assignment in [&format!("backup-folder={folder}"), "backup-passphrase=backup", "backup-every=1d"] {
        set(&sandbox, assignment);
    }
    std::fs::remove_dir(&folder).unwrap();

    let output = sandbox.run(&["get", "gmail"]);

    assert!(output.status.success());
    assert_eq!(stdout_of(&output).trim_end(), sandbox.password_of("gmail").unwrap());
    assert!(stderr_of(&output).contains("copy of the vault was not made"), "stderr={}", stderr_of(&output));
    let failed = sandbox.run(&["get", "nope"]);
    assert_eq!(failed.status.code(), Some(3));
}

#[test]
fn copies_that_could_not_be_made_or_opened_are_refused_when_they_are_set_up() {
    let (sandbox, folder) = vault_to_copy();
    assert!(sandbox.run_with_input(&["add", "short", "--custom"], "1234\n").status.success());

    for (assignment, code) in [
        ("backup-every=1d", 5), // where, and with which passphrase?
        ("backup-every=often", 5),
        ("backup-folder=/this/is/not/there", 5),
        ("backup-passphrase=nope", 3),
        ("backup-passphrase=short", 5),
        ("backup-keep=0", 5),
    ] {
        let output = sandbox.run(&["config", assignment]);
        assert_eq!(output.status.code(), Some(code), "{assignment}: {}", stderr_of(&output));
    }
    assert_eq!(sandbox.run(&["backup"]).status.code(), Some(5), "it does not know where");
    let short = sandbox.run_with_input(&["backup", "--to", &folder], "1234\n");
    assert_eq!(short.status.code(), Some(5), "stderr={}", stderr_of(&short));
    assert!(files_in(&folder).is_empty());
}

#[test]
fn a_vault_with_a_master_password_is_copied_when_it_is_open() {
    let (sandbox, _) = protected_vault();
    let folder = sandbox.file("copies");
    std::fs::create_dir(&folder).unwrap();
    for assignment in [&format!("backup-folder={folder}"), "backup-passphrase=gmail", "backup-every=1d"] {
        let output = sandbox.unlocked(&["config", assignment]);
        assert!(output.status.success(), "{assignment}: {}", stderr_of(&output));
    }

    assert_eq!(sandbox.run(&["list"]).status.code(), Some(7));
    assert!(files_in(&folder).is_empty());
    assert!(sandbox.unlocked(&["list"]).status.success());
    assert_eq!(files_in(&folder).len(), 1);
}

#[test]
fn with_another_passphrase_there_is_a_copy_that_opens_with_it() {
    let (sandbox, folder) = vault_to_copy();
    for assignment in [&format!("backup-folder={folder}"), "backup-passphrase=backup", "backup-every=1y"] {
        set(&sandbox, assignment);
    }
    assert!(sandbox.run(&["list"]).status.success());
    assert_eq!(files_in(&folder).len(), 1);

    let changed = sandbox.run(&["config", "backup-passphrase=gmail"]);
    assert!(stderr_of(&changed).contains("'backup'"), "stderr={}", stderr_of(&changed));
    for _ in 0..2 {
        assert!(sandbox.run(&["list"]).status.success());
        assert_eq!(files_in(&folder).len(), 2);
    }
    // The setting is the same now, and what it names has another password.
    assert!(sandbox.run(&["update", "gmail"]).status.success());
    for _ in 0..2 {
        assert_eq!(files_in(&folder).len(), 3);
        assert!(sandbox.run(&["list"]).status.success());
    }
    let passphrase = sandbox.password_of("gmail").unwrap();
    let last = format!("{folder}/{}", files_in(&folder)[2]);
    assert!(Sandbox::new().run_with_input(&["import", &last], &format!("{passphrase}\n")).status.success());
}

/// A protected vault and its recovery code.
fn vault_with_a_recovery_code() -> (Sandbox, String, String) {
    let (sandbox, password) = protected_vault();
    let output = sandbox.unlocked(&["master-password", "recovery-code"]);
    assert!(output.status.success(), "stderr={}", stderr_of(&output));
    (sandbox, password, stdout_of(&output).trim_end().to_string())
}

#[test]
fn a_forgotten_master_password_is_replaced_with_the_recovery_code() {
    let (sandbox, password, code) = vault_with_a_recovery_code();
    assert_eq!(code.len(), 35, "captured, it is the whole output: {code}");
    let new = "another horse entirely";

    // As people copy from paper.
    let typed = code.to_lowercase().replace('-', " ");
    let output = sandbox.run_with_input(&["master-password", "recover"], &format!("{typed}\n{new}\n"));

    assert!(output.status.success(), "stderr={}", stderr_of(&output));
    let opened = sandbox.run_with_env(&[("APPPASS_MASTER_PASSWORD", new)], &["get", "gmail"]);
    assert_eq!(stdout_of(&opened).trim_end(), password);
    assert_eq!(sandbox.unlocked(&["get", "gmail"]).status.code(), Some(7), "the forgotten one opens nothing now");
}

#[test]
fn what_is_not_the_recovery_code_changes_nothing() {
    let (sandbox, password, code) = vault_with_a_recovery_code();
    let last = if code.ends_with('7') { "8" } else { "7" };
    let another = format!("{}{last}", &code[..34]);

    for (typed, exit) in [(another.as_str(), 7), ("I do not remember", 5), ("", 5)] {
        let output = sandbox.run_with_input(&["master-password", "recover"], &format!("{typed}\n{MASTER}2\n"));
        assert_eq!(output.status.code(), Some(exit), "{typed}: {}", stderr_of(&output));
    }
    let short = sandbox.run_with_input(&["master-password", "recover"], &format!("{code}\nshort\n"));
    assert_eq!(short.status.code(), Some(5), "stderr={}", stderr_of(&short));
    assert_eq!(stdout_of(&sandbox.unlocked(&["get", "gmail"])).trim_end(), password);

    let (without, _) = protected_vault();
    let none = without.run_with_input(&["master-password", "recover"], &format!("{code}\n{MASTER}2\n"));
    assert_eq!(none.status.code(), Some(5), "stderr={}", stderr_of(&none));
}

#[test]
fn a_recovery_code_is_made_only_by_who_knows_the_master_password() {
    let (sandbox, _) = protected_vault();
    assert!(sandbox.unlocked(&["unlock", "--for", "60s"]).status.success());

    let output = sandbox.run(&["master-password", "recovery-code"]);
    assert_eq!(output.status.code(), Some(7), "a session that was left open is not enough");
    assert_eq!(stdout_of(&output), "");

    assert!(sandbox.run(&["lock"]).status.success());
    assert_eq!(Sandbox::new().run(&["master-password", "recovery-code"]).status.code(), Some(5));
}

#[test]
fn another_recovery_code_takes_the_place_of_the_one_before_if_it_is_confirmed() {
    let (sandbox, _, first) = vault_with_a_recovery_code();

    let asked = sandbox.unlocked(&["master-password", "recovery-code"]);
    assert_eq!(asked.status.code(), Some(5), "the one on paper would stop working: {}", stderr_of(&asked));
    let second = sandbox.unlocked(&["master-password", "recovery-code", "--yes"]);
    assert!(second.status.success());
    let limit = "a copy of your credential store";
    assert!(!stderr_of(&asked).contains(limit) && stderr_of(&second).contains(limit), "{}", stderr_of(&second));

    let old = sandbox.run_with_input(&["master-password", "recover"], &format!("{first}\n{MASTER}2\n"));
    assert_eq!(old.status.code(), Some(7));

    assert!(stdout_of(&sandbox.run(&["master-password", "status"])).contains("has a recovery code"));
    let removed = sandbox.unlocked(&["master-password", "remove-recovery-code"]);
    assert!(removed.status.success() && stderr_of(&removed).contains(limit), "{}", stderr_of(&removed));
    assert!(!stdout_of(&sandbox.run(&["master-password", "status"])).contains("has a recovery code"));
}

#[test]
fn who_does_not_remember_the_master_password_is_told_about_the_recovery_code() {
    let (sandbox, _, _) = vault_with_a_recovery_code();
    let wrong = [("APPPASS_MASTER_PASSWORD", "correct horse battery stapl3")];
    assert!(stderr_of(&sandbox.run_with_env(&wrong, &["list"])).contains("master-password recover"));

    let (without, _) = protected_vault();
    assert!(!stderr_of(&without.run_with_env(&wrong, &["list"])).contains("master-password recover"));
}

/// Saves a PNG with a QR code that says `text`, as a screenshot of a page would be.
fn save_qr(path: &str, text: &str) {
    const SCALE: usize = 5;
    const MARGIN: usize = 6;
    let code = qrcode::QrCode::new(text).unwrap();
    let side = (code.width() + 2 * MARGIN) * SCALE;
    let pixel = |at: usize| {
        let inside = |at: usize| (at / SCALE).checked_sub(MARGIN).filter(|at| *at < code.width());
        let dark = inside(at % side).zip(inside(at / side)).is_some_and(|at| code[at] == qrcode::Color::Dark);
        if dark {
            0
        } else {
            255
        }
    };
    let pixels: Vec<u8> = (0..side * side).map(pixel).collect();
    let mut encoder = png::Encoder::new(std::fs::File::create(path).unwrap(), side as u32, side as u32);
    encoder.set_color(png::ColorType::Grayscale);
    encoder.write_header().unwrap().write_image_data(&pixels).unwrap();
}

/// What a phone reads in a QR code printed without colours: the characters are what is light.
fn read_qr(drawing: &str) -> String {
    let lines: Vec<Vec<char>> = drawing.lines().map(|line| line.chars().collect()).collect();
    let light = |x: usize, y: usize| match lines[y / 2][x] {
        '█' => true,
        '▀' => y.is_multiple_of(2),
        '▄' => !y.is_multiple_of(2),
        _ => false,
    };
    let (width, height) = (lines[0].len(), lines.len() * 2);
    let mut image =
        rqrr::PreparedImage::prepare_from_greyscale(
            width * 4,
            height * 4,
            |x, y| {
                if light(x / 4, y / 4) {
                    255
                } else {
                    0
                }
            },
        );
    image.detect_grids().first().expect("there is a QR code").decode().unwrap().1
}

#[test]
fn one_time_codes_are_set_up_with_a_picture_of_the_qr_code() {
    let sandbox = Sandbox::new();
    for name in ["github", "same"] {
        assert!(sandbox.run(&["add", name]).status.success());
    }
    // One that changes every five minutes, so that both commands see the same.
    let link = "otpauth://totp/GitHub:me?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&period=300";
    let picture = sandbox.file("qr.png");
    save_qr(&picture, link);

    let set = sandbox.run(&["edit", "github", "--totp", "--image", &picture]);

    assert!(set.status.success(), "stderr={}", stderr_of(&set));
    assert!(!stdout_of(&set).contains("GEZD") && !stderr_of(&set).contains("GEZD"), "the seed is not said");
    assert!(stderr_of(&set).contains("Delete"), "the picture is as good as the seed: {}", stderr_of(&set));
    assert!(sandbox.run_with_input(&["edit", "same", "--totp"], &format!("{link}\n")).status.success());
    let code = |name: &str| stdout_of(&sandbox.run(&["code", name]));
    let (first, second) = (code("github"), code("same"));
    assert!(first == second || code("github") == code("same"), "{first} {second}");
}

#[test]
fn a_picture_without_the_code_of_an_account_changes_nothing() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["add", "github"]).status.success());
    let picture = sandbox.file("qr.png");
    save_qr(&picture, "https://example.com");

    for (args, code) in [
        (vec!["edit", "github", "--totp", "--image", &picture], 5),
        (vec!["edit", "github", "--totp", "--image", "/this/is/not/there.png"], 6),
        (vec!["edit", "nope", "--totp", "--image", &picture], 3),
        (vec!["edit", "github", "--image", &picture], 2),
        (vec!["edit", "github", "--username", "me", "--image", &picture], 2),
    ] {
        let output = sandbox.run(&args);
        assert_eq!(output.status.code(), Some(code), "{args:?}: {}", stderr_of(&output));
    }
    assert_eq!(sandbox.run(&["code", "github"]).status.code(), Some(5), "there is no seed");
}

#[test]
fn a_password_is_shown_as_a_qr_code_for_a_phone() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run_with_input(&["add", "gmail", "--custom"], "s3cret; \"ñ\"\n").status.success());
    assert!(sandbox.run_with_input(&["edit", "gmail", "--secret", "pin"], "4321\n").status.success());

    let password = sandbox.run(&["get", "gmail", "--qr"]);
    let pin = sandbox.run(&["get", "gmail", "--field", "pin", "--qr"]);

    assert!(password.status.success(), "stderr={}", stderr_of(&password));
    assert_eq!(read_qr(&stdout_of(&password)), "s3cret; \"ñ\"");
    assert_eq!(read_qr(&stdout_of(&pin)), "4321");
    let at_a_terminal = sandbox.at_a_terminal_answering(&["get", "gmail", "--qr"], "");
    assert!(at_a_terminal.status.success());
    assert!(!stdout_of(&at_a_terminal).contains("s3cret") && sandbox.clipboard().is_none());
    assert_eq!(sandbox.run(&["get", "gmail", "--qr", "--show"]).status.code(), Some(2));
    assert_eq!(sandbox.run(&["list", "--qr"]).status.code(), Some(2));
}

#[test]
fn the_qr_code_of_a_wireless_network_joins_it() {
    let sandbox = Sandbox::new();
    for (name, network) in [("home", None), ("office", Some("Guests; 2nd floor"))] {
        assert!(sandbox.run_with_input(&["add", name, "--custom"], "correct horse\n").status.success());
        assert!(sandbox.run(&["edit", name, "--tags", "WiFi"]).status.success());
        if let Some(network) = network {
            assert!(sandbox.run(&["edit", name, "--username", network]).status.success());
        }
    }

    let read = |name: &str| read_qr(&stdout_of(&sandbox.run(&["get", name, "--qr"])));

    assert_eq!(read("home"), "WIFI:T:WPA;S:home;P:correct horse;;");
    assert_eq!(read("office"), "WIFI:T:WPA;S:Guests\\; 2nd floor;P:correct horse;;");
}

/// Something on this computer that answers as Have I Been Pwned does, to `requests` requests:
/// what is in `leaked` was seen that many times. Gives where it is, and then what it was asked.
fn stand_in_for_the_leaks(
    leaked: Vec<(String, u64)>,
    requests: usize,
) -> (String, std::thread::JoinHandle<Vec<String>>) {
    use sha1::Digest;
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}/range/", listener.local_addr().unwrap());
    let hashes: Vec<(String, u64)> = leaked
        .into_iter()
        .map(|(password, times)| {
            (sha1::Sha1::digest(password).iter().map(|byte| format!("{byte:02X}")).collect(), times)
        })
        .collect();
    let answering = std::thread::spawn(move || {
        let mut asked = Vec::new();
        while asked.len() < requests {
            let (mut connection, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut byte = [0];
            while !request.ends_with(b"\r\n\r\n") && connection.read(&mut byte).unwrap() == 1 {
                request.push(byte[0]);
            }
            let request = String::from_utf8(request).unwrap();
            let start = request.split(' ').nth(1).unwrap().strip_prefix("/range/").unwrap().to_string();
            let mut body = "0018A45C4D1DEF81644B54AB7F969B88D65:3\r\n".to_string();
            for (hash, times) in hashes.iter().filter(|(hash, _)| hash.starts_with(&start)) {
                body.push_str(&format!("{}:{times}\r\n", &hash[5..]));
            }
            write!(connection, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                .unwrap();
            asked.push(request);
        }
        asked
    });
    (address, answering)
}

#[test]
fn the_leaked_passwords_are_found_without_saying_which_they_are() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["add", "gmail"]).status.success());
    for name in ["forum", "shop"] {
        assert!(sandbox.run_with_input(&["add", name, "--custom"], "Tr0ub4dor&3-xkcd-936\n").status.success());
    }
    // As the padding of the answers does: a count of zero is not a leak.
    let leaked = vec![("Tr0ub4dor&3-xkcd-936".to_string(), 1234), (sandbox.password_of("gmail").unwrap(), 0)];
    let (address, answering) = stand_in_for_the_leaks(leaked.clone(), 2);

    let output = sandbox.run_with_env(&[("APPPASS_TEST_LEAKS", &address)], &["audit", "--leaked"]);

    assert_eq!(output.status.code(), Some(8), "stderr={}", stderr_of(&output));
    let report = stdout_of(&output);
    assert_eq!(report.matches("seen 1234 times").count(), 2, "{report}");
    assert!(!report.contains("gmail"), "{report}");
    for request in answering.join().unwrap() {
        let path = request.split(' ').nth(1).unwrap();
        assert_eq!(path.len(), "/range/".len() + 5, "{path}");
        assert!(request.to_lowercase().contains("add-padding: true"), "{request}");
        assert!(!request.contains("apppass"), "nor does it say who asks: {request}");
    }

    let (address, answering) = stand_in_for_the_leaks(leaked, 2);
    let json = sandbox.run_with_env(&[("APPPASS_TEST_LEAKS", &address)], &["audit", "--leaked", "--json"]);
    let json: serde_json::Value = serde_json::from_str(&stdout_of(&json)).unwrap();
    assert_eq!(json["findings"][0]["leaked"], 1234);
    answering.join().unwrap();
}

#[test]
fn an_audit_that_could_not_ask_about_the_leaks_does_not_say_that_all_is_well() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["add", "gmail"]).status.success());
    // Nobody listens there any more.
    let address = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}/range/", listener.local_addr().unwrap())
    };

    let output = sandbox.run_with_env(&[("APPPASS_TEST_LEAKS", &address)], &["audit", "--leaked"]);

    assert_eq!(output.status.code(), Some(6), "stderr={}", stderr_of(&output));
    assert_eq!(stdout_of(&output), "");
    assert!(sandbox.run(&["audit"]).status.success(), "without it nobody is asked");
}

// ---------------------------------------------------------------------------------------
// Opening the vault when the computer recognises its user
// ---------------------------------------------------------------------------------------

impl Sandbox {
    /// Says what a computer that can recognise its user answers from now on. Nothing is asked
    /// to the one where the tests run: see `app::biometric::system`.
    fn the_user_is_recognised(&self, answer: &str) {
        self.store_directly("apppass-test-hello", "answer", answer);
    }
}

/// [`protected_vault`], which also opens when the computer recognises its user.
fn vault_that_opens_with_a_finger() -> (Sandbox, String) {
    let (sandbox, password) = protected_vault();
    sandbox.the_user_is_recognised("yes");
    let set = sandbox.unlocked(&["master-password", "biometric"]);
    assert!(set.status.success(), "stderr={}", stderr_of(&set));
    (sandbox, password)
}

#[test]
fn at_a_terminal_the_computer_opens_the_vault_in_the_place_of_the_master_password() {
    let (sandbox, password) = vault_that_opens_with_a_finger();

    let opened = sandbox.at_a_terminal(&["get", "gmail", "--show"]);
    assert!(opened.status.success(), "stderr={}", stderr_of(&opened));
    assert!(stdout_of(&opened).contains(&password));

    sandbox.the_user_is_recognised("no");
    let refused = sandbox.at_a_terminal(&["get", "gmail", "--show"]);
    assert_eq!(refused.status.code(), Some(7), "the master password is asked for, and there is nobody to give it");
    assert!(stderr_of(&refused).contains("Windows Hello did not open the vault"), "{}", stderr_of(&refused));
    assert!(sandbox.unlocked(&["get", "gmail"]).status.success());
}

#[test]
fn the_computer_is_not_asked_where_its_user_would_not_see_it() {
    let (sandbox, _) = vault_that_opens_with_a_finger();

    let script = sandbox.run(&["get", "gmail"]);
    assert_eq!(script.status.code(), Some(7), "stdout={}", stdout_of(&script));
    assert!(!stderr_of(&script).contains("Hello"), "{}", stderr_of(&script));
    let remote = [("APPPASS_TEST_TTY", "1"), ("SSH_CONNECTION", "192.0.2.1 50000 192.0.2.2 22")];
    assert_eq!(sandbox.run_with_env(&remote, &["get", "gmail", "--show"]).status.code(), Some(7));
}

#[test]
fn unlock_can_ask_the_computer_and_nothing_else() {
    let (sandbox, password) = vault_that_opens_with_a_finger();

    sandbox.the_user_is_recognised("no");
    let refused = sandbox.run(&["unlock", "--biometric", "--for", "60s"]);
    assert_eq!(refused.status.code(), Some(7), "stderr={}", stderr_of(&refused));
    sandbox.the_user_is_recognised("yes");
    let opened = sandbox.run(&["unlock", "--biometric", "--for", "60s"]);
    assert!(opened.status.success(), "stderr={}", stderr_of(&opened));

    assert_eq!(sandbox.password_of("gmail"), Some(password));
    assert!(sandbox.run(&["lock"]).status.success());
    assert_eq!(sandbox.password_of("gmail"), None);
}

#[test]
fn what_the_master_password_protects_from_who_finds_the_computer_open_still_asks_for_it() {
    let (sandbox, _) = vault_that_opens_with_a_finger();

    for action in ["change", "remove", "recovery-code", "biometric", "remove-biometric"] {
        let output = sandbox.at_a_terminal(&["master-password", action]);
        assert_eq!(output.status.code(), Some(7), "{action}: stderr={}", stderr_of(&output));
    }
}

#[test]
fn opening_the_vault_with_the_computer_is_set_up_and_removed() {
    let (sandbox, _) = protected_vault();
    let nowhere = sandbox.unlocked(&["master-password", "biometric"]);
    assert_eq!(nowhere.status.code(), Some(5), "stderr={}", stderr_of(&nowhere));
    let not_yet = sandbox.run(&["unlock", "--biometric"]);
    assert_eq!(not_yet.status.code(), Some(5), "stderr={}", stderr_of(&not_yet));
    assert!(!sandbox.stdout(&["master-password", "status"]).contains("Windows Hello"));

    sandbox.the_user_is_recognised("yes");
    assert!(sandbox.unlocked(&["master-password", "biometric"]).status.success());
    assert!(sandbox.stdout(&["master-password", "status"]).contains("Windows Hello"));
    assert!(sandbox.unlocked(&["master-password", "remove-biometric"]).status.success());
    assert!(!sandbox.stdout(&["master-password", "status"]).contains("Windows Hello"));
    assert_eq!(sandbox.at_a_terminal(&["get", "gmail"]).status.code(), Some(7));

    let unprotected = Sandbox::new();
    unprotected.the_user_is_recognised("yes");
    assert_eq!(unprotected.run(&["master-password", "biometric"]).status.code(), Some(5));
}

// ---------------------------------------------------------------------------------------
// SSH keys and their agent
// ---------------------------------------------------------------------------------------

/// The `ssh-keygen` of the system. On Windows, the one that speaks to an agent through a pipe,
/// which the one that comes with Git does not.
fn ssh_keygen() -> String {
    if cfg!(windows) {
        let system = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        format!("{system}\\System32\\OpenSSH\\ssh-keygen.exe")
    } else {
        "ssh-keygen".to_string()
    }
}

/// A vault with "github" in it and a key for it. Returns it and the file with the public half.
fn vault_with_a_key() -> (Sandbox, String) {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["add", "github"]).status.success());
    let made = sandbox.run(&["ssh-key", "new", "github", "--comment", "me@laptop"]);
    assert!(made.status.success(), "stderr={}", stderr_of(&made));
    let public = sandbox.file("key.pub");
    std::fs::write(&public, stdout_of(&made)).unwrap();
    (sandbox, public)
}

/// Whether the system says that `signature` is of `data` and was made with the key in `public`.
fn is_signed_with(sandbox: &Sandbox, public: &str, data: &str, signature: &str) -> bool {
    let key = std::fs::read_to_string(public).unwrap();
    let allowed = sandbox.file("allowed");
    std::fs::write(&allowed, format!("someone {key}")).unwrap();
    let output = Command::new(ssh_keygen())
        .args(["-Y", "verify", "-f", &allowed, "-I", "someone", "-n", "file", "-s", signature])
        .stdin(std::fs::File::open(data).unwrap())
        .output()
        .expect("the tests need the OpenSSH of the system");
    output.status.success()
}

#[test]
fn a_program_signs_with_a_key_of_the_vault_without_having_it() {
    let (sandbox, public) = vault_with_a_key();
    let data = sandbox.file("data");
    std::fs::write(&data, "something to sign").unwrap();
    // It is told the public half, and asks the agent for the rest.
    let sign = [&ssh_keygen()[..], "-Y", "sign", "-n", "file", "-f", &public, &data];

    let signed = sandbox.run(&[&["ssh-agent", "--key", "github", "--"][..], &sign].concat());

    assert!(signed.status.success(), "stderr={}", stderr_of(&signed));
    assert!(is_signed_with(&sandbox, &public, &data, &format!("{data}.sig")));
    // The check says no when it has to.
    std::fs::write(&data, "something else").unwrap();
    assert!(!is_signed_with(&sandbox, &public, &data, &format!("{data}.sig")));
}

#[test]
fn a_key_of_ssh_keygen_is_kept_in_the_vault() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["add", "github"]).status.success());
    let file = sandbox.file("id_test");
    let made = Command::new(ssh_keygen())
        .args(["-q", "-t", "ed25519", "-C", "me@laptop", "-N", "open sesame", "-f", &file])
        .output()
        .unwrap();
    assert!(made.status.success(), "stderr={}", stderr_of(&made));

    // In this vault it would have less than the passphrase that it has in its file.
    let unsaid = sandbox.run_with_input(&["ssh-key", "add", "github", "--file", &file], "open sesame\n");
    assert_eq!(unsaid.status.code(), Some(5), "stderr={}", stderr_of(&unsaid));
    assert_eq!(sandbox.run(&["ssh-key", "public", "github"]).status.code(), Some(5));

    let wrong = sandbox.run_with_input(&["ssh-key", "add", "github", "--file", &file, "--yes"], "sesame\n");
    assert_eq!(wrong.status.code(), Some(5), "stderr={}", stderr_of(&wrong));
    let kept = sandbox.run_with_input(&["ssh-key", "add", "github", "--file", &file, "--yes"], "open sesame\n");
    assert!(kept.status.success(), "stderr={}", stderr_of(&kept));

    let public = std::fs::read_to_string(format!("{file}.pub")).unwrap();
    assert_eq!(stdout_of(&kept).trim(), public.trim());
    assert_eq!(sandbox.stdout(&["ssh-key", "public", "github"]).trim(), public.trim());
    let again = sandbox.run(&["ssh-key", "new", "github"]);
    assert_eq!(again.status.code(), Some(5), "stderr={}", stderr_of(&again));
    let missing = sandbox.run(&["ssh-key", "add", "github", "--file", &sandbox.file("nothing")]);
    assert_eq!(missing.status.code(), Some(6), "stderr={}", stderr_of(&missing));
    assert_eq!(sandbox.run(&["ssh-key", "public", "nope"]).status.code(), Some(3));
}

#[test]
fn the_program_is_told_where_the_agent_is_and_its_exit_code_is_the_one_that_counts() {
    let (sandbox, _) = vault_with_a_key();
    let line = format!("echo {}", variable("SSH_AUTH_SOCK"));

    let told = sandbox.run(&[&["ssh-agent", "--"][..], &SHELL, &[&line]].concat());
    let address = stdout_of(&told).trim().to_string();
    assert!(address.contains("apppass-ssh-"), "stdout={address} stderr={}", stderr_of(&told));
    if cfg!(unix) {
        assert!(!std::path::Path::new(&address).exists(), "nothing is left behind");
    }

    let ended = sandbox.run(&[&["ssh-agent", "--"][..], &SHELL, &["exit 42"]].concat());
    assert_eq!(ended.status.code(), Some(42), "stderr={}", stderr_of(&ended));
    let unknown = sandbox.run(&["ssh-agent", "--", "no-such-program-at-all"]);
    assert_eq!(unknown.status.code(), Some(6), "stderr={}", stderr_of(&unknown));
    let nothing = sandbox.run(&["ssh-agent", "--key", "nope", "--", "no-such-program-at-all"]);
    assert_eq!(nothing.status.code(), Some(3), "stderr={}", stderr_of(&nothing));
}

/// Git comes with an `ssh` of its own, which cannot open the pipe.
#[cfg(windows)]
#[test]
fn git_is_told_to_use_the_ssh_of_windows_unless_it_was_told_something_else() {
    let (sandbox, _) = vault_with_a_key();
    let args = ["ssh-agent", "--", "cmd", "/c", "echo %GIT_SSH_COMMAND%"];

    let told = sandbox.run_with_env(&[], &args);
    assert!(stdout_of(&told).contains("/System32/OpenSSH/ssh.exe"), "stdout={}", stdout_of(&told));
    let chosen = sandbox.run_with_env(&[("GIT_SSH_COMMAND", "ssh -v")], &args);
    assert_eq!(stdout_of(&chosen).trim(), "ssh -v");
}

#[test]
fn an_agent_without_a_program_says_where_it_is_and_ends_when_it_is_not_used() {
    let (sandbox, _) = vault_with_a_key();
    let started = std::time::Instant::now();

    let output = sandbox.run(&["ssh-agent", "--for", "1s"]);

    assert!(output.status.success(), "stderr={}", stderr_of(&output));
    assert!(stdout_of(&output).starts_with("SSH_AUTH_SOCK="), "stdout={}", stdout_of(&output));
    assert_eq!(stdout_of(&output).lines().count(), 1);
    assert!(started.elapsed() >= std::time::Duration::from_secs(1));
}

/// Sends the signal of Ctrl-C to a process that has had time to start, and returns its exit code.
#[cfg(unix)]
fn interrupted(mut child: std::process::Child) -> Option<i32> {
    std::thread::sleep(std::time::Duration::from_millis(700));
    assert!(Command::new("kill").args(["-INT", &child.id().to_string()]).status().unwrap().success());
    child.wait().unwrap().code()
}

#[cfg(unix)]
#[test]
fn ctrl_c_ends_an_agent_without_a_program_and_leaves_no_socket() {
    let (sandbox, _) = vault_with_a_key();
    // Not in the sandbox: the path of a socket has a hundred characters at most.
    let folder = format!("/tmp/apppass-{}", std::process::id());
    std::fs::create_dir(&folder).unwrap();
    let agent = Command::new(env!("CARGO_BIN_EXE_apppass"))
        .args(["ssh-agent", "--for", "30s"])
        .env("APPPASS_TEST_STORE", sandbox.dir.join("store"))
        .env("TMPDIR", &folder)
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let ended = interrupted(agent);
    // It can only be removed if there is nothing in it.
    let left_empty = std::fs::remove_dir(&folder);
    assert_eq!(ended, Some(0));
    assert!(left_empty.is_ok(), "{left_empty:?}");
}

#[cfg(unix)]
#[test]
fn ctrl_c_is_for_the_program_and_the_agent_waits_for_it() {
    let (sandbox, _) = vault_with_a_key();
    // Only `apppass` gets it here. The program ends when it wants to.
    let agent = sandbox.spawn(&["ssh-agent", "--", "sh", "-c", "sleep 2; exit 7"]);
    assert_eq!(interrupted(agent), Some(7));
}

#[test]
fn the_agent_needs_the_master_password_and_does_not_hand_it_on() {
    let (sandbox, _) = protected_vault();
    assert!(sandbox.unlocked(&["ssh-key", "new", "gmail"]).status.success());

    // Nor does a key with a passphrase lose anything in a vault with a master password.
    let file = sandbox.file("id_test");
    let args = ["-q", "-t", "ed25519", "-N", "open sesame", "-f", &file];
    assert!(Command::new(ssh_keygen()).args(args).output().unwrap().status.success());
    assert!(sandbox.unlocked(&["add", "server"]).status.success());
    let given = [("APPPASS_MASTER_PASSWORD", MASTER)];
    let kept = sandbox.run_with_env_and_input(&given, &["ssh-key", "add", "server", "--file", &file], "open sesame\n");
    assert!(kept.status.success(), "stderr={}", stderr_of(&kept));

    let locked = sandbox.run(&["ssh-agent", "--for", "1s"]);
    assert_eq!(locked.status.code(), Some(7), "stderr={}", stderr_of(&locked));
    let line = format!("echo [{}]", variable("APPPASS_MASTER_PASSWORD"));
    let told = sandbox.unlocked(&[&["ssh-agent", "--"][..], &SHELL, &[&line]].concat());
    assert!(told.status.success(), "stderr={}", stderr_of(&told));
    assert!(!stdout_of(&told).contains(MASTER));
}
