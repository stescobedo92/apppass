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
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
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

/// Extracts the password from output shaped like "Application Name: xxx\nPassword: yyy".
fn extract_password(output: &str) -> Option<String> {
    output
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with("Password:"))
        .map(|line| line.replacen("Password:", "", 1).trim().to_string())
}

#[test]
fn test_integration_create_and_get_password() {
    let sandbox = Sandbox::new();

    assert!(sandbox.run(&["--app", "gmail"]).status.success(), "failed to create password");

    let output = sandbox.run(&["--get", "gmail"]);
    assert!(output.status.success(), "failed to get password");
    let password = extract_password(&String::from_utf8_lossy(&output.stdout));
    assert!(password.is_some_and(|p| !p.is_empty()), "password should be printed");
}

#[test]
fn test_integration_create_with_custom_length() {
    let sandbox = Sandbox::new();

    assert!(sandbox.run(&["--app", "github", "--length", "15"]).status.success());

    let password = extract_password(&sandbox.stdout(&["--get", "github"])).unwrap();
    assert_eq!(password.len(), 15, "password should be 15 characters");
}

#[test]
fn test_integration_delete_password() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());

    let output = sandbox.run(&["--delete", "gmail"]);
    assert!(output.status.success(), "failed to delete password");
    assert!(String::from_utf8_lossy(&output.stdout).contains("deleted"));

    assert!(extract_password(&sandbox.stdout(&["--get", "gmail"])).is_none());
}

#[test]
fn test_integration_update_password_regenerate() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());
    let original = extract_password(&sandbox.stdout(&["--get", "gmail"])).unwrap();

    assert!(sandbox.run(&["--update", "gmail"]).status.success(), "failed to update password");

    let updated = extract_password(&sandbox.stdout(&["--get", "gmail"])).unwrap();
    assert_ne!(original, updated, "password should have changed after update");
}

#[test]
fn test_integration_update_password_custom() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());

    let output = sandbox.run(&["--update-custom", "gmail", "--password", "my_custom_password_123"]);
    assert!(output.status.success(), "failed to update with custom password");

    let retrieved = extract_password(&sandbox.stdout(&["--get", "gmail"])).unwrap();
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

    let password = extract_password(&sandbox.stdout(&["--get", "blog"])).unwrap();
    assert!(password.split('-').count() >= 7, "six words and a number: {password}");
}

#[test]
fn a_memorizable_password_accepts_a_number_of_words_within_limits() {
    let sandbox = Sandbox::new();

    assert!(sandbox.run(&["--memorizable", "long", "--words", "8"]).status.success());
    assert!(extract_password(&sandbox.stdout(&["--get", "long"])).unwrap().split('-').count() >= 9);

    assert_eq!(sandbox.run(&["--memorizable", "short", "--words", "2"]).status.code(), Some(5));
    assert_eq!(sandbox.run(&["--memorizable", "bad", "--words", "many"]).status.code(), Some(5));
    assert_eq!(sandbox.run(&["--get", "short"]).status.code(), Some(3));
}

#[test]
fn doctor_reports_passwords_made_by_the_old_memorizable_generator() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "legacy"]).status.success());
    assert!(sandbox.run(&["--update-custom", "legacy", "--password", "Tiger-85-Cloud"]).status.success());

    let output = sandbox.run(&["--doctor"]);

    assert_eq!(output.status.code(), Some(1));
    assert!(stdout_of(&output).contains("weak"), "stdout={}", stdout_of(&output));
}

#[test]
fn test_integration_otp_generation() {
    let sandbox = Sandbox::new();

    assert!(sandbox.run(&["--otp", "vpn", "--ttl", "60"]).status.success(), "failed to generate OTP");

    let otp = extract_password(&sandbox.stdout(&["--get", "vpn"]));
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
    let original = extract_password(&sandbox.stdout(&["--get", "gmail"])).unwrap();

    assert!(sandbox.run(&["--export", &export_file]).status.success(), "failed to export");
    assert!(sandbox.run(&["--delete", "gmail"]).status.success());
    assert!(sandbox.run(&["--import", &export_file]).status.success(), "failed to import");

    let imported = extract_password(&sandbox.stdout(&["--get", "gmail"])).unwrap();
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

    assert!(sandbox.run(&["--delete", "beta"]).status.success());

    let listed = sandbox.stdout(&["--list"]);
    assert!(listed.contains("alpha"), "first app should still exist");
    assert!(!listed.contains("beta"), "deleted app should be gone");
    assert!(listed.contains("gamma"), "last app should still exist");
}

#[test]
fn test_integration_password_is_alphanumeric() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail", "--length", "50"]).status.success());

    let password = extract_password(&sandbox.stdout(&["--get", "gmail"])).unwrap();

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
    sandbox.run(&["--delete", "bank"]);
    assert!(sandbox.run(&["--app", "bank"]).status.success());
    let permanent = extract_password(&sandbox.stdout(&["--get", "bank"])).unwrap();

    std::thread::sleep(std::time::Duration::from_millis(1200));

    let later = extract_password(&sandbox.stdout(&["--get", "bank"]));
    assert_eq!(later, Some(permanent), "the permanent password outlives the old expiry");
}

#[test]
fn a_temporary_password_does_not_overwrite_an_existing_password() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "gmail"]).status.success());
    let permanent = extract_password(&sandbox.stdout(&["--get", "gmail"])).unwrap();

    let output = sandbox.run(&["--otp", "gmail", "--ttl", "1"]);

    assert_eq!(output.status.code(), Some(4), "stderr={}", stderr_of(&output));
    std::thread::sleep(std::time::Duration::from_millis(1200));
    assert_eq!(extract_password(&sandbox.stdout(&["--get", "gmail"])), Some(permanent));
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

    let output = sandbox.run(&["--update-custom", "gmail", "--password", ""]);

    assert_eq!(output.status.code(), Some(5), "stderr={}", stderr_of(&output));
}

// --- Passwords and the vault's own bookkeeping cannot collide -------------------------------

#[test]
fn the_old_index_name_is_not_a_way_to_read_or_break_the_list() {
    let sandbox = Sandbox::new();
    assert!(sandbox.run(&["--app", "alpha"]).status.success());
    assert!(sandbox.run(&["--app", "beta"]).status.success());

    assert_eq!(sandbox.run(&["--get", "apppass_index"]).status.code(), Some(3));
    assert_eq!(sandbox.run(&["--update-custom", "apppass_index", "--password", "zzz"]).status.code(), Some(3));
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
    assert!(sandbox.stdout(&["--list"]).contains("No applications stored"));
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
    assert!(listed.contains("gmail-password") && listed.contains("github-password"), "listed={listed}");

    let second = sandbox.run(&["--list"]);
    assert_eq!(stderr_of(&second), "", "the upgrade happens once");
    assert_eq!(sandbox.run(&["--get", "gmail_type"]).status.code(), Some(3), "old bookkeeping is gone");
}

#[test]
fn a_password_that_version_1_stored_without_listing_can_be_adopted() {
    let sandbox = Sandbox::new();
    sandbox.store_directly("apppass", "aws,prod", "left-behind-by-1.x");

    assert!(sandbox.stdout(&["--list"]).contains("No applications stored"));

    let create = sandbox.run(&["--app", "aws,prod"]);
    assert_eq!(create.status.code(), Some(4), "it must not be overwritten");
    assert!(stderr_of(&create).contains("--adopt"), "stderr={}", stderr_of(&create));

    assert!(sandbox.run(&["--adopt", "aws,prod"]).status.success());
    assert!(sandbox.stdout(&["--list"]).contains("left-behind-by-1.x"));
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
        let mut running: Vec<_> = names[..5].iter().map(|name| sandbox.spawn(&["--delete", name])).collect();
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
    let gmail = extract_password(&sandbox.stdout(&["--get", "gmail"])).unwrap();
    let github = extract_password(&sandbox.stdout(&["--get", "github"])).unwrap();
    let evil = sandbox.file("evil.csv");
    std::fs::write(&evil, "gmail,attacker-chosen-password\ngithub_otp_expiry,1\n").unwrap();

    let output = sandbox.run(&["--import", &evil]);

    assert_eq!(output.status.code(), Some(4), "stderr={}", stderr_of(&output));
    assert!(stderr_of(&output).contains("gmail"), "the conflict is named: {}", stderr_of(&output));
    assert_eq!(extract_password(&sandbox.stdout(&["--get", "gmail"])), Some(gmail));
    assert_eq!(extract_password(&sandbox.stdout(&["--get", "github"])), Some(github));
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
    let original = extract_password(&sandbox.stdout(&["--get", "gmail"])).unwrap();
    let file = sandbox.file("conflict.csv");
    std::fs::write(&file, "gmail,from-the-file\nnew-site,y\n").unwrap();

    assert!(sandbox.run(&["--import", &file, "--on-conflict", "skip"]).status.success());
    assert_eq!(extract_password(&sandbox.stdout(&["--get", "gmail"])), Some(original));
    assert!(sandbox.run(&["--get", "new-site"]).status.success());

    assert!(sandbox.run(&["--import", &file, "--on-conflict", "overwrite"]).status.success());
    assert_eq!(extract_password(&sandbox.stdout(&["--get", "gmail"])).as_deref(), Some("from-the-file"));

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
    // The warning must say who can read the file, and that differs between platforms.
    #[cfg(unix)]
    assert!(warning.contains("readable only by you"), "{warning}");
    #[cfg(not(unix))]
    assert!(warning.contains("permissions of the folder"), "{warning}");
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
        assert!(sandbox.run(&["--update-custom", name, "--password", password]).status.success());
    }

    assert!(sandbox.run(&["--export", &file]).status.success());
    for name in ["site1", "site2", "site3"] {
        assert!(sandbox.run(&["--delete", name]).status.success());
    }
    assert!(sandbox.run(&["--import", &file]).status.success());

    // `--get` prints "Password: <value>"; compare the raw line to keep the surrounding spaces.
    let get = |name: &str| sandbox.stdout(&["--get", name]);
    assert!(get("site1").contains("Password: pa,ss\"word"));
    assert!(get("site2").contains("Password:   spaced pass  "));
    assert!(get("site3").contains("Password: =cmd|calc"));
}

// --- Nothing printed can drive the terminal -----------------------------------------------------

/// A name that clears the line, rewrites it and changes the window title when printed raw.
const HOSTILE_NAME: &str = "safe\u{1b}[2K\u{1b}[1Gspoofed-line\u{1b}]0;pwned-title\u{7}";

fn has_control_characters(text: &str) -> bool {
    text.chars().any(|c| c.is_control() && c != '\n' && c != '\r')
}

#[test]
fn a_hostile_name_already_in_the_vault_is_printed_harmlessly() {
    // A name like this cannot be created any more, but a 1.x vault may hold one.
    let sandbox = Sandbox::new();
    sandbox.store_directly("apppass", HOSTILE_NAME, "pw1");
    assert!(sandbox.run(&["--adopt", HOSTILE_NAME]).status.success());

    for args in [vec!["--list"], vec!["--doctor"], vec!["--get", HOSTILE_NAME], vec!["--delete", HOSTILE_NAME]] {
        let output = sandbox.run(&args);
        let (stdout, stderr) = (stdout_of(&output), stderr_of(&output));
        assert!(!has_control_characters(&stdout), "{args:?} printed control characters: {stdout:?}");
        assert!(!has_control_characters(&stderr), "{args:?} printed control characters: {stderr:?}");
    }
}

#[test]
fn hostile_text_in_an_error_message_is_printed_harmlessly() {
    let sandbox = Sandbox::new();

    for args in [vec!["--get", HOSTILE_NAME], vec!["--app", HOSTILE_NAME], vec!["--import", HOSTILE_NAME],
                 vec!["--app", "ok", "--length", HOSTILE_NAME], vec!["--otp", "ok", "--ttl", HOSTILE_NAME]] {
        let output = sandbox.run(&args);
        assert!(!output.status.success(), "{args:?} should fail");
        let stderr = stderr_of(&output);
        assert!(!has_control_characters(&stderr), "{args:?} printed control characters: {stderr:?}");
    }
}
