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
        Command::new(env!("CARGO_BIN_EXE_apppass"))
            .args(args)
            .env("APPPASS_TEST_STORE", self.dir.join("store"))
            .output()
            .expect("failed to execute apppass")
    }

    fn stdout(&self, args: &[&str]) -> String {
        String::from_utf8_lossy(&self.run(args).stdout).into_owned()
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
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

    assert!(sandbox.run(&["--memorizable", "blog"]).status.success());

    let password = extract_password(&sandbox.stdout(&["--get", "blog"])).unwrap();
    assert_eq!(password.split('-').count(), 3, "memorizable password should have 3 parts");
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
