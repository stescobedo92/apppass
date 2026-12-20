use crate::app::error::{AppError, AppResult};
use crate::app::keyring::{delete_from_keyring, get_from_keyring, save_to_keyring, set_password_type};
use crate::app::limits::{check_length, configured_length};
use keyring::Error as KeyringError;
use rand::distributions::Alphanumeric;
use rand::prelude::SliceRandom;
use rand::{thread_rng, Rng};

/// Retrieves the password for the specified application from the keyring.
#[allow(dead_code)]
pub fn get_password_for_specify_app(app_name: &str) -> AppResult<String> {
    get_from_keyring(app_name)
}

/// The length to generate: the one requested, checked against the limits, or the configured
/// default when none was requested.
fn resolve_length(requested: Option<usize>) -> AppResult<usize> {
    match requested {
        Some(length) => check_length(length),
        None => Ok(configured_length()),
    }
}

/// A random password of `length` characters drawn uniformly from `[A-Za-z0-9]`.
pub fn random_alphanumeric(length: usize) -> String {
    thread_rng().sample_iter(&Alphanumeric).take(length).map(char::from).collect()
}

/// Fails with [`AppError::AlreadyExists`] if a password is already stored for `app_name`.
fn ensure_absent(app_name: &str) -> AppResult<()> {
    match get_from_keyring(app_name) {
        Ok(_) => Err(AppError::AlreadyExists(app_name.to_string())),
        Err(AppError::NotFound(_)) => Ok(()),
        Err(other) => Err(other),
    }
}

/// Replaces the password of an existing application with a custom one.
///
/// # Errors
///
/// [`AppError::NotFound`] if the application has no password yet.
#[allow(dead_code)]
pub fn update_password(app_name: &str, new_password: &str) -> AppResult<()> {
    if new_password.is_empty() {
        return Err(AppError::InvalidInput("the password cannot be empty".to_string()));
    }
    get_from_keyring(app_name)?;
    save_to_keyring(app_name, new_password)?;
    set_password_type(app_name, "custom")
}

/// Replaces the password of an existing application with a newly generated one and returns it.
///
/// # Errors
///
/// [`AppError::NotFound`] if the application has no password yet.
#[allow(dead_code)]
pub fn update_password_regenerate(app_name: &str, length: Option<usize>) -> AppResult<String> {
    let length = resolve_length(length)?;
    get_from_keyring(app_name)?;

    let new_password = random_alphanumeric(length);

    save_to_keyring(app_name, &new_password)?;
    set_password_type(app_name, "auto")?;
    Ok(new_password)
}

/// Generates a random password for the specified application and saves it to the keyring.
///
/// The password is alphanumeric. Without an explicit `length` it uses the length configured in
/// the settings (30 characters unless changed).
///
/// # Errors
///
/// [`AppError::AlreadyExists`] if the application already has a password.
pub fn generate_save_safety_password(app_name: &str, length: Option<usize>) -> AppResult<()> {
    let length = resolve_length(length)?;
    ensure_absent(app_name)?;

    let rand_password = random_alphanumeric(length);

    save_to_keyring(app_name, &rand_password)?;
    set_password_type(app_name, "auto")
}

/// Deletes the password for the specified application from the keyring.
#[allow(dead_code)]
pub fn delete_password(app_name: &str) -> AppResult<()> {
    delete_from_keyring(app_name)
}

/// Exports all stored passwords to a specified file.
///
/// The passwords are retrieved from the keyring and written to the file in the format
/// `app_name,password`.
pub fn export_passwords(file_path: &str) -> AppResult<()> {
    use crate::app::{APP_INDEX, APP_SERVICE};

    // Get the index of all applications from keyring
    let entry = crate::app::store::entry(APP_SERVICE, APP_INDEX).map_err(AppError::Store)?;
    let app_names_str = match entry.get_password() {
        Ok(data) => data,
        Err(KeyringError::NoEntry) => return Ok(()),
        Err(e) => return Err(AppError::Store(e)),
    };

    let app_names: Vec<&str> = app_names_str.split(',').filter(|s| !s.is_empty()).collect();
    let mut content = String::new();

    for app_name in app_names {
        // Skip metadata entries (password_length, _type suffixes, and internal index)
        if app_name == crate::app::PASSWORD_LENGTH_KEY
            || app_name.ends_with(crate::app::PASSWORD_TYPE_SUFFIX)
            || app_name == crate::app::APP_INDEX
        {
            continue;
        }
        if let Ok(password) = get_from_keyring(app_name) {
            content.push_str(&format!("{},{}\n", app_name, password));
        }
    }

    if content.is_empty() {
        return Ok(());
    }
    std::fs::write(file_path, content).map_err(|e| AppError::file(file_path, e))
}

/// Imports passwords from a specified file and saves them to the keyring.
///
/// The file should contain lines in the format `app_name,password`.
pub fn import_passwords(file_path: &str) -> AppResult<()> {
    let content = std::fs::read_to_string(file_path).map_err(|e| AppError::file(file_path, e))?;

    for line in content.lines() {
        let key_value: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
        if key_value.len() == 2 {
            let app_name = key_value[0];
            let password = key_value[1];
            save_to_keyring(app_name, password)?;
            set_password_type(app_name, "custom")?; // Mark imported passwords as custom
        }
    }
    Ok(())
}

/// Generates a memorizable password for the specified application and saves it to the keyring.
///
/// The password is composed of two random words from a predefined list and a random number
/// between 10 and 99.
///
/// # Errors
///
/// [`AppError::AlreadyExists`] if the application already has a password.
pub fn generate_memorizable_password(app_name: &str) -> AppResult<()> {
    ensure_absent(app_name)?;

    let words = vec!["Tiger", "Orange", "Mountain", "River", "Cloud", "Sky", "Sun", "Moon"];
    let mut rng = thread_rng();

    let password = format!(
        "{}-{}-{}",
        words.choose(&mut rng).unwrap(),
        thread_rng().gen_range(10..99),
        words.choose(&mut rng).unwrap()
    );

    save_to_keyring(app_name, &password)?;
    set_password_type(app_name, "auto")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every test starts from an empty in-memory store; the real keyring is never involved.
    fn fresh_store() {
        crate::app::teststore::memory::fresh();
    }

    fn cleanup_test_password(app_name: &str) {
        let _ = delete_password(app_name);
    }

    #[test]
    fn test_get_password_for_specify_app() {
        fresh_store();
        let app_name = "test_get_pw_app";
        cleanup_test_password(app_name);
        
        save_to_keyring(app_name, "test_password").unwrap();
        
        let result = get_password_for_specify_app(app_name);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), "test_password");
        
        cleanup_test_password(app_name);
    }

    #[test]
    fn test_get_password_not_found() {
        let result = get_password_for_specify_app("non_existent_app_xyz_456");
        assert!(result.is_err());
    }

    #[test]
    fn test_update_password() {
        fresh_store();
        let app_name = "test_update_pw_app";
        cleanup_test_password(app_name);
        
        save_to_keyring(app_name, "old_password").unwrap();
        
        let result = update_password(app_name, "new_password");
        assert!(result.is_ok());
        
        let retrieved = get_from_keyring(app_name).unwrap();
        assert_eq!(retrieved, "new_password");
        
        cleanup_test_password(app_name);
    }

    #[test]
    fn test_update_password_not_found() {
        let result = update_password("non_existent_update_app", "password");
        assert!(result.is_err());
    }

    #[test]
    fn test_generate_save_safety_password_default_length() {
        fresh_store();
        let app_name = "test_gen_pw_default";
        cleanup_test_password(app_name);
        
        let result = generate_save_safety_password(app_name, None);
        assert!(result.is_ok());
        
        let password = get_from_keyring(app_name).unwrap();
        assert_eq!(password.len(), 30); // Default length
        
        cleanup_test_password(app_name);
    }

    #[test]
    fn test_generate_save_safety_password_custom_length() {
        fresh_store();
        let app_name = "test_gen_pw_custom";
        cleanup_test_password(app_name);
        
        let result = generate_save_safety_password(app_name, Some(15));
        assert!(result.is_ok());
        
        let password = get_from_keyring(app_name).unwrap();
        assert_eq!(password.len(), 15);
        
        cleanup_test_password(app_name);
    }

    #[test]
    fn test_generate_save_safety_password_already_exists() {
        fresh_store();
        let app_name = "test_gen_pw_exists";
        cleanup_test_password(app_name);
        
        // First save should succeed
        generate_save_safety_password(app_name, None).unwrap();
        
        // Second save should fail (already exists)
        let result = generate_save_safety_password(app_name, None);
        assert!(result.is_err());
        
        cleanup_test_password(app_name);
    }

    #[test]
    fn test_delete_password() {
        fresh_store();
        let app_name = "test_delete_pw_app";
        cleanup_test_password(app_name);
        
        save_to_keyring(app_name, "password").unwrap();
        
        let result = delete_password(app_name);
        assert!(result.is_ok());
        
        let retrieved = get_from_keyring(app_name);
        assert!(retrieved.is_err());
    }

    #[test]
    fn test_delete_password_not_found() {
        let result = delete_password("non_existent_delete_app");
        assert!(result.is_err());
    }

    #[test]
    fn test_update_password_regenerate() {
        fresh_store();
        let app_name = "test_regen_pw_app";
        cleanup_test_password(app_name);
        
        save_to_keyring(app_name, "old_password").unwrap();
        
        let result = update_password_regenerate(app_name, Some(20));
        assert!(result.is_ok());
        
        let new_password = result.unwrap();
        assert_eq!(new_password.len(), 20);
        assert_ne!(new_password, "old_password");
        
        cleanup_test_password(app_name);
    }

    #[test]
    fn test_update_password_regenerate_not_found() {
        let result = update_password_regenerate("non_existent_regen_app", None);
        assert!(result.is_err());
    }

    #[test]
    fn test_generate_memorizable_password() {
        fresh_store();
        let app_name = "test_memo_pw_app";
        cleanup_test_password(app_name);
        
        let result = generate_memorizable_password(app_name);
        assert!(result.is_ok());
        
        let password = get_from_keyring(app_name).unwrap();
        
        // Should have 3 words separated by dashes
        let parts: Vec<&str> = password.split('-').collect();
        assert_eq!(parts.len(), 3);
        
        // Each part should not be empty
        for part in parts {
            assert!(!part.is_empty());
        }
        
        cleanup_test_password(app_name);
    }

    #[test]
    fn test_generate_memorizable_password_already_exists() {
        fresh_store();
        let app_name = "test_memo_pw_exists";
        cleanup_test_password(app_name);
        
        generate_memorizable_password(app_name).unwrap();
        
        let result = generate_memorizable_password(app_name);
        assert!(result.is_err());
        
        cleanup_test_password(app_name);
    }

    // Note: update_app_name function doesn't exist in this module
    // If needed in the future, implement it in password.rs

    #[test]
    fn test_generated_password_is_alphanumeric() {
        fresh_store();
        let app_name = "test_alphanum_pw";
        cleanup_test_password(app_name);
        
        generate_save_safety_password(app_name, Some(50)).unwrap();
        
        let password = get_from_keyring(app_name).unwrap();
        assert!(password.chars().all(|c| c.is_alphanumeric()));
        
        cleanup_test_password(app_name);
    }

    #[test]
    fn creating_over_an_existing_entry_reports_that_it_already_exists() {
        fresh_store();
        generate_save_safety_password("gmail", None).unwrap();

        let error = generate_save_safety_password("gmail", None).unwrap_err();

        assert!(matches!(error, AppError::AlreadyExists(ref name) if name == "gmail"), "got {error:?}");
    }

    #[test]
    fn operating_on_a_missing_entry_reports_that_it_was_not_found() {
        fresh_store();

        assert!(matches!(get_password_for_specify_app("nope"), Err(AppError::NotFound(_))));
        assert!(matches!(update_password("nope", "x"), Err(AppError::NotFound(_))));
        assert!(matches!(update_password_regenerate("nope", None), Err(AppError::NotFound(_))));
        assert!(matches!(delete_password("nope"), Err(AppError::NotFound(_))));
    }

    #[test]
    fn a_generated_password_cannot_be_shorter_or_longer_than_the_limits() {
        fresh_store();

        for length in [0, 1, 7, 129] {
            let result = generate_save_safety_password("gmail", Some(length));
            assert!(matches!(result, Err(AppError::InvalidInput(_))), "length {length}: {result:?}");
        }
        assert!(matches!(get_from_keyring("gmail"), Err(AppError::NotFound(_))), "nothing may be stored");
    }

    #[test]
    fn regenerating_with_an_invalid_length_keeps_the_current_password() {
        fresh_store();
        save_to_keyring("gmail", "current-password").unwrap();

        let result = update_password_regenerate("gmail", Some(1));

        assert!(matches!(result, Err(AppError::InvalidInput(_))), "got {result:?}");
        assert_eq!(get_from_keyring("gmail").unwrap(), "current-password");
    }

    #[test]
    fn an_empty_password_is_never_stored() {
        fresh_store();
        save_to_keyring("gmail", "current-password").unwrap();

        assert!(matches!(save_to_keyring("new", ""), Err(AppError::InvalidInput(_))));
        assert!(matches!(update_password("gmail", ""), Err(AppError::InvalidInput(_))));
        assert_eq!(get_from_keyring("gmail").unwrap(), "current-password");
    }

    #[test]
    fn test_export_import_passwords_roundtrip() {
        fresh_store();
        let file = crate::app::teststore::TempPath::new("roundtrip.csv");
        save_to_keyring("gmail", "export_test_pwd").unwrap();

        export_passwords(file.as_str()).unwrap();
        delete_password("gmail").unwrap();
        assert!(get_from_keyring("gmail").is_err(), "password should be deleted before import");
        import_passwords(file.as_str()).unwrap();

        assert_eq!(get_from_keyring("gmail").unwrap(), "export_test_pwd");
    }
}
