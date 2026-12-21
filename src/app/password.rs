use crate::app::error::AppResult;
use crate::app::generator::Recipe;
use crate::app::index::Kind;
use crate::app::keyring::{create_password, delete_from_keyring, get_from_keyring, replace_password};
use crate::app::limits::{check_length, configured_length};
use crate::app::passphrase::{self, Passphrase};
use rand::distributions::Alphanumeric;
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

/// A random string of `length` characters drawn uniformly from `[A-Za-z0-9]`. It is what the
/// vault uses for keys and file names; passwords are made by a [`Recipe`].
pub fn random_alphanumeric(length: usize) -> String {
    thread_rng().sample_iter(&Alphanumeric).take(length).map(char::from).collect()
}

/// A password made with `recipe`, of the length requested or of the configured one, together
/// with its entropy in bits. It is not saved anywhere.
///
/// # Errors
///
/// [`AppError::InvalidInput`] if the length is outside the limits.
pub fn generate(length: Option<usize>, recipe: &Recipe) -> AppResult<(String, f64)> {
    let length = resolve_length(length)?;
    Ok((recipe.generate(length), recipe.entropy_bits(length)))
}

/// Generates a password with `recipe` for a new application, saves it and returns it with its
/// entropy in bits.
///
/// # Errors
///
/// [`AppError::AlreadyExists`] if the application already has a password.
pub fn create_generated(app_name: &str, length: Option<usize>, recipe: &Recipe) -> AppResult<(String, f64)> {
    let (password, bits) = generate(length, recipe)?;
    create_password(app_name, &password, Kind::Auto)?;
    Ok((password, bits))
}

/// Replaces the password of an existing application with one made with `recipe` and returns
/// it with its entropy in bits.
///
/// # Errors
///
/// [`AppError::NotFound`] if the application has no password yet.
pub fn regenerate(app_name: &str, length: Option<usize>, recipe: &Recipe) -> AppResult<(String, f64)> {
    let (password, bits) = generate(length, recipe)?;
    replace_password(app_name, &password, Kind::Auto)?;
    Ok((password, bits))
}

/// Replaces the password of an existing application with a custom one.
///
/// # Errors
///
/// [`AppError::NotFound`] if the application has no password yet.
#[allow(dead_code)]
pub fn update_password(app_name: &str, new_password: &str) -> AppResult<()> {
    replace_password(app_name, new_password, Kind::Custom)
}

/// Replaces the password of an existing application with a newly generated one and returns it.
///
/// # Errors
///
/// [`AppError::NotFound`] if the application has no password yet.
#[allow(dead_code)]
pub fn update_password_regenerate(app_name: &str, length: Option<usize>) -> AppResult<String> {
    regenerate(app_name, length, &Recipe::default()).map(|(password, _)| password)
}

/// [`create_generated`] with letters and digits, returning only the password. A shorthand for
/// the tests.
#[cfg(test)]
pub fn generate_save_safety_password(app_name: &str, length: Option<usize>) -> AppResult<String> {
    create_generated(app_name, length, &Recipe::default()).map(|(password, _)| password)
}

/// Deletes the password for the specified application from the keyring.
#[allow(dead_code)]
pub fn delete_password(app_name: &str) -> AppResult<()> {
    delete_from_keyring(app_name)
}

/// Generates a memorizable password (a diceware passphrase) for the specified application,
/// saves it and returns it together with its entropy in bits.
///
/// `words` is the number of words; `None` uses [`passphrase::DEFAULT_WORDS`].
///
/// # Errors
///
/// [`AppError::AlreadyExists`] if the application already has a password;
/// [`AppError::InvalidInput`] if `words` is outside the limits.
pub fn generate_memorizable_password(app_name: &str, words: Option<usize>) -> AppResult<(String, f64)> {
    let words = words.unwrap_or(passphrase::DEFAULT_WORDS);
    let password = Passphrase::generate(words)?.to_string();
    create_password(app_name, &password, Kind::Auto)?;
    Ok((password, passphrase::entropy_bits(words)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::error::AppError;
    use crate::app::keyring::save_to_keyring;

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
    fn a_memorizable_password_is_a_six_word_passphrase_by_default() {
        fresh_store();

        let (returned, bits) = generate_memorizable_password("blog", None).unwrap();

        let password = get_from_keyring("blog").unwrap();
        assert_eq!(returned, password);
        assert!(password.split('-').count() >= 7, "six words and a number: {password}");
        assert!(bits >= 77.0, "{bits} bits");
        assert!(!crate::app::passphrase::is_from_the_old_generator(&password));
    }

    #[test]
    fn a_memorizable_password_can_have_more_words() {
        fresh_store();

        let (_, bits) = generate_memorizable_password("blog", Some(8)).unwrap();

        assert!(bits > 100.0, "{bits} bits");
        assert!(get_from_keyring("blog").unwrap().split('-').count() >= 9);
    }

    #[test]
    fn test_generate_memorizable_password_already_exists() {
        fresh_store();
        let app_name = "test_memo_pw_exists";
        cleanup_test_password(app_name);

        generate_memorizable_password(app_name, None).unwrap();

        let result = generate_memorizable_password(app_name, None);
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
}
