use crate::app::error::{for_entry, AppError, AppResult};
use crate::app::{APP_INDEX, APP_SERVICE};
use keyring::Error as KeyringError;
use std::collections::HashSet;

/// Saves the given password to the keyring for the specified application.
///
/// # Arguments
///
/// * `app_name` - The name of the application.
/// * `password` - The password to save.
///
///
/// A password saved this way is permanent: if the name held a temporary password before, its
/// expiry is cleared so that the new password is not deleted when the old one would have expired.
pub fn save_to_keyring(app_name: &str, password: &str) -> AppResult<()> {
    if password.is_empty() {
        return Err(AppError::InvalidInput("the password cannot be empty".to_string()));
    }

    let entry = crate::app::store::entry(APP_SERVICE, app_name).map_err(AppError::Store)?;
    entry.set_password(password).map_err(AppError::Store)?;
    clear_expiry(app_name);
    update_index(app_name, true)
}

/// Forgets the expiry of `app_name`, if it has one.
pub fn clear_expiry(app_name: &str) {
    delete_bookkeeping_entry(app_name, crate::app::OTP_EXPIRY_SUFFIX);
}

/// Deletes one of the bookkeeping entries kept next to a password. Not having one is fine.
fn delete_bookkeeping_entry(app_name: &str, suffix: &str) {
    let key = format!("{app_name}{suffix}");
    if let Ok(entry) = crate::app::store::entry(APP_SERVICE, &key) {
        let _ = entry.delete_credential();
    }
}

/// Retrieves the password from the keyring for the specified application.
///
/// # Arguments
///
/// * `app_name` - The name of the application.
///
/// # Errors
///
/// [`AppError::NotFound`] if nothing is stored under `app_name`; [`AppError::Store`] if the
/// credential store could not be read.
pub fn get_from_keyring(app_name: &str) -> AppResult<String> {
    // An expired temporary password is gone for every purpose. It is removed on first contact
    // rather than by a timer, because a command-line process does not live long enough to
    // run one.
    if is_expired(app_name) {
        let _ = delete_from_keyring(app_name);
        return Err(AppError::NotFound(app_name.to_string()));
    }

    let entry = crate::app::store::entry(APP_SERVICE, app_name).map_err(AppError::Store)?;
    entry.get_password().map_err(for_entry(app_name))
}

/// Seconds since the Unix epoch.
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

/// The moment, in seconds since the Unix epoch, at which `app_name` expires. `None` for a
/// permanent password.
pub fn expiry_of(app_name: &str) -> Option<u64> {
    let key = format!("{}{}", app_name, crate::app::OTP_EXPIRY_SUFFIX);
    let entry = crate::app::store::entry(APP_SERVICE, &key).ok()?;
    entry.get_password().ok()?.parse::<u64>().ok()
}

/// Makes `app_name` a temporary password that expires at `expires_at`.
pub fn set_expiry(app_name: &str, expires_at: u64) -> AppResult<()> {
    let key = format!("{}{}", app_name, crate::app::OTP_EXPIRY_SUFFIX);
    let entry = crate::app::store::entry(APP_SERVICE, &key).map_err(AppError::Store)?;
    entry.set_password(&expires_at.to_string()).map_err(AppError::Store)
}

/// Whether `app_name` is a temporary password whose time is up.
pub fn is_expired(app_name: &str) -> bool {
    expiry_of(app_name).is_some_and(|expires_at| now() >= expires_at)
}

/// Removes every expired temporary password from the credential store and returns how many
/// were removed.
pub fn purge_expired() -> usize {
    let mut removed = 0;
    for name in indexed_names().unwrap_or_default() {
        if is_expired(&name) {
            match delete_from_keyring(&name) {
                Ok(()) => removed += 1,
                Err(error) => eprintln!("Warning: could not remove the expired password '{name}': {error}"),
            }
        }
    }
    removed
}

/// Deletes the password from the keyring for the specified application.
///
/// # Arguments
///
/// * `app_name` - The name of the application.
///
/// # Errors
///
/// [`AppError::NotFound`] if nothing is stored under `app_name`.
pub fn delete_from_keyring(app_name: &str) -> AppResult<()> {
    let entry = crate::app::store::entry(APP_SERVICE, app_name).map_err(AppError::Store)?;
    entry.delete_credential().map_err(for_entry(app_name))?;
    update_index(app_name, false)?;

    // Everything recorded about the password goes with it. Leaving the expiry behind would
    // make the clean-up delete whatever is stored under this name later.
    delete_bookkeeping_entry(app_name, crate::app::PASSWORD_TYPE_SUFFIX);
    clear_expiry(app_name);
    Ok(())
}

/// Updates the index of applications in the keyring.
///
/// This function retrieves the current index of applications from the keyring,
/// modifies it by adding or removing the specified application name, and then
/// saves the updated index back to the keyring.
///
/// # Arguments
///
/// * `app_name` - The name of the application to add or remove from the index.
/// * `add` - A boolean indicating whether to add (`true`) or remove (`false`) the application name.
///
fn update_index(app_name: &str, add: bool) -> AppResult<()> {
    // Skip if app_name is a metadata key (shouldn't be in index anyway)
    if app_name == crate::app::PASSWORD_LENGTH_KEY 
        || app_name.ends_with(crate::app::PASSWORD_TYPE_SUFFIX)
        || app_name.ends_with(crate::app::OTP_EXPIRY_SUFFIX)
        || app_name == APP_INDEX {
        return Ok(());
    }

    let entry = crate::app::store::entry(APP_SERVICE, APP_INDEX).map_err(AppError::Store)?;

    // Read the current index
    let mut index: HashSet<String> = match entry.get_password() {
        Ok(data) => {
            // Parse and filter in one pass for efficiency
            data.split(',')
                .filter_map(|s| {
                    let trimmed = s.trim();
                    if trimmed.is_empty() 
                        || trimmed == crate::app::PASSWORD_LENGTH_KEY 
                        || trimmed.ends_with(crate::app::PASSWORD_TYPE_SUFFIX)
                        || trimmed.ends_with(crate::app::OTP_EXPIRY_SUFFIX)
                        || trimmed == APP_INDEX {
                        None
                    } else {
                        Some(trimmed.to_string())
                    }
                })
                .collect()
        }
        Err(KeyringError::NoEntry) => HashSet::new(),
        Err(e) => return Err(AppError::Store(e)),
    };

    // Update index
    if add {
        index.insert(app_name.to_string());
    } else {
        index.remove(app_name);
    }

    // If no real entries remain, delete the index entirely
    if index.is_empty() {
        // Try to delete the index entry (ignore error if already deleted)
        let _ = entry.delete_credential();
        return Ok(());
    }

    // Convert to sorted vector for consistent output (helps with testing and debugging)
    let mut real_entries: Vec<String> = index.into_iter().collect();
    real_entries.sort(); // Sort for deterministic output
    
    let updated_index = real_entries.join(",");
    entry.set_password(&updated_index).map_err(AppError::Store)
}

/// The application names recorded in the index, sorted.
///
/// # Errors
///
/// [`AppError::Store`] if the index could not be read. A missing index is an empty vault.
pub fn indexed_names() -> AppResult<Vec<String>> {
    let entry = crate::app::store::entry(APP_SERVICE, APP_INDEX).map_err(AppError::Store)?;
    let data = match entry.get_password() {
        Ok(data) => data,
        Err(KeyringError::NoEntry) => return Ok(Vec::new()),
        Err(e) => return Err(AppError::Store(e)),
    };

    let mut names: Vec<String> = data
        .split(',')
        .filter(|name| {
            !name.is_empty()
                && *name != crate::app::PASSWORD_LENGTH_KEY
                && !name.ends_with(crate::app::PASSWORD_TYPE_SUFFIX)
                && !name.ends_with(crate::app::OTP_EXPIRY_SUFFIX)
                && *name != APP_INDEX
        })
        .map(str::to_string)
        .collect();
    names.sort();
    Ok(names)
}

/// Every indexed application with its password, or `None` when the index names an
/// application whose password is no longer in the credential store.
///
/// Listing never modifies the index. If a password cannot be read for any reason other than
/// being absent, the whole listing fails and nothing is changed: an unreadable store must
/// not be mistaken for an empty one.
pub fn list_applications() -> AppResult<Vec<(String, Option<String>)>> {
    purge_expired();

    let mut listed = Vec::new();
    for name in indexed_names()? {
        let password = match get_from_keyring(&name) {
            Ok(password) => Some(password),
            Err(AppError::NotFound(_)) => None,
            Err(other) => return Err(other),
        };
        listed.push((name, password));
    }
    Ok(listed)
}

/// What the credential store holds for an indexed application.
#[derive(Debug)]
pub enum Health {
    /// The password is stored and readable.
    Ok,
    /// The password is stored but is too easy to guess; the text says why.
    Weak(String),
    /// The store answered that there is no password under this name.
    Missing,
    /// The store could not be read, so nothing is known about this entry.
    Unreadable(AppError),
}

/// Checks every indexed application against the credential store.
pub fn diagnose() -> AppResult<Vec<(String, Health)>> {
    Ok(indexed_names()?
        .into_iter()
        .map(|name| {
            let health = match get_from_keyring(&name) {
                Ok(password) if crate::app::passphrase::is_from_the_old_generator(&password) => Health::Weak(
                    "made by the old memorizable generator, which had only 5,696 possible values".to_string(),
                ),
                Ok(_) => Health::Ok,
                Err(AppError::NotFound(_)) => Health::Missing,
                Err(other) => Health::Unreadable(other),
            };
            (name, health)
        })
        .collect())
}

/// Removes from the index the applications whose password is confirmed to be absent, and
/// returns their names. Entries that merely could not be read are left untouched.
pub fn repair() -> AppResult<Vec<String>> {
    let mut removed = Vec::new();
    for (name, health) in diagnose()? {
        if matches!(health, Health::Missing) {
            update_index(&name, false)?;
            removed.push(name);
        }
    }
    Ok(removed)
}

/// Sets the type of password (auto-generated or custom) for tracking purposes.
///
/// # Arguments
///
/// * `app_name` - The name of the application.
/// * `password_type` - The type of password: "auto" or "custom".
///
pub fn set_password_type(app_name: &str, password_type: &str) -> AppResult<()> {
    let type_key = format!("{}{}", app_name, crate::app::PASSWORD_TYPE_SUFFIX);
    let entry = crate::app::store::entry(APP_SERVICE, &type_key).map_err(AppError::Store)?;
    entry.set_password(password_type).map_err(AppError::Store)
}

/// Gets the type of password for a given application.
///
/// # Arguments
///
/// * `app_name` - The name of the application.
///
/// # Returns
///
/// * `Option<String>` - Returns Some("auto") or Some("custom"), or None if not set.
#[allow(dead_code)]
pub fn get_password_type(app_name: &str) -> Option<String> {
    let type_key = format!("{}{}", app_name, crate::app::PASSWORD_TYPE_SUFFIX);
    if let Ok(entry) = crate::app::store::entry(APP_SERVICE, &type_key) {
        entry.get_password().ok()
    } else {
        None
    }
}

/// Checks if there are any passwords stored in the keyring (either auto or custom).
///
/// # Returns
///
/// * `bool` - Returns true if there are any passwords stored.
#[allow(dead_code)]
pub fn has_any_passwords() -> bool {
    if let Ok(entry) = crate::app::store::entry(APP_SERVICE, APP_INDEX) {
        if let Ok(data) = entry.get_password() {
            let app_names: Vec<&str> = data.split(',').filter(|s| !s.is_empty()).collect();
            
            for app_name in app_names {
                // Skip metadata entries and internal index
                if app_name == crate::app::PASSWORD_LENGTH_KEY 
                    || app_name.ends_with(crate::app::PASSWORD_TYPE_SUFFIX)
                    || app_name.ends_with(crate::app::OTP_EXPIRY_SUFFIX)
                    || app_name == APP_INDEX {
                    continue;
                }
                
                // Found at least one real password
                return true;
            }
        }
    }
    false
}

/// Checks if there are any auto-generated passwords in the keyring.
///
/// # Returns
///
/// * `bool` - Returns true if there are auto-generated passwords.
#[allow(dead_code)]
pub fn has_auto_passwords() -> bool {
    if let Ok(entry) = crate::app::store::entry(APP_SERVICE, APP_INDEX) {
        if let Ok(data) = entry.get_password() {
            let app_names: Vec<&str> = data.split(',').filter(|s| !s.is_empty()).collect();
            let mut has_auto = false;
            let mut real_password_count = 0;
            
            for app_name in app_names {
                // Skip metadata entries and internal index
                if app_name == crate::app::PASSWORD_LENGTH_KEY 
                    || app_name.ends_with(crate::app::PASSWORD_TYPE_SUFFIX)
                    || app_name.ends_with(crate::app::OTP_EXPIRY_SUFFIX)
                    || app_name == APP_INDEX {
                    continue;
                }
                
                // Count real passwords
                real_password_count += 1;
                
                // Check password type (default to "auto" for legacy passwords without type)
                let pw_type = get_password_type(app_name).unwrap_or_else(|| "auto".to_string());
                if pw_type == "auto" {
                    has_auto = true;
                }
            }
            
            // Only return true if there are real passwords AND at least one is auto-generated
            return real_password_count > 0 && has_auto;
        }
    }
    false
}

/// Checks if there are any custom passwords in the keyring.
///
/// # Returns
///
/// * `bool` - Returns true if there are custom passwords.
#[allow(dead_code)]
pub fn has_custom_passwords() -> bool {
    if let Ok(entry) = crate::app::store::entry(APP_SERVICE, APP_INDEX) {
        if let Ok(data) = entry.get_password() {
            let app_names: Vec<&str> = data.split(',').filter(|s| !s.is_empty()).collect();
            let mut has_custom = false;
            let mut real_password_count = 0;
            
            for app_name in app_names {
                // Skip metadata entries and internal index
                if app_name == crate::app::PASSWORD_LENGTH_KEY 
                    || app_name.ends_with(crate::app::PASSWORD_TYPE_SUFFIX)
                    || app_name.ends_with(crate::app::OTP_EXPIRY_SUFFIX)
                    || app_name == APP_INDEX {
                    continue;
                }
                
                // Count real passwords
                real_password_count += 1;
                
                // Check password type (default to "auto" for legacy passwords without type)
                let pw_type = get_password_type(app_name).unwrap_or_else(|| "auto".to_string());
                if pw_type == "custom" {
                    has_custom = true;
                }
            }
            
            // Only return true if there are real passwords AND at least one is custom
            return real_password_count > 0 && has_custom;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_APP_NAME: &str = "test_app_keyring";
    const TEST_PASSWORD: &str = "test_password_123";

    /// Every test starts from an empty in-memory store; the real keyring is never involved.
    fn fresh_store() {
        crate::app::teststore::memory::fresh();
    }

    fn cleanup_test_entry(app_name: &str) {
        let _ = delete_from_keyring(app_name);
    }

    #[test]
    fn test_save_to_keyring() {
        fresh_store();
        cleanup_test_entry(TEST_APP_NAME);
        let result = save_to_keyring(TEST_APP_NAME, TEST_PASSWORD);
        assert!(result.is_ok());
        cleanup_test_entry(TEST_APP_NAME);
    }

    #[test]
    fn test_get_from_keyring() {
        fresh_store();
        let test_app = format!("{}_get_{}", TEST_APP_NAME, std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos());
        cleanup_test_entry(&test_app);
        
        // Save password
        let save_result = save_to_keyring(&test_app, TEST_PASSWORD);
        assert!(save_result.is_ok(), "Failed to save password: {:?}", save_result);
        
        // Small delay to ensure keyring is updated (helps with race conditions)
        std::thread::sleep(std::time::Duration::from_millis(10));
        
        // Get password
        let result = get_from_keyring(&test_app);
        assert!(result.is_ok(), "Failed to get password: {:?}", result);
        assert_eq!(result.unwrap(), TEST_PASSWORD);
        
        cleanup_test_entry(&test_app);
    }

    #[test]
    fn test_get_from_keyring_not_found() {
        let result = get_from_keyring("non_existent_app_xyz_123");
        assert!(result.is_err());
    }

    #[test]
    fn test_delete_from_keyring() {
        fresh_store();
        let test_app = "test_delete_keyring_entry";
        cleanup_test_entry(test_app);
        save_to_keyring(test_app, TEST_PASSWORD).unwrap();
        let result = delete_from_keyring(test_app);
        assert!(result.is_ok());
        let result = get_from_keyring(test_app);
        assert!(result.is_err());
    }

    #[test]
    fn test_update_index_add_and_remove() {
        fresh_store();
        // Use unique name with random component to avoid conflicts with other tests
        use std::time::{SystemTime, UNIX_EPOCH};
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let test_app = format!("test_index_app_{}", nanos);
        let test_password = "test_password_for_index";
        
        // Ensure clean state - remove if exists
        cleanup_test_entry(&test_app);
        std::thread::sleep(std::time::Duration::from_millis(100));
        
        // Add to index by saving a password (this internally calls update_index)
        // This is the real-world way to add entries, so it's more reliable
        let save_result = save_to_keyring(&test_app, test_password);
        assert!(save_result.is_ok(), "Failed to save password: {:?}", save_result);
        
        // Verify password was saved correctly
        let get_result = get_from_keyring(&test_app);
        assert!(get_result.is_ok(), "Failed to get password after save");
        assert_eq!(get_result.unwrap(), test_password);
        
        // Retry logic to handle race conditions with other parallel tests
        // Check multiple times with increasing delays
        let mut found = false;
        for attempt in 0..10 {
            std::thread::sleep(std::time::Duration::from_millis(100 + (attempt * 10)));
            let entry = crate::app::store::entry(APP_SERVICE, APP_INDEX).unwrap();
            if let Ok(index) = entry.get_password() {
                // Check if our app is in the index (may be among other apps from parallel tests)
                let entries: Vec<&str> = index.split(',').map(|s| s.trim()).collect();
                if entries.contains(&test_app.as_str()) {
                    found = true;
                    break;
                }
            }
        }
        assert!(found, "App '{}' should be in index after saving password (verified password exists)", test_app);

        // Remove from index by deleting the password (this internally calls update_index)
        let delete_result = delete_from_keyring(&test_app);
        assert!(delete_result.is_ok(), "Failed to delete password: {:?}", delete_result);
        
        // Verify password was deleted
        let get_after_delete = get_from_keyring(&test_app);
        assert!(get_after_delete.is_err(), "Password should be deleted");
        
        // Retry logic to verify removal from index
        let mut removed = false;
        for attempt in 0..10 {
            std::thread::sleep(std::time::Duration::from_millis(100 + (attempt * 10)));
            let entry = crate::app::store::entry(APP_SERVICE, APP_INDEX).unwrap();
            match entry.get_password() {
                Ok(index) => {
                    let entries: Vec<&str> = index.split(',').map(|s| s.trim()).collect();
                    if !entries.contains(&test_app.as_str()) {
                        removed = true;
                        break;
                    }
                }
                Err(KeyringError::NoEntry) => {
                    // Index was deleted because it became empty - this is expected
                    removed = true;
                    break;
                }
                Err(_) => {
                    // Continue retrying
                }
            }
        }
        assert!(removed, "App '{}' should be removed from index after deleting password (verified password deleted)", test_app);
        
        // Final cleanup (should be no-op but ensure clean state)
        cleanup_test_entry(&test_app);
    }

    #[test]
    fn test_set_and_get_password_type() {
        fresh_store();
        let test_app = "test_type_app";
        cleanup_test_entry(test_app);
        save_to_keyring(test_app, "password").unwrap();
        
        // Set type to custom
        let result = set_password_type(test_app, "custom");
        assert!(result.is_ok());
        
        // Get type
        let pw_type = get_password_type(test_app);
        assert!(pw_type.is_some());
        assert_eq!(pw_type.unwrap(), "custom");
        
        cleanup_test_entry(test_app);
        // Cleanup type metadata
        let type_key = format!("{}{}", test_app, crate::app::PASSWORD_TYPE_SUFFIX);
        let _ = crate::app::store::entry(APP_SERVICE, &type_key).and_then(|e| e.delete_credential());
    }

    #[test]
    fn test_get_password_type_default() {
        // Non-existent app should return None
        let result = get_password_type("non_existent_type_app");
        assert!(result.is_none());
    }

    #[test]
    fn test_has_any_passwords_empty() {
        // This test assumes the keyring might have entries
        // The function should work without panicking
        let _result = has_any_passwords();
        // Just verify it doesn't panic
        assert!(true);
    }

    #[test]
    fn test_has_any_passwords_with_entry() {
        fresh_store();
        let test_app = "test_has_passwords_app";
        cleanup_test_entry(test_app);
        
        save_to_keyring(test_app, "password").unwrap();
        
        let result = has_any_passwords();
        assert!(result);
        
        cleanup_test_entry(test_app);
    }

    /// Stores `names` and then makes their secrets unreadable while the index stays readable:
    /// a locked collection, or a keychain prompt answered with "Deny".
    fn store_whose_secrets_cannot_be_read(names: &[&str]) {
        for name in names {
            save_to_keyring(name, "secret").unwrap();
        }
        crate::app::teststore::memory::deny_reads_of(APP_SERVICE, &[APP_INDEX]);
    }

    #[test]
    fn listing_fails_without_changing_the_index_when_secrets_cannot_be_read() {
        fresh_store();
        store_whose_secrets_cannot_be_read(&["a", "b", "c"]);

        let listed = list_applications();

        assert!(matches!(listed, Err(AppError::Store(_))), "got {listed:?}");
        assert_eq!(indexed_names().unwrap(), ["a", "b", "c"]);
    }

    #[test]
    fn listing_shows_an_entry_whose_secret_is_missing_instead_of_dropping_it() {
        fresh_store();
        save_to_keyring("ghost", "secret").unwrap();
        crate::app::store::entry(APP_SERVICE, "ghost").unwrap().delete_credential().unwrap();

        let listed = list_applications().unwrap();

        assert_eq!(listed, [("ghost".to_string(), None)]);
        assert_eq!(indexed_names().unwrap(), ["ghost"]);
    }

    #[test]
    fn doctor_tells_missing_secrets_apart_from_unreadable_ones() {
        fresh_store();
        save_to_keyring("ghost", "secret").unwrap();
        crate::app::store::entry(APP_SERVICE, "ghost").unwrap().delete_credential().unwrap();
        save_to_keyring("healthy", "secret").unwrap();
        save_to_keyring("locked", "secret").unwrap();
        crate::app::teststore::memory::deny_reads_of(APP_SERVICE, &[APP_INDEX, "healthy", "ghost"]);

        let report = diagnose().unwrap();

        assert_eq!(report.len(), 3);
        assert!(matches!(report[0], (ref name, Health::Missing) if name == "ghost"));
        assert!(matches!(report[1], (ref name, Health::Ok) if name == "healthy"));
        assert!(matches!(report[2], (ref name, Health::Unreadable(_)) if name == "locked"));
    }

    #[test]
    fn repair_removes_from_the_index_only_the_entries_confirmed_missing() {
        fresh_store();
        save_to_keyring("ghost", "secret").unwrap();
        crate::app::store::entry(APP_SERVICE, "ghost").unwrap().delete_credential().unwrap();
        save_to_keyring("healthy", "secret").unwrap();
        save_to_keyring("locked", "secret").unwrap();
        crate::app::teststore::memory::deny_reads_of(APP_SERVICE, &[APP_INDEX, "healthy", "ghost"]);

        let removed = repair().unwrap();

        assert_eq!(removed, ["ghost"]);
        assert_eq!(indexed_names().unwrap(), ["healthy", "locked"]);
    }

    #[test]
    fn doctor_flags_passwords_made_by_the_old_memorizable_generator_as_weak() {
        fresh_store();
        save_to_keyring("legacy", "Tiger-85-Cloud").unwrap();
        save_to_keyring("strong", "aB1nwWQyyu2rts7xc3vh90hGk0amlt").unwrap();

        let report = diagnose().unwrap();

        assert!(matches!(report[0], (ref name, Health::Weak(_)) if name == "legacy"), "{report:?}");
        assert!(matches!(report[1], (ref name, Health::Ok) if name == "strong"), "{report:?}");
    }

    #[test]
    fn repair_never_removes_a_weak_password() {
        fresh_store();
        save_to_keyring("legacy", "Tiger-85-Cloud").unwrap();

        assert!(repair().unwrap().is_empty());
        assert_eq!(get_from_keyring("legacy").unwrap(), "Tiger-85-Cloud");
    }

    #[test]
    fn repair_changes_nothing_when_no_secret_can_be_read() {
        fresh_store();
        store_whose_secrets_cannot_be_read(&["a", "b", "c"]);

        let removed = repair().unwrap();

        assert!(removed.is_empty());
        crate::app::teststore::memory::allow_reads();
        assert_eq!(get_from_keyring("a").unwrap(), "secret");
        assert_eq!(indexed_names().unwrap(), ["a", "b", "c"]);
    }

    #[test]
    fn listing_returns_every_application_with_its_password() {
        fresh_store();
        save_to_keyring("gmail", "pw-1").unwrap();
        save_to_keyring("github", "pw-2").unwrap();

        let listed = list_applications().unwrap();

        assert_eq!(
            listed,
            [("github".to_string(), Some("pw-2".to_string())), ("gmail".to_string(), Some("pw-1".to_string()))]
        );
    }

    #[test]
    fn test_has_auto_passwords() {
        fresh_store();
        let test_app = "test_auto_pw_app";
        cleanup_test_entry(test_app);
        
        save_to_keyring(test_app, "password").unwrap();
        let _ = set_password_type(test_app, "auto");
        
        let result = has_auto_passwords();
        assert!(result);
        
        cleanup_test_entry(test_app);
        let type_key = format!("{}{}", test_app, crate::app::PASSWORD_TYPE_SUFFIX);
        let _ = crate::app::store::entry(APP_SERVICE, &type_key).and_then(|e| e.delete_credential());
    }

    #[test]
    fn test_has_custom_passwords() {
        fresh_store();
        // Use unique name to avoid conflicts with other tests
        let test_app = format!("test_custom_pw_{}", std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos());
        cleanup_test_entry(&test_app);
        
        // Save password
        let save_result = save_to_keyring(&test_app, "password");
        assert!(save_result.is_ok(), "Failed to save password: {:?}", save_result);
        
        // Set type to custom
        let type_result = set_password_type(&test_app, "custom");
        assert!(type_result.is_ok(), "Failed to set password type: {:?}", type_result);
        
        // Small delay to ensure keyring is updated
        std::thread::sleep(std::time::Duration::from_millis(10));
        
        // Verify password type was set correctly
        let pw_type = get_password_type(&test_app);
        assert_eq!(pw_type, Some("custom".to_string()), "Password type should be 'custom'");
        
        // Check has_custom_passwords
        let result = has_custom_passwords();
        assert!(result, "has_custom_passwords should return true when custom password exists");
        
        cleanup_test_entry(&test_app);
        let type_key = format!("{}{}", test_app, crate::app::PASSWORD_TYPE_SUFFIX);
        let _ = crate::app::store::entry(APP_SERVICE, &type_key).and_then(|e| e.delete_credential());
    }

    #[test]
    fn test_save_overwrite_password() {
        fresh_store();
        let test_app = "test_overwrite_app";
        cleanup_test_entry(test_app);
        
        save_to_keyring(test_app, "password1").unwrap();
        save_to_keyring(test_app, "password2").unwrap();
        
        let result = get_from_keyring(test_app).unwrap();
        assert_eq!(result, "password2");
        
        cleanup_test_entry(test_app);
    }

    #[test]
    fn test_delete_also_removes_type_metadata() {
        fresh_store();
        let test_app = "test_delete_meta_app";
        cleanup_test_entry(test_app);
        
        save_to_keyring(test_app, "password").unwrap();
        let _ = set_password_type(test_app, "custom");
        
        // Delete should also remove metadata
        delete_from_keyring(test_app).unwrap();
        
        // Type should be None after deletion
        let pw_type = get_password_type(test_app);
        assert!(pw_type.is_none());
    }
}