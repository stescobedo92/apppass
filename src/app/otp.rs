//! Temporary passwords: random passwords that stop being available after a time-to-live.
//!
//! They are not one-time passwords in the TOTP/HOTP sense (RFC 6238 and RFC 4226): nothing is
//! derived from a shared seed. The name of this module and of the `--otp` flag is historical.
//!
//! Expiry is enforced where the password is read (see `keyring::get_from_keyring`), not by a
//! timer: a command-line process exits long before any timer could fire.

use crate::app::error::{AppError, AppResult};
use crate::app::keyring::{
    delete_from_keyring, expiry_of, get_from_keyring, now, save_to_keyring, set_expiry, set_password_type,
};
use crate::app::limits::{check_length, check_ttl};
use crate::app::password::random_alphanumeric;

/// Generates a temporary password for `app_name` that expires `ttl_seconds` from now, saves
/// it and returns it.
///
/// # Errors
///
/// [`AppError::AlreadyExists`] if `app_name` holds a permanent password;
/// [`AppError::InvalidInput`] if the time-to-live or the length is outside the limits.
pub fn generate_otp(app_name: &str, ttl_seconds: u64, length: usize) -> AppResult<String> {
    let length = check_length(length)?;
    let ttl_seconds = check_ttl(ttl_seconds)?;
    let expires_at = now().checked_add(ttl_seconds).ok_or_else(|| {
        AppError::InvalidInput("the time-to-live is too far in the future".to_string())
    })?;

    // A temporary password is deleted when it expires, so it must never take the place of a
    // permanent one. Replacing another temporary password is fine.
    match get_from_keyring(app_name) {
        Ok(_) if expiry_of(app_name).is_none() => {
            return Err(AppError::AlreadyExists(app_name.to_string()));
        }
        Ok(_) | Err(AppError::NotFound(_)) => {}
        Err(other) => return Err(other),
    }

    let otp = random_alphanumeric(length);

    save_to_keyring(app_name, &otp)?;

    // Without its expiry the entry would silently become permanent, so undo it on failure.
    let recorded = set_password_type(app_name, "auto").and_then(|()| set_expiry(app_name, expires_at));
    if let Err(error) = recorded {
        let _ = delete_from_keyring(app_name);
        return Err(error);
    }

    Ok(otp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::keyring::{is_expired, purge_expired};
    use crate::app::APP_SERVICE;

    /// Every test starts from an empty in-memory store; the real keyring is never involved.
    fn fresh_store() {
        crate::app::teststore::memory::fresh();
    }

    #[test]
    fn a_generated_temporary_password_is_saved_with_the_requested_length() {
        fresh_store();

        let otp = generate_otp("vpn", 300, 12).unwrap();

        assert_eq!(otp.len(), 12);
        assert_eq!(get_from_keyring("vpn").unwrap(), otp);
    }

    #[test]
    fn a_temporary_password_expires_ttl_seconds_from_now() {
        fresh_store();
        let before = now();

        generate_otp("vpn", 60, 10).unwrap();

        let expires_at = expiry_of("vpn").expect("a temporary password has an expiry");
        assert!((before + 60..=now() + 60).contains(&expires_at), "expires_at={expires_at}");
        assert!(!is_expired("vpn"));
    }

    #[test]
    fn a_permanent_password_never_expires() {
        fresh_store();
        save_to_keyring("gmail", "permanent").unwrap();

        assert_eq!(expiry_of("gmail"), None);
        assert!(!is_expired("gmail"));
    }

    /// Stores a temporary password for `name` whose time is already up.
    fn expired_temporary_password(name: &str) {
        generate_otp(name, 60, 10).unwrap();
        set_expiry(name, 1).unwrap();
    }

    #[test]
    fn a_ttl_outside_the_limits_is_rejected_and_nothing_is_stored() {
        fresh_store();

        for ttl in [0, crate::app::limits::MAX_TTL_SECONDS + 1, u64::MAX] {
            let result = generate_otp("vpn", ttl, 10);
            assert!(matches!(result, Err(AppError::InvalidInput(_))), "ttl {ttl}: {result:?}");
        }
        assert!(matches!(get_from_keyring("vpn"), Err(AppError::NotFound(_))));
    }

    #[test]
    fn a_temporary_password_respects_the_length_limits() {
        fresh_store();

        assert!(matches!(generate_otp("vpn", 60, 1), Err(AppError::InvalidInput(_))));
        assert!(matches!(generate_otp("vpn", 60, 100_000), Err(AppError::InvalidInput(_))));
    }

    #[test]
    fn a_temporary_password_cannot_replace_a_permanent_one() {
        fresh_store();
        save_to_keyring("gmail", "permanent-in-use").unwrap();

        let result = generate_otp("gmail", 300, 10);

        assert!(matches!(result, Err(AppError::AlreadyExists(ref name)) if name == "gmail"), "got {result:?}");
        assert_eq!(get_from_keyring("gmail").unwrap(), "permanent-in-use");
        assert_eq!(expiry_of("gmail"), None, "the permanent password must not get an expiry");
    }

    #[test]
    fn a_temporary_password_can_be_generated_again_for_the_same_name() {
        fresh_store();
        let first = generate_otp("vpn", 300, 20).unwrap();

        let second = generate_otp("vpn", 300, 20).unwrap();

        assert_ne!(first, second);
        assert_eq!(get_from_keyring("vpn").unwrap(), second);
    }

    #[test]
    fn reading_an_expired_temporary_password_fails_and_removes_it_from_the_store() {
        fresh_store();
        expired_temporary_password("vpn");

        let read = get_from_keyring("vpn");

        assert!(matches!(read, Err(AppError::NotFound(_))), "an expired secret must not be served: {read:?}");
        let raw = crate::app::store::entry(APP_SERVICE, "vpn").unwrap().get_password();
        assert!(matches!(raw, Err(keyring::Error::NoEntry)), "and it must be gone from the store");
    }

    #[test]
    fn an_expired_temporary_password_is_not_listed() {
        fresh_store();
        expired_temporary_password("vpn");
        save_to_keyring("gmail", "permanent").unwrap();

        let listed = crate::app::keyring::list_applications().unwrap();

        assert_eq!(listed, [("gmail".to_string(), Some("permanent".to_string()))]);
    }

    #[test]
    fn a_temporary_password_that_has_not_expired_can_be_read() {
        fresh_store();
        let otp = generate_otp("vpn", 300, 10).unwrap();

        assert_eq!(get_from_keyring("vpn").unwrap(), otp);
    }

    // An OTP created with a TTL of zero is expired from the first moment, which lets these
    // tests exercise the clean-up without waiting.

    #[test]
    fn deleting_a_temporary_password_also_deletes_its_expiry() {
        fresh_store();
        generate_otp("bank", 300, 10).unwrap();

        delete_from_keyring("bank").unwrap();

        assert_eq!(expiry_of("bank"), None);
    }

    #[test]
    fn a_password_created_after_deleting_a_temporary_one_survives_the_cleanup() {
        fresh_store();
        expired_temporary_password("bank");
        delete_from_keyring("bank").unwrap();
        crate::app::password::generate_save_safety_password("bank", None).unwrap();

        purge_expired();

        assert!(get_from_keyring("bank").is_ok(), "the permanent password must not be deleted");
    }

    #[test]
    fn regenerating_a_temporary_password_makes_it_permanent() {
        fresh_store();
        generate_otp("bank", 300, 10).unwrap();

        let regenerated = crate::app::password::update_password_regenerate("bank", None).unwrap();

        assert_eq!(expiry_of("bank"), None, "the regenerated password must not keep the old expiry");
        assert_eq!(get_from_keyring("bank").unwrap(), regenerated);
    }

    #[test]
    fn an_expired_temporary_password_cannot_be_regenerated() {
        fresh_store();
        expired_temporary_password("bank");

        let result = crate::app::password::update_password_regenerate("bank", None);

        assert!(matches!(result, Err(AppError::NotFound(_))), "got {result:?}");
    }

    #[test]
    fn saving_a_permanent_password_over_a_temporary_one_clears_its_expiry() {
        fresh_store();
        expired_temporary_password("bank");
        save_to_keyring("bank", "chosen-by-the-user").unwrap();

        purge_expired();

        assert_eq!(get_from_keyring("bank").unwrap(), "chosen-by-the-user");
    }

    #[test]
    fn an_expired_temporary_password_is_still_removed_by_the_cleanup() {
        fresh_store();
        expired_temporary_password("vpn");

        purge_expired();

        assert!(matches!(get_from_keyring("vpn"), Err(AppError::NotFound(_))));
        assert_eq!(expiry_of("vpn"), None);
    }

    #[test]
    fn clearing_the_expiry_removes_it() {
        fresh_store();
        set_expiry("vpn", 12345).unwrap();

        crate::app::keyring::clear_expiry("vpn");

        assert_eq!(expiry_of("vpn"), None);
    }

    #[test]
    fn a_temporary_password_is_alphanumeric_at_any_length() {
        for length in [8, 10, 20, 50, 128] {
            fresh_store();

            let otp = generate_otp("vpn", 60, length).unwrap();

            assert_eq!(otp.len(), length);
            assert!(otp.chars().all(|c| c.is_ascii_alphanumeric()));
        }
    }
}
