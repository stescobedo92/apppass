//! Opening the address of an entry in the browser.
//!
//! The address is something that was typed or that came in a file from somewhere else, and the
//! system opens much more than web pages: files, programs, settings. Only a web page is opened,
//! and it reaches the system as a single argument, without any shell.

use crate::app::error::{AppError, AppResult};

/// The web page that `address` stands for, written so that nothing in it means anything to who
/// opens it. `None` if it is not a web page.
pub fn page(address: &str) -> Option<String> {
    let address = address.trim();
    let named = |scheme: &str| scheme.chars().all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c));
    let (scheme, rest) = match address.split_once("://") {
        Some((scheme, rest)) if named(scheme) => (Some(scheme), rest),
        _ => (None, address),
    };
    if scheme.is_some_and(|scheme| !["http", "https"].contains(&scheme.to_ascii_lowercase().as_str())) {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = match (scheme, authority.rsplit_once('@')) {
        // Nothing before it can pass for the computer: a browser takes `\` for `/`.
        (Some(_), Some((user, host))) if user.chars().all(|c| c.is_ascii_alphanumeric() || "-._~%:".contains(c)) => {
            host
        }
        _ => authority,
    };
    is_a_host(host, scheme.is_some()).then(|| format!("{}://{}", scheme.unwrap_or("https"), encoded(rest)))
}

/// Whether `text` is the name or the number of a computer, with a port or without it. What came
/// without a scheme (`explicit` is false) has to look like one, and not like any other word.
fn is_a_host(text: &str, explicit: bool) -> bool {
    let (name, port) = match text.strip_prefix('[').and_then(|text| text.split_once(']')) {
        Some((number, rest)) => {
            let is_number = !number.is_empty() && number.chars().all(|c| c.is_ascii_hexdigit() || ":.".contains(c));
            return is_number && (rest.is_empty() || rest.strip_prefix(':').is_some_and(is_a_port));
        }
        None => match text.split_once(':') {
            Some((name, port)) => (name, Some(port)),
            None => (text, None),
        },
    };
    name.starts_with(char::is_alphanumeric)
        && name.chars().all(|c| c.is_alphanumeric() || "-._".contains(c))
        && port.is_none_or(is_a_port)
        && (explicit || port.is_some() || name.contains('.') || name == "localhost")
}

fn is_a_port(text: &str) -> bool {
    !text.is_empty() && text.chars().all(|c| c.is_ascii_digit())
}

/// `text` with everything that has no place in an address written as `%XX`.
fn encoded(text: &str) -> String {
    let mut encoded = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=%".contains(&byte) {
            encoded.push(byte.into());
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

/// Opens `page`, which comes from [`page`], in the browser of the user.
///
/// # Errors
///
/// [`AppError::File`] if there is nothing to open it with.
#[cfg(not(any(test, feature = "test-store")))]
pub fn open(page: &str) -> AppResult<()> {
    use std::process::{Command, Stdio};

    #[cfg(windows)]
    let (program, first) = {
        let system = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        let program = std::path::Path::new(&system).join("System32").join("rundll32.exe");
        (program, Some("url.dll,FileProtocolHandler"))
    };
    #[cfg(target_os = "macos")]
    let (program, first) = ("/usr/bin/open", None::<&str>);
    #[cfg(all(unix, not(target_os = "macos")))]
    let (program, first) = ("xdg-open", None::<&str>);

    let mut command = Command::new(program);
    command.args(first);
    command.arg(page).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    crate::app::lock::keep_from(&mut command);
    crate::app::clipboard::detach(&mut command);
    command.spawn().map(drop).map_err(|error| AppError::file("the browser", error))
}

/// The test-suite never opens a browser: the page is written to the file that it names.
#[cfg(any(test, feature = "test-store"))]
pub fn open(page: &str) -> AppResult<()> {
    let file = std::env::var_os("APPPASS_TEST_BROWSER").ok_or_else(|| {
        AppError::file(
            "the browser",
            std::io::Error::other("this test build has none: APPPASS_TEST_BROWSER is not set"),
        )
    })?;
    std::fs::write(file, page).map_err(|error| AppError::file("the browser", error))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_is_opened_as_it_was_recorded() {
        for address in [
            "https://github.com/login",
            "http://localhost:8080/a?b=c&d=%20#e",
            "HTTPS://Example.com",
            "https://[::1]:3000/",
            "https://me@bitbucket.org/team/project",
        ] {
            assert_eq!(page(address).as_deref(), Some(address));
        }
        assert_eq!(page("  https://github.com  ").as_deref(), Some("https://github.com"));
    }

    #[test]
    fn an_address_without_a_scheme_is_a_secure_page() {
        assert_eq!(page("github.com/login").as_deref(), Some("https://github.com/login"));
        assert_eq!(page("nas.local:5001/ui?next=http://a").as_deref(), Some("https://nas.local:5001/ui?next=http://a"));
    }

    #[test]
    fn what_is_not_a_web_page_is_not_opened() {
        for address in [
            "",
            "   ",
            "file:///C:/Windows/System32/calc.exe",
            "ms-settings:privacy",
            "javascript:alert(1)",
            "javascript://example.com/%0aalert(1)",
            "mailto:me@example.com",
            "C:\\Windows\\System32\\calc.exe",
            "\\\\server\\share\\run.exe",
            "//server/share",
            "-flag",
            "--help",
            "https://",
            "https:///etc/passwd",
            "https:github.com",
            "calc.exe:80x/",
            "the one in the notes",
            "notes",
            "me@example.com",
            "https://example.com\\@evil.example/",
        ] {
            assert_eq!(page(address), None, "'{address}'");
        }
    }

    #[test]
    fn nothing_in_an_address_means_anything_to_the_system() {
        let page = page("https://example.com/a b\"c`d|e<f>^g\\h\u{1b}\n%0a¡").unwrap();

        assert_eq!(page, "https://example.com/a%20b%22c%60d%7Ce%3Cf%3E%5Eg%5Ch%1B%0A%0a%C2%A1");
    }
}
