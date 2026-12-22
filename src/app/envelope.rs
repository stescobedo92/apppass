//! The encrypted form of an exported file, and of the file that computers share to synchronise.
//!
//! The file is text, so that it survives being mailed or pasted:
//!
//! ```text
//! apppass encrypted export 1
//! kdf: argon2id m=65536 t=3 p=1
//! salt: <16 bytes in base64>
//!
//! <base64, in lines of 76 characters>
//! ```
//!
//! The key is 32 bytes of Argon2id (version 1.3) over the passphrase and the salt, with the
//! memory in kibibytes (`m`), the passes (`t`) and the lanes (`p`) of the second line. The
//! body is, in this order, a 24-byte nonce, the content encrypted with XChaCha20-Poly1305
//! under that key and nonce, and its 16-byte tag. The associated data is the header: its
//! three lines exactly as shown, each ended by a line feed. So the parameters cannot be
//! changed without the file failing to decrypt, and nothing here is specific to apppass:
//! any implementation of those two algorithms can open the file with its passphrase.
//!
//! The content is the same CSV that an export without encryption writes. The file of `apppass
//! sync` has the same form, starts with `apppass shared vault 1` and holds JSON. As the first
//! line is part of what is authenticated, neither of the two can be passed off as the other.

use crate::app::base64;
use crate::app::error::{AppError, AppResult};
use crate::app::seal::{self, Cost, SALT_BYTES};
use zeroize::Zeroizing;

/// What an encrypted file holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Contents {
    /// An export.
    Export,
    /// What several computers share (see `app::sync`).
    Shared,
}

impl Contents {
    /// What every version of its format starts with.
    fn family(self) -> &'static str {
        match self {
            Contents::Export => "apppass encrypted export ",
            Contents::Shared => "apppass shared vault ",
        }
    }

    /// The first line of the format written by this build.
    fn first_line(self) -> String {
        format!("{}1", self.family())
    }
}

/// Characters per line of the body.
const LINE_WIDTH: usize = 76;

/// Whether `content` is an encrypted file of that kind, of this or of a later format.
pub fn is_a(kind: Contents, content: &[u8]) -> bool {
    content.starts_with(kind.family().as_bytes())
}

/// The header for a key of this cost and salt: the first three lines of the file.
fn header(kind: Contents, cost: Cost, salt: &[u8]) -> String {
    format!(
        "{}\nkdf: argon2id m={} t={} p={}\nsalt: {}\n",
        kind.first_line(),
        cost.memory_kib,
        cost.passes,
        cost.lanes,
        base64::encode(salt)
    )
}

/// `content` encrypted with `passphrase`, as the text of the file.
///
/// # Errors
///
/// [`AppError::InvalidInput`] if the passphrase is too short to protect anything.
pub fn seal(kind: Contents, content: &[u8], passphrase: &str) -> AppResult<String> {
    seal::check_new_password("passphrase", passphrase)?;
    let (cost, salt) = (Cost::for_new_keys(), seal::random_bytes::<SALT_BYTES>());
    let header = header(kind, cost, &salt);
    let key = seal::derive_key(passphrase, &salt, cost)?;
    let body = base64::encode(&seal::seal(&key, header.as_bytes(), content)?);

    let mut text = header;
    text.push('\n');
    for line in body.as_bytes().chunks(LINE_WIDTH) {
        // Base64 is ASCII, so any split of it is text.
        text.push_str(std::str::from_utf8(line).unwrap_or_default());
        text.push('\n');
    }
    Ok(text)
}

/// The content that [`seal`] encrypted. It is wiped when dropped.
///
/// # Errors
///
/// [`AppError::InvalidInput`] if `file` is not an encrypted export this build understands,
/// if the passphrase is not the one it was encrypted with, or if it was changed since.
pub fn open(kind: Contents, file: &[u8], passphrase: &str) -> AppResult<Zeroizing<Vec<u8>>> {
    let damaged = |what: &str| AppError::InvalidInput(format!("the encrypted file is damaged: {what}"));
    let text = std::str::from_utf8(file).map_err(|_| damaged("it is not text"))?.replace("\r\n", "\n");
    let (head, body) = text.split_once("\n\n").ok_or_else(|| damaged("it has no body"))?;
    let mut lines = head.lines();

    match lines.next() {
        Some(line) if line == kind.first_line() => {}
        Some(other) if other.starts_with(kind.family()) => {
            return Err(AppError::InvalidInput(format!(
                "the file was written by a newer apppass (format {}, this build understands 1): update apppass \
                 to use it",
                crate::app::display::printable(other.trim_start_matches(kind.family()))
            )))
        }
        _ => return Err(damaged("it does not start as one")),
    }
    let cost = lines.next().and_then(cost_of).ok_or_else(|| damaged("the key derivation line is not valid"))?;
    let salt = lines
        .next()
        .and_then(|line| line.strip_prefix("salt: "))
        .and_then(|salt| base64::decode(salt).ok())
        .filter(|salt| (8..=64).contains(&salt.len()))
        .ok_or_else(|| damaged("the salt line is not valid"))?;
    if lines.next().is_some() {
        return Err(damaged("the header has lines this build does not know"));
    }
    let sealed = base64::decode(body).map_err(|_| damaged("the body is not base64"))?;

    // The header is rebuilt from what was read, so line endings changed on the way do not
    // matter, and anything else that changed makes the decryption fail.
    let key = seal::derive_key(passphrase, &salt, cost)?;
    seal::open(&key, header(kind, cost, &salt).as_bytes(), &sealed).ok_or_else(|| {
        AppError::InvalidInput(
            "the passphrase is not the one the file was encrypted with, or the file was changed".to_string(),
        )
    })
}

/// The cost written as `kdf: argon2id m=65536 t=3 p=1`.
fn cost_of(line: &str) -> Option<Cost> {
    let mut parameters = line.strip_prefix("kdf: argon2id ")?.split(' ');
    let mut number = |name: &str| parameters.next()?.strip_prefix(name)?.parse::<u32>().ok();
    let cost = Cost { memory_kib: number("m=")?, passes: number("t=")?, lanes: number("p=")? };
    parameters.next().is_none().then_some(cost)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSPHRASE: &str = "correct horse battery";
    const CONTENT: &[u8] = "application,password\r\ngmail,s3cret-ñ-🔐\r\n".as_bytes();

    fn sealed() -> String {
        seal(Contents::Export, CONTENT, PASSPHRASE).unwrap()
    }

    fn refused(file: &str, passphrase: &str) -> String {
        match open(Contents::Export, file.as_bytes(), passphrase) {
            Err(AppError::InvalidInput(reason)) => reason,
            other => panic!("expected a refusal, got {:?}", other.map(|content| content.len())),
        }
    }

    #[test]
    fn what_is_sealed_opens_with_its_passphrase() {
        let file = sealed();

        assert!(is_a(Contents::Export, file.as_bytes()));
        assert_eq!(open(Contents::Export, file.as_bytes(), PASSPHRASE).unwrap().as_slice(), CONTENT);
    }

    #[test]
    fn the_file_is_text_in_the_documented_layout() {
        let file = sealed();
        let lines: Vec<&str> = file.lines().collect();

        assert_eq!(lines[0], "apppass encrypted export 1");
        assert!(lines[1].starts_with("kdf: argon2id m="), "{}", lines[1]);
        assert!(lines[2].starts_with("salt: "), "{}", lines[2]);
        assert_eq!(lines[3], "");
        assert!(lines[4..].iter().all(|line| line.len() <= LINE_WIDTH && !line.is_empty()));
        assert!(file.is_ascii() && file.ends_with('\n'));
    }

    #[test]
    fn nothing_of_the_content_can_be_read_in_the_file() {
        let file = sealed();

        assert!(!file.contains("gmail") && !file.contains("s3cret") && !file.contains("application"));
        assert_ne!(file, sealed(), "the same content sealed twice gives two different files");
    }

    #[test]
    fn another_passphrase_does_not_open_it() {
        assert!(refused(&sealed(), "correct horse batterY").contains("passphrase"));
    }

    #[test]
    fn a_file_whose_line_endings_changed_on_the_way_still_opens() {
        let with_crlf = sealed().replace('\n', "\r\n");

        assert_eq!(open(Contents::Export, with_crlf.as_bytes(), PASSPHRASE).unwrap().as_slice(), CONTENT);
    }

    #[test]
    fn any_change_to_the_header_or_the_body_is_noticed() {
        let file = sealed();
        let weaker = file.replacen("t=1", "t=2", 1);
        let other_salt = {
            let salt_line = file.lines().nth(2).unwrap();
            file.replacen(salt_line, &format!("salt: {}", base64::encode(&[7; SALT_BYTES])), 1)
        };
        let body_at = file.find("\n\n").unwrap() + 2;
        let mut flipped = file.clone().into_bytes();
        flipped[body_at] = if flipped[body_at] == b'A' { b'B' } else { b'A' };

        assert_ne!(weaker, file, "the test relies on the cost of test builds");
        for changed in [weaker, other_salt, String::from_utf8(flipped).unwrap()] {
            refused(&changed, PASSPHRASE);
        }
    }

    #[test]
    fn a_file_that_is_cut_short_or_is_something_else_is_refused() {
        let file = sealed();

        refused(&file[..file.len() / 2], PASSPHRASE);
        refused("apppass encrypted export 1\n", PASSPHRASE);
        refused("apppass encrypted export 1\nkdf: scrypt n=1\nsalt: AAAA\n\nAAAA\n", PASSPHRASE);
        refused("apppass encrypted export 1\nkdf: argon2id m=8 t=1 p=1\nsalt: AAAA\nextra: 1\n\nAAAA\n", PASSPHRASE);
        assert!(!is_a(Contents::Export, b"application,password\r\n"));
    }

    #[test]
    fn a_file_of_a_later_format_says_so() {
        let later = sealed().replacen("export 1", "export 2", 1);

        assert!(is_a(Contents::Export, later.as_bytes()));
        assert!(refused(&later, PASSPHRASE).contains("newer apppass"));
    }

    #[test]
    fn a_file_that_asks_for_an_absurd_amount_of_memory_is_refused_before_trying() {
        let greedy = sealed().replacen("m=8 ", "m=4000000000 ", 1);

        assert!(refused(&greedy, PASSPHRASE).contains("parameters"));
    }

    #[test]
    fn a_passphrase_too_short_to_protect_anything_seals_nothing() {
        assert!(matches!(seal(Contents::Export, CONTENT, "short"), Err(AppError::InvalidInput(_))));
    }

    #[test]
    fn a_file_of_one_kind_does_not_pass_for_one_of_the_other() {
        let shared = seal(Contents::Shared, CONTENT, PASSPHRASE).unwrap();
        assert!(is_a(Contents::Shared, shared.as_bytes()) && !is_a(Contents::Export, shared.as_bytes()));
        assert!(open(Contents::Export, shared.as_bytes(), PASSPHRASE).is_err());

        let dressed_up = shared.replacen("apppass shared vault 1", "apppass encrypted export 1", 1);
        assert!(open(Contents::Export, dressed_up.as_bytes(), PASSPHRASE).is_err());
    }
}
