//! SSH keys in the vault, and what an agent does with them.
//!
//! The private key is one more secret of an entry, called [`FIELD`]. `ssh` never gets it: it
//! asks an agent (see `app::ssh_agent`) to sign, and what is here answers. What they say to each
//! other is the SSH agent protocol, of which only two questions are needed: which keys there
//! are, and to sign something with one of them.

use crate::app::display::{is_unsafe_to_print, printable};
use crate::app::error::{AppError, AppResult};
use crate::app::keyring::{now, record_for};
use crate::app::{fields, index, seal};
use signature::Signer;
use ssh_key::private::{Ed25519Keypair, KeypairData};
use ssh_key::{LineEnding, PrivateKey};
use zeroize::Zeroizing;

/// What the secret that has the private key of an entry is called.
pub const FIELD: &str = "ssh key";

/// What an agent is asked and what it answers, by their numbers in the protocol.
pub const FAILURE: u8 = 5;
const WHICH_KEYS: u8 = 11;
const THE_KEYS: u8 = 12;
const SIGN: u8 = 13;
const SIGNED: u8 = 14;

/// Makes a new key for `name` and returns the line with its public half, which is what is
/// given to a server. `comment` is what that line ends with; the name if nothing is said.
///
/// # Errors
///
/// Those of [`record_for`]; [`AppError::InvalidInput`] if the entry already has a key, or if
/// the comment does not fit in a line.
pub fn create(name: &str, comment: Option<&str>) -> AppResult<String> {
    let comment = comment.unwrap_or(name);
    if comment.contains(is_unsafe_to_print) {
        return Err(AppError::InvalidInput(
            "the comment of a key cannot have control or text-direction characters".to_string(),
        ));
    }
    has_none_yet(name)?;
    let seed = Zeroizing::new(seal::random_bytes());
    keep(name, &Ed25519Keypair::from_seed(&seed), comment)
}

/// Keeps for `name` the private key that `text` has, as `ssh-keygen` writes it, and returns the
/// line with its public half. If the key is encrypted, `passphrase` says with what; it is kept
/// without it, since the vault is what protects it from then on.
///
/// # Errors
///
/// Those of [`record_for`]; [`AppError::InvalidInput`] if the entry already has a key, if the
/// text is not a key of the only kind that is kept, or if the passphrase is not the right one.
pub fn add(name: &str, text: &str, passphrase: impl FnOnce() -> AppResult<Zeroizing<String>>) -> AppResult<String> {
    has_none_yet(name)?;
    // The text may be anything, a key among it: it is not repeated.
    let key = read(text).ok_or_else(|| {
        AppError::InvalidInput(
            "that is not a private Ed25519 key in the format of OpenSSH, the only kind that is kept: \
             `ssh-keygen -t ed25519` makes one, and so does `apppass ssh-key new NAME`"
                .to_string(),
        )
    })?;
    let key = match key.is_encrypted() {
        true => key
            .decrypt(passphrase()?.as_bytes())
            .map_err(|_| AppError::InvalidInput("the passphrase is not the one of the key".to_string()))?,
        false => key,
    };
    let pair = pair_of(&key).ok_or_else(|| AppError::InvalidInput("the key is damaged".to_string()))?;
    keep(name, &pair, comment_for(&key, name))
}

/// What the public line of `key` ends with: its comment, if it is one that can be written there,
/// where a line break would make two lines of it. Whoever made the key chose it.
fn comment_for<'a>(key: &'a PrivateKey, name: &'a str) -> &'a str {
    let usable = |text: &&str| !text.is_empty() && !text.contains(is_unsafe_to_print);
    key.comment().as_str().ok().filter(usable).or(Some(name).filter(usable)).unwrap_or("apppass")
}

/// The line with the public half of the key of `name`.
///
/// # Errors
///
/// Those of [`record_for`]; [`AppError::InvalidInput`] if it has no key.
pub fn public(name: &str) -> AppResult<String> {
    public_line(&key_of(name)?)
}

/// Whether `name` has a key.
///
/// # Errors
///
/// Those of [`record_for`].
pub fn has_one(name: &str) -> AppResult<bool> {
    Ok(record_for(name)?.fields.iter().any(|field| field.name == FIELD))
}

/// A key has no history: one in the place of another would lose it, and with it the way in to
/// wherever its public half is.
fn has_none_yet(name: &str) -> AppResult<()> {
    if !has_one(name)? {
        return Ok(());
    }
    Err(AppError::InvalidInput(format!(
        "'{}' already has an SSH key. If it is of no more use, `apppass edit NAME --remove-secret \"{FIELD}\"` \
         removes it for good",
        printable(name)
    )))
}

/// The key that is in `text`, if it is of the kind that is kept.
fn read(text: &str) -> Option<PrivateKey> {
    let key = PrivateKey::from_openssh(text.trim()).ok()?;
    key.public_key().key_data().ed25519().is_some().then_some(key)
}

/// The two halves of `key`. The public one is worked out again: signing with one that is not
/// its own would give the private one away.
fn pair_of(key: &PrivateKey) -> Option<Ed25519Keypair> {
    let pair = Ed25519Keypair::from_seed(&Zeroizing::new(key.key_data().ed25519()?.private.to_bytes()));
    (key.public_key().key_data().ed25519() == Some(&pair.public)).then_some(pair)
}

fn keep(name: &str, pair: &Ed25519Keypair, comment: &str) -> AppResult<String> {
    let key = PrivateKey::new(KeypairData::Ed25519(pair.clone()), comment).map_err(unexpected)?;
    let text = key.to_openssh(LineEnding::LF).map_err(unexpected)?;
    let line = public_line(&key)?;
    fields::set(name, FIELD, &text)?;
    Ok(line)
}

fn public_line(key: &PrivateKey) -> AppResult<String> {
    key.public_key().to_openssh().map_err(unexpected)
}

fn unexpected(error: ssh_key::Error) -> AppError {
    AppError::Inconsistent(format!("the SSH key could not be written: {error}"))
}

/// The key of `name`, ready to sign with.
fn key_of(name: &str) -> AppResult<PrivateKey> {
    if !has_one(name)? {
        return Err(AppError::InvalidInput(format!(
            "'{}' has no SSH key: `apppass ssh-key new NAME` makes one, and `apppass ssh-key add NAME --file FILE` \
             keeps one that there was",
            printable(name)
        )));
    }
    let text = Zeroizing::new(fields::get(name, FIELD)?);
    // It may not be one that was written here: it is a secret as any other, and comes also in the
    // files that are imported.
    let mut key = read(&text).filter(|key| !key.is_encrypted() && pair_of(key).is_some()).ok_or_else(|| {
        AppError::InvalidInput(format!("the secret '{FIELD}' of '{}' is not a key that can be used", printable(name)))
    })?;
    let comment = comment_for(&key, name).to_string();
    key.set_comment(comment);
    Ok(key)
}

/// A key that an agent has.
struct Held {
    name: String,
    /// Its public half, as it is written in the messages.
    public: Vec<u8>,
    key: PrivateKey,
    /// When the entry stops being there, if it is a temporary one, and its key with it.
    until: Option<u64>,
}

/// The keys that an agent signs with.
pub struct Keys(Vec<Held>);

impl Keys {
    /// Those of `names`, or of every entry that has one if there are no names. Returns also the
    /// entries that were left out because what they have is not a key that can be used, which is
    /// an error for those that were asked for.
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidInput`] if there is none to sign with; those of [`record_for`].
    pub fn of(names: &[String]) -> AppResult<(Self, Vec<String>)> {
        let mut left_out = Vec::new();
        let mut held: Vec<Held> = Vec::new();
        let asked = !names.is_empty();
        for name in if asked { names.to_vec() } else { all_with_one()? } {
            if held.iter().any(|known| known.name == name) {
                continue;
            }
            match key_of(&name) {
                Ok(key) => held.push(Held {
                    public: key.public_key().to_bytes().map_err(unexpected)?,
                    until: record_for(&name)?.expires_at,
                    name,
                    key,
                }),
                Err(AppError::InvalidInput(_)) if !asked => left_out.push(name),
                Err(error) => return Err(error),
            }
        }
        if held.is_empty() {
            return Err(AppError::InvalidInput(
                "no entry has an SSH key that can be used: `apppass ssh-key new NAME` makes one".to_string(),
            ));
        }
        Ok((Self(held), left_out))
    }

    /// The entries that the keys are of.
    pub fn names(&self) -> Vec<&str> {
        self.0.iter().map(|held| held.name.as_str()).collect()
    }

    /// What is answered to `message`, and the entry whose key signed, if one did. Nothing that
    /// it says is trusted: whatever is not one of the two questions, exactly, gets a no.
    pub fn answer(&self, message: &[u8]) -> (Vec<u8>, Option<&str>) {
        let signed = match message.split_first() {
            Some((&WHICH_KEYS, [])) => return (self.listed(), None),
            Some((&SIGN, request)) => self.sign(request),
            _ => None,
        };
        signed.map_or((vec![FAILURE], None), |(answer, name)| (answer, Some(name)))
    }

    /// The keys of the entries that have not expired.
    fn alive(&self) -> impl Iterator<Item = &Held> {
        let now = now();
        self.0.iter().filter(move |held| held.until.is_none_or(|until| now < until))
    }

    fn listed(&self) -> Vec<u8> {
        let mut answer = vec![THE_KEYS];
        answer.extend((self.alive().count() as u32).to_be_bytes());
        for held in self.alive() {
            put(&mut answer, &held.public);
            put(&mut answer, held.key.comment().as_bytes());
        }
        answer
    }

    fn sign(&self, request: &[u8]) -> Option<(Vec<u8>, &str)> {
        let (public, rest) = take(request)?;
        let (data, flags) = take(rest)?;
        // The flags choose among the ways of signing with RSA. Here there is only one.
        if flags.len() != 4 {
            return None;
        }
        let held = self.alive().find(|held| held.public == public)?;
        let signature = held.key.try_sign(data).ok()?;
        let mut whole = Vec::new();
        put(&mut whole, signature.algorithm().as_str().as_bytes());
        put(&mut whole, signature.as_bytes());
        let mut answer = vec![SIGNED];
        put(&mut answer, &whole);
        Some((answer, &held.name))
    }
}

/// The names of the entries that have something called like a key.
fn all_with_one() -> AppResult<Vec<String>> {
    let now = now();
    Ok(index::load()?
        .records()
        .iter()
        .filter(|record| !record.is_expired(now) && record.fields.iter().any(|field| field.name == FIELD))
        .map(|record| record.name.clone())
        .collect())
}

/// Adds `value` to a message: its length and what it is.
fn put(message: &mut Vec<u8>, value: &[u8]) {
    message.extend((value.len() as u32).to_be_bytes());
    message.extend(value);
}

/// The first value of `message` and what comes after it, if it has as much as it says.
fn take(message: &[u8]) -> Option<(&[u8], &[u8])> {
    let (length, rest) = message.split_first_chunk::<4>()?;
    rest.split_at_checked(u32::from_be_bytes(*length) as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::error::AppError;
    use crate::app::fields;
    use crate::app::index::Kind;
    use crate::app::keyring::create_password;
    use crate::app::teststore::memory;
    use ssh_key::{PrivateKey, PublicKey, Signature};

    fn vault_with(names: &[&str]) {
        memory::fresh();
        for name in names {
            create_password(name, "s3cret-enough", Kind::Custom).unwrap();
        }
    }

    fn no_passphrase() -> AppResult<Zeroizing<String>> {
        panic!("it has none, and it is not asked for")
    }

    /// A field of a message: its length and what it is.
    fn string(value: &[u8]) -> Vec<u8> {
        [&(value.len() as u32).to_be_bytes()[..], value].concat()
    }

    fn sign_request(key: &[u8], data: &[u8]) -> Vec<u8> {
        [&[13][..], &string(key), &string(data), &[0; 4]].concat()
    }

    #[test]
    fn a_new_key_is_kept_in_the_vault_and_only_its_public_half_is_said() {
        vault_with(&["github", "server"]);

        let line = create("github", None).unwrap();

        let public_key = PublicKey::from_openssh(&line).unwrap();
        assert!(line.starts_with("ssh-ed25519 ") && line.ends_with(" github"), "{line}");
        let kept = PrivateKey::from_openssh(fields::get("github", FIELD).unwrap()).unwrap();
        assert_eq!(kept.public_key().key_data(), public_key.key_data());
        assert_eq!(public("github").unwrap(), line);
        assert!(has_one("github").unwrap() && !has_one("server").unwrap());
        assert_ne!(create("server", Some("me@laptop")).unwrap()[..60], line[..60]);
        assert!(public("server").unwrap().ends_with(" me@laptop"));
        assert!(matches!(create("nope", None), Err(AppError::NotFound(_))));
        assert!(matches!(create("server", Some("two\nlines")), Err(AppError::InvalidInput(_))));
    }

    #[test]
    fn a_key_is_not_lost_by_making_another() {
        vault_with(&["old", "github"]);
        create("old", None).unwrap();
        let line = create("github", None).unwrap();
        let another = fields::get("old", FIELD).unwrap();

        let made = create("github", None);
        assert!(matches!(&made, Err(AppError::InvalidInput(why)) if why.contains("--remove-secret")), "{made:?}");
        assert!(matches!(add("github", &another, no_passphrase), Err(AppError::InvalidInput(_))));
        assert_eq!(public("github").unwrap(), line);
    }

    #[test]
    fn a_key_that_was_in_a_file_is_taken_with_its_passphrase() {
        vault_with(&["old", "github", "server"]);
        let line = create("old", Some("me@laptop")).unwrap();
        let plain = fields::get("old", FIELD).unwrap();
        let kdf = ssh_key::Kdf::Bcrypt { salt: vec![7; 16], rounds: 1 };
        let encrypted = PrivateKey::from_openssh(&plain)
            .unwrap()
            .encrypt_with(ssh_key::Cipher::Aes256Ctr, kdf, 1, "open sesame")
            .unwrap()
            .to_openssh(ssh_key::LineEnding::LF)
            .unwrap();

        assert_eq!(add("github", &plain, no_passphrase).unwrap(), line);
        // Windows ends the lines in another way.
        let wrong = add("server", &encrypted, || Ok(Zeroizing::new("sesame".to_string())));
        assert!(matches!(wrong, Err(AppError::InvalidInput(why)) if why.contains("passphrase")));
        assert!(!has_one("server").unwrap());
        let right = || Ok(Zeroizing::new("open sesame".to_string()));
        assert_eq!(add("server", &encrypted.replace('\n', "\r\n"), right).unwrap(), line);
        assert!(!fields::get("server", FIELD).unwrap().is_empty());
        assert!(!PrivateKey::from_openssh(fields::get("server", FIELD).unwrap()).unwrap().is_encrypted());
    }

    #[test]
    fn what_is_not_a_key_of_the_kind_that_fits_is_refused() {
        vault_with(&["github"]);
        for text in [
            "",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGx0Zm9v me@laptop",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEow==\n-----END RSA PRIVATE KEY-----\n",
            "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEA\n-----END OPENSSH PRIVATE KEY-----\n",
        ] {
            let refused = add("github", text, no_passphrase);
            assert!(
                matches!(&refused, Err(AppError::InvalidInput(why)) if why.contains("Ed25519")),
                "{text}: {refused:?}"
            );
        }
        assert!(!has_one("github").unwrap());
        assert!(matches!(public("github"), Err(AppError::InvalidInput(_))));
    }

    #[test]
    fn the_agent_says_which_keys_it_has_and_signs_with_them() {
        vault_with(&["github", "server", "no key"]);
        let public_key = PublicKey::from_openssh(&create("github", Some("me@laptop")).unwrap()).unwrap();
        let another = PublicKey::from_openssh(&create("server", None).unwrap()).unwrap();
        let (blob, other_blob) = (public_key.to_bytes().unwrap(), another.to_bytes().unwrap());

        let (keys, left_out) = Keys::of(&[]).unwrap();
        assert_eq!((keys.names(), left_out.len()), (vec!["github", "server"], 0));
        let listed =
            [&[12, 0, 0, 0, 2][..], &string(&blob), &string(b"me@laptop"), &string(&other_blob), &string(b"server")];
        assert_eq!(keys.answer(&[11]), (listed.concat(), None));

        let (answer, used) = keys.answer(&sign_request(&blob, b"something to sign"));
        assert_eq!((answer[0], used), (14, Some("github")));
        let signature = Signature::try_from(&answer[5..]).unwrap();
        assert_eq!(answer[1..5], ((answer.len() - 5) as u32).to_be_bytes());
        assert_eq!(
            answer[5..],
            string(b"ssh-ed25519").into_iter().chain(string(signature.as_bytes())).collect::<Vec<_>>()
        );
        let verified = |key: &PublicKey, data: &[u8]| signature::Verifier::verify(key, data, &signature).is_ok();
        assert!(verified(&public_key, b"something to sign"));
        assert!(!verified(&public_key, b"something else") && !verified(&another, b"something to sign"));
    }

    #[test]
    fn the_agent_has_only_the_keys_that_it_is_given() {
        vault_with(&["github", "server", "no key"]);
        create("github", None).unwrap();
        let server = PublicKey::from_openssh(&create("server", None).unwrap()).unwrap().to_bytes().unwrap();

        let (keys, _) = Keys::of(&["github".to_string()]).unwrap();

        assert_eq!(keys.names(), ["github"]);
        assert_eq!(keys.answer(&sign_request(&server, b"data")), (vec![5], None));
        assert!(matches!(Keys::of(&["no key".to_string()]), Err(AppError::InvalidInput(_))));
        assert!(matches!(Keys::of(&["nope".to_string()]), Err(AppError::NotFound(_))));
        vault_with(&["no key"]);
        assert!(matches!(Keys::of(&[]), Err(AppError::InvalidInput(_))), "there is nothing to serve");
    }

    #[test]
    fn a_secret_that_is_called_like_a_key_and_is_not_one_does_not_stop_the_others() {
        vault_with(&["github", "server"]);
        create("github", None).unwrap();
        fields::set("server", FIELD, "it is in the drawer").unwrap();

        let (keys, left_out) = Keys::of(&[]).unwrap();

        assert_eq!((keys.names(), left_out), (vec!["github"], vec!["server".to_string()]));
        assert!(Keys::of(&["server".to_string()]).is_err(), "unless it is the one that is asked for");
    }

    #[test]
    fn a_key_that_came_by_another_way_does_not_say_more_than_a_line() {
        vault_with(&["github"]);
        create("github", None).unwrap();
        // As it could be in a file that someone else made and that is imported.
        let mut key = PrivateKey::from_openssh(fields::get("github", FIELD).unwrap()).unwrap();
        key.set_comment("me@laptop\nssh-ed25519 AAAA someone@else");
        fields::set("github", FIELD, &key.to_openssh(LineEnding::LF).unwrap()).unwrap();

        let line = public("github").unwrap();
        assert!(line.lines().count() == 1 && line.ends_with(" github"), "{line}");
        let (listed, _) = Keys::of(&[]).unwrap().0.answer(&[11]);
        // Its last part is the comment. The key before it is random, and any byte can be in it.
        assert!(listed.ends_with(b"\0\0\0\x06github"), "{listed:?}");
    }

    #[test]
    fn the_key_of_something_temporary_is_worth_as_long_as_it_is() {
        use crate::app::keyring::create_temporary;
        vault_with(&["github"]);
        create_temporary("visit", "s3cret-enough", now() + 24 * 60 * 60).unwrap();
        create("github", None).unwrap();
        let visit = PublicKey::from_openssh(&create("visit", None).unwrap()).unwrap().to_bytes().unwrap();
        let (keys, _) = Keys::of(&[]).unwrap();
        assert_eq!(keys.answer(&sign_request(&visit, b"data")).1, Some("visit"));
        assert_eq!(keys.answer(&[11]).0[..5], [12, 0, 0, 0, 2]);

        memory::days_later(2);

        assert_eq!(keys.answer(&sign_request(&visit, b"data")), (vec![5], None));
        assert_eq!(keys.answer(&[11]).0[..5], [12, 0, 0, 0, 1]);
    }

    #[test]
    fn what_the_agent_does_not_understand_is_answered_with_a_no() {
        vault_with(&["github"]);
        let blob = PublicKey::from_openssh(&create("github", None).unwrap()).unwrap().to_bytes().unwrap();
        let (keys, _) = Keys::of(&[]).unwrap();
        let no = (vec![5], None);

        let whole = sign_request(&blob, b"data");
        for length in 0..whole.len() {
            assert_eq!(keys.answer(&whole[..length]), no, "cut at {length}");
        }
        for message in [
            // To add a key, to remove them all, to lock it, an extension.
            &[17, 0, 0, 0, 0][..],
            &[19],
            &[22, 0, 0, 0, 1, b'x'],
            &[27, 0, 0, 0, 1, b'x'],
            // Lengths that are not true.
            &[13, 0xFF, 0xFF, 0xFF, 0xFF],
            &[13, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 1],
            &[whole.as_slice(), &[0]].concat(),
        ] {
            assert_eq!(keys.answer(message), no, "{message:?}");
        }
    }
}
