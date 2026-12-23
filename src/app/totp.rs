//! One-time codes: the six digits that change every thirty seconds (TOTP, RFC 6238).
//!
//! A site that offers a second factor shows a seed, as a QR code and as text: either the
//! seed itself in base 32 or a link that starts with `otpauth://totp/`. The seed and the time
//! give the code. It is kept like the other secrets of an entry (see [`crate::app::fields`]),
//! as such a link, which is also how it is exported.
//!
//! A second factor is worth less when it is kept next to the first: whoever gets into the
//! vault has both. It still stops someone who only learned the password. Whether that is
//! enough is for the user to decide, so nothing is kept unless it is asked for.

use crate::app::display::printable;
use crate::app::error::{AppError, AppResult};
use crate::app::fields;
use crate::app::index;
use crate::app::keyring::{listed, record_for};
use hmac::{Hmac, Mac};
use zeroize::Zeroizing;

/// Longest text accepted for a seed, in characters.
const MAX_CHARS: usize = 512;
/// The shortest seed accepted, in bytes. RFC 4226 asks for sixteen; there are sites that
/// give ten, and refusing them would help nobody.
const MIN_SEED_BYTES: usize = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl Algorithm {
    const ALL: [(Algorithm, &'static str); 3] =
        [(Algorithm::Sha1, "SHA1"), (Algorithm::Sha256, "SHA256"), (Algorithm::Sha512, "SHA512")];

    fn name(self) -> &'static str {
        Self::ALL.iter().find(|(algorithm, _)| *algorithm == self).map_or("", |(_, name)| name)
    }
}

/// What is needed to compute the codes of an account.
#[derive(Clone, PartialEq, Eq)]
pub struct Totp {
    seed: Zeroizing<Vec<u8>>,
    algorithm: Algorithm,
    digits: u32,
    period: u64,
}

/// A code, and for how many seconds it is still the one in use.
#[derive(Debug, PartialEq, Eq)]
pub struct Code {
    pub digits: String,
    pub seconds_left: u64,
}

fn refused(why: &str) -> AppError {
    // What was given is a secret, and is not repeated.
    AppError::InvalidInput(format!("that is not a seed for one-time codes: {why}"))
}

impl Totp {
    /// Understands what a site shows: a seed in base 32, with or without spaces, or an
    /// `otpauth://totp/` link.
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidInput`] if it is neither, or asks for something that is not used.
    pub fn parse(text: &str) -> AppResult<Self> {
        let text = text.trim();
        if text.chars().count() > MAX_CHARS {
            return Err(refused("it is too long"));
        }
        let (mut seed, mut algorithm, mut digits, mut period) = (None, Algorithm::Sha1, 6, 30);
        match text.get(..10).filter(|start| start.eq_ignore_ascii_case("otpauth://")) {
            None => seed = Some(from_base32(text)?),
            Some(_) => {
                let (kind, rest) = text[10..].split_once('/').ok_or_else(|| refused("the link is not complete"))?;
                if !kind.eq_ignore_ascii_case("totp") {
                    return Err(refused("the link is of another kind of code, one that does not depend on the time"));
                }
                let (_, query) = rest.split_once('?').ok_or_else(|| refused("the link has no seed"))?;
                for (name, value) in query.split('&').filter_map(|part| part.split_once('=')) {
                    let value = percent_decoded(value);
                    match name.to_ascii_lowercase().as_str() {
                        "secret" => seed = Some(from_base32(&value)?),
                        "algorithm" => {
                            algorithm = Algorithm::ALL
                                .into_iter()
                                .find(|(_, name)| name.eq_ignore_ascii_case(&value.replace('-', "")))
                                .map(|(algorithm, _)| algorithm)
                                .ok_or_else(|| refused("the link asks for an algorithm that is not known"))?;
                        }
                        "digits" => {
                            digits = value
                                .parse()
                                .ok()
                                .filter(|digits| (6..=8).contains(digits))
                                .ok_or_else(|| refused("codes have from 6 to 8 digits"))?;
                        }
                        "period" => {
                            period = value
                                .parse()
                                .ok()
                                .filter(|period| (10..=300).contains(period))
                                .ok_or_else(|| refused("codes change every 10 to 300 seconds"))?;
                        }
                        // Who the account is of: the entry says it.
                        _ => {}
                    }
                }
            }
        }
        let seed = seed.ok_or_else(|| refused("the link has no seed"))?;
        if seed.len() < MIN_SEED_BYTES {
            return Err(refused("it is too short"));
        }
        Ok(Self { seed, algorithm, digits, period })
    }

    /// The link that [`Totp::parse`] understands, which is how the seed is stored.
    fn link(&self) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "otpauth://totp/apppass?secret={}&algorithm={}&digits={}&period={}",
            to_base32(&self.seed).as_str(),
            self.algorithm.name(),
            self.digits,
            self.period
        ))
    }

    /// How many seconds each code lasts.
    #[cfg_attr(not(feature = "tui"), allow(dead_code))]
    pub fn period(&self) -> u64 {
        self.period
    }

    /// The code at a moment, in seconds since the Unix epoch.
    pub fn code_at(&self, now: u64) -> Code {
        let message = (now / self.period).to_be_bytes();
        let digest = match self.algorithm {
            Algorithm::Sha1 => authenticate::<Hmac<sha1::Sha1>>(&self.seed, &message),
            Algorithm::Sha256 => authenticate::<Hmac<sha2::Sha256>>(&self.seed, &message),
            Algorithm::Sha512 => authenticate::<Hmac<sha2::Sha512>>(&self.seed, &message),
        };
        // RFC 4226, 5.3: the last four bits say where the number is.
        let at = usize::from(digest[digest.len() - 1] & 0x0f);
        let number = u32::from_be_bytes([digest[at] & 0x7f, digest[at + 1], digest[at + 2], digest[at + 3]]);
        let digits = self.digits as usize;
        Code {
            digits: format!("{:0digits$}", number % 10u32.pow(self.digits)),
            seconds_left: self.period - now % self.period,
        }
    }
}

fn authenticate<M: Mac + hmac::digest::KeyInit>(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut mac = <M as Mac>::new_from_slice(key).expect("HMAC takes a key of any length");
    mac.update(message);
    mac.finalize().into_bytes().to_vec()
}

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Decodes base 32 as people copy it: in any case, with spaces or dashes to make it easier to
/// read, and with or without the padding at the end.
fn from_base32(text: &str) -> AppResult<Zeroizing<Vec<u8>>> {
    let (mut bits, mut count) = (0u32, 0);
    let mut bytes = Zeroizing::new(Vec::with_capacity(text.len() * 5 / 8 + 1));
    for character in text.trim_end_matches('=').bytes().filter(|byte| !matches!(byte, b' ' | b'-')) {
        let value = BASE32
            .iter()
            .position(|known| *known == character.to_ascii_uppercase())
            .ok_or_else(|| refused("it is neither text in base 32 nor an otpauth:// link"))?;
        bits = bits << 5 | value as u32;
        count += 5;
        if count >= 8 {
            count -= 8;
            bytes.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }
    Ok(bytes)
}

fn to_base32(bytes: &[u8]) -> Zeroizing<String> {
    let (mut bits, mut count) = (0u32, 0);
    let mut text = Zeroizing::new(String::with_capacity(bytes.len() * 8 / 5 + 1));
    for byte in bytes {
        bits = bits << 8 | u32::from(*byte);
        count += 8;
        while count >= 5 {
            count -= 5;
            text.push(BASE32[(bits >> count) as usize & 31] as char);
            bits &= (1 << count) - 1;
        }
    }
    if count > 0 {
        text.push(BASE32[(bits << (5 - count)) as usize & 31] as char);
    }
    text
}

/// `text` with every `%41` turned into what it stands for. What is not one is left as it is.
fn percent_decoded(text: &str) -> String {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let [first, after @ ..] = rest {
        let decoded = (*first == b'%')
            .then(|| after.get(..2))
            .flatten()
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(|digits| u8::from_str_radix(digits, 16).ok());
        bytes.push(decoded.unwrap_or(*first));
        rest = if decoded.is_some() { &after[2..] } else { after };
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Keeps the seed in `text` for `name`, new or in place of the one it had.
///
/// # Errors
///
/// Those of [`Totp::parse`]; [`AppError::NotFound`] if there is no such entry.
pub fn set(name: &str, text: &str) -> AppResult<()> {
    let link = Totp::parse(text)?.link();
    index::transaction(|vault| {
        let record = listed(vault.index(), name)?;
        let now = Some(crate::app::keyring::now());
        if let Some(id) = &record.totp {
            fields::write_value(id, &link)?;
            return vault.save(|index| index.upsert(index::Record { updated_at: now, ..record.clone() }));
        }
        // Listed first, as every value whose key is random.
        let id = crate::app::password::random_alphanumeric(24);
        vault
            .save(|index| index.upsert(index::Record { totp: Some(id.clone()), updated_at: now, ..record.clone() }))?;
        fields::write_value(&id, &link).inspect_err(|_| {
            let _ = vault.save(|index| index.upsert(record));
        })
    })
}

/// Destroys the seed of `name`.
pub fn remove(name: &str) -> AppResult<()> {
    index::transaction(|vault| {
        let record = listed(vault.index(), name)?;
        let id = record.totp.as_ref().ok_or_else(|| has_none(name))?;
        fields::delete_value(id)?;
        let now = Some(crate::app::keyring::now());
        vault.save(|index| index.upsert(index::Record { totp: None, updated_at: now, ..record.clone() }))
    })
}

fn has_none(name: &str) -> AppError {
    AppError::InvalidInput(format!(
        "'{}' has no one-time codes: `apppass edit NAME --totp` keeps the seed that the site gives",
        printable(name)
    ))
}

/// The seed in `text` as it is stored, whatever way it was written.
///
/// # Errors
///
/// Those of [`Totp::parse`].
pub fn as_stored(text: &str) -> AppResult<Zeroizing<String>> {
    Ok(Totp::parse(text)?.link())
}

/// The code of `name` now.
///
/// # Errors
///
/// Those of [`record_for`]; [`AppError::InvalidInput`] if it has no seed;
/// [`AppError::Inconsistent`] if the seed is listed but is not in the credential store.
pub fn code_of(name: &str) -> AppResult<Code> {
    let record = record_for(name)?;
    let link = link_of(&record)?.ok_or_else(|| has_none(name))?;
    Ok(Totp::parse(&link)?.code_at(crate::app::keyring::now()))
}

/// The parsed TOTP configuration of `record`, if it has one.
#[cfg_attr(not(feature = "tui"), allow(dead_code))]
pub fn of_record(record: &index::Record) -> AppResult<Option<Totp>> {
    link_of(record)?.map(|link| Totp::parse(&link)).transpose()
}

/// The link with the seed of an entry, to export it. `None` if it has none.
pub fn link_of(record: &index::Record) -> AppResult<Option<Zeroizing<String>>> {
    let Some(id) = &record.totp else {
        return Ok(None);
    };
    match fields::read_value(id)? {
        Some(link) => Ok(Some(Zeroizing::new(link))),
        None => Err(AppError::Inconsistent(format!(
            "the seed of the one-time codes of '{}' is listed but is no longer in the credential store",
            printable(&record.name)
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::index::Kind;
    use crate::app::keyring::{create_password, delete_from_keyring, diagnose, move_to_trash, restore, Health};
    use crate::app::teststore::memory;
    use crate::app::{lock, FIELDS_SERVICE};

    /// The seeds of the test vectors of RFC 6238, appendix B: the digits 1 to 0 repeated up to
    /// the length of the output of each algorithm.
    fn from_the_rfc(algorithm: Algorithm) -> Totp {
        let length = match algorithm {
            Algorithm::Sha1 => 20,
            Algorithm::Sha256 => 32,
            Algorithm::Sha512 => 64,
        };
        let seed = b"1234567890".iter().cycle().take(length).copied().collect();
        Totp { seed: Zeroizing::new(seed), algorithm, digits: 8, period: 30 }
    }

    #[test]
    fn the_codes_are_those_of_the_test_vectors_of_the_rfc() {
        for (now, sha1, sha256, sha512) in [
            (59, "94287082", "46119246", "90693936"),
            (1_111_111_109, "07081804", "68084774", "25091201"),
            (1_111_111_111, "14050471", "67062674", "99943326"),
            (1_234_567_890, "89005924", "91819424", "93441116"),
            (2_000_000_000, "69279037", "90698825", "38618901"),
            (20_000_000_000, "65353130", "77737706", "47863826"),
        ] {
            for (algorithm, expected) in
                [(Algorithm::Sha1, sha1), (Algorithm::Sha256, sha256), (Algorithm::Sha512, sha512)]
            {
                assert_eq!(from_the_rfc(algorithm).code_at(now).digits, expected, "{algorithm:?} at {now}");
            }
        }
    }

    #[test]
    fn a_code_says_for_how_long_it_is_good() {
        let totp = from_the_rfc(Algorithm::Sha1);

        assert_eq!(totp.code_at(60).seconds_left, 30);
        assert_eq!(totp.code_at(89).seconds_left, 1);
        assert_eq!(totp.code_at(60).digits, totp.code_at(89).digits);
        assert_ne!(totp.code_at(89).digits, totp.code_at(90).digits);
    }

    #[test]
    fn a_seed_is_understood_however_the_site_writes_it() {
        // "12345678901234567890" in base 32.
        let plain = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let expected = Totp::parse(plain).unwrap().code_at(59).digits;
        assert_eq!(expected, "287082");
        for written in [
            "gezd gnbv gy3t qojq gezd gnbv gy3t qojq",
            " GEZD-GNBV-GY3T-QOJQ-GEZD-GNBV-GY3T-QOJQ\n",
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ====",
            "otpauth://totp/Site:me%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Site",
            "OTPAUTH://TOTP/x?issuer=a&SECRET=gezdgnbvgy3tqojqgezdgnbvgy3tqojq%3D%3D&algorithm=sha1&digits=6&period=30",
        ] {
            assert_eq!(Totp::parse(written).unwrap().code_at(59).digits, expected, "{written}");
        }
        let long = Totp::parse(
            "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=60&algorithm=SHA-256",
        )
        .unwrap();
        assert_eq!((long.digits, long.period, long.algorithm), (8, 60, Algorithm::Sha256));
    }

    #[test]
    fn what_is_not_a_seed_is_refused_without_repeating_it() {
        for text in [
            "",
            "not base 32!",
            "GEZDGNBV",
            "otpauth://hotp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=1",
            "otpauth://totp/x",
            "otpauth://totp",
            "otpauth://totp/x?issuer=Site",
            "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&digits=99",
            "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&period=0",
            "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&algorithm=MD5",
            &"A".repeat(513),
            "ñandú",
        ] {
            match Totp::parse(text) {
                Err(AppError::InvalidInput(why)) => {
                    assert!(text.is_empty() || !why.contains(text), "it repeats what it was given: {why}")
                }
                Err(other) => panic!("'{text}': {other}"),
                Ok(_) => panic!("'{text}' was accepted"),
            }
        }
    }

    #[test]
    fn base_32_goes_and_comes_back_whatever_the_length() {
        for length in 0..=40u8 {
            let bytes: Vec<u8> = (0..length).map(|n| n.wrapping_mul(37).wrapping_add(11)).collect();
            assert_eq!(from_base32(&to_base32(&bytes)).unwrap().as_slice(), bytes, "{length} bytes");
        }
    }

    const SEED: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn the_seed_is_a_secret_of_the_entry_from_beginning_to_end() {
        memory::fresh();
        create_password("github", "github-password", Kind::Custom).unwrap();
        assert!(matches!(code_of("github"), Err(AppError::InvalidInput(_))));
        set("github", SEED).unwrap();
        assert_eq!(code_of("github").unwrap().digits.len(), 6);
        assert!(matches!(diagnose().unwrap()[0].1, Health::Ok));

        // Encrypted with the vault, and decrypted with it.
        lock::protect("correct horse battery staple").unwrap();
        let id = memory::users_of(FIELDS_SERVICE).remove(0);
        let stored = crate::app::store::entry(FIELDS_SERVICE, &id).unwrap().get_password().unwrap();
        assert!(lock::is_sealed(&stored));
        assert_eq!(code_of("github").unwrap().digits.len(), 6);
        lock::unprotect().unwrap();

        // To the trash and back, replaced without leaving another behind, and destroyed.
        move_to_trash("github").unwrap();
        restore("github").unwrap();
        set("github", &format!("otpauth://totp/x?secret={SEED}&digits=8")).unwrap();
        assert_eq!((code_of("github").unwrap().digits.len(), memory::users_of(FIELDS_SERVICE).len()), (8, 1));
        delete_from_keyring("github").unwrap();
        assert!(memory::users_of(FIELDS_SERVICE).is_empty());
    }

    #[test]
    fn a_seed_can_be_removed_and_one_that_is_gone_is_reported() {
        memory::fresh();
        create_password("github", "github-password", Kind::Custom).unwrap();
        set("github", SEED).unwrap();
        remove("github").unwrap();
        assert!(memory::users_of(FIELDS_SERVICE).is_empty());
        assert!(matches!(remove("github"), Err(AppError::InvalidInput(_))));

        set("github", SEED).unwrap();
        fields::delete_value(&memory::users_of(FIELDS_SERVICE)[0]).unwrap();
        assert!(matches!(code_of("github"), Err(AppError::Inconsistent(_))));
        assert!(matches!(diagnose().unwrap()[0].1, Health::LostSecrets(_)));
    }
}
