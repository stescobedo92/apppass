//! Whether a password is in the data that was stolen from sites, for `apppass audit --leaked`.
//!
//! It is the only thing in apppass that asks another computer, and only when it is told to. Who
//! answers is Have I Been Pwned, which has the hashes of hundreds of millions of leaked
//! passwords. It is asked for all of those that start with the same five characters, out of
//! forty, and which of them it was is looked for here: it learns neither the password nor
//! whether it was there.
//!
//! The one who asks is `curl`, which every system has: a program that only has to talk with the
//! credential store does not carry with it what is needed to talk with the Internet.

use crate::app::error::{AppError, AppResult};
use sha1::{Digest, Sha1};
use std::collections::{BTreeSet, HashMap};
use zeroize::Zeroizing;

/// Who is asked, as it is called in the messages.
pub const SERVICE: &str = "api.pwnedpasswords.com";
/// Characters of the hash that are said.
const START: usize = 5;
/// How many are asked about at once. Each answer has some two thousand hashes.
const AT_ONCE: usize = 50;
/// Characters of a whole hash.
const HASH: usize = 40;

/// How many times each of `passwords` was seen in the leaks. Zero is that it was not.
///
/// # Errors
///
/// [`AppError::File`] if there was no answer about some of them: nothing is said then about the
/// rest, since it would look as if all of them had been checked.
pub fn times_seen(passwords: &[&str]) -> AppResult<Vec<u64>> {
    if passwords.is_empty() {
        return Ok(Vec::new());
    }
    let hashes: Vec<Zeroizing<String>> = passwords.iter().map(|password| hash_of(password)).collect();
    let hashes: Vec<&str> = hashes.iter().map(|hash| hash.as_str()).collect();
    let address = address()?;
    let mut seen = HashMap::new();
    for batch in starts(&hashes).chunks(AT_ONCE) {
        let answer = ask(&request(&address, batch))?;
        let asked: Vec<&str> = hashes.iter().copied().filter(|hash| batch.contains(&&hash[..START])).collect();
        seen.extend(look_up(&answer, &asked)?.into_iter().zip(&asked).map(|(times, hash)| (*hash, times)));
    }
    Ok(hashes.iter().map(|hash| seen[hash]).collect())
}

fn no_answer(why: impl Into<String>) -> AppError {
    AppError::file(SERVICE, std::io::Error::other(why.into()))
}

fn hash_of(password: &str) -> Zeroizing<String> {
    let mut hash = Zeroizing::new(String::with_capacity(HASH));
    for byte in Zeroizing::new(<[u8; HASH / 2]>::from(Sha1::digest(password))).iter() {
        for half in [byte >> 4, byte & 15] {
            hash.push(char::from(b"0123456789ABCDEF"[usize::from(half)]));
        }
    }
    hash
}

/// What is said of each hash, once, and in an order that has nothing to do with the vault.
fn starts<'a>(hashes: &[&'a str]) -> Vec<&'a str> {
    hashes.iter().map(|hash| &hash[..START]).collect::<BTreeSet<&str>>().into_iter().collect()
}

#[cfg(not(any(test, feature = "test-store")))]
fn address() -> AppResult<String> {
    Ok(format!("https://{SERVICE}/range/"))
}

/// The test-suite asks only who it says, on this computer.
#[cfg(any(test, feature = "test-store"))]
fn address() -> AppResult<String> {
    std::env::var("APPPASS_TEST_LEAKS")
        .ok()
        .filter(|address| address.starts_with("http://127.0.0.1:"))
        .ok_or_else(|| no_answer("this test build asks nobody: APPPASS_TEST_LEAKS is not set"))
}

/// What `curl` is told to do, in the format of its configuration files.
fn request(address: &str, starts: &[&str]) -> String {
    let scheme = address.split(':').next().unwrap_or("https");
    // The padding makes all the answers of a similar length: otherwise it would say which one
    // it is to someone who sees only that. After each answer comes how it went, and one that is
    // cut short is the end of all: what is missing in it would pass for not leaked.
    let mut request = format!(
        "silent\nshow-error\nfail-early\nproto = \"={scheme}\"\nconnect-timeout = 10\nmax-time = 30\n\
         header = \"Add-Padding: true\"\nwrite-out = \"\\n=%{{http_code}} %{{url_effective}}\\n\"\n"
    );
    for start in starts {
        request.push_str(&format!("url = \"{address}{start}\"\n"));
    }
    request
}

/// Gives `request` to `curl`, on its standard input: what is asked is not in the list of
/// processes for others to see.
fn ask(request: &str) -> AppResult<String> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    #[cfg(windows)]
    let program = {
        let system = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        std::path::Path::new(&system).join("System32").join("curl.exe")
    };
    #[cfg(not(windows))]
    let program = "curl";

    let mut command = Command::new(program);
    // -q: whatever the user has configured for other uses of curl, such as not checking who
    // answers, is not for this.
    command.args(["-q", "--config", "-"]);
    command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    crate::app::lock::keep_from(&mut command);
    let mut curl = command.spawn().map_err(|error| match error.kind() {
        std::io::ErrorKind::NotFound => no_answer("`curl` is needed to ask, and it is not installed"),
        _ => no_answer(format!("`curl` could not be started: {error}")),
    })?;
    if let Some(mut input) = curl.stdin.take() {
        // If it did not want to read it, what it says is why.
        let _ = input.write_all(request.as_bytes());
    }
    let output = curl.wait_with_output().map_err(|error| no_answer(error.to_string()))?;
    if !output.status.success() {
        let why = String::from_utf8_lossy(&output.stderr);
        return Err(no_answer(why.lines().next().unwrap_or("`curl` failed").to_string()));
    }
    String::from_utf8(output.stdout).map_err(|_| no_answer("the answer cannot be understood"))
}

/// How many times each of `hashes` is in `answer`.
fn look_up(answer: &str, hashes: &[&str]) -> AppResult<Vec<u64>> {
    // For each start that was answered about, the ends that there are and their counts.
    let mut answered: HashMap<&str, HashMap<&str, u64>> = HashMap::new();
    let mut ends = HashMap::new();
    for line in answer.lines().map(str::trim).filter(|line| !line.is_empty()) {
        if let Some(how) = line.strip_prefix('=') {
            let (code, address) = how.split_once(' ').unwrap_or((how, ""));
            if code != "200" {
                return Err(no_answer(format!("it did not answer what was asked (code {code}): try again later")));
            }
            answered.insert(address.rsplit('/').next().unwrap_or_default(), std::mem::take(&mut ends));
            continue;
        }
        let (end, count) = line
            .split_once(':')
            .filter(|(end, _)| end.len() == HASH - START)
            .and_then(|(end, count)| Some((end, count.parse::<u64>().ok()?)))
            .ok_or_else(|| no_answer("the answer cannot be understood: does this network ask you to sign in?"))?;
        ends.insert(end, count);
    }
    hashes
        .iter()
        .map(|hash| {
            // An answer with nothing in it is not one: every start has hundreds of hashes.
            let ends = answered.get(&hash[..START]).filter(|ends| !ends.is_empty());
            let ends = ends.ok_or_else(|| no_answer("it did not answer about every password: try again later"))?;
            Ok(ends.get(&hash[START..]).copied().unwrap_or(0))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_asked_has_five_characters_of_the_hash_and_nothing_else() {
        let hash = hash_of("password");
        assert_eq!(*hash, "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8");
        let other = hash_of("correct horse");

        let asked = request("https://example.com/range/", &starts(&[&hash, &other, &hash]));

        assert_eq!(asked.matches("https://example.com/range/5BAA6\"").count(), 1, "{asked}");
        assert_eq!(asked.matches("url = ").count(), 2, "one that is repeated is asked once: {asked}");
        for hidden in ["password", "horse", &hash[..6], &hash[5..], &other[..6], &other[5..]] {
            assert!(!asked.contains(hidden), "{hidden}: {asked}");
        }
        assert!(asked.contains("Add-Padding: true") && asked.contains("proto = \"=https\""), "{asked}");
        assert!(asked.contains("fail-early"), "{asked}");
    }

    #[test]
    fn the_answer_is_looked_up_here() {
        let hashes = [hash_of("password"), hash_of("correct horse"), hash_of("another")];
        let start = |at: usize| &hashes[at][..5];
        let answer = format!(
            "0018A45C4D1DEF81644B54AB7F969B88D65:12\r\n{}:52256179\r\n\n=200 https://x/range/{}\n\
             {}:0\r\n\n=200 https://x/range/{}\n\
             {}:7\r\n\n=200 https://x/range/{}\n",
            &hashes[0][5..],
            start(0),
            &hashes[1][5..],
            start(1),
            // The end of one with the start of another is not either of them.
            &hashes[0][5..],
            start(2),
        );

        let seen = look_up(&answer, &hashes.each_ref().map(|hash| hash.as_str())).unwrap();

        assert_eq!(seen, [52_256_179, 0, 0]);
    }

    #[test]
    fn a_password_that_was_not_answered_about_is_not_said_to_be_safe() {
        let hash = hash_of("password");
        for answer in [
            String::new(),
            format!("{}:3\r\n", &hash[5..]),
            format!("busy\n=503 https://x/range/{}\n", &hash[..5]),
            format!("\n=000 https://x/range/{}\n", &hash[..5]),
            "\n=200 https://x/range/00000\n".to_string(),
            format!("<html>Sign in to this network</html>\n=200 https://x/range/{}\n", &hash[..5]),
        ] {
            assert!(look_up(&answer, &[&hash]).is_err(), "{answer}");
        }
    }

    #[test]
    fn the_tests_never_ask_anyone() {
        assert!(times_seen(&["password"]).is_err());
        assert_eq!(times_seen(&[]).unwrap(), [0u64; 0], "and nothing is asked about nothing");
    }
}
