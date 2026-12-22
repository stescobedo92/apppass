//! A vault that stays unlocked for a while: `apppass unlock --for 15m`.
//!
//! Each command is a process that ends as soon as it has answered, so a vault with a master
//! password asks for it every time. A session is another `apppass` process, started by
//! `unlock`, that keeps the data key in its memory and hands it to the commands that come
//! after. It ends by itself when the time is up, with `apppass lock`, or with the computer.
//! The key is never written anywhere.
//!
//! # How a command gets the key
//!
//! The process listens on a port of the loopback interface, which only this computer can
//! reach. What the vault records about the session is the port and a random token. Everything
//! that is said is encrypted with the token, and each question carries random bytes that its
//! answer is tied to:
//!
//! * another user of the computer can connect, and gets nothing without the token;
//! * a program that listens on the port after the session has ended cannot give an answer;
//! * the token never travels, and is worth nothing once the process is gone.
//!
//! # What it costs
//!
//! While a session lasts, any program that runs as the user can read the token and ask for
//! the key, as it could read a vault that has no master password. That is what a session is,
//! and the reason why it is asked for, is short and can be ended.
//!
//! The interactive interface does not use it: it has its own lock.

use crate::app::base64;
use crate::app::error::{AppError, AppResult};
use crate::app::seal::{self, Key, KEY_BYTES};
use crate::app::{lock, store, META_SERVICE};
use keyring::Error as KeyringError;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use zeroize::Zeroizing;

/// First argument of the process that keeps the key. The second is for how many seconds.
pub const HELPER_FLAG: &str = "--session-helper";

/// The shortest session. The test-suite, which has to see one end, can ask for less.
pub const MIN_SECONDS: u64 = if cfg!(any(test, feature = "test-store")) { 1 } else { 10 };
/// The longest session, in seconds: a working day. After that it is a vault without a lock.
pub const MAX_SECONDS: u64 = 12 * 60 * 60;

/// Where the vault records its session.
const RECORD_KEY: &str = "session";

const CHALLENGE_BYTES: usize = 32;
const SEALING_BYTES: usize = seal::NONCE_BYTES + seal::TAG_BYTES;
/// A question: the random bytes, and one letter encrypted.
const QUESTION_BYTES: usize = CHALLENGE_BYTES + SEALING_BYTES + 1;

const GIVE_THE_KEY: u8 = b'k';
const END: u8 = b'e';

/// Longest wait for the other side, which is on the same computer and does nothing slow.
const PATIENCE: Duration = Duration::from_millis(1500);

/// What the vault records about its session.
#[derive(Serialize, Deserialize)]
struct Record {
    version: u32,
    port: u16,
    /// What the questions and the answers are encrypted with, in base64.
    token: String,
    /// The name of the data key that the session holds.
    id: String,
    /// When it ends, in seconds since the Unix epoch.
    until: u64,
}

impl Record {
    fn read() -> AppResult<Option<Self>> {
        match store::entry(META_SERVICE, RECORD_KEY).map_err(AppError::Store)?.get_password() {
            // One that cannot be read is no session: the master password is asked for.
            Ok(text) => Ok(serde_json::from_str::<Self>(&text).ok().filter(|record| record.version == 1)),
            Err(KeyringError::NoEntry) => Ok(None),
            Err(error) => Err(AppError::Store(error)),
        }
    }

    fn write(&self) -> AppResult<()> {
        let text = serde_json::to_string(self)
            .map_err(|error| AppError::Inconsistent(format!("the session could not be recorded: {error}")))?;
        store::entry(META_SERVICE, RECORD_KEY).map_err(AppError::Store)?.set_password(&text).map_err(AppError::Store)
    }

    fn remove() -> AppResult<()> {
        match store::entry(META_SERVICE, RECORD_KEY).map_err(AppError::Store)?.delete_credential() {
            Ok(()) | Err(KeyringError::NoEntry) => Ok(()),
            Err(error) => Err(AppError::Store(error)),
        }
    }

    fn token(&self) -> Option<Key> {
        base64::decode(&self.token).ok()?.try_into().ok().map(Zeroizing::new)
    }

    fn has_ended(&self) -> bool {
        self.until <= crate::app::keyring::now()
    }

    /// Asks the process of this session something and returns its answer.
    fn ask(&self, what: u8) -> std::io::Result<Zeroizing<Vec<u8>>> {
        let token = self.token().ok_or(std::io::ErrorKind::InvalidData)?;
        ask(SocketAddr::from((Ipv4Addr::LOCALHOST, self.port)), &token, what)
    }
}

/// What a question or its answer is tied to: which of the two it is, and the random bytes of
/// the question.
fn context(part: &str, challenge: &[u8]) -> Vec<u8> {
    [format!("apppass session\n1\n{part}\n").as_bytes(), challenge].concat()
}

fn ask(address: SocketAddr, token: &Key, what: u8) -> std::io::Result<Zeroizing<Vec<u8>>> {
    let invalid = |_| std::io::Error::from(std::io::ErrorKind::InvalidData);
    let challenge: [u8; CHALLENGE_BYTES] = seal::random_bytes();
    let question = seal::seal(token, &context("question", &challenge), &[what]).map_err(invalid)?;

    let mut connection = TcpStream::connect_timeout(&address, PATIENCE)?;
    connection.set_read_timeout(Some(PATIENCE))?;
    connection.set_write_timeout(Some(PATIENCE))?;
    connection.write_all(&[challenge.as_slice(), &question].concat())?;

    let mut answer = Vec::new();
    connection.take((SEALING_BYTES + KEY_BYTES) as u64).read_to_end(&mut answer)?;
    match seal::open(token, &context("answer", &challenge), &answer) {
        Some(said) => Ok(said),
        // Closed without an answer, as when it has too many connections: it says nothing about
        // whether the process has the key.
        None if answer.len() < SEALING_BYTES => Err(std::io::ErrorKind::UnexpectedEof.into()),
        // Something else was answered: the port is of another program now.
        None => Err(std::io::ErrorKind::InvalidData.into()),
    }
}

/// What the process of a session shares between the connections that it answers.
struct Held {
    token: Key,
    /// The key of the vault, until the session ends.
    key: Mutex<Option<Key>>,
    /// How many connections are being answered.
    busy: AtomicUsize,
}

/// Most connections answered at the same time. Whoever has no token is not answered, and
/// has little time to say something; this only bounds what they can keep busy.
const MOST_CONNECTIONS: usize = 64;

impl Held {
    fn key(&self) -> std::sync::MutexGuard<'_, Option<Key>> {
        self.key.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Forgets the key, and wakes up whoever waits for a connection at `address` to find
    /// that there is nothing left to do.
    fn end(&self, address: SocketAddr) {
        *self.key() = None;
        let _ = TcpStream::connect_timeout(&address, PATIENCE);
    }

    /// Answers one question.
    fn answer(&self, connection: &mut TcpStream, address: SocketAddr) -> std::io::Result<()> {
        connection.set_write_timeout(Some(PATIENCE))?;
        let mut question = [0u8; QUESTION_BYTES];
        read_before(connection, &mut question, Instant::now() + PATIENCE)?;
        let (challenge, asked) = question.split_at(CHALLENGE_BYTES);
        let Some(asked) = seal::open(&self.token, &context("question", challenge), asked) else {
            return Ok(()); // someone who does not have the token: not worth an answer
        };

        let ending = asked.as_slice() == [END];
        let said = match (asked.as_slice(), self.key().as_ref()) {
            ([GIVE_THE_KEY], Some(key)) => Zeroizing::new(key.to_vec()),
            ([END], _) => Zeroizing::new(b"ended".to_vec()),
            _ => return Ok(()),
        };
        if ending {
            // Before it is said: what is answered has to be true.
            self.end(address);
        }
        match seal::seal(&self.token, &context("answer", challenge), &said) {
            Ok(sealed) => connection.write_all(&sealed),
            Err(_) => Ok(()),
        }
    }
}

/// Fills `buffer` from `connection` before `deadline`. A time limit for each read would be
/// started again by every byte, and someone who sends them one by one could go on for ever.
fn read_before(connection: &mut TcpStream, buffer: &mut [u8], deadline: Instant) -> std::io::Result<()> {
    let mut filled = 0;
    while filled < buffer.len() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        connection.set_read_timeout(Some(left))?;
        match connection.read(&mut buffer[filled..])? {
            0 => return Err(std::io::ErrorKind::UnexpectedEof.into()),
            read => filled += read,
        }
    }
    Ok(())
}

/// Hands `key` out to whoever has the token, until `seconds` have passed or it is told to
/// end. The key is wiped before this returns.
///
/// Each connection is answered in a thread of its own, so that nobody can keep the owner of
/// the session from ending it by holding a connection open.
fn serve(listener: &TcpListener, token: Key, key: Key, seconds: u64) {
    let Ok(address) = listener.local_addr() else {
        return;
    };
    let held = Arc::new(Held { token, key: Mutex::new(Some(key)), busy: AtomicUsize::new(0) });

    // Two clocks: one that nobody can set back, and the one on the wall, which goes on while
    // the computer sleeps. The session ends with the first that says so.
    let (started, limit) = (Instant::now(), Duration::from_secs(seconds));
    let until = SystemTime::now() + limit;
    let timed = Arc::clone(&held);
    std::thread::spawn(move || {
        while started.elapsed() < limit && SystemTime::now() < until {
            std::thread::sleep(Duration::from_millis(500).min(limit.saturating_sub(started.elapsed())));
        }
        timed.end(address);
    });

    for connection in listener.incoming() {
        if held.key().is_none() {
            break;
        }
        let Ok(mut connection) = connection else {
            continue;
        };
        if held.busy.fetch_add(1, Ordering::SeqCst) >= MOST_CONNECTIONS {
            held.busy.fetch_sub(1, Ordering::SeqCst);
            continue; // closed without an answer
        }
        let answering = Arc::clone(&held);
        std::thread::spawn(move || {
            let _ = answering.answer(&mut connection, address);
            answering.busy.fetch_sub(1, Ordering::SeqCst);
        });
    }
    // The answer that says that the session ended may still be on its way.
    let patience = Instant::now() + PATIENCE;
    while held.busy.load(Ordering::SeqCst) > 0 && Instant::now() < patience {
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Body of the process that keeps the key: reads the token and the key from standard input,
/// says on standard output which port it listens on, and serves. Returns its exit code.
pub fn run_helper(seconds: u64) -> i32 {
    let mut received = Zeroizing::new(String::new());
    let secrets = std::io::stdin().take(4096).read_to_string(&mut received).ok().and_then(|_| {
        let mut lines = received.lines().map(|line| base64::decode(line).ok()?.try_into().ok().map(Zeroizing::new));
        Some((lines.next()??, lines.next()??))
    });
    let (Some((token, key)), true) = (secrets, (MIN_SECONDS..=MAX_SECONDS).contains(&seconds)) else {
        return 1;
    };
    drop(received);
    let Ok(listener) = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)) else {
        return 1;
    };
    let Ok(address) = listener.local_addr() else {
        return 1;
    };
    println!("{}", address.port());
    let _ = std::io::stdout().flush();
    serve(&listener, token, key, seconds);
    0
}

/// Starts a session of `seconds` for the vault, which this process has unlocked. One that
/// was open ends.
///
/// # Errors
///
/// [`AppError::Locked`] if the vault is not unlocked; [`AppError::Inconsistent`] if the
/// process that keeps the key cannot be started.
#[cfg(not(test))]
pub fn start(seconds: u64) -> AppResult<()> {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};

    let (key, id) = lock::unlocked_key()?;
    end()?;
    let failed = |reason: String| AppError::Inconsistent(format!("the session could not be started: {reason}"));

    let program = std::env::current_exe().map_err(|error| failed(error.to_string()))?;
    let mut command = Command::new(program);
    command
        .arg(HELPER_FLAG)
        .arg(seconds.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    lock::keep_from(&mut command);
    crate::app::clipboard::detach(&mut command);
    #[cfg(windows)]
    crate::app::clipboard::keep_standard_streams_out_of_children();

    let token: Key = Zeroizing::new(seal::random_bytes());
    let mut helper = command.spawn().map_err(|error| failed(error.to_string()))?;
    // The pipe is the only way that the key travels.
    let secrets = Zeroizing::new(format!("{}\n{}\n", base64::encode(token.as_slice()), base64::encode(key.as_slice())));
    let sent = helper.stdin.take().map(|mut pipe| pipe.write_all(secrets.as_bytes()));
    if !matches!(sent, Some(Ok(()))) {
        return Err(failed("the key could not be handed over".to_string()));
    }
    let mut said = String::new();
    if let Some(pipe) = helper.stdout.take() {
        let _ = BufReader::new(pipe).read_line(&mut said);
    }
    let port = said.trim().parse::<u16>().map_err(|_| failed("its process did not answer".to_string()))?;

    let until = crate::app::keyring::now() + seconds;
    let record = Record { version: 1, port, token: base64::encode(token.as_slice()), id, until };
    record.write().inspect_err(|_| {
        // Nobody could find it: it must not stay there with the key.
        let _ = record.ask(END);
    })
}

/// In unit tests no process is started: they serve the key from a thread.
#[cfg(test)]
pub fn start(_seconds: u64) -> AppResult<()> {
    Err(AppError::Inconsistent("a unit test does not start processes".to_string()))
}

/// Ends the session of the vault, if it has one. Returns whether there was one.
///
/// # Errors
///
/// [`AppError::Inconsistent`] if its process is there and does not answer: it may still have
/// the key, and it is not said that it does not.
pub fn end() -> AppResult<bool> {
    let Some(record) = Record::read()? else {
        // Whatever is stored there and cannot be read is of no use to anyone.
        Record::remove()?;
        return Ok(false);
    };
    // It may be busy with others, on purpose or not, but not for long: each one has little time.
    let mut asked = record.ask(END);
    let patience = Instant::now() + 2 * PATIENCE;
    while asked.as_ref().is_err_and(|error| !is_gone(error)) && !record.has_ended() && Instant::now() < patience {
        std::thread::sleep(Duration::from_millis(100));
        asked = record.ask(END);
    }
    let ended = match asked {
        Ok(_) => true,
        Err(error) if is_gone(&error) || record.has_ended() => false,
        Err(error) => {
            return Err(AppError::Inconsistent(format!(
                "the process that keeps the vault unlocked did not answer ({error}), and may still have its key: \
                 try again, or end the process called apppass"
            )))
        }
    };
    Record::remove()?;
    Ok(ended)
}

/// Unlocks the vault with its session, if it has one. Returns for how many more seconds it
/// lasts, or `None` if there is none that can be used, and the master password is needed.
pub fn attach() -> AppResult<Option<u64>> {
    let Some(record) = Record::read()? else {
        return Ok(None);
    };
    if record.has_ended() {
        Record::remove()?;
        return Ok(None);
    }
    let key = match record.ask(GIVE_THE_KEY) {
        Ok(key) => key,
        Err(error) if is_gone(&error) => {
            Record::remove()?;
            return Ok(None);
        }
        // It did not answer in time. It may still have the key, so what is known about it is
        // kept, for `end` to find it.
        Err(_) => return Ok(None),
    };
    let accepted = match <[u8; KEY_BYTES]>::try_from(key.as_slice()) {
        Ok(key) => lock::unlock_with_key(Zeroizing::new(key), &record.id)?,
        Err(_) => false,
    };
    if !accepted {
        // It is of a master password that was replaced: it has no reason to go on.
        end()?;
        return Ok(None);
    }
    Ok(Some(record.until.saturating_sub(crate::app::keyring::now())))
}

/// Whether the failure to ask a session says that its process is not there: nobody listens,
/// or another program does. A connection that is closed without an answer does not say it.
fn is_gone(error: &std::io::Error) -> bool {
    matches!(error.kind(), std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::InvalidData)
}

/// For how many more seconds the vault is unlocked, as far as is recorded.
pub fn seconds_left() -> AppResult<Option<u64>> {
    Ok(Record::read()?
        .filter(|record| !record.has_ended())
        .map(|record| record.until.saturating_sub(crate::app::keyring::now())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::index::Kind;
    use crate::app::keyring::{create_password, get_from_keyring};
    use crate::app::teststore::memory;

    const MASTER: &str = "correct horse battery staple";

    /// Serves `key` as the process of a session does, and records it as `start` does.
    fn a_session(key: Key, id: &str, seconds: u64) -> std::thread::JoinHandle<()> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let token: Key = Zeroizing::new(seal::random_bytes());
        let record = Record {
            version: 1,
            port: listener.local_addr().unwrap().port(),
            token: base64::encode(token.as_slice()),
            id: id.to_string(),
            until: crate::app::keyring::now() + seconds,
        };
        record.write().unwrap();
        std::thread::spawn(move || serve(&listener, token, key, seconds))
    }

    /// A protected vault with a password in it, locked, and its key.
    fn a_locked_vault() -> (Key, String) {
        memory::fresh();
        create_password("gmail", "gmail-s3cret", Kind::Custom).unwrap();
        lock::protect(MASTER).unwrap();
        let held = lock::unlocked_key().unwrap();
        lock::lock();
        held
    }

    #[test]
    fn a_session_unlocks_the_vault_without_the_master_password() {
        let (key, id) = a_locked_vault();
        assert_eq!(attach().unwrap(), None, "there is none yet");
        let process = a_session(key, &id, 60);

        assert!(attach().unwrap().is_some_and(|left| left <= 60));

        assert_eq!(get_from_keyring("gmail").unwrap(), "gmail-s3cret");
        assert!(end().unwrap());
        process.join().unwrap(); // the process ended: it was told to
    }

    #[test]
    fn a_session_that_was_ended_gives_nothing_and_is_not_recorded() {
        let (key, id) = a_locked_vault();
        let process = a_session(key, &id, 60);
        assert!(end().unwrap());
        process.join().unwrap();

        assert_eq!(attach().unwrap(), None);
        assert!(lock::is_locked().unwrap());
        assert!(!end().unwrap(), "there is none to end any more");
        assert!(!memory::users_of(META_SERVICE).contains(&RECORD_KEY.to_string()));
    }

    #[test]
    fn a_session_ends_by_itself_when_its_time_is_up() {
        let (key, id) = a_locked_vault();
        let started = Instant::now();
        let process = a_session(key, &id, 1);

        process.join().unwrap();

        assert!(started.elapsed() >= Duration::from_millis(900) && started.elapsed() < Duration::from_secs(4));
        assert_eq!(attach().unwrap(), None);
    }

    #[test]
    fn whoever_does_not_have_the_token_gets_nothing() {
        let (key, id) = a_locked_vault();
        let process = a_session(key, &id, 60);
        let port = Record::read().unwrap().unwrap().port;
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));

        let theirs: Key = Zeroizing::new(seal::random_bytes());
        assert!(ask(address, &theirs, GIVE_THE_KEY).is_err());
        assert!(ask(address, &theirs, END).is_err());
        // Something that is not even a question.
        let mut connection = TcpStream::connect(address).unwrap();
        connection.write_all(&[7; QUESTION_BYTES]).unwrap();
        let mut said = Vec::new();
        let _ = connection.read_to_end(&mut said);
        assert!(said.is_empty(), "{said:?}");

        assert!(attach().unwrap().is_some(), "and the session goes on");
        end().unwrap();
        process.join().unwrap();
    }

    #[test]
    fn an_answer_to_one_question_is_not_an_answer_to_another() {
        // Someone who recorded an answer and listens on the port afterwards.
        let token: Key = Zeroizing::new(seal::random_bytes());
        let recorded = seal::seal(&token, &context("answer", &[1; CHALLENGE_BYTES]), &[9; KEY_BYTES]).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let impostor = std::thread::spawn(move || {
            let (mut connection, _) = listener.accept().unwrap();
            let mut question = [0u8; QUESTION_BYTES];
            connection.read_exact(&mut question).unwrap();
            connection.write_all(&recorded).unwrap();
        });

        assert!(ask(address, &token, GIVE_THE_KEY).is_err());
        impostor.join().unwrap();
    }

    #[test]
    fn a_key_that_is_not_the_one_of_the_vault_is_not_accepted() {
        let (key, id) = a_locked_vault();
        // One that says it is called like the key of the vault, and is another.
        let theirs = a_session(Zeroizing::new(seal::random_bytes()), &id, 60);
        assert_eq!(attach().unwrap(), None);
        assert!(lock::is_locked().unwrap(), "the vault is left as it was");
        assert!(!memory::users_of(META_SERVICE).contains(&RECORD_KEY.to_string()));
        drop(theirs);

        // And the right one under the name of another, as after replacing the protection.
        let replaced = a_session(key, "another-id", 60);
        assert_eq!(attach().unwrap(), None);
        assert!(lock::is_locked().unwrap());
        drop(replaced);
    }

    #[test]
    fn destroying_a_vault_ends_its_session() {
        memory::fresh();
        crate::app::vaults::create("work").unwrap();
        crate::app::vaults::select("work").unwrap();
        lock::protect(MASTER).unwrap();
        let (key, id) = lock::unlocked_key().unwrap();
        let process = a_session(key, &id, 60);

        crate::app::vaults::destroy().unwrap();

        process.join().unwrap(); // it ended, and with it the last copy of the key
        assert!(memory::users_of("apppass-meta@work").is_empty());
    }

    #[test]
    fn changing_or_removing_the_master_password_ends_the_session_whoever_asks() {
        // In the shared code, and not in each interface, which is how one can forget it.
        let (key, id) = a_locked_vault();
        lock::unlock(MASTER).unwrap();
        let process = a_session(key, &id, 60);
        lock::change_master_password("another horse entirely").unwrap();
        process.join().unwrap();

        let (key, id) = lock::unlocked_key().unwrap();
        let process = a_session(key, &id, 60);
        lock::unprotect().unwrap();
        process.join().unwrap();
        assert!(!memory::users_of(META_SERVICE).contains(&RECORD_KEY.to_string()));
    }

    #[test]
    fn a_session_that_does_not_answer_is_not_forgotten() {
        // Its process may still have the key: saying that there is none, or losing what is
        // needed to end it, would leave the vault open without anybody knowing.
        let (_, id) = a_locked_vault();
        let deaf = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let record = Record {
            version: 1,
            port: deaf.local_addr().unwrap().port(),
            token: base64::encode(&seal::random_bytes::<KEY_BYTES>()),
            id,
            until: crate::app::keyring::now() + 60,
        };
        record.write().unwrap();

        assert_eq!(attach().unwrap(), None, "the master password is asked for");
        assert!(matches!(end(), Err(AppError::Inconsistent(_))), "and ending it does not say that it did");
        assert!(memory::users_of(META_SERVICE).contains(&RECORD_KEY.to_string()), "it was forgotten");
    }

    #[test]
    fn a_session_that_is_too_busy_to_answer_is_not_said_to_have_ended() {
        // Someone keeps as many connections as it takes, so that the one that ends it is
        // closed without an answer: its process still has the key.
        let (_, id) = a_locked_vault();
        let busy = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let record = Record {
            version: 1,
            port: busy.local_addr().unwrap().port(),
            token: base64::encode(&seal::random_bytes::<KEY_BYTES>()),
            id,
            until: crate::app::keyring::now() + 60,
        };
        record.write().unwrap();
        std::thread::spawn(move || busy.incoming().for_each(drop)); // closes every one at once

        assert_eq!(attach().unwrap(), None);
        assert!(matches!(end(), Err(AppError::Inconsistent(_))), "it said that the vault was locked");
        assert!(memory::users_of(META_SERVICE).contains(&RECORD_KEY.to_string()), "it was forgotten");
    }

    #[test]
    fn ending_a_session_waits_for_a_moment_in_which_it_can_answer() {
        let (key, id) = a_locked_vault();
        let process = a_session(key, &id, 60);
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, Record::read().unwrap().unwrap().port));
        // More than it answers at the same time, which it lets go of after a while.
        let crowd: Vec<TcpStream> =
            (0..MOST_CONNECTIONS + 8).filter_map(|_| TcpStream::connect(address).ok()).collect();

        assert!(end().unwrap());

        process.join().unwrap();
        drop(crowd);
    }

    #[test]
    fn a_key_that_is_not_accepted_ends_its_session() {
        let (key, _) = a_locked_vault();
        let process = a_session(key, "another-id", 60);

        assert_eq!(attach().unwrap(), None);

        process.join().unwrap(); // the process ended, instead of going on with nobody knowing
    }

    #[test]
    fn nobody_keeps_a_session_from_ending_by_holding_connections_open() {
        let (key, id) = a_locked_vault();
        let process = a_session(key, &id, 60);
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, Record::read().unwrap().unwrap().port));
        // Several that say nothing, and one that sends a byte now and then.
        let _silent: Vec<TcpStream> = (0..8).map(|_| TcpStream::connect(address).unwrap()).collect();
        let mut slow = TcpStream::connect(address).unwrap();
        slow.write_all(&[1]).unwrap();

        let started = Instant::now();
        assert!(end().unwrap());

        assert!(started.elapsed() < Duration::from_millis(1000), "it waited for the others");
        process.join().unwrap();
        assert!(started.elapsed() < Duration::from_secs(4));
    }
}
