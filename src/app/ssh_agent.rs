//! The agent that `ssh` asks to sign: `apppass ssh-agent`.
//!
//! `ssh`, and what uses it, looks in the variable [`ADDRESS_VARIABLE`] for whom to ask. There
//! is a socket there, or a named pipe on Windows, that only the user can open; what is said
//! through it is in `app::ssh`. The keys are in the memory of this process and never leave it:
//! who asks gets signatures.
//!
//! # What it costs
//!
//! While the agent is there, any program that runs as the user can ask it for signatures, and
//! so go wherever the keys open. It is what every SSH agent does, and the reasons why this one
//! has only the keys that it is told, ends with the program that it was started for, and forgets
//! the keys when nothing has been signed for the time of the auto-lock.

use crate::app::display::printable;
use crate::app::error::{AppError, AppResult};
use crate::app::password::random_alphanumeric;
use crate::app::run;
use crate::app::ssh::{Keys, FAILURE};
use std::ffi::OsString;
use std::io::{Read, Write};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

/// Where `ssh` looks for the address of its agent.
pub const ADDRESS_VARIABLE: &str = "SSH_AUTH_SOCK";

/// The longest message that is read, which is what the agent of OpenSSH reads.
const LONGEST: usize = 256 * 1024;

/// What answers: the keys, until they are forgotten.
pub struct Agent {
    held: Mutex<Held>,
    limit: Option<Duration>,
    says_what_it_signs: bool,
}

struct Held {
    keys: Option<Keys>,
    /// When something was last signed, by two clocks: one that nobody can set back, and the one
    /// on the wall, which goes on while the computer sleeps.
    used: (Instant, SystemTime),
}

impl Agent {
    /// An agent that has `keys` until nothing is signed for `limit`. `says_what_it_signs` is for
    /// when nothing else is using the terminal.
    pub fn new(keys: Keys, limit: Option<Duration>, says_what_it_signs: bool) -> Self {
        let held = Held { keys: Some(keys), used: (Instant::now(), SystemTime::now()) };
        Self { held: Mutex::new(held), limit, says_what_it_signs }
    }

    fn held(&self) -> MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// For how long the keys are still there if nothing is signed; `None` if there is no limit.
    /// They are forgotten here when it is over.
    fn left(&self, held: &mut Held) -> Option<Duration> {
        let limit = self.limit?;
        let (steady, wall) = held.used;
        let unused = steady.elapsed().max(wall.elapsed().unwrap_or_default());
        let left = limit.saturating_sub(unused);
        if left.is_zero() {
            held.keys = None;
        }
        Some(left)
    }

    /// Waits until the keys are forgotten, which without a limit is never, or until `stop`.
    pub fn wait_until_unused(&self, stop: &AtomicBool) {
        // Not all of it at once: the clock on the wall may jump.
        let step = Duration::from_millis(250);
        while !stop.load(Ordering::Relaxed) {
            let left = self.left(&mut self.held());
            match left {
                Some(Duration::ZERO) => return,
                left => std::thread::sleep(left.map_or(step, |left| left.min(step))),
            }
        }
    }

    /// Forgets the keys now: nothing else is signed.
    pub fn forget(&self) {
        self.held().keys = None;
    }

    fn answer(&self, message: &[u8]) -> Vec<u8> {
        let mut held = self.held();
        self.left(&mut held);
        let Some(keys) = &held.keys else {
            return vec![FAILURE];
        };
        let (answer, signed_with) = keys.answer(message);
        let Some(name) = signed_with else {
            return answer;
        };
        if self.says_what_it_signs {
            eprintln!("Signed with the key of '{}'.", printable(name));
        }
        held.used = (Instant::now(), SystemTime::now());
        answer
    }

    /// Answers to what is asked through `connection` until the other side goes, or says
    /// something that cannot be a message.
    fn serve(&self, connection: &mut (impl Read + Write)) {
        let mut length = [0; 4];
        while connection.read_exact(&mut length).is_ok() {
            let length = u32::from_be_bytes(length) as usize;
            if length == 0 || length > LONGEST {
                return;
            }
            let mut message = vec![0; length];
            if connection.read_exact(&mut message).is_err() {
                return;
            }
            let answer = self.answer(&message);
            let framed = [&(answer.len() as u32).to_be_bytes()[..], &answer].concat();
            if connection.write_all(&framed).is_err() {
                return;
            }
        }
    }
}

/// Something that becomes true when the user presses Ctrl-C or the process is told to end, so
/// that the socket is not left behind. On Windows there is nothing to leave: the pipe is gone
/// with the process.
///
/// # Errors
///
/// [`AppError::Inconsistent`] if the system does not let it be known.
pub fn interruptions() -> AppResult<Arc<AtomicBool>> {
    let interrupted = Arc::new(AtomicBool::new(false));
    #[cfg(unix)]
    for signal in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM, signal_hook::consts::SIGHUP] {
        signal_hook::flag::register(signal, Arc::clone(&interrupted))
            .map_err(|error| AppError::Inconsistent(format!("Ctrl-C could not be attended to: {error}")))?;
    }
    Ok(interrupted)
}

/// The command that runs `program` with `arguments` and with the agent at `place`.
///
/// # Errors
///
/// [`AppError::File`] if there is no such program.
pub fn command(program: &OsString, arguments: &[OsString], place: &Place) -> AppResult<Command> {
    let path = std::env::var_os("PATH");
    // The `ssh` that comes with Git cannot open a pipe: the one of the system goes first. Git
    // puts its own before any other, and has to be told.
    #[cfg(windows)]
    let (path, git_ssh) = match openssh_of_the_system() {
        Some(folder) => {
            let others = path.iter().flat_map(std::env::split_paths).collect::<Vec<_>>();
            let joined = std::env::join_paths(std::iter::once(folder.clone()).chain(others)).ok();
            // It is a shell that reads it, to which '\\' is something else.
            let ssh = folder.join("ssh.exe").to_string_lossy().replace('\\', "/");
            (joined.or(path), Some(format!("'{ssh}'")))
        }
        None => (path, None),
    };
    let mut command = run::command_found_in(path.clone(), program, arguments, &[])?;
    command.env(ADDRESS_VARIABLE, &place.address);
    #[cfg(windows)]
    {
        if let Some(path) = path {
            command.env("PATH", path);
        }
        let chosen = ["GIT_SSH_COMMAND", "GIT_SSH"].iter().any(|variable| std::env::var_os(variable).is_some());
        if let Some(ssh) = git_ssh.filter(|_| !chosen) {
            command.env("GIT_SSH_COMMAND", ssh);
        }
    }
    Ok(command)
}

/// The folder of the OpenSSH that comes with Windows, if it is there.
#[cfg(windows)]
fn openssh_of_the_system() -> Option<std::path::PathBuf> {
    let system = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    let folder = std::path::Path::new(&system).join("System32").join("OpenSSH");
    folder.join("ssh.exe").is_file().then_some(folder)
}

/// Where an agent is asked. On Unix the socket is removed when this is dropped.
pub struct Place {
    /// What [`ADDRESS_VARIABLE`] has to say.
    pub address: String,
    #[cfg(unix)]
    folder: std::path::PathBuf,
}

/// Makes a place that only the user can open, where `agent` answers from now on, to each
/// connection in a thread of its own.
///
/// # Errors
///
/// [`AppError::File`] if it cannot be made.
#[cfg(unix)]
pub fn open(agent: Arc<Agent>) -> AppResult<Place> {
    use std::os::unix::fs::DirBuilderExt;
    use std::os::unix::net::UnixListener;

    // The folder is what keeps the others out: not every system looks at who can use a socket.
    let folder = std::env::temp_dir().join(format!("apppass-ssh-{}", random_alphanumeric(16)));
    let failed = |error| AppError::file(&folder.to_string_lossy(), error);
    std::fs::DirBuilder::new().mode(0o700).create(&folder).map_err(failed)?;
    let socket = folder.join("agent");
    // From here on it is removed, whatever happens.
    let place = Place { address: socket.to_string_lossy().into_owned(), folder: folder.clone() };
    let listener = UnixListener::bind(&socket).map_err(failed)?;
    attend(agent, move || listener.accept().map(|(connection, _)| connection));
    Ok(place)
}

#[cfg(unix)]
impl Drop for Place {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.folder.join("agent"));
        let _ = std::fs::remove_dir(&self.folder);
    }
}

/// Makes a named pipe that only the user can open, where `agent` answers from now on, to each
/// connection in a thread of its own.
///
/// # Errors
///
/// [`AppError::File`] if it cannot be made.
#[cfg(windows)]
pub fn open(agent: Arc<Agent>) -> AppResult<Place> {
    use interprocess::os::windows::named_pipe::{pipe_mode::Bytes, PipeListenerOptions};
    use interprocess::os::windows::security_descriptor::SecurityDescriptor;
    use interprocess::os::windows::ToWtf16;

    let address = format!(r"\\.\pipe\apppass-ssh-{}", random_alphanumeric(32));
    let failed = |error| AppError::file(&address, error);
    // Everything for its owner and nothing for anyone else. What a pipe has if nothing is said
    // lets every user of the computer read from it.
    let only_the_owner = "D:P(A;;GA;;;OW)".to_wtf_16().expect("it has no zeros");
    let listener = PipeListenerOptions::new()
        .path(address.as_str())
        .security_descriptor(Some(SecurityDescriptor::deserialize(&only_the_owner).map_err(failed)?))
        .create_duplex::<Bytes>()
        .map_err(failed)?;
    attend(agent, move || listener.accept());
    Ok(Place { address })
}

/// Answers, from another thread, to the connections that `accept` gives.
fn attend<C: Read + Write + Send + 'static>(
    agent: Arc<Agent>,
    accept: impl Fn() -> std::io::Result<C> + Send + 'static,
) {
    std::thread::spawn(move || loop {
        match accept() {
            Ok(mut connection) => {
                let agent = Arc::clone(&agent);
                std::thread::spawn(move || agent.serve(&mut connection));
            }
            // It may be that there are too many files open: a moment later there are not.
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::index::Kind;
    use crate::app::keyring::create_password;
    use crate::app::ssh;
    use crate::app::teststore::memory;
    use ssh_key::PublicKey;
    use std::time::Instant;

    /// An agent with a key, and what is asked for something to be signed with it.
    fn agent_with(limit: Option<Duration>) -> (Arc<Agent>, Vec<u8>) {
        memory::fresh();
        create_password("github", "s3cret-enough", Kind::Custom).unwrap();
        let public = PublicKey::from_openssh(&ssh::create("github", None).unwrap()).unwrap().to_bytes().unwrap();
        let string = |value: &[u8]| [&(value.len() as u32).to_be_bytes()[..], value].concat();
        let request = [&[13][..], &string(&public), &string(b"data"), &[0; 4]].concat();
        (Arc::new(Agent::new(Keys::of(&[]).unwrap().0, limit, false)), request)
    }

    /// A connection that was made by someone who says `said` and goes.
    struct Said {
        said: std::io::Cursor<Vec<u8>>,
        answered: Vec<u8>,
    }

    impl Read for Said {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            // As it comes from a pipe: not all at once.
            let most = buffer.len().min(3);
            self.said.read(&mut buffer[..most])
        }
    }

    impl Write for Said {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.answered.write(bytes)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn framed(message: &[u8]) -> Vec<u8> {
        [&(message.len() as u32).to_be_bytes()[..], message].concat()
    }

    /// The number of each answer that `agent` gives to what is said in one connection.
    fn answers(agent: &Agent, said: Vec<u8>) -> Vec<u8> {
        let mut connection = Said { said: std::io::Cursor::new(said), answered: Vec::new() };
        agent.serve(&mut connection);
        let (mut rest, mut kinds) = (&connection.answered[..], Vec::new());
        while let Some((length, more)) = rest.split_first_chunk::<4>() {
            let (answer, after) = more.split_at(u32::from_be_bytes(*length) as usize);
            kinds.push(answer[0]);
            rest = after;
        }
        kinds
    }

    #[test]
    fn a_connection_asks_as_many_things_as_it_wants() {
        let (agent, sign) = agent_with(None);
        let said = [framed(&[11]), framed(&sign), framed(&[99]), framed(&[11])].concat();
        assert_eq!(answers(&agent, said), [12, 14, 5, 12]);
    }

    #[test]
    fn a_message_that_is_cut_short_empty_or_too_long_ends_the_connection() {
        let (agent, sign) = agent_with(None);
        let mut cut = framed(&sign);
        cut.pop();
        for said in [cut, framed(&[]), 0xFFFF_FFFF_u32.to_be_bytes().to_vec(), vec![0, 0], Vec::new()] {
            assert_eq!(answers(&agent, [framed(&[11]), said].concat()), [12]);
        }
    }

    #[test]
    fn the_keys_are_forgotten_when_nothing_was_signed_for_a_while() {
        let (agent, sign) = agent_with(Some(Duration::from_millis(400)));
        let started = Instant::now();
        std::thread::sleep(Duration::from_millis(250));
        assert_eq!(answers(&agent, framed(&sign)), [14], "it starts to count again");

        agent.wait_until_unused(&AtomicBool::new(false));

        assert!(started.elapsed() >= Duration::from_millis(650), "{:?}", started.elapsed());
        assert_eq!(answers(&agent, [framed(&[11]), framed(&sign)].concat()), [5, 5]);
    }

    #[test]
    fn to_look_at_which_keys_there_are_is_not_to_use_them() {
        let (agent, sign) = agent_with(Some(Duration::from_millis(300)));
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(answers(&agent, framed(&[11])), [12]);
        std::thread::sleep(Duration::from_millis(200));
        // Nobody was waiting: it is found out when it is asked.
        assert_eq!(answers(&agent, framed(&sign)), [5]);
    }

    #[cfg(unix)]
    fn connect(address: &str) -> std::io::Result<impl Read + Write> {
        std::os::unix::net::UnixStream::connect(address)
    }

    #[cfg(windows)]
    fn connect(address: &str) -> std::io::Result<impl Read + Write> {
        // Between one connection and the next there is a moment without a pipe to open, which
        // a client waits for.
        const ALL_PIPES_ARE_BUSY: i32 = 231;
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            match std::fs::File::options().read(true).write(true).open(address) {
                Err(error) if error.raw_os_error() == Some(ALL_PIPES_ARE_BUSY) && Instant::now() < until => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                opened => return opened,
            }
        }
    }

    #[test]
    fn it_is_asked_at_its_address_by_several_at_once() {
        let (agent, sign) = agent_with(None);
        let place = open(agent).unwrap();

        // One that says nothing does not make the others wait.
        let _silent = connect(&place.address).unwrap();
        for _ in 0..3 {
            let mut connection = connect(&place.address).unwrap();
            connection.write_all(&framed(&sign)).unwrap();
            let mut start = [0; 5];
            connection.read_exact(&mut start).unwrap();
            assert_eq!(start[4], 14);
        }
    }

    #[cfg(unix)]
    #[test]
    fn only_the_user_can_reach_the_socket_and_it_is_not_left_behind() {
        use std::os::unix::fs::PermissionsExt;
        let place = open(agent_with(None).0).unwrap();
        let folder = std::path::Path::new(&place.address).parent().unwrap().to_path_buf();
        assert_eq!(std::fs::metadata(&folder).unwrap().permissions().mode() & 0o777, 0o700);
        drop(place);
        assert!(!folder.exists());
    }
}
