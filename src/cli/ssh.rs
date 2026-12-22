//! `apppass ssh-key` and `apppass ssh-agent`.

use super::output::{at_a_terminal, confirmed, describe_time, read_passphrase};
use crate::app::display::printable;
use crate::app::error::{AppError, AppResult};
use crate::app::limits::configured_auto_lock;
use crate::app::ssh::{self, Keys};
use crate::app::ssh_agent::{self, Agent, ADDRESS_VARIABLE};
use crate::app::{lock, run};
use std::ffi::OsString;
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

/// `apppass ssh-key`: makes a key for `name`, keeps one that there was or shows its public half.
/// All that is printed is the line with the public half, which is what a script wants.
pub(super) fn manage_key(
    action: &str,
    name: &str,
    comment: Option<&str>,
    file: Option<&str>,
    assume_yes: bool,
) -> AppResult<()> {
    let line = match (action, file) {
        ("new", _) => ssh::create(name, comment)?,
        ("add", Some(file)) => {
            let text = Zeroizing::new(std::fs::read_to_string(file).map_err(|error| AppError::file(file, error))?);
            ssh::add(name, &text, || {
                let question = "The key has a passphrase in its file, and this vault has no master password: here \
                                it will be protected by the credential store of your system alone. Keep it?";
                if !lock::is_protected()? && !confirmed(question, assume_yes)? {
                    return Err(AppError::InvalidInput("the key was not kept".to_string()));
                }
                read_passphrase("Passphrase of the key").map(Zeroizing::new)
            })?
        }
        _ => ssh::public(name)?,
    };
    println!("{line}");
    if at_a_terminal() && action == "add" {
        eprintln!(
            "The key is in the vault. Its file is still there: delete it once you have seen that this one works."
        );
    }
    if at_a_terminal() && action != "public" {
        eprintln!("That line is what a server or a site wants. To use the key: apppass ssh-agent -- ssh SERVER");
    }
    Ok(())
}

/// `apppass ssh-agent`: signs with the keys of `names`, or with all if there are no names, for
/// `program`, or for whoever is told the address if there is none. The vault has to be open.
/// Returns the exit code to end with.
pub(super) fn attend(names: &[String], limit: Option<Duration>, program: &[OsString]) -> AppResult<i32> {
    let limit = limit.or_else(configured_auto_lock);
    let (keys, left_out) = Keys::of(names)?;
    // The keys are all that is needed from here on, and this may last.
    lock::forget();
    for name in left_out {
        eprintln!("Warning: what '{}' has as its SSH key is not one, and it is left out.", printable(&name));
    }
    let of = keys.names().iter().map(|name| printable(name).into_owned()).collect::<Vec<_>>().join(", ");
    let agent = Arc::new(Agent::new(keys, limit, program.is_empty()));
    let place = ssh_agent::open(Arc::clone(&agent))?;
    let until = limit.map_or_else(String::new, |limit| {
        format!(", or until nothing is signed for {}", describe_time(limit.as_secs()))
    });

    let Some((name, arguments)) = program.split_first() else {
        println!("{ADDRESS_VARIABLE}={}", place.address);
        std::io::stdout().flush().ok();
        if at_a_terminal() {
            eprintln!("Signing with the keys of: {of}");
            eprintln!("Set that variable where you use ssh. The agent is there until you press Ctrl-C{until}.");
        }
        let interrupted = ssh_agent::interruptions()?;
        agent.wait_until_unused(&interrupted);
        agent.forget();
        return Ok(0);
    };
    let command = ssh_agent::command(name, arguments, &place)?;
    if at_a_terminal() {
        eprintln!(
            "Signing with the keys of: {of}. The agent is there until {} ends{until}.",
            printable(&name.to_string_lossy())
        );
    }
    // It forgets the keys on time though nobody asks. Nothing waits for it: it ends with the
    // process.
    let watching = Arc::clone(&agent);
    std::thread::spawn(move || watching.wait_until_unused(&Default::default()));
    let ended = run::run_beside(command);
    agent.forget();
    ended
}
