//! Passwords for Git: `apppass git-credential`, a credential helper.
//!
//! When Git needs a user name and a password for a server it asks its credential helpers. It
//! runs one with an operation, `get`, `store` or `erase`, and writes what it knows on its
//! standard input, one `name=value` on each line, and `get` answers in the same way. See
//! `git help credentials`.
//!
//! **Only the entries with the tag `git` are used**, for reading as much as for writing. What
//! Git needs is usually a token and not the password of the account, and when a server
//! refuses what it was given Git asks its helpers to erase it: without the tag, a visit to
//! the wrong repository could give away, replace or delete the password of the site.
//!
//! What Git asks to erase goes to the trash, from where it can be restored.

use crate::app::details::Details;
use crate::app::display::is_unsafe_to_print;
use crate::app::error::{AppError, AppResult};
use crate::app::foreign::tell_apart;
use crate::app::index::{Kind, Record};
use crate::app::keyring::{
    create_password_with_details, get_from_keyring, move_to_trash, now, records, replace_password,
};
use zeroize::Zeroizing;

/// The tag of the entries that Git may use.
pub const TAG: &str = "git";

/// More than Git ever writes.
const MOST_BYTES: u64 = 64 * 1024;

/// What Git says about the credential it wants, has or does not want any more.
#[derive(Default)]
pub struct Request {
    protocol: String,
    host: String,
    path: String,
    username: String,
    password: Zeroizing<String>,
    /// Whether the password stops being good by itself after a time.
    expires: bool,
}

impl Request {
    /// Reads what Git writes.
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidInput`] if it does not say which server it is about.
    pub fn read(input: impl std::io::Read) -> AppResult<Self> {
        use std::io::Read;
        let mut text = Zeroizing::new(String::new());
        input.take(MOST_BYTES).read_to_string(&mut text).map_err(|error| AppError::file("standard input", error))?;
        let mut request = Self::default();
        for line in text.lines().take_while(|line| !line.is_empty()) {
            let Some((name, value)) = line.split_once('=') else {
                continue;
            };
            match name {
                "protocol" => request.protocol = value.to_ascii_lowercase(),
                "host" => request.host = value.to_ascii_lowercase(),
                "path" => request.path = value.trim_matches('/').to_string(),
                "username" => request.username = value.to_string(),
                "password" => request.password = Zeroizing::new(value.to_string()),
                "password_expiry_utc" => request.expires = true,
                // Git adds more with time, and says that they are to be ignored.
                _ => {}
            }
        }
        if request.protocol.is_empty() || request.host.is_empty() {
            return Err(AppError::InvalidInput(
                "Git did not say which server it needs a password for: this command is for Git to run".to_string(),
            ));
        }
        Ok(request)
    }

    /// The address of the server, as it is recorded in a new entry.
    fn url(&self) -> String {
        let path = if self.path.is_empty() { String::new() } else { format!("/{}", self.path) };
        format!("{}://{}{path}", self.protocol, self.host)
    }

    /// Whether `record` is a credential for this server and, if Git says who, for that user.
    ///
    /// The protocol and the port count: what is for `https` is not sent over `http`, where
    /// anyone on the way can read it.
    fn matches(&self, record: &Record) -> bool {
        let details = &record.details;
        if !details.tags.iter().any(|tag| tag.eq_ignore_ascii_case(TAG)) || record.is_expired(now()) {
            return false;
        }
        let Some((protocol, rest)) = details.url.split_once("://") else {
            return false;
        };
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
        let host = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
        let path = path.trim_matches('/');
        // An entry that has a path is for that repository or for those under it, and for no
        // other. Unless it is told to, Git leaves the path out, and then it is not known
        // whether it is for this one.
        let same_path = path.is_empty()
            || (self.has_a_plain_path()
                && self.path.strip_prefix(path).is_some_and(|rest| rest.is_empty() || rest.starts_with('/')));
        protocol.eq_ignore_ascii_case(&self.protocol)
            && host.eq_ignore_ascii_case(&self.host)
            && same_path
            && (self.username.is_empty() || details.username.is_empty() || details.username == self.username)
    }

    /// Whether the path says where it goes just by reading it. One that goes up, however it is
    /// written, ends up somewhere else once the server or the library that sends it has
    /// followed it: `mine/../theirs` starts like what is mine and is not.
    fn has_a_plain_path(&self) -> bool {
        let written = self.path.to_ascii_lowercase().replace("%2e", ".");
        !written.is_empty()
            && !["%2f", "%5c", "\\", "//"].iter().any(|odd| written.contains(odd))
            && !written.split('/').any(|part| matches!(part, "." | ".."))
    }

    /// Whether `record` would be for this request if Git had said which repository it is about.
    fn lacks_a_path_for(&self, record: &Record) -> bool {
        let path = record.details.url.split_once("://").and_then(|(_, rest)| rest.split_once('/'));
        match path.map(|(_, path)| path.trim_matches('/')) {
            Some(path) if !path.is_empty() && self.path.is_empty() => {
                Self { path: path.to_string(), ..self.without_password() }.matches(record)
            }
            _ => false,
        }
    }

    fn without_password(&self) -> Self {
        Self {
            protocol: self.protocol.clone(),
            host: self.host.clone(),
            path: self.path.clone(),
            username: self.username.clone(),
            password: Zeroizing::default(),
            expires: self.expires,
        }
    }

    /// The entries for this request, the most specific ones alone if some are more so.
    fn entries(&self) -> AppResult<Vec<Record>> {
        let mut found: Vec<Record> = records()?.into_iter().filter(|record| self.matches(record)).collect();
        let exact = |record: &Record| !self.username.is_empty() && record.details.username == self.username;
        if found.iter().any(exact) {
            found.retain(exact);
        }
        Ok(found)
    }
}

/// What to answer to Git, line by line. Nothing if there is no entry for it, and then Git
/// goes on to its other helpers and to asking the user.
///
/// # Errors
///
/// [`AppError::InvalidInput`] if there are several and it cannot be told which one, or if
/// what is stored cannot be written in the format of Git.
pub fn get(request: &Request) -> AppResult<Option<Zeroizing<String>>> {
    let found = request.entries()?;
    let record = match found.as_slice() {
        [] => {
            // It is there, and it is not given: that has to be said, or nobody would know why.
            return match records()?.iter().find(|record| request.lacks_a_path_for(record)) {
                Some(record) => Err(AppError::InvalidInput(format!(
                    "'{}' is only for {}, and Git does not say which repository it is asking about: \
                     `git config --global credential.useHttpPath true` makes it say it",
                    crate::app::display::printable(&record.name),
                    crate::app::display::printable(&record.details.url)
                ))),
                None => Ok(None),
            };
        }
        [record] => record,
        several => {
            let users: Vec<&str> = several.iter().map(|record| record.details.username.as_str()).collect();
            return Err(AppError::InvalidInput(format!(
                "there are {} accounts for {}: say which one with its user name in the address, as in \
                 {}://USER@{} ({})",
                several.len(),
                request.host,
                request.protocol,
                request.host,
                users.iter().map(|user| crate::app::display::printable(user)).collect::<Vec<_>>().join(", ")
            )));
        }
    };
    let password = Zeroizing::new(get_from_keyring(&record.name)?);
    let username = if record.details.username.is_empty() { &request.username } else { &record.details.username };
    // A line break would let what is stored say something else to Git.
    if [username.as_str(), password.as_str()].iter().any(|value| value.contains(['\n', '\r', '\0'])) {
        return Err(AppError::InvalidInput("what is stored cannot be given to Git: it has a line break".to_string()));
    }
    let mut answer = Zeroizing::new(String::new());
    if !username.is_empty() {
        answer.push_str(&format!("username={username}\n"));
    }
    answer.push_str(&format!("password={}\n", password.as_str()));
    Ok(Some(answer))
}

/// Keeps a credential that a server has accepted: in the entry it came from, in place of the
/// password that was there, or in a new entry with the tag `git`. Returns the name of the
/// entry if something changed.
pub fn store(request: &Request) -> AppResult<Option<String>> {
    // One that stops being good by itself is not worth keeping.
    if request.password.is_empty() || request.username.is_empty() || request.expires {
        return Ok(None);
    }
    let found = request.entries()?;
    for record in &found {
        if get_from_keyring(&record.name).map(Zeroizing::new).is_ok_and(|known| *known == *request.password) {
            return Ok(None); // it is the one that `get` gave
        }
    }
    match found.as_slice() {
        [record] if record.details.username == request.username => {
            replace_password(&record.name, &request.password, Kind::Custom)?;
            Ok(Some(record.name.clone()))
        }
        _ => {
            let taken = records()?.into_iter().map(|record| record.name).collect();
            let host: String = request.host.chars().filter(|letter| !is_unsafe_to_print(*letter)).collect();
            let name = tell_apart(&host, &request.username, &taken);
            let details = Details {
                username: request.username.clone(),
                url: request.url(),
                tags: vec![TAG.to_string()],
                ..Details::default()
            };
            create_password_with_details(&name, &request.password, Kind::Custom, details)?;
            Ok(Some(name))
        }
    }
}

/// Moves to the trash a credential that a server has refused. Returns the name of the entry.
///
/// Git says which password it was. If it is not the one in the vault, that one is another,
/// and stays; and if Git does not say it, which old versions do not, nothing is done.
pub fn erase(request: &Request) -> AppResult<Option<String>> {
    if request.password.is_empty() {
        return Ok(None);
    }
    for record in request.entries()? {
        if *Zeroizing::new(get_from_keyring(&record.name)?) == *request.password {
            move_to_trash(&record.name)?;
            return Ok(Some(record.name));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::keyring::{create_password, previous_password, record_for, trash};
    use crate::app::teststore::memory;

    fn request(lines: &str) -> Request {
        Request::read(lines.as_bytes()).unwrap()
    }

    fn entry(name: &str, password: &str, url: &str, username: &str, tags: &[&str]) {
        let details = Details {
            username: username.into(),
            url: url.into(),
            tags: tags.iter().map(|tag| tag.to_string()).collect(),
            ..Details::default()
        };
        create_password_with_details(name, password, Kind::Custom, details).unwrap();
    }

    fn answer(lines: &str) -> Option<String> {
        get(&request(lines)).unwrap().map(|answer| answer.to_string())
    }

    const GITHUB: &str = "protocol=https\nhost=github.com\n";

    #[test]
    fn git_gets_the_token_of_the_server_it_asks_about() {
        memory::fresh();
        entry("github token", "tok-1", "https://github.com", "octocat", &["work", "Git"]);
        entry("gitlab token", "tok-2", "https://me@gitlab.com:8443/group", "me", &["git"]);

        assert_eq!(answer(GITHUB).as_deref(), Some("username=octocat\npassword=tok-1\n"));
        assert_eq!(
            answer("protocol=https\nhost=GitLab.com:8443\npath=group/project.git\nwwwauth[]=Basic\n\nignored=1\n"),
            Some("username=me\npassword=tok-2\n".to_string())
        );
        for other in [
            "protocol=http\nhost=github.com\n",
            "protocol=https\nhost=gist.github.com\n",
            "protocol=https\nhost=github.com.evil.example\n",
            "protocol=https\nhost=github.com:444\n",
            "protocol=https\nhost=gitlab.com:8443\npath=groups/project.git\n",
            "protocol=https\nhost=github.com\nusername=someone-else\n",
        ] {
            assert_eq!(answer(other), None, "{other}");
        }
    }

    #[test]
    fn a_token_for_one_repository_is_not_given_for_another() {
        memory::fresh();
        entry("team token", "tok-1", "https://github.com/team/", "octocat", &["git"]);
        let asks = |path: &str| get(&request(&format!("{GITHUB}path={path}\n")));

        for path in ["team", "team/project.git", "team/a/b"] {
            assert!(asks(path).unwrap().is_some(), "{path}");
        }
        for path in [
            "teammates/project.git",
            "other/project.git",
            "team/../other/project.git",
            "team/%2e%2E/other/project.git",
            "team/.%2e/other",
            "team%2f..%2fother",
            "team//../other",
            "team\\..\\other",
            "./team/project.git",
        ] {
            assert!(asks(path).unwrap().is_none(), "{path}");
        }
        // Git does not say the path unless it is told to: it is not given, and it is said why.
        match get(&request(GITHUB)) {
            Err(AppError::InvalidInput(why)) => assert!(why.contains("useHttpPath"), "{why}"),
            other => panic!("{:?}", other.map(|answer| answer.is_some())),
        }
        // Nor is it replaced by what is accepted for the whole server.
        let accepted = request(&format!("{GITHUB}username=octocat\npassword=tok-2\n"));
        assert_eq!(store(&accepted).unwrap().as_deref(), Some("github.com"));
        assert_eq!(get_from_keyring("team token").unwrap(), "tok-1");
    }

    #[test]
    fn an_entry_without_the_tag_is_not_given_replaced_or_erased() {
        memory::fresh();
        entry("github", "the password of the site", "https://github.com", "octocat", &[]);

        assert_eq!(answer(GITHUB), None);
        let accepted = request(&format!("{GITHUB}username=octocat\npassword=tok-1\n"));
        assert_eq!(store(&accepted).unwrap().as_deref(), Some("github.com"), "it is kept apart");
        let refused = request(&format!("{GITHUB}username=octocat\npassword=the password of the site\n"));
        assert_eq!(erase(&refused).unwrap(), None);

        assert_eq!(get_from_keyring("github").unwrap(), "the password of the site");
        assert!(trash().unwrap().is_empty());
    }

    #[test]
    fn what_a_server_accepted_is_kept_once_and_replaced_when_it_changes() {
        memory::fresh();
        create_password("github.com", "something else", Kind::Custom).unwrap();
        let accepted = |password: &str| request(&format!("{GITHUB}username=octocat\npassword={password}\n"));

        let name = store(&accepted("tok-1")).unwrap().unwrap();
        assert_eq!(name, "github.com (octocat)", "a name that is taken is not touched");
        let record = record_for(&name).unwrap();
        assert_eq!((record.details.url.as_str(), record.details.tags), ("https://github.com", vec!["git".to_string()]));
        assert_eq!(store(&accepted("tok-1")).unwrap(), None, "Git stores again what it was given");

        assert_eq!(store(&accepted("tok-2")).unwrap().as_deref(), Some(name.as_str()));
        assert_eq!(answer(GITHUB).as_deref(), Some("username=octocat\npassword=tok-2\n"));
        assert_eq!(previous_password(&name, 1).unwrap(), "tok-1");

        let short_lived = request(&format!("{GITHUB}username=x\npassword=y\npassword_expiry_utc=1\n"));
        assert_eq!(store(&short_lived).unwrap(), None);
    }

    #[test]
    fn what_a_server_refused_goes_to_the_trash_and_only_if_it_is_that_one() {
        memory::fresh();
        entry("github token", "tok-1", "https://github.com", "octocat", &["git"]);

        assert_eq!(erase(&request(&format!("{GITHUB}username=octocat\npassword=mistyped\n"))).unwrap(), None);
        assert_eq!(erase(&request(GITHUB)).unwrap(), None, "it does not say which one");
        assert!(answer(GITHUB).is_some());

        let refused = request(&format!("{GITHUB}username=octocat\npassword=tok-1\n"));
        assert_eq!(erase(&refused).unwrap().as_deref(), Some("github token"));
        assert_eq!(answer(GITHUB), None);
        assert_eq!(trash().unwrap().len(), 1);
    }

    #[test]
    fn of_several_accounts_the_one_that_git_names_is_given_and_otherwise_none() {
        memory::fresh();
        entry("personal", "tok-1", "https://github.com", "octocat", &["git"]);
        entry("work", "tok-2", "https://github.com", "octo-work", &["git"]);

        match get(&request(GITHUB)) {
            Err(AppError::InvalidInput(why)) => {
                assert!(why.contains("octo-work") && !why.contains("tok-"), "{why}")
            }
            other => panic!("{:?}", other.map(|_| ())),
        }
        assert_eq!(
            answer(&format!("{GITHUB}username=octo-work\n")).as_deref(),
            Some("username=octo-work\npassword=tok-2\n")
        );
    }

    #[test]
    fn what_is_stored_cannot_say_something_else_to_git() {
        memory::fresh();
        entry("github token", "tok\nhost=evil.example", "https://github.com", "octocat", &["git"]);

        assert!(matches!(get(&request(GITHUB)), Err(AppError::InvalidInput(_))));
        assert!(Request::read("nonsense\n".as_bytes()).is_err());
    }
}
