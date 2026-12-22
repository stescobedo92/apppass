//! Files exported by other password managers and by browsers.
//!
//! They are all CSV with a header row, and they differ in what the columns are called and
//! in which ones they have. Rather than knowing each product, the header is read for what it
//! says: a column called `password` or `login_password` is the password, one called `url`,
//! `login_uri` or `Web Site` is the address, and so on. That covers the exports of Bitwarden,
//! 1Password, KeePass and KeePassXC, LastPass, Chrome, Edge, Firefox and Safari, and keeps
//! working when one of them adds a column.
//!
//! What such a file says is not trusted the way apppass's own export is. Names and details
//! are tidied to what the vault accepts instead of being refused, because one odd entry
//! should not stop a migration; passwords are never touched.

use crate::app::details::{DetailsChange, MAX_NOTES_CHARS, MAX_TAGS, MAX_TAG_CHARS, MAX_URL_CHARS, MAX_USERNAME_CHARS};
use crate::app::display::is_unsafe_to_print;
use crate::app::names::MAX_NAME_CHARS;
use std::collections::HashSet;

/// What the column that holds each thing can be called, in lower case.
const NAME: [&str; 3] = ["name", "title", "account"];
const PASSWORD: [&str; 2] = ["password", "login_password"];
const USERNAME: [&str; 5] = ["username", "login_username", "login name", "user name", "user"];
const URL: [&str; 5] = ["url", "login_uri", "web site", "website", "uri"];
const NOTES: [&str; 4] = ["notes", "note", "comments", "extra"];
const TAGS: [&str; 1] = ["tags"];
const TOTP: [&str; 3] = ["login_totp", "totp", "otpauth"];
const GROUP: [&str; 4] = ["folder", "group", "grouping", "collections"];

/// Which column of a file holds what.
#[derive(Debug, PartialEq, Eq)]
pub struct Columns {
    name: Option<usize>,
    password: usize,
    username: Option<usize>,
    url: Option<usize>,
    notes: Option<usize>,
    tags: Option<usize>,
    group: Option<usize>,
    totp: Option<usize>,
}

/// What one row of such a file says.
pub struct Entry {
    /// The name the entry will have, tidied but not yet told apart from others.
    pub name: String,
    pub password: String,
    /// Who signs in, used to tell apart entries with the same name.
    pub username: String,
    pub details: DetailsChange,
    /// The seed of its one-time codes, as the file has it. Empty if it has none.
    pub totp: String,
}

impl Columns {
    /// The columns that `header` announces, if it is the header of a file of passwords: it
    /// names a password column and something to call each entry by.
    pub fn recognise<'a>(header: impl Iterator<Item = &'a str>) -> Option<Self> {
        let titles: Vec<String> = header.map(|title| title.trim().to_lowercase()).collect();
        let column = |names: &[&str]| titles.iter().position(|title| names.contains(&title.as_str()));
        let columns = Self {
            name: column(&NAME),
            password: column(&PASSWORD)?,
            username: column(&USERNAME),
            url: column(&URL),
            notes: column(&NOTES),
            tags: column(&TAGS),
            group: column(&GROUP),
            totp: column(&TOTP),
        };
        (columns.name.is_some() || columns.url.is_some()).then_some(columns)
    }

    /// The columns that were recognised, for a message: "name, password, url".
    pub fn describe(&self) -> String {
        let found = [
            ("name", self.name.is_some()),
            ("password", true),
            ("user name", self.username.is_some()),
            ("address", self.url.is_some()),
            ("notes", self.notes.is_some()),
            ("tags", self.tags.is_some() || self.group.is_some()),
            ("one-time codes", self.totp.is_some()),
        ];
        found.iter().filter(|(_, present)| *present).map(|(what, _)| *what).collect::<Vec<_>>().join(", ")
    }

    /// What `row` says, or `None` if it has no password: a note, a card or an identity, which
    /// those files carry too and which are not something apppass stores.
    pub fn entry<'a>(&self, row: impl Iterator<Item = &'a str>) -> Option<Entry> {
        let cells: Vec<&str> = row.collect();
        let cell = |column: Option<usize>| column.and_then(|at| cells.get(at)).copied().unwrap_or("");
        let password = cell(Some(self.password));
        if password.is_empty() {
            return None;
        }

        let username = tidy(cell(self.username), MAX_USERNAME_CHARS);
        let url = tidy(cell(self.url), MAX_URL_CHARS);
        let mut name = tidy(cell(self.name), MAX_NAME_CHARS);
        if name.is_empty() {
            name = tidy(&site_of(&url), MAX_NAME_CHARS);
        }
        if name.is_empty() {
            name = if username.is_empty() { "imported".to_string() } else { username.clone() };
        }

        let mut tags: Vec<String> = Vec::new();
        let group = cell(self.group).replace(',', " ");
        for tag in cell(self.tags).split([',', ';']).chain(std::iter::once(group.as_str())) {
            let tag = tidy(tag, MAX_TAG_CHARS);
            if !tag.is_empty() && !tags.contains(&tag) && tags.len() < MAX_TAGS {
                tags.push(tag);
            }
        }

        // A detail the file does not have is left as it is in the vault, not cleared.
        let recorded = |value: String| Some(value).filter(|value| !value.is_empty());
        let details = DetailsChange {
            username: recorded(username.clone()),
            url: recorded(url),
            notes: recorded(tidy_notes(cell(self.notes))),
            tags: Some(tags).filter(|tags| !tags.is_empty()),
            rotate_every: None,
        };
        Some(Entry {
            name,
            password: password.to_string(),
            username,
            details,
            totp: cell(self.totp).trim().to_string(),
        })
    }
}

/// Whether every cell of `row` is the title of a column: a header, then, even if it is not
/// one that [`Columns::recognise`] can use.
pub fn is_a_header<'a>(row: impl Iterator<Item = &'a str>) -> bool {
    let titles: Vec<String> = row.map(|title| title.trim().to_lowercase()).collect();
    let known = |title: &String| {
        [&NAME[..], &PASSWORD[..], &USERNAME[..], &URL[..], &NOTES[..], &TAGS[..], &GROUP[..], &TOTP[..]]
            .iter()
            .any(|names| names.contains(&title.as_str()))
    };
    !titles.is_empty() && titles.iter().all(known)
}

/// `text` as the vault accepts a one-line value: without characters that are unsafe to
/// print, without surrounding white space, and no longer than `limit` characters.
fn tidy(text: &str, limit: usize) -> String {
    let safe: String = text.chars().filter(|character| !is_unsafe_to_print(*character)).collect();
    safe.trim().chars().take(limit).collect::<String>().trim().to_string()
}

/// `text` as the vault accepts notes: the same, keeping its line breaks.
fn tidy_notes(text: &str) -> String {
    let text = text.replace("\r\n", "\n").replace('\r', "\n");
    let safe: String = text.chars().filter(|character| *character == '\n' || !is_unsafe_to_print(*character)).collect();
    safe.trim().chars().take(MAX_NOTES_CHARS).collect::<String>().trim().to_string()
}

/// The site an address points to, as a name for an entry that has none: the host, without
/// `www.`. An address that is not a URL is returned as it is.
pub fn site_of(url: &str) -> String {
    let after_scheme = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    // An IPv6 address is in brackets and has colons of its own.
    let host = match host.strip_prefix('[').and_then(|rest| rest.split_once(']')) {
        Some((address, _)) => address,
        None => host.split(':').next().unwrap_or(host),
    };
    host.strip_prefix("www.").unwrap_or(host).to_string()
}

/// A name for an entry that is not among `taken`: `name` itself if it is free, else with
/// who signs in ("Google (work)"), else with a number ("Google (work) 2").
pub fn tell_apart(name: &str, username: &str, taken: &HashSet<String>) -> String {
    if !taken.contains(name) {
        return name.to_string();
    }
    let fits = |candidate: &String| candidate.chars().count() <= MAX_NAME_CHARS && !taken.contains(candidate);
    let base = match username.is_empty() {
        true => name.to_string(),
        false => format!("{name} ({username})"),
    };
    // A name too long to take a suffix is shortened to make room for it.
    let base: String = if base.chars().count() + 8 > MAX_NAME_CHARS {
        base.chars().take(MAX_NAME_CHARS - 8).collect::<String>().trim().to_string()
    } else {
        base
    };
    std::iter::once(base.clone()).chain((2..).map(|number| format!("{base} {number}"))).find(fits).unwrap_or(base)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn columns(header: &str) -> Option<Columns> {
        Columns::recognise(header.split(','))
    }

    fn entry(header: &str, row: &str) -> Option<Entry> {
        columns(header).unwrap().entry(row.split(','))
    }

    #[test]
    fn the_exports_of_the_usual_managers_and_browsers_are_recognised() {
        let headers = [
            (
                "Bitwarden",
                "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp",
            ),
            ("1Password", "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes"),
            ("KeePassXC", "Group,Title,Username,Password,URL,Notes,TOTP,Icon,Last Modified,Created"),
            ("KeePass", "Account,Login Name,Password,Web Site,Comments"),
            ("LastPass", "url,username,password,totp,extra,name,grouping,fav"),
            ("Chrome and Edge", "name,url,username,password,note"),
            (
                "Firefox",
                "url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged",
            ),
            ("Safari", "Title,URL,Username,Password,Notes,OTPAuth"),
        ];

        for (product, header) in headers {
            let found = columns(header).unwrap_or_else(|| panic!("the header of {product} is not recognised"));
            assert!(found.username.is_some() && found.url.is_some(), "{product}: {found:?}");
        }
    }

    #[test]
    fn a_row_that_is_not_a_header_of_passwords_is_not_taken_for_one() {
        assert_eq!(columns("gmail,s3cret"), None, "a 1.x export has no header");
        assert_eq!(columns("username,password"), None, "nothing to call the entries by");
        assert_eq!(columns("name,url,username"), None, "no passwords");
    }

    #[test]
    fn a_header_without_a_column_to_name_the_entries_by_is_still_seen_as_a_header() {
        assert!(is_a_header("username,password".split(',')));
        assert!(is_a_header("Login Name, Password".split(',')));
        assert!(!is_a_header("wifi,password".split(',')), "an entry whose password is the word password");
        assert!(!is_a_header("gmail,s3cret".split(',')));
    }

    #[test]
    fn the_header_of_a_shared_bitwarden_vault_is_recognised_too() {
        let found =
            columns("collections,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp");

        assert!(found.is_some_and(|columns| columns.group == Some(0)));
    }

    #[test]
    fn the_columns_are_found_wherever_they_are_and_however_they_are_capitalised() {
        let found = columns(" PASSWORD ,Extra,Name").unwrap();

        assert_eq!((found.password, found.notes, found.name), (0, Some(1), Some(2)));
        assert_eq!(found.describe(), "name, password, notes");
    }

    #[test]
    fn a_row_gives_the_entry_with_its_details() {
        let made = entry(
            "folder,name,notes,login_uri,login_username,login_password",
            "Work,GitHub,a note,https://github.com,octocat,s3cret",
        )
        .unwrap();

        assert_eq!(
            (made.name.as_str(), made.password.as_str(), made.username.as_str()),
            ("GitHub", "s3cret", "octocat")
        );
        assert_eq!(made.details.url.as_deref(), Some("https://github.com"));
        assert_eq!(made.details.notes.as_deref(), Some("a note"));
        assert_eq!(made.details.tags, Some(vec!["Work".to_string()]), "the folder becomes a tag");
        assert!(made.details.validated().is_ok());
    }

    #[test]
    fn a_row_without_a_password_is_not_an_entry() {
        assert!(entry("name,url,username,password", "A note,,,").is_none());
        assert!(entry("name,url,username,password", "Short row").is_none());
    }

    #[test]
    fn an_entry_without_a_name_is_called_after_its_site_or_who_signs_in() {
        assert_eq!(entry("url,username,password", "https://www.example.com/login,me,pw").unwrap().name, "example.com");
        assert_eq!(entry("name,url,username,password", ",,me@example.com,pw").unwrap().name, "me@example.com");
        assert_eq!(entry("name,url,username,password", ",,,pw").unwrap().name, "imported");
    }

    #[test]
    fn details_a_file_does_not_have_are_left_alone() {
        let made = entry("name,url,username,password,note", "Site,,,pw,").unwrap();

        assert!(made.details.is_empty(), "{:?}", made.details);
    }

    #[test]
    fn names_and_details_are_tidied_and_the_password_is_not() {
        let header = "name,url,username,password,note";
        let row = format!(" Bad\u{1b}[2J \u{202e}Name ,x,me\u{7},pw\u{1b} kept ,{}", "n".repeat(MAX_NOTES_CHARS + 50));

        let made = columns(header).unwrap().entry(row.split(',')).unwrap();

        assert_eq!(made.name, "Bad[2J Name");
        assert_eq!(made.username, "me");
        assert_eq!(made.password, "pw\u{1b} kept ", "exactly as it was");
        assert_eq!(made.details.notes.as_ref().unwrap().chars().count(), MAX_NOTES_CHARS);
        assert!(made.details.validated().is_ok());
    }

    #[test]
    fn a_name_longer_than_the_vault_takes_is_shortened() {
        let made = entry("name,url,username,password", &format!("{},,,pw", "x".repeat(MAX_NAME_CHARS + 40))).unwrap();

        assert_eq!(made.name.chars().count(), MAX_NAME_CHARS);
    }

    #[test]
    fn tags_come_from_the_tags_and_from_the_folder_without_repeating() {
        let made = entry("name,password,tags,grouping", "Site,pw,a;b;a,b").unwrap();

        assert_eq!(made.details.tags, Some(vec!["a".to_string(), "b".to_string()]));
    }

    #[test]
    fn the_site_of_an_address_is_its_host() {
        let sites = [
            ("https://www.example.com", "example.com"),
            ("https://mail.example.org:8443/login?x=1#top", "mail.example.org"),
            ("http://user:secret@host.example/path", "host.example"),
            ("example.net/path", "example.net"),
            ("https://[2001:db8::1]:8080/x", "2001:db8::1"),
            ("android://hash@com.example.app/", "com.example.app"),
            ("", ""),
        ];

        for (url, site) in sites {
            assert_eq!(site_of(url), site, "{url}");
        }
    }

    #[test]
    fn entries_with_the_same_name_are_told_apart_by_who_signs_in_and_then_by_a_number() {
        let mut taken = HashSet::new();
        let mut take = |name: &str, username: &str| {
            let free = tell_apart(name, username, &taken);
            taken.insert(free.clone());
            free
        };

        assert_eq!(take("Google", "work"), "Google");
        assert_eq!(take("Google", "home"), "Google (home)");
        assert_eq!(take("Google", "home"), "Google (home) 2");
        assert_eq!(take("Google", "home"), "Google (home) 3");
        assert_eq!(take("Google", ""), "Google 2");
    }

    #[test]
    fn a_name_at_the_limit_is_still_told_apart_within_it() {
        let long = "x".repeat(MAX_NAME_CHARS);
        let taken = HashSet::from([long.clone()]);

        let free = tell_apart(&long, "me", &taken);

        assert_ne!(free, long);
        assert!(free.chars().count() <= MAX_NAME_CHARS);
    }
}
