# Changelog

## 2.1.0 (2026-12-22)

### Added

- Commands: `apppass get gmail` for `apppass --get gmail`, `add`, `list`, `update`, `delete` and
  the rest. They do what the options do, which keep working. `add NAME --custom` stores a password
  that you type, which had no way of being done from the command line.
- `apppass completions` prints a completion script for bash, zsh, fish or PowerShell, which also
  completes the names in the vault. `apppass man` prints the manual page.
- Separate vaults: `apppass vault create work`, and then `--vault work` with any command, or
  `APPPASS_VAULT=work`. Each has its own passwords, trash, settings and master password.
- `apppass unlock --for 15m` keeps a vault with a master password unlocked for a while, so that it
  is not asked for in every command, and `apppass lock` ends it. The key stays in the memory of a
  background process.
- An entry can keep other secrets besides its password: `apppass edit bank --secret pin` and
  `apppass get bank --field pin`. Their names are shown and their values are not, and they are
  encrypted, trashed, restored and exported with the entry.
- One-time codes (TOTP, 2FA): `apppass edit github --totp` keeps the seed that a site gives, and
  `apppass code github` gives the current code. The seeds in the files of other password managers
  are imported.
- `apppass sync FILE` keeps the same passwords on several computers through an encrypted file, in a
  folder that they share, without any server. What changed in two places is not lost, and what was
  deleted in one goes to the trash of the others.
- `apppass run --env DB_PASS=postgres -- npm start` runs a program with secrets of the vault in its
  environment, instead of a `.env` file in plain text.
- `apppass git-credential` is a credential helper for Git, which then takes its tokens from the
  vault. It uses only the entries with the tag `git`.
- `apppass ssh-key` keeps SSH keys in the vault, new ones or those of a file, and `apppass ssh-agent --
  git push` runs a program that signs in with them. The program gets signatures and never the key.
- `apppass audit` finds the passwords that are used twice, that can be guessed or that are old,
  without any connection. Exit code 8 means that it found something. With `--leaked` it also looks for
  them in Have I Been Pwned, which is told a part of the hash of each password and never the password.
- `apppass get` without a name lets you choose it from a list that narrows as you type; so do `code`,
  `info`, `edit`, `update`, `delete`, `history` and `rollback`. A name that is not in the vault is
  answered with the ones that look like it.
- `apppass edit github --totp --image FILE` sets up the one-time codes from a screenshot of the QR code
  of the site, and `apppass get NAME --qr` shows a password as a QR code for a phone. With the tag
  `wifi`, that code joins the wireless network.
- The interactive interface has what until now needed a command: the audit, with the leaks if you agree,
  synchronising with a file, choosing or creating a vault, the other secrets of an entry, its key for
  one-time codes, its name, its page and how often to change its password. In the unlock screen `F3` uses
  Windows Hello and `F6` goes to another vault.
- On Windows, `apppass master-password biometric` makes the vault open also with Windows Hello, and
  `apppass unlock --biometric` opens it for a while. The master password still works.
- `apppass master-password recovery-code` prints a code to write on paper. If the master password is
  forgotten, `apppass master-password recover` asks for that code and sets another one.
- `apppass backup` saves an encrypted copy of the vault in a folder and deletes the oldest ones. With
  the settings `backup-folder`, `backup-passphrase` and `backup-every` it is done by itself.
- `apppass login github` opens its page and copies the user name, the password and the one-time code,
  one after another, each time you press Enter.
- `apppass rename NAME NEW-NAME`, and `apppass move NAME --to VAULT` to take entries to another vault
  with everything they have.
- Reminders to change a password: `apppass edit bank --rotate-every 90d`. It is said in the list and
  when the password is used, and `apppass list --due` lists the ones it is time to change.
- The interactive interface also has the guided sign-in, SSH keys, QR codes, all the settings, copies of
  the vault, the recovery code, a generator that saves nothing, and moving entries to another vault. The
  list has filters and shows what is recorded about the selected entry, and `?` says which keys there are.
- A [documentation site](https://stescobedo92.github.io/apppass/), and a page on
  [docs.rs](https://docs.rs/apppass) with every command, the exit codes, the environment variables and
  what protects your passwords.

A vault that has other secrets, one-time codes or reminders cannot be opened by apppass 2.0, which says so
instead of losing what it does not know. One that has none still can.

### Fixed

- In a terminal of 80 columns the interactive interface cut long messages short, and with them the
  "Press y to confirm" of some questions.
- Importing hundreds of entries took much longer than it had to: the list of the vault was written
  again for each of them.
- Renaming an entry in the interactive interface only to change its capital letters was refused on
  Windows, and a renaming that failed half way could leave a copy of the password with nothing
  listing it.
- Emptying the trash could destroy the previous passwords of an entry that had been restored, if
  the credential store had failed to remove its copy from the trash when it was restored.

## 2.0.0 (2026-12-21)

A security release. It resolves the 26 findings of the security review of December 2026, and
changes how passwords are entered and shown, which is why it is a new major version. It also adds
an optional master password, a trash, a history of previous passwords, encrypted exports and
imports from other password managers.

### Upgrading from 1.x

- **Your passwords stay where they are.** They are the same entries in the credential store of
  your system, and are not moved or rewritten.
- **The list of applications is converted** the first time 2.0 runs. Version 1.x cannot read the
  new list, so do not go back to 1.x afterwards.
- **Temporary passwords created with 1.x become permanent**, and `apppass` tells you which ones.
  The old layout cannot tell a live expiry from one left behind by a deleted temporary password,
  and honouring a stale one could delete a password you meant to keep. Delete the ones you no
  longer need.
- **CSV files exported by 1.x can still be imported.**
- Building from source needs Rust 1.89 or newer.

### Changed: how passwords are shown

- A password is **copied to the clipboard instead of printed** when you are at a terminal, and the
  clipboard is cleared after 45 seconds (`--clipboard-timeout`). Add `--show` to print it. When
  the output is captured, as in `$(apppass --get app)`, the password is still written to it.
- `--list` prints names only. `--list --show` includes the passwords.
- The interactive interface (`--ui`) masks passwords until you ask to see them, copies new
  passwords instead of displaying them, and asks before deleting or regenerating.

### Changed: how passwords are entered

- A password is **no longer accepted as a command-line argument**, where it ended up in the shell
  history and in the process list. `--update-custom <app>` asks for it at a hidden prompt, or reads
  it from standard input. `--password` / `-p` is refused with an explanation.
- `--length` accepts 8 to 128, and `--ttl` 1 to 31536000. A value outside those limits, or one that
  is not a number, is an error; it used to be replaced silently by the default.
- Application names are validated: not empty, at most 128 characters, no control characters.

### Changed: behaviour

- `--memorizable` generates a diceware passphrase of random words (`--words`, six by default,
  about 84 bits) instead of a pronounceable string that was far weaker than it looked.
- `--otp` is now `--temporary` (the old name still works): it is a random password that expires,
  not a one-time code. It expires when its time is up even if `apppass` was not running.
- `--export` refuses to replace an existing file unless `--force` is given, leaves temporary
  passwords out, and writes a header row. `--import` checks the whole file before changing
  anything and does not replace existing passwords unless `--on-conflict overwrite` is given.
- `--lock` is removed: it printed a message and locked nothing. The interactive interface now
  locks itself after five minutes without input if the vault has a master password, and closes
  itself if it has none.
- The console menu (`-i`, `--interactive`) is removed: it did the same as the interactive
  interface (`--ui`) with fewer safeguards. The option is refused with a pointer to `--ui`.
- Exit codes are defined and listed in `--help`. Errors are written to standard error.
- `--delete` asks for confirmation. A script must add `--yes`; without it the command fails with
  exit code 5 and deletes nothing.

### Added

- An optional master password (`--master-password set`) encrypts what the vault holds before it
  reaches the credential store: passwords, previous passwords, the trash, what is recorded about
  each entry, and the settings. The names of the applications stay readable, as the labels of
  the entries in the store. Commands ask for it (or read `APPPASS_MASTER_PASSWORD`), and the interactive
  interface locks when idle instead of closing. Exit code 7 means that the vault is locked or the
  master password is wrong. There is no recovery if it is forgotten. `--master-password repair`
  finishes encrypting a vault where setting it was interrupted, and starts its list again if the
  list was deleted.
- An entry can record more than its password: `--username`, `--url`, `--notes` and `--tags` when
  creating or replacing a password, `--edit` to change them later without touching the password,
  and `--info` to read them. The interactive interface shows them when an entry is opened and
  edits them with `e`. Exports and imports carry them
  (`application,password,username,url,notes,tags`); files with only the first two columns are
  still imported.
- Every entry records when it was created and when its password was last set.
- `--export --encrypt` writes the export encrypted with a passphrase (Argon2id and
  XChaCha20-Poly1305, in a documented format that does not need `apppass` to be read), and
  `--import` asks for the passphrase of such a file.
- `--import` reads what other password managers and browsers export (Bitwarden, KeePass,
  KeePassXC, LastPass, Chrome, Edge, Firefox, Safari and others), recognising the columns by
  what they are called.
- On Windows an exported file is left accessible to its owner alone, instead of with the
  permissions of the folder it is written to.
- `--config` shows and changes the settings from the command line: the length and the symbols of
  generated passwords, the look-alike characters, how long the clipboard keeps a password, the
  auto-lock time, how many previous passwords are kept and how many days the trash keeps a
  deleted entry. Until now only the length and the auto-lock time could be set, and only from the
  interactive interface.
- `--symbols` (optionally with the symbols to use) and `--no-ambiguous` choose what a generated
  password is made of, and `--generate` makes one without saving it. Every generated password
  has a lower-case letter, an upper-case letter and a digit, and says how many bits of entropy
  it has. In the interactive interface, F3 and F4 in the create screen.
- `--list TEXT` lists only the entries that have the text in their name, user name, address, tags
  or notes.
- `--json` prints `--list`, `--info`, `--history`, `--trash` and `--doctor` as JSON for programs.
- A deleted entry goes to the trash for 30 days: `--trash` lists it, `--restore` brings it back as
  it was, `--empty-trash` destroys what is there and `--delete <app> --permanent` skips the trash.
  The interactive interface has a "Trash" entry in its menu.
- Replacing a password keeps the previous one (the last five): `--history` lists them,
  `--get <app> --previous <n>` reads one and `--rollback` makes one current again. In the
  interactive interface, `h` on an open entry.
- `--doctor` checks that every listed application still has its password, `--repair` fixes the
  list, and `--adopt` lists a password that is in the store but not in the list.
- `--dry-run` for imports.
- A security model in the README and a security policy in `SECURITY.md`.
- Release archives carry a signed build provenance attestation.
- The package manifests (Winget, Scoop, Chocolatey, Homebrew) are written from a published
  release by `packaging/update-manifests.sh`: its version, its addresses and its checksums. The
  release workflow runs it and leaves the result as an artifact. `packaging/README.md` says what
  signing the binaries for Windows and macOS would take.

### Fixed

- In the interactive interface a list longer than the screen did not scroll: the selection went
  off the screen. Lists scroll now, can be searched with `/`, and the list of passwords and the
  menu show the result of what was done in them.

- Two commands running at the same time could lose a password or corrupt the list.
- A failure of the credential store could be reported as "not found" and lead to data loss.
- Special characters in names or passwords could corrupt an exported file, run formulas in a
  spreadsheet, or change what the terminal displayed.
- On Linux, passwords crossed the session bus unencrypted.
- The licence declared by the package manifests (MIT) did not match the licence of the project
  (GPL-3.0), and the version in `Cargo.toml` (0.2.0) was behind the published release (1.0.0).
