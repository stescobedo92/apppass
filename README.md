# apppass 🚀🔒

[![Docs](https://img.shields.io/badge/docs-GitHub%20Pages-31AD7E.svg)](https://stescobedo92.github.io/apppass/)
[![Crates.io](https://img.shields.io/crates/v/apppass.svg)](https://crates.io/crates/apppass)
[![License: GPL v3](https://img.shields.io/badge/license-GPL--3.0--only-blue.svg)](LICENSE)

`apppass` is a powerful command-line application that allows you to generate, manage, and secure passwords efficiently. With advanced features like temporary passwords (OTP), memorable passwords, import/export, and auto-lock, `apppass` takes password management to the next level. ✨

---

<a id="installation"></a>
## 🔧 **Installation**

### **Release archives**

Every [release](https://github.com/stescobedo92/apppass/releases) has an archive for Linux
(x86_64), macOS (Apple silicon) and Windows (x86_64), with one file in it: the program. Put it
somewhere on your `PATH`. [Verifying a Release](#verifying-a-release) says how to check that an
archive is the one the project built.

The package managers below are updated after each release, each at its own pace, and may still
offer the one before: `apppass --version` says which you have.

### **Homebrew (macOS & Linux)**

Install with default features (CLI + TUI):
```bash
brew install stescobedo92/tap/apppass
```

Custom installations:
```bash
# Install only the CLI console
brew install stescobedo92/tap/apppass --without-tui

# Install only the interactive TUI
brew install stescobedo92/tap/apppass --without-console
```

### **Winget (Windows)**

```bash
winget install apppass
```
*Note: The Winget package includes both CLI and TUI features by default.*

### **Cargo (Rust Package Manager)**

Requires Rust 1.89 or newer.

```bash
# Install with all features (default - includes CLI and TUI)
$ cargo install apppass

# Install with only CLI (console) support
$ cargo install apppass --no-default-features --features console

# Install with only TUI (interactive UI) support  
$ cargo install apppass --no-default-features --features tui
```

`cargo install apppass` installs what is published on crates.io. To build a release from its
tag instead, with the dependency versions it was tested with:

```bash
$ cargo install --git https://github.com/stescobedo92/apppass --tag v2.1.0 --locked
```

### **Available Features**

| Feature | Description |
|---------|-------------|
| `console` | Command-line interface with all CLI commands |
| `tui` | Interactive terminal UI with keyboard navigation |
| `default` | Both `console` and `tui` features enabled |

---

## ✨ **Key Features**

- 🔒 **Secure Password Generation**: Create highly secure random passwords.
- ⏰ **Temporary Passwords**: Generate random passwords that expire after a time-to-live.
- 🤓 **Memorable Passwords**: Diceware passphrases of six random words (about 84 bits of entropy).
- 🔄 **Full Password Management**: List, update, delete, import, and export passwords.
- 📝 **More Than a Password**: Record the user name, the address, tags and notes of each entry.
- 📋 **Clipboard, Not Screen**: Passwords are copied and the clipboard is cleared afterwards; nothing is printed unless you ask.
- 🔑 **Optional Master Password**: Encrypts your passwords, and what is recorded about them, before they reach the credential store.
- 📱 **QR Codes**: Set up one-time codes from [a screenshot](#one-time-codes), and [show a password](#qr) for a phone to read.
- 👆 **Windows Hello**: [Open the vault](#windows-hello) with your finger, your face or your PIN instead of typing the master password.
- 🧾 **Recovery Code**: [A code to write on paper](#recovery-code) that opens the vault the day that the master password is forgotten.
- 🕗 **Auto-Lock**: The interactive interface forgets every password after a period of inactivity, and locks if the vault has a master password.
- 📂 **Export/Import**: Back up and restore passwords through standard CSV files, plain or encrypted, and import those of other managers.
- 💾 **Copies That Make Themselves**: [Encrypted copies](#backup) of the vault in the folder you choose, as often as you say, keeping the last ones.
- ⌨️ **Commands and Completion**: `apppass get gmail`, with the names in your vault completed by bash, zsh, fish and PowerShell.
- 🚀 **Secrets for Programs**: [Run a program](#run) with its passwords in the environment instead of in a `.env` file, and [let Git use your tokens](#git).
- 🗝️ **SSH Keys**: [Sign in with ssh and git](#ssh) with keys that are in the vault and never in a file.
- 🚪 **Guided Sign-In**: `apppass login github` [opens the page](#login) and copies the user name, the password and the one-time code, one after another.
- 🔢 **One-Time Codes**: The six digits of the [second factor](#one-time-codes) (TOTP), and [other secrets](#other-secrets) such as PINs and recovery codes.
- 🩺 **Audit and Reminders**: Find the passwords that are reused, weak or old, and [be reminded](#rotation) to change them.
- 🔁 **Several Computers, No Server**: [Synchronise](#sync) through an encrypted file, and keep [separate vaults](#separate-vaults) for work and for home.

---

<a id="quick-tour"></a>
## 🧭 **Quick Tour**

Examples to try one after the other. The commands are the same in every shell, and each feature is
explained in [Core Commands](#core-commands).

### **Set up a playground**

To try them without touching your own passwords, build `apppass` with the `test-store` feature. That
build keeps everything in a folder instead of the credential store of your system, and refuses to
start without one. From a copy of this repository, on Linux or macOS:

```bash
cargo build --features test-store
mkdir ~/apppass-playground
cp target/debug/apppass ~/apppass-playground
cd ~/apppass-playground
export APPPASS_TEST_STORE="$PWD/store"
export APPPASS_TEST_CLIPBOARD="$PWD/clipboard.txt"
```

On Windows, in PowerShell:

```powershell
cargo build --features test-store
mkdir ~/apppass-playground
cp target/debug/apppass.exe ~/apppass-playground
cd ~/apppass-playground
$env:APPPASS_TEST_STORE = "$PWD/store"
$env:APPPASS_TEST_CLIPBOARD = "$PWD/clipboard.txt"
```

The folder is not protected, so **use made-up data only**. `clipboard.txt` stands in for the
clipboard; add `--show` to see a password on the screen instead.

### **Generate a password without saving it**

The second one has symbols and no look-alike characters; the third uses only the symbols given:

```bash
./apppass --generate --show
./apppass --generate --length 24 --symbols --no-ambiguous --show
./apppass --generate --length 16 --symbols '%+?' --show
```

### **Save passwords and find them again**

`--edit` changes the details and never the password. `--list` with a text looks for it in names,
user names, addresses, tags and notes:

```bash
./apppass --app gmail --username me@example.com --url https://mail.google.com --tags 'personal, mail'
./apppass --app github --username octocat --tags work
./apppass --edit github --url https://github.com
./apppass --info gmail
./apppass --list mail
./apppass --list --json
./apppass --get gmail --show
```

### **Undo a password change**

Replace a password, read the one it had before, and make that one current again:

```bash
./apppass --update gmail
./apppass --history gmail
./apppass --get gmail --previous 1 --show
./apppass --rollback gmail
```

### **Delete, and change your mind**

`--delete` asks first. A script, with nobody to answer, adds `--yes`:

```bash
./apppass --delete github
./apppass --trash
./apppass --restore github
```

### **Choose your defaults**

See every setting, change two of them, and put one back to its default:

```bash
./apppass --config
./apppass --config length=24
./apppass --config symbols=on
./apppass --config length=
```

### **Back up, and check the backup**

Both ask for the passphrase of the file. The second one reads it and changes nothing:

```bash
./apppass --export backup.apppass --encrypt
./apppass --import backup.apppass --encrypted --dry-run
```

### **Move from another password manager**

Save this as `bitwarden.csv`. It is what Bitwarden exports, with made-up passwords:

```csv
folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp
,,login,Netflix,,,0,https://netflix.com,me@example.com,Made-Up-Password-1,
,,login,gmail,,,0,https://mail.google.com,me@example.com,Made-Up-Password-2,
```

See what it would do, and then import it. This keeps the `gmail` you have and adds `Netflix`:

```bash
./apppass --import bitwarden.csv --dry-run
./apppass --import bitwarden.csv --on-conflict skip
```

### **Protect your vault with a master password**

It needs at least eight characters. Once it is set, `--list` and every other command that uses the
vault ask for it:

```bash
./apppass --master-password set
./apppass --list
./apppass --master-password status
./apppass --master-password remove
```

A script gives it in the `APPPASS_MASTER_PASSWORD` environment variable. Unset the variable when you
are done: while it is set, `apppass` refuses to work with a vault that has no master password.

### **Use the interactive interface**

```bash
./apppass --config auto-lock=60
./apppass --ui
```

Press `/` to search a list, `Enter` to open an entry, and there `s` to show its password, `e` to edit
its details and `h` to see its previous passwords. Leave it alone for a minute and it closes, or
locks if the vault has a master password. From the menu you can also audit the passwords, synchronise them
and create other vaults.

### **Clean up**

Delete the `apppass-playground` folder and close the terminal, which forgets the two variables. To
use `apppass` for real, run the same commands with an [installed release](#installation).

---

<a id="core-commands"></a>
## 🚀 **Core Commands**

### ⌨️ **Commands and Options**

Every action can be written as a command or as the option that came before it. They do the same,
and scripts written with options keep working. The examples below use the options:

| Command | The same as an option |
|---|---|
| `apppass add gmail` | `apppass --app gmail` |
| `apppass add blog --memorizable`, `add vpn --temporary` | `--memorizable blog`, `--temporary vpn` |
| `apppass add bank --custom` (you type the password) | |
| `apppass get gmail` | `--get gmail` |
| `apppass list work` or `ls work` | `--list work` |
| `apppass info gmail`, `edit gmail --url …` | `--info gmail`, `--edit gmail --url …` |
| `apppass update gmail`, `update gmail --custom` | `--update gmail`, `--update-custom gmail` |
| `apppass delete gmail` or `rm gmail` | `--delete gmail` |
| `apppass trash`, `trash --empty`, `restore gmail` | `--trash`, `--empty-trash`, `--restore gmail` |
| `apppass history gmail`, `rollback gmail` | `--history gmail`, `--rollback gmail` |
| `apppass generate`, `config length=24` | `--generate`, `--config length=24` |
| `apppass export FILE`, `import FILE` | `--export FILE`, `--import FILE` |
| `apppass master-password set`, `doctor`, `adopt NAME` | `--master-password set`, `--doctor`, `--adopt NAME` |
| `apppass ui` | `--ui` |

What came later has only a command: [`login`](#login), [`rename`](#rename), [`move`](#separate-vaults),
[`sync`](#sync), [`backup`](#backup), [`run`](#run), [`ssh-key` and `ssh-agent`](#ssh),
[`audit`](#audit), [`unlock`](#unlock-session) and [`vault`](#separate-vaults).

A command does one thing and takes only the options that belong to it. `apppass help` lists them,
and `apppass help get` says what one takes.

#### Completion

Press Tab to complete commands, options and the names in your vault:

| Shell | Add this line to | |
|---|---|---|
| bash | `~/.bashrc` | `eval "$(apppass completions bash)"` |
| zsh | `~/.zshrc`, after `compinit` | `source <(apppass completions zsh)` |
| fish | `~/.config/fish/config.fish` | `apppass completions fish \| source` |
| PowerShell | the file that `$PROFILE` names | `apppass completions powershell \| Out-String \| Invoke-Expression` |

Completing never asks for anything: the names of a vault that is locked are not offered.

#### Manual

`apppass man | man -l -` shows the manual page, and `apppass man --dir DIRECTORY` writes one for
every command.

---

### 🙈 **Where Your Passwords Appear**

`apppass` does not put a password on your screen unless you ask for it, because what a terminal
shows stays in its scroll-back, in recordings and in shared screens.

| You run it... | A password you ask for (`--get`) | A password just created or regenerated |
|---|---|---|
| at a terminal | copied to the clipboard, cleared after 45 seconds | copied to the clipboard as well |
| at a terminal with `--show` | printed | printed |
| from a script (output captured) | printed exactly, and nothing else | not printed; add `--show` to get it |

- The clipboard is only cleared if it still holds the password: something you copied afterwards is
  left alone. On Windows the password is kept out of the clipboard history and the cloud
  clipboard. Change the delay with `--clipboard-timeout SECONDS` (1 to 600).
- Clearing is done by a short-lived helper process that `apppass` leaves running for that time.
- Where there is no clipboard (a remote session without a display, for example), `--get` says so
  and asks you to use `--show`.
- A password you choose is never given on the command line, where other programs could see it and
  the shell history would keep it. It is typed at a hidden prompt, or sent through standard input.

### 🔒 **Generate a Password**

Create a password for an application:

```bash
$ ./apppass --app gmail
Password saved securely for 'gmail' (30 characters, about 178 bits of entropy).
It is on the clipboard, which will be cleared in 45 seconds.
```

Specify the password length (from 8 to 128 characters; an invalid value is an error, never a
silent fallback to the default):

```bash
$ ./apppass --app github --length 40
```

A generated password always has a lower-case letter, an upper-case letter and a digit. Say what
else it is made of when a site asks for more, or accepts less:

```bash
$ ./apppass --app bank --symbols              # adds symbols: !@#$%^&*-_=+?
$ ./apppass --app bank --symbols '#-'         # only the symbols this site accepts
$ ./apppass --app wifi --no-ambiguous         # no 0 O o 1 l I |, for a password to be typed
$ ./apppass --update bank --symbols --length 20
```

To get a password without saving it anywhere:

```bash
$ ./apppass --generate --length 20 --symbols
A password of 20 characters, about 124 bits of entropy. It is on the clipboard, which will be cleared in 45 seconds. It was not saved.
```

---

### 🔍 **Retrieve a Password**

```bash
$ ./apppass --get gmail
Password for 'gmail' copied to the clipboard. It will be cleared in 45 seconds.

$ ./apppass --get gmail --show
Application Name: gmail
Password: aB1nwWQyyu2rts7xc3vh90hGk0amlt
```

In a script the password is the whole output, so it can be used directly:

```bash
$ export GMAIL_PASSWORD="$(./apppass --get gmail)"
```

If you do not remember the name, leave it out and choose it from a list. Type some letters of the
name, the user name, the address or a tag to narrow it, move with the arrows and press Enter:

```text
$ ./apppass get
Which one? mail
  gmail  me@example.com
  old mail  [personal]
Type to search, Enter to choose, Esc to give up
```

It works with `get`, `code`, `info`, `edit`, `update`, `delete`, `history` and `rollback`. The list is
not part of the output, so `"$(./apppass get)"` captures only the password. When nobody is at a
terminal a missing name is an error, as it was. The [auto-lock](#auto-lock) time closes the list too.

A name that is not in the vault is answered with the ones that look like it. Nothing is done with
them: it is still an error, with the same exit code.

```bash
$ ./apppass get gmial
Error: no password is stored for 'gmial'
Did you mean 'gmail'?
```

---

<a id="login"></a>
### 🚪 **Sign In, Step by Step**

`login` opens the page recorded for an application and puts on the clipboard what the page asks for,
one thing each time you press Enter: the user name, the password and the
[one-time code](#one-time-codes), or the ones of them that it has.

```text
$ ./apppass login github
The user name, 'octocat', is on the clipboard.
Opening https://github.com/login
Press Enter for the password, or Ctrl-C to stop.

The password is on the clipboard.
Press Enter for the one-time code, or Ctrl-C to stop.

The one-time code is on the clipboard. It is good for 21 more seconds.
The clipboard will be cleared in 45 seconds.
```

Only a web page is opened (`http` or `https`; `https` if the address does not say): an address that is
a file or a program is not. `--no-open` opens nothing. If nobody presses Enter for as long as the
[auto-lock](#auto-lock) time it stops there. A script has no use for it, and uses `get` and `code`.

---

### 🔄 **List All Applications**

```bash
$ ./apppass --list
  github  (generated)  octocat  [work, code]
  gmail  (custom)  me@example.com
  vpn  (temporary, expires in 240 seconds)
```

`--list --show` includes the passwords. When the output is captured, `--list` prints just the
names, one per line.

Give `--list` a text to see only the entries that have it in their name, user name, address, tags
or notes. Upper and lower case are the same, and every word must be found:

```bash
$ ./apppass --list work
  github  (generated)  octocat  [work, code]
$ ./apppass --list "example.com personal"
```

#### For programs

`--json` prints the result as JSON instead of text, for `--list`, `--info`, `--history`, `--trash`
and `--doctor`. Every key is always present, dates are seconds since the Unix epoch, and a password
appears only if you also pass `--show`:

```bash
$ ./apppass --list --json
[
  {
    "name": "github",
    "kind": "generated",
    "username": "octocat",
    "url": "https://github.com/login",
    "tags": ["work", "code"],
    "notes": "",
    "created_at": 1797882557,
    "changed_at": 1797882557,
    "expires_at": null,
    "previous_passwords": 0,
    "password_stored": true
  }
]
$ ./apppass --list --json | jq -r '.[] | select(.tags | index("work")) | .name'
```

Errors are still text on standard error, and the exit code says what happened.

---

### 📝 **Record Who Signs In and Where**

An entry can hold more than its password: the user name, the address, tags and notes. Give them
when you create or replace a password, or later with `--edit`, which never touches the password:

```bash
$ ./apppass --app gmail --username me@example.com --url https://mail.example.com --tags "mail, personal"
$ ./apppass --edit gmail --notes "Recovery codes are in the safe"
$ ./apppass --edit gmail --url ""        # an empty value clears a field

$ ./apppass --info gmail
Application: gmail
Kind: generated
Username: me@example.com
Tags: mail, personal
Notes:
  Recovery codes are in the safe
Created: 2026-12-21 (UTC)
Password changed: 2026-12-21 (UTC)
```

`--info` never shows the password. These details live in the credential store of your system,
next to the list of applications, and are included in exports. In the interactive interface, open
an entry and press `e` to edit them.

---

<a id="sync"></a>
### 🔁 **The Same Passwords on Several Computers**

There is no account and no server. The computers share an encrypted file, through whatever you
already have for that: a folder of Dropbox, OneDrive, iCloud or Syncthing, a network drive, a USB
stick. Run the same command on each of them, whenever you want them to be the same:

```bash
$ ./apppass sync ~/Dropbox/vault.apppass
Passphrase to encrypt the file with:
Type it again:
  sent       bank
  sent       gmail
The vault and '~/Dropbox/vault.apppass' are the same now.
```

On another computer, with the passphrase of the file:

```bash
$ ./apppass sync ~/Dropbox/vault.apppass --dry-run     # what it would do
$ ./apppass sync ~/Dropbox/vault.apppass
  received   bank
  conflict   gmail  (changed in both places: the one in the file is more recent, and the one here is in its history)
  to trash   old forum  (deleted on another computer)
```

What it does with each entry:

- **Changed in one place**: the others get it, with its details, its other secrets and its one-time
  codes.
- **Deleted in one place**: it goes to the trash of the others, unless it was changed there
  meanwhile. Then it stays.
- **Changed in two places**: the most recent one stays. The password of the other goes to the
  history of the entry, and its other secrets, one-time codes and notes, if they are not the same,
  are kept as secrets of the entry, with the date in their name.
- **A file that does not come from the last one**, as when a cloud service brings an old copy back or
  two computers write it at the same time, deletes nothing.

Temporary passwords, previous passwords, the trash, the settings and the master password are of each
computer and do not go in the file. Two vaults that already have things can share a file: the first
time nothing is deleted.

Whoever has the file can try passphrases against it for as long as they like, as with an
[encrypted export](#encrypted-export-format), and the service that keeps it is one of them: **use a
long one**. To not type it every time, keep it in the vault: `--passphrase-from ENTRY` takes it from
there. If two computers write the file at the same time, a service may keep one of them as a
"conflicted copy": synchronise again on both, and then you can delete that copy.

---

<a id="run"></a>
### 🚀 **Give Secrets to a Program**

Programs read their secrets from environment variables, which are usually kept in a `.env` file in
plain text next to the code. `run` takes them from the vault instead, and gives them to the program
that you name and to nothing else:

```bash
$ ./apppass run --env DB_PASS=postgres -- npm start
$ ./apppass run -e API_KEY="github#api key" -e DB_PASS=postgres -- python app.py
```

`DB_PASS=postgres` gives the password of the entry `postgres`, and `ENTRY#SECRET` one of its
[other secrets](#other-secrets), or its `username`, `url` or `notes`. Everything after `--` is the
program and its arguments.

If there are many, put them in a file. It says where each one comes from and has no secrets in it,
so it can be shared with the code:

```bash
$ cat .env.apppass
# what the server needs
DB_PASS=postgres
API_KEY=github#api key

$ ./apppass run --env-file .env.apppass -- npm start
```

The file decides which of your secrets the program gets, so read one that someone else wrote before
you use it. At a terminal, `run` says what it is giving.

If an entry is missing nothing is run. The exit code is that of the program. The secrets are not
written to a file or to the command line, where other programs could see them, and they do not stay
in your shell. The program itself can do what it wants with them, and on most systems other
programs that run as you can read the environment of one that is running. The
`APPPASS_MASTER_PASSWORD` variable is taken out of what the program gets.

---

<a id="git"></a>
### 🐙 **Let Git Use Your Tokens**

Git can ask `apppass` for the user name and the token of a server, instead of keeping them in a
plain file or asking you. Tell it once:

```bash
$ git config --global credential.helper '!apppass git-credential'
```

The next time you type a token, Git gives it to `apppass`, which keeps it in an entry called like
the server, and it is not asked for again. To use a token that is already in your vault, record the
address and the tag `git`:

```bash
$ ./apppass edit "github token" --url https://github.com --username octocat --tags git
```

**Only the entries with the tag `git` are used.** The password with which you sign in to the site is
not given to Git, nor replaced, nor deleted. When a server refuses a token, Git asks for it to be
deleted, and it goes to the trash, from where `apppass restore` brings it back.

With several accounts on a server, say which one with its user name in the address of the
repository: `https://octocat@github.com/…`. An address with a path, like `https://github.com/team`,
is only for the repositories under it, and needs `git config --global credential.useHttpPath true`,
since Git does not say which one it is asking about otherwise. What is for `https` is never given
for `http`. If the
vault has a master password, open it for a while with [`apppass unlock`](#unlock-session): Git leaves
no way to ask for it. To use a [separate vault](#separate-vaults), write `'!apppass --vault work
git-credential'`.

---

<a id="ssh"></a>
### 🗝️ **Sign In With SSH Keys**

The keys of `ssh` are usually files in `~/.ssh`, where any program that runs as you can copy them.
`apppass` keeps them in the vault and signs with them when `ssh` asks, without ever handing them over.

Make a key for an entry that you have. What it prints is the public half, the line that a server
wants in its `authorized_keys`, or a site such as GitHub in its settings:

```bash
$ ./apppass ssh-key new github --comment me@laptop
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPq1… me@laptop
```

Then run `ssh`, `git` or anything that uses them through the agent:

```bash
$ ./apppass ssh-agent -- git push
$ ./apppass ssh-agent --key github -- ssh git@github.com
$ ./apppass ssh-agent --for 8h -- bash
```

The last one opens a shell where `ssh` works for as long as you are in it. Without a program, the
agent prints its address and stays until you press Ctrl-C: set `SSH_AUTH_SOCK` to it in the terminals
where you want it.

If you already have a key in a file, `add` keeps it, asking for its passphrase if it has one.
`public` prints the public half again:

```bash
$ ./apppass ssh-key add github --file ~/.ssh/id_ed25519
$ ./apppass ssh-key public github
```

The file is not deleted: do it yourself once you have seen that the one in the vault works. In the vault
the key has no passphrase, because the [master password](#master-password) is what protects it. If the vault
has none, `add` asks before it keeps a key that has a passphrase in its file.

- **Only Ed25519 keys**, the ones that `ssh-keygen` makes if it is not told otherwise. An RSA key does
  not fit in the credential store of Windows.
- **While the agent is there, programs that run as you can ask it to sign**, as with any SSH agent. None
  gets the key. Use `--key` to give it only the ones it needs, and do not forward it (`ssh -A`) to a
  computer that you do not trust.
- **It forgets the keys when nothing is signed for the [auto-lock](#auto-lock) time**, five minutes if
  you have not changed it, or for what `--for` says. The program goes on, and `ssh` says that the
  agent refused. `apppass lock` does not end an agent that is running.
- **A server lets in only some attempts**, often six, and `ssh` tries every key that it is offered. If you
  have many, say which one with `--key`.
- **On Windows it works with the OpenSSH that comes with the system.** The `ssh` that comes with Git
  cannot use it, so `ssh-agent` tells Git to use the other one, unless `GIT_SSH_COMMAND` or `GIT_SSH`
  already say which. That is also instead of what `core.sshCommand` says in the settings of Git.
- **The key is one more [secret](#other-secrets) of the entry**, called `ssh key`: it is exported and
  synchronised with it, and encrypted if the vault has a [master password](#master-password). `apppass get github --field "ssh key"` gives the private key, to
  use it without `apppass`.

---

<a id="audit"></a>
### 🩺 **Audit Your Passwords**

`audit` looks for the passwords that are worth changing: the ones used in more than one place, the
ones that can be guessed, and the ones that have been the same for long.

```bash
$ ./apppass audit
  forum
      used also for shop
      weak, it could be guessed in 46 minutes: This is similar to a commonly used password
  shop
      used also for forum
      weak, it could be guessed in 46 minutes: This is similar to a commonly used password
  bank
      old, the same for 412 days
Error: 3 of 27 passwords should be changed: `apppass update NAME` makes a new one, to be set on the site too

$ ./apppass audit --older-than 90d              # what counts as old: a year if not said, or never
$ ./apppass audit --leaked                      # look for them in what was stolen from sites too
$ ./apppass audit --json                        # for programs
```

**Nothing leaves your computer unless you say `--leaked`.** How easy a password is to guess is
estimated by looking for what people do, such as words, names, dates and keyboard rows. It is an
estimate: one that is not reported can still have been stolen from a site.

**With `--leaked`** the passwords are looked for in [Have I Been Pwned](https://haveibeenpwned.com/Passwords),
which has hundreds of millions that were. It is not told any of them: `apppass` sends the first 5 of
the 40 characters of the SHA-1 hash of each one, receives all the hashes that start like that, and
looks for yours here. Whoever answers sees your address on the Internet, how many different passwords
you asked about and those 5 characters of each, which about one in a million passwords share. The
names of the applications are not sent. It is `curl`, which Windows, macOS and most Linux systems
have, that asks. If any answer is missing the audit fails, instead of saying that all is well.

The exit code is 8 when something was found and 0 when nothing was. An entry with a
[reminder](#rotation) is old when its reminder says so.

---

<a id="rotation"></a>
### 📅 **Be Reminded to Change a Password**

Some passwords have to be changed every so often, because a policy asks for it or because you want
to. Say how often, with `d`, `w` or `y`, and `apppass` says when it is time:

```bash
$ ./apppass edit bank --rotate-every 90d        # or with add and update; never removes it
$ ./apppass list
  bank  (generated)  me@example.com  (to be changed, 12 days late)
$ ./apppass list --due                          # only the ones it is time to change
$ ./apppass update bank                         # and then change it on the site
```

You are also reminded when you `get` it at a terminal. The time is counted from the last change,
which the vault has always recorded; for an entry of 1.x, where it is not known, it is time at once.
`list --due` prints nothing when there is nothing to change, so a scheduled task can run it and
warn you when it says something. Nothing is changed by itself: only the site can do that.

---

<a id="other-secrets"></a>
### 🔐 **Keep Other Secrets With an Entry**

A PIN, an API key or the recovery codes of an account are as secret as its password. Notes are
not the place for them, since `info` prints them. `--secret` keeps them the way passwords are kept,
under a name that you choose:

```bash
$ ./apppass edit bank --secret pin                        # typed at a hidden prompt
$ ./apppass edit github --secret "recovery codes" < codes.txt
$ ./apppass get bank --field pin                          # copied, like a password; --show prints it
$ ./apppass edit bank --remove-secret pin                 # destroys it
```

`info` and `list --json` say what the secrets of an entry are called and never what they are. They
go to the trash and come back with the entry, and they are part of an export, in a column called
`secrets`. Replacing one does not keep the one before: only passwords have a history. An entry can
have up to 20.

`--field` also reads what is recorded as `username`, `url` or `notes`, which is handy in a script.

---

<a id="qr"></a>
### 📱 **A Password for the Phone**

`--qr` draws the password on the terminal, for the camera of a phone to read. Nothing goes through
the clipboard or through any network:

```bash
$ ./apppass get netflix --qr
$ ./apppass get bank --field pin --qr
```

With the tag `wifi`, the code is the one that joins a wireless network. The network is called like the
entry, or like its user name if it has one:

```bash
$ ./apppass add "Home 5G" --custom
$ ./apppass edit "Home 5G" --tags wifi
$ ./apppass get "Home 5G" --qr           # the visitors point their camera at it
```

It stays on the screen, as with `--show`: clear it when you are done.

---

<a id="one-time-codes"></a>
### 🔢 **One-Time Codes (2FA)**

`apppass` can give the six digits that a site asks for as a second factor. When you turn it on, the
site shows a QR code and, next to it, a text or a link that starts with `otpauth://`. Give that
text to `--totp`, and ask for a code whenever you need one:

```bash
$ ./apppass edit github --totp
Seed of the one-time codes of 'github':
Type it again:
The one-time codes of 'github' were set up. To finish, the site asks for one: `apppass code NAME`.

$ ./apppass code github
492039  (for 'github', good for 17 more seconds)
It is on the clipboard, which will be cleared in 45 seconds.
```

Instead of the text you can give a screenshot of the QR code, saved as a PNG file, which is what the
systems save screenshots as:

```bash
$ ./apppass edit github --totp --image ~/Pictures/screenshot.png
The one-time codes of 'github' were set up. To finish, the site asks for one: `apppass code NAME`.
Delete the picture now: whoever has it can make the same codes.
```

In a script, `code` prints only the digits. In the interactive interface, press `t` on an open
entry, and `k` to keep the key of the site. `--remove-totp` destroys the seed. The codes depend on the clock of the computer: if a site
refuses them, check that it is right.

**Think about whether you want it here.** With the password and the second factor in the same
place, whoever gets into your vault has both. It still protects you when a password is stolen from
the site or guessed, which is the usual case, but for the accounts that matter most keep the second
factor on another device. If you keep it here, a [master password](#master-password) is worth
having.

The seed is kept, encrypted and exported like the [other secrets](#other-secrets) of the entry, in a
column called `totp`. The seeds in the files of other password managers are imported.

---

### ❌ **Delete a Password**

Delete an application. You are asked first, and it goes to the trash instead of being destroyed:

```bash
$ ./apppass --delete gmail
Delete 'gmail'? It goes to the trash, from where it can be restored for 30 days. [y/N] y
'gmail' was moved to the trash, where it stays for 30 days. `apppass --restore NAME` brings it back.
```

A script has nobody to answer the question, so it must say `--yes`; without it the command fails
and nothing is deleted.

```bash
$ ./apppass --trash                      # what can still be restored: names and dates
$ ./apppass --restore gmail              # back as it was: password, details, previous passwords
$ ./apppass --delete gmail --permanent   # skip the trash
$ ./apppass --empty-trash                # destroy everything in it
```

What has been in the trash for 30 days is destroyed the next time `apppass` runs. The name of a
deleted entry is free at once, and an entry cannot be restored while its name is in use again.
Temporary passwords are destroyed straight away. In the interactive interface, "Trash" is in the
main menu.

---

### ♻️ **Update a Password**

Regenerate the password of an application:

```bash
$ ./apppass --update gmail
Password updated successfully for 'gmail'.
It is on the clipboard, which will be cleared in 45 seconds.
```

Replace it with a password of your choice, typed at a hidden prompt:

```bash
$ ./apppass --update-custom gmail
New password for 'gmail':
Type it again:
Password updated successfully for 'gmail'.
```

or sent through standard input, for scripts:

```bash
$ printf '%s\n' "$NEW_PASSWORD" | ./apppass --update-custom gmail
```

#### Previous passwords

Replacing a password does not lose the one it replaces: the last five are kept. That covers the
usual accident, where the new password is saved here but the change on the site did not go
through.

```bash
$ ./apppass --history gmail
Previous passwords of 'gmail', the most recent first:
  1  replaced 2026-12-21 (UTC)  generated
  2  replaced 2026-11-02 (UTC)  custom

$ ./apppass --get gmail --previous 1      # read one, like any other password
$ ./apppass --rollback gmail              # make the most recent one current again
```

A roll-back keeps the password it replaces, so it can itself be undone. In the interactive
interface, open an entry and press `h`. Previous passwords are removed when the entry is deleted,
and they are not part of an export.

---

<a id="rename"></a>
### 🏷️ **Rename an Application**

```bash
$ ./apppass rename gmail "google mail"
'gmail' is called 'google mail' now.
```

Only the name changes: the password, what is recorded about it, its other secrets and its previous
passwords stay. A name that is taken is an error and nothing is changed.

---

### 📂 **Export Passwords to a File**

Save all your permanent passwords to a file. With `--encrypt` the file is encrypted with a
passphrase that you type at a hidden prompt (or send through standard input from a script):

```bash
$ ./apppass --export vault.apppass --encrypt
Passphrase to encrypt the file with:
Type it again:
12 passwords exported to 'vault.apppass', encrypted.
The file is encrypted with your passphrase. Without the passphrase it cannot be read by anyone, you included: there is no way to recover it.
```

Without `--encrypt` it is a CSV file that anything can read:

```bash
$ ./apppass --export passwords.csv
12 passwords exported to 'passwords.csv'.
Warning: the exported file holds your passwords in plain text. ...
```

What to expect from an export:

- **Encrypted, it is safe to keep and to copy around.** The passphrase must have at least eight
  characters; make it a long one, because whoever gets the file can try passphrases against it
  for as long as they like. Nothing else is needed to read the file back, and nothing can read
  it without the passphrase. The format is described [below](#encrypted-export-format).
- **In plain text, anyone who gets the file gets your passwords.** Delete it when you no longer
  need it.
- **Either way the file is created so that only you can open it**: with mode 0600 on Linux and
  macOS, and on Windows with the permissions of the folder removed and access left to its owner.
  If that cannot be done (on a drive without permissions, for example), the warning says so.
- **It never replaces an existing file** unless you add `--force`.
- **It is complete or it is not written.** If any listed password cannot be read, no file is
  created and the problem is reported.
- **It round-trips exactly.** The file is standard CSV (RFC 4180) with the header
  `application,password,username,url,notes,tags`; commas, quotes, spaces and line breaks are
  preserved. Values that a spreadsheet would run as a formula are written with a leading
  apostrophe, which `--import` removes again. A column called `secrets` follows if some entry has
  [other secrets](#other-secrets), one called `totp` if some has one-time codes and one called
  `rotate_every` if some has a reminder; apppass 2.0 does not know them.
- Temporary passwords are left out, and so are the trash and the previous passwords.

---

<a id="backup"></a>
### 💾 **Copies That Make Themselves**

`backup` saves an encrypted export in a folder, with a name of its own, and deletes the oldest ones.
What encrypts it is the password of an entry of the vault, so that there is nothing to type:

```bash
$ ./apppass add backup --memorizable --words 6     # or --custom, for one that you already know by heart
$ ./apppass backup --to "$HOME/OneDrive/apppass" --passphrase-from backup
12 passwords saved in '/home/me/OneDrive/apppass/apppass-default-k3v9x0qa-2026-12-22-153012-48-5f0c9a7be2d14386.apppass', encrypted.
It opens with the password of 'backup'. Keep that password somewhere else too: if the vault is lost, the copies cannot be opened without it.
```

Tell it once and it is done by itself:

```bash
$ ./apppass config backup-folder="$HOME/OneDrive/apppass"
$ ./apppass config backup-passphrase=backup
$ ./apppass config backup-every=1w       # 1d, 2w... or never, which is what it says at first
$ ./apppass config backup-keep=10        # the number of copies that are kept
```

- **There is no program running in the background.** The first command that opens the vault once the
  time is up saves the copy after doing its own work, and so does the interactive interface when you
  close it. A vault that has not changed since the last copy is not copied again.
- **A copy that cannot be made is said**, on standard error, after every command until it can: the
  disk is not connected, or the entry with the passphrase is gone. The command itself does not fail.
- **An old copy is deleted only after the new one has been read back** and has every password. Only
  the copies of the same vault of the same computer are counted and deleted, so several computers can
  use the same folder, and any other file in it is left alone. The end of the name is a code that only
  your vault can make: a file that someone else put there, or changed, does not pass for a copy.
- **To bring one back**: `apppass import FILE`, on any computer, with the passphrase.
- **A copy opens with the passphrase that it was made with.** If you set another
  `backup-passphrase`, or that entry gets another password, a new copy is made at once, and the ones
  that were there still need the password before.

---

### 📂 **Import Passwords from a CSV File**

Import passwords from a file written by `--export`. An encrypted file asks for its passphrase; a
CSV file with just two columns, application and password, works too:

```bash
$ ./apppass --import vault.apppass
Passphrase of the file:
Passwords imported from 'vault.apppass': 12 created, 0 replaced, 0 skipped.
```

An encrypted file can only have been written by someone who has its passphrase; a plain one could
have been written, or changed, by anyone. When you expect an encrypted file, say so with
`--encrypted`: a plain file in its place is then refused instead of being imported.

```bash
$ ./apppass --import vault.apppass --encrypted
```

#### Coming from another password manager

`--import` also reads the CSV files that other password managers and browsers export. The columns
are recognised by what they are called (name or title, user name, password, URL, notes, tags,
folder or group), which is how Bitwarden, KeePass and KeePassXC, LastPass, Firefox, Safari and
the Chromium browsers (Chrome, Edge) write theirs, so nothing has to be converted first. A file
whose header cannot be used is refused, and nothing is imported:

```bash
$ ./apppass --import bitwarden_export.csv --dry-run     # see what it would do
$ ./apppass --import bitwarden_export.csv
Passwords imported from 'bitwarden_export.csv': 87 created, 0 replaced, 0 skipped (3 without a password left out).
  Written by another program; the columns used are: name, password, user name, address, notes, tags.
```

The name, user name, address and notes of each entry are kept, and its folder or group becomes a
tag. Entries without a password (notes, cards) are left out and counted. An entry without a name,
as in a browser export, is named after its site, and entries with the same name are told apart by
who signs in (`Google`, `Google (work)`). The seeds of [one-time codes](#one-time-codes) are imported
too, and the ones that cannot be understood are counted, so that you do not lose them without
noticing. Such an export is plain text: delete it once it is imported.

The whole file is checked before anything is written. If any row is malformed, has an invalid name
or an empty password, or repeats a name, nothing is imported and every offending line is reported.
When a password is replaced, an empty cell leaves that detail of the entry as it was.

An import never replaces a password you already have unless you say so:

```bash
# See what would happen, without changing anything
$ ./apppass --import passwords.csv --dry-run
'passwords.csv' is valid. Nothing was changed.
  11 new: ...
  1 already in the vault: gmail

# Keep the passwords already in the vault and import the rest
$ ./apppass --import passwords.csv --on-conflict skip

# Replace the passwords in the vault with the ones in the file
$ ./apppass --import passwords.csv --on-conflict overwrite
```

Only import files you trust: a file is the same as handing over a list of passwords to store.

---

### ⏰ **Generate a Temporary Password**

Create a random password that expires after a defined time:

```bash
$ ./apppass --temporary MyApp --ttl 300
Temporary password saved for 'MyApp'
Temporary Password: 7aB8cD9EfGhJkLmNpQrStUvWxYz012
It expires in 300 seconds.
```

Once the time is up `apppass` no longer returns the password, and removes it from the credential
store the next time it runs (the interactive UI removes it while it is open). `apppass` does not
stay running in the background, so nothing is deleted at the exact second of expiry.

A temporary password never replaces an existing permanent one. `--otp` is kept as an alias of
`--temporary`; note that this is a random password with a deadline, **not** a TOTP/2FA code.

---

### 🤓 **Generate a Memorable Password**

Create a passphrase that is easy to remember and hard to guess:

```bash
$ ./apppass --memorizable BlogApp
Memorizable password saved for 'BlogApp' (6 words, about 84 bits of entropy).

$ ./apppass --memorizable Bank --words 8
Memorizable password saved for 'Bank' (8 words, about 110 bits of entropy).
```

The passphrase is made of words drawn uniformly at random from the
[EFF long word list](https://www.eff.org/dice) (7,776 words), capitalized and followed by a
two-digit number, for example `Abacus-Velvet-Mosaic-Thimble-Granola-Uptown-42`. `--words` accepts
from 5 to 12 words.

> **Upgrading from 1.x:** memorizable passwords created by earlier versions (`Word-NN-Word`, such
> as `Tiger-85-Cloud`) had only 5,696 possible values. `apppass --doctor` lists them as *weak*;
> replace each one with `apppass --update <name>` and change it on the site.

---

<a id="auto-lock"></a>
### 🕗 **Auto-Lock**

Auto-lock belongs to the interactive interface (`--ui`), the part of `apppass` that stays running.
When no key is pressed for five minutes it forgets every password it is holding, so that
nothing is left on an unattended screen. What happens next depends on the vault:

- **With a [master password](#master-password)** the vault is locked: the key that reads it is
  dropped and the interface shows the unlock screen, waiting for the master password. `l` in the
  menu does the same at once.
- **Without one** there is nothing to unlock, so the interface closes:

```
apppass closed after 300 seconds without input (auto-lock).
```

Change the idle time, or turn it off with `0`, from the **Auto-Lock** entry of the menu or with
`apppass --config auto-lock=120`. The value is remembered.

The commands that wait with something of the vault, [`login`](#login) and [`ssh-agent`](#ssh), do not
wait longer than that either. It does not apply to the others, such as `apppass --get gmail`, which end
as soon as they have answered: with a master password, each of them asks for it. The old `--lock` option printed
a message and did nothing; it has been removed.

---

<a id="master-password"></a>
### 🔑 **Master Password**

By default `apppass` relies on the credential store of your system, which hands your passwords to
any program that runs as you. A master password changes that: what the vault holds is encrypted
before it is stored, with a key that only the master password gives.

```bash
$ ./apppass --master-password set
New master password:
Type it again:
The vault has a master password now, and everything in it is stored encrypted.

$ ./apppass --get gmail
Master password:
Password for 'gmail' copied to the clipboard. It will be cleared in 45 seconds.

$ ./apppass --master-password change     # replace it; the data is not rewritten
$ ./apppass --master-password remove     # back to the credential store alone
$ ./apppass --master-password status     # says whether the vault has one, without asking for it
$ ./apppass --master-password repair     # finish encrypting after a `set` that was interrupted
```

What it means in practice:

- **Every command that reads or changes the vault asks for it**, at a hidden prompt. A script
  gives it in the `APPPASS_MASTER_PASSWORD` environment variable instead. Without either, the
  command fails with exit code 7 and does nothing. `--help`, `--version` and
  `--master-password status` do not ask. `--config` and `--generate` do: the settings are part
  of what is protected, so that nobody else can turn the auto-lock off or make your next
  generated password a short one.
- **What is encrypted**: passwords, previous passwords, other secrets, what is in the trash, what is recorded
  about each entry (user name, address, notes, tags, dates) and the settings.
- **What is not: the names.** Each password is an entry of the credential store labelled with the
  name of its application, as it always was. Whatever can list the store sees those labels, and
  with them which applications you keep passwords for and how many. It does not see anything
  stored under them.
- **The interface asks for it again** before it changes or removes it, so that whoever finds the
  interface unlocked cannot lock you out of your own vault.
- **On Windows a very long password does not fit encrypted.** The Windows credential store takes
  2560 bytes for a value, and an encrypted value takes about a third more room than the value: a
  password over roughly 900 bytes cannot be stored encrypted there. `set` says which entry is too
  long before it changes anything.
- **Nobody can read the vault without the master password, you included**, unless you prepared a
  [recovery code](#recovery-code) before you forgot it. Keep an export somewhere safe too
  (`--export --encrypt` has a passphrase of its own): it is what is left if the computer is lost.
- **Choose a long one.** A program that copies the credential store can try master passwords
  against the copy for as long as it likes. Each try costs it 64 MiB of memory and a fraction of
  a second, which makes a long passphrase out of reach and a short one not.
- **If it stops asking, stop.** A program with access to the credential store cannot read a
  protected vault, but it can delete it, and a deleted vault looks like one that never had a
  master password. If `apppass` no longer asks for yours and your entries are gone, do not store
  anything new until you know why. A script cannot notice, so `apppass` does it for the script:
  when `APPPASS_MASTER_PASSWORD` is set and the vault has no master password, the command stops
  without reading or writing anything.
- **Changing it does not make a new key.** `change` wraps the same data key with the new master
  password, which is why it is instant. Someone who knew the old one and kept a copy of your
  credential store from then still has that key. If that may have happened, changing it is not
  enough: `remove` it and `set` a new one, which makes a new key (your passwords are stored
  unencrypted in between), and then change the passwords themselves.
- **An interrupted `set` leaves the vault part encrypted.** `apppass` then refuses what is not
  encrypted instead of trusting it, and says so. `--master-password repair` encrypts the rest; it
  asks first, because it takes whatever it finds unencrypted as yours.
- **A list that was deleted is not an empty vault.** The list of a protected vault is stored
  encrypted even when there is nothing in it. If it is missing, `apppass` says so and stops,
  and it will not remove the master password, which would throw away the key of entries that
  nothing names any more. `--master-password repair` starts an empty list, and `--adopt NAME`
  lists again an entry whose name you remember.

<a id="recovery-code"></a>
#### If you forget it

A recovery code opens the vault too, and only to set another master password. Make it while you still
know the one that there is:

```bash
$ ./apppass master-password recovery-code
Master password:
The recovery code of the vault:

    7K3QD-0XV9M-R2T5H-C8WNA-4JZ6P-E1BYG

Write it on paper and keep it where you keep what matters: it is not shown again. [...]

$ ./apppass master-password recover          # the day that you need it
Recovery code: 7k3qd 0xv9m r2t5h c8wna 4jz6p e1byg
New master password:
Type it again:
The vault has another master password now. The recovery code is still good.

$ ./apppass master-password remove-recovery-code
```

- **It is not kept anywhere.** It has 150 bits of chance, so trying codes leads nowhere, and what the
  store keeps does not say what it is.
- **Another code takes the place of the one before**, which does not open the vault any more. The key of
  the vault is still the same: someone who had the old code *and* a copy of your credential store from
  then can still read it. If that may have happened, `remove` the master password and `set` it again,
  which makes a new key, and change the passwords themselves.
- **It opens this vault in this computer.** It is not a copy of the vault: without the credential store
  there is nothing to open. An export, or the [copies](#backup), are for the day that the computer is lost.
- **Changing the master password does not change it**, and removing the master password removes it too. Whoever
  finds the paper needs your user account as well.
- **It asks for the master password even if the vault is unlocked**, so that nobody makes one for
  themselves from a session that was left open.

<a id="windows-hello"></a>
#### With your finger or your face

On Windows, the vault can also open with Windows Hello: the finger, the face or the PIN with which you
sign in to the computer.

```bash
$ ./apppass master-password biometric
Master password:
Windows Hello asks twice: to make a key for the vault and to use it. Its window may be behind this one.
Windows Hello opens the vault now. The master password still does.

$ ./apppass get gmail
Waiting for Windows Hello. Its window may be behind this one.
Password for 'gmail' copied to the clipboard. It will be cleared in 45 seconds.

$ ./apppass unlock --biometric --for 1h     # and nothing else is asked for an hour
$ ./apppass master-password remove-biometric
```

- **If it does not recognise you, or you cancel it, the master password is asked for.** Scripts and
  sessions of `ssh` are not asked with a window that nobody would see: they need the master password.
- **It is not a yes or a no.** Windows makes a key for the vault, in the security chip of the computer if
  it has one, and uses it only when it recognises you. What opens the vault is worked out with that key,
  and is not stored.
- **The PIN opens it too**, so the vault is as hard to open as your PIN is to guess, in your computer. If you
  reset the PIN, that key may be gone: use the master password and set it up again.
- **Refuse if you have not just run `apppass`.** Another program that runs as you can ask Windows Hello for the
  same, and by accepting you would open the vault to it.
- **To change or remove the master password, to make a recovery code and to set this up, the master password is
  needed.** Do not forget it: Windows Hello works only in this computer.
- **There is no Touch ID.** macOS keeps a key under it only for programs signed with a certificate of Apple,
  which `apppass` does not have. Asking for the finger without a key behind it would protect nothing.

<a id="unlock-session"></a>
#### Not typing it every time

`unlock` keeps the vault open for a while, for the commands that come after:

```bash
$ ./apppass unlock --for 15m             # s, m or h; 15 minutes if not said, 12 hours at most
Master password:
The vault is unlocked for 15 minutes. `apppass lock` locks it before.

$ ./apppass get gmail
(unlocked for 14 minutes more; `apppass lock` ends it)
Password for 'gmail' copied to the clipboard. It will be cleared in 45 seconds.

$ ./apppass lock
The vault is locked.
```

A process that stays in the background keeps the key in its memory, and it is written nowhere. It
ends when the time is up, with `apppass lock`, or when you turn the computer off. Closing the
terminal does not end it.

**While it lasts, any program that runs as you can get into the vault**, as if it had no master
password: ask for no more time than you need. Even then the master password is needed to change it,
to remove it and to destroy a vault, so whoever finds your terminal open cannot lock you out. The
interactive interface does not use the session: it asks when it starts and has its own auto-lock.

#### How it is stored

The data is encrypted with a random 256-bit key and XChaCha20-Poly1305. That key is stored wrapped
with a key derived from the master password by Argon2id (64 MiB, three passes), so changing the
master password does not rewrite the vault. Each value is tied to the entry it belongs to, and a
value that is not encrypted is refused in a vault that has a master password: a program that can
write to the store cannot swap passwords between entries or plant one of its own. Nothing that is
stored unencrypted decides what happens to the vault either: giving the master password only ever
reads it, and the vault is decrypted only when you remove the master password yourself.

---

<a id="separate-vaults"></a>
### 🗂️ **Separate Vaults**

Keep passwords that have nothing to do with each other apart. A vault has its own list, trash,
settings and, if you give it one, its own master password:

```bash
$ ./apppass vault create work
$ ./apppass --vault work add vpn
$ ./apppass --vault work list
$ ./apppass --vault work master-password set
$ ./apppass --vault work ui
$ ./apppass vault                        # which there are; the one in use has a mark
$ ./apppass vault delete work            # destroys it with everything in it; asks first
```

`--vault` goes with every command and option. To work in one for a while, put its name in the
`APPPASS_VAULT` environment variable; `--vault default` is the vault that is always there, which is
the one you have been using.

A vault has to be created before it is used: a mistyped name is an error, and does not open an
empty vault. The names of the vaults are not encrypted, even if they have a master password: they
are part of the labels of their entries in the credential store.

To take entries from one to another, with their details, other secrets, one-time codes and previous
passwords:

```bash
$ ./apppass move vpn jira --to work      # from this vault to 'work'
$ ./apppass move vpn --to work --keep    # to have it in both
$ ./apppass --vault work move vpn --to default
```

If one of them cannot go, because its name is taken there for instance, none does. What there was in
the first vault goes to its trash. If the other vault has a master password it is asked for; a script
opens it before with `apppass --vault work unlock`. If it has none and the first one does, you are
asked first, since what goes there stops being encrypted.

---

### ⚙️ **Settings**

What you would otherwise repeat in every command can be set once:

```bash
$ ./apppass --config
length = 30                 Length of generated passwords, from 8 to 128
symbols = off               Symbols in generated passwords: off, on (!@#$%^&*-_=+?) or the symbols to use
no-ambiguous = off          Leave the characters that look alike (0Oo1lI|) out of generated passwords: on or off
clipboard-timeout = 45      Seconds a copied password stays on the clipboard, from 1 to 600
auto-lock = 300             Seconds without input after which the interactive interface locks, from 10 to 86400, or 0 for never
history = 5                 Previous passwords kept for each application, from 0 (none) to 20
trash-days = 30             Days a deleted application stays in the trash, from 0 (destroyed at once) to 365
backup-folder = none        Folder where the copies of the vault are saved, or none
backup-passphrase = none    Application whose password encrypts the copies of the vault, or none
backup-every = never        How often a copy is made by itself: a number followed by d, w or y, or never
backup-keep = 10            Copies of the vault that are kept, from 1 to 365

$ ./apppass --config symbols=on      # change one
$ ./apppass --config length          # read one: prints 30
$ ./apppass --config length=         # put its default back
```

A command can still say otherwise for once: `--length`, `--symbols` or `--no-symbols`,
`--no-ambiguous` or `--ambiguous`, `--clipboard-timeout`. The settings are stored in the
credential store of your system, next to the list of applications, and a value that is not valid
is refused instead of being replaced by a default.

---

### 🖥️ **Interactive TUI Mode**

Launch the interactive terminal user interface (requires `tui` feature):

```bash
$ ./apppass --ui
```

The TUI provides a keyboard-driven interface with live timers, split-pane metadata previews, and contextual help (`?` or `F1`):
- **↑↓** / **j k**, **PgUp**, **PgDn**, **Home**, **End**: Move through any menu or list
- **/**: Live search (with fuzzy suggestions for typos) across names, user names, addresses, tags and notes
- **f**, **s** (in the password list): Cycle quick filters (All, Due, 2FA, Temporary, Generated, Custom) and sort order
- **Enter**: Select option or open entry details with live 2FA countdown
- **Tab** / **BackTab**: Switch between input fields (with `Ctrl+W`/`Ctrl+U`/`Ctrl+A`/`Ctrl+E` editing and bracketed paste)
- **Esc**: Go back / Cancel (in a list, clears search or filter first)
- **q**: Quit from the main menu, or show QR code (including Wi-Fi QR) from an open entry or secret
- **l**: Lock the vault immediately from the menu, or start Guided Sign-In from the list/view
- **c**, **u**, **t**: Copy the password, user name, or live one-time code (`Ctrl+L` clears the clipboard immediately)
- **a**, **g**, **p**, **d**: Create an entry (`a`), regenerate (`g`), set custom password (`p`), or delete (`d`) directly
- **e**, **n**, **m**, **o**: Edit details (with multi-line notes), rename, move/copy to another vault, or open its web page
- **f**, **k**, **h**, **S**: Manage other secrets, 2FA seed, password history, or Ed25519 SSH keys
- **F2**: Show or hide a password/passphrase while typing
- **F3**, **F4**, **F5** (in Create / Generator): Toggle symbols, exclude look-alike characters, or switch mode
- **F3**, **F6**, **F7** (in Unlock): Use [Windows Hello](#windows-hello), switch vaults, or recover with a recovery code

Passwords stay masked until you ask to see them. Lists and split-pane previews hold only metadata: a
password is read from the credential store at the moment you view, copy or edit it, and forgotten when
you leave that screen or when auto-lock triggers.

Features available in TUI:
- Unified entry creation (auto-generated, custom with live strength meter, memorizable Diceware, temporary) with optional details
- Scratchpad generator for creating and copying passwords or passphrases without saving them
- Split-pane password list with live badges (`[2FA]`, `[SSH]`, `[temp]`, rotation reminders), filters, sorting and guided sign-in
- Live TOTP (2FA) countdown progress bar, QR codes (including Wi-Fi networks), and Ed25519 SSH key management
- Full entry lifecycle from one place: regenerate, set custom password, rename, edit multi-line notes, history/rollback, move/copy across vaults, and trash/restore
- Import (with `F5` dry-run preview and `F6` conflict policy) and Export (plain or encrypted)
- Settings & Automatic Backups screen managing all 11 settings and instant encrypted backups
- Security Hub: master password, 30-character recovery codes (creation and locked-vault recovery), Windows Hello, and Vault Doctor (diagnose, repair, adopt)
- Audit passwords (weak, reused, old with adjustable threshold, quick regenerate, and non-blocking leak check)
- Synchronise with a file (`F5` dry-run, `F6` read passphrase from a vault entry)
- Switch, create, and delete vaults

What remains CLI-only is shell integration (`completions`, `man`, `run`, `git-credential`, `ssh-agent`, and background `unlock` sessions).

---

<a id="security-model"></a>
## 🛡️ **Security Model**

`apppass` stores each password in the credential store of your operating system. By default it
relies on that store alone to protect it. With a [master password](#master-password) it also
encrypts everything itself before storing it. Knowing exactly what each of the two gives you, and
what it does not, is the difference between using it well and trusting it with the wrong thing.

### Where your passwords are

| System | Store | Protected by |
|---|---|---|
| Windows | Credential Manager (generic credentials) | Your Windows account (DPAPI) |
| macOS | Your login keychain | Your login password; unlocked while you are logged in |
| Linux | The Secret Service (GNOME Keyring, KWallet, KeePassXC…) | Your login password; unlocked while you are logged in |

Each password is one entry under the service `apppass`, named after the application. Previous
passwords, deleted entries and other secrets are under `apppass-history`, `apppass-trash` and
`apppass-fields`, and
`apppass-meta` holds the list of applications with what is recorded about each, and your settings.
A [separate vault](#separate-vaults) called `work` uses the same names followed by `@work`.
Nothing is written anywhere else: there is no database file, no configuration file and no log.
`apppass` does not connect to other computers: it has no telemetry and no update check. The one
exception is [`audit --leaked`](#audit), when you ask for it. The only
thing that listens is the process of an [`unlock` session](#unlock-session), while one lasts, and
only this computer can reach it.

### What this protects you from

- **Someone who gets your disk but not your login**: a stolen or discarded computer, a backup of
  the disk, another operating system booted on the same machine. The store is encrypted with keys
  derived from your account.
- **Other user accounts on the same computer**, provided they are not administrators.
- **Someone looking at your screen or your shell history**: passwords are not accepted as
  command-line arguments, are not printed unless you pass `--show`, are masked in the interactive
  interface, and are copied to a clipboard that is cleared afterwards and marked so that clipboard
  histories leave it out, where the system supports it.

### What it does not protect you from

- **Programs running as you, unless you set a master password.** This is the important one. Any
  program you run under your own account can ask the credential store for the same entries,
  without a prompt on Windows and Linux. On macOS the keychain may ask before a different program
  reads an entry, but do not treat that as a barrier against software you chose to run. With a
  master password such a program gets the names of your applications and, stored under
  them, only encrypted data. It can still delete that data, or put
  back an older copy of it, and if it watches you type the master password, or reads the memory
  of `apppass` while the vault is unlocked, the master password does not help.
- **Someone at your unlocked session.** Without a master password, whoever can type in your
  terminal can run `apppass --get <app> --show`. With one they are asked for it. Either way, lock
  your screen.
- **Administrators** (`root`, or a Windows administrator), who can act as you.
- **A roaming profile on Windows.** Credentials are saved with enterprise persistence, the only
  mode the underlying library offers, so in a domain with roaming profiles they follow you to
  other computers of that domain. On a personal computer nothing leaves the machine.
- **Memory inspection.** Passwords held by the interactive interface are wiped when they are no
  longer needed, but `apppass` does not lock its memory or disable core dumps, and copies made by
  the terminal, the clipboard or the operating system are outside its control.

### Things worth knowing

- **An export is only as private as you make it.** `--export --encrypt` writes a file that
  cannot be read without its passphrase. Without `--encrypt` the file is plain text: it is
  created so that only you can open it, but anything that runs as you, and anyone you send it
  to, can read it. Delete it when you are done.
- **A temporary password expires for `apppass`, not for the store.** After its time is up
  `apppass` refuses to return it and removes it the next time it runs. Nothing runs in the
  background, so until then the entry is still in the credential store, where another program
  could read it.
- **Deleted entries are kept for 30 days.** A deleted password stays in the credential store, in
  the trash, until it is restored, the 30 days pass or you run `apppass --empty-trash`. To destroy
  one at once, delete it with `--permanent`.
- **Replaced passwords are kept.** The last five passwords of each entry stay in the credential
  store, under keys of their own, until newer ones push them out or the entry is deleted. If a
  password must be gone for good, delete the entry.
- **Names are never hidden.** The list of applications and what is recorded about each (user
  name, address, notes) is kept in the same store. A master password encrypts what is recorded;
  the names stay readable as the labels of the entries.
- **On Linux the passwords travel encrypted** between `apppass` and the Secret Service. A Secret
  Service must be running: on a server without one, `apppass` reports an error instead of
  falling back to a file.

You can see the entries yourself with the tools of your system (`cmdkey /list` on Windows,
Keychain Access on macOS, Seahorse or `secret-tool` on Linux), and check them with
`apppass --doctor`.

To report a security problem, see [SECURITY.md](SECURITY.md).

---

<a id="encrypted-export-format"></a>
### Encrypted export format

The file of [`apppass sync`](#sync) has this same form, with `apppass shared vault 1` as its first
line and JSON as its content.

An encrypted export does not depend on `apppass` to be read. It is a text file:

```text
apppass encrypted export 1
kdf: argon2id m=65536 t=3 p=1
salt: <16 bytes in base64>

<base64, in lines of 76 characters>
```

The key is 32 bytes of Argon2id (version 1.3) over the passphrase and the salt, with the memory
in kibibytes (`m`), the passes (`t`) and the lanes (`p`) of the second line. The body is a 24-byte
nonce, then the CSV content encrypted with XChaCha20-Poly1305 under that key and nonce, then its
16-byte tag. The associated data is the header: its three lines exactly as shown, each ended by a
line feed. Any implementation of those two algorithms, libsodium for one, opens the file.

---

<a id="verifying-a-release"></a>
## 🔏 **Verifying a Release**

Every archive attached to a release is built by the project's GitHub Actions workflow from the
tagged commit, with the exact dependency versions recorded in `Cargo.lock`, and comes with a signed
build provenance attestation. With the [GitHub CLI](https://cli.github.com/):

```bash
gh attestation verify apppass-x86_64-unknown-linux-gnu.tar.gz --repo stescobedo92/apppass
```

The SHA-256 checksums are listed in the release notes and in `sha256sums.txt`. The binaries are not
code-signed with an operating-system certificate, so Windows SmartScreen and macOS Gatekeeper may
still warn the first time you run them. [`packaging/README.md`](packaging/README.md#code-signing)
says what signing them would take.

When installing with Cargo, use `cargo install apppass --locked` to build with the same audited
dependency versions.

---

## 🧪 **Development**

Run the whole test-suite with:

```bash
cargo test --features test-store
```

The tests never touch your real credential store. Unit tests use an in-memory store, and the
integration tests run a binary built with the test-only `test-store` feature against a temporary
directory. A `test-store` build refuses to start unless `APPPASS_TEST_STORE` points to a directory,
so do not enable that feature for a binary you intend to use.

Before sending a change, format and lint it the way CI does:

```bash
cargo fmt
cargo clippy --all-targets --features test-store -- -D warnings
```

The code is a library with a thin program on top: `src/lib.rs` holds the vault (`src/app`), the
command line (`src/cli`) and the interactive interface (`src/ui`), and `src/main.rs` only starts it.

---

## 🙌 **Contribute**

Have an idea to improve `apppass`? We welcome contributions! You can send a pull request or open an issue on the [GitHub repository](https://github.com/stescobedo92/apppass).

---

## 📄 **License**

`apppass` is free software, distributed under the terms of the GNU General Public License,
version 3 (`GPL-3.0-only`). See [LICENSE](LICENSE). The changes of each version are listed in the
[changelog](CHANGELOG.md).

---

## 🙏 **Acknowledgements**

Memorizable passwords use [EFF's Long Wordlist](https://www.eff.org/dice) by the Electronic
Frontier Foundation, licensed under
[CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/).

---

## 🚀 **Next Steps**

- Unlocking with Touch ID, which needs the binaries to be signed for macOS.
- Archives for Linux ARM64 and for Macs with Intel processors.
- Binaries signed for Windows and macOS (see [`packaging/README.md`](packaging/README.md#code-signing)).

---