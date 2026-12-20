# apppass 🚀🔒

[![Crates.io Link](https://crates.io/crates/apppass)](https://crates.io/crates/apppass)

`apppass` is a powerful command-line application that allows you to generate, manage, and secure passwords efficiently. With advanced features like temporary passwords (OTP), memorable passwords, import/export, and auto-lock, `apppass` takes password management to the next level. ✨

---

## 🔧 **Installation**

Install `apppass` easily with:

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
- 📋 **Clipboard, Not Screen**: Passwords are copied and the clipboard is cleared afterwards; nothing is printed unless you ask.
- 🕗 **Auto-Lock**: Locks the application after a period of inactivity.
- 📂 **Export/Import**: Back up and restore passwords through standard CSV files.

---

## 🚀 **Core Commands**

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
Password saved securely for 'gmail'.
It is on the clipboard, which will be cleared in 45 seconds.
```

Specify the password length (from 8 to 128 characters; an invalid value is an error, never a
silent fallback to the default):

```bash
$ ./apppass --app github --length 40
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

---

### 🔄 **List All Applications**

```bash
$ ./apppass --list
  github  (generated)
  gmail  (custom)
  vpn  (temporary, expires in 240 seconds)
```

`--list --show` includes the passwords. When the output is captured, `--list` prints just the
names, one per line.

---

### ❌ **Delete a Password**

Delete the password for an application:

```bash
$ ./apppass --delete gmail
Password for 'gmail' deleted successfully.
```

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

---

### 📂 **Export Passwords to a CSV File**

Save all your permanent passwords to a file:

```bash
$ ./apppass --export passwords.csv
12 passwords exported to 'passwords.csv'.
Warning: the exported file holds your passwords in plain text. ...
```

What to expect from an export:

- **It is plain text.** Anyone who gets the file gets your passwords. On Linux and macOS it is
  created readable only by you. On Windows it gets the permissions of the folder you export to, so
  export into a folder only you can open (your user profile, for example). Delete the file when
  you no longer need it.
- **It never replaces an existing file** unless you add `--force`.
- **It is complete or it is not written.** If any listed password cannot be read, no file is
  created and the problem is reported.
- **It round-trips exactly.** The file is standard CSV (RFC 4180) with the header
  `application,password`; commas, quotes, spaces and line breaks are preserved. Values that a
  spreadsheet would run as a formula are written with a leading apostrophe, which `--import`
  removes again.
- Temporary passwords are left out.

---

### 📂 **Import Passwords from a CSV File**

Import passwords from a CSV file with two columns, application and password:

```bash
$ ./apppass --import passwords.csv
Passwords imported from 'passwords.csv': 12 created, 0 replaced, 0 skipped.
```

The whole file is checked before anything is written. If any row is malformed, has an invalid name
or an empty password, or repeats a name, nothing is imported and every offending line is reported.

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

### 🕗 **Set Auto-Lock**

Configure an inactivity period after which the application locks:

```bash
$ ./apppass --lock 60
Auto-lock set to 60 seconds.
```

---

### 🏷️ **Application Names**

An application can be called almost anything: spaces, commas and accents are fine. A name cannot be
empty, start or end with white space, be longer than 128 characters, or contain control characters
or the invisible characters that change the direction of text.

Whatever `apppass` prints (names, file paths, error messages) has such characters made visible
first, for example as `\u{1b}`, so that nothing stored in the vault can drive your terminal. A
password is printed exactly when another program reads the output, and made safe when a terminal
displays it.

### ⬆️ **Upgrading from 1.x**

The first time version 2 uses a vault created by 1.x it upgrades the list of applications to the
current format and says so. Passwords are not moved or changed. Two things are worth knowing:

- Temporary passwords pending in the old vault are kept as permanent ones, because the old format
  could not tell a live expiry from a leftover one. Delete those you no longer need.
- 1.x could store a password and fail to list it (names with a comma, names ending in `_type` or
  `_otp_expiry`, and entries lost when the list grew too large). Those passwords are still in the
  credential store. Bring one back into the list with:

  ```bash
  $ ./apppass --adopt "aws,prod"
  'aws,prod' is now listed.
  ```

The upgrade is one-way: a 1.x binary will not see applications added by version 2.

---

### 🩺 **Check the Vault**

`apppass` never removes anything on its own. To check that every listed application still has its
password in the credential store:

```bash
$ ./apppass --doctor
  ok          github
  missing     old-site  (listed, but no password is stored)
2 applications: 1 ok, 1 missing, 0 unreadable.
Run `apppass --doctor --repair` to remove the missing ones from the list.
```

`--doctor --repair` only removes entries whose password is confirmed to be absent. Entries that
could not be read (for example because the keyring is locked) are reported and left untouched.

---

### 🚦 **Exit Codes**

Results are written to standard output and errors to standard error, so `apppass` can be used
safely in scripts:

| Code | Meaning |
|------|---------|
| `0` | Success |
| `1` | The credential store failed |
| `2` | Invalid command line |
| `3` | No password is stored for that application |
| `4` | A password already exists for that application |
| `5` | Invalid value |
| `6` | A file could not be read or written |

---

### 🖥️ **Interactive TUI Mode**

Launch the interactive terminal user interface (requires `tui` feature):

```bash
$ ./apppass --ui
```

The TUI provides a menu-driven interface with keyboard navigation:
- **↑↓**: Navigate menu items
- **Enter**: Select option
- **Tab**: Switch between input fields
- **Esc**: Go back / Cancel
- **q**: Quit

Features available in TUI:
- Create auto-generated or custom passwords
- List and view all passwords
- Update auto-generated passwords (regenerates new password)
- Update custom passwords (edit password manually)
- Delete passwords
- Generate OTP and memorizable passwords
- Export/Import passwords
- Configure default password length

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

---

## 🙌 **Contribute**

Have an idea to improve `apppass`? We welcome contributions! You can send a pull request or open an issue on the [GitHub repository](https://github.com/your-username/apppass).

---

## 🙏 **Acknowledgements**

Memorizable passwords use [EFF's Long Wordlist](https://www.eff.org/dice) by the Electronic
Frontier Foundation, licensed under
[CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/).

---

## 🚀 **Next Steps**

- Cloud synchronization support.
- Security report generation.
- Integration with other password managers.

---