# Quick Start

Go from an empty vault to encrypted passwords, live 2FA codes, guided login, and interactive TUI browsing in under five minutes.

## 1. Create Your First Managed Entry

Generate a 30-character cryptographic password and attach metadata (`--username`, `--url`, `--tags`) and a 90-day rotation schedule:

```bash
apppass add github \
  --username stescobedo \
  --url https://github.com \
  --tags dev,git \
  --rotate-every 90d
```

![apppass add generated password](/screenshots/cli/cli-add-generated.png)

Notice how the generated password is **copied directly to your clipboard** and scheduled for automatic cleanup in 45 seconds — never printed in terminal history unless you explicitly add `--show`.

## 2. Retrieve Passwords & Metadata

```bash
# Copy password to clipboard (auto-wipes in 15s)
apppass get github --clipboard-timeout 15

# Print recorded username without revealing the password
apppass get github --field username

# Print the full non-secret metadata record
apppass info github
```

![apppass info screenshot](/screenshots/cli/cli-info.png)

## 3. Enable 2FA One-Time Codes (TOTP)

Import the site's Base32 / `otpauth://` seed — or pass a PNG screenshot of the QR code with `--image`:

```bash
apppass edit github --totp
# or from a PNG screenshot saved from the website:
apppass edit gitlab --totp --image ./totp-qr.png

# Generate a live 6-digit code whenever signing in:
apppass code github
```

![apppass edit totp and code](/screenshots/cli/cli-code-totp.png)

## 4. Sign In Without Touching Your Browser Bar

Run guided login to open the entry's URL automatically and copy the **username → password → 2FA code** onto the clipboard one step at a time as you press `Enter`:

```bash
apppass login github
```

![apppass login guided workflow](/screenshots/cli/cli-login.png)

## 5. Protect Everything With a Master Password & Recovery Code

By default, secrets rest inside your OS keyring under your user session. Add a **master password** to encrypt every secret *and* all metadata (`names`, `usernames`, `URLs`, `notes`, `tags`) with Argon2id + XChaCha20-Poly1305:

```bash
apppass master-password set
apppass master-password recovery-code
```

![apppass master-password set & recovery-code](/screenshots/cli/cli-master-password.png)

Write the 30-character paper recovery code somewhere physical — it will not be printed again and lets you reset a forgotten master password via `apppass master-password recover`.

## 6. Launch the Interactive TUI

Switch seamlessly to the full keyboard-driven terminal dashboard at any time:

```bash
apppass ui
# or:
apppass --ui
```

![apppass Interactive TUI Entry View](/screenshots/tui/tui-04-view-totp.png)

Press <kbd>?</kbd> or <kbd>F1</kbd> on any screen for context-sensitive keyboard shortcuts.

## Where to Go Next

- [CLI Command Reference](/commands/) — every one of the 35 commands with screenshots
- [Interactive TUI Guide](/tui/) — every screen, shortcut, and live countdown
- [Developer Workflows](/commands/developer-workflows) — `apppass run`, `git-credential`, and `ssh-agent`
