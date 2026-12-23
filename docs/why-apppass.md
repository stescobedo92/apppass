# Why Use apppass?

Passwords, API tokens, TOTP seeds, and SSH keys are the crown jewels of both personal accounts and engineering environments. Yet developers routinely leave those credentials exposed on disk or in terminal buffers while tooling over-engineers cloud sync servers just to compensate.

`apppass` is built around **Binary Coffee's local-first, zero-exposure principle**: keep every secret inside your operating system's native credential store, encrypt everything—including metadata—when you lock the vault with a master password, and deliver secrets strictly to the exact destination that needs them.

## 1. Plaintext `.env` Files Are a Ticking Bomb

A `.env` file sitting inside a project folder can be read by IDE extensions, backup daemons, AI tools, crash reporters, or accidentally staged in Git.

With [`apppass run`](/commands/developer-workflows#run), secrets never hit disk inside your repository:

- You keep only non-secret mappings like `STRIPE_KEY=stripe#webhook-signing` in an `.env.apppass` file.
- `apppass` unlocks only long enough to populate environment variables directly on the child process.
- If the child process accidentally prints a vault secret to `stdout` or `stderr`, `apppass` replaces the printed value so logs never capture your credentials.

![Injecting secrets without .env files](/screenshots/cli/cli-run.png)

## 2. Clipboard-First Delivery Prevents Scrollback Leaks

Printing passwords straight to the terminal leaves them sitting in terminal scrollback buffers, screen recordings, and shared pair-programming sessions.

By default, `apppass get` and the TUI **never print a password**:
- Secrets go straight to your clipboard and launch a detached helper that **automatically clears the clipboard** (default: 45s) — only if something else hasn't overwritten it meanwhile.
- In pipes (`value=$(apppass get api --show)` or non-TTY stdout), `apppass` emits only the raw value cleanly for scripts.
- Inside the TUI, pressing `Ctrl+L` wipes the clipboard immediately while a live header badge shows exact remaining seconds.

![Clipboard-first delivery](/screenshots/cli/cli-get.png)

## 3. Keep SSH Private Keys Off Your Filesystem

Copying `~/.ssh/id_ed25519` files between laptops creates permanent unmonitored key copies. With [`apppass ssh-key` and `apppass ssh-agent`](/commands/developer-workflows#ssh-key):

- `apppass` exclusively supports modern **Ed25519** keys (avoiding weak legacy algorithms) stored inside your OS keyring and encrypted under your master password.
- `ssh` and `git` talk to an in-memory Unix socket or Windows named pipe (`SSH_AUTH_SOCK`) hosted by `apppass ssh-agent` only for the duration of the command or auto-lock window.
- Private key bytes **never touch `.ssh/`** and are wiped from memory with `zeroize` as soon as the agent exits.

![TUI SSH Key Manager](/screenshots/tui/tui-10-ssh-key.png)

## 4. Encrypt Metadata, Not Just Passwords

Even when a password itself is encrypted, leaking the names of your entries (`coinbase`, `hospital-portal`, `aws-root`), usernames, URLs, or notes reveals your entire attack surface to any process running as your user.

Enabling [`master-password`](/commands/security-and-lock#master-password):
- Derives keys with **Argon2id** (`19 MiB` / tunable parameters) and encrypts every secret, application name, username, URL, tag, note, secret name, and history record using **XChaCha20-Poly1305**.
- Gives you a **150-bit paper recovery code** (30 unambiguous Crockford base-32 characters) in case you forget the master password.
- Supports hardware-backed **Windows Hello** so convenience never costs encryption.

![Master password and security hub](/screenshots/tui/tui-16-security.png)

## 5. Catch Weak, Reused & Breached Passwords Without Cloud Exposure

[`apppass audit`](/commands/security-and-lock#audit) evaluates strength offline with `zxcvbn`, detects exact duplicate passwords across accounts, flags passwords older than `--older-than` (or due for `--rotate-every`), and optionally checks **Have I Been Pwned** via **k-anonymity**:

- Your password **never** leaves your machine — not even its full hash.
- Only the **first 5 hex characters** of the SHA-1 hash are sent, and matching suffixes are checked locally.
- Every finding can be regenerated cleanly in-place with a single command (`update`) or single keystroke (`g` in TUI).

![Password Health Audit](/screenshots/tui/tui-13-audit.png)

## 6. Safe Memory & Reproducible Supply Chain

- **`#![deny(unsafe_code)]`**: Unsafe Rust is rejected at compile time across the entire codebase, enforced by CI with only two tiny audited OS interop exceptions (Windows console Ctrl handler and handle inheritance guard for clipboard timeouts).
- **Zeroizing Secrets**: Passwords, recovery keys, TOTP seeds, and sync passphrases live inside `Zeroizing<T>` wrappers and scrub heap memory on drop.
- **No Unaudited Cloud Sync**: Synchronize two or more machines using [`apppass sync`](/commands/backup-sync-transfer#sync) over an encrypted `.apppass` envelope inside any folder you already trust — USB drive, NAS, Syncthing, Dropbox, or iCloud.
- **Verifiable Releases**: Every release binary carries signed GitHub SLSA provenance attestations (`gh attestation verify`).

## Next Steps

- [Install apppass](/install) on Windows, macOS, or Linux
- Follow the [5-Minute Quick Start](/quick-start) with screenshots
- Explore all [35 CLI Commands](/commands/) or the [Interactive TUI Guide](/tui/)
