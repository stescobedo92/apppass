---
layout: home

hero:
  name: apppass
  text: OS-native secrets, 2FA & SSH vault in safe Rust.
  tagline: Replace plaintext .env files, terminal leaks, and fragmented keystores with one encrypted CLI & interactive TUI backed by your system credential store.
  image:
    src: /binarycoffee-hero.svg
    alt: Binary Coffee — apppass
  actions:
    - theme: brand
      text: Quick Start
      link: /quick-start
    - theme: alt
      text: Why Use apppass?
      link: /why-apppass
    - theme: alt
      text: CLI Reference (35)
      link: /commands/
    - theme: alt
      text: Interactive TUI
      link: /tui/

features:
  - icon: 🔐
    title: OS Keyring + Zero-Trust Encryption
    details: Stored directly inside Windows Credential Manager, macOS Keychain, or Linux Secret Service — with optional Argon2id + XChaCha20-Poly1305 encryption for both secrets and metadata.
  - icon: 🖥️
    title: Dual Interface — Fast CLI & Rich TUI
    details: Script everything with 35 predictable commands (`apppass get`, `run`, `sync`) or explore your vault visually with `apppass ui`, live 2FA bars, and split-pane previews.
  - icon: 🚀
    title: Zero Plaintext .env or SSH Key Files
    details: Inject tokens into subprocesses with `apppass run` (auto-redacting accidental prints) and sign Git/SSH connections with diskless Ed25519 keys via `apppass ssh-agent`.
  - icon: 📱
    title: TOTP 2FA, QR Codes & Guided Sign-In
    details: Generate RFC 6238 one-time codes, import authenticator seeds directly from PNG screenshots, share Wi-Fi credentials via terminal QR, and step through logins cleanly.
  - icon: 🩺
    title: Audit, Zero-Knowledge Leaks & Rotation
    details: Catch weak (`zxcvbn`), reused, or aging passwords locally, check HIBP via k-anonymity (only 5 SHA-1 prefix chars leave your machine), and get rotation reminders.
  - icon: 🔁
    title: Server-Free Sync & Automatic Backups
    details: Synchronize devices using any shared encrypted file (`apppass sync`), separate work/personal namespaces (`--vault`), and schedule rotating encrypted backups.
---

## Why Use a Dedicated Local Vault Matters

Everyday workflows leak credentials silently: `.env` files sit unencrypted in repositories, CLI flags appear in shell history and process lists, SSH private keys linger on disk, and third-party cloud vaults demand another server you do not control.

<div class="bc-grid-2">
<div class="bc-card bc-risk">

### Common Secret Leaks

- `.env` files accidentally committed or read by extensions
- Secrets echoed into terminal scrollback or shell history
- Plaintext `~/.ssh/id_ed25519` copied across machines
- Weak or reused passwords discovered years too late
- Unprotected metadata revealing which services you use

</div>
<div class="bc-card bc-good">

### How apppass Eliminates Them

- `apppass run` injects secrets in-memory & wipes output copies
- Clipboard-first delivery with automatic wipe timer (`Ctrl+L`)
- Ed25519 SSH keys sealed inside the vault via `ssh-agent`
- Local `zxcvbn` + reuse + aging + k-anonymity HIBP audit
- Master password encrypts names, URLs, notes, tags & secrets

</div>
</div>

👉 Read the full threat model and engineering defense in **[Why Use apppass?](/why-apppass)**.

## Two Ways to Work — Same Encrypted Vault

### 1. Interactive Terminal UI (`apppass ui`)

Browse entries with live metadata split-panes, countdowns for clipboard wipe & auto-lock, live TOTP 2FA bars, Wi-Fi QR rendering, and instant encrypted backups.

![Interactive TUI Password List & Split Preview](/screenshots/tui/tui-03-list-split.png)

### 2. Composable CLI (`apppass <command>`)

Scriptable exit codes (`0`–`8`), `--json` automation outputs, shell completions, and non-leaking secret delivery.

```bash
# Create an entry with metadata & 90-day rotation reminder
apppass add github --username stescobedo --url https://github.com --tags dev,git --rotate-every 90d

# Copy password (auto-cleared in 45s) or inject it straight into a command
apppass get github
apppass run --env GITHUB_TOKEN=github -- gh repo list
```

![CLI Entry Creation Screenshot](/screenshots/cli/cli-add-generated.png)

## Install in Seconds

::: code-group

```powershell [Windows (Winget)]
winget install apppass
```

```bash [macOS / Linux (Homebrew)]
brew install stescobedo92/tap/apppass
```

```bash [Rust (Cargo)]
cargo install apppass
```

:::

See [Installation](/install) for Scoop, Chocolatey, feature-only builds (`console` / `tui`), and SLSA build provenance verification.
