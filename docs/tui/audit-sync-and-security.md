# Audit, Sync, Transfer, Vaults, Settings & Security Hub

Complete visual reference for vault hygiene, encrypted cross-machine synchronization, import/export, trash recovery, multi-vault switching, settings, and master password recovery.

## Password Health Audit (`Menu -> Audit`) {#audit}

Detects reused passwords, `zxcvbn` weak/common passwords, and aging secrets immediately without printing passwords:

- <kbd>[</kbd> / <kbd>]</kbd>: Cycle the age threshold (`30`, `90`, `180`, `365`, `730` days)
- <kbd>Enter</kbd>: Open the flagged entry
- <kbd>g</kbd>: Regenerate a strong replacement right from the audit view
- <kbd>l</kbd>: Trigger non-blocking background Have I Been Pwned **k-anonymity** check (with confirmation)

![TUI Password Health Audit](/screenshots/tui/tui-13-audit.png)

## Encrypted Sync (`Menu -> Synchronise with a File`) {#sync}

Synchronize entries bidirectionally through any shared `.apppass` encrypted file. Press <kbd>F6</kbd> on the passphrase field to read the encryption passphrase from a vault entry instead of re-typing it:

![TUI Encrypted Sync Screen](/screenshots/tui/tui-14-sync.png)

## Import With Dry-Run Preview (`Menu -> Import Passwords`) {#import}

Supports `apppass` CSV/encrypted exports as well as Bitwarden, 1Password, KeePass, Chrome, Firefox, and Edge CSVs:

- <kbd>F5</kbd>: **Dry-Run Preview** — lists every entry that will be created, replaced, or skipped before modifying your vault
- <kbd>F6</kbd>: Cycle conflict strategy (**fail / skip / overwrite**)

![TUI Import Dry-Run Preview](/screenshots/tui/tui-14b-import.png)

## Export Passwords (`Menu -> Export Passwords`) {#export}

Write every permanent password & metadata record into an Argon2id + XChaCha20-Poly1305 encrypted file (or leave passphrase blank for transient plain CSV):

![TUI Export Vault Form](/screenshots/tui/tui-14c-export.png)

## Trash & Restore (`Menu -> Trash`) {#trash}

Browse soft-deleted entries with deletion & purge timestamps, press <kbd>r</kbd> to restore cleanly, or <kbd>e</kbd> to confirm emptying the trash:

![TUI Trash and Restore](/screenshots/tui/tui-14d-trash.png)

## Vaults Manager (`Menu -> Vaults` / <kbd>F6</kbd> on Unlock) {#vaults}

Switch between vaults (<kbd>Enter</kbd>), create isolated namespaces (<kbd>n</kbd>), or confirm-delete unused non-default vaults (<kbd>x</kbd> / <kbd>Delete</kbd>):

![TUI Vaults Manager](/screenshots/tui/tui-15-vaults.png)

## Settings & Instant Backup (`Menu -> Settings & Automatic Backups`) {#settings}

Inspect and edit all 11 settings (`Enter` / `e` to edit, `Space` to toggle switches, `r` / <kbd>F8</kbd> to reset), and trigger an immediate encrypted backup with <kbd>b</kbd> or <kbd>F5</kbd>:

![TUI Settings and Automatic Backups](/screenshots/tui/tui-15b-settings.png)

## Security Hub, Paper Recovery Code & Vault Doctor {#security}

Manage master password protection, live password strength meter, hardware biometrics (<kbd>F6</kbd> Windows Hello), one-time paper recovery codes (<kbd>F5</kbd> create / <kbd>F9</kbd> remove), master password removal (<kbd>F8</kbd>), and Vault Doctor (<kbd>F7</kbd>):

![TUI Security Hub](/screenshots/tui/tui-16-security.png)

Creating a recovery code displays the 30-character offline backup code once with clipboard copy support (<kbd>c</kbd>):

![TUI Paper Recovery Code](/screenshots/tui/tui-16d-recovery.png)

Pressing <kbd>F7</kbd> opens **Vault Doctor**, verifying keyring consistency and offering <kbd>r</kbd> (repair missing entries) and <kbd>a</kbd> (adopt unlisted credentials):

![TUI Vault Doctor](/screenshots/tui/tui-16b-doctor.png)
