# Export, Import, Synchronisation & Backups

Back up your vault into encrypted Argon2id + XChaCha20-Poly1305 archives, migrate smoothly from browsers or other password managers, and sync across multiple computers without running any cloud server.

## `export` & `import` {#export} {#import}

### Export entries (`export`)

Export every permanent password and metadata record to a CSV file — either in plain text or sealed with `--encrypt`:

```bash
apppass export ./vault-backup.enc --encrypt
# Add --force to overwrite an existing destination file
```

::: warning Plain-text CSV risk
Omitting `--encrypt` writes raw passwords in plain CSV (`*.csv` is ignored by `.gitignore` in this repository). Use `--encrypt` whenever transferring files or keep plain exports transient.
:::

### Import entries (`import`)

Preview changes safely with `--dry-run`, require `--encrypted` to reject unencrypted files, and choose collision handling (`--on-conflict fail|skip|overwrite`). Automatically understands `apppass` exports plus Bitwarden, 1Password, KeePass, Chrome, Firefox, and Edge CSV exports:

```bash
# Preview changes without modifying the vault
apppass import ./bitwarden.csv --dry-run

# Import skipping conflicts
apppass import ./bitwarden.csv --on-conflict skip

# Restore strictly from an encrypted apppass export
apppass import ./vault-backup.enc --encrypted --on-conflict overwrite
```

![export and import screenshot](/screenshots/cli/cli-export-import.png)

---

## `sync` {#sync}

Keep multiple devices converged using any shared folder you choose (Syncthing, Dropbox, Nextcloud, OneDrive, or USB drive) without trusting a server:

```bash
# Preview incoming/outgoing changes first
apppass sync ~/Dropbox/shared-vault.apppass --dry-run

# Synchronize two-way (creates file if absent, merges newest entry timestamps, keeps loser notes/secrets)
apppass sync ~/Dropbox/shared-vault.apppass

# Optionally draw the sync file passphrase from an entry in your vault
apppass sync ~/Dropbox/shared-vault.apppass --passphrase-from sync-key
```

![apppass sync screenshot](/screenshots/cli/cli-sync.png)

---

## `backup` {#backup}

Create encrypted timestamped vault backups manually — or configure `backup-folder`, `backup-passphrase`, `backup-every`, and `backup-keep` once so `apppass` saves rolling backups automatically whenever changes occur:

```bash
# Configure automatic backup settings once
apppass add backup-key --custom
apppass config backup-folder=~/Backups/apppass
apppass config backup-passphrase=backup-key
apppass config backup-every=7d
apppass config backup-keep=5

# Trigger an encrypted snapshot immediately (overriding folder/keep if desired)
apppass backup
apppass backup --to /mnt/usb/vaults --keep 10
```

Restore any backup file later using [`import <FILE> --encrypted`](/commands/backup-sync-transfer#import).

![apppass backup screenshot](/screenshots/cli/cli-backup.png)
