# Multi-Vault, Configuration & Vault Diagnostics

Separate work, client, and personal accounts into distinct vaults, tune all 11 settings, and repair or adopt OS credential store items.

## `vault` & `move` {#vault} {#move}

Each vault keeps completely separate entries, settings, and master password protection under isolated keyring namespaces (`apppass-meta@<vault>`). Pass `--vault <NAME>` (or set `APPPASS_VAULT`) on any command to target it.

```bash
# Create & list vaults
apppass vault create work
apppass vault list

# Copy (`--keep`) or move an entry into another vault (`--yes` skips unprotected warning)
apppass move stripe --to work --keep --yes

# Query entries inside the new vault
apppass --vault work list

# Permanently destroy a non-default vault
apppass vault delete temp-vault --yes
```

![vault and move commands screenshot](/screenshots/cli/cli-vault-move.png)

---

## `config` {#config}

View all 11 settings of the active vault, inspect one setting, set `NAME=VALUE`, reset `NAME=`, or emit `--json`:

```bash
apppass config length=36
apppass config
apppass config length=     # Reset 'length' back to its default (30)
apppass config --json
```

![apppass config screenshot](/screenshots/cli/cli-config.png)

### Supported Settings

| Setting | Default | Valid Values | Purpose |
|---|---|---|---|
| `length` | `30` | `8`–`128` | Default random password length |
| `symbols` | `off` | `on`, `off`, or symbol characters | Include symbols in generated passwords |
| `no-ambiguous` | `off` | `on`, `off` | Omit look-alike glyphs (`0 O o 1 l I |`) |
| `clipboard-timeout` | `45` | `1`–`600` (seconds) | Seconds before copied secrets auto-clear |
| `auto-lock` | `300` | `10`–`86400` or `never` | Idle timeout for TUI & `ssh-agent` |
| `history` | `10` | `0`–`50` | Maximum superseded passwords retained per entry |
| `trash-days` | `30` | `0`–`365` | Days soft-deleted entries stay restorable (`0` destroys immediately) |
| `backup-folder` | `none` | Directory path or `none` | Destination for automatic encrypted vault backups |
| `backup-passphrase` | `none` | Entry name or `none` | Vault entry whose password encrypts automatic backups |
| `backup-every` | `never` | `Nd`, `Nw`, `Ny`, or `never` | Automatic backup cadence after mutations |
| `backup-keep` | `5` | `1`–`50` | Number of rolling backup files retained in `backup-folder` |

---

## `doctor` & `adopt` {#doctor} {#adopt}

Compare the vault index against the OS keyring to detect orphaned or missing secrets:

- **`doctor`**: Verifies every listed application still has a readable secret (`ok`, `weak`, `missing`, `unreadable`).
- **`doctor --repair`**: Removes confirmed `missing` index entries that have no secret left in the credential store.
- **`adopt <NAME>`**: Registers a credential that exists in the keyring (`apppass` service) into the active index so `apppass` manages it cleanly.

```bash
apppass --vault work doctor
apppass --vault work adopt legacy-cron
apppass --vault work doctor --repair
```

![doctor and adopt screenshot](/screenshots/cli/cli-doctor-adopt.png)
