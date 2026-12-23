# CLI Command Reference (All 35 Commands)

Every capability in `apppass` is exposed as a focused subcommand with predictable arguments, non-leaking secret delivery, and script-friendly `--json` modes and exit codes.

## Global Options & Environment Variables

| Option / Env Var | Purpose |
|---|---|
| `--vault <VAULT>` / `APPPASS_VAULT` | Operate on a named vault instead of `default` |
| `APPPASS_MASTER_PASSWORD` | Provide the master password non-interactively in CI or scripts |
| `-h`, `--help` | Show help for the program or any subcommand (`apppass help <cmd>`) |
| `-V`, `--version` | Print version information without touching the credential store |

::: tip Legacy `--option` Equivalence
All classic flag forms (such as `apppass --app github`, `apppass --get github`, `apppass --list`, `apppass --audit`) remain fully supported for existing shell scripts, while modern subcommands restrict flags to those valid for a single action.
:::

## All 35 Subcommands by Category

### Vault Entries (CRUD)
| Command | Alias | Purpose | Guide |
|---|---|---|---|
| `add` | `new` | Create a generated, custom, Diceware memorizable, or temporary entry | [Vault Entries](/commands/vault-entries#add) |
| `get` | — | Copy a password, previous version, field, secret, or QR code | [Vault Entries](/commands/vault-entries#get) |
| `list` | `ls` | List entries or search across names, usernames, URLs, tags & notes | [Vault Entries](/commands/vault-entries#list) |
| `info` | — | Show all recorded metadata (never secrets) | [Vault Entries](/commands/vault-entries#info) |
| `edit` | — | Update metadata, rotation schedule, custom secrets, or 2FA TOTP seeds | [Vault Entries](/commands/vault-entries#edit) |
| `update` | — | Rotate/replace an entry's password (random or `--custom`) & archive previous | [Vault Entries](/commands/vault-entries#update) |
| `rename` | — | Rename an entry while keeping secrets, 2FA, history, and SSH keys | [Vault Entries](/commands/vault-entries#rename) |

### Trash, Restore & History
| Command | Alias | Purpose | Guide |
|---|---|---|---|
| `delete` | `rm` | Move a permanent entry to trash (or `--permanent` destroy) | [Trash & History](/commands/trash-and-history#delete) |
| `trash` | — | List soft-deleted entries (`--json`) or destroy all (`--empty`) | [Trash & History](/commands/trash-and-history#trash) |
| `restore` | — | Restore an entry and its secrets/history from trash | [Trash & History](/commands/trash-and-history#restore) |
| `history` | — | Show UTC timestamps and kinds of past password versions | [Trash & History](/commands/trash-and-history#history) |
| `rollback` | — | Promote a previous password back to active | [Trash & History](/commands/trash-and-history#rollback) |

### Generator, 2FA, QR & Login
| Command | Purpose | Guide |
|---|---|---|
| `generate` | Generate a standalone cryptographic password without saving | [Generator, 2FA, QR & Login](/commands/generator-and-login#generate) |
| `code` | Compute the current 6-digit TOTP (RFC 6238) 2FA code | [Generator, 2FA, QR & Login](/commands/generator-and-login#code) |
| `login` | Open an entry's URL and step-copy username → password → 2FA code | [Generator, 2FA, QR & Login](/commands/generator-and-login#login) |

### Security, Lock & Audit
| Command | Purpose | Guide |
|---|---|---|
| `master-password` | Set, change, recover, backup (paper code), biometric-link, or remove encryption | [Security & Lock](/commands/security-and-lock#master-password) |
| `unlock` | Keep a protected vault unlocked for `--for <TIME>` (or `--biometric`) | [Security & Lock](/commands/security-and-lock#unlock) |
| `lock` | Lock the vault and clear session state immediately | [Security & Lock](/commands/security-and-lock#lock) |
| `audit` | Audit weak (`zxcvbn`), reused, aged (`--older-than`), and `--leaked` passwords | [Security & Lock](/commands/security-and-lock#audit) |

### Multi-Vault, Config & Diagnostics
| Command | Purpose | Guide |
|---|---|---|
| `vault` | List, create, or destroy isolated `@vault` namespaces | [Multi-Vault & Config](/commands/vaults-and-config#vault) |
| `move` | Move or `--keep` copy entries across vaults (`--to <VAULT>`) | [Multi-Vault & Config](/commands/vaults-and-config#move) |
| `config` | Inspect, update (`NAME=VALUE`), or reset (`NAME=`) the 11 vault settings | [Multi-Vault & Config](/commands/vaults-and-config#config) |
| `doctor` | Verify store consistency (`missing` / `unreadable`) and `--repair` index | [Multi-Vault & Config](/commands/vaults-and-config#doctor) |
| `adopt` | Adopt an unlisted credential already stored in the OS keyring | [Multi-Vault & Config](/commands/vaults-and-config#adopt) |

### Export, Import, Sync & Backups
| Command | Purpose | Guide |
|---|---|---|
| `export` | Export entries to CSV in plain text or `--encrypt` authenticated envelope | [Export, Import & Sync](/commands/backup-sync-transfer#export) |
| `import` | Import `apppass` files or Bitwarden/1Password/KeePass/browser CSVs | [Export, Import & Sync](/commands/backup-sync-transfer#import) |
| `sync` | Two-way merge between the active vault and an encrypted sync file | [Export, Import & Sync](/commands/backup-sync-transfer#sync) |
| `backup` | Write an encrypted rotating snapshot into `--to` and prune older copies | [Export, Import & Sync](/commands/backup-sync-transfer#backup) |

### Developer Workflows & Shell Integration
| Command | Purpose | Guide |
|---|---|---|
| `run` | Inject vault passwords/secrets into a subprocess environment & redact output | [Developer Workflows](/commands/developer-workflows#run) |
| `git-credential` | Act as Git credential helper (`get`, `store`, `erase`) for `git`-tagged entries | [Developer Workflows](/commands/developer-workflows#git-credential) |
| `ssh-key` | Generate (`new`), import (`add --file`), or inspect (`public`) Ed25519 SSH keys | [Developer Workflows](/commands/developer-workflows#ssh-key) |
| `ssh-agent` | Serve vault SSH keys over an in-memory agent socket/pipe (`SSH_AUTH_SOCK`) | [Developer Workflows](/commands/developer-workflows#ssh-agent) |
| `ui` | Launch the interactive terminal UI (`apppass ui` / `apppass --ui`) | [Interactive TUI Guide](/tui/) |
| `completions` | Emit shell completion scripts (`bash`, `zsh`, `fish`, `powershell`, `elvish`) | [Developer Workflows](/commands/developer-workflows#completions) |
| `man` | Print or write manual pages (`apppass.1` and subcommand `.1` files) | [Developer Workflows](/commands/developer-workflows#man) |
