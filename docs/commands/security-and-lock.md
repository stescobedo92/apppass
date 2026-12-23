# Master Password, Session Lock & Security Audit

Protect vault metadata at rest with Argon2id + XChaCha20-Poly1305, unlock temporarily with sessions or Windows Hello, recover cleanly with paper codes, and audit every stored credential locally.

## `master-password` {#master-password}

Manage vault-wide encryption across all **10 actions**:

| Action | Description |
|---|---|
| `set` | Encrypt passwords, metadata, history, trash, extra secrets, and settings |
| `status` | Report whether the active vault is protected (`unprotected`, `locked`, `unlocked`) |
| `change` | Re-key the vault with a new master password |
| `recovery-code` | Print a 30-character (150-bit) paper recovery code |
| `recover` | Unlock with the paper recovery code and set a replacement master password |
| `remove-recovery-code` | Revoke the ability to recover using the recovery code |
| `biometric` | Enable Windows Hello hardware-backed unlock (on Windows) |
| `remove-biometric` | Disable biometric unlock |
| `repair` | Complete an interrupted `master-password set` migration cleanly |
| `remove` | Decrypt all vault entries back to OS-keyring-only protection (requires `--yes` in scripts) |

### Step 1 — Encrypt the vault and generate a paper recovery code

```bash
apppass master-password set
apppass master-password status
apppass master-password recovery-code
```

![master-password set, status, recovery-code screenshot](/screenshots/cli/cli-master-password.png)

### Step 2 — Recover from a forgotten password or rotate master passwords

```bash
# If you forgot your master password, unlock using the 30-char paper code:
apppass master-password recover

# Or rotate your master password directly:
apppass master-password change

# Remove master encryption (asks confirmation or requires --yes):
apppass master-password remove --yes
```

![master-password recover and change screenshot](/screenshots/cli/cli-master-password-recover.png)

---

## `unlock` & `lock` {#unlock} {#lock}

Keep a protected vault unlocked in a detached helper process (`--for` accepts seconds `s`, minutes `m`, or hours `h` up to `12h`, default `15m`) so chained CLI commands do not re-prompt every time, then lock early when finished:

```bash
# Open a 5-minute session (or `apppass unlock --biometric` on Windows)
apppass unlock --for 5m

# Revoke the session immediately
apppass lock
```

![unlock and lock screenshot](/screenshots/cli/cli-unlock-lock.png)

::: info Session boundary
Admin operations (`master-password change`, `master-password remove`) intentionally still verify your current master password even while an `unlock` session is active.
:::

---

## `audit` {#audit}

Scan every permanent password inside your vault for security issues without printing a single secret:

- **Reused passwords** shared across multiple entries
- **Weak / guessable passwords** flagged by `zxcvbn`
- **Aging passwords** unchanged for longer than `--older-than <TIME>` (default `1y`, or per-entry `--rotate-every`)
- **Breached passwords (`--leaked`)** via Have I Been Pwned **k-anonymity** (only 5 SHA-1 prefix characters sent)

```bash
apppass audit
apppass audit --older-than 180d --leaked
apppass audit --json
```

`audit` exits with code **`0`** when every password passes checks, and exits **`8`** when findings exist — ideal for local reminders and automation.

![apppass audit screenshot](/screenshots/cli/cli-audit.png)
