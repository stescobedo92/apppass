# Vault Entries (CRUD)

These seven commands cover creating, reading, searching, inspecting, editing, rotating, and renaming entries inside the active vault.

## `add` (alias: `new`) {#add}

Create a new password entry with random generation, custom input, a Diceware passphrase, or an expiring temporary password.

### Step 1 — Create a generated password with full metadata

```bash
apppass add github \
  --username stescobedo \
  --url https://github.com \
  --tags dev,git \
  --rotate-every 90d

apppass add cloudflare --length 24 --no-ambiguous --tags dns,infra --show
```

- `--length <8..=128>`: Overrides the configured default length (`30`).
- `--symbols [<SET>]` / `--no-symbols`: Enable custom or default symbol sets, or strip symbols.
- `--no-ambiguous` / `--ambiguous`: Omit look-alike characters (`0 O o 1 l I |`).
- `--username`, `--url`, `--tags`, `--notes`, `--rotate-every`: Attach searchable context and rotation schedule (`Nd`, `Nw`, `Ny`, or `never`).

![apppass add generated screenshot](/screenshots/cli/cli-add-generated.png)

### Step 2 — Custom, Memorizable (Diceware), and Temporary entries

```bash
# Save an existing custom secret (prompts hidden twice interactively, or reads stdin in pipes)
apppass add stripe --custom --username billing@binarycoffee.dev --url https://dashboard.stripe.com

# Generate a 6-word Diceware passphrase (~84 bits of entropy, 5–12 words supported)
apppass add slack-team --memorizable --words 6 --tags chat

# Create a self-expiring temporary password (1–31536000 seconds)
apppass add guest-vpn --temporary --ttl 600
```

![apppass add variants screenshot](/screenshots/cli/cli-add-variants.png)

::: info Temporary entries self-destruct cleanly
Once `--ttl` seconds elapse, temporary entries disappear automatically on the next vault sweep and skip the trash.
:::

---

## `get` {#get}

Retrieve a stored password, historical version, recorded metadata field, custom secret, or QR code.

```bash
# Copy password to clipboard with a custom 15s auto-wipe timer
apppass get github --clipboard-timeout 15

# Print recorded username instead of copying the secret
apppass get github --field username

# Print password explicitly (when piping or inspecting)
apppass get cloudflare --show

# Read an extra secret or a previous password version
apppass get github --field recovery-pin
apppass get github --previous 1
```

![apppass get screenshot](/screenshots/cli/cli-get.png)

See [`get --qr`](/commands/generator-and-login#get-qr) for terminal QR and Wi-Fi network sharing.

---

## `list` (alias: `ls`) {#list}

List all permanent & active temporary entries, or filter by keyword across names, usernames, addresses, tags, and notes.

```bash
apppass list
apppass list git
apppass list --due      # Only entries due for rotation
apppass list --show     # Include secrets alongside metadata
apppass list --json     # Machine-readable JSON output
```

![apppass list screenshot](/screenshots/cli/cli-list.png)

---

## `info` {#info}

Inspect every metadata detail stored for a single entry (`created_at`, `changed_at`, rotation due status, secret names, 2FA flag, and history count) — **never printing any secret**.

```bash
apppass info github
apppass info github --json
```

![apppass info screenshot](/screenshots/cli/cli-info.png)

---

## `edit` {#edit}

Modify metadata, notes, rotation interval, extra secrets (PINs, recovery codes, API keys), or 2FA TOTP seeds without replacing the main password.

```bash
apppass edit github --notes "Primary repository token"
apppass edit github --secret recovery-pin
apppass get github --field recovery-pin --show
apppass edit github --remove-secret recovery-pin
```

- Pass an empty string (`--username ""`, `--tags ""`) to clear an optional metadata field.
- Use `--totp`, `--image`, or `--remove-totp` to manage one-time codes (documented in [Generator & 2FA](/commands/generator-and-login#totp)).

![apppass edit and custom secrets screenshot](/screenshots/cli/cli-edit-secrets.png)

---

## `update` {#update}

Replace an entry's active password while automatically pushing the replaced secret onto the entry's [`history`](/commands/trash-and-history#history) stack (up to `config history`, default 10).

```bash
# Generate a fresh 36-character password and copy it
apppass update github --length 36

# Replace with your own custom secret (also supports --username/--url/--notes/--tags/--rotate-every)
apppass update stripe --custom
```

![apppass update screenshot](/screenshots/cli/cli-update.png)

---

## `rename` {#rename}

Rename an application while preserving its current password, history, extra secrets, TOTP seed, metadata, and SSH key atomically.

```bash
apppass rename guest-vpn contractor-vpn
```

![apppass rename screenshot](/screenshots/cli/cli-rename.png)
