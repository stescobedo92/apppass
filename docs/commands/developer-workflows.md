# Developer Workflows, SSH Agent & Shell Integration

Eliminate `.env` files, embed credentials cleanly in Git, sign SSH/Git connections with vault-sealed Ed25519 keys, generate shell completions & man pages, and open the TUI.

## `run` {#run}

Start any program with passwords or extra secrets (`ENTRY#SECRET`) injected into its environment variables — never written to `.env`:

```bash
# Inject a secret from vault entry 'cloudflare' as CLOUDFLARE_TOKEN
apppass run --env CLOUDFLARE_TOKEN=cloudflare -- deploy-script

# Load non-secret mapping files (`VAR=ENTRY` lines safe to commit!)
apppass run --env-file .env.apppass -- npm test

# Combine entry + extra secret name (`ENTRY#SECRET`)
apppass run -e STRIPE_WHSEC=stripe#webhook-signing -- cargo test
```

If the child program accidentally prints one of those secrets to `stdout` or `stderr`, `apppass run` scrubs the printed copy automatically and exits with the child program's exact exit code.

![apppass run secret injection and redaction](/screenshots/cli/cli-run.png)

---

## `git-credential` {#git-credential}

Register `apppass` as your Git credential helper so HTTPS clones/pushes authenticate automatically using entries tagged `git`:

```bash
git config --global credential.helper '!apppass git-credential'
```

When Git runs `apppass git-credential get` with `protocol=https` and `host=github.com`, `apppass` matches entries tagged `git` whose URL host matches:

![git-credential helper screenshot](/screenshots/cli/cli-git-credential.png)

---

## `ssh-key` & `ssh-agent` {#ssh-key} {#ssh-agent}

Keep **Ed25519** private SSH keys encrypted inside your vault instead of `~/.ssh/` plaintext files:

### Step 1 — Create or import a vault SSH key (`ssh-key`)

```bash
# Generate a new Ed25519 key pair inside 'github' and print the public key
apppass ssh-key new github --comment stescobedo@binarycoffee

# Import an existing OpenSSH Ed25519 key file (removes need to keep private key on disk)
apppass ssh-key add server-prod --file ~/.ssh/id_ed25519

# Print only the OpenSSH public key line for server authorized_keys / GitHub UI
apppass ssh-key public github
```

![ssh-key new and public screenshot](/screenshots/cli/cli-ssh-key.png)

### Step 2 — Run programs using `apppass ssh-agent`

`ssh-agent` opens an in-memory Unix socket or Windows named pipe (`SSH_AUTH_SOCK`), signs authentication requests for the scoped child command, and wipes the keys on exit or inactivity timeout:

```bash
# Wrap a single ssh or git command with only the 'github' key unlocked
apppass ssh-agent --key github --for 15m -- git push origin main

# Or export SSH_AUTH_SOCK while an interactive agent runs until Ctrl-C
apppass ssh-agent --key github
```

![ssh-agent wrapping command screenshot](/screenshots/cli/cli-ssh-agent.png)

---

## `completions`, `man` & `ui` {#completions} {#man} {#ui}

Generate shell completion scripts (completing both commands and your live application names), output UNIX manual pages, or launch the interactive terminal UI:

```bash
# Shell completions: bash | elvish | fish | powershell | zsh
apppass completions powershell > apppass.ps1

# Generate man pages (apppass.1 + one per subcommand)
apppass man --dir ./man

# Launch the interactive TUI
apppass ui
# or:
apppass --ui
```

![completions, man, and ui help screenshot](/screenshots/cli/cli-completions-man-ui.png)
