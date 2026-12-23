# Details, Secrets, 2FA, QR, SSH Keys & Guided Login

Every tool available from an open entry view (`Mode::View`) lets you manage supporting secrets, second factors, keys, and sign-in automation without leaving the TUI.

## Multi-Line Details & Notes Editor (`e`) {#details}

Edit username, URL, comma-separated tags, multi-line notes (<kbd>F3</kbd> / <kbd>Alt+Enter</kbd> inserts newlines; bracketed paste preserves line breaks), and rotation interval (`90d`, `12w`, `1y`, or empty/`never`):

![TUI Multi-line Details and Notes Editor](/screenshots/tui/tui-07-details-notes.png)

## Extra Secrets Manager (`f`) {#secrets}

Attach unlimited auxiliary secrets to an entry — API keys, recovery codes, PINs, webhook secrets — each stored encrypted alongside the entry:

- <kbd>a</kbd> / <kbd>e</kbd> / <kbd>x</kbd>: Add, update, or confirm-delete a secret
- <kbd>s</kbd> / <kbd>c</kbd>: Reveal on screen or copy to clipboard
- <kbd>q</kbd>: Display selected extra secret as a scannable QR code

![TUI Extra Secrets Manager](/screenshots/tui/tui-08-secrets.png)

## 2FA TOTP Seed Configuration (`k`) {#totp}

Configure RFC 6238 one-time codes by pasting a Base32 seed, `otpauth://` URI, or a **file path to a PNG QR screenshot**:

- <kbd>F8</kbd>: Prompt to remove the configured TOTP seed

![TUI 2FA TOTP Seed Setup](/screenshots/tui/tui-08b-totp.png)

## Password History & Rollback (`h`) {#history}

Inspect superseded passwords with exact UTC timestamps and kind, press <kbd>c</kbd> to copy an older version temporarily, or <kbd>r</kbd> to roll it back as the active password:

![TUI Password History and Rollback](/screenshots/tui/tui-08c-history.png)

## QR Code & Wi-Fi QR Modal (`q`) {#qr}

Render the active password — or an automatic `WIFI:T:WPA;S:<SSID>;P:<PASSWORD>;;` network onboarding QR when the entry carries the `wifi` tag — directly in high-contrast terminal blocks:

![TUI Wi-Fi QR Code Modal](/screenshots/tui/tui-09-qr-wifi.png)

## Ed25519 SSH Key Manager (`S`) {#ssh}

Generate a brand-new Ed25519 SSH key directly in the vault or press <kbd>F5</kbd> to import an existing `~/.ssh/id_ed25519` file (then copy the public half with <kbd>c</kbd> / remove with <kbd>x</kbd>):

![TUI Ed25519 SSH Key Screen](/screenshots/tui/tui-10-ssh-key.png)

## Guided Sign-In Wizard (`l`) {#guided-login}

Opens the entry's web page and steps visually through **User name → Password → live 2FA Code**, copying each token cleanly to your clipboard on <kbd>Enter</kbd>:

![TUI Guided Sign-In Wizard](/screenshots/tui/tui-11-guided-login.png)

## Move or Copy Entry Across Vaults (`m`) {#move}

Transfer an entry (and all its secrets, TOTP seed, SSH key, metadata, and history) to another vault. Press <kbd>F5</kbd> to switch between **Move** and **Copy (keep in current vault)**. Moving into an unprotected vault triggers an explicit safety confirmation:

![TUI Move or Copy Entry Across Vaults](/screenshots/tui/tui-12-move-entry.png)
