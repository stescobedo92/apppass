# Unlock, Main Menu, List & Entry Creation

Walk through the primary TUI flow: unlocking a protected vault, navigating the streamlined 12-item Main Menu, browsing entries with split-pane previews, and creating new secrets with real-time `zxcvbn` feedback.

## 1. Vault Unlock Screen

Protected vaults open straight into `Unlock` before reading any encrypted entry:

- Type your master password and press <kbd>Enter</kbd> (<kbd>F2</kbd> toggles visibility).
- <kbd>F3</kbd> unlocks via **Windows Hello** when configured on Windows.
- <kbd>F6</kbd> opens [Vaults](/tui/audit-sync-and-security#vaults) to switch to another vault directly from locked state.
- <kbd>F7</kbd> opens **Recover Vault** using your 30-character paper recovery code.

![TUI Vault Unlock Screen](/screenshots/tui/tui-01-unlock.png)

## 2. Main Menu

Navigate the 12 core capabilities with <kbd>↑</kbd>/<kbd>↓</kbd> or <kbd>j</kbd>/<kbd>k</kbd> (<kbd>PgUp</kbd>/<kbd>PgDn</kbd>/<kbd>Home</kbd>/<kbd>End</kbd>), press <kbd>Enter</kbd> to open, <kbd>l</kbd> to lock immediately, or <kbd>q</kbd>/<kbd>Esc</kbd> to exit.

![TUI Main Menu](/screenshots/tui/tui-02-menu.png)

## 3. Password List & Split-Pane Metadata Preview

When terminal width is at least 88 columns, the list expands into a responsive split-pane view showing badges (`[2FA]`, `[SSH]`, `[temp: ...]`, `[due]`) on the left and full metadata **without ever loading passwords into RAM** on the right.

- <kbd>/</kbd>: Live search across names, usernames, URLs, tags, and notes (falls back to fuzzy match automatically on typos)
- <kbd>f</kbd>: Cycle quick filters (**All → Due → 2FA → Temporary → Generated → Custom**)
- <kbd>s</kbd>: Cycle sort order (**Name A–Z → Newest → Oldest**)
- <kbd>c</kbd> / <kbd>u</kbd> / <kbd>t</kbd>: Copy password / username / live 2FA code directly from the list
- <kbd>l</kbd> / <kbd>o</kbd>: Launch [Guided Sign-In](/tui/secrets-2fa-and-ssh#guided-login) / Open URL in browser
- <kbd>a</kbd> / <kbd>d</kbd>: Add new entry / Move selected entry to Trash

![TUI Password List with Split-Pane Preview](/screenshots/tui/tui-03-list-split.png)

## 4. Single Entry View & Side-by-Side Live 2FA

Opening an entry (<kbd>Enter</kbd>) keeps its password masked (`********` — constant width so password length is never exposed) beside a ticking 2FA TOTP countdown bar (`[█████░░░░░░░]`) that changes from green → yellow → red:

- <kbd>s</kbd>: Toggle password reveal on screen
- <kbd>c</kbd> / <kbd>u</kbd> / <kbd>t</kbd>: Copy password / username / live 2FA code
- <kbd>g</kbd> / <kbd>p</kbd>: Regenerate random password / Set custom password
- <kbd>e</kbd> / <kbd>n</kbd> / <kbd>m</kbd> / <kbd>d</kbd>: Edit details / Rename / Move or copy to vault / Delete

![TUI Entry View with Live 2FA Countdown](/screenshots/tui/tui-04-view-totp.png)

## 5. Unified Entry Creation & Strength Meter

Press <kbd>F5</kbd> in `Create` to switch seamlessly among **Generated**, **Custom**, **Memorizable (Diceware)**, and **Temporary** modes while filling optional username, URL, and tags on the same screen. In `Custom` mode, a live **Password Strength** gauge (`zxcvbn`) evaluates entropy and crack time as you type:

- <kbd>F3</kbd> / <kbd>F4</kbd>: Toggle symbols and exclude look-alike characters (`0 O o 1 l I |`)
- <kbd>F2</kbd>: Show/hide custom password input

![TUI Create Entry with Strength Meter](/screenshots/tui/tui-05-create-strength.png)

## 6. Scratchpad Password Generator

Experiment with standalone passwords or Diceware passphrases **without saving anything into a vault**:

- <kbd>r</kbd> / <kbd>Enter</kbd>: Generate fresh candidate
- <kbd>s</kbd> / <kbd>F2</kbd>: Show or hide candidate
- <kbd>c</kbd>: Copy candidate to clipboard (auto-wipes in `clipboard-timeout` seconds)
- <kbd>F5</kbd>: Toggle random characters ↔ Diceware passphrase
- <kbd>←</kbd>/<kbd>→</kbd> or <kbd>-</kbd>/<kbd>+</kbd>: Adjust length or word count

![TUI Scratchpad Password Generator](/screenshots/tui/tui-06-generator.png)
