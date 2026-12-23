# Interactive TUI Overview & Keyboard Reference

Launch `apppass`'s keyboard-driven terminal dashboard whenever you want visual vault browsing, live 2FA countdowns, strength meters, SSH/QR dialogs, and instant navigation across entries and vaults.

```bash
apppass ui
# or:
apppass --ui
# Target a separate vault directly:
apppass --vault work ui
```

![apppass Interactive TUI Main Menu](/screenshots/tui/tui-02-menu.png)

## Live Header Countdowns & Security Guards

Notice two real-time indicators in the top bar:

- **Clipboard Countdown**: Displays exact seconds remaining until the clipboard auto-wipes (`Ctrl+L` clears immediately at any moment).
- **Auto-Lock Timer**: Counts down idle time when no keys or pastes arrive. On reaching zero (`auto-lock`, default `300s`), `apppass` clears every open secret and input buffer from memory, locks protected vaults, and closes safely.
- **Confirmation Modal**: Any destructive action (`delete`, `rollback`, remove master password, destroy vault/secret) interrupts with a full-width yellow modal requiring an explicit <kbd>y</kbd>.

## Complete Keyboard Shortcut Reference

### Global Shortcuts (Available Everywhere)

| Key | Action |
|---|---|
| <kbd>?</kbd> / <kbd>F1</kbd> | Open or close contextual shortcut help for the current screen |
| <kbd>Ctrl+L</kbd> | Wipe copied secrets from the clipboard immediately |
| <kbd>Esc</kbd> | Go back / cancel current dialog (in List, clears search/filter first) |
| <kbd>Ctrl+C</kbd> | Exit immediately (wiping terminal state cleanly) |

![Contextual Help Overlay](/screenshots/tui/tui-16c-help.png)

### Text Editing & Clipboard Paste Shortcuts

| Key | Action |
|---|---|
| <kbd>Tab</kbd> / <kbd>BackTab</kbd> | Move to next or previous input field |
| <kbd>Backspace</kbd> / <kbd>Delete</kbd> | Delete character before or at cursor |
| <kbd>Home</kbd> / <kbd>Ctrl+A</kbd> | Jump to start of field |
| <kbd>End</kbd> / <kbd>Ctrl+E</kbd> | Jump to end of field |
| <kbd>Ctrl+Left</kbd> / <kbd>Ctrl+Right</kbd> (or <kbd>Alt+B</kbd>/<kbd>F</kbd>) | Jump backward or forward one word |
| <kbd>Ctrl+W</kbd> / <kbd>Ctrl+U</kbd> / <kbd>Ctrl+K</kbd> | Delete previous word / clear whole field / delete to end |
| <kbd>F2</kbd> | Toggle show/hide for password, passphrase, or secret fields |
| Terminal Paste (Bracketed) | Safely inserts multi-line text in Notes (`Details`) or spaces in single-line inputs |

### Guide Sections

- [Unlock, Menu, List & Creation](/tui/navigation-and-entries)
- [Details, Secrets, 2FA, QR, SSH & Login](/tui/secrets-2fa-and-ssh)
- [Audit, Sync, Import/Export, Vaults & Security Hub](/tui/audit-sync-and-security)
