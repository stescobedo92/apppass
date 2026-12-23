# Security & Architecture

`apppass` is engineered around a small set of strict security invariants verified automatically by hundreds of unit and integration tests on Windows, macOS, and Linux.

## Keyring Choke Point (`app::store`)

Every credential read or write in the entire codebase routes through a single module (`src/app/store.rs`):

- **Windows**: Windows Credential Manager (`keyring` native backend, UTF-16 `2560`-byte per-blob limit respected transparently via chunked index storage when needed)
- **macOS**: macOS Keychain
- **Linux**: Secret Service over encrypted D-Bus session (`crypto-rust`)
- **Multi-Vault Namespaces**: Additional vaults (`--vault work`) append `@work` to the service namespace (`apppass-meta@work`, `apppass@work`, etc.) so separate vaults cannot leak across lookups.

## Cryptographic Design (Optional Master Password)

Without a master password, OS credential store protections apply directly to entries. Enabling a master password adds defense-in-depth encryption before any byte reaches the OS keyring:

| Layer | Primitive & Behavior |
|---|---|
| Key Derivation | **Argon2id** with random per-vault salt (`zeroize`-backed memory) |
| Record & Secret Encryption | **XChaCha20-Poly1305** authenticated encryption (`AEAD`) |
| Encrypted Scope | Passwords, history versions, trash, extra secrets, settings, **and** what is recorded about each entry (usernames, URLs, tags, notes, dates). **Entry names are not hidden**: they are the labels of the entries in the OS credential store |
| Recovery Key | 150-bit entropy (30 Crockford Base32 chars without ambiguous `I/L/O/U`) wrapping the vault key for paper backup (`master-password recover`) |
| Biometrics (Windows) | Hardware-backed **Windows Hello** (`master-password biometric`) stores no master password plaintext in config |
| Sync & Export Envelopes | Standalone Argon2id + XChaCha20-Poly1305 authenticated file envelope (`apppass export --encrypt`, `apppass sync`, `apppass backup`) |

## Memory Safety & Helper Processes

- **`#![deny(unsafe_code)]`**: Compiler-enforced safe Rust across the library and binary (audited test ensures exact exemption count stays at 2 small Win32 OS interop wrappers).
- **Wiping Secrets on Drop**: Passwords, secrets, TOTP seeds, sync passphrases, and UI input buffers use `zeroize::Zeroizing` / explicit zeroization when leaving screens or timing out.
- **Terminal Safety**: Untrusted fields imported from other managers are stripped of ANSI escape codes and bidirectional text-spoofing characters before rendering (`app::display::printable`).
- **Detached Clipboard Helper**: Copying a secret spawns a short-lived background helper that waits for `--clipboard-timeout` seconds (default `45s`), reads back the clipboard hash, and clears the clipboard **only if it still holds the secret**.
- **Idle Auto-Lock**: In the TUI, inactivity (default `300s`) wipes every opened secret and `InputField` from RAM, locks a protected vault, and exits safely.

## Password Audit & Zero-Knowledge Leaks

- **Strength Estimation**: Powered offline by `zxcvbn` (detects dictionary words, keyboard patterns, dates, common mutations).
- **Reuse Detection**: Compares decrypted passwords locally in constant comparison sets without storing hashes.
- **Age & Rotation**: Tracks UTC change timestamps (`--older-than`) and per-entry `--rotate-every` schedules.
- **Leak Check (`--leaked`)**: Computes SHA-1 locally and queries `api.pwnedpasswords.com/range/<first-5-chars>` (**k-anonymity**). Only 5 hex prefix characters leave your device; suffix matching executes locally in RAM.

## Process Exit Codes

Automation scripts can rely on deterministic exit codes across CLI commands:

| Exit Code | Meaning |
|---|---|
| `0` | Success |
| `1` | Operating system credential store failure |
| `2` | Invalid command line arguments or syntax |
| `3` | Entry or requested secret not found |
| `4` | Conflict: entry or vault already exists |
| `5` | Invalid value (length, TTL, setting, recovery code, or TOTP seed) |
| `6` | File I/O failure or permission error |
| `7` | Vault is locked or wrong master password |
| `8` | `apppass audit` found weak, reused, old, or leaked passwords |
