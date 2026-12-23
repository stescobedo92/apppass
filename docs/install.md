# Installation

`apppass` ships pre-built single-file executables for Windows, macOS, and Linux, plus native package-manager manifests and Cargo source builds.

## Package Managers

### Windows (Winget, Scoop, Chocolatey)

::: code-group

```powershell [Winget]
winget install apppass
```

```powershell [Scoop]
scoop bucket add extras
scoop install apppass
```

```powershell [Chocolatey]
choco install apppass
```

:::

All Windows packages include both `console` (CLI) and `tui` (interactive UI) features by default.

### macOS & Linux (Homebrew)

```bash
# Default installation (CLI + Interactive TUI)
brew install stescobedo92/tap/apppass

# Minimal CLI-only build (no TUI dependencies)
brew install stescobedo92/tap/apppass --without-tui

# Interactive TUI-only build
brew install stescobedo92/tap/apppass --without-console
```

### Rust Package Manager (Cargo)

Requires **Rust 1.89** or newer (Linux builds also require `libdbus-1-dev` and `pkg-config` for Secret Service support).

```bash
# Full install from crates.io (CLI + TUI)
cargo install apppass

# CLI-only feature build
cargo install apppass --no-default-features --features console

# Interactive TUI-only feature build
cargo install apppass --no-default-features --features tui
```

To build an exact release tag with pinned dependency versions from `Cargo.lock`:

```bash
cargo install --git https://github.com/stescobedo92/apppass --tag v2.1.0 --locked
```

| Feature Flag | Capabilities Included |
|---|---|
| `default` | Enables both `console` and `tui` |
| `console` | All 35 CLI commands, TOTP image decoding, QR drawing, SSH agent, Audit, Sync |
| `tui` | Keyboard-driven terminal interface (`apppass ui`) |
| `test-store` | **Test-suite only**: replaces OS keyring with `APPPASS_TEST_STORE` directory; refused without env var |

## Release Archives & Provenance Verification

Pre-compiled archives for **Linux (`x86_64`)**, **macOS (`aarch64`)**, and **Windows (`x86_64`)** are attached to every [GitHub Release](https://github.com/stescobedo92/apppass/releases).

Every archive carries a cryptographic **SLSA build provenance attestation** signed during CI and a `sha256sums.txt` checksum manifest:

```bash
# 1. Verify the file came unmodified from stescobedo92/apppass CI
gh attestation verify apppass-x86_64-unknown-linux-gnu.tar.gz --repo stescobedo92/apppass

# 2. Verify SHA-256 checksum
sha256sum -c sha256sums.txt --ignore-missing
```

Then unpack `apppass` (`apppass.exe` on Windows) into any directory on your `PATH`.

## Verify Installation

```bash
apppass --version
apppass --help
```

## Safe Playground Sandbox (`test-store`)

If you want to experiment with every CLI command and TUI screen without touching your personal OS credential store, compile from source with `test-store`:

```powershell
cargo build --features test-store
mkdir ~/apppass-playground
$env:APPPASS_TEST_STORE = "$HOME/apppass-playground/store"
$env:APPPASS_TEST_CLIPBOARD = "$HOME/apppass-playground/clipboard.txt"
.\target\debug\apppass.exe --help
```

::: warning Do not leave `test-store` as your daily binary
Remember to run `cargo build --locked` (without `--features test-store`) afterwards if you also build locally for everyday use; otherwise a `test-store` binary refuses to launch without `APPPASS_TEST_STORE`.
:::
