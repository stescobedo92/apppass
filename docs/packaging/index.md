# Packaging & Release Verification

`apppass` is packaged across official and community ecosystems directly from each signed release tag (`v2.1.0`).

## Available Channels

| Channel | Command / Manifest | Notes |
|---|---|---|
| **Cargo** | `cargo install apppass --locked` | Supports `--no-default-features --features console` or `tui` |
| **Winget** | `winget install apppass` | Windows x86_64 MSI/ZIP manifest in `packaging/winget/apppass.yaml` |
| **Homebrew** | `brew install stescobedo92/tap/apppass` | Formula in `packaging/homebrew/apppass.rb`; builds from source with `Cargo.lock` |
| **Scoop** | `scoop install apppass` | Portable Windows manifest in `packaging/scoop/apppass.json` |
| **Chocolatey** | `choco install apppass` | NuSpec package under `packaging/chocolatey/apppass/` |
| **Release Tarballs / Zips** | [GitHub Releases](https://github.com/stescobedo92/apppass/releases) | Single static binary per target + SHA-256 + SLSA attestation |

## Updating Manifests for Releases

All packaging manifests share `GPL-3.0-only` licensing matching `Cargo.toml` and `LICENSE`. Manifests are generated automatically as CI artifacts via [`packaging/update-manifests.sh`](https://github.com/stescobedo92/apppass/blob/main/packaging/update-manifests.sh):

```bash
sh packaging/update-manifests.sh 2.1.0
git diff -- packaging
```

## Verifying Binary Provenance

Every official release asset includes a signed **SLSA build provenance attestation** tying the binary archive straight to its exact commit SHA in GitHub Actions:

```bash
gh attestation verify apppass-x86_64-pc-windows-msvc.zip --repo stescobedo92/apppass
```
