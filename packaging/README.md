# Package manifests

Manifests for the package managers that distribute `apppass`. Each one describes the **latest
published release**: its version, the address of a release archive and the SHA-256 of that archive.

They are not where the version of the code is decided. That is `version` in
[`Cargo.toml`](../Cargo.toml), and a release tag must match it (the release workflow checks it).
The code may be ahead of these manifests, between releases; a test fails if it is ever behind.

## After publishing a release

Take the checksums from the `sha256sums.txt` attached to the release, never from a local build, and
update in each manifest:

| Manifest | What to update |
|---|---|
| `winget/apppass.yaml` | `PackageVersion`, `InstallerUrl`, `InstallerSha256` |
| `scoop/apppass.json` | `version`, `url`, `hash` (or let `checkver`/`autoupdate` do it) |
| `chocolatey/apppass/apppass.nuspec` | `version`, `releaseNotes` |
| `chocolatey/apppass/tools/chocolateyinstall.ps1` | `$url64`, `$checksum64` |
| `homebrew/apppass.rb` | `url`, `sha256` (of the source archive of the tag) |

The licence in every manifest must be the one of the [`LICENSE`](../LICENSE) file, `GPL-3.0-only`.

The Homebrew formula builds from source with the dependency versions recorded in `Cargo.lock`,
which is part of the source archive from version 2.0.0 on.
