# Package manifests

Manifests for the package managers that distribute `apppass`. Each one describes the **latest
published release**: its version, the address of a release archive and the SHA-256 of that archive.

They are not where the version of the code is decided. That is `version` in
[`Cargo.toml`](../Cargo.toml), and a release tag must match it (the release workflow checks it).
The code may be ahead of these manifests, between releases; a test fails if it is ever behind.

## After publishing a release

The manifests are written from the release, not by hand:

```bash
sh packaging/update-manifests.sh 2.0.0
git diff -- packaging
```

The script reads the `sha256sums.txt` attached to the release on GitHub, and the source archive of
its tag, and writes into each manifest what the table below lists. The checksums are those of what
was published, never of a local build. Either every manifest is rewritten or none is: if one of
them no longer has the layout the script expects, it says which and changes nothing. It needs `sh`,
`sed`, `awk` and `curl`; on Windows, the shell that comes with Git has them.

| Manifest | What is written |
|---|---|
| `winget/apppass.yaml` | `PackageVersion`, `InstallerUrl`, `InstallerSha256` |
| `scoop/apppass.json` | `version`, `url`, `hash` |
| `chocolatey/apppass/apppass.nuspec` | `version`, `releaseNotes` |
| `chocolatey/apppass/tools/chocolateyinstall.ps1` | `$url64`, `$checksum64` |
| `homebrew/apppass.rb` | `url`, `sha256` (of the source archive of the tag) |

The release workflow runs the same script once the release exists, and leaves the manifests as
the `package-manifests` artifact of that run. It does not commit them, and it does not submit
them anywhere: the workflow can only read the repository. What is left to a maintainer is to
commit them here and to send each one where its package manager takes it (a pull request to
`microsoft/winget-pkgs`, the Scoop bucket, `choco push`, the Homebrew tap).

With a `sha256sums.txt` that is at hand, the script does not use the network:

```bash
sh packaging/update-manifests.sh 2.0.0 sha256sums.txt <sha256 of the source archive>
```

The licence in every manifest must be the one of the [`LICENSE`](../LICENSE) file, `GPL-3.0-only`.

The Homebrew formula builds from source with the dependency versions recorded in `Cargo.lock`,
which is part of the source archive from version 2.0.0 on.

## Code signing

A release archive comes with a build provenance attestation, which says that it was built by the
workflow of this repository from the tagged commit (see *Verifying a Release* in the
[main README](../README.md)). It is **not** signed with a certificate that Windows or macOS
recognise, so SmartScreen and Gatekeeper may warn about a binary that was downloaded with a browser.

The workflow has no signing step. One that cannot be run without a certificate cannot be tested
either, and a step that fails or is skipped without anybody noticing is worse than none. This is
what adding one takes.

### Windows: Authenticode

- **A certificate.** Either a code-signing certificate from a certificate authority, or Azure
  Artifact Signing (formerly Trusted Signing), which issues short-lived ones after verifying who
  the publisher is. When this was written, Artifact Signing took organisations in the USA, Canada,
  the European Union and the United Kingdom, and individual developers in the USA and Canada.
- **A key that stays on hardware.** Certificate authorities issue code-signing keys on a token or
  in a hardware security module, not as a file. The key therefore cannot be stored as a secret of
  the repository: signing in the workflow goes through the service that holds it (Artifact
  Signing, Azure Key Vault, or the signing service of the authority), with credentials for that
  service as the secrets.
- **Where the step goes.** In the `build` job, for the Windows target only, after *Build Release*
  and before *Package Binary*: the archive, its checksum and its attestation are then those of the
  signed `apppass.exe`. The signature needs a timestamp from the authority, or it stops being
  valid when the certificate expires.
- **What it does not do at once.** SmartScreen may still warn about a newly signed program until
  its publisher has a reputation.
- An action published by the signing service is third-party code: like the others in the
  workflow, it would be pinned to a full commit.

### macOS: Developer ID and notarization

- **Membership of the Apple Developer Program**, and a *Developer ID Application* certificate
  with its private key, kept as secrets and imported into a temporary keychain in the job.
- **Signing**, in the `build` job for the macOS target after *Build Release*: `codesign` with that
  identity, the hardened runtime (`--options runtime`) and a secure timestamp.
- **Notarization**: the signed binary is put in a zip and submitted with `xcrun notarytool`, with
  an App Store Connect API key as the credentials, waiting for the answer.
- **A bare program cannot carry its ticket.** The notarization ticket can be stapled to an
  application bundle, a disk image or an installer package, and not to a single executable or to
  a zip. Gatekeeper then asks Apple the first time the program runs, which needs a connection. To
  ship something that is checked without one, the binary would go in a `.pkg` or a `.dmg`.
- The `.tar.gz` of the release is then made from the signed binary, as now.

Gatekeeper looks at what a browser marked as downloaded. An archive fetched with `curl`, and the
Homebrew formula, which builds from source, are not concerned.
