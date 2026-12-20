# Security Policy

## Supported versions

Only the latest release receives security fixes. Please check that the problem is still present
in it before reporting.

## Reporting a vulnerability

Please do not open a public issue for a security problem.

1. Preferred: use GitHub's private reporting. On the repository page open **Security** and choose
   **Report a vulnerability**.
2. If that button is not available, write to the maintainer at the address listed in the `authors`
   field of [`Cargo.toml`](Cargo.toml), with a subject starting with `[apppass security]`.

A useful report says which version and operating system you used, what you did, what happened and
what you expected, and why you think it is a security problem. Do not include real passwords: a
made-up entry reproduces a problem just as well.

`apppass` is maintained by volunteers and reports are handled on a best-effort basis. You will be
told whether the report is accepted, and credited in the fix unless you prefer otherwise.

## What counts as a vulnerability

The [security model in the README](README.md#security-model) describes what `apppass` protects and
what it deliberately leaves to the operating system. A report is in scope when `apppass` fails to
do something that section says it does, for example:

- a password shown, logged, written to a file or left on the clipboard when it should not be;
- a password lost, replaced or attributed to another application without the user asking for it;
- an import or export file handled unsafely (wrong permissions on Unix, overwriting without
  `--force`, formulas executed by a spreadsheet);
- text from an application name or an imported file changing what the terminal displays;
- a weakness in how passwords and passphrases are generated.

These are known limits of the design, documented in the same section, and not vulnerabilities:

- another program running under your own user account can read the same credential store;
- there is no master password;
- an exported CSV file contains the passwords in plain text;
- on Windows, credentials follow a roaming profile.

## Verifying what you run

Release archives carry a signed build provenance attestation and a SHA-256 checksum. See
[Verifying a Release](README.md#verifying-a-release).
