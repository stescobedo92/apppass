# Generator, 2FA TOTP, QR & Guided Login

Generate ephemeral credentials, manage TOTP one-time codes (including importing QR screenshots directly), share Wi-Fi credentials cleanly, and automate browser sign-ins.

## `generate` {#generate}

Generate a single-use cryptographic password without storing anything in any vault. Copies straight to the clipboard unless `--show` is passed.

```bash
apppass generate --length 32 --no-ambiguous --show
apppass generate --length 20 --no-symbols --clipboard-timeout 15
```

![apppass generate screenshot](/screenshots/cli/cli-generate.png)

---

## `edit --totp` & `code` {#totp} {#code}

`apppass` implements standard **RFC 6238** HMAC-SHA1/256/512 one-time passwords (TOTP).

### Importing a 2FA seed

Pass a raw Base32 secret, an `otpauth://totp/...` URI, or decode the QR code straight out of a PNG screenshot with `--image`:

```bash
# Prompts for Base32 seed or otpauth:// URL (or reads stdin)
apppass edit github --totp

# Extract otpauth:// URI directly from a PNG screenshot saved from a site's 2FA setup page
apppass edit gitlab --totp --image ./totp-qr.png

# Remove 2FA configuration when disabled on the site
apppass edit gitlab --remove-totp
```

### Generating the live 6-digit code (`code`)

```bash
apppass code github
apppass code github --show
apppass code github --clipboard-timeout 15
```

![edit totp and code screenshot](/screenshots/cli/cli-code-totp.png)

::: tip Security note
Once `--image` imports cleanly, delete the screenshot file from disk so the raw seed does not remain in your `Pictures/` or `Downloads/` folder.
:::

---

## `get --qr` {#get-qr}

Display any entry's password — or a scannable **Wi-Fi network join QR** when the entry has tag `wifi` — right inside your terminal for a phone camera.

```bash
# Store a Wi-Fi network (username holds the SSID)
apppass add home-wifi --custom --username BinaryCoffee-5G --tags wifi

# Display high-contrast QR payload (`WIFI:T:WPA;S:...;P:...;;`)
apppass get home-wifi --qr
```

![get --qr Wi-Fi QR code screenshot](/screenshots/cli/cli-get-qr.png)

---

## `login` {#login}

Streamline multi-field browser logins without exposing secrets in your shell history:

1. Opens the entry's `url` in your default browser (omit with `--no-open`).
2. Copies the recorded `username` to the clipboard and waits for <kbd>Enter</kbd>.
3. Replaces the clipboard with the password and waits for <kbd>Enter</kbd>.
4. If the entry has TOTP enabled, copies a fresh 6-digit 2FA code for the final prompt.
5. Leaves only the short clipboard auto-clear timer running afterwards.

```bash
apppass login github
apppass login github --no-open --clipboard-timeout 20
```

![apppass login screenshot](/screenshots/cli/cli-login.png)
