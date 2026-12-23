# Trash, Restore & History

`apppass` protects against accidental deletion and accidental overwrites through two mechanisms: soft-delete retention (`trash` / `restore`) and automatic password versioning (`history` / `rollback`).

## `delete` (alias: `rm`) {#delete}

Delete an application from the active list. Permanent entries move to the **Trash** (kept for `trash-days`, default **30 days**) along with their secrets, TOTP seed, SSH keys, and history.

```bash
# Interactive confirmation ([y/N] at a terminal)
apppass delete slack-team

# Non-interactive script confirmation
apppass delete slack-team --yes

# Bypass trash completely and destroy immediately
apppass delete temp-entry --permanent --yes
```

::: warning Temporary entries bypass the trash
Entries created with `add --temporary` carry no long-term history or trash copy: `delete` destroys them immediately.
:::

## `trash` {#trash}

Inspect every entry currently awaiting permanent expiration, including the deletion timestamp and exact UTC purge date, or empty the trash right now.

```bash
apppass trash
apppass trash --json
apppass trash --empty --yes
```

## `restore` {#restore}

Move a deleted entry back out of the trash into active use, restoring its password, metadata, 2FA TOTP seed, extra secrets, SSH keys, and history intact.

```bash
apppass restore slack-team
```

![delete, trash, and restore workflow screenshot](/screenshots/cli/cli-delete-trash-restore.png)

---

## `history` {#history}

Every time `update` or `rollback` replaces a permanent password, the superseded password moves into numbered history (`1` = most recent). `history` prints dates and password kinds without exposing secrets.

```bash
apppass history github
apppass history github --json
```

Read a specific archived version without promoting it:

```bash
apppass get github --previous 1
```

## `rollback` {#rollback}

Promote a previous password back to the current slot (`--previous 1` defaults to the most recent). The password being replaced is pushed into history so rollbacks are always reversible.

```bash
apppass rollback github --previous 1
```

![history and rollback screenshot](/screenshots/cli/cli-history-rollback.png)
