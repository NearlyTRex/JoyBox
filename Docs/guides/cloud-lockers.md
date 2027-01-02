# Cloud Lockers

[← Docs index](../README.md)

Lockers are the storage targets JoyBox backs up to:

- **Local** — `$HOME/Locker`, the authoritative source, unencrypted.
- **Hetzner** — SFTP, a full backup, **encrypted** except for the folders you choose.
- **External** — a mounted drive.

Configuration is read from `~/JoyBox.ini`.

## Step 1 — keep each remote's credentials in 1Password

A locker is backed by an rclone remote, but there is no `rclone config` step: JoyBox defines
each remote from the locker's settings when it runs rclone, and hands it over in the environment
of that one command (`RCLONE_CONFIG_<NAME>_<OPTION>`). No credential is written to
`rclone.conf`, which only holds a note, or appears on a command line.

The remote's options go in `locker_<name>_auth_config` as a JSON object, with its secrets kept in
1Password as [references](../reference/secrets.md):

- **Hetzner / any SFTP** — `{"host": "u123456.your-storagebox.de", "user": "u123456", "pass": "..."}`.
  Any of these can be a reference instead. A new `JoyBox.ini` points all three at the
  `server_hetzner_storage_*` fields the server uses, so the login is
  [kept in one place](../reference/secrets.md#keeping-a-login-in-one-place).
  Give the password as it is, writing any `"` or `\` in it as `\"` or `\\`; JoyBox obscures it for
  rclone. To store the output of `rclone obscure` instead, add `"obscured": true`. JoyBox refuses
  an unmarked password that looks obscured; if it really is plain, add `"obscured": false`.
  `shell_type = unix` and `disable_hashcheck = true` are added for you: SFTP shells have no usable
  `md5sum`, so without it transfers fail with false "corrupted on transfer" errors. The server's
  host key is checked against `~/.ssh/known_hosts` (`known_hosts_file`): the first time a machine
  uses the locker its key is recorded there, and after that a different key is refused, so nothing
  can pose as the server. Set `known_hosts_file` in it to use a file of your own instead.
  Each command that uses the locker first logs in once to check the password. If that fails it says
  why and stops connecting: left alone, `rclone` sends a refused password ten times, which gets your
  address blocked. Make a suitable password with [`password_tool -t Hetzner`](../reference/man/password_tool.md).

A remote name is the locker's `_name`, and may use letters, digits and `_` only. Check one
resolves with `sync_tool -a Init -l <locker>`.

> **Important:** JoyBox does its **own** encryption (the `cryption` module) for encrypted
> lockers — it is *not* rclone crypt. The rclone remote stays plain; encrypted lockers must go
> through `master_backup` / the locker tools, never a raw `rclone copy` (that would upload
> plaintext). `sync_tool` refuses to upload to one.

The server's `Backups` folder, a Storage Box's snapshots (`.zfs`) and its `.ssh` are never touched by
a sync, in either direction.

## Step 2 — declare the locker in `~/JoyBox.ini`

Keys live under `[UserData.Share]` and are named `locker_<name>_*`, where `<name>` is the
lowercased locker type (`local`, `hetzner`, `external`). Most hold
[JSON](../reference/configuration.md#json-values):

```ini
[UserData.Share]
# --- Hetzner: a backup over SFTP ---
locker_hetzner_type = SFTP
locker_hetzner_name = Hetzner
locker_hetzner_auth_config = jsonencode({
    "host": "op://Personal/JoyBox/UserData.Servers/server_hetzner_storage_host",
    "user": "op://Personal/JoyBox/UserData.Servers/server_hetzner_storage_user",
    "pass": "op://Personal/JoyBox/UserData.Servers/server_hetzner_storage_pass"
    })
locker_hetzner_mount_config = jsonencode({
    "local_path": "$HOME/LockerHetzner",
    "remote_path": "/",
    "flags": ["no_checksum", "no_modtime"]
    })
locker_hetzner_sync_config = jsonencode({
    "excluded_dirs": ["Temp", "*.tmp"]
    })
locker_hetzner_encryption_config = jsonencode({
    "encrypted": true,
    "encrypted_dirs": [],
    "unencrypted_dirs": ["Music"],
    "passphrase": "locker"
    })
```

| Key | What it holds |
|-----|---------------|
| `_type` | `SFTP`, `Drive`, `WebDAV` or `B2` |
| `_name` | The rclone remote's name |
| `_auth_config` | The remote's rclone options, with its login |
| `_mount_config` | `local_path`, where the locker is on this computer; `remote_path`, the folder within the remote; `flags` for mounting it |
| `_sync_config` | `excluded_dirs`, folders that syncs leave alone in both directions. An entry with a `*` is a pattern |
| `_encryption_config` | Which folders are stored encrypted, below |

Every key may be left out. Local and external lockers use only the last three, and `local_path` of
the first. An unknown name or a wrong type inside the JSON is an error, so a typo can't turn
encryption off. `primary_remote_locker` selects the default remote for single-remote operations.

### Which folders are encrypted

- `encrypted` is for the whole locker, and is `false` when left out.
- `encrypted_dirs` and `unencrypted_dirs` name the folders that differ, from the locker's root. The
  deepest one named decides: with `Music` unencrypted and `Music/Private` encrypted, only the
  latter's files are encrypted.
- `passphrase` names the passphrase in `[UserData.Protection]`: `locker` is `locker_passphrase`, the
  default, and `general` is `general_passphrase`.

Syncs encrypt and decrypt each file as its folder calls for, so your local files stay readable. An
unencrypted file is refused in an encrypted folder, whichever tool sends it. Only
`locker_crypt_tool -d` stores one there, when you ask it to.

New files follow a change right away. Files already stored stay as they are until you convert them,
and work either way meanwhile; see
[Encrypting what is already stored](locker-backups.md#encrypting-what-is-already-stored).

`Music` is unencrypted in a new `JoyBox.ini` because the server's music and audiobook apps play from
it.

## Step 3 — verify with a dry run

```bash
master_backup --pretend_run --verbose
```

If the source and destinations resolve, you're configured. Continue to [Locker Backups](locker-backups.md).

## Reference

- [`master_backup`](../reference/man/master_backup.md) — back up Local → remotes
- [`locker_sync_tool`](../reference/man/locker_sync_tool.md) — sync a primary locker to secondaries
- [`rebuild_hash_sidecars`](../reference/man/rebuild_hash_sidecars.md) — rebuild a remote's hash sidecar
- [`find_missing_hash_sidecars`](../reference/man/find_missing_hash_sidecars.md) — find files missing from the sidecar
- [`locker_list_tool`](../reference/man/locker_list_tool.md) — list a locker's files and how each is stored
- [`locker_crypt_tool`](../reference/man/locker_crypt_tool.md) — encrypt or decrypt files already in a locker
