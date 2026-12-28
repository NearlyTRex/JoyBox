# Backup and Restore

[← Docs index](../README.md)

Backups of the server's stateful services go to the Hetzner Storage Box, which
`init_storagebox.sh` mounts at `/mnt/storage`.

## Every night

The `backups` component sets a timer on the server that backs up every deployed service at
`backup_time`, whether or not your computer is on. A service joins it when it is deployed and leaves
when it is uninstalled, and one that fails does not stop the rest. A night missed because the server
was down is made up for when it is back.

[`verify_server`](../reference/man/verify_server.md) fails when the last run did. On the server:

```bash
systemctl --user list-timers joybox-backup.timer   # when it next runs
systemctl --user start joybox-backup.service       # run it now
journalctl --user -u joybox-backup                 # what it did
```

The server only holds the public half of the encryption key, so it can write backups but not read
them. Changing a `[UserData.Backup]` setting takes effect at the next deploy.

## Taking a backup

```bash
# Everything that declares backup data
python3 bootstrap.py -a backup -t remote_ubuntu -s 0

# One service
python3 bootstrap.py -a backup -t remote_ubuntu -s 0 --components kanboard
```

A backup sweep does **not** stop at the first failure — every component is attempted and the run
reports at the end, so one broken service cannot silently skip the rest.

## What gets backed up

| Component | Contents |
|-----------|----------|
| `kanboard` | `kanboard_data` and `kanboard_plugins` volumes |
| `navidrome` | Config volume. The music library is mounted read-only from storage and is not copied |
| `audiobookshelf` | Config volume. Cached metadata artwork is deliberately excluded — it is regenerable and large |
| `filebrowser` | `data` volume — the database with accounts and shares. The files it serves are storage and are not copied |
| `fitlog` | `fitlog_state` volume — the SQLite database with the food log, workout plans and login. The catalog volume is a clone of the repo and is not copied |
| `oscar` | `oscar_data` volume — the SQLite database holding accounts, buddy lists and offline messages |

Archiving runs inside a container. `configure_docker_security()` enables `userns-remap`, so files
written by containers are owned by an offset uid the SSH user cannot read directly.

## Layout

```text
/mnt/storage/Backups/Kanboard/
├── 20260913_031500/
│   ├── backup_manifest.txt
│   ├── kanboard_data.tar.gz
│   ├── kanboard_plugins.tar.gz
│   └── SHA256SUMS
├── 20260912_031500/
└── latest -> 20260913_031500
```

Timestamps are UTC. A backup is written to `<timestamp>.partial` and renamed on success, so a
half-written backup is never mistaken for a complete one. `backup_keep` (default 7) controls how
many are retained.

Backups are checksummed, and `restore` verifies `SHA256SUMS` before touching anything.

`.env` files are **not** archived — they contain database passwords and the Storage Box is
third-party. They are regenerated from `JoyBox.ini` on the next setup.

## Encryption

Excluding `.env` keeps raw `JoyBox.ini` passwords out of the archives, but the archives
themselves still carry secrets: FileBrowser's and Kanboard's account password hashes, OSCAR's
account database. Those leave the server
and land on storage you do not control.

A recipient encrypts them. The defaults already name one, with the private key kept in
1Password:

```ini
[UserData.Backup]
backup_age_recipient = age1...
backup_age_identity = $HOME/.joybox-age.key
backup_age_identity_key = op://Personal/JoyBox/UserData.Backup/backup_age_identity_key
```

The bootstrap's `keys` component writes `backup_age_identity_key` to `backup_age_identity`,
readable only by you, on each machine that lacks it, and refuses a key whose public half is
not `backup_age_recipient`. It never makes a new key: one key decrypts every backup, so a new
one would decrypt none of them.

Starting over with a key of your own: `age-keygen -o ~/.joybox-age.key` prints the public
line for `backup_age_recipient`. Put the file's `AGE-SECRET-KEY-…` line in a 1Password
Password field at the `backup_age_identity_key` reference (paste it in the app, not on the
command line).

Archives are then written as `db.sql.gz.age` and `<volume>.tar.gz.age`, encrypted
per-file so one corrupt archive does not cost the set. Checksums cover the encrypted
artifacts. Because this is public-key encryption, the server holds only the public
half — **a compromised box cannot decrypt its own backup history.**

During restore the private key is read from your machine, staged on the server's
`/dev/shm` (RAM, never disk) and removed afterwards, whether the restore succeeds
or fails.

A recipient that is set but cannot be read, such as when 1Password is locked, stops the backup
rather than leaving it plain. Leaving `backup_age_recipient` empty keeps the old plain-gzip
behaviour, and restore detects `.age` by extension — so archives taken before encryption was
enabled keep restoring unchanged.

> **Store the private key somewhere off-server that you will not lose.** Without it
> every encrypted backup is unrecoverable. There is no recovery path by design.

## Restoring

Restore overwrites live data, so it is deliberately awkward:

```bash
python3 bootstrap.py -a restore -t remote_ubuntu -s 0 \
    --components kanboard --backup-id latest --confirm restore
```

All three are required:

- `--components` — restore refuses to act on everything at once.
- `--backup-id` — a timestamp such as `20260913_031500`, or the literal `latest`.
- `--confirm restore` — typed out. This is deliberately *not* `-f`, which you type reflexively
  during normal setup work.

Add `-p` to dry-run without the confirmation.

Before restoring anything, a `*_prerestore` snapshot of the current state is taken automatically,
and the restore aborts if that snapshot fails. The path is printed so you have an undo point.

## Teardown and data

`teardown` keeps your data by default: containers stop with `docker compose down` (no `-v`, so
named volumes survive) and the app directory is renamed to `<app>.removed-<timestamp>` rather
than deleted.

To actually destroy it:

```bash
python3 bootstrap.py -a teardown -t remote_ubuntu -s 0 --components kanboard --purge-data
```
