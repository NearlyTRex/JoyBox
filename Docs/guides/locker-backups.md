# Locker Backups

[← Docs index](../README.md)

Once your [cloud lockers](cloud-lockers.md) are configured, `master_backup` is the everyday
"keep my data safe" command.

## Back up Local → remotes

Pushes the authoritative **Local** locker out to the remotes. Additive by default (it never
deletes on the remote), one confirmation then unattended. It batches uploads and records them in
the remote hash sidecar (`.locker_hashes.db`).

```bash
# Default: Local -> Hetzner
master_backup

# Dry run first
master_backup --pretend_run --verbose

# Only one destination
master_backup -r Hetzner

# Several destinations
master_backup -r "Hetzner,External"
```

| Flag | Default | Meaning |
|------|---------|---------|
| `-l`, `--local_locker` | `Local` | Authoritative source locker |
| `-r`, `--remote_lockers` | `Hetzner` | Comma-separated destinations |
| `--recycle_orphans` | off | Move remote files missing from source into `.recycle_bin` (turns additive backup into a mirror) |
| `--skip_cache` | off | Rebuild hash maps fresh, ignoring the 24h cache |
| `--no_rebuild_sidecars` | off | Skip recording the uploads in the remote hash sidecar |
| `--no_encryption_check` | off | Skip looking for files still stored unencrypted |

Full breakdown: [`master_backup`](../reference/man/master_backup.md).

## Hash sidecars

SFTP remotes (Hetzner) can't do reliable server-side hashing, so JoyBox keeps a
`.locker_hashes.db` SQLite manifest at the remote root as the source of truth for diffing. It lists
every file by its real name, so an encrypted locker stores it encrypted, as `.locker_hashes.db.enc`.
One left unencrypted from before is replaced the next time it is updated.
`master_backup` keeps it up to date, so you rarely touch it directly. When you do:

```bash
# Rebuild a remote's sidecar from local content — run AFTER a sync, never before
rebuild_hash_sidecars -l Local -d Hetzner -v

# Find files on the remote that aren't in the sidecar
find_missing_hash_sidecars -l Hetzner -v

# Files deleted on the remote by hand: let the next backup upload them again
find_missing_hash_sidecars -l Hetzner --remove_stale
```

References: [`rebuild_hash_sidecars`](../reference/man/rebuild_hash_sidecars.md) ·
[`find_missing_hash_sidecars`](../reference/man/find_missing_hash_sidecars.md).

## Renaming

Rename a file or folder with `locker_rename_tool` rather than by hand: it moves it in every
configured locker and renames its sidecar entries, so nothing is synced as a delete and a fresh
upload. To rename a game, use [`rename_game`](game-collection.md#renaming-a-game) instead, which
also updates its saves, assets, hash entries, JSON and metadata.

```bash
locker_rename_tool -s "Documents/Taxes/2024 Draft" -d Documents/Taxes/2024 -p -v   # preview, then drop -p
```

Reference: [`locker_rename_tool`](../reference/man/locker_rename_tool.md).

To move or recycle several files at once, or to find them first, ask the
[`locker` agent](agents.md#managing-your-files).

## Encrypting what is already stored

Marking a locker `encrypted` covers new uploads. Files that were there before stay as they are, and
a sync takes them for up to date, so list and convert them:

```bash
locker_list_tool -l Hetzner -u -r unencrypted.txt        # what is still stored unencrypted
locker_crypt_tool -l Hetzner --path Documents -e -p      # preview, then drop -p
```

`master_backup` also looks for unencrypted files when it finishes, and warns how many each folder
has. Listing a large locker takes a while, so once it finds none it waits 30 days before looking
again. Add `--no_encryption_check` to skip it, such as while you are still converting folders.

Each old copy goes to the locker's `.recycle_bin` once its encrypted copy is uploaded and checked.
The bin and any snapshots keep the unencrypted versions until you delete them.

References: [`locker_list_tool`](../reference/man/locker_list_tool.md) ·
[`locker_crypt_tool`](../reference/man/locker_crypt_tool.md).

## Open-weight models

`model_archive_tool` archives open-weight models from Hugging Face, so a copy survives if they are
ever taken down. Its presets pick what is popular now, at the best quality that fits two or three
32 GB cards:

```bash
model_archive_tool                                  # show what would be archived, and the total size
model_archive_tool -a Archive                       # archive it to the Local locker
model_archive_tool -a Archive -s Large -l External  # models needing several cards, to the external drive
```

They go under `Development/Models/HuggingFace`. `master_backup` copies the Local locker to the
cloud, models included, so add `Development/Models/**` to a cloud locker's
[`excluded_dirs`](cloud-lockers.md) unless it has the room.

The publishers the presets draw on are listed in `~/JoyBox.ini`, preferred first. A model has to
be offered by two of them to be picked:

```ini
[UserData.HuggingFace]
huggingface_publishers = unsloth,ggml-org,lmstudio-community,bartowski
```

Reference: [`model_archive_tool`](../reference/man/model_archive_tool.md).

## Remote-to-remote and lower-level sync

- [`locker_sync_tool`](../reference/man/locker_sync_tool.md) — interactively sync a primary
  locker to one or more secondaries (e.g. Hetzner → External), with editor-driven
  approval.
- [`sync_tool`](../reference/man/sync_tool.md) — lower-level synchronize between local
  storage and a remote locker.
- [`backup_tool`](../reference/man/backup_tool.md) — copy/archive files between paths with
  optional encryption.

## Reference

- [`master_backup`](../reference/man/master_backup.md)
- [`model_archive_tool`](../reference/man/model_archive_tool.md)
- [`locker_sync_tool`](../reference/man/locker_sync_tool.md)
- [`locker_rename_tool`](../reference/man/locker_rename_tool.md)
- [`locker_list_tool`](../reference/man/locker_list_tool.md)
- [`locker_crypt_tool`](../reference/man/locker_crypt_tool.md)
- [`rebuild_hash_sidecars`](../reference/man/rebuild_hash_sidecars.md)
- [`find_missing_hash_sidecars`](../reference/man/find_missing_hash_sidecars.md)
- [`sync_tool`](../reference/man/sync_tool.md)
- [`backup_tool`](../reference/man/backup_tool.md)
