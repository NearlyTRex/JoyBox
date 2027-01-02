# Private Files

[← Docs index](../README.md)

A Google Drive-style web page for your files, kept on the Hetzner Storage Box and reachable only
from your own devices. The `filebrowser` component runs
[FileBrowser Quantum](https://github.com/gtsteffaniak/filebrowser), and
[Tailscale](https://tailscale.com) serves it to your private network (your *tailnet*). It has no
public address.

## What it can reach

The whole JoyBox locker, to look at, download, upload, edit, move and delete. `Backups/` and `.ssh/`
show as empty folders that can't be changed.

Which folders are encrypted is up to the locker's
[encryption settings](../guides/cloud-lockers.md#which-folders-are-encrypted):

| Folder | In the browser |
|--------|----------------|
| Encrypted | Folder names are readable, file names are hashes. To open a downloaded file, decrypt it with [`crypt_tool -d`](../reference/man/crypt_tool.md) |
| Not encrypted | Files open, play and can be edited |

Search does not cover the locker.

## Uploading and editing

FileBrowser stores what it is given as it is, and has no permissions for single folders. So:

- **Upload only to folders that are not encrypted.** A file put in an encrypted one is readable on
  the box. `master_backup` warns about it, with the `locker_crypt_tool` command that encrypts it.
- **Your computer does not get these files.** Syncs go by the locker's hash list, which a browser
  upload or edit is not in, so they neither download it nor remove it. An edited file is replaced
  when you change your local copy.

## Deleting

Deleting in the browser is permanent: nothing goes to `.recycle_bin`, and only a snapshot can
bring a file back.

- **Delete your local copy too** if you want the file gone for good. Backups go by the hash list,
  which still counts a file deleted in the browser as stored. To upload your local copies
  again, run `find_missing_hash_sidecars --remove_stale` and then `master_backup`.
- To see `.recycle_bin`, turn on **Show hidden files** in your FileBrowser profile. To empty all of
  it, use `sync_tool -a EmptyRecycle -l Hetzner`.

## Moving

Use [`locker_rename_tool`](../reference/man/locker_rename_tool.md), which moves a file or folder on
your computer, on the box and in the hash list together:

```bash
locker_rename_tool -s Documents/Taxes -d Documents/Money/Taxes
```

A move made in the browser changes only the box, so backups go on expecting the old path. To bring
the rest in line, run the same command afterwards with the old and new paths.

Moving between an encrypted folder and one that is not doesn't convert the files, so the tool
refuses it. Move them with `-l Local`, back up, then recycle the old folder.

## If FileBrowser is broken into

It could delete or replace anything in the locker, so turn on snapshots before deploying this. It
can't read the encrypted files, reach the server's backups or add a login key to the box.

## Setting it up

**1. Prepare Tailscale** as in
[Remote Server Setup](../setup/remote-server.md#prepare-tailscale).

**2. Check the settings** in `~/JoyBox.ini`. A new file already has them:

```ini
[UserData.FileBrowser]
filebrowser_locker_root = /mnt/storage
filebrowser_port_tailnet = 8443
```

**3. Provision** as in [Remote Server Setup](../setup/remote-server.md). The deploy prints the
address, `https://joybox.<your-tailnet>.ts.net:8443`. Open it on a device signed in to your tailnet.

Enroll the authenticator code at the first login.

Everything else about FileBrowser is set by JoyBox, so a new server comes up the same. What it
keeps itself is your account and its authenticator: take a
[backup](backup-restore.md) of the old server and restore it to carry those over, or enroll again.

Rights are given to an account when it is made. An account from before the whole locker could be
changed keeps its old ones until you edit it in FileBrowser's settings, under its sources.

## Keeping the files safe

- Turn on scheduled snapshots for the Storage Box; they undo a bad delete.
  To get one file back, turn on **Display snapshot directory** and copy it out of `/.zfs/snapshot`.
  Restoring a snapshot rolls back the whole box, and deletes everything newer.
- Snapshots live on the same box. Keep a second copy of anything you only have there, such as files
  uploaded in the browser.
