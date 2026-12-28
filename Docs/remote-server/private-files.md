# Private Files

[← Docs index](../README.md)

A Google Drive-style web page for your files, kept on the Hetzner Storage Box and reachable only
from your own devices. The `filebrowser` component runs
[FileBrowser Quantum](https://github.com/gtsteffaniak/filebrowser), and
[Tailscale](https://tailscale.com) serves it to your private network (your *tailnet*). It has no
public address.

## What it can reach

| On the Storage Box | In the browser |
|--------------------|----------------|
| `Public/` | **Public**: read and write. The only unencrypted folder |
| The JoyBox locker (`.enc` files) | **Locker**: look and download only |
| `Backups/` | Shows as an empty folder |

"Public" means unencrypted, not on the internet. It is for things to edit in the browser, and
reaches the server through a Storage Box **sub-account** that sees nothing else.

The locker is read-only twice over: in FileBrowser and in the container's mount, so not even a
break-in to FileBrowser can change it. Folder names are readable, file names are hashes, and
search does not cover it. To open a downloaded file, decrypt it on your computer with
[`crypt_tool -d`](../reference/man/crypt_tool.md).

Syncs never touch `Public/`, `Backups/` or the snapshots in `.zfs/`, and nothing in the locker moves.

## Setting it up

**1. Check the locker is marked encrypted** in `~/JoyBox.ini`, which is what keeps syncs away from
`Public/`:

```ini
[UserData.Share]
locker_hetzner_encrypted = True
```

**2. Make the sub-account** in the Hetzner Console, on the Storage Box: base directory `Public`,
with **SSH support** on and read-only off. Turn on **external reachability** only if the server
is not at Hetzner.

**3. Prepare Tailscale** as in
[Remote Server Setup](../setup/remote-server.md#prepare-tailscale).

**4. Describe it** in `~/JoyBox.ini`:

```ini
[UserData.Servers]
server_0_files_user = op://Personal/JoyBox/UserData.Servers/server_0_files_user
server_0_files_host = op://Personal/JoyBox/UserData.Servers/server_0_files_host
server_0_files_pass = op://Personal/JoyBox/UserData.Servers/server_0_files_pass

[UserData.FileBrowser]
filebrowser_user_root = /mnt/public
filebrowser_locker_root = /mnt/storage
filebrowser_port_tailnet = 8443
```

**5. Provision** as in [Remote Server Setup](../setup/remote-server.md). The deploy prints the
address, `https://joybox.<your-tailnet>.ts.net:8443`. Open it on a device signed in to your tailnet.

Enroll the authenticator code at the first login.

On a server that is already hardened, add the sub-account with
`provision_server --server 0 --rerun_setup`.

## Keeping the files safe

- `Public/` is not encrypted on the box. Keep what must stay secret in the locker.
- Turn on scheduled snapshots for the Storage Box; they undo a bad delete.
  To get one file back, turn on **Display snapshot directory** and copy it out of `/.zfs/snapshot`.
  Restoring a snapshot rolls back the whole box, and deletes everything newer.
- Snapshots live on the same box, and `-a backup` does not copy `Public/`. Keep a second
  copy of anything in it that matters.
