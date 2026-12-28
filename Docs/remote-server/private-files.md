# Private Files

[← Docs index](../README.md)

A Google Drive-style web page for your files, kept on the Hetzner Storage Box and reachable only
from your own devices. The `filebrowser` component runs
[FileBrowser Quantum](https://github.com/gtsteffaniak/filebrowser), and
[Tailscale](https://tailscale.com) serves it to your private network (your *tailnet*). It has no
public address: nginx, public DNS and the public certificate know nothing about it.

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

**3. Prepare Tailscale** in its [admin console](https://login.tailscale.com/admin):

- **DNS**: turn on MagicDNS and HTTPS certificates.

- **Access controls**: replace the whole policy in the JSON editor with the one below. It creates
  the server's tag, and lets your devices reach the server but not the other way round, so a
  break-in on the server does not lead to your computers. Put your own login in `tests`:

  ```json
  {
    "tagOwners": {"tag:server": ["autogroup:admin"]},
    "grants": [
      {"src": ["autogroup:member"], "dst": ["autogroup:self"], "ip": ["*"]},
      {"src": ["autogroup:member"], "dst": ["tag:server"], "ip": ["tcp:8443"]}
    ],
    "tests": [
      {
        "src": "you@github",
        "accept": ["tag:server:8443"],
        "deny": ["tag:server:22"]
      }
    ]
  }
  ```

  Tailscale refuses to save a policy that fails its `tests`, so trust those over the
  **Preview rules** tab, which can say no rules match before the server has joined. Do not keep
  the default allow-everything rule: rules only ever add access.

- **Settings → Keys**: generate an auth key with the tag `tag:server`. Make it reusable if the
  test guest will use it too, and leave Ephemeral off, or Tailscale drops the server whenever it is
  offline for long. Keep it in 1Password.

**4. Describe it** in `~/JoyBox.ini`:

```ini
[UserData.Servers]
server_0_files_user = u123456-sub1
server_0_files_host = u123456-sub1.your-storagebox.de
server_0_files_pass = op://Personal/JoyBox/UserData.Servers/server_0_files_pass
server_0_tailscale_auth_key = op://Personal/JoyBox/UserData.Servers/tailscale_auth_key

[UserData.FileBrowser]
filebrowser_user_root = /mnt/public
filebrowser_locker_root = /mnt/storage
filebrowser_port_tailnet = 8443
```

**5. Provision** as in [Remote Server Setup](../setup/remote-server.md). The deploy prints the
address, `https://joybox.<your-tailnet>.ts.net:8443`. Install Tailscale on your phone and
computers, sign in, and open it. On an Ubuntu computer:

```bash
python3 bootstrap.py -a setup -t local_ubuntu --components tailscale
sudo tailscale up
```

Enroll the authenticator code at the first login.

## By hand

Once a server is hardened, `provision_server` skips the one-time scripts. Run these on it with
`sudo`, from a checkout's `Bootstrap/scripts`:

```bash
./init_sudoers.sh --action setup --user you
./init_storagebox.sh --user you --storage-user u123456-sub1 \
    --storage-host u123456-sub1.your-storagebox.de --mount-path /mnt/public
./init_tailscale.sh --hostname joybox --auth-key-file /root/tailscale.key
```

Then, from your computer, reinstall FileBrowser, which removes the public site older versions
installed, and reissue the certificate without its name:

```bash
python3 bootstrap.py -a setup -t remote_ubuntu -s 0 --components filebrowser certbot -f
```

Delete the `cloud` DNS record afterwards.

## Keeping the files safe

- `Public/` is not encrypted on the box. Keep what must stay secret in the locker.
- Turn on scheduled snapshots for the Storage Box; they undo a bad delete.
  To get one file back, turn on **Display snapshot directory** and copy it out of `/.zfs/snapshot`.
  Restoring a snapshot rolls back the whole box, and deletes everything newer.
- Snapshots live on the same box, and `-a backup` does not copy `Public/`. Keep a second
  copy of anything in it that matters.
