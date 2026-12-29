# Remote Server Setup

[← Docs index](../README.md)

Set up a fresh **Ubuntu server** (a Hetzner cloud box, say) to run your services. You
drive it from your own computer: one command, `provision_server`, runs the one-time scripts on
the server as root, deploys with `bootstrap.py -t remote_ubuntu` over SSH, hardens SSH and checks
the result.

Rehearse this on a local VM first — see [Testing the Remote Server](../testing/remote-server.md).
It is the same steps against a throwaway machine.

## Before you start

- [ ] Your own computer is set up — [Local Computer Setup](local-computer.md).
- [ ] A fresh Ubuntu server you can reach as `root` with an SSH key.
- [ ] A [Tailscale](https://tailscale.com) account, which is how you reach everything on the server.
- [ ] Optional: a Hetzner Storage Box for media and backups, and its password in 1Password.

## Prepare Tailscale

Nothing but SSH on the server is reachable from the internet. Every service is served to your
private network (your *tailnet*) by [Tailscale](https://tailscale.com), so set that up first, in its
[admin console](https://login.tailscale.com/admin):

- **DNS**: turn on MagicDNS and HTTPS certificates.

- **Access controls**: replace the whole policy in the JSON editor with the one below. It creates
  the server's tag, and lets your devices reach the server's services but not the other way round,
  so a break-in on the server does not lead to your computers. Put your own login in `tests`:

  ```json
  {
    "tagOwners": {"tag:server": ["autogroup:admin"]},
    "grants": [
      {"src": ["autogroup:member"], "dst": ["autogroup:self"], "ip": ["*"]},
      {"src": ["autogroup:member"], "dst": ["tag:server"], "ip": ["tcp:8443-8448", "tcp:5190"]}
    ],
    "tests": [
      {
        "src": "you@github",
        "accept": ["tag:server:8443", "tag:server:8448", "tag:server:5190"],
        "deny": ["tag:server:22", "tag:server:18080"]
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

Install Tailscale on your phone and computers and sign in. On an Ubuntu computer:

```bash
python3 bootstrap.py -a setup -t local_ubuntu --components tailscale
```

It prints a link to approve the sign-in with. If you miss it, run `sudo tailscale up`.

## Quick steps

**1. Describe the server in `~/JoyBox.ini`** on your computer:

```ini
[UserData.Servers]
server_0_host = 203.0.113.10
server_0_port = 22
server_0_user = you
server_0_key_filepath = /home/you/.ssh/id_ed25519
server_0_tailscale_auth_key = op://Personal/JoyBox/UserData.Servers/server_0_tailscale_auth_key
server_0_storage_user = op://Personal/JoyBox/UserData.Servers/server_0_storage_user
server_0_storage_host = op://Personal/JoyBox/UserData.Servers/server_0_storage_host
server_0_storage_pass = op://Personal/JoyBox/UserData.Servers/server_0_storage_pass
```

Order the server with `~/.ssh/id_ed25519.pub` as its root key, or use a
[key that stays in 1Password](../reference/configuration.md#a-key-that-stays-in-1password). If you have no
Storage Box, make the `storage` and `files` fields empty. The fields are described in
[Configuration](../reference/configuration.md#provisioning); keep the passwords in 1Password with
[Secrets](../reference/secrets.md).

**2. Provision it**, from your computer:

```bash
provision_server --server 0 -p     # look first
provision_server --server 0
```

That runs every step below, in order, and ends by verifying the result. It exits `0` when
everything passed. If a stage fails, fix what it names and run it again; finished stages
confirm themselves and move on. The deploy prints each service's address, such as
`https://joybox.<your-tailnet>.ts.net:8445`; [Services](../remote-server/services.md) lists them.

Your services are backed up every night from then on; see
[Backup and Restore](../remote-server/backup-restore.md).

**3. Take the first backup** without waiting for the night:

```bash
python3 bootstrap.py -a backup -t remote_ubuntu -s 0
```

## What provisioning does

| Stage | What happens |
|-------|--------------|
| `login` | Logs in as root with your key, creates your account with the same key, and sets its password from `server_0_pass` if there is one |
| `day0` | Copies the one-time scripts from your checkout and runs them as root: sudoers, docker, the firewall, the Storage Box mount and Tailscale |
| `deploy` | `bootstrap.py -a setup -t remote_ubuntu -s 0`, as your account. `--components` limits it, the same as for `bootstrap.py` |
| `sshd` | Proves your key login, turns off password and root SSH login, then proves your key login again |
| `verify` | The [`verify_server`](../reference/man/verify_server.md) checks, as your account |

`--stages` runs a subset, for example `--stages deploy verify` to redeploy and re-check. After
the `sshd` stage root can no longer log in, so later runs skip `day0`. When the one-time scripts
change, run them again through your account with `--rerun_setup`:

```bash
provision_server --server 0 --rerun_setup
```

That needs your account's password on the server: `server_0_pass`, or it asks. An account that
never had one is given one with `passwd`, as root from the provider's console. If
Docker's settings changed it restarts, and the services drop out for a moment.

## By hand

The same steps without `provision_server`, for when you want to watch each one.

**Create your account**, as root on the server:

```bash
ssh root@203.0.113.10
adduser you
usermod -aG sudo you
install -d -m 700 -o you -g you /home/you/.ssh
install -m 600 -o you -g you ~/.ssh/authorized_keys /home/you/.ssh/authorized_keys
```

**Run the one-time scripts**, still as root on the server:

```bash
git clone https://github.com/NearlyTRex/JoyBox /root/JoyBox
cd /root/JoyBox/Bootstrap/scripts

./init_sudoers.sh --action setup --user you
./init_docker.sh --user you
./init_firewall.sh
./init_storagebox.sh --user you --storage-user u123456 --storage-host u123456.your-storagebox.de
./init_tailscale.sh --hostname joybox --auth-key-file /root/tailscale.key
```

`init_storagebox.sh` asks for the Storage Box password once, to install a key; after that it
mounts at `/mnt/storage` on its own. Skip it if you have no Storage Box. It also takes
`--password-file`, which is how `provision_server` runs it unattended.

FileBrowser needs the same script again, for its own mount:

```bash
./init_storagebox.sh --user you --storage-user u123456-sub1 \
    --storage-host u123456-sub1.your-storagebox.de --mount-path /mnt/public
```

**Deploy**, from your computer:

```bash
cd ~/Repositories/JoyBox
python3 bootstrap.py -a setup -t remote_ubuntu -s 0 -p -v   # look first
python3 bootstrap.py -a setup -t remote_ubuntu -s 0
```

Or only some services — see [Services](../remote-server/services.md) for the list:

```bash
python3 bootstrap.py -a setup -t remote_ubuntu -s 0 --components cockpit filebrowser navidrome
```

**Lock SSH to keys only**, once the deploy has connected with your key. Keep an SSH session open
while it runs, then on the server as root:

```bash
cd /root/JoyBox/Bootstrap/scripts
./init_sshd.sh --user you
```

From a second terminal confirm `ssh you@203.0.113.10` still works before closing the first.
Why this is a separate step is in [Hardening](../remote-server/hardening.md#ssh-is-key-only).

**Check it**, from your computer:

```bash
verify_server --server 0
```

It exits with the number of failed checks, so `0` is a pass.

## What each one-time script does

| Script | What it does |
|--------|--------------|
| `init_sudoers.sh` | Installs the root-owned manager scripts, and lets your account run them — and `apt-get` for the server's package list, and the read-only commands `verify_server` needs — without a password |
| `init_docker.sh` | Adds your account to the `docker` group and applies the daemon's security settings |
| `init_firewall.sh` | Closes every port but SSH, and sets up fail2ban and unattended upgrades |
| `init_storagebox.sh` | Mounts the Storage Box over sshfs at `/mnt/storage`, and adds it to `/etc/fstab` |
| `init_tailscale.sh` | Installs Tailscale and joins your tailnet as `tag:server` |
| `init_sshd.sh` | Turns off password and root SSH login |

They need root, so `provision_server` runs them rather than `bootstrap.py`.

## Afterwards

- Update: `provision_server --server 0 --stages deploy verify`, or `bootstrap.py -a setup` as
  above. Anything already installed is skipped; add `-f` with `--components` to reinstall one
  service.
- Everyday commands: [Bootstrap commands](../reference/bootstrap-commands.md).
- Backups and restores: [Backup and Restore](../remote-server/backup-restore.md).
- Nightly app updates: [App Updates](../remote-server/app-updates.md).

## Moving a server that had public sites

Older versions put nginx, certificates, WordPress and Jenkins on the public internet. Take those off
on the server first:

```bash
sudo ufw delete allow 'Nginx Full'
sudo ufw delete allow 5190/tcp
sudo apt-get purge nginx nginx-common certbot python3-certbot-nginx \
    libnginx-mod-stream libnginx-mod-http-modsecurity
sudo rm /usr/local/bin/manager_nginx.sh /usr/local/bin/manager_certbot.sh
(cd ~/apps/wordpress && docker compose --env-file .env down)
(cd ~/apps/jenkins && docker compose --env-file .env down)
```

The last two keep the data; add `-v` to delete it. Then, from your
computer, rerun the setup scripts and deploy, which publishes every service on your tailnet:

```bash
provision_server --server 0 --rerun_setup
```

`verify_server` fails while anything but SSH is still open. Delete the services' DNS records
afterwards.
