# Remote Server Services

[← Docs index](../README.md)

What `bootstrap.py -t remote_ubuntu` can put on the server, and how the less obvious services work.
Setting a server up from scratch is in [Remote Server Setup](../setup/remote-server.md).

Install or reinstall particular services with `--components`:

```bash
python3 bootstrap.py -a setup -t remote_ubuntu -s hetzner --components cockpit navidrome
```

## Where they are

No service is on the internet. Each is served to your [tailnet](../setup/remote-server.md#prepare-tailscale)
on a port of its own, and only devices signed in to it can connect:

| Service | Address |
|---------|---------|
| FileBrowser | `https://joybox.<your-tailnet>.ts.net:8443` |
| Cockpit | `https://joybox.<your-tailnet>.ts.net:8444` |
| Navidrome | `https://joybox.<your-tailnet>.ts.net:8445` |
| Audiobookshelf | `https://joybox.<your-tailnet>.ts.net:8446` |
| Kanboard | `https://joybox.<your-tailnet>.ts.net:8447` |
| FitLog | `https://joybox.<your-tailnet>.ts.net:8448` |
| AIM | `joybox.<your-tailnet>.ts.net` port `5190` |

Each app's `<app>_port_tailnet` changes its port; the tailnet's access policy has to allow the new
one. Deploying again moves the app to it. The old port stays published until you take it off, on
the server:

```bash
sudo /usr/local/bin/manager_tailscale.sh unserve https <old-port>
```

A public website does not belong on this server. A static one can live on
[GitHub Pages](https://docs.github.com/en/pages), with your domain's DNS pointing there.

## Available Components (Server)

| Component | What it does |
|-----------|--------------|
| `config` | Configuration setup |
| `dotfiles` | Dot files installation |
| `aptget` | System packages |
| `flatpak` | Flatpak apps |
| `cockpit` | Server management web UI |
| `audiobookshelf` | Audiobook streaming |
| `navidrome` | Music streaming |
| `filebrowser` | Web file manager ([FileBrowser Quantum](https://github.com/gtsteffaniak/filebrowser)). See [Private files](private-files.md) |
| `kanboard` | Project management |
| `fitlog` | FitLog — personal food and exercise tracker |
| `backups` | The nightly backup of every service that keeps data; see [Backup and Restore](backup-restore.md) |
| `updates` | The nightly update of every service to its merged version; see [App Updates](app-updates.md) |
| `oscar` | Open OSCAR Server — self-hosted AIM/ICQ |

## Logins

Each app's first login comes from `JoyBox.ini`, so a fresh deploy never shows a setup page that
anyone could claim. Passwords can be `op://` references (see
[Secrets](../reference/secrets.md)).

| Component | Settings | Behaviour |
|-----------|----------|-----------|
| `cockpit` | `server_<name>_user`, `server_<name>_pass` | Cockpit signs in with the server's own account |
| `filebrowser` | `filebrowser_admin_user`, `filebrowser_admin_pass`, `filebrowser_totp_encryption_key` | Synced on every start; the password needs 12 or more characters. Every account must set up an authenticator code at first login. Add other people in the app's user management |
| `kanboard` | `kanboard_admin_user`, `kanboard_admin_pass` | Required. Synced on every deploy; the stock `admin`/`admin` account is renamed to the configured user |
| `navidrome` | `navidrome_admin_user`, `navidrome_admin_pass` | Created on the first deploy only; manage it in the app afterwards |
| `audiobookshelf` | `audiobookshelf_admin_user`, `audiobookshelf_admin_pass` | Created on the first deploy only; manage it in the app afterwards |
| `fitlog` | `fitlog_user`, `fitlog_pass`, `fitlog_totp_secret` | Created on the first deploy only; the authenticator secret is synced on every deploy |
| `oscar` | `oscar_user`, `oscar_pass` | A screen name, created or its password reset on every deploy. AIM passwords are 4 to 16 characters |

"Synced" means the ini wins: a password changed in the app is reset on the next deploy. Passwords
are written to the app's `.env` in single quotes, so they cannot contain a single quote or a
newline.

FileBrowser's accounts each need an authenticator code, and it locks an address out for 15 minutes
after 8 failed attempts on one account. `filebrowser_totp_encryption_key` encrypts the
authenticator seeds in its database; generate it with `openssl rand -base64 32` and keep it, since
changing it breaks every enrolled code. AIM clients sign in with the screen name.

1Password may not read FileBrowser's QR code, whose address has unencoded spaces. Copy the key
after `secret=` in the line above the code into a one-time password field instead, and use a code
from it within 5 minutes. Every sign-in shows a new key until one is confirmed.

## AIM / OSCAR server

The `oscar` component builds [Open OSCAR Server](https://github.com/mk6i/open-oscar-server) from
a pinned git tag — upstream publishes no container image — and serves classic AIM and ICQ
clients.

```ini
[UserData.Oscar]
oscar_port_tailnet = 5190
oscar_port_bos = 15190
oscar_port_api = 18080
oscar_log_level = info
oscar_echo_user = EchoBot
oscar_user = myname
oscar_pass = ...
```

`oscar_port_tailnet` is the port clients dial. `oscar_port_bos` and `oscar_port_api` are ports on the
server's own loopback; you rarely need to change them.

### How it is contained

AIM's protocol is from the 1990s: it is unencrypted, and its passwords are weak. So:

- Only your tailnet can reach it, and Tailscale encrypts the connection.
- The container's files are read-only apart from its data. It has no Linux capabilities, a cap on
  memory and processes, and no way to open connections of its own.
- The management API, which has no login, is reachable only from the server itself.
- Use a password for it that you use nowhere else.

### Creating screen names

Accounts are **not** auto-created. `DISABLE_AUTH` is off, so an unknown screen name is rejected
rather than claimed.

`oscar_user` and `oscar_pass` create one screen name on every deploy, or reset its password to
match. Create any others on the server, over SSH:

```bash
curl -X POST http://127.0.0.1:18080/user \
    -H 'Content-Type: application/json' \
    -d '{"screen_name":"myname","password":"..."}'

# List accounts
curl http://127.0.0.1:18080/user
```

### Letting a friend in

Share the server with them from Tailscale's **Machines** page, and add a grant that gives people it
is shared with the AIM port and nothing else:

```json
{"src": ["autogroup:shared"], "dst": ["tag:server"], "ip": ["tcp:5190"]}
```

### Connecting a client

Point the client's server setting at `joybox.<your-tailnet>.ts.net` port `5190`, on a device
signed in to your tailnet. The server sends clients back to that name after login, so a client
that signs in and then hangs usually cannot resolve it.

Pidgin dropped AIM and ICQ after 2.14.2. The `pidgin` component of `local_ubuntu` builds both
plugins from that release against the installed libpurple and puts them in `~/.purple/plugins`, so
Pidgin offers AIM and ICQ again. Run it after `aptget`, which installs `pidgin` and `libpurple-dev`:

```bash
python3 bootstrap.py -a setup -t local_ubuntu --components pidgin
```

It also sets up an account for `oscar_user` on your server, or points the one you have at it, so
quit Pidgin first. Pidgin asks for the password when it signs in.

To set an account up by hand, or for the test guest, change these on its **Advanced** tab:

| Setting | Value |
|---------|-------|
| Server | `joybox.<your-tailnet>.ts.net` |
| Port | `5190` |
| Connection security | Don't use encryption (Tailscale encrypts the connection) |
| Authentication method | MD5-based (`clientLogin` goes to AOL's website, which is gone) |

### Trying it alone

`EchoBot` is always signed in and sends every message back to you. In Pidgin, choose
**Buddies → New Instant Message** and write to `EchoBot`. It runs in a container of its own, gets a
new random password on every deploy, and a deploy fails when it cannot sign in. Set
`oscar_echo_user` to give it another name.

TOC, WebAPI and legacy ICQ are disabled: TOC is bound to container loopback (the server requires
the setting), the others are switched off.

### Data

Everything — accounts, buddy lists, offline messages — lives in a single SQLite file on the
`oscar_data` volume, captured by `-a backup --components oscar`. The archive is taken from the
live file, so a write in flight could in principle produce a torn copy; for a server this size
the window is negligible, but a backup taken while the service is stopped is strictly safer.

## FitLog

The `fitlog` component builds [FitLog](https://github.com/NearlyTRex/FitLog) at the tag pinned as
`FITLOG_VERSION` in `Shared/joybox/bootstrap/packages/images.py`, and serves it to your tailnet.

```ini
[UserData.FitLog]
fitlog_port_tailnet = 8448
fitlog_port_http = 8087
fitlog_timezone = America/Los_Angeles
fitlog_pull_minutes = 10
fitlog_catalog_branch = main
fitlog_user = me
fitlog_pass = ...
fitlog_totp_secret = ...
```

`fitlog_timezone` decides when "today" rolls over, so set it to your own zone.

The food and exercise catalog is a clone of the FitLog repo in the `fitlog_catalog` volume. The
app clones it on first start and pulls `fitlog_catalog_branch` every `fitlog_pull_minutes`, so a
catalog change reaches the server with a push and no redeploy. Code changes need a new FitLog
release and a bump of `FITLOG_VERSION`.

FitLog has one login and no sign-up page, and asks for an authenticator code at every login. With
`fitlog_user` and `fitlog_pass` set, the first deploy creates the login, and
`fitlog_totp_secret` is required. It holds the secret the codes come from, as a base32 key or an
`otpauth://` URI. Make a key with:

```bash
python3 -c 'import base64, secrets; print(base64.b32encode(secrets.token_bytes(20)).decode())'
```

In 1Password, save it as a one-time password field named `fitlog_totp_secret`, beside
`fitlog_pass`, point the setting at it, and 1Password shows the codes. Later deploys keep the
password and set the authenticator to `fitlog_totp_secret`; a changed secret signs out every
session.

Without a login in the settings, create it by hand after the first deploy. The command prompts for
a password and shows a QR code for an authenticator app:

```bash
cd ~/apps/fitlog && docker compose exec fitlog fitlog user create <name>
```

`reset-password` and `reset-totp` in place of `create` recover a lost password or authenticator.

### Data

The food log, workout plans, settings and login live in a single SQLite file on the
`fitlog_state` volume, captured by `-a backup --components fitlog`. As with OSCAR, the archive
is taken from the live file.

## Backups

See [Backup and Restore](backup-restore.md). In short:

```bash
python3 bootstrap.py -a backup -t remote_ubuntu -s hetzner
```

Teardown keeps your data by default — volumes survive and the app directory is renamed rather
than deleted. Pass `--purge-data` to actually destroy it.

## Notes

- Server components use Docker Compose (v2) for isolation.
- Container image versions are pinned in `Shared/joybox/bootstrap/packages/images.py`;
  `--list-images` shows them, and a weekly pull request brings newer ones. See
  [Configuration](../reference/configuration.md#container-image-pins).
- See [Configuration](../reference/configuration.md) for the `[UserData.Servers]` and per-service
  keys these commands read.
