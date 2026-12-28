# Configuration

[← Docs index](../README.md)

The first `setup` run creates `~/JoyBox.ini` from the platform defaults if it doesn't exist yet.
After that you edit it directly. Settings with an empty default are written commented out —
uncomment them to set a value.

Secrets and personal values (passwords, account names, API keys, server addresses) are written as
`op://Personal/JoyBox/<section>/<field>` references, so a new file names where each one lives in
1Password rather than holding it. Add those fields to the item, or replace a reference with a plain
value. A reference only takes effect when it is in the file: a field your file leaves out is
treated as unset, never looked up. See [Secrets](secrets.md).

Server 1 is generated as the [local test guest](../testing/remote-server.md), under the real server's domain.

To point at a config file somewhere other than `~/JoyBox.ini`, pass `-c /path/to/JoyBox.ini`.

> A missing key is **not** silently defaulted. Installers that need a value refuse to run and
> name the key, rather than rendering `None` into a config file.

## Servers

```ini
[UserData.Servers]
server_0_host = myserver.com
server_0_port = 22
server_0_user = myuser
server_0_pass = ...
server_0_domain_name = example.com
server_0_domain_contact = me@example.com
server_0_tls_mode = letsencrypt
```

Servers are numbered (`server_0_*`, `server_1_*`, …); the number is what you pass to `-s` when
targeting `remote_ubuntu`. Each server has its own domain, Let's Encrypt contact and
[TLS mode](#tls-mode), so a test VM can sit alongside the real server without either one's
settings leaking into the other. The contact is only needed with `letsencrypt`. See [Remote Server Services](../remote-server/services.md).

## The website

WordPress serves the **apex domain** (`server_N_domain_name`). The `wordpress_subdomain` host redirects
to it with a 301, so `www.example.com` sends visitors to `example.com`.

```ini
[UserData.Wordpress]
wordpress_subdomain = www
wordpress_port_http = 8080
wordpress_db_user = wpuser
wordpress_db_pass = ...
wordpress_db_name = wpdatabase
wordpress_db_root_pass = ...
wordpress_site_title = My Site
wordpress_site_tagline = Something short
wordpress_admin_user = admin
wordpress_admin_pass = ...
wordpress_admin_email = me@example.com
wordpress_seed_enabled = True
```

`wordpress_seed_enabled` controls whether the repo-tracked seed script runs after setup. See
[Remote Server Services](../remote-server/services.md#the-website) for what it does.

## Other services

Each service takes a subdomain and an HTTP port:

```ini
[UserData.Cockpit]
cockpit_subdomain = admin
cockpit_port_http = 9090
```

The same shape applies to `UserData.Kanboard`, `UserData.Navidrome`, `UserData.Audiobookshelf`,
`UserData.FileBrowser` and `UserData.Jenkins`. `UserData.Oscar` is
documented in [Remote Server Services](../remote-server/services.md#aim--oscar-server) since it has extra ports,
and `UserData.FitLog` in [Remote Server Services](../remote-server/services.md#fitlog) since it has a timezone and
catalog settings.

Most services also take an admin login, listed in
[Remote Server Services](../remote-server/services.md#logins).

## SSH authentication

```ini
[UserData.Servers]
server_0_host = 203.0.113.10
server_0_port = 22
server_0_user = deploy
server_0_key_filepath = /home/you/.ssh/id_ed25519
```

`server_N_key_filepath` takes precedence over `server_N_pass`. Set it and confirm a
deploy connects **before** running `init_sshd.sh`, which disables password auth.
Any key type works — ed25519, ECDSA or RSA. `-k` overrides it for a single run.

## Provisioning

```ini
[UserData.Servers]
server_0_pass = op://Personal/JoyBox/UserData.Servers/server_0_pass
server_0_htpasswd_user = admin
server_0_htpasswd_pass = op://Personal/JoyBox/UserData.Servers/server_0_htpasswd_pass
server_0_storage_user = u123456
server_0_storage_host = u123456.your-storagebox.de
server_0_storage_pass = op://Personal/JoyBox/UserData.Servers/server_0_storage_pass
server_1_vm = joybox-test
```

Read by [`provision_server`](man/provision_server.md):

| Field | Used for |
|-------|----------|
| `server_N_pass` | The account's password, set when the account is created. Optional; key login never needs it |
| `server_N_htpasswd_user` | The login for the admin pages; the account name when unset |
| `server_N_htpasswd_pass` | Its password. Required for the `day0` stage |
| `server_N_storage_user`, `_host`, `_pass` | The Storage Box mounted at `/mnt/storage`. Leave them unset and local storage stands in |
| `server_N_files_user`, `_host`, `_pass` | The Storage Box sub-account mounted at `/mnt/public` for FileBrowser. Required beside a Storage Box when FileBrowser is deployed |
| `server_N_tailscale_auth_key` | Joins the server to your tailnet, where FileBrowser is served. Required for the `day0` stage when FileBrowser is deployed. See [Private files](../remote-server/private-files.md) |
| `server_N_vm` | The name of the local test guest this entry points at. Unset for a real host |

The passwords can be `op://` references, resolved only when a stage needs them. See
[Secrets](secrets.md).

## TLS mode

```ini
[UserData.Servers]
server_0_tls_mode = letsencrypt
```

`letsencrypt` (the default) issues a real certificate with certbot. `mkcert` and
`selfsigned` exist for [local testing](../testing/remote-server.md#tls) against a domain
Let's Encrypt cannot validate. All three write to `/etc/letsencrypt/live/<domain>/`,
so nothing downstream changes.

## Backup encryption

```ini
[UserData.Backup]
backup_age_recipient = age1...
backup_age_identity = $HOME/.joybox-age.key
backup_age_identity_key = op://Personal/JoyBox/UserData.Backup/backup_age_identity_key
```

With a recipient set, every archive is encrypted with `age` before it lands on the
Storage Box. The server only ever holds the public key. `backup_age_identity` is a
path on *your* machine, read only during restore and staged on the server's tmpfs
for the duration. The `keys` component writes it from `backup_age_identity_key`; see
[Backup & Restore](../remote-server/backup-restore.md).

**Losing the private key makes every encrypted backup unrecoverable.** Store it
somewhere off-server that you will not lose.

## Backups

```ini
[UserData.Backup]
backup_root = /mnt/storage/Backups
backup_keep = 7
```

`backup_root` defaults to the Hetzner Storage Box mount. `backup_keep` is how many timestamped
backups to retain per app; older ones are pruned. See [Backup and Restore](../remote-server/backup-restore.md).

## Container image pins

Image versions are pinned centrally in `Shared/joybox/bootstrap/packages/images.py` — that is the
file to edit to move an app to a new version. `[UserData.Images]` exists only to override a pin on
one server, for example while migrating:

```ini
[UserData.Images]
wordpress_db_image = mariadb:11.4
```

Run `python3 bootstrap.py -t remote_ubuntu --list-images` to see every pin and any override.

## Game mic

The `pipewire` and `wireplumber` components keep Wine and Proton games from taking over your
microphone. They read:

```ini
[UserData.GameMic]
game_mic_mode = silent
game_mic_allow = Lethal Company.exe, DRG.exe
game_mic_protect = Discord,WEBRTC VoiceEngine,obs,firefox,chrome,brave,zoom,teams-for-linux
game_mic_lock_output = False
```

`game_mic_mode` is one of:

- `silent`: games record from the "Game Mic (silent)" source and cannot change any mic's volume.
- `locked`: games record from your real mic but cannot change its volume.
- `off`: nothing is deployed and any earlier files are removed.

`game_mic_allow` lists games that keep the real mic in `silent` mode, with its volume still locked.
`game_mic_protect` lists apps that are never treated as games, even if they look like one. Both
match a process binary or application name, ignoring case. `game_mic_lock_output = True` also
stops games changing any output's volume.

Rerun the components after changing these. WirePlumber is restarted for you. Restarting PipeWire
or its PulseAudio server disconnects Discord and other voice apps until they are relaunched, so the
install only prints that command; quit those apps before you run it.
