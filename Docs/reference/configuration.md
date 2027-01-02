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

The server named `vm` is generated as the [local test guest](../testing/remote-server.md).

To point at a config file somewhere other than `~/JoyBox.ini`, pass `-c /path/to/JoyBox.ini`.

> A missing key is **not** silently defaulted. Installers that need a value refuse to run and
> name the key, rather than rendering `None` into a config file.

## JSON values

A setting with several parts is written as JSON inside `jsonencode()`:

```ini
locker_local = jsonencode({
    "mount": {"local_path": "$HOME/Locker"},
    "sync": {"excluded_dirs": ["Temp", "Downloads"]}
    })
```

Indent every line after the first, the last one too: an ini value ends at the first line that
starts at the left edge. A line starting with `;` or `#` is a comment. A mistake in the JSON is
reported with its line within the value, never with what is there, as that may be a secret.

Plain JSON on one line works as well.

## Servers

```ini
[UserData.Servers]
server_hetzner_host = myserver.com
server_hetzner_port = 22
server_hetzner_user = myuser
server_hetzner_pass = ...
server_hetzner_tailscale_auth_key = ...
```

Each server has a name of letters and digits, which is the part after `server_`. Pass it to `-s`, as
in `provision_server -s hetzner`. A test VM can sit alongside the real server as an entry of its
own. See
[Remote Server Services](../remote-server/services.md).

## Services

Each service takes the port it is served to your tailnet on, and the one it listens on within the
server:

```ini
[UserData.Cockpit]
cockpit_port_tailnet = 8444
cockpit_port_http = 9090
```

The same shape applies to `UserData.Kanboard`, `UserData.Navidrome`, `UserData.Audiobookshelf`
and `UserData.FileBrowser`. `UserData.Oscar` is
documented in [Remote Server Services](../remote-server/services.md#aim--oscar-server) since it has extra ports,
and `UserData.FitLog` in [Remote Server Services](../remote-server/services.md#fitlog) since it has a timezone and
catalog settings.

Most services also take an admin login, listed in
[Remote Server Services](../remote-server/services.md#logins).

## SSH authentication

```ini
[UserData.Servers]
server_hetzner_host = 203.0.113.10
server_hetzner_port = 22
server_hetzner_user = deploy
server_hetzner_key_filepath = /home/you/.ssh/id_ed25519
```

`server_<name>_key_filepath` takes precedence over `server_<name>_pass`. Set it and confirm a
deploy connects **before** running `init_sshd.sh`, which disables password auth.
Any key type works — ed25519, ECDSA or RSA. `-k` overrides it for a single run.

### A key that stays in 1Password

`server_<name>_key` is the key itself rather than a path, and is used before the file, so no copy
of the key has to be on your computer. JoyBox reads it into memory for each run, once 1Password is
unlocked. The line is the same on every machine:

```ini
server_hetzner_key_filepath =
server_hetzner_key = op://Personal/JoyBox/UserData.Servers/server_hetzner_key
```

1Password keeps SSH keys in **SSH Key** items of their own, so that field of the JoyBox item holds
where the key is instead:

```text
op://Personal/<item id>/private key?ssh-format=openssh
```

`op item list --categories "SSH Key"` shows the id. The ending matters: without it 1Password gives a
format that SSH does not read. To change keys, change that one field. If you use a key file, make
`server_hetzner_key` empty.

For `ssh` in a terminal, turn on **1Password → Settings → Developer → Use the SSH agent**. The key
then never leaves the app, which asks you before each use. Save the *public* key to a file, which
picks the key to use, and name both in `~/.ssh/config`:

```text
Host joybox-server
    HostName 203.0.113.10
    User deploy
    IdentityFile ~/.ssh/joybox_server.pub
    IdentitiesOnly yes
    IdentityAgent ~/.1password/agent.sock
```

## Provisioning

```ini
[UserData.Servers]
server_hetzner_pass = op://Personal/JoyBox/UserData.Servers/server_hetzner_pass
server_hetzner_tailscale_auth_key = op://Personal/JoyBox/UserData.Servers/server_hetzner_tailscale_auth_key
server_hetzner_storage_user = op://Personal/JoyBox/UserData.Servers/server_hetzner_storage_user
server_hetzner_storage_host = op://Personal/JoyBox/UserData.Servers/server_hetzner_storage_host
server_hetzner_storage_pass = op://Personal/JoyBox/UserData.Servers/server_hetzner_storage_pass
server_vm_vm = joybox-test
```

Read by [`provision_server`](man/provision_server.md):

| Field | Used for |
|-------|----------|
| `server_<name>_pass` | The account's password, set when the account is created. Optional; key login never needs it |
| `server_<name>_storage_user`, `_host`, `_pass` | The Storage Box mounted at `/mnt/storage`. Make these empty and local storage stands in; one that is set but missing from 1Password stops the setup |
| `server_<name>_tailscale_auth_key` | Joins the server to your tailnet, where every service is served. Required for the `day0` stage. See [Prepare Tailscale](../setup/remote-server.md#prepare-tailscale) |
| `server_<name>_vm` | The name of the local test guest this entry points at. Unset for a real host |

The passwords can be `op://` references, resolved only when a stage needs them. See
[Secrets](secrets.md).

## Backup encryption

```ini
[UserData.Backup]
backup_key = op://Personal/JoyBox/UserData.Backup/backup_key
```

`backup_key` is an SSH key, kept in 1Password [the same way as a
server's](#a-key-that-stays-in-1password). With it set, every archive is encrypted with `age` before
it lands on the Storage Box. The server only ever holds the public half. The private half is read
only during a restore, and staged on the server's tmpfs for the duration. See
[Backup & Restore](../remote-server/backup-restore.md#encryption).

**Losing the private key makes every encrypted backup unrecoverable.** Store it
somewhere off-server that you will not lose.

## Backups

```ini
[UserData.Backup]
backup_root = /mnt/storage/Backups
backup_keep = 7
backup_time = 02:00
```

`backup_root` defaults to the Hetzner Storage Box mount. `backup_keep` is how many timestamped
backups to retain per app; older ones are pruned. `backup_time` is when the server backs itself up
each day, in its own time zone. Deploy again after changing any of these. See
[Backup and Restore](../remote-server/backup-restore.md).

## App updates

```ini
[UserData.Updates]
update_time = 05:00
```

When the server moves its apps to the versions merged into JoyBox each day, in its own time zone.
Keep it clear of `backup_time`, and of the 04:00 reboot for system updates. Deploy again after
changing it. See [App Updates](../remote-server/app-updates.md).

## Container image pins

Image versions are pinned centrally in `Shared/joybox/bootstrap/packages/images.py` — that is the
file to edit to move an app to a new version. `[UserData.Images]` exists only to override a pin on
one server, for example while migrating. A pin set there is left alone by the nightly updates:

```ini
[UserData.Images]
kanboard_image = kanboard/kanboard:v1.2.59
```

Run `python3 bootstrap.py -t remote_ubuntu --list-images` to see every pin and any override.

New versions come to you. Every Monday the **Update Apps** workflow on GitHub looks for newer
releases, installs and starts every app at them, and opens one pull request with the changes, links
to the release notes and whether the apps started. GitHub holds the rest of its checks until you
choose **Approve workflows to run** on it. Merge it when you are happy with it, and the server
moves to the new versions that night; see [App Updates](../remote-server/app-updates.md).

- A release has to be a week old first, so one that is broken or compromised can be caught. FitLog
  is your own, so it does not wait.
- Betas are left out, and a new major version is marked, since it may need changes here as well.
  The server leaves those for you to deploy.
- The trial starts from empty. It shows that a version works with JoyBox's setup, not that it
  upgrades your existing data, so the server keeps a copy to go back to.
- To look right away, start the workflow from the repository's **Actions** tab, or run
  `python3 bootstrap.py -t remote_ubuntu --update-images`, which changes the pins in your checkout.

## Nightly jobs

```ini
[UserData.Nightly]
nightly_time = 03:00
nightly_scan_games = True
nightly_audio_genres = Story,ASMR
```

Read by the `nightly` component, a systemd user timer on your own computer. Each night it downloads
new videos from those genres' channels, then runs `scan_game_files`, both into the **Local** locker
only. Leave the genres empty, or turn the scan off, to skip that part. Reinstall the component after
a change:

```bash
python3 bootstrap.py -a setup -t local_ubuntu --components nightly
```

- It runs only if the computer is on, awake and logged in at that time. A missed night is skipped,
  not made up for later.
- Runs never overlap or queue up. One still going the next night carries on, and that night's is
  skipped; anything stuck is stopped after 12 hours.
- It never asks 1Password for anything, so store purchases are left out and nothing is uploaded.
  Lookups that need an API key are skipped. Upload to the encrypted locker yourself.
- With the Local locker's folder missing, such as an unplugged drive, the run is skipped.

```bash
systemctl --user list-timers joybox-nightly.timer   # when it next runs
journalctl --user -u joybox-nightly                 # what it did
systemctl --user stop joybox-nightly.service        # stop a run
```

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
