# Bootstrap Commands

[← Docs index](../README.md)

Everyday `bootstrap.py` commands. Swap `local_ubuntu` for `remote_ubuntu -s hetzner` to target a
server instead.

```bash
# Check what's installed
python3 bootstrap.py -a status -t local_ubuntu

# Check specific components
python3 bootstrap.py -a status -t local_ubuntu --components chrome brave vscodium

# Dry run - see what would happen
python3 bootstrap.py -a setup -t local_ubuntu -p -v

# Choose what to install from a menu
python3 bootstrap.py -a setup -t local_ubuntu --interactive

# Force reinstall a component
python3 bootstrap.py -a setup -t local_ubuntu --components brave -f

# Uninstall everything
python3 bootstrap.py -a teardown -t local_ubuntu

# Capture current dotfiles into the repo (version-controlled snapshot)
python3 bootstrap.py -a backup -t local_ubuntu --components dotfiles

# Back up the server's databases and app data to the Storage Box
python3 bootstrap.py -a backup -t remote_ubuntu -s hetzner

# Restore one service (see Backup and Restore for the required flags)
python3 bootstrap.py -a restore -t remote_ubuntu -s hetzner \
    --components kanboard --backup-id latest --confirm restore

# Show the pinned container image for every docker component
python3 bootstrap.py -t remote_ubuntu --list-images

# Verbose output
python3 bootstrap.py -a setup -t local_ubuntu -v
```

## Flags

| Flag | Meaning |
|------|---------|
| `-a`, `--action` | `setup`, `teardown`, `status`, `backup`, or `restore` |
| `-t`, `--type` | Environment type (`local_ubuntu`, `remote_ubuntu`) |
| `-s`, `--server` | Server name from `JoyBox.ini` (required for `remote_ubuntu`) |
| `-c`, `--config_file` | Path to the config file (default `~/JoyBox.ini`) |
| `--components` | Specific components to act on (default: all) |
| `-i`, `--interactive` | Choose the components for `setup` or `teardown` from a menu |
| `--list-components` | List available components for the type and exit |
| `--list-images` | List the pinned container image for each docker component and exit |
| `--update-images` | Move each pinned image to its newest version at least a week old and exit. Give a file name to also write what changed there, as Markdown |
| `--backup-id` | Which backup to restore — a timestamp, or `latest` |
| `--confirm` | Type `restore` to confirm a destructive restore |
| `--recreate-config` | Rebuild the config file from the current defaults, keeping every value it sets and backing it up first, then exit. Needs no `-a` |
| `--purge-data` | Delete container volumes and the app directory during teardown. **Destroys databases and app data**; without it both are kept |
| `-p`, `--pretend_run` | Dry run — show what would happen, change nothing |
| `-v`, `--verbose` | Verbose logging |
| `-f`, `--force` | Act even if the component is already installed/uninstalled |
| `-x`, `--exit_on_failure` | Stop on the first error instead of continuing. Remote servers always stop at a failed component, since later services depend on earlier ones |
