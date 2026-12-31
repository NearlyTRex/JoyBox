# Local Computer Setup

[← Docs index](../README.md)

Set up a fresh **Ubuntu / Pop!_OS / Linux Mint** (or any Ubuntu-based) desktop. They share the
same APT base, so they all use the `local_ubuntu` target.

## Quick steps

```bash
# 1. Install. Clones to ~/Repositories/JoyBox, creates ~/JoyBox.ini (asking whether this
#    machine is a game-streaming host, client or neither), asks which components to set up
#    (Enter takes all of them), then sets them up
curl -fsSL https://raw.githubusercontent.com/NearlyTRex/JoyBox/main/install.sh | bash

# 2. Open a new terminal so the shell config and PATH are picked up

# 3. Fill in ~/JoyBox.ini (see Configuration), keeping secrets in 1Password (see Secrets)

# 4. Re-run to pick up anything that needed a setting
cd ~/Repositories/JoyBox
python3 bootstrap.py -a setup -t local_ubuntu
```

Already have the repo cloned? Skip step 1 and run step 4 from the checkout.

**Picking up new settings.** `~/JoyBox.ini` is only created when it is missing, so settings added
to JoyBox later never appear in it on their own. Rebuild it from the current defaults:

```bash
python3 bootstrap.py -t local_ubuntu --recreate-config
```

Every value your file sets is kept, `op://` references and deliberately blank ones included, and
the old file is saved beside it as `JoyBox.ini.backup-<date>-<time>` (readable only by you). It
asks the game-streaming questions again, with your current answers as the defaults. Comments you
added to the file are not carried over.

**Check it worked:**

```bash
python3 bootstrap.py -a status -t local_ubuntu   # every component installed
which master_backup                              # ~/.venv/bin/master_backup
```

Add `-p -v` to any `bootstrap.py` command the first time to see what it would do without
changing anything.

## What the installer does

It installs `git` and `python3` if they are missing, clones to `$HOME/Repositories/JoyBox`, and
runs `bootstrap.py -a setup -t local_ubuntu --interactive`, which lists the components and asks
which to set up:

```text
Selection: 1-6 steam      # the first six, plus steam
Selection: -virtualbox -wine   # everything except these two
Selection:                # (Enter) everything
```

With no terminal to prompt on (cloud-init, CI) it sets up everything without asking. A component
that fails does not stop the others; the failures are listed at the end and the installer exits
non-zero. Override the destination or branch with the
`JOYBOX_DIR` / `JOYBOX_REF` environment variables, and pass extra `bootstrap.py` arguments after
`bash -s --`:

```bash
curl -fsSL https://raw.githubusercontent.com/NearlyTRex/JoyBox/main/install.sh | bash -s -- -a setup -t local_ubuntu --components aptget chrome
```

Re-running is safe: the checkout is fast-forwarded and anything already installed is skipped, except
that the `python` component upgrades the packages in `~/.venv` to their latest versions.

## The JoyBox commands

JoyBox is a Python package, and the `python` component installs this checkout into `~/.venv` in
editable mode. pip creates one command per entry in `[project.scripts]` in `pyproject.toml`
(`master_backup`, `build_autoinstall_iso`, …) in `~/.venv/bin`, which the `dotfiles` component
puts on your `PATH`. Editable means changes to the code take effect immediately. A command added
to (or changed in) `[project.scripts]` since the last setup needs the package installed again,
which the `python` component notices and does on its next run:

```bash
python3 bootstrap.py -a setup -t local_ubuntu --components python
```

What each command does is in the [command reference](../reference/man/README.md), and the flags
they all share are in [Using the tools](../guides/using-the-tools.md).

`setup_tools` is a different thing: it installs the *third-party* programs the commands use
(7-Zip, rclone and the like). See [Tools & Emulators](../guides/tools-emulators.md).

## What gets installed

Everything, unless you pick components:

- **Dev tools**: build-essential, cmake, git, golang, nodejs, dotnet, python tools, Qt dev
  packages, ripgrep, GitHub CLI
- **AI/LLM**: Claude Code CLI, Ollama, npm coding tools (ccusage, Codex, OpenCode)
- **Editors/IDEs**: VSCodium, GitKraken
- **Browsers**: Chrome, Brave, Firefox
- **Apps**: 1Password, GIMP, VLC, Handbrake, Audacity, OBS alternatives
- **Gaming**: Steam, SteamCMD, DXVK, Wine
- **Virtualization**: VirtualBox, QEMU/KVM, virt-manager
- **Utilities**: KDiff3, Meld, Okular, Remmina, and many more
- **Flatpaks**: Discord, Signal, Telegram, IntelliJ, Heroic Launcher, etc.
- **Python packages**: All my commonly used pip packages

## Install Specific Components Only

```bash
# Just browsers and dev tools
python3 bootstrap.py -a setup -t local_ubuntu --components aptget chrome brave vscodium gitkraken

# Pick from a menu
python3 bootstrap.py -a setup -t local_ubuntu --interactive

# See what's available
python3 bootstrap.py -t local_ubuntu --list-components
```

## Available Components (Home)

| Component | What it does |
|-----------|--------------|
| `config` | Configuration setup |
| `dconf` | Desktop dconf/gsettings settings |
| `dotfiles` | Dot files installation |
| `githooks` | Activate the repo's git hooks |
| `python` | Python venv, JoyBox itself (editable) and the other venv tools |
| `wrappers` | `python3`/`pip3` in ~/.joybox/bin, pointing at the venv |
| `aptget` | All APT packages |
| `keys` | The backup decryption key, written from 1Password, and this machine's SSH key, generated if missing |
| `autostart` | Desktop login entries: Sunshine on a streaming host, Moonlight on a living-room client |
| `awscli` | AWS CLI |
| `flatpak` | Flatpak apps |
| `node` | Global npm packages (ccusage, Codex, OpenCode) |
| `chrome` | Google Chrome |
| `claude` | Claude Code CLI |
| `deno` | Deno JS runtime |
| `brave` | Brave Browser |
| `fastfetch` | Fastfetch system information, from its author's PPA |
| `gh` | GitHub CLI; run `gh auth login` afterwards, since `github_tool` uses its sign-in |
| `gitkraken` | GitKraken |
| `hermes` | Hermes Agent |
| `heroic` | Lets Heroic start the games JoyBox installs, as a user socket (see [Playing from Heroic](../guides/game-collection.md#playing-from-heroic)) |
| `llvm` | Current stable LLVM from apt.llvm.org beside the distribution's clang: `clang++-23`, clang-tidy, clang-format, lld, llvm-cov and libc++ |
| `nightly` | Nightly channel downloads and game scan, as a user timer; set by `[UserData.Nightly]` (see [Configuration](../reference/configuration.md#nightly-jobs)) |
| `ollama` | Ollama local LLM runtime |
| `ollama_tunnel` | SSH tunnel to the LLM server's API, kept up as a user service |
| `onepassword` | 1Password |
| `pidgin` | AIM/ICQ plugins for Pidgin, built from the last release that had them, and an account on your [AIM server](../remote-server/services.md#connecting-a-client) |
| `pipewire` | A silent "Game Mic (silent)" source for Wine/Proton games, and a rule that stops them changing any mic's volume; set by `[UserData.GameMic]` (see [Configuration](../reference/configuration.md#game-mic)) |
| `rust` | Current stable Rust and cargo from rustup (not apt's older `cargo`), the `x86_64-pc-windows-msvc` target, and cargo-xwin + xwin for MSVC builds (`cargo xwin build --target x86_64-pc-windows-msvc`) |
| `steam` | Steam gaming platform |
| `sysctl` | Kernel sysctl tweaks: a higher inotify limit, and swappiness tuned for zram |
| `zram` | Compressed swap in RAM, sized at half of RAM with zstd, used before the swap file |
| `swapfile` | Grows `/swapfile` to 16 GB as the fallback behind zram, and mounts it at boot; teardown leaves it in place |
| `tailscale` | Tailscale, for reaching your [server](../remote-server/services.md); prints a link to sign in with when the computer is signed out |
| `udev` | USB device rules, and virtual-controller access for Sunshine |
| `ufw` | Firewall rules: Sunshine's ports, opened to the LAN on a streaming host |
| `virtualbox` | VirtualBox |
| `vscodium` | VSCodium, with the settings and extensions kept in `Bootstrap/vscodium/` (see [Dotfiles](../reference/dotfiles.md#vscodium)) |
| `wine` | Wine + dependencies |
| `wireplumber` | Keeps every Wine/Proton game's recording on the silent game mic, so games never open or reconfigure your real mic, except the games and apps `[UserData.GameMic]` excludes; install with `pipewire` |
| `xorg` | Xorg input tweaks (remaps Magic Trackpad middle-click to left) |

## Where to go next

- [Configuration](../reference/configuration.md) — what lands in `JoyBox.ini`.
- [Secrets](../reference/secrets.md) — keeping passwords and keys in 1Password instead.
- [Bootstrap commands](../reference/bootstrap-commands.md) — status checks, dry runs, teardown.
- [Dotfiles](../reference/dotfiles.md) — how your shell config is managed.
