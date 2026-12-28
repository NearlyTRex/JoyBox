# How Save Files Are Found

[← Docs index](../README.md)

How JoyBox works out where a game keeps its saves, how launching a game maps its folders, and
how saves are backed up and restored around a launch. For the commands, see
[Save Games](../guides/save-games.md).

## The short version

1. Each game's JSON lists its save locations as **tokenized paths**, such as
   `GAME_INSTALL_DIR/*.SAV`.
2. JoyBox swaps the token for the real folder on this machine, then expands wildcards.
3. What it finds is zipped under a fixed layout (`General/...`), so an archive made on one
   machine or store works on another.

## Where the paths come from

A store game's `paths` list is gathered from several sources when its JSON is built:

| Source | Games | What it gives |
|--------|-------|---------------|
| Ludusavi manifest | Any store | Save and settings locations found by players |
| Steam's app info | Steam | The files Steam Cloud syncs, and whether the game has cloud saves |
| GOG's Galaxy settings | GOG | The folders Galaxy cloud saves sync |
| Legendary | Epic | The game's cloud save folder |

New paths are added to the ones already in the JSON. Amazon publishes no save locations.

### Raising paths to the game's folder

Sources often list single files, such as `config.ini` and `save1`, where the folder holding them is
the better thing to archive. Each path is raised to the highest folder that is still the game's own:

| Path is in | Raised to |
|------------|-----------|
| The user or public profile | The folder named after the game. Without one, the first folder that isn't likely to be a publisher's |
| `GAME_INSTALL_DIR` | The first folder on the path whose name starts with `save`, as the others hold the game itself |

A profile folder is never used if the Ludusavi manifest has other games keeping different things in
it, such as `Documents/Telltale Games`. A lone folder inside another is left as it is, since the
outer one may be a publisher's.

| Listed | Kept |
|--------|------|
| `AppData/Local/Codename/config.ini`, `AppData/Local/Codename/save1` | `AppData/Local/Codename` |
| `AppData/LocalLow/Studio/My Game/Saves/*.sav` | `AppData/LocalLow/Studio/My Game` |
| `GAME_INSTALL_DIR/Atlas/Saved/SaveGames/*.sav` | `GAME_INSTALL_DIR/Atlas/Saved` |

This needs the manifest loaded, as `scan_game_files` does with `--load_manifest`. Without it, paths
stay as listed.

Windows ignores case, so `my games/borderlands` and `My Games/Borderlands` are one path and only one
is kept. Folders Windows creates, such as `Documents/My Games`, always get their usual spelling.

### Dropped paths

The data is not always right, so these are dropped:

| Dropped | Why |
|---------|-----|
| Paths that don't start with a root token | Registry keys, drive letters and notes can't be backed up |
| A whole root: `GAME_INSTALL_DIR`, `GAME_INSTALL_DIR/*`, `GAME_INSTALL_DIR/*.*` | Would back up the entire game or profile |
| A folder every program shares: `USER_PROFILE_DIR/Documents`, `.../AppData/Roaming`, `.../Pictures` | Would back up other programs' files |
| Anything still containing `STORE_INSTALL_DIR` after raising | Usually the game's install folder under another name |
| Anything still inside a folder named only `STORE_USER_ID` after raising | May not be this game's alone; `My Game_STORE_USER_ID` is kept |

`save_game_tool -a ImportSavePaths` adds paths found in existing archives.

## Save path tokens

| Token | Stands for | Folder in the archive |
|-------|------------|-----------------------|
| `USER_PROFILE_DIR` | The Windows user folder (`C:\Users\<you>`) | `General` |
| `USER_PUBLIC_DIR` | `C:\Users\Public` | `General/Public` |
| `GAME_INSTALL_DIR` | The folder the game is installed in | `General/GameData` |
| `STORE_INSTALL_DIR` | The store's install dir from `~/JoyBox.ini` | `General/Store/<store>` |
| `USER_REGISTRY_DIR` | The registry; only Steam resolves it, to the game's Proton prefix | `General/Registry` |
| `STORE_USER_ID` | Your account id with the store | the id itself |
| `*`, `**` | Any name; any number of folders | the real names |

`GameData` is not a real folder in the game. It is the archive's name for wherever the game is
installed.

Names match in any case when there is no exact match, as they do in DOS and Windows: `*.SAV`
finds `save1.sav`. Each `AppData` path is also tried at its older `Application Data` and
`Local Settings/Application Data` locations.

### What `USER_PROFILE_DIR` resolves to

Every folder that exists is searched:

| Game | Folders |
|------|---------|
| Any computer game | The game's `General` folder in the cache, and `%USERPROFILE%` on Windows |
| Steam | Also `steamapps/compatdata/<appid>/pfx/drive_c/users/steamuser` |
| Epic, GOG, Amazon | Also the user folder in the Wine or Proton prefix Heroic uses for the game |

Heroic's prefix is the game's own setting, else its default setting, else
`~/Games/Heroic/Prefixes/shared`.

### What `GAME_INSTALL_DIR` resolves to

Both of these are searched when they exist. If both hold the same save, the copy the game is
launched from wins.

**The cached copy**, which JoyBox runs itself:

1. The JSON's `installdir`, with its token resolved inside the cache (see
   [Launch tokens](#launch-tokens)).
2. Otherwise, a search of the cache for the one folder holding a program (`.exe`, `.com` or
   `.bat`). Several candidates are narrowed by the `installdir`'s name, then by which contain
   matching saves, then to the outermost.
3. If that still leaves several, JoyBox warns and skips the in-install saves. Set `installdir`
   in the game's JSON to fix it.

**The store's copy**:

| Store | Where the folder comes from |
|-------|-----------------------------|
| Steam | `appmanifest_<appid>.acf`, in every Steam library |
| Epic, GOG, Amazon | Heroic's install records |
| Any store | Otherwise the JSON's `installdir` if it uses `STORE_INSTALL_DIR`, else a folder in the store's install dir named after the game's id, app name or title |

## Protection against archiving a whole game

Anything holding a `.exe`, `.dll` or `.msi` file is treated as a game install and skipped with a
warning. The check runs on each matched path, so one bad path doesn't lose the good ones, and
again on the whole folder before it is zipped. `Wine` and `Sandboxie` prefixes are left out of
archives and of the check.

A folder of game data with no programs in it is not caught, so check the size of new archives
when adding a broad path such as `GAME_INSTALL_DIR/DATA`.

## How launching maps folders

`launch_game_json` picks a route by what the game's store can do:

| Store | Installed by | Launched by |
|-------|--------------|-------------|
| Steam | SteamCMD | The Steam client |
| Epic, GOG, Amazon | Heroic | Heroic |
| Disc, Zoom, Humble Bundle, Itch.io and the rest | The cache, from the locker | JoyBox |
| Consoles | The cache, from the locker | The platform's emulator |

### Computer games JoyBox runs

Each game has these folders in the cache, where `<game>` is
`Computer/<store>/<letter>/<game name>`:

| Folder | Holds |
|--------|-------|
| `Gaming/Roms/<game>` | The game's files: what its `C:` drive held after setup |
| `Gaming/Saves/<game>/General` | The user profile. This is what gets archived |
| `Gaming/Saves/<game>/Wine` (or `Sandboxie`) | The prefix, rebuilt as needed and never archived |

Launching creates the prefix and links the other two into it:

```text
Wine/drive_c/users/<you>     ->  Saves/<game>/General
Wine/drive_c/<each entry>    ->  Roms/<game>/<each entry>
Wine/drive_c/MS-DOS/C        =   C: in DOSBox-X
Wine/drive_c/MS-DOS/D        =   searched for .chd discs in DOSBox-X
Wine/drive_c/Scumm           =   ScummVM's game folder
```

So saves in the user profile land in `General` directly, and ScummVM saves straight into
`General/GameData`. A game that saves beside its programs writes to the cached copy, and those
saves are copied to and from `General/GameData`.

### Launch tokens

Used by `installdir` and the launch and setup entries in the JSON:

| Token | Stands for |
|-------|------------|
| `HDD_MAIN_ROOT` | The prefix's `C:` drive |
| `DOS_MAIN_ROOT` | `MS-DOS` on that drive, so `DOS_MAIN_ROOT/C/GW2` is `C:\GW2` in DOSBox-X |
| `SCUMM_MAIN_ROOT` | `Scumm` on that drive |
| `STORE_INSTALL_DIR` | The store's install dir |
| `SETUP_MAIN_ROOT` | The temporary setup folder (setup only) |
| `DISC_MAIN_ROOT`, `DISC_ONE_ROOT`, … | The game's discs (setup only) |

### Emulated games

The emulator's save folder becomes a link to `Gaming/Saves/<category>/<platform>/<game>` while
the game runs, and `GAME_SAVE_DIR` in its config file is swapped for that path. Both are undone
afterwards.

### Epic, GOG and Amazon games

Heroic installs and runs these, so sign in to each store in Heroic once first.

- **Installing** opens Heroic, which asks you to confirm. Close Heroic when it finishes.
- **Uninstalling** opens Heroic too. Uninstall the game there, then close Heroic.
- **Launching** runs the game with Heroic's window hidden.
- **Close Heroic first.** An already open Heroic takes over the command, so JoyBox can't tell when
  it is done. Installing and uninstalling stop with an error. Launching goes ahead with a warning,
  but the save is backed up before you have played.

Legendary, LGOGDownloader and Nile still list purchases, read game info and download, using
Heroic's sign-ins.

## Automatic backup and restore

### Games JoyBox or an emulator runs

**Before the launch**, the newest archive in the local locker is unpacked if there are no live
saves. For computer games:

- "No live saves" means `General` holds no files.
- `General/GameData` is then copied into the cached install folder. This also runs when nothing
  was unpacked, which refills a reinstalled game.
- Files already in the install folder are never overwritten. A save you deleted in the game can
  therefore come back.

**After the game exits**:

1. Saves in the cached install folder are copied into `General/GameData`, replacing older copies.
2. The save folder is zipped and the zip is tested.
3. If an identical archive exists, it stops there.
4. Otherwise it is stored as `<game>_<timestamp>.zip` in the local locker, and in the locker
   chosen with `-l`.

### Games a store client runs (Steam, Epic, GOG, Amazon)

**Before the launch**:

- **Epic, GOG and Amazon:** files missing from the game are put back from the newest archive in the
  local locker, into Heroic's install folder and prefix. A file already there is never overwritten.
  A save you deleted in the game can come back if the newest archive still has it.

- **When Heroic's cloud sync is on for a game**, nothing is restored, so a restored file can't pass
  for newer than the cloud's copy. Heroic leaves the sync off by default and has none for Amazon.

- **Steam:** the same is done for games Steam Cloud keeps no saves for, into the install folder and
  the game's Proton prefix. This goes by `cloud_saves` in the game's JSON:

  | `cloud_saves` | Steam Cloud keeps | Restored by JoyBox |
  |---------------|-------------------|--------------------|
  | `none` | Nothing | Yes |
  | `config` | Only settings files | Yes |
  | `saves` | Saves, or files Steam doesn't list | No |
  | Not there | Unknown until the JSON is next built | No |

  JoyBox can't tell when you have turned Steam Cloud off yourself, so a `saves` game is still left
  to it.

`save_game_tool -a Import` does the same restore without launching. The game has to be installed.

**After the game exits**, everything its save paths match is gathered and archived as above. This
is the same as `save_game_tool -a Export`.

To restore a game Steam Cloud covers by hand, unzip the archive and copy its folders back using the
[token table](#save-path-tokens).

### Not restored

- `General/Registry`.
- `General/Store`, apart from files in the game's own install folder there.
- `General/Public` for games JoyBox runs itself. For store clients' games it is restored.

## When a save isn't found

```bash
save_game_tool -a Export -c Computer -s Disc -n "Gateway II - Homeworld (USA)" -p -v
```

Verbose mode prints every path it checks. If the save's folder isn't listed, fix the `paths` or
`installdir` in the game's JSON.
