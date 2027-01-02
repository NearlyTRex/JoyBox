# Game Collection (JSON + Metadata)

[← Docs index](../README.md)

Every game in the locker has a JSON entry plus generated metadata (artwork, screenshots, the
Pegasus metadata files, and published HTML). There are two ways games enter the collection, and
each has its own workflow.

## A. Store purchases (Steam / GOG / Epic / Amazon / Humble / Itchio / …)

Pull the purchase list from the store, then build JSON + metadata. `-c`/`-s` pick the store.

```bash
# (first time / when the session expires) log in to the store
login_game_stores -c Computer -s Steam -v

# import purchases and create/update their JSON entries
build_game_store_purchases -c Computer -s Steam -v

# build the metadata files, then fetch box art / screenshots / videos
build_game_metadata_files     -c Computer -s Steam -v
download_game_metadata_assets -c Computer -s Steam -t BoxFront -e -v   # -e skips assets already downloaded
```

Process every store at once by dropping `-s` (and `-c`).

Itch.io purchases are split into two subcategories: `Itchio` for video games and `Itchio Tabletop`
for tabletop games and books. Import both with `-s Itchio`, which asks where each new one goes.

Epic Games, GOG and Amazon Games share one sign-in with the Heroic Games Launcher. Sign in to
each in Heroic, and the tools that list, describe and download their games use it:

| Store | Tool | How it gets Heroic's sign-in |
|-------|------|------------------------------|
| Epic Games | Legendary | Runs on Heroic's own Legendary folder |
| Amazon Games | Nile | Runs on Heroic's own Nile folder, and on a copy of it for downloads |
| GOG | LGOGDownloader | Heroic's tokens are copied to it, with a gog.com session started from them |

If GOG refuses that session, LGOGDownloader signs in by itself: log in through the browser it
opens, then paste back the address of the page you land on.

References: [`login_game_stores`](../reference/man/login_game_stores.md) ·
[`build_game_store_purchases`](../reference/man/build_game_store_purchases.md).

## B. Files moved manually into the locker (ROMs, disc images, …)

After dropping files into the right `…/Roms/<Category>/<Subcategory>/` folder, regenerate the
JSON, metadata, hashes, and assets.

### All-in-one wrapper

```bash
# scan one subcategory: builds JSON + metadata, downloads assets (-a), loads manifest (-m)
scan_game_files -c Nintendo -s "Nintendo 64" -a -m -v

# everything in the local locker, leaving the stores alone
scan_game_files -l Local --skip_purchases -v
```

With `--skip_purchases` the metadata and asset steps also cover only the games in the `-l` locker,
rather than every JSON file, most of which are store purchases.

Without `--skip_purchases` the run also imports store purchases. A store that is not signed in,
or whose purchases cannot be listed, is skipped with a warning saying how to sign in again
(usually `login_game_stores -c Computer -s "<store>"`), and the skipped stores are named at the
end of that step.

> **Note:** `scan_game_files` takes **comma-separated lists** —
> `-c`/`--categories` and `-s`/`--subcategories` (e.g. `-c Nintendo,Sony
> -s "Nintendo 64,Sony PlayStation 2"`). This differs from the single-value `-c`/`-s` used by
> the individual tools below. See [`scan_game_files`](../reference/man/scan_game_files.md).

### Or the individual steps (more control)

```bash
build_game_json_files         -c Nintendo -s "Nintendo 64" -v   # scan files -> JSON entries
build_game_metadata_files     -c Nintendo -s "Nintendo 64" -v   # JSON -> metadata files
build_game_hash_files         -c Nintendo -s "Nintendo 64" -v   # checksum sidecars for files
download_game_metadata_assets -c Nintendo -s "Nintendo 64" -t BoxFront -e -v
```

Target a single title with `-n`:

```bash
build_game_json_files     -c Nintendo -s "Nintendo 64" -n "Super Mario 64" -v
build_game_metadata_files -c Nintendo -s "Nintendo 64" -n "Super Mario 64" -v
```

## Playing from Heroic

Epic Games, GOG and Amazon Games are in Heroic through its own stores. The computer games JoyBox
installs itself (Itchio, Humble Bundle, Puppet Combo, Disc and the rest, but not Steam) can be
added beside them, with their covers and a Heroic category for each platform. Epic Games, GOG and
Amazon Games get a category each too:

```bash
# once: let Heroic ask JoyBox to run a game
python3 bootstrap.py -a setup -t local_ubuntu --components heroic

# with Heroic closed, now and whenever games or covers are added or bought
setup_heroic_library
```

The first Play on one of these games installs it as a store's game would be: its files go in
`~/Games/Heroic/<title>` and it gets its own prefix in `~/Games/Heroic/Prefixes/<title>`, or
wherever Heroic is set to keep them. The install steps come from the game's JSON:

- steps and installers in `setup` are followed, with the game's discs mounted as drives
- without any, the game's archive is unpacked, or the `.exe` and `.msi` installers it came with
  are run
- `tricks`, `winver` and `use_virtual_desktop` are applied to the prefix, and `overrides` and
  `args` become the game's settings in Heroic

Heroic then runs the game itself, with the Proton version chosen for it there. JoyBox restores
the game's missing saves before each Play and backs them up when it ends, also after Stop.

Besides the user profile, files the game added or changed in its own folder since it was installed
are backed up, but for programs, logs and anything over 64 MB. Their paths are added to `paths` in
the game's JSON, once each, so one you remove there stays out. Putting saves back replaces a file
only while it is still as it was installed.

Games from Heroic's own stores, Epic, GOG and Amazon, get the same when played from Heroic: their
save paths and changed files are backed up, and restored unless Heroic's cloud sync is on for the
game. What a store's update changes is not taken for a save.

[`launch_game_json`](../reference/man/launch_game_json.md) starts these games through Heroic too.

Installing shows a window with the step it is at, its progress, and any serial the installer asks
for. **Show details** unfolds everything it logs, and **Cancel** stops it. A game that comes with
several, such as a collection, asks which one to play each time; each is shown by the `name` of
its `launch` entry in the JSON, or by its folder when it has none.

DOS, Windows 3.1 and ScummVM games work the way GOG's do. Each has its own Windows copy of DOSBox-X
or ScummVM in the `Emulator` folder of its install, which Heroic runs as the game. The copies come
from JoyBox's emulators, and are downloaded there first when missing. `dosbox.conf` in the game's
folder holds its DOSBox-X settings and can be changed; `dosbox_game.conf` is written before each Play.

Heroic lists all of these as installed, because it cannot install games from outside its own
stores. Uninstalling one in Heroic drops it from the list. The next `setup_heroic_library` removes
what is left of it, keeping its saves, and lists it again.

`~/Games/Heroic/JoyBox` has a folder for each platform, holding what Heroic needs to start and show
each of its games. The games themselves are not in there.

Reference: [`setup_heroic_library`](../reference/man/setup_heroic_library.md).

## Making videos for games without one

Some games have no video to download. There are two ways to make one.

Record the game while playing it:

```bash
# every game JoyBox or Heroic runs is now recorded: only its own window, or with -s Screen the
# screen area set in [UserData.Capture]
capture_mode -a On -s Window
# play the game, then exit it
capture_mode -a Off

# use the newest recording, without its first 90 seconds of logos and menus
set_game_video -c Computer -s Disc -n "Game Name (USA)" -t 90

# or only the minute from 5:00 to 6:00
set_game_video -c Computer -s Disc -n "Game Name (USA)" -t 300 -e 360
```

Steam games are not recorded, as Steam does not tell JoyBox when they end.

Or show its manual, or a folder of scans and artwork. Pages scroll down and images drift:

```bash
create_slideshow_video -i ~/Downloads/manual.pdf
set_game_video -c Computer -s Disc -n "Game Name (USA)" -i ~/Downloads/manual.mp4
```

Either way the video is at most two minutes and 720p, like the downloaded ones.

References: [`capture_mode`](../reference/man/capture_mode.md) ·
[`create_slideshow_video`](../reference/man/create_slideshow_video.md) ·
[`set_game_video`](../reference/man/set_game_video.md).

## Renaming a game

`rename_game` renames a game everywhere its name appears: its files, saves and assets in every
configured locker (with their hash sidecars), its entries in the game hash file, its metadata
entry and published page, and last its JSON folder and file.

```bash
rename_game -c Other -s Arcade -n "Total Carnage (World) (totcam)" -r "Total Carnage (World) (totcarn)" -p -v
```

Drop `-p` to apply it. If a step fails, running the same command again finishes the rename.
Reference: [`rename_game`](../reference/man/rename_game.md).

## Finishing up: sort and publish

After updating metadata you can normalize it and render the browsable HTML:

```bash
sort_game_metadata -v
publish_game_metadata_files -v
```

References: [`sort_game_metadata`](../reference/man/sort_game_metadata.md) ·
[`publish_game_metadata_files`](../reference/man/publish_game_metadata_files.md).

## Reference

| Command | Purpose |
|---------|---------|
| [`login_game_stores`](../reference/man/login_game_stores.md) | Authenticate with a game store |
| [`build_game_store_purchases`](../reference/man/build_game_store_purchases.md) | Import a store's purchase list into JSON entries |
| [`build_game_json_files`](../reference/man/build_game_json_files.md) | Build JSON entries from files in a locker |
| [`build_game_metadata_files`](../reference/man/build_game_metadata_files.md) | Build metadata entries from JSON |
| [`build_game_hash_files`](../reference/man/build_game_hash_files.md) | Record file hashes for game files |
| [`download_game_metadata_assets`](../reference/man/download_game_metadata_assets.md) | Download artwork / video assets |
| [`create_slideshow_video`](../reference/man/create_slideshow_video.md) | Make a video from a PDF or images |
| [`capture_mode`](../reference/man/capture_mode.md) | Record games while they are played |
| [`set_game_video`](../reference/man/set_game_video.md) | Make a video or recording a game's video |
| [`scan_game_files`](../reference/man/scan_game_files.md) | Run the whole pipeline end to end |
| [`setup_heroic_library`](../reference/man/setup_heroic_library.md) | Put JoyBox's computer games in Heroic |
| [`rename_game`](../reference/man/rename_game.md) | Rename a game in the lockers and every record |
| [`sort_game_metadata`](../reference/man/sort_game_metadata.md) | Normalize metadata files |
| [`publish_game_metadata_files`](../reference/man/publish_game_metadata_files.md) | Render metadata to HTML |
