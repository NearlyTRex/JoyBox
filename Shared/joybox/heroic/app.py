# The Heroic Games Launcher: where it keeps its games and settings, and the commands that open it.

# Imports
import getpass
import os
import urllib.parse

# Local imports
from joybox import command
from joybox import config
from joybox import logger
from joybox import paths
from joybox import runoptions
from joybox import serialization
from joybox import systemtools

HEROIC_FLATPAK_ID = "com.heroicgameslauncher.hgl"

# Wine prefix Heroic shares between games unless its settings say otherwise
HEROIC_SHARED_PREFIX_DIR = "~/Games/Heroic/Prefixes/shared"

# Where Heroic puts games and their Wine prefixes unless its settings say otherwise
HEROIC_GAMES_DIR = "~/Games/Heroic"
HEROIC_PREFIXES_DIR = "~/Games/Heroic/Prefixes"

# Where each of Heroic's runners records installed games, under its config folder
RUNNER_LEGENDARY = "legendary"
RUNNER_GOG = "gog"
RUNNER_NILE = "nile"
RUNNER_SIDELOAD = "sideload"
INSTALL_RECORDS = {
    RUNNER_LEGENDARY: ("legendaryConfig", "legendary", "installed.json"),
    RUNNER_GOG: ("gog_store", "installed.json"),
    RUNNER_NILE: ("nile_config", "nile", "installed.json"),
}

# Where Heroic caches the games owned in each runner's store, and the key they are under
OWNED_GAMES = {
    RUNNER_LEGENDARY: ("legendary_library.json", "library"),
    RUNNER_GOG: ("gog_library.json", "games"),
    RUNNER_NILE: ("nile_library.json", "library"),
}

###########################################################
# Files
###########################################################

# Heroic's config folder: the Flatpak's when it exists, else a native install's
def get_config_dir():
    flatpak_dir = paths.expand_path("~/.var/app/%s/config/heroic" % HEROIC_FLATPAK_ID)
    if paths.is_path_directory(flatpak_dir):
        return flatpak_dir
    return paths.join_paths(os.environ.get("XDG_CONFIG_HOME") or paths.expand_path("~/.config"), "heroic")

# One of Heroic's json files; None when it has not been written or cannot be read
def _read_config_file(*parts):
    config_file = paths.join_paths(get_config_dir(), *parts)
    if not paths.is_path_file(config_file):
        return None
    return serialization.read_json_file(config_file)

# What a runner recorded about an installed game; empty when it doesn't list it
def _find_install_record(runner, appname):
    records = _read_config_file(*INSTALL_RECORDS[runner])
    if not records:
        return {}
    if runner == RUNNER_LEGENDARY:
        return records.get(appname, {})
    id_key = "id"
    if runner == RUNNER_GOG:
        records, id_key = records.get("installed", []), "appName"
    return next((record for record in records if record.get(id_key) == appname), {})

# Folder a runner's records say the game is installed in; empty when they don't list it
def get_installed_game_dir(runner, appname):
    return _find_install_record(runner, appname).get("path" if runner == RUNNER_NILE else "install_path") or ""

# The version, build and DLC a runner recorded for an installed game, as text that changes with them
def get_installed_game_version(runner, appname):
    record = _find_install_record(runner, appname)
    return " ".join(str(record[key]) for key in ("version", "buildId", "installedDLCs") if record.get(key))

# App names of the games owned in a runner's store, without DLC, as Heroic last listed them; empty
# when it is not signed in there
def list_owned_games(runner):
    cache_file, games_key = OWNED_GAMES[runner]
    library = _read_config_file("store_cache", cache_file) or {}
    return [game["app_name"] for game in library.get(games_key, []) if not game.get("install", {}).get("is_dlc")]

# File with the settings of one game
def get_game_settings_file(appname):
    return paths.join_paths(get_config_dir(), "GamesConfig", "%s.json" % appname)

# Heroic's default settings; empty when it has saved none
def _get_default_settings():
    return (_read_config_file("config.json") or {}).get("defaultSettings") or {}

# Folder Heroic installs games in
def get_games_dir():
    return paths.expand_path(_get_default_settings().get("defaultInstallPath") or HEROIC_GAMES_DIR)

# Folder Heroic makes each game's Wine prefix in
def get_prefixes_dir():
    return paths.expand_path(_get_default_settings().get("defaultWinePrefix") or HEROIC_PREFIXES_DIR)

# A Heroic setting for the game: its own value, then the default one; None when neither is set
def _get_game_setting(appname, key):
    game_settings = (_read_config_file("GamesConfig", "%s.json" % appname) or {}).get(appname) or {}
    default_settings = _get_default_settings()
    return next((source[key] for source in (game_settings, default_settings) if source.get(key) not in (None, "")), None)

# Wine prefix Heroic runs the game in: the one set, else the shared one
def get_wine_prefix_dir(appname):
    return paths.expand_path(_get_game_setting(appname, "winePrefix") or HEROIC_SHARED_PREFIX_DIR)

# The proton program Heroic runs the game with; empty when it is set to plain Wine or to nothing
def get_proton_program(appname):
    wine_version = _get_game_setting(appname, "wineVersion") or {}
    return wine_version.get("bin") or "" if wine_version.get("type") == "proton" else ""

# Whether Heroic syncs the game's saves with the store's cloud around a launch
def is_cloud_sync_on(appname):
    return bool(_get_game_setting(appname, "autoSyncSaves"))

# Profile and Public folders of the game's prefix, by token, as Proton or as Wine lays them out
def _get_prefix_folders(appname, is_proton):
    prefix_dir = get_wine_prefix_dir(appname)
    users_dir = paths.join_paths(prefix_dir, "pfx" if is_proton else "", "drive_c", "users")
    return {
        config.TOKEN_USER_PROFILE_DIR: paths.join_paths(users_dir, "steamuser" if is_proton else getpass.getuser()),
        config.TOKEN_USER_PUBLIC_DIR: paths.join_paths(users_dir, "Public"),
    }

# Profile and Public folders the game uses, by token, under the kind of Wine Heroic runs it with
def get_active_prefix_folders(appname):
    return _get_prefix_folders(appname, (_get_game_setting(appname, "wineVersion") or {}).get("type") == "proton")

# Add the profile and Public folders of the game's prefix to a token map, the ones in use first
def add_prefix_folders(translation_map, appname):
    for folders in (get_active_prefix_folders(appname), _get_prefix_folders(appname, False), _get_prefix_folders(appname, True)):
        for token, folder in folders.items():
            if folder not in translation_map[token]:
                translation_map[token].append(folder)

###########################################################
# Commands
###########################################################

# Command opening Heroic's window
def get_window_command():
    return [systemtools.get_flatpak_tool(), "run", HEROIC_FLATPAK_ID, "--no-sandbox"]

# Command opening the game in Heroic's Flatpak: it runs an installed game and offers to install any
# other. Hidden, Heroic closes when the game does
def get_open_command(runner, appname, hidden = False):
    query = urllib.parse.urlencode({"appName": appname, "runner": runner})
    heroic_args = ["--no-gui"] if hidden else []
    return [systemtools.get_flatpak_tool(), "run", HEROIC_FLATPAK_ID] + heroic_args + [
        "--no-sandbox", "heroic://launch?%s" % query]

# Run the game through Heroic with its window hidden, returning when the game exits; an open Heroic
# takes the command over, which then returns at once
def run_game(runner, appname, flags = runoptions.CallFlags()):
    if is_open():
        logger.log_warning("Heroic is already open, so this returns before the game ends; close Heroic first")
    code = command.run_returncode_command(
        cmd = get_open_command(runner, appname, hidden = True),
        flags = flags)
    return code == 0

# Command listing the Flatpaks that are running
def get_running_command():
    return [systemtools.get_flatpak_tool(), "ps", "--columns=application"]

# Whether Heroic is open
def is_open():
    return HEROIC_FLATPAK_ID in (command.run_output_command(get_running_command()) or "")
