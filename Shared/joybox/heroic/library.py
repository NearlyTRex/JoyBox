# Games in Heroic's library from outside its stores. Heroic can only start such a game, so starting
# it runs a client that asks JoyBox, outside Heroic's sandbox, to install and launch it.

# Imports
import dataclasses
import hashlib
import signal
import threading

# Local imports
from joybox import config
from joybox import environment
from joybox import fileops
from joybox import gamenaming
from joybox import logger
from joybox import paths
from joybox import runoptions
from joybox import serialization
from joybox.heroic import app
from joybox.heroic import client

# The games' folders, inside the one folder of games Heroic's sandbox can reach
LIBRARY_DIR = "~/Games/Heroic/JoyBox"

# What the ids of JoyBox's games start with, which tells them from games added by hand
GAME_ID_PREFIX = "joybox-"

# Heroic's name for games from outside its stores
RUNNER_SIDELOAD = "sideload"

# Longest request to read: a game's id
MAX_REQUEST_SIZE = 256

# A game as Heroic's library lists it
@dataclasses.dataclass(frozen = True)
class LibraryGame:
    game_id: str
    title: str
    subcategory: config.Subcategory
    json_file: str
    cover_file: str

    # The game's folder in Heroic's library
    def get_dir(self):
        return paths.join_paths(get_library_dir(), self.game_id)

    # The client Heroic runs to start the game
    def get_client_file(self):
        return paths.join_paths(self.get_dir(), self.game_id + ".py")

    # The game's copy of its cover, as its own folder in the locker is outside Heroic's sandbox
    def get_cover_copy_file(self):
        return paths.join_paths(self.get_dir(), "cover" + paths.get_filename_extension(self.cover_file))

###########################################################
# Games
###########################################################

# The folder holding the games' folders
def get_library_dir():
    return paths.expand_path(LIBRARY_DIR)

# The file naming the JSON file of each game last put in Heroic, by id. It is out of the sandbox's
# reach, so nothing in there can have JoyBox launch some other file
def get_manifest_file():
    return paths.join_paths(environment.get_cache_root_dir(), "Heroic", "games.json")

# A game's id: readable, and unique through a hash of its platform and name
def create_game_id(subcategory, game_name):
    slug = gamenaming.derive_slug_name_from_game_name(game_name)[:60]
    digest = hashlib.sha256(("%s/%s" % (subcategory, game_name)).encode()).hexdigest()[:10]
    return "%s%s-%s" % (GAME_ID_PREFIX, slug, digest)

###########################################################
# Heroic's files
###########################################################

# Heroic's list of games from outside its stores
def get_sideload_file():
    return paths.join_paths(app.get_config_dir(), "sideload_apps", "library.json")

# Heroic's own state, which its categories are in
def get_store_file():
    return paths.join_paths(app.get_config_dir(), "store", "config.json")

# A json file's contents, empty when there is none; quits when it cannot be read, as it would
# otherwise be replaced by one without what it held
def read_existing_json(json_file):
    if not paths.is_path_file(json_file):
        return {}
    return serialization.read_json_file(json_file, flags = runoptions.CallFlags(exit_on_failure = True))

# A game's entry in Heroic's library. It always counts as installed, as Heroic can only start it
def build_library_entry(game):
    cover_url = "file://%s" % game.get_cover_copy_file() if paths.is_path_file(game.cover_file) else ""
    return {
        "runner": RUNNER_SIDELOAD,
        "app_name": game.game_id,
        "title": game.title,
        "install": {
            "executable": game.get_client_file(),
            "platform": "linux",
            "is_dlc": False
        },
        "folder_name": game.get_dir(),
        "art_cover": cover_url,
        "art_square": cover_url,
        "is_installed": True,
        "canRunOffline": True
    }

# Heroic's categories with JoyBox's games in the one named after their platform, keeping other games
def merge_categories(categories, games):
    merged = {}
    for name, members in categories.items():
        kept = [member for member in members if not member.startswith(GAME_ID_PREFIX)]
        if kept or not members:
            merged[name] = kept
    for game in games:
        merged.setdefault(game.subcategory.val(), []).append("%s_%s" % (game.game_id, RUNNER_SIDELOAD))
    return merged

# Write a game's client and cover into its folder; False on failure
def write_game_dir(game, flags = runoptions.CallFlags()):
    if not fileops.make_directory(game.get_dir(), flags = flags):
        return False
    transfers = [(client.__file__, game.get_client_file())]
    if paths.is_path_file(game.cover_file):
        transfers.append((game.cover_file, game.get_cover_copy_file()))
    for src, dest in transfers:
        if not fileops.copy_file_or_directory(
            src = src,
            dest = dest,
            transfer_options = fileops.TransferOptions(skip_identical = True),
            flags = flags):
            return False
    return fileops.mark_as_executable(game.get_client_file(), flags = flags)

# Write the games' folders, then Heroic's library and categories and the manifest; False on failure
def write_library(games, flags = runoptions.CallFlags()):
    for game in games:
        if not write_game_dir(game, flags = flags):
            logger.log_error("Unable to write %s" % game.get_dir())
            return False

    # Remove the folders of games no longer listed
    game_ids = {game.game_id for game in games}
    for name in paths.get_directory_contents(get_library_dir()):
        if name.startswith(GAME_ID_PREFIX) and name not in game_ids:
            fileops.remove_directory(paths.join_paths(get_library_dir(), name), flags = flags)

    # Write the library, keeping the games added by hand
    library = read_existing_json(get_sideload_file())
    library["games"] = [
        entry for entry in library.get("games", []) if not entry["app_name"].startswith(GAME_ID_PREFIX)
    ] + [build_library_entry(game) for game in games]
    state = read_existing_json(get_store_file())
    state_games = state.setdefault("games", {})
    state_games["customCategories"] = merge_categories(state_games.get("customCategories", {}), games)
    manifest = {game.game_id: game.json_file for game in games}
    return all(
        serialization.write_json_file(json_file, contents, flags = flags)
        for json_file, contents in (
            (get_sideload_file(), library), (get_store_file(), state), (get_manifest_file(), manifest)))

# JSON files of the games Heroic was given but no longer lists, as uninstalling one only drops it.
# Empty when it lists none of them, which is a reset Heroic
def find_dropped_games():
    entries = read_existing_json(get_sideload_file()).get("games", [])
    listed_ids = {entry["app_name"] for entry in entries if entry["app_name"].startswith(GAME_ID_PREFIX)}
    if not listed_ids:
        return []
    return [
        json_file for game_id, json_file in read_existing_json(get_manifest_file()).items()
        if game_id not in listed_ids]

###########################################################
# Launch requests
###########################################################

# End this process once the client closes its side, as when the game is stopped in Heroic. systemd
# then ends the game and whatever it left running
def exit_when_closed(request_stream):
    while request_stream.read(MAX_REQUEST_SIZE):
        pass
    signal.raise_signal(signal.SIGTERM)

# JSON file of the game whose id the client sent, from then on ending this process once the client
# is gone; None when Heroic was not given a game by that id
def accept_request(request_stream):
    game_id = request_stream.readline(MAX_REQUEST_SIZE).decode(errors = "replace").strip()
    json_file = read_existing_json(get_manifest_file()).get(game_id)
    if not json_file:
        logger.log_error("No game %s; run setup_heroic_library" % game_id)
        return None
    threading.Thread(target = exit_when_closed, args = (request_stream,), daemon = True).start()
    return json_file
