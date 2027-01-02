# Games in Heroic's library from outside its stores. Heroic can only start such a game, so before
# and after it does, it runs a client that asks JoyBox, outside its sandbox, to install the game and
# look after its saves. In between Heroic runs the game itself, in the game's own prefix.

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

# The stores Heroic has of its own, by the platform their category is named after
STORE_RUNNERS = {
    config.Subcategory.COMPUTER_EPIC_GAMES: app.RUNNER_LEGENDARY,
    config.Subcategory.COMPUTER_GOG: app.RUNNER_GOG,
    config.Subcategory.COMPUTER_AMAZON_GAMES: app.RUNNER_NILE,
}

# What a store's games end with in Heroic's categories
STORE_MEMBER_ENDINGS = tuple("_%s" % runner for runner in STORE_RUNNERS.values())

# Longest request to read: a game's id and a stage
MAX_REQUEST_SIZE = 256

# A game JoyBox gave Heroic: its JSON file, the name of its folder and prefix in Heroic's, whether it
# is installed there, and its platform's folder in the library, none for one written before those
@dataclasses.dataclass(frozen = True)
class ManagedGame:
    game_id: str
    json_file: str
    folder: str
    installed: bool = False
    platform_folder: str = ""

    # The game's folder in Heroic's library
    def get_dir(self):
        return paths.join_paths(get_library_dir(), self.platform_folder, self.game_id)

    # Where Heroic has the game's files
    def get_install_dir(self):
        return paths.join_paths(app.get_games_dir(), self.folder)

    # Where the game's own prefix is, unless the user chose another in Heroic
    def get_prefix_dir(self):
        return paths.join_paths(app.get_prefixes_dir(), self.folder)

    # Where the game's installer files are while it is being installed
    def get_setup_dir(self):
        return paths.join_paths(self.get_dir(), "setup")

    # The client Heroic runs for the game
    def get_client_file(self):
        return paths.join_paths(self.get_dir(), self.game_id + ".py")

    # What tells an updated install from the one before it: nothing, as JoyBox only installs these whole
    def get_version(self):
        return ""

    # The folder the game's own save paths are in, which an install doesn't tell
    def get_save_root(self):
        return None

# A game as Heroic's library lists it, with the settings it needs there
@dataclasses.dataclass(frozen = True)
class LibraryGame:
    game_id: str
    title: str
    subcategory: config.Subcategory
    json_file: str
    cover_file: str
    settings: dict = dataclasses.field(default_factory = dict)

    # The game's folder in Heroic's library
    def get_dir(self):
        return paths.join_paths(get_library_dir(), get_platform_folder(self.subcategory), self.game_id)

    # The client Heroic runs for the game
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

# The name of the folder holding a platform's games, without spaces as the ids in it are
def get_platform_folder(subcategory):
    return gamenaming.derive_slug_name_from_game_name(subcategory.val())

# The file naming the JSON file of each game last put in Heroic, by id. It is out of the sandbox's
# reach, so nothing in there can have JoyBox launch some other file
def get_manifest_file():
    return paths.join_paths(environment.get_cache_root_dir(), "Heroic", "games.json")

# The games last put in Heroic, by id
def read_manifest():
    return {
        game_id: ManagedGame(game_id, entry["json_file"], entry["folder"], entry["installed"], entry.get("platform_folder", ""))
        for game_id, entry in read_existing_json(get_manifest_file()).items() if isinstance(entry, dict)}

# Write the games put in Heroic; False on failure
def write_manifest(managed_games, flags = runoptions.CallFlags()):
    entries = {}
    for managed_game in managed_games:
        entry = dataclasses.asdict(managed_game)
        entries[entry.pop("game_id")] = entry
    return serialization.write_json_file(get_manifest_file(), entries, flags = flags)

# The game as put in Heroic; None for a game that was not
def find_managed_game(game_info):
    if game_info.get_category() != config.Category.COMPUTER:
        return None
    return read_manifest().get(create_game_id(game_info.get_subcategory(), game_info.get_name()))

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

# A folder name for the game that nothing in Heroic's folders and no other game has: its title, with
# its platform and then its id when that is taken
def _choose_folder(game, taken):
    title = paths.replace_invalid_path_characters(game.title).strip(" .")
    for name in (title, "%s (%s)" % (title, game.subcategory.val())):
        if name.lower() not in taken:
            return name
    return game.game_id

# The games as JoyBox keeps track of them, each staying in the folder it was given before
def assign_folders(games):
    previous = read_manifest()
    taken = {managed_game.folder.lower() for managed_game in previous.values()}
    for folder in (app.get_games_dir(), app.get_prefixes_dir()):
        taken.update(name.lower() for name in paths.get_directory_contents(folder))
    managed_games = []
    for game in games:
        known = previous.get(game.game_id)
        managed_games.append(ManagedGame(
            game_id = game.game_id,
            json_file = game.json_file,
            folder = known.folder if known else _choose_folder(game, taken),
            installed = bool(known and known.installed),
            platform_folder = get_platform_folder(game.subcategory)))
        taken.add(managed_games[-1].folder.lower())
    return managed_games

# What starting an entry runs: the game's own program in Windows, or its client
def build_entry_install(client_file, program_file = None):
    return {
        "executable": program_file or client_file,
        "platform": "windows" if program_file else "linux",
        "is_dlc": False
    }

# A game's entry in Heroic's library. It always counts as installed, as Heroic can only start it
def build_library_entry(game, program_file = None):
    cover_url = "file://%s" % game.get_cover_copy_file() if paths.is_path_file(game.cover_file) else ""
    return {
        "runner": app.RUNNER_SIDELOAD,
        "app_name": game.game_id,
        "title": game.title,
        "install": build_entry_install(game.get_client_file(), program_file),
        "folder_name": game.get_dir(),
        "art_cover": cover_url,
        "art_square": cover_url,
        "is_installed": True,
        "canRunOffline": True
    }

# The program each installed game's entry runs, by id, as JoyBox last set it
def _list_entry_programs(entries, managed_games):
    installed_ids = {managed_game.game_id for managed_game in managed_games if managed_game.installed}
    return {
        entry["app_name"]: entry["install"]["executable"] for entry in entries
        if entry["app_name"] in installed_ids and entry["install"]["platform"] == "windows"}

# Have Heroic run a program of the game's from now on, or its client when given none. Heroic reads
# its library again after the client is done, so this works while it waits for that
def set_game_program(managed_game, program_file = None, flags = runoptions.CallFlags()):
    library = read_existing_json(get_sideload_file())
    for entry in library.get("games", []):
        if entry["app_name"] == managed_game.game_id:
            entry["install"] = build_entry_install(managed_game.get_client_file(), program_file)
    return serialization.write_json_file(get_sideload_file(), library, flags = flags)

# Record whether the game is installed; False on failure
def set_game_installed(managed_game, installed, flags = runoptions.CallFlags()):
    manifest = read_manifest()
    manifest[managed_game.game_id] = dataclasses.replace(managed_game, installed = installed)
    return write_manifest(manifest.values(), flags = flags)

# Write the game's settings in Heroic: the client as its scripts, its own prefix unless the user
# chose one, and what its JSON asks for. Other settings are kept; False on failure
def write_game_settings(game, managed_game, flags = runoptions.CallFlags()):
    settings_file = app.get_game_settings_file(game.game_id)
    contents = read_existing_json(settings_file)
    settings = dict(contents.get(game.game_id) or {})
    settings.setdefault("winePrefix", managed_game.get_prefix_dir())
    settings.update(
        beforeLaunchScriptPath = game.get_client_file(),
        afterLaunchScriptPath = game.get_client_file(),
        **game.settings)
    new_contents = {**contents, game.game_id: settings, "version": "v0", "explicit": True}
    return new_contents == contents or serialization.write_json_file(settings_file, new_contents, flags = flags)

# The games owned in Heroic's own stores, as its categories name them, by platform; only those with any
def list_store_members():
    members = {
        subcategory: ["%s_%s" % (app_name, runner) for app_name in app.list_owned_games(runner)]
        for subcategory, runner in STORE_RUNNERS.items()}
    return {subcategory: names for subcategory, names in members.items() if names}

# Heroic's categories with JoyBox's and the stores' games in the one named after their platform,
# which loses other stores' games and ones no longer owned; everything else is kept
def merge_categories(categories, games, store_members):
    merged = {}
    for name, members in categories.items():
        kept = [member for member in members if not member.startswith(GAME_ID_PREFIX)]
        if kept or not members:
            merged[name] = kept
    for game in games:
        merged.setdefault(game.subcategory.val(), []).append("%s_%s" % (game.game_id, app.RUNNER_SIDELOAD))
    for subcategory, members in store_members.items():
        listed = [
            member for member in merged.get(subcategory.val(), [])
            if member in members or not member.endswith(STORE_MEMBER_ENDINGS)]
        merged[subcategory.val()] = listed + sorted(set(members) - set(listed))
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

# Remove the folders of games no longer listed, and ones outside their platform's folder, then the
# platforms' folders left empty
def remove_unlisted_dirs(games, flags = runoptions.CallFlags()):
    library_dir = get_library_dir()
    listed_dirs = {game.get_dir() for game in games}
    for name in paths.get_directory_contents(library_dir):
        top_dir = paths.join_paths(library_dir, name)
        game_dirs = [top_dir] if name.startswith(GAME_ID_PREFIX) else [
            paths.join_paths(top_dir, game_id) for game_id in paths.get_directory_contents(top_dir)
            if game_id.startswith(GAME_ID_PREFIX)]
        unlisted_dirs = [game_dir for game_dir in game_dirs if game_dir not in listed_dirs]
        for game_dir in unlisted_dirs:
            fileops.remove_directory(game_dir, flags = flags)
        if unlisted_dirs and paths.is_path_directory(top_dir) and not paths.get_directory_contents(top_dir):
            fileops.remove_directory(top_dir, flags = flags)

# Write the games' folders and settings, then Heroic's library and categories and the manifest;
# False on failure
def write_library(games, flags = runoptions.CallFlags()):
    managed_games = assign_folders(games)
    for game, managed_game in zip(games, managed_games, strict = True):
        if not write_game_dir(game, flags = flags):
            logger.log_error("Unable to write %s" % game.get_dir())
            return False
        if not write_game_settings(game, managed_game, flags = flags):
            return False
    remove_unlisted_dirs(games, flags = flags)

    # Write the library, keeping the games added by hand
    library = read_existing_json(get_sideload_file())
    programs = _list_entry_programs(library.get("games", []), managed_games)
    library["games"] = [
        entry for entry in library.get("games", []) if not entry["app_name"].startswith(GAME_ID_PREFIX)
    ] + [build_library_entry(game, programs.get(game.game_id)) for game in games]
    state = read_existing_json(get_store_file())
    state_games = state.setdefault("games", {})
    state_games["customCategories"] = merge_categories(
        state_games.get("customCategories", {}), games, list_store_members())
    return all(
        serialization.write_json_file(json_file, contents, flags = flags)
        for json_file, contents in ((get_sideload_file(), library), (get_store_file(), state))
    ) and write_manifest(managed_games, flags = flags)

# The games Heroic was given but no longer lists, as uninstalling one only drops it. Empty when it
# lists none of them, which is a reset Heroic
def find_dropped_games():
    entries = read_existing_json(get_sideload_file()).get("games", [])
    listed_ids = {entry["app_name"] for entry in entries if entry["app_name"].startswith(GAME_ID_PREFIX)}
    if not listed_ids:
        return []
    return [managed_game for game_id, managed_game in read_manifest().items() if game_id not in listed_ids]

###########################################################
# Launch requests
###########################################################

# End this process once the client closes its side, as when the game is stopped in Heroic. systemd
# then ends the game and whatever it left running
def exit_when_closed(request_stream):
    while request_stream.read(MAX_REQUEST_SIZE):
        pass
    signal.raise_signal(signal.SIGTERM)

# The game whose id the client sent and the stage it is at, from then on ending this process once the
# client is gone; Nones when neither JoyBox's games nor find_other_game have one by that id
def accept_request(request_stream, find_other_game):
    game_id, _, stage = request_stream.readline(MAX_REQUEST_SIZE).decode(errors = "replace").strip().partition(" ")
    managed_game = read_manifest().get(game_id) or find_other_game(game_id)
    if not managed_game:
        logger.log_error("No game %s in the collection; run setup_heroic_library if it is new" % game_id)
        return None, None
    threading.Thread(target = exit_when_closed, args = (request_stream,), daemon = True).start()
    return managed_game, stage
