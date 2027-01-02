# Games Heroic installs from its own stores. Heroic looks after everything but backing up their
# saves, so the script it runs before and after each of them asks JoyBox to do that.

# Imports
import dataclasses

# Local imports
from joybox import config
from joybox import environment
from joybox import fileops
from joybox import logger
from joybox import paths
from joybox import runoptions
from joybox import serialization
from joybox.heroic import app
from joybox.heroic import client
from joybox.heroic import library

# Heroic's settings for the scripts it runs around a game
SCRIPT_SETTINGS = ("beforeLaunchScriptPath", "afterLaunchScriptPath")

# Where a game's JSON file has the id Heroic's stores know it by: the store's key and the one in it.
# Listed here because the stores themselves build on this package
STORE_ID_KEYS = {
    config.Subcategory.COMPUTER_EPIC_GAMES: (config.JSON_KEY_EPIC, config.JSON_KEY_STORE_APPNAME),
    config.Subcategory.COMPUTER_GOG: (config.JSON_KEY_GOG, config.JSON_KEY_STORE_APPID),
    config.Subcategory.COMPUTER_AMAZON_GAMES: (config.JSON_KEY_AMAZON, config.JSON_KEY_STORE_APPID),
}

# A game Heroic installed from a store: the id its script sends, its JSON file, its folder and the
# version in it
@dataclasses.dataclass(frozen = True)
class StoreGame:
    game_id: str
    json_file: str
    install_dir: str
    version: str

    # Where Heroic has the game's files
    def get_install_dir(self):
        return self.install_dir

    # What tells an updated install from the one before it
    def get_version(self):
        return self.version

    # The folder the game's own save paths are in
    def get_save_root(self):
        return self.install_dir

###########################################################
# Games
###########################################################

# The game with an identifier on a store's platform; None when it is not one of Heroic's stores or
# is not installed there
def find_installed_store_game(subcategory, identifier, json_file = ""):
    runner = library.STORE_RUNNERS.get(subcategory)
    install_dir = app.get_installed_game_dir(runner, identifier) if runner and identifier else ""
    if not paths.is_path_directory(install_dir):
        return None
    return StoreGame(
        game_id = "%s_%s" % (identifier, runner),
        json_file = json_file,
        install_dir = install_dir,
        version = app.get_installed_game_version(runner, identifier))

# The JSON file of the game with an identifier on a store's platform; None when no game has it
def _find_json_file(subcategory, identifier):
    store_key, id_key = STORE_ID_KEYS[subcategory]
    json_dir = environment.get_json_metadata_dir(config.Supercategory.ROMS, config.Category.COMPUTER, subcategory)
    for json_file in paths.build_file_list_by_extensions(json_dir, extensions = [".json"]):
        json_data = serialization.read_json_file(json_file)
        store_data = json_data.get(store_key) if isinstance(json_data, dict) else None
        if store_data and store_data.get(id_key) == identifier:
            return json_file
    return None

# The installed store game whose id the script sent; None when it is not in the collection
def find_requested_store_game(game_id):
    identifier, _, runner = game_id.rpartition("_")
    for subcategory, store_runner in library.STORE_RUNNERS.items():
        json_file = _find_json_file(subcategory, identifier) if identifier and store_runner == runner else None
        if json_file:
            return find_installed_store_game(subcategory, identifier, json_file)
    return None

###########################################################
# Scripts
###########################################################

# The client Heroic runs around the games of its stores
def get_store_client_file():
    return paths.join_paths(library.get_library_dir(), client.STORES_CLIENT_NAME, client.STORES_CLIENT_NAME + ".py")

# Settings with the client as the scripts that are not set; ones the user chose stay, with a warning
def _add_scripts(settings, owner):
    client_file = get_store_client_file()
    chosen_scripts = {settings[key] for key in SCRIPT_SETTINGS if settings.get(key)} - {client_file}
    if chosen_scripts:
        logger.log_warning("Heroic runs %s for %s, so its saves may not be backed up" % (", ".join(sorted(chosen_scripts)), owner))
    return {**settings, **{key: client_file for key in SCRIPT_SETTINGS if settings.get(key) == ""}}

# Have a settings file of Heroic's run the client, when it has settings by that name; False on failure
def _write_scripts(settings_file, name, owner, flags):
    contents = library.read_existing_json(settings_file)
    settings = contents.get(name)
    if not settings:
        return True
    new_contents = {**contents, name: _add_scripts(settings, owner)}
    return new_contents == contents or serialization.write_json_file(settings_file, new_contents, flags = flags)

# Have Heroic run the client around its stores' games: by default, which covers games installed
# later, and for games that have settings of their own; False on failure
def write_store_scripts(flags = runoptions.CallFlags()):
    client_file = get_store_client_file()
    if not fileops.make_directory(paths.get_filename_directory(client_file), flags = flags):
        return False
    if not fileops.copy_file_or_directory(client.__file__, client_file, flags = flags):
        return False
    if not fileops.mark_as_executable(client_file, flags = flags):
        return False
    config_file = paths.join_paths(app.get_config_dir(), "config.json")
    owned_games = [app_name for runner in library.STORE_RUNNERS.values() for app_name in app.list_owned_games(runner)]
    return _write_scripts(config_file, "defaultSettings", "games by default", flags) and all(
        _write_scripts(app.get_game_settings_file(app_name), app_name, app_name, flags) for app_name in owned_games)
