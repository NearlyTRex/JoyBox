# The computer games JoyBox installs itself, in Heroic's library: which ones go there, and
# installing and launching them when Heroic asks.

# Local imports
from joybox import config
from joybox import environment
from joybox import gameinfo
from joybox import gamenaming
from joybox import logger
from joybox import metadata
from joybox import paths
from joybox import prompts
from joybox import runoptions
from joybox import serialization
from joybox.heroic import app
from joybox.heroic import library
from .installing import is_local_game_installed
from .installing import uninstall_local_game
from .launching import launch_game_from_json

# Computer platforms whose games their own store installs: Heroic's own ones, and Steam. Listed here
# because asking the stores would load each one's account
STORE_INSTALLED_SUBCATEGORIES = (
    config.Subcategory.COMPUTER_AMAZON_GAMES,
    config.Subcategory.COMPUTER_EPIC_GAMES,
    config.Subcategory.COMPUTER_GOG,
    config.Subcategory.COMPUTER_STEAM,
)

###########################################################
# Games
###########################################################

# The computer platforms JoyBox installs itself, rather than through their store
def get_heroic_subcategories():
    return [
        subcategory for subcategory in config.subcategory_map[config.Category.COMPUTER]
        if subcategory not in STORE_INSTALLED_SUBCATEGORIES]

# A platform's playable games that have files to install
def list_heroic_games(subcategory):
    platform_metadata = metadata.Metadata()
    platform_metadata.import_from_metadata_file(environment.get_game_metadata_file(config.Category.COMPUTER, subcategory))
    games = []
    for entry in platform_metadata.get_all_sorted_entries():
        game_name = entry.get_game()
        json_file = environment.get_game_json_metadata_file(
            config.Supercategory.ROMS, config.Category.COMPUTER, subcategory, game_name)
        if entry.get_playable() != "Yes" or not serialization.read_json_file(json_file).get(config.JSON_KEY_FILES):
            continue
        games.append(library.LibraryGame(
            game_id = library.create_game_id(subcategory, game_name),
            title = gamenaming.derive_regular_name_from_game_name(game_name),
            subcategory = subcategory,
            json_file = json_file,
            cover_file = environment.get_locker_gaming_asset_file(
                config.Category.COMPUTER, subcategory, game_name, config.AssetType.BOXFRONT)))
    return games

###########################################################
# Setup
###########################################################

# JSON files of the installed games that were uninstalled in Heroic
def find_heroic_uninstalled_games():
    return [
        json_file for json_file in library.find_dropped_games()
        if paths.is_path_file(json_file) and is_local_game_installed(gameinfo.GameInfo(json_file = json_file))]

# Put JoyBox's games in Heroic's library with their covers, sorted into a category for each
# platform, and remove the installs of those uninstalled there; False on failure
def setup_heroic_library(no_preview = False, flags = runoptions.CallFlags()):

    # Check Heroic
    if not paths.is_path_directory(app.get_config_dir()):
        logger.log_error("Heroic has not been set up; open it once first")
        return False
    if app.is_open():
        logger.log_error("Close Heroic first, as it would overwrite the changes")
        return False

    # Find the games
    games_by_platform = {subcategory: list_heroic_games(subcategory) for subcategory in get_heroic_subcategories()}
    games = [game for platform_games in games_by_platform.values() for game in platform_games]
    if not games:
        logger.log_error("No computer games with files were found")
        return False

    # Confirm
    uninstalled_files = find_heroic_uninstalled_games()
    details = ["Add or update %d %s games" % (len(platform_games), subcategory.val())
        for subcategory, platform_games in games_by_platform.items() if platform_games]
    details = ["Remove the install of %s" % paths.get_filename_basename(json_file) for json_file in uninstalled_files] + details
    if not prompts.confirm_preview(no_preview, "Set up Heroic's library", details):
        return False

    # Remove the uninstalled games, then write the library
    for json_file in uninstalled_files:
        if not uninstall_local_game(gameinfo.GameInfo(json_file = json_file), flags = flags):
            logger.log_error("Unable to remove the install of %s" % paths.get_filename_basename(json_file))
            return False
    return library.write_library(games, flags = flags)

###########################################################
# Launching
###########################################################

# Launch the game the client in Heroic's sandbox asks for, installing it first when needed; False
# when Heroic was not given that game
def launch_heroic_requested_game(request_stream, locker_type = None, flags = runoptions.CallFlags()):
    json_file = library.accept_request(request_stream)
    if not json_file:
        return False
    launch_game_from_json(json_file, locker_type = locker_type, flags = flags)
    return True
