# The computer games from outside Heroic's stores, in Heroic's library: which ones go there, and
# getting them ready and backing up their saves when Heroic asks.

# Imports
import shlex

# Local imports
from joybox import computer
from joybox import config
from joybox import environment
from joybox import gameinfo
from joybox import gamenaming
from joybox import gui
from joybox import logger
from joybox import metadata
from joybox import paths
from joybox import prompts
from joybox import runoptions
from joybox import serialization
from joybox import stores
from joybox.heroic import app
from joybox.heroic import library
from joybox.heroic import storegames
from .emulators import choose_emulated_program
from .emulators import find_game_emulator
from .emulators import get_emulator_args
from .emulators import get_program_emulator
from .install import find_program_file
from .install import install_heroic_game
from ..installing import is_game_installed
from ..installing import uninstall_game
from ..saves import export_game_save
from ..saves import import_game_save
from ..saves import restore_heroic_game_save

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

# The launch and setup programs a game's JSON lists
def _list_json_programs(json_data, store_key):
    store_data = json_data.get(store_key) or {}
    setup_data = store_data.get(config.JSON_KEY_STORE_SETUP) or {}
    launch_programs = [computer.Program(program) for program in store_data.get(config.JSON_KEY_STORE_LAUNCH) or []]
    setup_programs = [computer.Program(program) for program in setup_data.get(config.JSON_KEY_STORE_SETUP_INSTALL) or []]
    return launch_programs, setup_programs

# Heroic's settings for what a game's launch programs need: the DLL overrides of them all, and the
# arguments of its emulator, or of the program when there is only one
def build_heroic_settings(launch_programs, emulator = None):
    settings = {}
    overrides = []
    for program in launch_programs:
        value = program.get_overrides()
        overrides += [value] if isinstance(value, str) else value
    if overrides:
        settings["enviromentOptions"] = [{"key": "WINEDLLOVERRIDES", "value": ";".join(dict.fromkeys(overrides))}]
    if emulator:
        settings["launcherArgs"] = shlex.join(get_emulator_args(emulator))
    elif len(launch_programs) == 1 and launch_programs[0].get_args():
        settings["launcherArgs"] = shlex.join(launch_programs[0].get_args())
    return settings

# A platform's playable games that have files to install
def list_heroic_games(subcategory):
    platform_metadata = metadata.Metadata()
    platform_metadata.import_from_metadata_file(environment.get_game_metadata_file(config.Category.COMPUTER, subcategory))
    store_obj = stores.get_store_by_platform(gamenaming.derive_game_platform_from_categories(subcategory))
    store_key = store_obj.get_key() if store_obj else None
    games = []
    for entry in platform_metadata.get_all_sorted_entries():
        game_name = entry.get_game()
        json_file = environment.get_game_json_metadata_file(
            config.Supercategory.ROMS, config.Category.COMPUTER, subcategory, game_name)
        json_data = serialization.read_json_file(json_file)
        if entry.get_playable() != "Yes" or not json_data.get(config.JSON_KEY_FILES):
            continue
        launch_programs, setup_programs = _list_json_programs(json_data, store_key)
        games.append(library.LibraryGame(
            game_id = library.create_game_id(subcategory, game_name),
            title = gamenaming.derive_regular_name_from_game_name(game_name),
            subcategory = subcategory,
            json_file = json_file,
            cover_file = environment.get_locker_gaming_asset_file(
                config.Category.COMPUTER, subcategory, game_name, config.AssetType.BOXFRONT),
            settings = build_heroic_settings(launch_programs, find_game_emulator(launch_programs + setup_programs))))
    return games

###########################################################
# Setup
###########################################################

# The installed games that were uninstalled in Heroic
def find_heroic_uninstalled_games():
    dropped_games = [
        gameinfo.GameInfo(json_file = managed_game.json_file)
        for managed_game in library.find_dropped_games() if paths.is_path_file(managed_game.json_file)]
    return [game_info for game_info in dropped_games if is_game_installed(game_info)]

# Put JoyBox's games in Heroic's library with their covers, sort them and its stores' games into a
# category for each platform, have the saves of its stores' games backed up, and remove the installs
# of those uninstalled there; False on failure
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
    uninstalled_games = find_heroic_uninstalled_games()
    details = ["Add or update %d %s games" % (len(platform_games), subcategory.val())
        for subcategory, platform_games in games_by_platform.items() if platform_games]
    details += ["Put %d games in the %s category" % (len(members), subcategory.val())
        for subcategory, members in library.list_store_members().items()]
    details.append("Back up the saves of games from Heroic's own stores when they are played")
    details = ["Remove the install of %s" % game_info.get_name() for game_info in uninstalled_games] + details
    if not prompts.confirm_preview(no_preview, "Set up Heroic's library", details):
        return False

    # Remove the uninstalled games, then write the library
    for game_info in uninstalled_games:
        if not uninstall_game(game_info, flags = flags):
            logger.log_error("Unable to remove the install of %s" % game_info.get_name())
            return False
    return library.write_library(games, flags = flags) and storegames.write_store_scripts(flags = flags)

###########################################################
# Launching
###########################################################

# Get a game ready for Heroic to run: install it when needed, restore its save, and have its entry run
# the program its JSON names or the user picks. Until then the entry runs the client, so a game that
# is not ready is not started without its save; False on failure
def prepare_heroic_game(game_info, managed_game, locker_type = None, flags = runoptions.CallFlags()):
    if not library.set_game_program(managed_game, flags = flags):
        return False
    if not install_heroic_game(game_info, managed_game, locker_type = locker_type, flags = flags):
        return False
    if not restore_heroic_game_save(game_info, managed_game, flags = flags):
        return False
    if flags.pretend_run:
        return True
    program = game_info.select_store_launch_program(managed_game.get_install_dir())
    if not program:
        return False
    if get_program_emulator(program):
        program_file = choose_emulated_program(managed_game, program, flags = flags)
    else:
        program_file = find_program_file(managed_game, program)
    if not program_file:
        gui.display_error_popup(
            title_text = "Program not found",
            message_text = "%s has no program %s" % (game_info.get_name(), program.get_exe() or "to run"))
    return library.set_game_program(managed_game, program_file, flags = flags)

# Do what the client in Heroic's sandbox asks for: get a game ready for Heroic to run, which for one
# from its own stores is only restoring its save, or back up its save; False when that fails or the
# game is not known
def launch_heroic_requested_game(request_stream, locker_type = None, flags = runoptions.CallFlags()):
    managed_game, stage = library.accept_request(request_stream, storegames.find_requested_store_game)
    if not managed_game:
        return False
    game_info = gameinfo.GameInfo(json_file = managed_game.json_file, flags = flags.having(pretend_run = False))
    if stage == "before" and isinstance(managed_game, storegames.StoreGame):
        return import_game_save(game_info, flags = flags)
    if stage == "before":
        return prepare_heroic_game(game_info, managed_game, locker_type = locker_type, flags = flags)
    if stage == "after":
        return export_game_save(game_info, locker_type = locker_type, flags = flags)
    logger.log_error("%s could not be made ready to play" % game_info.get_name())
    return False
