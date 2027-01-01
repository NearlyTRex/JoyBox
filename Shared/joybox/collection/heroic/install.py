# Installing computer games in Heroic and uninstalling them, as its own stores do for theirs.

# Local imports
from joybox import config
from joybox import fileops
from joybox import gui
from joybox import locker
from joybox import logger
from joybox import paths
from joybox import prefixlayout
from joybox import progress
from joybox import runoptions
from joybox import storepaths
from joybox import symlinks
from joybox.heroic import app
from joybox.heroic import library
from joybox.heroic import proton
from .changes import has_install_record
from .changes import record_install
from .changes import remove_install_record
from .setup import install_downloaded_game
from .setup import list_program_folders
from .setup import remove_setup_files
from ..saves import export_heroic_game_save
from ..sources import require_source_files

###########################################################
# Installed games
###########################################################

# Whether the game's files are in Heroic's games folder
def is_heroic_game_installed(managed_game):
    return managed_game.installed and paths.does_directory_contain_files(managed_game.get_install_dir())

# The file to run for one of the game's launch programs: on the C drive when it is there, as its
# installer recorded it, else in the game's folder; None when it is in neither
def find_program_file(managed_game, program):
    install_dir = managed_game.get_install_dir()
    token_map = prefixlayout.build_token_map(hdd_base_dir = install_dir)
    program_file = paths.join_paths(install_dir, program.get_cwd(token_map) or "", program.get_exe(token_map))
    relative_path = program_file[len(install_dir):].lstrip(config.OS_PATHSEP)
    for base_dir in (proton.get_drive_dir(managed_game.game_id), install_dir):
        found_file = storepaths.match_existing_case(base_dir, relative_path)
        if paths.is_path_file(found_file):
            return found_file
    return None

###########################################################
# Installing
###########################################################

# Back up the game's saves, then remove its files, its installer's links and its own prefix. A prefix
# the user chose for it may hold other games, so that stays; False on failure
def _remove_game_files(game_info, managed_game, flags):
    prefix_dir = app.get_wine_prefix_dir(managed_game.game_id)
    if not export_heroic_game_save(game_info, managed_game, flags = flags) or not remove_setup_files(managed_game, flags):
        return False
    if not remove_install_record(managed_game, flags = flags):
        return False
    install_dir = managed_game.get_install_dir()
    drive_dir = proton.get_drive_dir(managed_game.game_id)
    for folder in list_program_folders(drive_dir):
        link = paths.join_paths(drive_dir, folder)
        target = symlinks.resolve_symlink(link)
        if target and paths.is_parent_path(install_dir, target):
            fileops.remove_symlink(link, flags = flags)
    leftovers = [install_dir] + ([prefix_dir] if prefix_dir == managed_game.get_prefix_dir() else [])
    return all(fileops.remove_directory(folder, flags = flags) for folder in leftovers if paths.is_path_directory(folder))

# Download the game and put it in Heroic's games folder; False on failure
def _download_and_install(game_info, managed_game, locker_type, flags):
    progress.report_step("Preparing Windows")
    if not proton.create_prefix(managed_game.game_id, flags = flags):
        return False
    progress.report_step("Downloading")
    if not fileops.make_directory(managed_game.get_setup_dir(), flags = flags):
        return False
    if not locker.download_folder_decrypted(
        game_info.get_rom_dir(locker_type), managed_game.get_setup_dir(), locker_type = locker_type, flags = flags):
        return False
    if flags.pretend_run:
        return True
    return (
        install_downloaded_game(game_info, managed_game, flags)
        and paths.does_directory_contain_files(managed_game.get_install_dir()))

# Download and install the game behind a window, then remove its installer files; False on failure
def _install_behind_window(game_info, managed_game, locker_type, flags):
    installed = gui.display_task_window(
        texts = gui.TaskTexts(
            title = game_info.get_name(),
            subtitle = "Installing from %s" % game_info.get_platform(),
            failure = "The game could not be installed."),
        run_func = lambda: _download_and_install(game_info, managed_game, locker_type, flags),
        image_file = game_info.get_boxfront_asset())
    return remove_setup_files(managed_game, flags) and installed

# Install the game from the locker into Heroic's games folder and its own prefix, unless it is there;
# an installed game only gets its prefix back if that was removed, and its files recorded if they
# were not
def install_heroic_game(game_info, managed_game, locker_type = None, flags = runoptions.CallFlags()):
    if is_heroic_game_installed(managed_game):
        return proton.create_prefix(managed_game.game_id, flags = flags) and (
            has_install_record(managed_game) or record_install(managed_game, flags = flags))
    if locker_type == config.LockerType.ALL:
        logger.log_error("Installing reads from one locker; choose one instead of %s" % locker_type)
        return False
    require_source_files(game_info, game_info.get_rom_dir(locker_type), locker_type = locker_type)
    return (
        _remove_game_files(game_info, managed_game, flags)
        and _install_behind_window(game_info, managed_game, locker_type, flags)
        and record_install(managed_game, flags = flags)
        and library.set_game_installed(managed_game, True, flags = flags))

# Uninstall the game from Heroic's folders after backing up its saves, and have Heroic run its
# client again, which installs it; True when it was not installed
def uninstall_heroic_game(game_info, managed_game, flags = runoptions.CallFlags()):
    if not managed_game.installed:
        return True
    return (
        _remove_game_files(game_info, managed_game, flags)
        and library.set_game_program(managed_game, flags = flags)
        and library.set_game_installed(managed_game, False, flags = flags))
