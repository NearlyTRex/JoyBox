# What a game in Heroic changed in its folder since it was installed. Many games save among their own
# files, so each install is recorded, and what differs from that is taken for saves and settings.

# Imports
import os

# Local imports
from joybox import config
from joybox import environment
from joybox import fileops
from joybox import logger
from joybox import paths
from joybox import runoptions
from joybox import serialization
from .emulators import DOSBOX_CONFIG_FILE
from .emulators import DOSBOX_GAME_CONFIG_FILE
from .emulators import DOSBOX_SETUP_CONFIG_FILE
from .emulators import EMULATOR_FOLDER
from .emulators import SCUMMVM_CONFIG_FILE
from .emulators import find_scummvm_save_dir
from ..savepaths import GAME_CHANGES_FOLDER
from ..savepaths import PROGRAM_FILE_EXTENSIONS
from ..savepaths import find_install_dir_under
from ..savepaths import find_install_save_matches

# What JoyBox puts beside a game's own files: its emulator, and the settings it starts that with
EMULATOR_FILES = (
    EMULATOR_FOLDER + config.OS_PATHSEP,
    DOSBOX_CONFIG_FILE,
    DOSBOX_GAME_CONFIG_FILE,
    DOSBOX_SETUP_CONFIG_FILE,
    SCUMMVM_CONFIG_FILE,
)

# Files that are never saves: programs, which a patch changes, and what a game leaves while running
IGNORED_EXTENSIONS = (*PROGRAM_FILE_EXTENSIONS, ".log", ".tmp", ".swp")

# The largest file taken for a save; above it are patches and caches, too big to back up each time
MAX_SAVE_SIZE = 64 * 1024 * 1024

###########################################################
# The record of an install
###########################################################

# The file recording a game's files as they were installed
def get_install_record_file(managed_game):
    return paths.join_paths(environment.get_cache_root_dir(), "Heroic", "installs", managed_game.game_id + ".json")

# Whether the game's files were recorded
def has_install_record(managed_game):
    return paths.is_path_file(get_install_record_file(managed_game))

# The game's files as installed, by path in its folder, and those whose save paths were already given
# to its JSON, which are known to be saves; both empty without a record
def _read_install_record(managed_game):
    if not has_install_record(managed_game):
        return {}, []
    record = serialization.read_json_file(get_install_record_file(managed_game))
    return record.get("files", {}), record.get("offered", [])

# Write a game's record; False on failure
def _write_install_record(managed_game, files, offered, flags):
    return serialization.write_json_file(
        get_install_record_file(managed_game),
        {"files": files, "offered": offered, "version": managed_game.get_version()},
        flags = flags)

# Whether the record is of the install that is there: reinstalling writes every file again
def _is_same_install(recorded_files, files):
    return any(files.get(path) == stamp for path, stamp in recorded_files.items())

# The size and time of each of the game's own files, by path in its folder
def _list_game_files(managed_game):
    install_dir = managed_game.get_install_dir()
    options = paths.ListingOptions(use_relative_paths = True, ignore_symlinks = True)
    return {
        path: paths.get_file_stamp(paths.join_paths(install_dir, path))
        for path in paths.build_file_list(install_dir, options = options) if not path.startswith(EMULATOR_FILES)}

# Record the game's files as installed; False on failure
def record_install(managed_game, flags = runoptions.CallFlags()):
    return _write_install_record(managed_game, _list_game_files(managed_game), [], flags)

# Record a game's files when it has no record, was reinstalled or was updated since. Files known to be
# saves are left out after an update, so they still count as changed; False on failure
def refresh_install_record(managed_game, flags = runoptions.CallFlags()):
    if not has_install_record(managed_game):
        return record_install(managed_game, flags = flags)
    files = _list_game_files(managed_game)
    recorded_files, offered_files = _read_install_record(managed_game)
    if _is_same_install(recorded_files, files):
        record = serialization.read_json_file(get_install_record_file(managed_game))
        if record.get("version", "") == managed_game.get_version():
            return True
        files = {path: stamp for path, stamp in files.items() if path not in offered_files}
    return _write_install_record(managed_game, files, offered_files, flags)

# Remove the record of a game's files; False on failure
def remove_install_record(managed_game, flags = runoptions.CallFlags()):
    return not has_install_record(managed_game) or fileops.remove_file(get_install_record_file(managed_game), flags = flags)

###########################################################
# Changes
###########################################################

# The full paths of files still as they were installed, which a save may replace
def find_unchanged_files(managed_game):
    recorded_files, _ = _read_install_record(managed_game)
    return {
        paths.join_paths(managed_game.get_install_dir(), path)
        for path, stamp in _list_game_files(managed_game).items() if recorded_files.get(path) == stamp}

# Files added or changed since the install that may be saves, by path in the game's folder; none
# without a record of this install. ScummVM's are left out, as its saves have a folder of their own
def find_changed_files(game_info, managed_game):
    recorded_files, _ = _read_install_record(managed_game)
    files = _list_game_files(managed_game)
    if not _is_same_install(recorded_files, files) or find_scummvm_save_dir(game_info, managed_game):
        return []
    changed_files = []
    for path, stamp in files.items():
        if recorded_files.get(path) == stamp or paths.get_filename_extension(path).lower() in IGNORED_EXTENSIONS:
            continue
        if stamp[0] > MAX_SAVE_SIZE:
            logger.log_warning("Not backing up %s, which is too big for a save" % path)
            continue
        changed_files.append(path)
    return sorted(changed_files)

# The folder the game's save paths are in: known for a store's game, else found by searching
def _find_save_root(game_info, managed_game):
    return managed_game.get_save_root() or find_install_dir_under(game_info, managed_game.get_install_dir())

# Copy changed files that the game's save paths did not already put in a save archive's folder into
# their own part of it; False on failure
def collect_changed_files(game_info, managed_game, changed_files, archive_dir, flags = runoptions.CallFlags()):
    install_dir = managed_game.get_install_dir()
    general_dir = paths.join_paths(archive_dir, config.SaveType.GENERAL)
    saved_dir = paths.join_paths(general_dir, config.COMPUTER_FOLDER_GAMEDATA)
    game_dir = _find_save_root(game_info, managed_game) if paths.does_directory_contain_files(saved_dir) else None
    for path in changed_files:
        file = paths.join_paths(install_dir, path)
        if game_dir and paths.is_path_file(paths.join_paths(saved_dir, os.path.relpath(file, game_dir))):
            continue
        changes_file = paths.join_paths(general_dir, GAME_CHANGES_FOLDER, path)
        if not fileops.make_directory(paths.get_filename_directory(changes_file), flags = flags):
            return False
        if not fileops.copy_file_or_directory(file, changes_file, flags = flags):
            return False
    return True

###########################################################
# Save paths
###########################################################

# The save path that names a changed file: the outermost folder the game made for it, all files of
# its type when it is one of several and none came with the game, else the file itself
def _describe_changed_file(path, changed_files, recorded_files):
    folders = path.split(config.OS_PATHSEP)[:-1]
    for count in range(1, len(folders) + 1):
        folder = config.OS_PATHSEP.join(folders[:count])
        if not any(file.startswith(folder + config.OS_PATHSEP) for file in recorded_files):
            return folder
    extension = paths.get_filename_extension(path)

    def is_same_type(file):
        return (
            paths.get_filename_directory(file) == paths.get_filename_directory(path)
            and paths.get_filename_extension(file).lower() == extension.lower())
    if extension and sum(map(is_same_type, changed_files)) > 1 and not any(map(is_same_type, recorded_files)):
        return config.OS_PATHSEP.join([*folders, config.TOKEN_GLOB + extension])
    return path

# The files in a folder of the game's, by path in that folder
def _list_files_under(files, folder):
    prefix = "" if folder == os.curdir else folder + config.OS_PATHSEP
    return [file[len(prefix):] for file in files if file.startswith(prefix)]

# Add save paths for changed files that none names to the game's JSON. Each file is offered once, so
# a path removed from the JSON stays out; nothing is added when the game's own folder can't be told
def add_changed_save_paths(game_info, managed_game, changed_files, flags = runoptions.CallFlags()):
    recorded_files, offered_files = _read_install_record(managed_game)
    new_files = [path for path in changed_files if path not in offered_files]
    game_dir = _find_save_root(game_info, managed_game) if new_files else None
    if not game_dir:
        return
    folder = os.path.relpath(game_dir, managed_game.get_install_dir())
    named_paths = [match for match, _ in find_install_save_matches(game_info, game_dir)]
    siblings = _list_files_under(changed_files, folder)
    installed_files = _list_files_under(recorded_files, folder)
    save_paths = {
        paths.join_paths(config.TOKEN_GAME_INSTALL_DIR, _describe_changed_file(path, siblings, installed_files))
        for path in _list_files_under(new_files, folder)
        if not any(
            paths.join_paths(game_dir, path) == named or paths.is_parent_path(named, paths.join_paths(game_dir, path))
            for named in named_paths)}
    if save_paths:
        logger.log_info("Adding save paths to the JSON of %s: %s" % (game_info.get_name(), ", ".join(sorted(save_paths))))
        game_info.set_store_paths(sorted({*(game_info.get_store_paths() or []), *save_paths}))
        if not game_info.update_json_file(flags = flags):
            return
    _write_install_record(managed_game, recorded_files, sorted({*offered_files, *new_files}), flags)
