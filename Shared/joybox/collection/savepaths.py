# Where a game's saves live: which folders its tokenized save paths name on this machine, and
# the trips saves make between a game's install folder and its save folder.

# Imports
import os

# Local imports
from joybox import config
from joybox import filebulk
from joybox import fileops
from joybox import gamenaming
from joybox import logger
from joybox import paths
from joybox import prefixlayout
from joybox import runoptions
from joybox import storebase
from joybox import storepaths
from joybox import stores
from .heroic.emulators import EMULATOR_FOLDER

# Files that come with a game's install and never with its saves. Not .sys: PlayStation 2
# memory cards hold an icon.sys per save
PROGRAM_FILE_EXTENSIONS = [".exe", ".dll", ".msi"]

# Files a game's own folder holds at least one of
LAUNCHABLE_FILE_EXTENSIONS = [".exe", ".com", ".bat"]

# Parts of a prefix's user profile that hold no saves: temporary files, and the shortcuts and settings
# Windows keeps of its own
IGNORED_PROFILE_FOLDERS = ("AppData/Local/Temp/", "AppData/Roaming/Microsoft/Windows/", "Public/Desktop/")

# Folder of a save archive's General folder for what a game changed in its folder in Heroic beside
# its save paths, and what stands for that folder
GAME_CHANGES_FOLDER = "GameChanges"
TOKEN_GAME_CHANGES = "GAME_CHANGES"

# Folders of a save archive's General folder and the root token each holds the files of; General
# itself, the user profile, comes last as it holds the others
ARCHIVE_ROOTS = [
    (GAME_CHANGES_FOLDER, TOKEN_GAME_CHANGES),
    (config.COMPUTER_FOLDER_GAMEDATA, config.TOKEN_GAME_INSTALL_DIR),
    (config.COMPUTER_FOLDER_PUBLIC, config.TOKEN_USER_PUBLIC_DIR),
    (config.COMPUTER_FOLDER_REGISTRY, config.TOKEN_USER_REGISTRY_DIR),
    (config.COMPUTER_FOLDER_STORE, config.TOKEN_STORE_INSTALL_DIR),
    ("", config.TOKEN_USER_PROFILE_DIR),
]

############################################################

# Whether the game is a computer game, which saves in a user profile and its install folder
def is_computer_game(game_info):
    return game_info.get_category() == config.Category.COMPUTER

# Folder a save archive is made from and unpacked to: the save dir, or for computer games
# the folder holding General and the prefixes
def get_save_root_dir(game_info):
    if is_computer_game(game_info):
        return paths.get_filename_directory(game_info.get_general_save_dir())
    return game_info.get_save_dir()

# Top-level folders a save archive leaves out: a computer game's wine and sandboxie prefixes
def get_save_excludes(game_info):
    if game_info.get_category() == config.Category.COMPUTER:
        return [config.SaveType.WINE.val(), config.SaveType.SANDBOXIE.val()]
    return []

# Whether a path holds program files outside the excluded top-level folders, so is a game
# install rather than a save; warns with the first one found
def is_game_install(game_info, path, excludes = ()):
    program_files = paths.build_file_list_by_extensions(
        path,
        excludes = [paths.join_paths(path, exclude) + config.OS_PATHSEP for exclude in excludes],
        extensions = PROGRAM_FILE_EXTENSIONS)
    if not program_files:
        return False
    logger.log_warning(
        f"Skipping save path for {game_info.get_name()}, it holds a game install: {path} (found {program_files[0]})")
    return True

############################################################

# The game's save paths inside its install folder, still tokenized
def get_install_save_paths(game_info):
    return [path for path in game_info.get_store_paths() or [] if path.startswith(config.TOKEN_GAME_INSTALL_DIR)]

# What the game's in-install save paths match under a folder, each with its place in the save archive
def find_install_save_matches(game_info, install_dir):
    matches = []
    for path in get_install_save_paths(game_info):
        matches += storepaths.find_save_path_matches(
            path.replace(config.TOKEN_GAME_INSTALL_DIR, install_dir),
            storebase.convert_from_tokenized_path(path))
    return matches

# The one folder under the cache that looks like the game's own: it holds a program, then by the
# installdir's name, by the saves in it, and by being outermost; None when that leaves several
def _search_cached_install_dir(game_info, cache_dir, install_name):
    programs = paths.build_file_list_by_extensions(cache_dir, extensions = LAUNCHABLE_FILE_EXTENSIONS)
    emulator_dir = paths.join_paths(cache_dir, EMULATOR_FOLDER)
    folders = list(dict.fromkeys(
        paths.get_filename_directory(program) for program in programs if not paths.is_parent_path(emulator_dir, program)))
    named = [folder for folder in folders if os.path.basename(folder).lower() == os.path.basename(install_name).lower()]
    folders = named or folders
    if len(folders) > 1:
        folders = [folder for folder in folders if find_install_save_matches(game_info, folder)] or folders
    folders = [folder for folder in folders if not any(paths.is_parent_path(other, folder) for other in folders if other != folder)]
    return folders[0] if len(folders) == 1 else None

# Folder of the game's files in its cache, which JoyBox runs it from; None when it is not there
def find_cached_install_dir(game_info):
    return find_install_dir_under(game_info, game_info.get_local_cache_dir())

# Folder of the game's files under the one standing in for its C drive: the JSON's installdir, else
# found by searching; None when that is empty, or with a warning when it can't be told
def find_install_dir_under(game_info, cache_dir):
    if not paths.does_directory_contain_files(cache_dir):
        return None
    install_dir = prefixlayout.resolve_path(
        game_info.get_store_installdir() or "", prefixlayout.build_token_map(hdd_base_dir = cache_dir))
    for match, _ in storepaths.find_save_path_matches(install_dir, ""):
        if paths.is_path_directory(match):
            return match
    found_dir = _search_cached_install_dir(game_info, cache_dir, install_dir)
    if not found_dir:
        logger.log_warning(
            f"Can't tell which folder {game_info.get_name()} is installed in, so its save paths there can't be used; set its installdir")
    return found_dir

# The folder under a store's install dir named after the game, by its id, app name or title in
# any case; None when there is none
def _find_named_store_folder(game_info, store_obj):
    names = {str(name).lower() for name in (
        game_info.get_store_appid(), game_info.get_store_appname(), game_info.get_store_name(),
        gamenaming.derive_regular_name_from_game_name(game_info.get_name())) if name}
    for folder in paths.get_directory_contents(store_obj.get_install_dir()):
        if folder.lower() in names:
            return paths.join_paths(store_obj.get_install_dir(), folder)
    return None

# Folder the game is installed in outside the cache: by the store client's records, the JSON's
# installdir, or a folder of the game's name in the store's install dir; None when not found
def find_store_install_dir(game_info, store_obj):
    identifier = game_info.get_subvalue(game_info.get_main_store_key(), store_obj.get_install_identifier_key())
    install_dir = store_obj.get_installed_game_dir(identifier)
    if not install_dir and config.TOKEN_STORE_INSTALL_DIR in (game_info.get_store_installdir() or ""):
        install_dir = prefixlayout.resolve_path(
            game_info.get_store_installdir(),
            prefixlayout.build_token_map(store_install_dir = store_obj.get_install_dir()))
    if paths.is_path_directory(install_dir):
        return install_dir
    return _find_named_store_folder(game_info, store_obj)

############################################################

# Get a store path's entries, one per replacement of each translation key it holds
def translate_store_path(path, relative_path, translation_map):
    entries = []
    for base_key, key_replacements in translation_map.items():
        if base_key in path:
            entries += [{"full": path.replace(base_key, key_replacement), "relative": relative_path} for key_replacement in key_replacements]
    return entries

# Folders each root token names for this game: the store's, plus for a computer game its own General
# profile, its prefix's Public profile and, when it saves there, its install folders, the one it runs from first
def build_save_translation_map(game_info, store_obj):
    translation_map = store_obj.build_path_translation_map(
        appid = game_info.get_store_appid(),
        appname = game_info.get_store_appname())
    if is_computer_game(game_info):
        translation_map[config.TOKEN_USER_PROFILE_DIR].append(game_info.get_general_save_dir())
        translation_map[config.TOKEN_USER_PUBLIC_DIR] += [
            paths.join_paths(game_info.get_save_dir(), "drive_c", "users", "Public"),
            paths.join_paths(game_info.get_save_dir(), "drive", "C", "Users", "Public")]
    if get_install_save_paths(game_info):
        install_dirs = [find_cached_install_dir(game_info), find_store_install_dir(game_info, store_obj)]
        if store_obj.can_handle_launching():
            install_dirs.reverse()
        translation_map[config.TOKEN_GAME_INSTALL_DIR] = [folder for folder in install_dirs if folder]
    return translation_map

# The game's store save paths with tokens expanded, each as a full path and its relative path; [] for non-store games
def get_store_path_entries(
    game_info):

    # Get store
    store_obj = stores.get_store_by_platform(game_info.get_platform())
    if not store_obj:
        return []

    # Translate each path variant, without repeats
    translation_map = build_save_translation_map(game_info, store_obj)
    translated_paths = []
    for path in store_obj.add_path_variants(game_info.get_store_paths()):
        relative_path = storebase.convert_from_tokenized_path(path, store_type = store_obj.get_type())
        for entry in translate_store_path(path, relative_path, translation_map):
            if entry not in translated_paths:
                translated_paths.append(entry)
    return translated_paths

############################################################

# Copy each match holding files to its relative path under a directory, skipping game installs.
# Returns whether every copy succeeded, and whether there was anything to copy.
def copy_save_matches(game_info, matches, dest_dir, skip_existing = True, flags = runoptions.CallFlags()):
    copied = False
    for path_full, path_relative in matches:
        if not paths.does_directory_contain_files(path_full) or is_game_install(game_info, path_full):
            continue
        success = filebulk.smart_copy(
            src = path_full,
            dest = paths.join_paths(dest_dir, path_relative),
            transfer_options = fileops.TransferOptions(show_progress = True, skip_existing = skip_existing),
            ignore_symlinks = True,
            flags = flags)
        if not success:
            return False, copied
        copied = True
    return True, copied

# Copy what the store save paths match into a directory, as copy_save_matches does
def copy_store_save_files(game_info, store_path_entries, dest_dir, flags = runoptions.CallFlags()):
    matches = []
    for store_path_entry in store_path_entries:
        if flags.verbose:
            logger.log_info(f"Checking path: {store_path_entry.get('full')}")
        matches += storepaths.find_save_path_matches(store_path_entry.get("full"), store_path_entry.get("relative"))
    return copy_save_matches(game_info, matches, dest_dir, flags = flags)

############################################################

# Copy the saves of a game that runs in a prefix of its own into a directory, laid out as a save
# archive: its user and Public profiles, and its save paths in its install folder unless that one's
# saves have a folder of their own among the given ones; False on failure
def collect_prefix_saves(game_info, prefix_folders, install_dir, dest_dir, flags = runoptions.CallFlags()):
    general_dir = paths.join_paths(dest_dir, config.SaveType.GENERAL)
    for folder, token in ARCHIVE_ROOTS:
        if token not in prefix_folders:
            continue
        for profile_file in paths.build_file_list(
            prefix_folders[token], options = paths.ListingOptions(use_relative_paths = True, ignore_symlinks = True)):
            save_file = paths.join_paths(folder, profile_file)
            if save_file.startswith(IGNORED_PROFILE_FOLDERS):
                continue
            if not _copy_missing_save(paths.join_paths(prefix_folders[token], profile_file), general_dir, save_file, flags):
                return False
    if config.TOKEN_GAME_INSTALL_DIR in prefix_folders or not get_install_save_paths(game_info):
        return True
    found_dir = find_install_dir_under(game_info, install_dir)
    matches = find_install_save_matches(game_info, found_dir) if found_dir else []
    success, _ = copy_save_matches(game_info, matches, dest_dir, flags = flags)
    return success

# The saves in the cached install folder of a computer game; [] when it keeps none there
def get_cached_install_saves(game_info):
    if not is_computer_game(game_info) or not get_install_save_paths(game_info):
        return []
    install_dir = find_cached_install_dir(game_info)
    return find_install_save_matches(game_info, install_dir) if install_dir else []

# Copy a computer game's saves out of its cached install folder into General/GameData, replacing older copies
def collect_install_saves(game_info, flags = runoptions.CallFlags()):
    success, _ = copy_save_matches(
        game_info, get_cached_install_saves(game_info), get_save_root_dir(game_info),
        skip_existing = False,
        flags = flags)
    return success

# Copy General/GameData back into a computer game's cached install folder, never over a file
# already there; True when there is nothing to put back or nowhere to put it
def restore_install_saves(game_info, flags = runoptions.CallFlags()):
    if not is_computer_game(game_info) or not get_install_save_paths(game_info):
        return True
    game_data_dir = paths.join_paths(game_info.get_general_save_dir(), config.COMPUTER_FOLDER_GAMEDATA)
    save_files = paths.build_file_list(game_data_dir, options = paths.ListingOptions(use_relative_paths = True))
    install_dir = find_cached_install_dir(game_info) if save_files else None
    if not install_dir:
        return True
    return all(
        _copy_missing_save(paths.join_paths(game_data_dir, save_file), install_dir, save_file, flags)
        for save_file in save_files)

# Copy one save file to its place under a folder, in the case already used there, unless a file that
# is not one of the replaceable ones is there
def _copy_missing_save(src, dest_dir, relative_path, flags = runoptions.CallFlags(), replaceable = ()):
    dest = storepaths.match_existing_case(dest_dir, relative_path)
    return filebulk.smart_copy(
        src = src,
        dest = dest,
        transfer_options = fileops.TransferOptions(skip_existing = dest not in replaceable),
        flags = flags)

# Archive folder holding the game's files under its store's install dir, when its installdir is there; else empty
def _get_archived_install_root(game_info, store_type):
    installdir = game_info.get_store_installdir() or ""
    if not installdir.startswith(config.TOKEN_STORE_INSTALL_DIR + config.OS_PATHSEP):
        return ""
    return storebase.convert_from_tokenized_path(installdir, store_type = store_type)

# The root token an archived file belongs to and its path under it, install_root holding the
# install's files as well as GameData; Nones outside General
def _split_archived_path(archived_path, install_root):
    roots = [(paths.join_paths(config.SaveType.GENERAL, folder), token) for folder, token in ARCHIVE_ROOTS]
    if install_root:
        roots.insert(0, (install_root, config.TOKEN_GAME_INSTALL_DIR))
    for folder, token in roots:
        root = folder + config.OS_PATHSEP
        if archived_path.startswith(root):
            return token, archived_path[len(root):]
    return None, None

# Copy an extracted save archive's files to the folders given by root token, never over a file
# already there but the replaceable ones; those under any other root are left out
def restore_archived_saves(
    game_info, store_type, archive_dir, restore_dirs, flags = runoptions.CallFlags(), replaceable = ()):
    install_root = _get_archived_install_root(game_info, store_type)
    for save_file in paths.build_file_list(archive_dir, options = paths.ListingOptions(use_relative_paths = True)):
        token, relative_path = _split_archived_path(save_file, install_root)
        if token in restore_dirs and not _copy_missing_save(
            paths.join_paths(archive_dir, save_file), restore_dirs[token], relative_path, flags, replaceable):
            return False
    return True
