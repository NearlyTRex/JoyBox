# Renaming a game: its files, saves and assets in every locker, then the records that name
# it: its entries in the game hash file, its metadata entry and its JSON file.

# Imports
import posixpath

# Local imports
from joybox import config
from joybox import environment
from joybox import fileops
from joybox import gamenaming
from joybox import hashing
from joybox import lockerrename
from joybox import logger
from joybox import paths
from .metadata import build_new_game_entry
from .metadata import load_metadata_file
from .metadata import publish_game_metadata_entries
from .metadata import write_metadata_file

###########################################################
# Paths
###########################################################

# The path of a game's files relative to the Gaming folder, as the game hash file keys them
def get_game_files_offset(game_supercategory, game_category, game_subcategory, game_name):
    offset = environment.get_locker_gaming_files_offset(game_supercategory, game_category, game_subcategory, game_name)
    return offset.replace("\\", "/")

# The locker-relative paths that carry a game's name: its files and, for a ROM, its saves and each asset
def get_game_locker_paths(game_supercategory, game_category, game_subcategory, game_name):
    gaming = config.LockerFolderType.GAMING.val()
    locker_paths = [posixpath.join(gaming, get_game_files_offset(game_supercategory, game_category, game_subcategory, game_name))]
    if game_supercategory != config.Supercategory.ROMS:
        return locker_paths
    game_platform = gamenaming.derive_game_platform_from_categories(game_subcategory)
    game_name_path = gamenaming.derive_game_name_path_from_name(game_name, game_platform).replace("\\", "/")
    locker_paths.append(posixpath.join(gaming, config.Supercategory.SAVES.val(), game_category.val(), game_subcategory.val(), game_name_path))
    for asset_type in config.AssetType.members():
        locker_paths.append(posixpath.join(
            gaming, config.Supercategory.ASSETS.val(), game_category.val(), game_subcategory.val(),
            asset_type.val(), game_name + asset_type.cval()))
    return locker_paths

###########################################################
# Records
###########################################################

# Move the hash file entries under src_offset to dest_offset, keeping their hashes
def rename_game_hash_entries(hash_file, src_offset, dest_offset, verbose = False, pretend_run = False, exit_on_failure = False):
    if not paths.is_path_file(hash_file):
        return True
    hash_contents = hashing.read_hash_file_json(src = hash_file, verbose = verbose, exit_on_failure = exit_on_failure)
    moved = {key: entry for key, entry in hash_contents.items() if lockerrename.is_path_under(key, src_offset)}
    if not moved:
        return True
    for key, entry in moved.items():
        del hash_contents[key]
        new_key = lockerrename.rebase_rel_path(key, src_offset, dest_offset)
        hash_contents[new_key] = dict(entry, dir = posixpath.dirname(new_key))
    logger.log_info("Renaming %d hash entries from '%s' to '%s'" % (len(moved), src_offset, dest_offset))
    return hashing.write_hash_file_json(
        src = hash_file,
        hash_contents = hash_contents,
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)

# Move the game's JSON folder to the new name's folder, then its JSON file to the new name
def rename_game_json_file(old_json_file, new_json_file, verbose = False, pretend_run = False, exit_on_failure = False):
    old_json_dir = paths.get_filename_directory(old_json_file)
    new_json_dir = paths.get_filename_directory(new_json_file)
    moved_json_file = paths.join_paths(new_json_dir, paths.get_filename_file(old_json_file))
    logger.log_info("Renaming JSON '%s' to '%s'" % (old_json_file, new_json_file))
    return (
        fileops.make_directory(
            src = paths.get_filename_directory(new_json_dir),
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure) and
        fileops.move_file_or_directory(
            src = old_json_dir,
            dest = new_json_dir,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure) and
        fileops.move_file_or_directory(
            src = moved_json_file,
            dest = new_json_file,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure))

# Replace a ROM's metadata entry with one under the new name, keeping its data and pointing
# at the new JSON file and the assets the local locker now has; True without an entry
def rename_game_metadata_entry(
    game_supercategory,
    game_category,
    game_subcategory,
    old_name,
    new_name,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):

    # Find the entry; only ROMs have metadata entries
    if game_supercategory != config.Supercategory.ROMS:
        return True
    metadata_file = environment.get_game_metadata_file(game_category, game_subcategory)
    metadata_obj = load_metadata_file(metadata_file, verbose = verbose, exit_on_failure = exit_on_failure)
    game_platform = gamenaming.derive_game_platform_from_categories(game_subcategory)
    old_entry = metadata_obj.get_game(game_platform, old_name)
    if not game_platform or not old_entry:
        return True

    # Replace it
    new_entry = build_new_game_entry(game_supercategory, game_category, game_subcategory, new_name, initial_data = old_entry)
    if not pretend_run:
        new_entry.sync_assets()
    del metadata_obj.game_database[game_platform][old_name]
    metadata_obj.set_game(game_platform, new_name, new_entry)
    logger.log_info("Renaming metadata entry '%s' to '%s'" % (old_name, new_name))
    if not write_metadata_file(
        metadata_obj = metadata_obj,
        metadata_file_path = metadata_file,
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure):
        return False
    return publish_game_metadata_entries(
        game_supercategory = game_supercategory,
        game_category = game_category,
        verbose = verbose,
        pretend_run = pretend_run,
        exit_on_failure = exit_on_failure)

###########################################################
# Rename
###########################################################

# Whether the game can take the new name: a different name, an existing JSON file and none at the new name
def can_rename_game(old_json_file, new_json_file, old_name, new_name):
    if not new_name or old_name == new_name:
        logger.log_error("The new name must differ from '%s'" % old_name)
        return False
    if not paths.is_path_file(old_json_file):
        logger.log_error("No JSON file for '%s' at %s" % (old_name, old_json_file))
        return False
    if paths.does_path_exist(new_json_file):
        logger.log_error("'%s' already has a JSON file at %s" % (new_name, new_json_file))
        return False
    return True

# Rename a game: its files, saves and assets in the lockers, then its hash entries, its
# metadata entry and last its JSON file, each only once the step before it succeeded, so a
# failed rename is finished by running it again
def rename_game(
    game_supercategory,
    game_category,
    game_subcategory,
    old_name,
    new_name,
    locker_type = config.LockerType.ALL,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):

    # Check the names
    old_json_file = environment.get_game_json_metadata_file(game_supercategory, game_category, game_subcategory, old_name)
    new_json_file = environment.get_game_json_metadata_file(game_supercategory, game_category, game_subcategory, new_name)
    if not can_rename_game(old_json_file, new_json_file, old_name, new_name):
        return False

    # Rename in the lockers
    old_paths = get_game_locker_paths(game_supercategory, game_category, game_subcategory, old_name)
    new_paths = get_game_locker_paths(game_supercategory, game_category, game_subcategory, new_name)
    for old_path, new_path in zip(old_paths, new_paths, strict = True):
        if not lockerrename.rename_locker_path(old_path, new_path, locker_type, verbose, pretend_run, exit_on_failure):
            logger.log_error("Stopped renaming '%s' before its records" % old_name)
            return False

    # Rename the records
    return (
        rename_game_hash_entries(
            hash_file = environment.get_game_hashes_metadata_file(game_supercategory, game_category, game_subcategory),
            src_offset = get_game_files_offset(game_supercategory, game_category, game_subcategory, old_name),
            dest_offset = get_game_files_offset(game_supercategory, game_category, game_subcategory, new_name),
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure) and
        rename_game_metadata_entry(
            game_supercategory, game_category, game_subcategory, old_name, new_name,
            verbose, pretend_run, exit_on_failure) and
        rename_game_json_file(old_json_file, new_json_file, verbose, pretend_run, exit_on_failure))
