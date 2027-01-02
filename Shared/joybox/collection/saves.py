# Local imports
from joybox import config
from joybox import logger
from joybox import paths
from joybox import fileops
from joybox import archive
from joybox import locker
from joybox import gamecollection
from joybox import runoptions
from joybox import storepaths
from joybox import stores
from joybox import storebase
from joybox import hashutil
from joybox import strings
from joybox import runtime
from joybox.heroic import app
from joybox.heroic import library
from joybox.heroic import storegames
from .savepaths import GAME_CHANGES_FOLDER
from .savepaths import TOKEN_GAME_CHANGES
from .savepaths import collect_install_saves
from .heroic.changes import add_changed_save_paths
from .heroic.changes import collect_changed_files
from .heroic.changes import find_changed_files
from .heroic.changes import find_unchanged_files
from .heroic.changes import refresh_install_record
from .heroic.emulators import find_scummvm_save_dir
from .savepaths import collect_prefix_saves
from .savepaths import copy_store_save_files
from .savepaths import find_install_dir_under
from .savepaths import get_cached_install_saves
from .savepaths import get_install_save_paths
from .savepaths import get_save_excludes
from .savepaths import get_save_root_dir
from .savepaths import get_store_path_entries
from .savepaths import is_computer_game
from .savepaths import is_game_install
from .savepaths import restore_archived_saves
from .savepaths import restore_install_saves

############################################################

# Check if save dir is packable
def is_save_dir_packable(input_save_dir):
    return paths.does_directory_contain_files(input_save_dir)

# Check if save dir is unpackable
def is_save_dir_unpackable(input_save_dir, output_save_dir):
    if not paths.is_path_directory(input_save_dir) or not paths.does_directory_contain_files(input_save_dir):
        return False
    if not paths.is_path_valid(output_save_dir):
        return False
    if paths.does_path_exist(output_save_dir):
        if not paths.is_path_directory(output_save_dir) or not paths.is_directory_empty(output_save_dir):
            return False
    return True

# Whether the game has any save files to archive, in its save dir or a computer game's General and install folders
def can_save_be_packed(game_info):
    if is_computer_game(game_info):
        return is_save_dir_packable(game_info.get_general_save_dir()) or bool(get_cached_install_saves(game_info))
    return is_save_dir_packable(game_info.get_save_dir())

# Whether a folder holds save archives the game can take: its save dir is missing or empty, or a
# computer game's General folder holds no files
def is_save_unpackable(game_info, archive_dir):
    if is_computer_game(game_info):
        return paths.does_directory_contain_files(archive_dir) and \
            not paths.does_directory_contain_files(game_info.get_general_save_dir())
    return is_save_dir_unpackable(archive_dir, game_info.get_save_dir())

# Whether the game has packed save archives and no live save they would overwrite
def can_save_be_unpacked(game_info):
    return is_save_unpackable(game_info, game_info.get_local_save_dir())

############################################################

# Zip the game's saves, or the given dir, into a timestamped archive backed up to the local locker and the chosen one;
# False when there are none. A computer game's in-install saves are collected first
def pack_save(
    game_info,
    save_dir = None,
    locker_type = None,
    flags = runoptions.CallFlags()):

    # Check for saves
    output_save_dir = game_info.get_local_save_dir()
    has_saves = is_save_dir_packable(save_dir) if save_dir else can_save_be_packed(game_info)
    if not has_saves:
        if flags.verbose:
            logger.log_info(f"No save data found for {game_info.get_name()}")
        return False

    # Collect in-install saves
    if not save_dir and not collect_install_saves(game_info, flags):
        return False

    # Pack save directory
    return pack_save_dir(
        game_info = game_info,
        input_save_dir = save_dir or get_save_root_dir(game_info),
        output_save_dir = output_save_dir,
        locker_type = locker_type,
        flags = flags)

# Pack a save directory already known to hold files; one holding a game install is skipped, which is not a failure
def pack_save_dir(
    game_info,
    input_save_dir,
    output_save_dir,
    locker_type = None,
    flags = runoptions.CallFlags()):

    # Skip game installs
    if is_game_install(game_info, input_save_dir, get_save_excludes(game_info)):
        return True

    # Make output save dir
    logger.log_info(f"Packing save for {game_info.get_name()}")
    success = fileops.make_directory(
        src = output_save_dir,
        flags = flags)
    if not success:
        return False

    # Archive and back up through a temporary directory
    with fileops.temporary_directory(flags = flags) as tmp_dir:
        if not tmp_dir:
            return False
        return archive_and_backup_save(
            game_info = game_info,
            input_save_dir = input_save_dir,
            output_save_dir = output_save_dir,
            tmp_dir = tmp_dir,
            locker_type = locker_type,
            flags = flags)

# Archive a save directory and test the archive, leaving out a computer game's wine and sandboxie prefixes
def create_save_archive(game_info, archive_file, input_save_dir, flags = runoptions.CallFlags()):
    success = archive.create_archive_from_folder(
        archive_file = archive_file,
        source_dir = input_save_dir,
        excludes = get_save_excludes(game_info),
        flags = flags)
    if not success:
        gamecollection.log_game_error(game_info, "Unable to archive save")
        return False
    success = archive.test_archive(
        archive_file = archive_file,
        flags = flags)
    if not success:
        gamecollection.log_game_error(game_info, "Unable to validate save")
        return False
    return True

# Get the lockers a save backs up to: always the local one, which duplicate checks and unpacking read
def get_save_locker_types(locker_type):
    if locker_type in (None, config.LockerType.LOCAL):
        return [config.LockerType.LOCAL]
    return [config.LockerType.LOCAL, locker_type]

# Back up a save archive to each locker given
def backup_save_archive(game_info, archive_file, dest_rel_path, locker_types, flags = runoptions.CallFlags()):
    for locker_type in locker_types:
        success = locker.backup_if_absent(
            archive_file, dest_rel_path, locker_type, flags = flags)
        if not success:
            gamecollection.log_game_error(game_info, "Unable to backup save")
            return False
    return True

# Archive save into a temporary directory and back it up
def archive_and_backup_save(
    game_info,
    input_save_dir,
    output_save_dir,
    tmp_dir,
    locker_type,
    flags = runoptions.CallFlags()):

    # Archive save, unless an identical archive is already packed
    tmp_save_archive_file = paths.join_paths(tmp_dir, game_info.get_name() + config.ArchiveFileType.ZIP.cval())
    if not create_save_archive(game_info, tmp_save_archive_file, input_save_dir, flags):
        return False
    found_files = hashutil.find_duplicate_archives(
        filename = tmp_save_archive_file,
        directory = output_save_dir)
    if found_files:
        logger.log_info("Save is already packed, skipping")
        return True

    # Backup archive under a timestamped name
    logger.log_info(f"Backing up save to {output_save_dir}")
    out_save_archive_file = paths.join_paths(
        output_save_dir, game_info.get_name() + "_" + str(runtime.get_current_timestamp()) + config.ArchiveFileType.ZIP.cval())
    if not backup_save_archive(
        game_info, tmp_save_archive_file, locker.convert_to_relative_path(out_save_archive_file),
        get_save_locker_types(locker_type), flags):
        return False
    logger.log_info("Save packed successfully")
    return True

# Pack the save of every ROM game that has save files; stops at the first failure
def pack_all_saves(
    locker_type = None,
    flags = runoptions.CallFlags()):
    return gamecollection.run_on_all_rom_games(
        pack_save,
        include = can_save_be_packed,
        locker_type = locker_type,
        flags = flags)

############################################################

# The newest save archive in a folder, whose timestamped name sorts last
def get_latest_save_archive(archive_dir):
    return strings.sort_strings(paths.build_file_list(archive_dir))[-1]

# Extract the newest packed save archive into the game's empty save dir, and a computer game's
# in-install saves on into its install folder; False when there is nothing to unpack
def unpack_save(
    game_info,
    save_dir = None,
    flags = runoptions.CallFlags()):

    # Get save dirs
    input_save_dir = save_dir
    if not input_save_dir:
        input_save_dir = game_info.get_local_save_dir()
    output_save_dir = get_save_root_dir(game_info)
    if not is_save_unpackable(game_info, input_save_dir):
        if flags.verbose:
            logger.log_info(f"No packed save found for {game_info.get_name()}")
        return False

    # Unpack the latest save archive
    logger.log_info(f"Unpacking save for {game_info.get_name()}")
    if not extract_save_archive(game_info, get_latest_save_archive(input_save_dir), output_save_dir, flags):
        return False
    if not restore_install_saves(game_info, flags):
        return False
    logger.log_info("Save unpacked successfully")
    return True

# Extract a save archive into a save directory, checking it held something
def extract_save_archive(game_info, archive_file, output_save_dir, flags = runoptions.CallFlags()):
    success = fileops.make_directory(
        src = output_save_dir,
        flags = flags)
    if not success:
        return False
    if flags.verbose:
        logger.log_info(f"Extracting from {archive_file}")
    success = archive.extract_archive(
        archive_file = archive_file,
        extract_dir = output_save_dir,
        flags = flags)
    if not success:
        gamecollection.log_game_error(game_info, "Unable to unpack save")
        return False
    if not flags.pretend_run and paths.is_directory_empty(output_save_dir):
        gamecollection.log_game_error(game_info, "Unpacked save is empty")
        return False
    return True

# Unpack the newest save of every ROM game that can receive one; stops at the first failure
def unpack_all_saves(
    flags = runoptions.CallFlags()):
    return gamecollection.run_on_all_rom_games(
        unpack_save,
        include = can_save_be_unpacked,
        flags = flags)

############################################################

# Add the paths inside the game's packed save archives, tokenized, to its store save paths and write its JSON file
def import_store_game_save_paths(
    game_info,
    flags = runoptions.CallFlags()):

    # Get current paths
    save_paths = list(game_info.get_store_paths() or [])

    # Read save archives and add paths, but for changes that no save path could name
    changes_root = paths.join_paths(config.SaveType.GENERAL, GAME_CHANGES_FOLDER)
    for archive_file in paths.build_file_list(game_info.get_local_save_dir()):
        archive_paths = archive.list_archive(
            archive_file = archive_file,
            flags = flags)
        new_paths = []
        for archive_path in archive_paths:
            if archive_path.startswith(changes_root):
                continue
            new_path = storebase.convert_to_tokenized_path(
                path = archive_path,
                store_type = game_info.get_main_store_type())
            new_paths.append(new_path)
        save_paths += new_paths

    # Update current paths
    save_paths = paths.prune_child_paths(storepaths.merge_path_spellings(save_paths))
    game_info.set_store_paths(save_paths)

    # Write back changes
    success = game_info.update_json_file(
        flags = flags)
    return success

# The game as Heroic installed it from its store; None for one from another store or not installed
def _find_store_game(game_info):
    _, identifier = stores.get_store_for_game(game_info)
    return storegames.find_installed_store_game(game_info.get_subcategory(), identifier)

# Copy the files under the game's store save paths into a temp dir, with what a game in Heroic changed
# in its folder, and pack them as a save; True when there are none
def export_store_game_save(
    game_info,
    locker_type = None,
    flags = runoptions.CallFlags()):
    with fileops.temporary_directory(flags = flags) as tmp_dir:
        if not tmp_dir:
            return False

        # Find what the game changed in its folder
        store_game = _find_store_game(game_info)
        changed_files = find_changed_files(game_info, store_game) if store_game else []
        if changed_files:
            add_changed_save_paths(game_info, store_game, changed_files, flags = flags)

        # Copy store files
        store_path_entries = get_store_path_entries(
            game_info = game_info)
        success, copied = copy_store_save_files(game_info, store_path_entries, tmp_dir, flags)
        if not success or not copied and not changed_files:
            return success
        if changed_files and not collect_changed_files(game_info, store_game, changed_files, tmp_dir, flags = flags):
            return False

        # Pack copied files, which a pretend run never wrote
        return pack_save_dir(
            game_info = game_info,
            input_save_dir = tmp_dir,
            output_save_dir = game_info.get_local_save_dir(),
            locker_type = locker_type,
            flags = flags)

############################################################

# Put files missing from an installed store game's save folders back from its newest archive, after
# recording a game in Heroic as it is without them; True when there is no archive, or the store gives
# nowhere to restore to
def restore_store_game_save(
    game_info,
    flags = runoptions.CallFlags()):

    # Record the install
    store_game = _find_store_game(game_info)
    if store_game and not refresh_install_record(store_game, flags = flags):
        return False

    # Check for an archive and somewhere to put it
    store_obj, store_identifier = stores.get_store_for_game(game_info)
    if not store_obj or not paths.does_directory_contain_files(game_info.get_local_save_dir()):
        return True
    restore_dirs = store_obj.get_save_restore_dirs(
        store_identifier, cloud_saves = game_info.get_store_cloud_saves())
    if not restore_dirs:
        return True
    if not store_game:
        return restore_missing_saves(game_info, store_obj.get_type(), restore_dirs, flags = flags)
    return restore_missing_saves(
        game_info, store_obj.get_type(), {**restore_dirs, TOKEN_GAME_CHANGES: store_game.get_install_dir()},
        flags = flags, replaceable = find_unchanged_files(store_game))

# Copy what the folders given by root token are missing from the game's newest save archive, over
# the replaceable files too; True when there is no archive
def restore_missing_saves(game_info, store_type, restore_dirs, flags = runoptions.CallFlags(), replaceable = ()):
    archive_dir = game_info.get_local_save_dir()
    if not paths.does_directory_contain_files(archive_dir):
        return True
    logger.log_info(f"Restoring missing saves for {game_info.get_name()}")
    with fileops.temporary_directory(flags = flags) as tmp_dir:
        if not tmp_dir:
            return False
        if not extract_save_archive(game_info, get_latest_save_archive(archive_dir), tmp_dir, flags):
            return False
        return restore_archived_saves(game_info, store_type, tmp_dir, restore_dirs, flags, replaceable)

# The folders a game in Heroic saves in, by root token. ScummVM saves in one of its own, which its
# archives have in the place of the install folder
def _get_heroic_save_folders(game_info, managed_game):
    folders = app.get_active_prefix_folders(managed_game.game_id)
    save_dir = find_scummvm_save_dir(game_info, managed_game)
    return {**folders, config.TOKEN_GAME_INSTALL_DIR: save_dir} if save_dir else folders

# Put the saves missing from a game's prefix and install folder in Heroic back from its newest archive,
# and over files that are still as they were installed
def restore_heroic_game_save(game_info, managed_game, flags = runoptions.CallFlags()):
    restore_dirs = {**_get_heroic_save_folders(game_info, managed_game), TOKEN_GAME_CHANGES: managed_game.get_install_dir()}
    if get_install_save_paths(game_info) and config.TOKEN_GAME_INSTALL_DIR not in restore_dirs:
        install_dir = find_install_dir_under(game_info, managed_game.get_install_dir())
        if install_dir:
            restore_dirs[config.TOKEN_GAME_INSTALL_DIR] = install_dir
    return restore_missing_saves(
        game_info, game_info.get_main_store_type(), restore_dirs, flags = flags,
        replaceable = find_unchanged_files(managed_game))

# Pack the saves in a game's prefix and install folder in Heroic, adding the paths of new ones to its
# JSON; True when there are none. What a failed install left is not packed, as it would stand in for the real save as the newest one
def export_heroic_game_save(
    game_info,
    managed_game,
    locker_type = None,
    flags = runoptions.CallFlags()):
    if not managed_game.installed:
        return True
    with fileops.temporary_directory(flags = flags) as tmp_dir:
        if not tmp_dir:
            return False
        changed_files = find_changed_files(game_info, managed_game)
        add_changed_save_paths(game_info, managed_game, changed_files, flags = flags)
        if not collect_prefix_saves(
            game_info, _get_heroic_save_folders(game_info, managed_game), managed_game.get_install_dir(), tmp_dir,
            flags = flags):
            return False
        if not collect_changed_files(game_info, managed_game, changed_files, tmp_dir, flags = flags):
            return False
        if not is_save_dir_packable(tmp_dir):
            return True
        return pack_save_dir(
            game_info = game_info,
            input_save_dir = tmp_dir,
            output_save_dir = game_info.get_local_save_dir(),
            locker_type = locker_type,
            flags = flags)

# Unpack the game's newest save when it can be, else put saves missing from a computer game's
# install folder back; True when there is nothing to restore
def import_local_game_save(
    game_info,
    flags = runoptions.CallFlags()):

    # Check if save can be unpacked
    if not can_save_be_unpacked(game_info):
        return restore_install_saves(game_info, flags)

    # Unpack save
    success = unpack_save(
        game_info = game_info,
        flags = flags)
    return success

# Pack the game's save dir when it holds files; True when there is nothing to pack
def export_local_game_save(
    game_info,
    locker_type = None,
    flags = runoptions.CallFlags()):

    # Check if save can be packed
    if not can_save_be_packed(game_info):
        return True

    # Pack save
    success = pack_save(
        game_info = game_info,
        locker_type = locker_type,
        flags = flags)
    return success

############################################################

# Record save paths from a store game's packed archives; other games pass, as only store games record them
def import_game_save_paths(
    game_info,
    flags = runoptions.CallFlags()):
    if stores.is_store_platform(game_info.get_platform()):
        return import_store_game_save_paths(
            game_info = game_info,
            flags = flags)
    # Only store games record save paths
    return True

# Record save paths for every ROM game in the collection; stops at the first failure
def import_all_game_save_paths(
    flags = runoptions.CallFlags()):
    return gamecollection.run_on_all_rom_games(
        import_game_save_paths,
        flags = flags)

# Restore the newest save of a game: unpacked for one JoyBox runs itself, or the files missing for one
# its store or Heroic runs
def import_game_save(
    game_info,
    flags = runoptions.CallFlags()):
    if stores.can_handle_launching(game_info.get_platform()):
        return restore_store_game_save(
            game_info = game_info,
            flags = flags)
    managed_game = library.find_managed_game(game_info)
    if managed_game:
        return restore_heroic_game_save(game_info, managed_game, flags = flags) if managed_game.installed else True
    return import_local_game_save(
        game_info = game_info,
        flags = flags)

# Restore the save of every ROM game in the collection; stops at the first failure
def import_all_game_saves(
    flags = runoptions.CallFlags()):
    return gamecollection.run_on_all_rom_games(
        import_game_save,
        flags = flags)

# Pack the save from the game's prefix in Heroic when it runs there, from the store save paths for
# store games, otherwise from the local save dir
def export_game_save(
    game_info,
    locker_type = None,
    flags = runoptions.CallFlags()):
    managed_game = library.find_managed_game(game_info)
    if managed_game:
        return export_heroic_game_save(game_info, managed_game, locker_type = locker_type, flags = flags)
    if stores.is_store_platform(game_info.get_platform()):
        return export_store_game_save(
            game_info = game_info,
            locker_type = locker_type,
            flags = flags)
    return export_local_game_save(
        game_info = game_info,
        locker_type = locker_type,
        flags = flags)

# Pack the save of every ROM game in the collection; stops at the first failure
def export_all_game_save(
    locker_type = None,
    flags = runoptions.CallFlags()):
    return gamecollection.run_on_all_rom_games(
        export_game_save,
        locker_type = locker_type,
        flags = flags)

############################################################

# The handler for each save action and the error it logs when a game fails
def _get_save_action_handlers():
    return {
        config.SaveActionType.PACK: (pack_save, "Packing of save failed!"),
        config.SaveActionType.UNPACK: (unpack_save, "Unpacking of save failed!"),
        config.SaveActionType.IMPORT: (import_game_save, "Import of save failed!"),
        config.SaveActionType.EXPORT: (export_game_save, "Export of save failed!"),
        config.SaveActionType.IMPORT_SAVE_PATHS: (import_game_save_paths, "Import of save paths failed!"),
    }

# The selected games a save action has something to do for: Pack and Unpack skip games
# with nothing to pack or unpack, logging each in verbose mode
def get_save_action_games(parser, action, flags = runoptions.CallFlags()):
    readiness_checks = {
        config.SaveActionType.PACK: can_save_be_packed,
        config.SaveActionType.UNPACK: can_save_be_unpacked,
    }
    is_ready = readiness_checks.get(action)
    games_to_process = []
    for game_info in gamecollection.iterate_selected_game_infos(
        parser = parser,
        flags = flags):
        if is_ready and not is_ready(game_info):
            if flags.verbose:
                logger.log_info("Nothing to %s for %s" % (str(action).lower(), game_info.get_name()))
            continue
        games_to_process.append(game_info)
    return games_to_process

# Run a save action on each game, Pack and Export going to locker_type; quits on the first game that fails
def run_save_action(
    games,
    action,
    locker_type = None,
    flags = runoptions.CallFlags()):
    handler, error_message = _get_save_action_handlers()[action]
    for game_info in games:
        handler_kwargs = {
            "game_info": game_info,
            "flags": flags
        }
        if action in (config.SaveActionType.PACK, config.SaveActionType.EXPORT):
            handler_kwargs["locker_type"] = locker_type
        success = handler(**handler_kwargs)
        if not success:
            gamecollection.log_game_error_and_quit(game_info, error_message)
