# Local imports
from joybox import config
from joybox import environment
from joybox import fileops
from joybox import gameid
from joybox import gameinfo
from joybox import gamecollection
from joybox import logger
from joybox import asset
from joybox import webrequests
from joybox import paths
from joybox import locker
from joybox import runoptions
from joybox import stores
from joybox import metadataassetcollector
from .metadata import sync_game_metadata_assets
from .selection import iterate_selected_json_games

############################################################

# Check if metadata asset exists
def does_metadata_asset_exist(game_info, asset_type):
    return paths.does_path_exist(game_info.get_asset_file(asset_type))

############################################################

# Reachable asset url from the game's store, or picked from the metadata collectors' candidates when
# the store has no working one; None after logging
def find_reachable_asset_url(
    game_info,
    asset_type,
    flags = runoptions.CallFlags()):

    # Get store
    store_obj = stores.get_store_by_platform(
        store_platform = game_info.get_platform(),
        flags = flags)

    # Try the store's own asset
    if store_obj:
        store_asset_url = store_obj.get_latest_asset_url(
            identifier = game_info.get_store_asset_identifier(),
            asset_type = asset_type,
            flags = flags)
        if store_asset_url and webrequests.is_url_reachable(store_asset_url):
            return store_asset_url

    # Pick from the collectors' candidates
    picked_asset_url = metadataassetcollector.find_metadata_asset(
        game_platform = game_info.get_platform(),
        game_name = game_info.get_name(),
        asset_type = asset_type,
        flags = flags)
    if not picked_asset_url or not webrequests.is_url_reachable(picked_asset_url):
        gamecollection.log_game_error(game_info, "No reachable url for asset %s " % (asset_type))
        return None
    return picked_asset_url

# Download the asset url into the temp dir and convert it to the locker's format; the converted file, or None after logging
def _download_and_convert_asset(
    game_info,
    asset_type,
    asset_url,
    tmp_dir,
    flags = runoptions.CallFlags()):

    # Get temp asset
    output_asset_ext = paths.get_filename_extension(game_info.get_asset_file(asset_type))
    tmp_asset_file_original = paths.join_paths(tmp_dir, paths.replace_invalid_path_characters(paths.get_filename_file(asset_url)))
    tmp_asset_file_converted = tmp_asset_file_original + output_asset_ext

    # Download asset
    success = asset.download_asset(
        asset_url = asset_url,
        asset_file = tmp_asset_file_original,
        asset_type = asset_type,
        flags = flags)
    if not success:
        gamecollection.log_game_error(game_info, "Download failed for asset %s " % (asset_type))
        return None

    # Convert asset
    success = asset.convert_asset(
        asset_src = tmp_asset_file_original,
        asset_dest = tmp_asset_file_converted,
        asset_type = asset_type,
        flags = flags)
    if not success:
        gamecollection.log_game_error(game_info, "Convert failed for asset %s " % (asset_type))
        return None

    # Trim video
    if asset_type == config.AssetType.VIDEO and not asset.trim_video(tmp_asset_file_converted, flags = flags):
        gamecollection.log_game_error(game_info, "Trim failed for asset %s " % (asset_type))
        return None
    return tmp_asset_file_converted

# Find the asset url, make its locker dir and fetch it converted into the temp dir; None after logging a failure
def _fetch_asset(
    game_info,
    asset_type,
    tmp_dir,
    flags = runoptions.CallFlags()):

    # Get latest asset url
    latest_asset_url = find_reachable_asset_url(
        game_info = game_info,
        asset_type = asset_type,
        flags = flags)
    if not latest_asset_url:
        return None

    # Make output asset dir
    fileops.make_directory(
        src = environment.get_locker_gaming_asset_dir(
            game_info.get_category(),
            game_info.get_subcategory(),
            asset_type),
        flags = flags)

    # Download and convert asset
    return _download_and_convert_asset(
        game_info = game_info,
        asset_type = asset_type,
        asset_url = latest_asset_url,
        tmp_dir = tmp_dir,
        flags = flags)

# Clean the converted asset and back it up to its locker path; False after logging the failed step
def _clean_and_backup_asset(
    game_info,
    asset_type,
    asset_file,
    locker_type = None,
    skip_existing = False,
    flags = runoptions.CallFlags()):

    # Clean asset
    success = asset.clean_asset(
        asset_file = asset_file,
        flags = flags)
    if not success:
        gamecollection.log_game_error(game_info, "Clean failed for asset %s " % (asset_type))
        return False

    # Backup asset
    dest_rel_path = locker.convert_to_relative_path(game_info.get_asset_file(asset_type))
    success = locker.backup(
        src = asset_file,
        dest_rel_path = dest_rel_path,
        locker_type = locker_type,
        transfer_options = fileops.TransferOptions(show_progress = True, skip_existing = skip_existing),
        flags = flags)
    if not success:
        gamecollection.log_game_error(game_info, "Backup failed for asset %s " % (asset_type))
        return False
    return True

# List the game's locker assets in its metadata entry; False after logging a failure
def _list_assets_in_metadata(game_info, flags = runoptions.CallFlags()):
    success = sync_game_metadata_assets(
        game = gameid.GameId(
            game_info.get_supercategory(),
            game_info.get_category(),
            game_info.get_subcategory(),
            game_info.get_name()),
        flags = flags)
    if not success:
        gamecollection.log_game_error(game_info, "Listing assets in the metadata failed")
    return success

# Fetch one asset type from the game's store or the metadata collectors, convert and clean it, back it up to
# the locker, then list it in the game's metadata entry; False on any failed step
def download_metadata_asset(
    game_info,
    asset_type,
    skip_existing = False,
    locker_type = None,
    flags = runoptions.CallFlags()):

    # Check if asset exists
    asset_exists = does_metadata_asset_exist(
        game_info = game_info,
        asset_type = asset_type)
    if skip_existing and asset_exists:
        return True

    # Download into a temporary directory, removed whatever the outcome
    with fileops.temporary_directory(flags = flags.having(pretend_run = False)) as tmp_dir_result:
        if not tmp_dir_result:
            return False
        tmp_asset_file = _fetch_asset(
            game_info = game_info,
            asset_type = asset_type,
            tmp_dir = tmp_dir_result,
            flags = flags)
        if not tmp_asset_file:
            return False
        success = _clean_and_backup_asset(
            game_info = game_info,
            asset_type = asset_type,
            asset_file = tmp_asset_file,
            locker_type = locker_type,
            skip_existing = skip_existing,
            flags = flags)
        return success and _list_assets_in_metadata(game_info, flags = flags)

# Make a part of a video file the game's video: cut between two seconds to the asset limits, backed
# up to the locker and listed in the game's metadata entry; False on any failed step
def set_game_video(
    game_info,
    video_file,
    start_seconds = 0,
    end_seconds = None,
    locker_type = None,
    flags = runoptions.CallFlags()):
    with fileops.temporary_directory(flags = flags.having(pretend_run = False)) as tmp_dir:
        if not tmp_dir:
            return False
        cut_file = paths.join_paths(tmp_dir, "video" + config.AssetType.VIDEO.cval())
        success = asset.cut_video(
            video_file = video_file,
            output_file = cut_file,
            start_seconds = start_seconds,
            end_seconds = end_seconds,
            flags = flags)
        if not success:
            gamecollection.log_game_error(game_info, "Cutting %s failed" % video_file)
            return False
        success = _clean_and_backup_asset(
            game_info = game_info,
            asset_type = config.AssetType.VIDEO,
            asset_file = cut_file,
            locker_type = locker_type,
            flags = flags)
        return success and _list_assets_in_metadata(game_info, flags = flags)

# Download every minimum asset type for one game, going on past a failure unless exiting on failure;
# False when any failed
def download_game_assets(
    game_info,
    locker_type = None,
    skip_existing = False,
    flags = runoptions.CallFlags()):
    all_downloaded = True
    for asset_type in config.AssetMinType.members():
        success = download_metadata_asset(
            game_info = game_info,
            asset_type = asset_type,
            skip_existing = skip_existing,
            locker_type = locker_type,
            flags = flags)
        if not success:
            all_downloaded = False
            if flags.exit_on_failure:
                break
    return all_downloaded

# Log the games whose assets could not be downloaded, if any
def _log_failed_games(game_names):
    if game_names:
        logger.log_error("Assets could not be downloaded for %d game(s):" % len(game_names))
        for game_name in game_names:
            logger.log_error("  %s" % game_name)

# Download every minimum asset type for each ROM game in the chosen categories and subcategories, going on
# past a failure unless exiting on failure; False after listing the games that failed
def download_all_metadata_assets(
    categories = None,
    subcategories = None,
    locker_type = None,
    skip_existing = False,
    flags = runoptions.CallFlags()):
    failed_games = []
    for game in iterate_selected_json_games(
        categories, subcategories, locker_type):
        game_info = gameinfo.GameInfo(
            game = game,
            flags = flags.having(pretend_run = False))
        success = download_game_assets(
            game_info = game_info,
            locker_type = locker_type,
            skip_existing = skip_existing,
            flags = flags)
        if not success:
            failed_games.append("%s - %s" % (game.subcategory, game.name))
            if flags.exit_on_failure:
                break
    _log_failed_games(failed_games)
    return not failed_games

############################################################

# Download one asset type for each of the games, going on past a failure unless exiting on failure;
# quits with an error after listing the games that failed
def download_metadata_asset_for_games(
    game_infos,
    asset_type,
    skip_existing = False,
    locker_type = None,
    flags = runoptions.CallFlags()):
    failed_games = []
    for game_info in game_infos:
        success = download_metadata_asset(
            game_info = game_info,
            asset_type = asset_type,
            skip_existing = skip_existing,
            locker_type = locker_type,
            flags = flags)
        if not success:
            failed_games.append("%s - %s" % (game_info.get_subcategory(), game_info.get_name()))
            if flags.exit_on_failure:
                break
    _log_failed_games(failed_games)
    if failed_games:
        logger.log_error("Download of metadata assets failed!", quit_program = True)
