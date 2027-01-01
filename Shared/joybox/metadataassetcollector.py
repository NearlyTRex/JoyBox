# Local imports
from joybox import config
from joybox import logger
from joybox import prompts
from joybox import gamenaming
from joybox import google
from joybox import runoptions
from joybox import steamlookups

############################################################

# What to call a platform in a search: computer stores are all PC, and others go without their store
def get_platform_search_name(game_platform):
    if game_platform == config.Platform.COMPUTER_ITCHIO_TABLETOP:
        return "tabletop"
    platform_name = str(game_platform)
    if platform_name.startswith("Computer - "):
        return "PC"
    return platform_name.rsplit(" - ", maxsplit = 1)[-1]

# YouTube videos of the game, looked for as a trailer and as gameplay on its platform; empty for any asset type but video
def find_metadata_assets_from_youtube(
    game_platform,
    game_name,
    asset_type,
    flags = runoptions.CallFlags()):

    # Only allow Video
    if asset_type != config.AssetType.VIDEO:
        return []

    # Return search results
    regular_name = gamenaming.derive_regular_name_from_game_name(game_name)
    return google.find_game_videos(
        game_name = regular_name,
        search_names = ["%s trailer" % regular_name, "%s %s gameplay" % (regular_name, get_platform_search_name(game_platform))],
        flags = flags)

############################################################

# Steam store box fronts or videos for the game; empty for other asset types
def find_metadata_assets_from_steam(
    game_name,
    asset_type,
    flags = runoptions.CallFlags()):

    # Only allow BoxFront and Video
    if asset_type not in [config.AssetType.BOXFRONT, config.AssetType.VIDEO]:
        return []

    # Build asset list
    return steamlookups.find_steam_assets(
        search_name = gamenaming.derive_regular_name_from_game_name(game_name),
        asset_type = asset_type,
        flags = flags)

############################################################

# SteamGridDB covers sized for box fronts; empty for any other asset type
def find_metadata_assets_from_steamgriddb(
    game_name,
    asset_type,
    flags = runoptions.CallFlags()):

    # Only allow BoxFront
    if asset_type != config.AssetType.BOXFRONT:
        return []

    # Return search results
    return steamlookups.find_steam_griddb_covers(
        search_name = gamenaming.derive_regular_name_from_game_name(game_name),
        image_dimensions = config.asset_boxfront_dimensions,
        image_types = config.ImageFileType.members(),
        flags = flags)

############################################################

# Candidates from YouTube, Steam and SteamGridDB, in that order
def gather_metadata_asset_candidates(
    game_platform,
    game_name,
    asset_type,
    flags = runoptions.CallFlags()):

    # Search results
    search_results = []

    # Try searching YouTube
    search_results += find_metadata_assets_from_youtube(
        game_platform = game_platform,
        game_name = game_name,
        asset_type = asset_type,
        flags = flags)

    # Try searching Steam
    search_results += find_metadata_assets_from_steam(
        game_name = game_name,
        asset_type = asset_type,
        flags = flags)

    # Try searching SteamGridDB
    search_results += find_metadata_assets_from_steamgriddb(
        game_name = game_name,
        asset_type = asset_type,
        flags = flags)
    return search_results

# Log the numbered candidate list for manual selection
def log_metadata_asset_candidates(game_platform, game_name, asset_type, search_results):
    logger.log_info("")
    logger.log_info("=" * 80)
    logger.log_info("MANUAL ASSET SELECTION REQUIRED")
    logger.log_info("Asset Type: %s" % asset_type.val())
    logger.log_info("Game/Identifier: %s" % game_name)
    logger.log_info("Platform: %s" % game_platform)
    logger.log_info("-" * 80)
    logger.log_info("Found %d possible %s asset(s):" % (len(search_results), asset_type.val()))
    for index, search_result in enumerate(search_results):
        logger.log_info("  [%d] %s" % (index, search_result.get_description()))
        logger.log_info("      URL: %s" % search_result.get_url())
    logger.log_info("=" * 80)
    logger.log_info("")

# Gather candidates from every source and have the user pick one by index or paste a URL; None when skipped
def find_metadata_asset(
    game_platform,
    game_name,
    asset_type,
    flags = runoptions.CallFlags()):

    # Show possible assets to the user
    search_results = gather_metadata_asset_candidates(
        game_platform = game_platform,
        game_name = game_name,
        asset_type = asset_type,
        flags = flags)
    log_metadata_asset_candidates(game_platform, game_name, asset_type, search_results)

    # Ask them which one they want to use
    prompt = "Paste a custom URL (or press Enter to skip)"
    if search_results:
        prompt = "Enter the index number (0-%d) of the asset to use, or paste a custom URL (or press Enter to skip)" % (len(search_results) - 1)
    value = prompts.prompt_for_value(prompt)
    if not value:
        return None

    # Get asset link
    asset_link = None
    if value.startswith("http"):
        asset_link = value
    elif value.isdigit():
        index = int(value)
        if index < len(search_results):
            asset_link = search_results[index].get_url()
        else:
            logger.log_error("There is no asset %d; the last is %d" % (index, len(search_results) - 1))

    # Return metadata
    return asset_link

############################################################
