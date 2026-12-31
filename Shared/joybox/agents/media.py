# Finding games without artwork or a video, and fetching it with the person choosing.

# Local imports
from joybox import collection
from joybox import config
from joybox import environment
from joybox import gamecollection
from joybox import gameinfo
from joybox import paths
from joybox import terminal

# The most games a list names
MAX_LISTED_GAMES = 40

# Every ROM game with a JSON file that lacks an asset, on one platform or all of them
def iterate_games_missing_asset(asset_type, platform = None):
    for game_categories in gamecollection.iterate_rom_categories():
        if platform and game_categories.subcategory != platform:
            continue
        for game_name in gamecollection.find_json_game_names(*game_categories):
            asset_file = environment.get_locker_gaming_asset_file(
                game_categories.category, game_categories.subcategory, game_name, asset_type)
            if not paths.does_path_exist(asset_file):
                yield game_categories.named(game_name)

# Show the person a titled list, returning it as text for the model
def _show_list(title, lines):
    text = "\n".join([title, *("  %s" % line for line in lines)])
    terminal.say(text)
    return text

# Count the games lacking an asset on each platform, most first
def count_missing_media(context, asset):
    del context
    counts = {}
    for game in iterate_games_missing_asset(config.AssetType.from_string(asset)):
        platform = game.subcategory.val()
        counts[platform] = counts.get(platform, 0) + 1
    lines = ["%s: %d" % (platform, count) for platform, count in sorted(counts.items(), key = lambda item: -item[1])]
    return True, _show_list("Games without a %s: %d" % (asset, sum(counts.values())), lines)

# Name the games on a platform lacking an asset, up to MAX_LISTED_GAMES
def list_missing_media(context, asset, platform):
    del context
    names = [game.name for game in iterate_games_missing_asset(config.AssetType.from_string(asset), platform)]
    return True, _show_list("%s games without a %s: %d" % (platform, asset, len(names)), names[:MAX_LISTED_GAMES])

# Look for an asset for games on a platform that lack it, one game at a time with the person
# choosing from what is found, and save the choices to the local locker
def fetch_missing_media(context, asset, platform, game = None, count = 5):
    asset_type = config.AssetType.from_string(asset)
    games = list(iterate_games_missing_asset(asset_type, platform))
    if game:
        games = [missing for missing in games if game.lower() in missing.name.lower()]
    if not games:
        return True, _show_list("No matching %s games lack a %s" % (platform, asset), [])
    fetched = []
    for missing in games[:count]:
        context.take_turn()
        if collection.asset.download_metadata_asset(
            game_info = gameinfo.GameInfo(game = missing, flags = context.flags.having(pretend_run = False)),
            asset_type = asset_type,
            skip_existing = True,
            locker_type = config.LockerType.LOCAL,
            flags = context.flags):
            fetched.append(missing.name)
    title = "Saved a %s for %d of %d games; the rest were skipped or failed" % (asset, len(fetched), len(games[:count]))
    return bool(fetched), _show_list(title, fetched)
