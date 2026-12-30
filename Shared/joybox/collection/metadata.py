# Local imports
from joybox import config
from joybox import logger
from joybox import environment
from joybox import fileops
from joybox import gamecollection
from joybox import gamenaming
from joybox import metadata
from joybox import metadataentry
from joybox import paths
from joybox import metadatacollector
from joybox import runoptions
from joybox import stores
from joybox import strings
from .jsondata import read_game_json_data
from .selection import iterate_selected_json_games

############################################################

# Determine if game metadata files are possible
def are_game_metadata_file_possible(
    game_supercategory):
    return game_supercategory == config.Supercategory.ROMS

############################################################

# The category's metadata file, loaded when it exists, else an empty Metadata
def load_metadata_file(metadata_file_path, flags = runoptions.CallFlags()):
    metadata_obj = metadata.Metadata()
    if paths.does_path_exist(metadata_file_path):
        metadata_obj.import_from_metadata_file(
            metadata_file = metadata_file_path,
            flags = flags)
    return metadata_obj

# Write the whole metadata file from the Metadata, replacing what was there
def write_metadata_file(
    metadata_obj,
    metadata_file_path,
    flags = runoptions.CallFlags()):
    return metadata_obj.export_to_metadata_file(
        metadata_file = metadata_file_path,
        append_existing = False,
        flags = flags)

# A new entry for the game pointing at its json file, defaulting players, coop and playable and keeping an http url
def build_new_game_entry(
    game,
    game_url = None,
    initial_data = None):

    # Get json file path
    json_file_path = environment.get_game_json_metadata_file(*game)
    json_file_path = paths.rebase_file_path(
        path = json_file_path,
        old_base_path = environment.get_game_json_metadata_root_dir(),
        new_base_path = "")

    # Create game entry
    game_entry = metadataentry.MetadataEntry()
    if isinstance(initial_data, metadataentry.MetadataEntry):
        game_entry.merge(initial_data)
    game_entry.set_supercategory(game.supercategory)
    game_entry.set_category(game.category)
    game_entry.set_subcategory(game.subcategory)
    game_entry.set_game(game.name)
    game_entry.set_platform(gamenaming.derive_game_platform_from_categories(game.subcategory))
    game_entry.set_file(json_file_path)
    if not game_entry.get_players():
        game_entry.set_players("1")
    if not game_entry.get_coop():
        game_entry.set_coop("No")
    if not game_entry.get_playable():
        game_entry.set_playable("Yes")
    if isinstance(game_url, str) and len(game_url) > 0 and game_url.startswith("http"):
        game_entry.set_url(game_url)
    return game_entry

# Add the game to its category's metadata file with default players, coop and playable values; True without writing when it is already listed
def create_game_metadata_entry(
    game,
    game_url = None,
    initial_data = None,
    flags = runoptions.CallFlags()):

    # Check categories
    if not are_game_metadata_file_possible(game.supercategory):
        return True

    # Get platform
    game_platform = gamenaming.derive_game_platform_from_categories(game.subcategory)

    # Load metadata file
    metadata_file_path = environment.get_game_metadata_file(game.category, game.subcategory)
    metadata_obj = load_metadata_file(metadata_file_path, flags = flags)
    if metadata_obj.has_game(game_platform, game.name):
        return True

    # Set game entry
    game_entry = build_new_game_entry(game, game_url, initial_data)
    metadata_obj.set_game(game_platform, game.name, game_entry)

    # Write metadata file
    write_metadata_file(
        metadata_obj = metadata_obj,
        metadata_file_path = metadata_file_path,
        flags = flags)
    return True

# The metadata file path, Metadata and entry of a listed game; None when it is not listed or keeps no metadata
def _load_listed_game_entry(
    game,
    flags = runoptions.CallFlags()):
    if not are_game_metadata_file_possible(game.supercategory):
        return None
    game_platform = gamenaming.derive_game_platform_from_categories(game.subcategory)
    metadata_file_path = environment.get_game_metadata_file(game.category, game.subcategory)
    metadata_obj = load_metadata_file(metadata_file_path, flags = flags)
    game_entry = metadata_obj.get_game(game_platform, game.name)
    if not game_entry:
        return None
    return metadata_file_path, metadata_obj, game_entry

# Match the entry's asset paths to the local locker, leaving them alone when its assets folder is
# unavailable; True when the entry's written form changed
def _sync_game_entry_assets(game_entry):
    if not paths.is_path_directory(environment.get_locker_gaming_assets_root_dir()):
        return False
    previous = metadata.format_pegasus_entry(game_entry)
    game_entry.sync_assets()
    return metadata.format_pegasus_entry(game_entry) != previous

# Match a listed game's asset paths to the local locker, rewriting the metadata file only when they changed
def sync_game_metadata_assets(
    game,
    flags = runoptions.CallFlags()):
    found = _load_listed_game_entry(game, flags)
    if not found:
        return True
    metadata_file_path, metadata_obj, game_entry = found
    if not _sync_game_entry_assets(game_entry):
        return True
    return write_metadata_file(
        metadata_obj = metadata_obj,
        metadata_file_path = metadata_file_path,
        flags = flags)

# Latest metadata from the game's store by its json identifier, or from the metadata collectors when
# there is no store or the json has no valid identifier for it
def fetch_latest_game_metadata(
    json_obj,
    game_platform,
    game_name,
    stats = None,
    flags = runoptions.CallFlags()):

    # Get store
    store_obj = stores.get_store_by_platform(
        store_platform = game_platform,
        flags = flags)

    # Get latest metadata
    identifier = json_obj.get_subvalue(store_obj.get_key(), store_obj.get_metadata_identifier_key()) if store_obj and json_obj else None
    if store_obj and store_obj.is_valid_metadata_identifier(identifier):
        return store_obj.get_latest_metadata(
            identifier = identifier,
            flags = flags)
    return metadatacollector.collect_metadata_from_all(
        game_platform = game_platform,
        game_name = game_name,
        keys_to_check = config.metadata_keys_downloadable,
        stats = stats,
        flags = flags)

# Fill the listed game's missing keys, or all keys when forced, from its store or the metadata collectors,
# match its asset paths to the local locker, and rewrite the metadata file when either applied
def update_game_metadata_entry(
    game,
    keys = None,
    force = False,
    stats = None,
    flags = runoptions.CallFlags()):

    # Check keys
    if not isinstance(keys, list) or len(keys) == 0:
        keys = config.metadata_keys_downloadable

    # Find game entry
    found = _load_listed_game_entry(game, flags)
    if not found:
        return True
    metadata_file_path, metadata_obj, game_entry = found

    # Fetch missing details
    needs_details = force or game_entry.is_missing_data(keys)
    if needs_details:
        _refresh_game_metadata_entry(
            game_entry, game,
            stats = stats,
            flags = flags)

    # Sync assets
    assets_changed = _sync_game_entry_assets(game_entry)
    if not needs_details and not assets_changed:
        return True
    return write_metadata_file(
        metadata_obj = metadata_obj,
        metadata_file_path = metadata_file_path,
        flags = flags)

# Merge the latest store or collector metadata into the game entry
def _refresh_game_metadata_entry(
    game_entry,
    game,
    stats = None,
    flags = runoptions.CallFlags()):
    json_obj = read_game_json_data(
        game = game,
        flags = flags)
    game_platform = gamenaming.derive_game_platform_from_categories(game.subcategory)
    latest_metadata = fetch_latest_game_metadata(json_obj, game_platform, game.name, stats, flags)
    if latest_metadata:
        game_entry.merge(latest_metadata)

############################################################

# Ensure the game has a metadata entry, then fill its missing keys from the store or the collectors
def build_game_metadata_entry(
    game,
    keys = None,
    force = False,
    stats = None,
    flags = runoptions.CallFlags()):

    # Log categories
    logger.log_info("Building metadata [Category: '%s', Subcategory: '%s', Name: '%s'] ..." %
        (game.category, game.subcategory, game.name))

    # Create metadata entry
    success = create_game_metadata_entry(
        game,
        flags = flags)
    if not success:
        return False

    # Update metadata entry
    return update_game_metadata_entry(
        game = game,
        keys = keys,
        force = force,
        stats = stats,
        flags = flags)

# Build the metadata entry of every JSON ROM game in the chosen categories, logging collector stats; stops at the first failure
def build_all_game_metadata_entries(
    keys = None,
    categories = None,
    subcategories = None,
    locker_type = None,
    force = False,
    flags = runoptions.CallFlags()):
    stats = metadatacollector.CollectionStats()
    success = True
    for game in iterate_selected_json_games(
        categories, subcategories, locker_type):
        success = build_game_metadata_entry(
            game = game,
            keys = keys,
            force = force,
            stats = stats,
            flags = flags)
        if not success:
            break
    stats.log_summary()
    return success

############################################################

# One HTML table row for a metadata entry, using the odd or even row template by its counter
def _render_metadata_entry_row(game_entry, game_entry_id, game_platform, metadata_counter):

    # Get entry info
    game_entry_name = game_entry.get_game()
    game_entry_natural_name = gamenaming.derive_regular_name_from_game_name(game_entry_name)
    game_entry_players = game_entry.get_players()
    game_entry_coop = game_entry.get_coop()
    game_entry_urlname = strings.encode_url_string(game_entry_natural_name, use_plus = True)
    game_entry_info = (
        game_entry_id,
        game_platform,
        game_entry_name,
        game_entry_players,
        game_entry_coop,
        game_entry_urlname,
        game_entry_urlname
    )

    # Add entry (using odd/even templates)
    if (metadata_counter % 2) == 0:
        return config.PUBLISH_HTML_ENTRY_EVEN % game_entry_info
    return config.PUBLISH_HTML_ENTRY_ODD % game_entry_info

# HTML rows for every entry of the subcategory's metadata file, numbered per platform; returns the rows and the next counter
def _render_subcategory_rows(metadata_file, metadata_counter):

    # Read metadata
    metadata_obj = metadata.Metadata()
    metadata_obj.import_from_metadata_file(metadata_file)

    # Iterate through each platform/entry
    rows = ""
    for game_platform in metadata_obj.get_sorted_platforms():
        game_entry_id = 1
        for game_entry in metadata_obj.get_sorted_entries(game_platform):
            rows += _render_metadata_entry_row(game_entry, game_entry_id, game_platform, metadata_counter)
            metadata_counter += 1
            game_entry_id += 1
    return rows, metadata_counter

# HTML rows for every metadata entry across the category's subcategories, alternating odd and even templates
def _render_category_rows(game_supercategory, game_category):

    # Set metadata counter so we can use alternating row templates
    metadata_counter = 1

    # Iterate through each subcategory for the given category
    category_rows = ""
    for game_subcategory in config.subcategory_map[game_category]:

        # Check categories
        if not are_game_metadata_file_possible(game_supercategory):
            continue

        # Get metadata file
        metadata_file = environment.get_game_metadata_file(game_category, game_subcategory)
        if not paths.is_path_file(metadata_file):
            continue

        # Add subcategory rows
        rows, metadata_counter = _render_subcategory_rows(metadata_file, metadata_counter)
        category_rows += rows
    return category_rows

# Render the category's metadata entries as an HTML table into the published metadata dir, one row per game
def publish_game_metadata_entries(
    game_supercategory,
    game_category,
    flags = runoptions.CallFlags()):

    # Add header, rows and footer
    publish_contents = config.PUBLISH_HTML_HEADER % game_category
    publish_contents += _render_category_rows(game_supercategory, game_category)
    publish_contents += config.PUBLISH_HTML_FOOTER

    # Write publish file
    success = fileops.touch_file(
        src = paths.join_paths(environment.get_game_published_metadata_root_dir(), game_category + ".html"),
        contents = publish_contents,
        encoding = None,
        flags = flags)
    return success

# Write the HTML page of each chosen ROM category, skipping categories holding none of the chosen subcategories
def publish_all_game_metadata_entries(
    categories = None,
    subcategories = None,
    flags = runoptions.CallFlags()):
    selected_categories = (config.Category.from_list(categories) if categories else config.Category.members()) or []
    selected_subcategories = config.Subcategory.from_list(subcategories) if subcategories else None
    for game_supercategory in [config.Supercategory.ROMS]:
        for game_category in selected_categories:

            # Pages cover a whole category; skip categories holding none of the selected subcategories
            if selected_subcategories and not any(sc in selected_subcategories for sc in config.subcategory_map[game_category]):
                continue

            # Publish metadata
            success = publish_game_metadata_entries(
                game_supercategory = game_supercategory,
                game_category = game_category,
                flags = flags)
            if not success:
                return False
    return True

############################################################

# (GameId, metadata_file) for each game with JSON metadata
# in the given categories, only the one named game_name when it is given
def get_metadata_games(categories, game_name = None):
    games = []
    for game_categories in categories:
        game_names = gamecollection.find_json_game_names(*game_categories)
        if game_name:
            game_names = [g for g in game_names if g == game_name]
        for name in game_names:
            metadata_file = environment.get_game_metadata_file(game_categories.category, game_categories.subcategory)
            games.append((game_categories.named(name), metadata_file))
    return games

# Build the metadata entry of each game from get_metadata_games, logging the collection
# summary at the end, or before quitting at the first failure
def build_metadata_entries_for_games(games, flags = runoptions.CallFlags()):
    stats = metadatacollector.CollectionStats()
    for game, _ in games:
        success = build_game_metadata_entry(
            game = game,
            stats = stats,
            flags = flags)
        if not success:
            stats.log_summary()
            logger.log_error(
                message = "Build of metadata file failed!",
                game_supercategory = game.supercategory,
                game_category = game.category,
                game_subcategory = game.subcategory,
                game_name = game.name,
                quit_program = True)
    stats.log_summary()
