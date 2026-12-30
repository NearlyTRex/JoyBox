# Steam lookups that need no account: store pages, covers and trailers, appid
# search, SteamGridDB covers, and reading the public store page.

# Local imports
from joybox import config
from joybox import containers
from joybox import datautils
from joybox import image
from joybox import logger
from joybox import modules
from joybox import webrequests
from joybox import programs
from joybox import runoptions
from joybox import serialization
from joybox import settings
from joybox import strings
from joybox import webpage

# The store page URL for an appid; None when it is unreachable
def get_steam_page(appid):
    url = "https://store.steampowered.com/app/%s" % appid
    if webrequests.is_url_reachable(url):
        return url
    return None

# The 600x900 library cover from the first Steam CDN that serves it; None when none does
def get_steam_cover(appid):
    for cdn_type in config.ContentDeliveryNetworkType.members():
        url = "https://cdn.%s.steamstatic.com/steam/apps/%s/library_600x900_2x.jpg" % (cdn_type.lower(), appid)
        if webrequests.is_url_reachable(url):
            return url
    return None

# Name and stream url of each trailer on the app's store page, in the page's order; empty when it has none
def get_steam_trailers(
    appid,
    flags = runoptions.CallFlags()):
    response = webrequests.get_remote_json(
        url = "https://store.steampowered.com/api/appdetails",
        params = {"appids": appid, "filters": "movies"},
        flags = flags)
    app_details = (response or {}).get(str(appid), {}).get("data") or {}
    return [
        (movie.get("name", ""), movie["hls_h264"])
        for movie in app_details.get("movies", [])
        if movie.get("hls_h264")]

# The stream url of the first trailer on the app's store page; None when it has none
def get_steam_trailer(
    appid,
    flags = runoptions.CallFlags()):
    for _, trailer_url in get_steam_trailers(appid, flags = flags):
        return trailer_url
    return None

# Entries of the SteamAppIDList CSV whose titles are highly similar to the name, each scored by similarity
def find_steam_appid_matches(
    search_name,
    flags = runoptions.CallFlags()):

    # Load appid list
    appid_list = serialization.read_csv_file(
        src = programs.get_tool_path_config_value("SteamAppIDList", "csv"),
        headers = [config.SEARCH_RESULT_KEY_ID, config.SEARCH_RESULT_KEY_TITLE],
        flags = flags)

    # Build list of matches
    search_results = []
    for entry in appid_list:
        search_result = containers.AssetSearchResult(entry)
        if strings.are_strings_highly_similar(search_name, search_result.get_title()):
            search_result.set_relevance(strings.get_string_similarity_ratio(search_name, search_result.get_title()))
            search_results.append(search_result)
    return search_results

# The best-scoring appid match, by default the best one whose store page is reachable; None when nothing matches
def find_steam_appid_match(
    search_name,
    only_active_pages = True,
    flags = runoptions.CallFlags()):

    # Get relevant matches
    search_results = find_steam_appid_matches(
        search_name = search_name,
        flags = flags)
    if len(search_results) == 0:
        return None

    # Return top search result
    ranked_results = sorted(search_results, key = lambda x: x.get_relevance(), reverse = True)
    if only_active_pages:
        for search_result in ranked_results:
            if get_steam_page(search_result.get_id()):
                return search_result
        return None
    return ranked_results[0]

# The cover or every trailer of the best appid match; empty when none is found
def find_steam_assets(
    search_name,
    asset_type,
    flags = runoptions.CallFlags()):

    # Get matching app
    app_match = find_steam_appid_match(
        search_name = search_name,
        flags = flags)
    if not app_match:
        return []

    # Get descriptions and urls
    found_assets = []
    if asset_type == config.AssetType.BOXFRONT:
        cover_url = get_steam_cover(app_match.get_id())
        if cover_url:
            found_assets.append(("%s (Steam)" % app_match.get_title(), cover_url))
    elif asset_type == config.AssetType.VIDEO:
        for trailer_name, trailer_url in get_steam_trailers(app_match.get_id(), flags = flags):
            found_assets.append(("%s (Steam) - %s" % (app_match.get_title(), trailer_name), trailer_url))

    # Build search results
    search_results = []
    for description, asset_url in found_assets:
        search_result = containers.AssetSearchResult()
        search_result.set_id(app_match.get_id())
        search_result.set_title(app_match.get_title())
        search_result.set_description(description)
        search_result.set_relevance(app_match.get_relevance())
        search_result.set_url(asset_url)
        search_results.append(search_result)
    return search_results

# Find SteamGridDB covers
def find_steam_griddb_covers(
    search_name,
    image_dimensions = None,
    image_types = None,
    flags = runoptions.CallFlags()):

    # Get client
    sgdb = _get_steamgriddb_client(search_name, flags)
    if not sgdb:
        return []

    # Build search results
    search_results = []
    for game_entry in sgdb.search_game(strings.encode_url_string(search_name, use_plus = True)):
        search_grids = sgdb.get_grids_by_gameid(game_ids=[game_entry.id])
        if datautils.is_iterable_container(search_grids):
            search_results += _get_matching_grid_results(search_name, game_entry, search_grids, image_dimensions, image_types)

    # Return search results
    return sorted(search_results, key=lambda x: x.get_relevance(), reverse = True)

# A SteamGridDB client for the configured api key, or None after logging why none could be made
def _get_steamgriddb_client(search_name, flags):

    # Get authorization info
    steamgriddb_api_key = settings.get_value("UserData.Scraping", "steamgriddb_api_key")
    if not steamgriddb_api_key:
        logger.log_error("No steamgriddb_api_key in UserData.Scraping", quit_program = flags.exit_on_failure)
        return None

    # Import steamgrid
    steamgrid = modules.import_python_module_package(
        module_path = programs.get_tool_path_config_value("PySteamGridDB", "package_dir"),
        module_name = programs.get_tool_config_value("PySteamGridDB", "package_name"))
    if not steamgrid:
        logger.log_error("PySteamGridDB is not installed", quit_program = flags.exit_on_failure)
        return None

    # Initialize client
    if flags.verbose:
        logger.log_info("Searching SteamGridDB for '%s'" % search_name)
    return steamgrid.SteamGridDB(steamgriddb_api_key)

# Search results for a game's grids whose name is close to search_name and that match the requested dimensions and types
def _get_matching_grid_results(search_name, game_entry, search_grids, image_dimensions, image_types):
    search_results = []
    for search_grid in search_grids:

        # Get grid info
        grid_id = game_entry.id
        grid_name = game_entry.name
        grid_release_date = game_entry.release_date
        grid_url = search_grid.url
        grid_width = int(search_grid.width)
        grid_height = int(search_grid.height)

        # Ignore dissimilar or unrequested images
        if not _is_requested_grid(search_name, grid_name, search_grid, image_dimensions, image_types):
            continue

        # Add search result
        search_result = containers.AssetSearchResult()
        search_result.set_id(grid_id)
        search_result.set_title(grid_name)
        search_result.set_description(f"{grid_name} ({grid_release_date})")
        search_result.set_date(grid_release_date)
        search_result.set_url(grid_url)
        search_result.set_width(grid_width)
        search_result.set_height(grid_height)
        search_result.set_relevance(strings.get_string_similarity_ratio(search_name, grid_name))
        search_results.append(search_result)
    return search_results

# Whether a grid's name is highly similar to search_name and it has the requested dimensions and image type
def _is_requested_grid(search_name, grid_name, search_grid, image_dimensions, image_types):

    # Ignore dissimilar images
    if not strings.are_strings_highly_similar(search_name, grid_name):
        return False

    # Ignore images that do not match requested dimensions
    if datautils.is_iterable_non_string(image_dimensions) and len(image_dimensions) == 2:
        requested_width, requested_height = map(int, image_dimensions)
        if int(search_grid.width) != requested_width or int(search_grid.height) != requested_height:
            return False

    # Ignore images that do not match requested types
    if datautils.is_iterable_non_string(image_types) and len(image_types) > 0:
        found_type = image.get_image_format(search_grid.url)
        if found_type and found_type not in image_types:
            return False
    return True

# Answer the store page's age gate, when it shows one
def answer_steam_age_gate(web_driver, flags = runoptions.CallFlags()):
    element_age_gate = webpage.wait_for_element(
        driver = web_driver,
        locator = webpage.ElementLocator({"id": "app_agegate"}),
        wait_time = 5,
        flags = flags.having(exit_on_failure = False))
    if not element_age_gate:
        return

    # Fill in a birth date and confirm it
    selectors = [
        webpage.get_element(
            parent = element_age_gate,
            locator = webpage.ElementLocator({"id": selector_id}),
            flags = flags.having(exit_on_failure = False))
        for selector_id in ("ageDay", "ageMonth", "ageYear")]
    if not all(selectors):
        return
    for selector, value in zip(selectors, ("1", "January", "1980"), strict = True):
        webpage.send_keys_to_element(selector, value)
    confirm_button = webpage.get_element(
        parent = element_age_gate,
        locator = webpage.ElementLocator({"id": "view_product_page_btn"}),
        flags = flags.having(exit_on_failure = False))
    if confirm_button:
        webpage.click_element(confirm_button)

# Read the release, developer, publisher and genre from the store page details
def read_steam_page_details(raw_game_details, metadata_entry):
    setters = {
        "Release Date:": lambda value: metadata_entry.set_release(strings.convert_date_string(value, "%b %d, %Y", "%Y-%m-%d")),
        "Developer:": metadata_entry.set_developer,
        "Publisher:": metadata_entry.set_publisher,
        "Genre:": lambda value: metadata_entry.set_genre(value.replace(", ", ";")),
    }
    for game_detail_line in raw_game_details.split("\n"):
        for label, setter in setters.items():
            if strings.does_string_start_with_substring(game_detail_line, label):
                setter(strings.trim_substring_from_start(game_detail_line, label).strip())
                break
