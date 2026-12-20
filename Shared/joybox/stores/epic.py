# Imports
import types
import os

# Local imports
from joybox import config
from joybox import programs
from joybox import serialization
from joybox import logger
from joybox import settings
from joybox import jsondata
from joybox import webpage
from joybox import storebase
from joybox import storepaths
from joybox import strings
from joybox import metadataentry
from joybox import paths

# Store search and store page
STORE_SEARCH_URL = "https://store.epicgames.com/en-US/browse?sortBy=relevancy&sortDir=DESC&q="
STORE_PAGE_BASE_URL = "https://store.epicgames.com/en-US/p/"
LOCATOR_SEARCH_CARD = {"css_selector": "[data-testid='card']"}
LOCATOR_CARD_TITLE = {"css_selector": "[data-testid='card-title']"}
LOCATOR_CARD_LINK = {"css_selector": "a[href*='/p/']"}
LOCATOR_DESCRIPTION = {"css_selector": "[data-testid='ldesc']"}
LOCATOR_GENRE_LINKS = {"xpath": "//span[normalize-space()='Genres']/following-sibling::*//a"}
LOCATOR_DETAIL_ROWS = {"xpath": "//span[normalize-space()='Developer' or normalize-space()='Publisher' or normalize-space()='Release Date']/.."}

# Characters that may follow a game's name when the store title adds a subtitle or edition
TITLE_SUFFIX_SEPARATORS = ("-", ":", "–", "—", "(")

# Store page url in its en-US form for a result link, whatever locale or query it carries; None without a /p/ path
def _normalize_store_page_url(href):
    if not href or "/p/" not in href:
        return None
    slug = strings.strip_string_query_params(href).split("/p/", 1)[1].strip("/")
    return STORE_PAGE_BASE_URL + slug if slug else None

# Whether the result title is the name followed by a subtitle or edition, such as "Name - Subtitle"
def _is_title_with_suffix(identifier, title):
    name = identifier.strip()
    if not name or not title or not strings.does_string_start_with_substring(title, name):
        return False
    return title[len(name):].lstrip().startswith(TITLE_SUFFIX_SEPARATORS)

# Link of the best-scoring linked result at or above the match threshold; else the first linked
# result, in store relevance order, whose title is the name with a subtitle; None otherwise
def _find_best_result_link(scores_list):
    min_match_score = webpage.get_min_match_score()
    linked = [score_entry for score_entry in scores_list if score_entry["url"]]
    for score_entry in sorted(linked, key=lambda d: d["ratio"], reverse=True):
        if score_entry["ratio"] >= min_match_score:
            return score_entry["url"]
    for score_entry in linked:
        if score_entry["suffixed"]:
            return score_entry["url"]
    return None

# Set developer, publisher or release date from one store page detail text
def _read_detail_text(element_detail_text, metadata_entry):

    # Developer
    if strings.does_string_start_with_substring(element_detail_text, "Developer"):
        developer_text = strings.trim_substring_from_start(element_detail_text, "Developer").strip()
        metadata_entry.set_developer(developer_text)
        return

    # Publisher
    if strings.does_string_start_with_substring(element_detail_text, "Publisher"):
        published_text = strings.trim_substring_from_start(element_detail_text, "Publisher").strip()
        metadata_entry.set_publisher(published_text)
        return

    # Release
    if strings.does_string_start_with_substring(element_detail_text, "Release Date"):
        release_text = strings.trim_substring_from_start(element_detail_text, "Release Date").strip()
        release_text = strings.convert_date_string(release_text, "%m/%d/%y", "%Y-%m-%d")
        if release_text:
            metadata_entry.set_release(release_text)

# Purchase fields for one Legendary list entry, with its Windows build version
def _create_owned_game_data(entry):
    windows_asset = (entry.get("asset_infos") or {}).get("Windows") or {}
    line_appname = str(entry.get("app_name") or "")
    line_title = str(entry.get("app_title") or "")
    line_buildid = str(windows_asset.get("build_version") or config.DEFAULT_BUILDID)
    return {
        config.JSON_KEY_STORE_APPNAME: line_appname,
        config.JSON_KEY_STORE_APPURL: "",
        config.JSON_KEY_STORE_NAME: line_title,
        config.JSON_KEY_STORE_BUILDID: line_buildid
    }

# Epic store
class Epic(storebase.StoreBase):

    TYPE = config.StoreType.EPIC
    PLATFORM = config.Platform.COMPUTER_EPIC_GAMES
    SUPERCATEGORY = config.Supercategory.ROMS
    CATEGORY = config.Category.COMPUTER
    SUBCATEGORY = config.Subcategory.COMPUTER_EPIC_GAMES
    KEY = config.JSON_KEY_EPIC
    IDENTIFIER_KEYS = types.MappingProxyType({
        config.StoreIdentifierType.INFO: config.JSON_KEY_STORE_APPNAME,
        config.StoreIdentifierType.INSTALL: config.JSON_KEY_STORE_APPNAME,
        config.StoreIdentifierType.LAUNCH: config.JSON_KEY_STORE_APPNAME,
        config.StoreIdentifierType.DOWNLOAD: config.JSON_KEY_STORE_APPNAME,
        config.StoreIdentifierType.ASSET: config.JSON_KEY_STORE_APPNAME,
        config.StoreIdentifierType.METADATA: config.JSON_KEY_STORE_APPURL,
        config.StoreIdentifierType.PAGE: config.JSON_KEY_STORE_NAME,
    })
    MANIFEST_STORE = "epic"

    # Constructor
    def __init__(self):
        super().__init__()

        # Get user details
        self.username = settings.get_value("UserData.Epic", "epic_username")
        if not self.username:
            raise RuntimeError("Ini file does not have a valid username")

        # Get install dir
        self.load_install_dir("UserData.Epic", "epic_install_dir")

    ############################################################
    # Store
    ############################################################

    # The Epic username from the settings; the constructor refuses to build without one
    def get_user_name(self):
        return self.username

    # Check if store can handle installing
    def can_handle_installing(self):
        return True

    # Check if store can handle launching
    def can_handle_launching(self):
        return True

    # Check if purchases can be imported
    def can_import_purchases(self):
        return True

    # Check if purchases can be downloaded
    def can_download_purchases(self):
        return True

    ############################################################
    # Connection
    ############################################################

    # Get files the purchase listing's saved sign-in is kept in
    def get_login_files(self):
        config_dir = os.environ.get("LEGENDARY_CONFIG_PATH") or paths.join_paths(self.get_user_config_dir(), "legendary")
        return [paths.join_paths(config_dir, "user.json")]

    # Sign in through Legendary's interactive auth; True at once when already signed in
    def login(
        self,
        verbose = False,
        pretend_run = False,
        exit_on_failure = False):

        # Check if already logged in
        if self.is_logged_in():
            return True

        # Get script command
        script_cmd = programs.get_python_script_command("Legendary")
        if not script_cmd:
            return False

        # Get login command
        login_cmd = script_cmd + [
                        "auth"
        ]

        # Run login command
        return self.run_login_command(
            login_cmd = login_cmd,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)

    ############################################################
    # Page
    ############################################################

    # Store page link found by searching the Epic store in a headless browser; None when nothing matches closely
    def get_latest_url(
        self,
        identifier,
        verbose = False,
        pretend_run = False,
        exit_on_failure = False):

        # Check identifier
        if not self.is_valid_page_identifier(identifier):
            logger.log_warning("Page identifier '%s' was not valid" % identifier)
            return None

        # Connect to web
        web_driver = self.web_connect(
            headless = True,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)
        if not web_driver:
            return None

        # Search, then disconnect whatever the outcome
        try:
            return self.find_best_store_url(
                web_driver = web_driver,
                identifier = identifier,
                verbose = verbose,
                exit_on_failure = exit_on_failure)
        finally:
            self.web_disconnect(
                web_driver = web_driver,
                verbose = verbose,
                pretend_run = pretend_run,
                exit_on_failure = exit_on_failure)

    # Search the Epic store for the identifier and return the en-US page url of the closest title
    # above the match threshold, else of the first title that is the name with a subtitle; None otherwise
    def find_best_store_url(
        self,
        web_driver,
        identifier,
        verbose = False,
        exit_on_failure = False):

        # Get search terms
        search_terms = strings.encode_url_string(identifier.strip(), use_plus = True)

        # Load url
        success = webpage.load_url(web_driver, STORE_SEARCH_URL + search_terms)
        if not success:
            return None

        # Wait for the first result card
        first_card = webpage.wait_for_element(
            driver = web_driver,
            locator = webpage.ElementLocator(LOCATOR_SEARCH_CARD),
            verbose = verbose,
            exit_on_failure = exit_on_failure)
        if not first_card:
            return None

        # Score each potential title compared to the original title
        scores_list = self._score_search_results(web_driver, identifier, verbose = verbose)

        # Get the best url match among results close enough to the name
        return _find_best_result_link(scores_list)

    # Each search result card, in store order, with its page url, its title's similarity ratio to
    # the identifier and whether its title is the identifier with a subtitle
    def _score_search_results(self, web_driver, identifier, verbose = False):
        scores_list = []
        game_cards = webpage.get_element(
            parent = web_driver,
            locator = webpage.ElementLocator(LOCATOR_SEARCH_CARD),
            all_elements = True)
        for game_card in game_cards or []:

            # Get possible title
            game_title_element = webpage.get_element(
                parent = game_card,
                locator = webpage.ElementLocator(LOCATOR_CARD_TITLE),
                verbose = verbose)
            game_card_text = webpage.get_element_children_text(game_title_element)

            # Get page url
            game_link_element = webpage.get_element(
                parent = game_card,
                locator = webpage.ElementLocator(LOCATOR_CARD_LINK),
                verbose = verbose)
            game_card_url = _normalize_store_page_url(webpage.get_element_attribute(game_link_element, "href")) if game_link_element else None

            # Add comparison score
            scores_list.append({
                "url": game_card_url,
                "ratio": strings.get_string_similarity_ratio(identifier.strip(), game_card_text) if game_card_text else 0,
                "suffixed": _is_title_with_suffix(identifier, game_card_text),
            })
        return scores_list

    ############################################################
    # Purchases
    ############################################################

    # Owned games with appname, title and Windows build, from a cache under a day old or else Legendary's list
    def get_latest_purchases(
        self,
        verbose = False,
        pretend_run = False,
        exit_on_failure = False):

        # Get cache file path
        cache_dir = self.get_purchases_cache_dir()
        cache_file_purchases = paths.join_paths(cache_dir, "epic_purchases_cache.json")

        # Load from cache if available
        cached_data = self.read_purchases_cache(cache_file_purchases, "Epic", verbose = verbose)
        if cached_data is not None:
            return self.make_purchases(cached_data)

        # Get epic json
        epic_json = self._list_owned_games(verbose = verbose, exit_on_failure = exit_on_failure)
        if epic_json is None:
            return None

        # Parse output
        purchases = []
        purchases_data = []
        for entry in epic_json:
            purchase_data = _create_owned_game_data(entry)
            purchase = jsondata.JsonData(
                json_data = {},
                json_platform = self.get_platform())
            for key, value in purchase_data.items():
                purchase.set_value(key, value)
            purchases.append(purchase)
            purchases_data.append(purchase_data)

        # Save to cache
        self.write_purchases_cache(cache_dir, cache_file_purchases, purchases_data, "Epic", verbose = verbose, pretend_run = pretend_run)
        return purchases

    # Legendary's JSON list of owned games; None, logged, when it gives no list
    def _list_owned_games(self, verbose = False, exit_on_failure = False):

        # Get script command
        script_cmd = programs.get_python_script_command("Legendary")
        if not script_cmd:
            return None

        # Get list command
        list_cmd = script_cmd + [
                        "list",
            "--json"
        ]

        # Run list command
        list_output = self.run_query_command(
            cmd = list_cmd,
            verbose = verbose,
            exit_on_failure = exit_on_failure)
        if not list_output:
            logger.log_error("Unable to find epic purchases")
            return None

        # Get epic json
        epic_json = serialization.parse_json_or_none(list_output)
        if not isinstance(epic_json, list):
            logger.log_error("Unable to parse epic game list")
            logger.log_error("Received output:\n%s" % list_output)
            return None
        return epic_json

    ############################################################
    # Json
    ############################################################

    # Appname, title, version and cloud save folder from Legendary's info; None when unknown
    def fetch_latest_jsondata(
        self,
        identifier,
        branch = None,
        verbose = False,
        pretend_run = False,
        exit_on_failure = False):

        # Get game info
        del branch, pretend_run
        game_info = self._get_legendary_game_info(identifier, verbose = verbose, exit_on_failure = exit_on_failure)
        if game_info is None:
            return None

        # Build jsondata
        json_data = self.create_default_jsondata()
        json_data.set_value(config.JSON_KEY_STORE_APPNAME, identifier)
        json_data.set_value(config.JSON_KEY_STORE_NAME, str(game_info.get("title") or "").strip())
        json_data.set_value(config.JSON_KEY_STORE_BUILDID, str(game_info.get("version") or config.DEFAULT_BUILDID).strip())
        cloud_save_folder = game_info.get("cloud_save_folder")
        if cloud_save_folder:
            json_data.set_value(config.JSON_KEY_STORE_PATHS, [
                storepaths.create_tokenized_path(cloud_save_folder.strip())
            ])
        return json_data

    # The "game" section of Legendary's info json for the appname; None, logged, when unavailable
    def _get_legendary_game_info(self, identifier, verbose = False, exit_on_failure = False):

        # Get script command
        script_cmd = programs.get_python_script_command("Legendary")
        if not script_cmd:
            return None

        # Get info command
        info_cmd = script_cmd + [
                        "info", identifier,
            "--json"
        ]

        # Run info command
        info_output = self.run_query_command(
            cmd = info_cmd,
            verbose = verbose,
            exit_on_failure = exit_on_failure)
        if not info_output or "No game information available" in info_output:
            logger.log_error("Unable to find epic information for '%s'" % identifier)
            return None

        # Get epic json
        epic_json = serialization.parse_json_or_none(info_output)
        game_info = epic_json.get("game") if isinstance(epic_json, dict) else None
        if not isinstance(game_info, dict):
            logger.log_error("Unable to parse epic game information for '%s'" % identifier)
            logger.log_error("Received output:\n%s" % info_output)
            return None
        return game_info

    ############################################################
    # Metadata
    ############################################################

    # Description, genres, developer, publisher and release date scraped from the game's store page, with retries
    def get_latest_metadata(
        self,
        identifier,
        verbose = False,
        pretend_run = False,
        exit_on_failure = False):
        del exit_on_failure
        return self.scrape_latest_metadata(
            identifier = identifier,
            scrape_func = lambda web_driver: self._scrape_metadata_page(web_driver, identifier, verbose = verbose),
            store_label = "Epic",
            verbose = verbose,
            pretend_run = pretend_run)

    # Load the store page and read its description, genres and details into a metadata entry
    def _scrape_metadata_page(self, web_driver, identifier, verbose = False):

        # Load url
        self.load_scrape_page(web_driver, identifier)
        metadata_entry = metadataentry.MetadataEntry()

        # Look for game description
        game_description = self.wait_for_page_text(web_driver, LOCATOR_DESCRIPTION, verbose = verbose)
        if game_description:
            metadata_entry.set_description(game_description)

        # Look for game genres
        self._read_page_genres(web_driver, metadata_entry, verbose = verbose)

        # Look for game details
        elements_details = webpage.get_element(
            parent = web_driver,
            locator = webpage.ElementLocator(LOCATOR_DETAIL_ROWS),
            all_elements = True,
            verbose = verbose,
            exit_on_failure = False)
        for elements_detail in elements_details or []:
            element_detail_text = webpage.get_element_children_text(elements_detail)
            if element_detail_text:
                _read_detail_text(element_detail_text, metadata_entry)
        return metadata_entry

    # Set the entry's genres, joined with ";", from the links beside the page's "Genres" label
    def _read_page_genres(self, web_driver, metadata_entry, verbose = False):
        elements_game_genres = webpage.get_element(
            parent = web_driver,
            locator = webpage.ElementLocator(LOCATOR_GENRE_LINKS),
            all_elements = True,
            verbose = verbose,
            exit_on_failure = False)
        game_genres = []
        for element_game_genre in elements_game_genres or []:
            game_genre_text = webpage.get_element_children_text(element_game_genre)
            if game_genre_text:
                game_genres.append(game_genre_text)
        if game_genres:
            metadata_entry.set_genre(";".join(game_genres))

    ############################################################
