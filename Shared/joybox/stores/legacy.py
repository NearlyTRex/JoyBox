# Imports
import types

# Local imports
from joybox import config
from joybox import logger
from joybox import webpage
from joybox import storebase
from joybox import strings

# Legacy store, offline: its API is gone, so games come from the saved JSON and backed up installers
class Legacy(storebase.StoreBase):

    TYPE = config.StoreType.LEGACY
    PLATFORM = config.Platform.COMPUTER_LEGACY_GAMES
    SUPERCATEGORY = config.Supercategory.ROMS
    CATEGORY = config.Category.COMPUTER
    SUBCATEGORY = config.Subcategory.COMPUTER_LEGACY_GAMES
    KEY = config.JSON_KEY_LEGACY
    PAGE_VIDEO_BASE_URL = "https://www.bigfishgames.com"
    PAGE_VIDEO_ENDS_WITH = "enablejsapi=1"
    IDENTIFIER_KEYS = types.MappingProxyType({
        config.StoreIdentifierType.INFO: config.JSON_KEY_STORE_APPID,
        config.StoreIdentifierType.INSTALL: config.JSON_KEY_STORE_APPID,
        config.StoreIdentifierType.LAUNCH: config.JSON_KEY_STORE_APPID,
        config.StoreIdentifierType.DOWNLOAD: config.JSON_KEY_STORE_APPID,
        config.StoreIdentifierType.ASSET: config.JSON_KEY_STORE_APPURL,
        config.StoreIdentifierType.METADATA: config.JSON_KEY_STORE_NAME,
        config.StoreIdentifierType.PAGE: config.JSON_KEY_STORE_NAME,
    })

    # Constructor
    def __init__(self):
        super().__init__()

        # Get install dir
        self.load_install_dir("UserData.Legacy", "legacy_install_dir")

    ############################################################
    # Page
    ############################################################

    # Big Fish Games page of the closest title found by searching its site in a headless browser, query stripped; None when none is close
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

        # Search the store with retries
        return self.scrape_with_retries(
            scrape_func = lambda web_driver: self._search_store_url(web_driver, identifier, verbose = verbose),
            operation_name = "Legacy store URL search for '%s'" % identifier,
            verbose = verbose,
            pretend_run = pretend_run)

    # Search Big Fish Games for the title and return the best close match's page; ScrapeFailed when the search does not load
    def _search_store_url(self, web_driver, identifier, verbose = False):

        # Get search terms
        search_terms = strings.encode_url_string(identifier.strip(), use_plus = True)

        # Load url
        success = webpage.load_url(web_driver, "https://www.bigfishgames.com/us/en/games/search.html?platform=150&language=114&search_query=" + search_terms)
        if not success:
            raise webpage.ScrapeFailed("Failed to load search URL")

        # Find the root container element
        element_search_result = webpage.wait_for_element(
            driver = web_driver,
            locator = webpage.ElementLocator({"class": "productcollection__root"}),
            verbose = verbose,
            exit_on_failure = False)
        if not element_search_result:
            return None  # No search results found, not an error

        # Score results and pick the best url
        scores_list = self._score_search_results(element_search_result, identifier, verbose = verbose)
        return self._get_best_match_url(scores_list, verbose = verbose)

    # Similarity of each titled search result to the title, as element/ratio entries
    def _score_search_results(self, element_search_result, identifier, verbose = False):

        # Score each potential title compared to the original title
        scores_list = []
        game_cells = webpage.get_element(
            parent = element_search_result,
            locator = webpage.ElementLocator({"class": "productcollection__items"}),
            all_elements = True,
            verbose = verbose,
            exit_on_failure = False)
        for game_cell in game_cells or []:
            game_title_element = webpage.get_element(
                parent = game_cell,
                locator = webpage.ElementLocator({"class": "productcollection__item-title"}),
                verbose = verbose,
                exit_on_failure = False)
            if not game_title_element:
                continue
            game_cell_text = webpage.get_element_children_text(game_title_element)
            if not game_cell_text:
                continue

            # Add comparison score
            score_entry = {}
            score_entry["element"] = game_cell
            score_entry["ratio"] = strings.get_string_similarity_ratio(identifier, game_cell_text)
            scores_list.append(score_entry)
        return scores_list

    # Link of the highest-scoring result at or above the minimum match score, query stripped; None when none has one
    def _get_best_match_url(self, scores_list, verbose = False):

        # Get the best url match among results close enough to the name
        appurl = None
        min_match_score = webpage.get_min_match_score()
        for score_entry in sorted(scores_list, key=lambda d: d["ratio"], reverse=True):
            if score_entry["ratio"] < min_match_score:
                break
            game_cell = score_entry["element"]
            game_link_element = webpage.get_element(
                parent = game_cell,
                locator = webpage.ElementLocator({"tag": "a"}),
                verbose = verbose,
                exit_on_failure = False)
            if game_link_element:
                appurl = webpage.get_element_attribute(game_link_element, "href")
                if appurl:
                    appurl = strings.strip_string_query_params(appurl)
                    break
        return appurl
