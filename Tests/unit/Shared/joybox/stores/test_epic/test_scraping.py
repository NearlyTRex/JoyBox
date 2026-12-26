# Third-party imports
import pytest

# Local imports
from joybox import runoptions
from joybox.stores import epic


###########################################################
# Fake store pages
#
# The store is read through a browser; a page is faked here as a tree of
# elements found by locator value, each with its text and attributes.
###########################################################

class Element:

    def __init__(self, text = None, **attrs):
        self.text = text
        self.attrs = attrs
        self.children = {}

    def add(self, name, child):
        self.children.setdefault(name, []).append(child)
        return child


class Browser:

    def __init__(self):
        self.root = Element()
        self.loaded = []
        self.load_ok = True
        self.connect_ok = True
        self.connects = 0
        self.disconnected = []


@pytest.fixture
def browser(epic_store, monkeypatch):
    fake = Browser()

    def web_connect(**kwargs):
        fake.connects += 1
        return "driver-%d" % fake.connects if fake.connect_ok else None

    def web_disconnect(web_driver, **kwargs):
        fake.disconnected.append(web_driver)
        return True

    def load_url(driver, url):
        fake.loaded.append(url)
        return fake.load_ok

    def find(parent, locator, all_elements = False):
        element = fake.root if isinstance(parent, str) else parent
        found = element.children.get(locator.by_value, [])
        if all_elements:
            return list(found)
        return found[0] if found else None

    monkeypatch.setattr(epic_store, "web_connect", web_connect)
    monkeypatch.setattr(epic_store, "web_disconnect", web_disconnect)
    monkeypatch.setattr(epic.webpage, "load_url", load_url)
    monkeypatch.setattr(epic.webpage, "wait_for_element", lambda driver, locator, **kwargs: find(driver, locator))
    monkeypatch.setattr(epic.webpage, "get_element",
        lambda parent, locator, all_elements = False, **kwargs: find(parent, locator, all_elements))
    monkeypatch.setattr(epic.webpage, "get_element_children_text", lambda element: element.text if element else None)
    monkeypatch.setattr(epic.webpage, "get_element_attribute", lambda element, name: element.attrs.get(name))
    monkeypatch.setattr(epic.webpage.datautils.time, "sleep", lambda seconds: None)
    return fake


###########################################################
# Store page search
###########################################################

CARD = epic.LOCATOR_SEARCH_CARD["css_selector"]


def add_result(browser, title, href = None):
    card = browser.root.add(CARD, Element())
    card.add(epic.LOCATOR_CARD_TITLE["css_selector"], Element(title))
    if href:
        card.add(epic.LOCATOR_CARD_LINK["css_selector"], Element(href = href))


def test_the_closest_title_gives_the_store_page(epic_store, browser):
    add_result(browser, "Hades Soundtrack", "/p/hades-soundtrack")
    add_result(browser, "Hades", "/p/hades")

    url = epic_store.get_latest_url(" Hades ")

    assert url == "https://store.epicgames.com/en-US/p/hades"
    assert browser.loaded == ["https://store.epicgames.com/en-US/browse?sortBy=relevancy&sortDir=DESC&q=Hades"]
    assert browser.disconnected == ["driver-1"]


@pytest.mark.parametrize("href", [
    "/p/hades",
    "https://store.epicgames.com/p/hades?lang=en-US",
    "https://store.epicgames.com/de/p/hades/",
])
def test_result_links_become_en_us_store_pages(epic_store, browser, href):
    add_result(browser, "Hades", href)

    assert epic_store.get_latest_url("Hades") == "https://store.epicgames.com/en-US/p/hades"


def test_search_terms_are_url_encoded(epic_store, browser):
    epic_store.get_latest_url("Tom Clancy's Rainbow Six & Co")

    assert browser.loaded[0].endswith("&q=Tom+Clancy%27s+Rainbow+Six+%26+Co")


def test_a_result_without_a_link_is_passed_over(epic_store, browser):
    add_result(browser, "Hades")
    add_result(browser, "Hades II", "/p/hades-2")

    assert epic_store.get_latest_url("Hades") == "https://store.epicgames.com/en-US/p/hades-2"


@pytest.mark.parametrize("href", [None, "/browse?tag=Action", "/p/"])
def test_no_store_page_link_gives_no_url(epic_store, browser, href):
    add_result(browser, "Hades", href)

    assert epic_store.get_latest_url("Hades") is None
    assert browser.disconnected == ["driver-1"]


def test_a_result_too_unlike_the_name_is_not_opened(epic_store, browser):
    add_result(browser, "Hades", "/p/hades")

    assert epic_store.get_latest_url("Fortnite Battle Royale") is None


@pytest.mark.parametrize("title", [
    "WRC Generations - The FIA WRC Official Game",
    "wrc generations: The FIA WRC Official Game",
    "WRC Generations \u2013 The FIA WRC Official Game",
    "WRC Generations (Deluxe Edition) and the Official Soundtrack",
])
def test_the_name_with_a_long_subtitle_gives_its_store_page(epic_store, browser, title):
    add_result(browser, "Rally Fan Pack", "/p/rally-fan-pack")
    add_result(browser, title, "/p/wrc-generations")

    assert epic_store.get_latest_url("WRC Generations") == "https://store.epicgames.com/en-US/p/wrc-generations"


def test_the_first_subtitled_result_in_store_order_wins(epic_store, browser):
    add_result(browser, "WRC Generations - The FIA WRC Official Game", "/p/wrc-generations")
    add_result(browser, "WRC Generations - Soundtrack and Extras Bundle Pack", "/p/wrc-generations-soundtrack")

    assert epic_store.get_latest_url("WRC Generations") == "https://store.epicgames.com/en-US/p/wrc-generations"


def test_a_close_title_beats_an_earlier_subtitled_one(epic_store, browser):
    add_result(browser, "Hades - Soundtrack and Extras Bundle Pack", "/p/hades-soundtrack")
    add_result(browser, "Hades", "/p/hades")

    assert epic_store.get_latest_url("Hades") == "https://store.epicgames.com/en-US/p/hades"


@pytest.mark.parametrize("title", [
    "Hadestown Collected Edition For Everyone",
    "The Hades Collected Edition For Everyone Here",
])
def test_a_longer_title_without_a_separator_is_not_taken(epic_store, browser, title):
    add_result(browser, title, "/p/other")

    assert epic_store.get_latest_url("Hades") is None


def test_the_lowest_match_score_comes_from_the_scraping_settings(epic_store, browser, isolated_settings):
    add_result(browser, "Hades II", "/p/hades-2")
    isolated_settings.set_value("UserData.Scraping", "min_match_score", "95")

    assert epic_store.get_latest_url("Hades") is None


def test_a_card_without_a_title_scores_nothing(epic_store, browser):
    add_result(browser, None, "/p/hades")

    assert epic_store.get_latest_url("Hades") is None


def test_empty_results_give_no_url(epic_store, browser):
    assert epic_store.get_latest_url("Hades") is None


@pytest.mark.parametrize("load_ok", [False, True])
def test_a_failed_search_still_disconnects(epic_store, browser, load_ok):
    browser.load_ok = load_ok

    assert epic_store.get_latest_url("Hades") is None
    assert browser.disconnected == ["driver-1"]


def test_a_failed_disconnect_keeps_the_url(epic_store, browser, monkeypatch):
    add_result(browser, "Hades", "/p/hades")
    monkeypatch.setattr(epic_store, "web_disconnect", lambda **kwargs: False)

    assert epic_store.get_latest_url("Hades") == "https://store.epicgames.com/en-US/p/hades"


def test_no_browser_gives_no_url(epic_store, browser):
    browser.connect_ok = False

    assert epic_store.get_latest_url("Hades") is None
    assert browser.loaded == []


def test_an_invalid_page_identifier_opens_no_browser(epic_store, browser):
    assert epic_store.get_latest_url("") is None
    assert browser.connects == 0


###########################################################
# Store page metadata
###########################################################

URL = "https://store.epicgames.com/en-US/p/hades"


DESCRIPTION = epic.LOCATOR_DESCRIPTION["css_selector"]


def add_genres(browser, genres):
    for genre in genres:
        browser.root.add(epic.LOCATOR_GENRE_LINKS["xpath"], Element(genre))


def add_detail(browser, text):
    browser.root.add(epic.LOCATOR_DETAIL_ROWS["xpath"], Element(text))


def test_the_description_and_details_are_read(epic_store, browser):
    browser.root.add(DESCRIPTION, Element("A rogue-like dungeon crawler."))
    add_genres(browser, ["Action", "", "Roguelite"])
    add_detail(browser, "Developer Supergiant Games")
    add_detail(browser, "Publisher Supergiant Games ")
    add_detail(browser, "Release Date 09/17/20")
    add_detail(browser, "Platform Windows")

    entry = epic_store.get_latest_metadata(URL)

    assert browser.loaded == [URL]
    assert entry.get_description() == ["A rogue-like dungeon crawler."]
    assert entry.get_genre() == "Action;Roguelite"
    assert entry.get_developer() == "Supergiant Games"
    assert entry.get_publisher() == "Supergiant Games"
    assert entry.get_release() == "2020-09-17"
    assert browser.disconnected == ["driver-1"]


def test_an_unreadable_release_date_is_left_unset(epic_store, browser):
    add_detail(browser, "Release Date ")

    assert epic_store.get_latest_metadata(URL).get_release() is None


def test_genre_links_without_text_set_none(epic_store, browser):
    add_genres(browser, ["", None])

    assert epic_store.get_latest_metadata(URL).get_genre() is None


def test_a_bare_page_gives_an_empty_entry(epic_store, browser):
    browser.root.add(DESCRIPTION, Element(""))
    add_detail(browser, None)

    entry = epic_store.get_latest_metadata(URL)

    assert entry.get_description() is None
    assert entry.get_developer() is None
    assert entry.get_release() is None


def test_a_page_that_will_not_load_is_retried_then_given_up(epic_store, browser):
    browser.load_ok = False

    assert epic_store.get_latest_metadata(URL) is None
    assert len(browser.loaded) == 3
    assert browser.disconnected == ["driver-1", "driver-2", "driver-3"]


def test_a_retry_that_succeeds_disconnects_each_browser_once(epic_store, browser, monkeypatch):
    def load_second_time(driver, url):
        browser.loaded.append(url)
        return len(browser.loaded) > 1
    monkeypatch.setattr(epic.webpage, "load_url", load_second_time)

    assert epic_store.get_latest_metadata(URL) is not None
    assert browser.disconnected == ["driver-1", "driver-2"]


def test_an_interrupted_read_still_disconnects_its_browser_once(epic_store, browser, monkeypatch):
    def load_url(driver, url):
        raise KeyboardInterrupt()
    monkeypatch.setattr(epic.webpage, "load_url", load_url)

    with pytest.raises(KeyboardInterrupt):
        epic_store.get_latest_metadata(URL)
    assert browser.disconnected == ["driver-1"]


def test_no_browser_gives_no_metadata(epic_store, browser):
    browser.connect_ok = False

    assert epic_store.get_latest_metadata(URL, flags = runoptions.CallFlags(verbose = True)) is None
    assert browser.disconnected == []


def test_no_browser_in_a_pretend_run_gives_no_metadata_without_retrying(epic_store, browser):
    browser.connect_ok = False

    assert epic_store.get_latest_metadata(URL, flags = runoptions.CallFlags(pretend_run = True)) is None
    assert browser.connects == 1


def test_an_invalid_metadata_identifier_opens_no_browser(epic_store, browser):
    assert epic_store.get_latest_metadata("") is None
    assert browser.connects == 0
