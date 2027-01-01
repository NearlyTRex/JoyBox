# Third-party imports
import pytest

# Local imports
import joybox.config as config
import joybox.metadataassetcollector as metadataassetcollector


class FakeResult:
    def __init__(self, url):
        self.url = url

    def get_description(self):
        return "result " + self.url

    def get_url(self):
        return self.url


@pytest.fixture
def sources(monkeypatch):
    calls = []

    def recorder(source, results):
        def find(**kwargs):
            calls.append((source, kwargs))
            return [FakeResult(url) for url in results]
        return find

    monkeypatch.setattr(metadataassetcollector.google, "find_game_videos", recorder("videos", ["https://vid/1"]))
    monkeypatch.setattr(metadataassetcollector.steamlookups, "find_steam_assets", recorder("steam", ["https://steam/1"]))
    monkeypatch.setattr(metadataassetcollector.steamlookups, "find_steam_griddb_covers", recorder("griddb", ["https://grid/1"]))
    monkeypatch.setattr(metadataassetcollector.logger, "log_info", lambda message, **kwargs: None)
    return calls


def answer(monkeypatch, value):
    monkeypatch.setattr(metadataassetcollector.prompts, "prompt_for_value", lambda prompt: value)


###########################################################
# Source filters
###########################################################

def test_boxfront_searches_steam_and_griddb(sources):
    results = metadataassetcollector.find_metadata_assets_from_youtube("PC", "Doom (USA)", config.AssetType.BOXFRONT)
    results += metadataassetcollector.find_metadata_assets_from_steam("Doom (USA)", config.AssetType.BOXFRONT)
    results += metadataassetcollector.find_metadata_assets_from_steamgriddb("Doom (USA)", config.AssetType.BOXFRONT)

    assert [url.get_url() for url in results] == ["https://steam/1", "https://grid/1"]
    assert [source for source, kwargs in sources] == ["steam", "griddb"]
    assert all(kwargs["search_name"] == "Doom" for source, kwargs in sources)


def test_video_searches_youtube_trailers_and_steam(sources):
    results = metadataassetcollector.find_metadata_assets_from_youtube(config.Platform.COMPUTER_DISC, "Doom (USA)", config.AssetType.VIDEO)
    results += metadataassetcollector.find_metadata_assets_from_steam("Doom", config.AssetType.VIDEO)
    results += metadataassetcollector.find_metadata_assets_from_steamgriddb("Doom", config.AssetType.VIDEO)

    assert [url.get_url() for url in results] == ["https://vid/1", "https://steam/1"]
    assert sources[0][1]["game_name"] == "Doom"
    assert sources[0][1]["search_names"] == ["Doom trailer", "Doom PC gameplay"]


@pytest.mark.parametrize("platform, search_name", [
    (config.Platform.COMPUTER_STEAM, "PC"),
    (config.Platform.COMPUTER_ITCHIO_TABLETOP, "tabletop"),
    (config.Platform.SONY_PLAYSTATION, "Sony PlayStation"),
    (config.Platform.SONY_PLAYSTATION_NETWORK_PS3, "PlayStation 3"),
])
def test_a_platform_is_searched_for_without_its_store(platform, search_name):
    assert metadataassetcollector.get_platform_search_name(platform) == search_name


def test_other_asset_types_search_nothing(sources):
    assert metadataassetcollector.find_metadata_assets_from_steam("Doom", config.AssetType.LABEL) == []
    assert sources == []


###########################################################
# Manual selection
###########################################################

def test_an_index_selects_that_result(monkeypatch, sources):
    answer(monkeypatch, "1")

    assert metadataassetcollector.find_metadata_asset("PC", "Doom", config.AssetType.BOXFRONT) == "https://grid/1"


def test_a_pasted_url_is_used_directly(monkeypatch, sources):
    answer(monkeypatch, "https://custom/cover.jpg")

    assert metadataassetcollector.find_metadata_asset("PC", "Doom", config.AssetType.BOXFRONT) == "https://custom/cover.jpg"


def test_an_empty_list_asks_only_for_a_url(monkeypatch, sources):
    asked = []
    monkeypatch.setattr(metadataassetcollector.prompts, "prompt_for_value", asked.append)

    assert metadataassetcollector.find_metadata_asset("PC", "Doom", config.AssetType.LABEL) is None
    assert asked == ["Paste a custom URL (or press Enter to skip)"]


@pytest.mark.parametrize("value", ["", "9", "cover"])
def test_a_blank_or_unusable_answer_selects_nothing(monkeypatch, sources, value):
    answer(monkeypatch, value)

    assert metadataassetcollector.find_metadata_asset("PC", "Doom", config.AssetType.BOXFRONT) is None
