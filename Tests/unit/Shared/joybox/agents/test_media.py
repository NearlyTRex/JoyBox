# Third-party imports
import pytest

# Local imports
from joybox import config, runoptions
from joybox.agents import functions, limits, media


###########################################################
# Missing media
###########################################################

@pytest.fixture
def library(monkeypatch):
    state = {"games": {"Steam": ["Doom (USA)", "Quake (USA)", "Zork (USA)"], "GOG": ["Myst (USA)"]}, "present": set(), "fetched": [], "fails": set()}
    monkeypatch.setattr(media.gamecollection, "find_json_game_names", lambda supercategory, category, subcategory: state["games"].get(subcategory.val(), []))
    monkeypatch.setattr(media.environment, "get_locker_gaming_asset_file", lambda category, subcategory, name, asset_type: name)
    monkeypatch.setattr(media.paths, "does_path_exist", lambda path: path in state["present"])
    monkeypatch.setattr(media.gameinfo, "GameInfo", lambda game, flags: game)

    def download_metadata_asset(game_info, asset_type, skip_existing, locker_type, flags):
        state["fetched"].append((game_info.name, asset_type, skip_existing, locker_type))
        return game_info.name not in state["fails"]

    monkeypatch.setattr(media.collection.asset, "download_metadata_asset", download_metadata_asset)
    return state


@pytest.fixture
def context():
    return functions.ToolContext(sites = ("a.example",), limiter = limits.SiteLimiter(10), flags = runoptions.CallFlags())


def fetch(context, **arguments):
    return functions.call_function("fetch_missing_media", context, {"asset": "Video", "platform": "Steam", **arguments})


def test_missing_media_is_counted_by_platform(library, context):
    library["present"] = {"Doom (USA)"}
    succeeded, text = functions.call_function("count_missing_media", context, {"asset": "Video"})

    assert succeeded is True
    assert text == "Games without a Video: 3\n  Steam: 2\n  GOG: 1"


def test_missing_media_is_listed_for_a_platform(library, context):
    _, text = functions.call_function("list_missing_media", context, {"asset": "Label", "platform": "GOG"})

    assert text == "GOG games without a Label: 1\n  Myst (USA)"


def test_fetching_saves_to_the_local_locker_only(library, context):
    succeeded, text = fetch(context, count = 2)

    assert succeeded is True
    assert library["fetched"] == [
        (name, config.AssetType.VIDEO, True, config.LockerType.LOCAL) for name in ("Doom (USA)", "Quake (USA)")]
    assert text.startswith("Saved a Video for 2 of 2 games")


def test_fetching_takes_a_turn_at_the_sites_for_each_game(library, context):
    fetch(context)

    assert context.limiter.requests == 3


def test_one_game_can_be_named_loosely(library, context):
    fetch(context, game = "quake")

    assert [name for name, *_ in library["fetched"]] == ["Quake (USA)"]


def test_skipped_games_are_reported(library, context):
    library["fails"] = {"Doom (USA)"}
    succeeded, text = fetch(context, count = 1)

    assert succeeded is False
    assert "0 of 1" in text


def test_nothing_missing_fetches_nothing(library, context):
    succeeded, text = fetch(context, game = "Halo")

    assert succeeded is True
    assert "No matching Steam games" in text
    assert library["fetched"] == []
