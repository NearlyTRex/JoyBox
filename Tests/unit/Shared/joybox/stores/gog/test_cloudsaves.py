# Imports
import json
import zlib

# Third-party imports
import pytest

# Local imports
from joybox.stores.gog import cloudsaves


@pytest.fixture
def published(monkeypatch):
    # What GOG answers with: the build list, the build's manifest and the client's settings
    state = {
        "builds": {"items": [{"link": "https://gog.test/build"}]},
        "content": zlib.compress(json.dumps({"clientId": "77"}).encode()),
        "storage": {"enabled": True, "locations": []}}

    def get_remote_json(url):
        if url == cloudsaves.GOG_BUILDS_URL % "1":
            return state["builds"]
        assert url == cloudsaves.GOG_CLIENT_CONFIG_URL % "77"
        return state["storage"] and {"content": {"Windows": {"cloudStorage": state["storage"]}}}
    monkeypatch.setattr(cloudsaves.webrequests, "get_remote_json", get_remote_json)
    monkeypatch.setattr(
        cloudsaves.webrequests, "get_remote_content", lambda url: state["content"] if url == "https://gog.test/build" else None)
    return state


@pytest.mark.parametrize("location, expected", [
    ("<?INSTALL?>/Save", ["GAME_INSTALL_DIR/Save"]),
    ("<?SAVED_GAMES?>/Studio/Game", ["USER_PROFILE_DIR/Saved Games/Studio/Game"]),
    ("<?APPLICATION_DATA_LOCAL_LOW?>\\\\Studio\\\\Game", ["USER_PROFILE_DIR/AppData/LocalLow/Studio/Game"]),
    ("<?SOMEWHERE_ELSE?>/Game", []),
])
def test_gogs_save_folders_become_tokenized_paths(published, location, expected):
    published["storage"]["locations"] = [{"name": "saves", "location": location}]

    assert cloudsaves.get_cloud_save_paths("1") == expected


@pytest.mark.parametrize("answer", [
    {"builds": None},
    {"builds": {"items": []}},
    {"content": None},
    {"content": b"not compressed"},
    {"content": zlib.compress(b"{}")},
    {"storage": None},
    {"storage": {"enabled": False, "locations": [{"location": "<?INSTALL?>/Save"}]}},
])
def test_a_game_gog_publishes_nothing_for_has_no_paths(published, answer):
    published["storage"]["locations"] = [{"location": "<?INSTALL?>/Save"}]
    published.update(answer)

    assert cloudsaves.get_cloud_save_paths("1") == []
