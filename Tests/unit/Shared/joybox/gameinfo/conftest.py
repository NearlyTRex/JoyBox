# Imports
import os
import sys

# Third-party imports
import pytest

# Local imports
from joybox import gameinfo


@pytest.fixture
def game(game_tree):
    from gameinfo_helpers import write_game
    return gameinfo.GameInfo(json_file = write_game(game_tree))


# The helper modules beside this conftest are imported by name
_here = os.path.dirname(os.path.abspath(__file__))
if _here not in sys.path:
    sys.path.append(_here)


@pytest.fixture
def store_game(game_tree, monkeypatch):
    from gameinfo_helpers import write_game
    from storegame_helpers import FakeStore
    store = FakeStore()
    monkeypatch.setattr(
        gameinfo.identifiers.stores, "get_store_by_platform", lambda platform, **kwargs: store)
    data = {"steam": {
        "info_id": "info", "install_id": "install", "launch_id": "launch",
        "download_id": "download", "asset_id": "asset",
        "metadata_id": "metadata", "page_id": "page",
    }}
    return gameinfo.GameInfo(json_file = write_game(game_tree, data)), store
