# Imports
import pytest

# Local imports
from joybox import gameinfo
from storegame_helpers import IDENTIFIERS


def test_the_main_store_key_comes_from_the_store(store_game):
    game, _ = store_game

    assert game.get_main_store_key() == "steam"


def test_the_main_store_type_comes_from_the_store(store_game):
    game, _ = store_game

    assert game.get_main_store_type() == "Steam"


def test_the_main_store_install_dir_comes_from_the_store(store_game):
    game, _ = store_game

    assert game.get_main_store_install_dir() == "/steam/steamapps"


@pytest.mark.parametrize("accessor", [name for name, _ in IDENTIFIERS] + [
    "get_main_store_key", "get_main_store_type", "get_main_store_install_dir"])
def test_a_platform_without_a_store_has_no_identifiers(game, monkeypatch, accessor):
    monkeypatch.setattr(
        gameinfo.identifiers.stores, "get_store_by_platform", lambda platform, **kwargs: None)

    assert getattr(game, accessor)() is None
