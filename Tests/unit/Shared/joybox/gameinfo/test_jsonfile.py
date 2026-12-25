# Imports
import os

# Local imports
from joybox import gameinfo
from gameinfo_helpers import GAME, write_game


def test_the_json_file_is_remembered(game, game_tree):
    assert game.get_json_file().endswith(GAME + ".json")
    assert os.path.exists(game.get_json_file())


###########################################################
# Values
###########################################################

def test_a_value_is_read(game_tree):
    built = gameinfo.GameInfo(json_file = write_game(game_tree, {"appname": "Chrono Trigger"}))

    assert built.get_value("appname") == "Chrono Trigger"


def test_a_missing_value_falls_back(game):
    assert game.get_value("absent") is None
    assert game.get_value("absent", "fallback") == "fallback"


def test_a_subvalue_is_read(game_tree):
    built = gameinfo.GameInfo(json_file = write_game(game_tree, {"steam": {"appid": "12345"}}))

    assert built.get_subvalue("steam", "appid") == "12345"


def test_a_missing_subvalue_falls_back(game):
    assert game.get_subvalue("steam", "appid") is None
    assert game.get_subvalue("steam", "appid", "fallback") == "fallback"


def test_key_presence_is_reported(game_tree):
    built = gameinfo.GameInfo(json_file = write_game(game_tree, {"steam": {"appid": "12345"}}))

    assert built.has_key("steam") is True
    assert built.has_key("gog") is False
    assert built.has_subkey("steam", "appid") is True
    assert built.has_subkey("steam", "absent") is False


def test_a_value_is_written(game):
    game.set_value("appname", "Chrono Trigger")

    assert game.get_value("appname") == "Chrono Trigger"


def test_a_subvalue_is_written(game_tree):
    built = gameinfo.GameInfo(json_file = write_game(game_tree, {"steam": {}}))
    built.set_subvalue("steam", "appid", "12345")

    assert built.get_subvalue("steam", "appid") == "12345"


def test_a_subvalue_brings_its_parent_key_with_it(game):
    # A write that landed nowhere read back exactly like one that worked.
    game.set_subvalue("steam", "appid", "12345")

    assert game.has_key("steam") is True
    assert game.get_subvalue("steam", "appid") == "12345"


def test_a_default_subvalue_still_needs_its_parent(game):
    # A default only makes sense for a store the game already has; callers
    # such as set_env_var seed the parent themselves first.
    assert game.set_default_subvalue("steam", "appid", "12345") is False
    assert game.has_key("steam") is False


def test_an_existing_subvalue_is_replaced(game_tree):
    built = gameinfo.GameInfo(json_file = write_game(game_tree, {"steam": {"appid": "old"}}))
    built.set_subvalue("steam", "appid", "new")

    assert built.get_subvalue("steam", "appid") == "new"


def test_a_sibling_subvalue_is_untouched(game_tree):
    built = gameinfo.GameInfo(
        json_file = write_game(game_tree, {"steam": {"appid": "12345", "branchid": "beta"}}))
    built.set_subvalue("steam", "appid", "99999")

    assert built.get_subvalue("steam", "branchid") == "beta"


def test_a_default_value_does_not_overwrite(game_tree):
    # Filling defaults must not undo what a scrape or the user already set.
    built = gameinfo.GameInfo(json_file = write_game(game_tree, {"appname": "Existing"}))
    built.set_default_value("appname", "Default")

    assert built.get_value("appname") == "Existing"


def test_a_default_value_fills_a_gap(game):
    game.set_default_value("appname", "Default")

    assert game.get_value("appname") == "Default"


def test_a_default_subvalue_does_not_overwrite(game_tree):
    built = gameinfo.GameInfo(json_file = write_game(game_tree, {"steam": {"appid": "12345"}}))
    built.set_default_subvalue("steam", "appid", "99999")

    assert built.get_subvalue("steam", "appid") == "12345"


def test_a_default_subvalue_fills_a_gap(game_tree):
    built = gameinfo.GameInfo(json_file = write_game(game_tree, {"steam": {"other": "x"}}))
    built.set_default_subvalue("steam", "appid", "12345")

    assert built.get_subvalue("steam", "appid") == "12345"


def test_a_default_subvalue_needs_its_key_to_exist(game):
    # Without the parent key there is nothing to fill in.
    game.set_default_subvalue("steam", "appid", "12345")

    assert game.get_subvalue("steam", "appid") is None


###########################################################
# Wrapped values
###########################################################

def test_a_wrapped_value_is_a_json_object(game_tree):
    built = gameinfo.GameInfo(json_file = write_game(game_tree, {"steam": {"appid": "12345"}}))
    wrapped = built.get_wrapped_value("steam")

    assert wrapped.get_value("appid") == "12345"


def test_a_wrapped_subvalue_is_a_json_object(game_tree):
    # This raised NameError on every call from a mistyped module reference.
    built = gameinfo.GameInfo(json_file = write_game(game_tree, {"steam": {"appid": "12345"}}))

    assert built.get_wrapped_subvalue("steam", "appid").get_data() == "12345"


def test_a_wrapped_missing_value_is_still_an_object(game):
    assert game.get_wrapped_value("absent").get_data() == {}
    assert game.get_wrapped_value("absent", "fallback").get_data() == "fallback"


def test_the_json_data_is_the_parsed_file(game_tree):
    built = gameinfo.GameInfo(json_file = write_game(game_tree, {"genre": "RPG"}))

    assert built.get_json_data().get_value("genre") == "RPG"
