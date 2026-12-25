# Imports
import os
import pytest

# Local imports
from joybox import config, environment, gameinfo, metadataentry
from gameinfo_helpers import CATEGORY, GAME, SUBCATEGORY, SUPERCATEGORY, write_game


def test_the_categories_come_from_the_path(game):
    assert game.get_supercategory() == SUPERCATEGORY
    assert game.get_category() == CATEGORY
    assert game.get_subcategory() == SUBCATEGORY


def test_a_game_in_another_category_derives_that_category(game_tree):
    other = config.Subcategory.NINTENDO_SNES
    path = write_game(game_tree, subcategory = other)
    built = gameinfo.GameInfo(json_file = path)

    assert built.get_subcategory() == other


def test_a_game_in_another_supercategory_derives_that_supercategory(game_tree):
    path = write_game(game_tree, supercategory = config.Supercategory.DLC)
    built = gameinfo.GameInfo(json_file = path)

    assert built.get_supercategory() == config.Supercategory.DLC


###########################################################
# Deriving categories from a path
###########################################################

def test_a_json_path_derives_its_triple(game_tree):
    path = write_game(game_tree)
    derived = gameinfo.derive_game_categories_from_file(path)

    assert derived == (SUPERCATEGORY, CATEGORY, SUBCATEGORY)


def test_a_locker_path_derives_the_same_triple(game_tree):
    path = environment.get_locker_gaming_files_dir(
        SUPERCATEGORY, CATEGORY, SUBCATEGORY, GAME)
    derived = gameinfo.derive_game_categories_from_file(
        os.path.join(path, GAME + ".zip"))

    assert derived[:2] == (SUPERCATEGORY, CATEGORY)


@pytest.mark.parametrize("category,subcategory", [
    (config.Category.NINTENDO, config.Subcategory.NINTENDO_NES),
    (config.Category.SONY, config.Subcategory.SONY_PLAYSTATION_3),
    (config.Category.MICROSOFT, config.Subcategory.MICROSOFT_XBOX),
])
def test_each_category_is_recognised(game_tree, category, subcategory):
    path = write_game(game_tree, category = category, subcategory = subcategory)
    derived = gameinfo.derive_game_categories_from_file(path)

    assert derived[1] == category
    assert derived[2] == subcategory


def test_an_unrelated_path_derives_nothing(game_tree):
    assert gameinfo.derive_game_categories_from_file("/tmp/somewhere/game.json") == \
        (None, None, None)


def test_an_invalid_path_derives_nothing():
    assert gameinfo.derive_game_categories_from_file(None) == (None, None, None)


def test_a_path_with_no_subcategory_derives_nothing(game_tree):
    shallow = os.path.join(
        str(game_tree["json"]), str(SUPERCATEGORY), str(CATEGORY), "game.json")

    assert gameinfo.derive_game_categories_from_file(shallow) == (None, None, None)


###########################################################
# Metadata
###########################################################

def test_a_game_without_metadata_is_not_valid(game):
    # Validity means the collection knows something about the game.
    assert game.has_metadata() is False
    assert game.is_valid() is False


def test_metadata_makes_a_game_valid(game):
    entry = metadataentry.MetadataEntry()
    entry.set_value("genre", "RPG")
    game.set_metadata(entry)

    assert game.has_metadata() is True
    assert game.is_valid() is True


def test_a_metadata_value_is_read(game):
    entry = metadataentry.MetadataEntry()
    entry.set_value("genre", "RPG")
    game.set_metadata(entry)

    assert game.get_metadata_value("genre") == "RPG"


def test_a_metadata_value_is_written(game):
    game.set_metadata(metadataentry.MetadataEntry())
    game.set_metadata_value("genre", "RPG")

    assert game.get_metadata_value("genre") == "RPG"


def test_a_metadata_value_without_metadata_is_nothing(game):
    assert game.get_metadata_value("genre") is None


def test_writing_a_metadata_value_without_metadata_is_refused(game):
    assert game.set_metadata_value("genre", "RPG") is False


def test_a_non_entry_is_not_metadata(game):
    # The key can hold anything; only a real entry counts.
    game.set_value(config.JSON_KEY_METADATA, {"genre": "RPG"})

    assert game.has_metadata() is False
    assert game.get_metadata() is None
