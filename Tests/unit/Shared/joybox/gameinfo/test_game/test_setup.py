# Imports
import os
import pytest

# Local imports
from joybox import config, gameinfo
from gameinfo_helpers import CATEGORY, GAME, SUBCATEGORY, SUPERCATEGORY, write_game
from storegame_helpers import IDENTIFIERS


###########################################################
# GameInfo
#
# The object every command works through. It derives its categories from where
# its json file sits, so a path parsed wrongly gives a game the wrong platform
# and every derived path after that is wrong too.
###########################################################

###########################################################
# Construction
###########################################################

def test_a_game_is_built_from_its_json_file(game):
    assert game.get_name() == GAME


def test_the_platform_is_derived_from_the_categories(game):
    assert game.get_platform() is not None
    assert str(SUBCATEGORY) in str(game.get_platform())


def test_a_game_can_be_built_from_its_categories(game_tree):
    write_game(game_tree)
    built = gameinfo.GameInfo(
        game_supercategory = SUPERCATEGORY,
        game_category = CATEGORY,
        game_subcategory = SUBCATEGORY,
        game_name = GAME)

    assert built.get_name() == GAME


def test_a_missing_json_file_is_refused(game_tree):
    # Every command starts here, so failing loudly beats a half built object.
    with pytest.raises(FileNotFoundError):
        gameinfo.GameInfo(
            game_supercategory = SUPERCATEGORY,
            game_category = CATEGORY,
            game_subcategory = SUBCATEGORY,
            game_name = "Absent Game")


###########################################################
# Assets
###########################################################

ASSET_ACCESSORS = [
    ("get_background_asset", config.AssetType.BACKGROUND),
    ("get_boxback_asset", config.AssetType.BOXBACK),
    ("get_boxfront_asset", config.AssetType.BOXFRONT),
    ("get_label_asset", config.AssetType.LABEL),
    ("get_screenshot_asset", config.AssetType.SCREENSHOT),
    ("get_video_asset", config.AssetType.VIDEO),
]


@pytest.mark.parametrize("accessor,asset_type", ASSET_ACCESSORS)
def test_each_asset_accessor_names_its_own_type(game, accessor, asset_type):
    # A copy-pasted accessor pointing at the wrong type overwrites a different
    # asset on download.
    built = getattr(game, accessor)()

    assert built.endswith(asset_type.cval())
    assert str(asset_type) in built.replace("\\", "/").split("/")


@pytest.mark.parametrize("accessor,asset_type", ASSET_ACCESSORS)
def test_each_asset_is_named_after_the_game(game, accessor, asset_type):
    assert os.path.basename(getattr(game, accessor)()).startswith(GAME)


def test_the_asset_accessors_are_all_distinct(game):
    built = [getattr(game, accessor)() for accessor, _ in ASSET_ACCESSORS]

    assert len(set(built)) == len(ASSET_ACCESSORS)


@pytest.mark.parametrize("accessor,expected", IDENTIFIERS)
def test_each_identifier_reads_its_own_key(store_game, accessor, expected):
    # Seven near identical accessors; one reading a neighbour's key would send
    # the wrong id to the store.
    game, _ = store_game

    assert getattr(game, accessor)() == expected


def test_the_identifiers_are_all_distinct(store_game):
    game, _ = store_game
    built = [getattr(game, accessor)() for accessor, _ in IDENTIFIERS]

    assert len(set(built)) == len(IDENTIFIERS)


###########################################################
# Derived paths
###########################################################

PATH_ACCESSORS = [
    "get_local_cache_dir",
    "get_remote_cache_dir",
    "get_local_rom_dir",
    "get_remote_rom_dir",
    "get_local_save_dir",
    "get_remote_save_dir",
    "get_save_dir",
    "get_general_save_dir",
]


@pytest.mark.parametrize("accessor", PATH_ACCESSORS)
def test_every_derived_path_is_absolute(game, accessor):
    built = getattr(game, accessor)()

    assert built
    assert os.path.isabs(built)


@pytest.mark.parametrize("accessor", PATH_ACCESSORS)
def test_every_derived_path_names_the_game(game, accessor):
    assert GAME in getattr(game, accessor)()


def test_two_games_derive_different_paths(game_tree):
    first = gameinfo.GameInfo(json_file = write_game(game_tree, name = "Chrono Trigger (USA)"))
    second = gameinfo.GameInfo(json_file = write_game(game_tree, name = "Super Metroid (USA)"))

    shared = [accessor for accessor in PATH_ACCESSORS if getattr(first, accessor)() == getattr(second, accessor)()]

    assert not shared, shared
