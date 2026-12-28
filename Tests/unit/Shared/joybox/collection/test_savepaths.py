# Imports
import os
import types

# Third-party imports
import pytest

# Local imports
from joybox import config
from joybox.collection import savepaths
from file_helpers import write_files


###########################################################
# Where a game's saves live
#
# The whole export and restore trips are covered with the saves; these are the
# decisions they rest on.
###########################################################

def make_game(tmp_path, category = config.Category.COMPUTER, store_paths = ()):
    return types.SimpleNamespace(
        get_name = lambda: "A Game (USA)",
        get_category = lambda: category,
        get_save_dir = lambda: str(tmp_path / "saves" / "Wine"),
        get_general_save_dir = lambda: str(tmp_path / "saves" / "General"),
        get_local_cache_dir = lambda: str(tmp_path / "cache"),
        get_store_installdir = lambda: None,
        get_store_paths = lambda: list(store_paths))


@pytest.mark.parametrize("category, expected", [
    (config.Category.COMPUTER, "saves"),
    (config.Category.NINTENDO, "saves/Wine"),
])
def test_a_computer_save_starts_at_the_folder_holding_general(tmp_path, category, expected):
    assert savepaths.get_save_root_dir(make_game(tmp_path, category)) == str(tmp_path / expected)


@pytest.mark.parametrize("name, excludes, expected", [
    ("bin/Game.EXE", (), True),
    ("icon.sys", (), False),
    ("Wine/a.dll", ("Wine",), False),
    ("WineCellar/a.dll", ("Wine",), True),
])
def test_program_files_mark_a_game_install(tmp_path, name, excludes, expected):
    write_files(tmp_path / "found", name)

    assert savepaths.is_game_install(make_game(tmp_path), str(tmp_path / "found"), excludes) is expected


def test_a_game_that_is_not_cached_has_no_cached_install(tmp_path):
    assert savepaths.find_cached_install_dir(make_game(tmp_path)) is None


def test_only_in_install_paths_are_carried_to_and_from_the_install(tmp_path):
    game_info = make_game(tmp_path, store_paths = [
        config.TOKEN_GAME_INSTALL_DIR + "/*.SAV", config.TOKEN_USER_PROFILE_DIR + "/Documents/A Game"])
    write_files(tmp_path / "cache" / "Game", "GAME.EXE", "ONE.SAV", "readme.txt")

    assert savepaths.get_install_save_paths(game_info) == [config.TOKEN_GAME_INSTALL_DIR + "/*.SAV"]
    assert savepaths.collect_install_saves(game_info) is True
    assert os.listdir(tmp_path / "saves" / "General" / "GameData") == ["ONE.SAV"]


def test_a_console_game_has_no_install_saves(tmp_path):
    game_info = make_game(tmp_path, config.Category.NINTENDO, [config.TOKEN_GAME_INSTALL_DIR + "/*.SAV"])

    assert savepaths.get_cached_install_saves(game_info) == []
    assert savepaths.restore_install_saves(game_info) is True
