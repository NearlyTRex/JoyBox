# Imports
import os
import pytest

# Local imports
from joybox import config, environment, gameinfo
from gameinfo_helpers import write_game


def test_the_local_and_remote_caches_are_separate(game):
    assert game.get_local_cache_dir() != game.get_remote_cache_dir()


def test_the_rom_and_save_directories_are_separate(game):
    assert game.get_local_rom_dir() != game.get_local_save_dir()


def test_a_rom_directory_is_chosen_by_locker(game):
    local = game.get_rom_dir(config.LockerType.LOCAL)

    assert local == game.get_local_rom_dir()


def test_an_explicit_remote_locker_sets_the_remote_paths(game_tree, monkeypatch):
    monkeypatch.setattr(
        environment, "get_locker_root_dir",
        lambda locker_type = None: str(game_tree["locker"] / str(locker_type)))
    built = gameinfo.GameInfo(json_file = write_game(game_tree), remote_locker_type = config.LockerType.EXTERNAL)

    assert str(config.LockerType.EXTERNAL) in built.get_rom_dir(config.LockerType.EXTERNAL)
    assert built.get_rom_dir(config.LockerType.EXTERNAL) == built.get_remote_rom_dir()
    assert built.get_rom_dir(config.LockerType.EXTERNAL) != built.get_rom_dir(config.LockerType.LOCAL)


@pytest.mark.parametrize("windows, save_type", [(True, config.SaveType.SANDBOXIE), (False, config.SaveType.WINE)])
def test_a_computer_game_saves_under_its_platform_layer(game_tree, monkeypatch, windows, save_type):
    monkeypatch.setattr(gameinfo.basics.platform_info, "is_windows_platform", lambda: windows)
    built = gameinfo.GameInfo(json_file = write_game(
        game_tree, name = "Doom", supercategory = config.Supercategory.ROMS,
        category = config.Category.COMPUTER, subcategory = config.Subcategory.COMPUTER_GOG))

    assert os.path.basename(built.get_save_dir()) == save_type.val()
