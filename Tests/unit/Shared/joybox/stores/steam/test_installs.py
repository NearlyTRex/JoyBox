# Third-party imports
import pytest

# Local imports
from joybox import config
from joybox.stores import steam


###########################################################
# Restoring
###########################################################

@pytest.fixture
def installed(steam_store, tmp_path):
    # In a second library, where its prefix is too
    library_dir = tmp_path / "library"
    game_dir = library_dir / "steamapps" / "common" / "Game"
    game_dir.mkdir(parents = True)
    (library_dir / "steamapps" / "appmanifest_220.acf").write_text('"installdir"\t"Game"')
    main_dir = tmp_path / "steam" / "steamapps"
    main_dir.mkdir()
    (main_dir / "libraryfolders.vdf").write_text('"path"\t"%s"' % library_dir)
    return game_dir


@pytest.mark.parametrize("cloud_saves", ["none", "config"])
def test_saves_steam_does_not_keep_go_back_to_the_game_and_its_prefix(steam_store, installed, cloud_saves):
    (installed / "game.exe").write_text("")
    prefix_dir = steam.get_steam_prefix_dir(str(installed.parents[2]), "220")

    assert steam_store.get_save_restore_dirs("220", cloud_saves = cloud_saves) == {
        config.TOKEN_GAME_INSTALL_DIR: str(installed),
        config.TOKEN_USER_PROFILE_DIR: prefix_dir + "/drive_c/users/steamuser",
        config.TOKEN_USER_PUBLIC_DIR: prefix_dir + "/drive_c/users/Public"}
    assert prefix_dir in steam_store.build_path_translation_map(appid = "220")[config.TOKEN_USER_REGISTRY_DIR]


@pytest.mark.parametrize("cloud_saves", ["saves", None, ""])
def test_saves_steam_keeps_or_may_keep_are_left_to_it(steam_store, installed, cloud_saves):
    assert steam_store.get_save_restore_dirs("220", cloud_saves = cloud_saves) == {}


def test_a_linux_game_gets_no_prefix(steam_store, installed):
    assert steam_store.get_save_restore_dirs("220", cloud_saves = "none") == {
        config.TOKEN_GAME_INSTALL_DIR: str(installed)}


def test_a_game_not_installed_has_nowhere_to_restore_to(steam_store):
    assert steam_store.get_save_restore_dirs("220", cloud_saves = "none") == {}
