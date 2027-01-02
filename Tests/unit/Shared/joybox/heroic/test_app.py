# Third-party imports
import pytest

# Local imports
from heroic_helpers import write_json
from joybox import config
from joybox.heroic import app


###########################################################
# Heroic's files and commands
#
# Heroic owns the installs of the stores it runs. Its records say where a game
# is, and its prefix is where the game saves.
###########################################################

def test_a_native_install_keeps_its_own_config(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))

    assert app.get_config_dir() == str(tmp_path / "config" / "heroic")


@pytest.mark.parametrize("runner, name, records", [
    ("legendary", "legendaryConfig/legendary/installed.json", {"game": {"install_path": "/games/G"}}),
    ("gog", "gog_store/installed.json", {"installed": [{"appName": "game", "install_path": "/games/G"}]}),
    ("nile", "nile_config/nile/installed.json", [{"id": "game", "path": "/games/G"}]),
])
def test_each_runners_records_name_the_install_folder(heroic_dir, runner, name, records):
    assert app.get_installed_game_dir(runner, "game") == ""

    write_json(heroic_dir / name, records)

    assert app.get_installed_game_dir(runner, "game") == "/games/G"
    assert app.get_installed_game_dir(runner, "other") == ""


@pytest.mark.parametrize("record, expected", [
    ({"version": "1.0", "buildId": "7", "installedDLCs": ["a"]}, "1.0 7 ['a']"),
    ({"version": "1.0", "installedDLCs": []}, "1.0"),
])
def test_the_installed_version_changes_with_the_build_and_dlc(heroic_dir, record, expected):
    assert app.get_installed_game_version("gog", "game") == ""

    write_json(heroic_dir / "gog_store/installed.json", {"installed": [{"appName": "game", **record}]})

    assert app.get_installed_game_version("gog", "game") == expected


def test_the_games_own_prefix_beats_the_default_and_the_shared_one(tmp_path, heroic_dir):
    assert app.get_wine_prefix_dir("game") == str(tmp_path / "Games/Heroic/Prefixes/shared")

    write_json(heroic_dir / "config.json", {"defaultSettings": {"winePrefix": "/default"}})
    assert app.get_wine_prefix_dir("game") == "/default"

    write_json(heroic_dir / "GamesConfig/game.json", {"game": {"winePrefix": "~/own"}, "version": "v0"})
    assert app.get_wine_prefix_dir("game") == str(tmp_path / "own")


@pytest.mark.parametrize("wine_type, expected", [
    ("proton", "/p/pfx/drive_c/users/steamuser"),
    ("wine", "/p/drive_c/users/player"),
])
def test_the_folders_in_use_follow_the_kind_of_wine(heroic_dir, monkeypatch, wine_type, expected):
    monkeypatch.setattr(app.getpass, "getuser", lambda: "player")
    write_json(heroic_dir / "config.json", {"defaultSettings": {"winePrefix": "/p", "wineVersion": {"type": wine_type}}})
    translation_map = {config.TOKEN_USER_PROFILE_DIR: [], config.TOKEN_USER_PUBLIC_DIR: []}

    app.add_prefix_folders(translation_map, "game")

    assert app.get_active_prefix_folders("game")[config.TOKEN_USER_PROFILE_DIR] == expected
    assert translation_map[config.TOKEN_USER_PROFILE_DIR][0] == expected
    assert len(translation_map[config.TOKEN_USER_PROFILE_DIR]) == 2


def test_a_prefix_adds_its_wine_and_proton_folders(heroic_dir):
    write_json(heroic_dir / "config.json", {"defaultSettings": {"winePrefix": "/p"}})
    translation_map = {config.TOKEN_USER_PROFILE_DIR: [], config.TOKEN_USER_PUBLIC_DIR: []}

    app.add_prefix_folders(translation_map, "game")

    assert "/p/pfx/drive_c/users/steamuser" in translation_map[config.TOKEN_USER_PROFILE_DIR]
    assert translation_map[config.TOKEN_USER_PUBLIC_DIR] == [
        "/p/drive_c/users/Public", "/p/pfx/drive_c/users/Public"]


@pytest.mark.parametrize("output, is_open", [("org.other\ncom.heroicgameslauncher.hgl\n", True), ("org.other\n", False), (None, False)])
def test_heroic_is_open_when_its_flatpak_runs(monkeypatch, output, is_open):
    monkeypatch.setattr(app.systemtools, "get_flatpak_tool", lambda: "flatpak")
    monkeypatch.setattr(app.command, "run_output_command", lambda cmd: output)

    assert app.is_open() is is_open


###########################################################
# Where Heroic puts games and what it runs them with
###########################################################

def test_heroics_folders_are_the_ones_set_in_it(heroic_dir, tmp_path):
    assert app.get_games_dir() == str(tmp_path / "Games/Heroic")
    assert app.get_prefixes_dir() == str(tmp_path / "Games/Heroic/Prefixes")

    write_json(heroic_dir / "config.json", {"defaultSettings": {
        "defaultInstallPath": "/games", "defaultWinePrefix": "/prefixes"}})

    assert (app.get_games_dir(), app.get_prefixes_dir()) == ("/games", "/prefixes")


@pytest.mark.parametrize("wine_version, expected", [
    ({"type": "proton", "bin": "/p/proton"}, "/p/proton"), ({"type": "wine", "bin": "/w/wine"}, ""), (None, "")])
def test_only_a_proton_version_has_a_proton_program(heroic_dir, wine_version, expected):
    write_json(heroic_dir / "config.json", {"defaultSettings": {"wineVersion": wine_version}})

    assert app.get_proton_program("joybox-a") == expected
