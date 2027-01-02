# Imports
import os
import pathlib

# Third-party imports
import pytest

# Local imports
from heroic_helpers import add_games, read_json, write_json
from joybox import config
from joybox import environment
from joybox import fileops
from joybox import logger
from joybox import stores
from joybox.heroic import client
from joybox.heroic import library
from joybox.heroic import storegames

###########################################################
# Games of Heroic's own stores
#
# One script, run by Heroic around each of them, asks JoyBox to look after
# their saves. Heroic's settings files are real, in a home of its own.
###########################################################

GOG = config.Subcategory.COMPUTER_GOG
SCRIPTS = storegames.SCRIPT_SETTINGS


@pytest.fixture
def home(tmp_path, heroic_dir, isolated_settings):
    isolated_settings.set_value("UserData.Dirs", "game_metadata_dir", str(tmp_path / "Metadata"))
    return tmp_path


def install_gog_game(heroic_dir, install_dir, app_name = "1207"):
    install_dir.mkdir()
    write_json(heroic_dir / "gog_store/installed.json", {
        "installed": [{"appName": app_name, "install_path": str(install_dir), "version": "1.0"}]})


###########################################################
# Finding games
###########################################################

def test_the_game_the_script_names_is_found_by_its_stores_id(home, heroic_dir):
    install_gog_game(heroic_dir, home / "Blood")
    add_games(GOG, "Another (USA)", json_data = {"gog": {"appid": "99"}})
    add_games(GOG, "Blood (USA)", json_data = {"gog": {"appid": "1207"}})
    json_dir = environment.get_json_metadata_dir(config.Supercategory.ROMS, config.Category.COMPUTER, GOG)
    write_json(pathlib.Path(json_dir) / "ignores.json", ["Ignored"])

    game = storegames.find_requested_store_game("1207_gog")

    assert os.path.basename(game.json_file) == "Blood (USA).json"
    assert (game.get_install_dir(), game.get_version(), game.game_id) == (str(home / "Blood"), "1.0", "1207_gog")


@pytest.mark.parametrize("game_id", ["99_gog", "1207_nile", "1207_sideload", "_gog", "1207", ""])
def test_games_not_in_the_collection_or_not_installed_are_not_found(home, heroic_dir, game_id):
    add_games(GOG, "Not Installed (USA)", json_data = {"gog": {"appid": "99"}})
    install_gog_game(heroic_dir, home / "Blood")

    assert storegames.find_requested_store_game(game_id) is None


def test_a_game_from_another_store_is_not_heroics(home):
    assert storegames.find_installed_store_game(config.Subcategory.COMPUTER_STEAM, "220") is None


###########################################################
# Scripts
###########################################################

def write_settings(heroic_dir, name, **settings):
    write_json(heroic_dir / "GamesConfig" / (name + ".json"), {name: settings, "version": "v0"})


def read_settings(heroic_dir, name):
    return read_json(heroic_dir / "GamesConfig" / (name + ".json"))[name]


@pytest.fixture
def owned_games(heroic_dir):
    write_json(heroic_dir / "store_cache/gog_library.json", {"games": [
        {"app_name": name} for name in ("played", "mine", "inherits", "new")]})
    write_settings(heroic_dir, "played", winePrefix = "/p", **dict.fromkeys(SCRIPTS, ""))
    write_settings(heroic_dir, "mine", beforeLaunchScriptPath = "/my/script.sh", afterLaunchScriptPath = "")
    write_settings(heroic_dir, "inherits", winePrefix = "/p")
    write_json(heroic_dir / "config.json", {"defaultSettings": {"language": "en", **dict.fromkeys(SCRIPTS, "")}, "version": "v0"})


def test_heroic_runs_the_client_around_all_of_its_stores_games(home, heroic_dir, owned_games):
    client_file = storegames.get_store_client_file()

    assert storegames.write_store_scripts() is True

    assert os.access(client_file, os.X_OK)
    assert pathlib.Path(client_file).read_bytes() == pathlib.Path(client.__file__).read_bytes()
    assert read_json(heroic_dir / "config.json") == {
        "defaultSettings": {"language": "en", **dict.fromkeys(SCRIPTS, client_file)}, "version": "v0"}
    assert read_settings(heroic_dir, "played") == {"winePrefix": "/p", **dict.fromkeys(SCRIPTS, client_file)}
    assert read_settings(heroic_dir, "inherits") == {"winePrefix": "/p"}
    assert not (heroic_dir / "GamesConfig/new.json").exists()


def test_a_script_the_user_chose_stays_with_a_warning(home, heroic_dir, owned_games, monkeypatch):
    warnings = []
    monkeypatch.setattr(logger, "log_warning", warnings.append)

    assert storegames.write_store_scripts() is True
    assert storegames.write_store_scripts() is True

    assert read_settings(heroic_dir, "mine") == {
        "beforeLaunchScriptPath": "/my/script.sh", "afterLaunchScriptPath": storegames.get_store_client_file()}
    assert warnings == ["Heroic runs /my/script.sh for mine, so its saves may not be backed up"] * 2


def test_a_heroic_without_settings_gets_none(home, heroic_dir):
    assert storegames.write_store_scripts() is True

    assert not (heroic_dir / "config.json").exists()


@pytest.mark.parametrize("function", ["make_directory", "copy_file_or_directory", "mark_as_executable"])
def test_a_client_that_cannot_be_written_is_not_set(home, heroic_dir, owned_games, monkeypatch, function):
    monkeypatch.setattr(fileops, function, lambda *args, **kwargs: False)

    assert storegames.write_store_scripts() is False
    assert read_settings(heroic_dir, "played")["beforeLaunchScriptPath"] == ""


def test_the_clients_stores_are_the_ones_joybox_knows():
    assert set(client.STORE_RUNNERS) == set(library.STORE_RUNNERS.values())


@pytest.mark.parametrize("subcategory", list(library.STORE_RUNNERS))
def test_the_listed_id_keys_are_those_the_stores_use(subcategory):
    store_obj = stores.create_store(stores.find_store_class(lambda store: store.SUBCATEGORY == subcategory))

    assert storegames.STORE_ID_KEYS[subcategory] == (store_obj.get_key(), store_obj.get_install_identifier_key())
