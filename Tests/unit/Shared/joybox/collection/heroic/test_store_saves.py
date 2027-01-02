# Imports
import io
import os
import pathlib
import shutil

# Third-party imports
import pytest

# Local imports
from file_helpers import write_files
from heroic_helpers import add_games, read_json, write_json
from joybox import config
from joybox import environment
from joybox.collection import heroic, saves
from joybox.heroic import library

###########################################################
# Saves of games from Heroic's own stores
#
# What Heroic's script asks for around a game: the files and Heroic's records
# are real, and the store updates or reinstalls the game in between.
###########################################################

ROOT = config.TOKEN_GAME_INSTALL_DIR
STORES = {
    "gog": (config.Subcategory.COMPUTER_GOG, "gog", "appid"),
    "legendary": (config.Subcategory.COMPUTER_EPIC_GAMES, "epic", "appname"),
    "nile": (config.Subcategory.COMPUTER_AMAZON_GAMES, "amazon", "appid"),
}


# A game from one of Heroic's stores, installed with a program and a save it ships with
class StoreGame:

    def __init__(self, home, heroic_dir, runner):
        self.subcategory, self.store_key, id_key = STORES[runner]
        self.runner, self.heroic_dir = runner, heroic_dir
        self.install_dir = home / "Games/Heroic/Blood"
        add_games(self.subcategory, "Blood (USA)", json_data = {self.store_key: {id_key: "a1"}})
        self.json_file = environment.get_game_json_metadata_file(
            config.Supercategory.ROMS, config.Category.COMPUTER, self.subcategory, "Blood (USA)")
        self.install("1.0")

    # Put the game's files there as the store does, all new
    def install(self, version):
        shutil.rmtree(self.install_dir, ignore_errors = True)
        write_files(self.install_dir, "BLOOD.EXE", "DATA.RFF", "PLAYER.CFG")
        self.set_version(version)

    def set_version(self, version):
        install_dir = str(self.install_dir)
        file, records = {
            "gog": ("gog_store/installed.json", {"installed": [{"appName": "a1", "install_path": install_dir, "version": version}]}),
            "legendary": ("legendaryConfig/legendary/installed.json", {"a1": {"install_path": install_dir, "version": version}}),
            "nile": ("nile_config/nile/installed.json", [{"id": "a1", "path": install_dir, "version": version}]),
        }[self.runner]
        write_json(self.heroic_dir / file, records)

    # Ask for what Heroic's script does at a stage
    def request(self, stage):
        return heroic.games.launch_heroic_requested_game(
            io.BytesIO(("a1_%s %s\n" % (self.runner, stage)).encode()), config.LockerType.LOCAL)

    # Play from Heroic, writing these files
    def play(self, **files):
        assert self.request("before") is True
        for name, text in files.items():
            (self.install_dir / name.replace("_", ".")).write_text(text)
        assert self.request("after") is True

    def read(self, name):
        return (self.install_dir / name).read_text(encoding = "utf-8")

    def read_save_paths(self):
        return read_json(self.json_file)[self.store_key].get("paths", [])

    def list_archives(self):
        folder = pathlib.Path(environment.get_locker_gaming_saves_root_dir())
        return list(folder.rglob("*.zip"))


@pytest.fixture(params = list(STORES))
def game(request, home, heroic_dir, monkeypatch):
    monkeypatch.setattr(library, "exit_when_closed", lambda request_stream: None)
    return StoreGame(home, heroic_dir, request.param)


def test_saves_in_the_games_folder_survive_a_reinstall_by_the_store(game):
    game.play(GAME00_SAV = "level 3", PLAYER_CFG = "my keys")
    assert game.read_save_paths() == [ROOT + "/GAME00.SAV", ROOT + "/PLAYER.CFG"]

    game.install("1.0")
    assert game.request("before") is True

    assert (game.read("GAME00.SAV"), game.read("PLAYER.CFG")) == ("level 3", "my keys")
    assert game.read("DATA.RFF") == "DATA.RFF"


def test_what_an_update_changes_is_no_save_and_known_saves_stay_ones(game):
    game.play(GAME00_SAV = "level 3", PLAYER_CFG = "my keys")
    game.set_version("2.0")
    (game.install_dir / "DATA.RFF").write_text("new levels")

    game.play()

    store_game = saves.storegames.find_installed_store_game(game.subcategory, "a1")
    game_info = heroic.games.gameinfo.GameInfo(json_file = game.json_file)
    assert heroic.changes.find_changed_files(game_info, store_game) == ["GAME00.SAV", "PLAYER.CFG"]
    assert game.read_save_paths() == [ROOT + "/GAME00.SAV", ROOT + "/PLAYER.CFG"]


def test_a_reinstall_is_not_taken_for_a_save_before_it_is_played(game):
    game.play(GAME00_SAV = "level 3")
    archives = game.list_archives()
    game.install("1.0")

    assert game.request("after") is True
    assert game.list_archives() == archives


def test_an_untouched_game_backs_up_nothing(game):
    game.play()

    assert game.list_archives() == []


def test_with_cloud_sync_on_saves_are_backed_up_but_not_restored(game):
    write_json(game.heroic_dir / "GamesConfig/a1.json", {"a1": {"autoSyncSaves": True}})
    game.play(GAME00_SAV = "level 3")
    assert len(game.list_archives()) == 1

    os.remove(game.install_dir / "GAME00.SAV")
    assert game.request("before") is True
    assert not (game.install_dir / "GAME00.SAV").exists()


@pytest.mark.parametrize("function, stage", [("refresh_install_record", "before"), ("collect_changed_files", "after")])
def test_a_failed_record_or_copy_is_reported(game, monkeypatch, function, stage):
    game.play()
    (game.install_dir / "GAME00.SAV").write_text("level 3")
    monkeypatch.setattr(saves, function, lambda *args, **kwargs: False)

    assert game.request(stage) is False
