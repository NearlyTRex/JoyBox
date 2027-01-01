# Imports
import json
import os
import pathlib

# Third-party imports
import pytest

# Local imports
from file_helpers import tree, write_files
from joybox import config
from joybox import fileops
from joybox import gameinfo
from joybox import runoptions
from joybox.collection import heroic, installing, saves
from joybox.heroic import library

###########################################################
# Saves among a game's own files
#
# What differs from the record of an install is backed up, its paths go in the
# game's JSON, and it comes back over the fresh files of a reinstall.
###########################################################

LOCAL = config.LockerType.LOCAL
ROOT = config.TOKEN_GAME_INSTALL_DIR
SHIPPED_FILES = ("GAME.EXE", "PARTY.SAV", "DATA/MAP.DAT", "DATA/README")


# A game whose installer makes these files in C:\Game, installed; its GameInfo and that folder
@pytest.fixture
def install(add_heroic_game, fake_proton):
    def run(json_data = None, files = SHIPPED_FILES):
        fake_proton.on_run = lambda drive_dir, args: write_files(drive_dir / "Game", *files) or 0
        game_info = add_heroic_game({"disc": json_data or {}})
        assert installing.install_game(game_info, locker_type = LOCAL) is True
        return game_info, pathlib.Path(library.find_managed_game(game_info).get_install_dir()) / "Game"
    return run


# The save paths in a game's JSON file
def read_save_paths(game_info):
    return json.loads(pathlib.Path(game_info.get_json_file()).read_text(encoding = "utf-8"))["disc"].get("paths", [])


def find_changes(game_info):
    return heroic.changes.find_changed_files(game_info, library.find_managed_game(game_info))


def test_a_shipped_save_that_was_played_on_survives_a_reinstall(install):
    game_info, game_dir = install()
    (game_dir / "PARTY.SAV").write_text("level 8")
    write_files(game_dir, "SLOT1.DAT")

    assert installing.uninstall_game(game_info) is True
    assert installing.install_game(game_info, locker_type = LOCAL) is True
    assert (game_dir / "PARTY.SAV").read_text() != "level 8"
    assert saves.import_game_save(game_info) is True

    assert (game_dir / "PARTY.SAV").read_text() == "level 8"
    assert (game_dir / "SLOT1.DAT").exists()


def test_a_save_newer_than_the_backup_is_kept(install):
    game_info, game_dir = install()
    (game_dir / "PARTY.SAV").write_text("level 8")
    assert saves.export_game_save(game_info) is True
    (game_dir / "PARTY.SAV").write_text("level 9!")

    assert saves.import_game_save(game_info) is True
    assert (game_dir / "PARTY.SAV").read_text() == "level 9!"


def test_saves_come_back_when_the_games_own_folder_cannot_be_told(install):
    game_info, game_dir = install(files = ("A/A.EXE", "B/B.EXE"))
    write_files(game_dir.parent, "Game/A/one.sav")
    assert saves.export_game_save(game_info) is True
    os.remove(game_dir / "A/one.sav")

    assert saves.import_game_save(game_info) is True
    assert (game_dir / "A/one.sav").exists()
    assert read_save_paths(game_info) == []


###########################################################
# What counts as a save
###########################################################

def test_an_untouched_game_has_no_changes(install):
    game_info, _ = install()

    assert find_changes(game_info) == []


def test_programs_logs_the_emulator_and_huge_files_are_no_saves(install, monkeypatch):
    game_info, game_dir = install()
    monkeypatch.setattr(heroic.changes, "MAX_SAVE_SIZE", 20)
    write_files(game_dir, "PATCH.EXE", "debug.LOG")
    write_files(game_dir.parent, "Emulator/dosbox-x.exe", "Emulator/state.dat", "dosbox_game.conf")
    (game_dir / "cache.dat").write_text("x" * 21)
    (game_dir / "a.sav").write_text("x")

    assert find_changes(game_info) == ["Game/a.sav"]


def test_scummvms_saves_are_left_to_their_own_folder(install, monkeypatch):
    game_info, game_dir = install()
    write_files(game_dir, "a.sav")
    monkeypatch.setattr(heroic.changes, "find_scummvm_save_dir", lambda *args: "/saves")

    assert find_changes(game_info) == []


def test_a_game_installed_before_records_gets_one_at_its_next_play(install):
    game_info, game_dir = install()
    managed_game = library.find_managed_game(game_info)
    assert heroic.changes.remove_install_record(managed_game) is True
    write_files(game_dir, "old.cfg")
    assert find_changes(game_info) == []

    assert installing.install_game(game_info, locker_type = LOCAL) is True
    write_files(game_dir, "new.cfg")

    assert find_changes(game_info) == ["Game/new.cfg"]


@pytest.mark.parametrize("function", ["record_install", "remove_install_record"])
def test_an_install_fails_when_its_record_does(add_heroic_game, fake_proton, monkeypatch, function):
    fake_proton.on_run = lambda drive_dir, args: write_files(drive_dir / "Game", "GAME.EXE") or 0
    game_info = add_heroic_game()
    monkeypatch.setattr(heroic.install, function, lambda *args, **kwargs: False)

    assert installing.install_game(game_info, locker_type = LOCAL) is False


@pytest.mark.parametrize("function", ["make_directory", "copy_file_or_directory"])
def test_a_change_that_cannot_be_copied_fails_the_backup(install, monkeypatch, tmp_path, function):
    game_info, game_dir = install(files = ("A/A.EXE", "B/B.EXE"))
    write_files(game_dir, "A/one.sav")
    managed_game = library.find_managed_game(game_info)
    monkeypatch.setattr(fileops, function, lambda *args, **kwargs: False)

    assert heroic.changes.collect_changed_files(game_info, managed_game, ["Game/A/one.sav"], str(tmp_path / "out")) is False


###########################################################
# Save paths in the JSON
###########################################################

@pytest.mark.parametrize("changed, expected", [
    (["PARTY.SAV"], ["PARTY.SAV"]),
    (["config.ini"], ["config.ini"]),
    (["a.gam", "b.GAM"], ["*.GAM", "*.gam"]),
    (["a.gam", "b.gam"], ["*.gam"]),
    (["a.sav", "b.sav"], ["a.sav", "b.sav"]),
    (["Saves/one/a.dat", "Saves/b.dat"], ["Saves"]),
    (["DATA/NEW/a.dat"], ["DATA/NEW"]),
    (["DATA/SCORES"], ["DATA/SCORES"]),
])
def test_changed_files_are_named_in_the_json(install, changed, expected):
    game_info, game_dir = install()
    for file in changed:
        (game_dir / file).parent.mkdir(parents = True, exist_ok = True)
        (game_dir / file).write_text("played")

    assert saves.export_game_save(game_info) is True
    assert read_save_paths(game_info) == [f"{ROOT}/{path}" for path in expected]


def test_files_the_json_already_names_add_nothing(install):
    game_info, game_dir = install({"paths": [ROOT + "/*.gam", ROOT + "/Saves"]})
    write_files(game_dir, "a.gam", "Saves/b.dat")

    assert saves.export_game_save(game_info) is True
    assert read_save_paths(game_info) == [ROOT + "/*.gam", ROOT + "/Saves"]


def test_a_path_removed_from_the_json_stays_out(install):
    game_info, game_dir = install()
    write_files(game_dir, "settings.ini")
    assert saves.export_game_save(game_info) is True
    json_file = pathlib.Path(game_info.get_json_file())
    json_file.write_text(json.dumps({"disc": {"paths": []}}), encoding = "utf-8")
    write_files(game_dir, "one.sav")

    game_info = gameinfo.GameInfo(json_file = str(json_file))
    assert saves.export_game_save(game_info) is True
    assert read_save_paths(game_info) == [ROOT + "/one.sav"]


def test_a_json_that_cannot_be_written_is_tried_again_and_the_save_is_kept(install, monkeypatch):
    game_info, game_dir = install()
    write_files(game_dir, "one.sav")
    with monkeypatch.context() as patch:
        patch.setattr(type(game_info), "update_json_file", lambda self, flags: False)
        assert saves.export_game_save(game_info) is True
    assert read_save_paths(game_info) == []
    assert len(os.listdir(game_info.get_local_save_dir())) == 1

    game_info = gameinfo.GameInfo(json_file = game_info.get_json_file())
    assert saves.export_game_save(game_info) is True
    assert read_save_paths(game_info) == [ROOT + "/one.sav"]


def test_a_pretend_backup_changes_neither_json_nor_record(install):
    game_info, game_dir = install()
    write_files(game_dir, "one.sav")
    record_file = pathlib.Path(heroic.changes.get_install_record_file(library.find_managed_game(game_info)))
    before = record_file.read_text(encoding = "utf-8")

    saves.export_game_save(game_info, flags = runoptions.CallFlags(pretend_run = True))

    assert read_save_paths(game_info) == []
    assert record_file.read_text(encoding = "utf-8") == before


def test_a_file_the_save_paths_cover_is_archived_once(install, tmp_path):
    game_info, game_dir = install()
    managed_game = library.find_managed_game(game_info)
    write_files(game_dir, "one.sav", "two.sav")
    write_files(tmp_path / "General/GameData", "one.sav")

    assert heroic.changes.collect_changed_files(
        game_info, managed_game, ["Game/one.sav", "Game/two.sav"], str(tmp_path)) is True
    assert tree(tmp_path / "General") == ["GameChanges/Game/two.sav", "GameData/one.sav"]


def test_a_backup_missing_changes_fails(install, monkeypatch):
    game_info, game_dir = install()
    write_files(game_dir, "one.sav")
    monkeypatch.setattr(saves, "collect_changed_files", lambda *args, **kwargs: False)

    assert saves.export_game_save(game_info) is False


def test_changes_in_an_archive_do_not_become_profile_paths(install):
    game_info, game_dir = install(files = ("A/A.EXE", "B/B.EXE"))
    write_files(game_dir, "A/one.sav")
    assert saves.export_game_save(game_info) is True

    assert saves.import_store_game_save_paths(game_info) is True
    assert read_save_paths(game_info) == []
