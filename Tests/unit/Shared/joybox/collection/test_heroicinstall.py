# Imports
import os
import pathlib

# Third-party imports
import pytest

# Local imports
from file_helpers import tree, write_files
from heroic_helpers import write_json
from joybox import computer
from joybox import config
from joybox import fileops
from joybox import runoptions
from joybox.collection import heroicinstall, installing, launching, savepaths, saves
from joybox.heroic import app, library, proton

###########################################################
# Installing in Heroic
#
# A game's files go in Heroic's games folder and its installer runs in the
# prefix Heroic uses for it. Proton and the locker's encryption are left out;
# the files and links are real.
###########################################################

LOCAL = config.LockerType.LOCAL


# The installer makes its folder on the C drive
@pytest.fixture
def game(add_heroic_game, fake_proton):
    fake_proton.on_run = lambda drive_dir, args: write_files(drive_dir / "Program Files/Game", "Game.exe") or 0
    return add_heroic_game()


def install(game_info, **kwargs):
    return installing.install_game(game_info, locker_type = LOCAL, **kwargs)


def test_an_install_leaves_the_files_in_heroics_folder_and_nothing_behind(game, home):
    assert installing.is_game_installed(game) is False
    assert install(game) is True

    managed_game = library.find_managed_game(game)
    assert installing.is_game_installed(game) is True
    assert managed_game.get_install_dir() == str(home / "Games/Heroic/A Game")
    assert tree(managed_game.get_install_dir()) == ["Program Files/Game/Game.exe"]
    assert not os.path.exists(managed_game.get_setup_dir())


def test_an_installed_game_is_not_installed_again(game, fake_proton):
    install(game)
    install(game)

    assert len(fake_proton.runs) == 1


def test_a_pretend_install_changes_nothing(game, home):
    assert install(game, flags = runoptions.CallFlags(pretend_run = True)) is True

    assert installing.is_game_installed(game) is False
    assert not (home / "Games/Heroic/A Game").exists()


def test_all_lockers_is_not_a_source_to_install_from(game):
    assert installing.install_game(game, locker_type = config.LockerType.ALL) is False


def test_an_installer_that_installs_nothing_fails_the_install(game, fake_proton):
    fake_proton.on_run = lambda drive_dir, args: 0

    assert install(game) is False
    assert installing.is_game_installed(game) is False


@pytest.mark.parametrize("module, function", [
    (fileops, "make_directory"), (heroicinstall.locker, "download_folder_decrypted"), (proton, "create_prefix"),
    (heroicinstall, "export_heroic_game_save"), (heroicinstall, "remove_setup_files")])
def test_a_failed_step_fails_the_install(game, monkeypatch, module, function):
    monkeypatch.setattr(module, function, lambda *args, **kwargs: False)

    assert install(game) is False
    assert installing.is_game_installed(game) is False


###########################################################
# Uninstalling
###########################################################

def test_uninstalling_removes_the_files_and_the_games_prefix(game, home):
    assert installing.uninstall_game(game) is True
    install(game)

    assert installing.uninstall_game(game) is True

    assert installing.is_game_installed(game) is False
    assert os.listdir(home / "Games/Heroic/Prefixes") == []
    assert not (home / "Games/Heroic/A Game").exists()


def test_a_prefix_the_user_chose_is_kept_without_the_games_links(game, home):
    game_id = library.find_managed_game(game).game_id
    write_json(pathlib.Path(app.get_game_settings_file(game_id)), {game_id: {"winePrefix": str(home / "mine")}})
    install(game)
    write_files(home / "mine/pfx/drive_c/Program Files/Other", "Other.exe")

    assert installing.uninstall_game(game) is True

    assert os.listdir(home / "mine/pfx/drive_c/Program Files") == ["Other"]


###########################################################
# Running
###########################################################

@pytest.mark.parametrize("folder", ["drive", "game"])
def test_the_program_is_found_on_the_c_drive_or_in_the_games_folder(game, folder):
    managed_game = library.find_managed_game(game)
    base_dir = proton.get_drive_dir(managed_game.game_id) if folder == "drive" else managed_game.get_install_dir()
    write_files(pathlib.Path(base_dir) / "Game", "PLAY.EXE")
    program = computer.Program({"cwd": config.TOKEN_HDD_MAIN_ROOT + "/game", "exe": "play.exe"})

    assert heroicinstall.find_program_file(managed_game, program) == os.path.join(base_dir, "Game/PLAY.EXE")


def test_launching_goes_through_heroic(game, monkeypatch):
    launched = []
    monkeypatch.setattr(app, "run_game", lambda runner, appname, flags: launched.append((runner, appname)) or True)

    assert launching.launch_game(game) is True
    assert launched == [("sideload", library.find_managed_game(game).game_id)]


###########################################################
# Saves
###########################################################

# The game's profile and install folder in Heroic
def get_save_folders(game_info):
    managed_game = library.find_managed_game(game_info)
    drive_dir = pathlib.Path(proton.get_drive_dir(managed_game.game_id))
    return drive_dir / "users/steamuser", pathlib.Path(managed_game.get_install_dir())


def test_saves_in_the_profile_and_the_install_folder_survive_a_reinstall(add_heroic_game, fake_proton):
    fake_proton.on_run = lambda drive_dir, args: write_files(drive_dir / "Game", "Game.exe") or 0
    game_info = add_heroic_game({"disc": {"paths": [config.TOKEN_GAME_INSTALL_DIR + "/*.sav"]}})
    install(game_info)
    profile_dir, install_dir = get_save_folders(game_info)
    write_files(profile_dir, "Documents/a.txt", "AppData/Local/Temp/junk.txt")
    write_files(install_dir / "Game", "slot.sav")

    assert installing.uninstall_game(game_info) is True
    assert install(game_info) is True
    assert saves.import_game_save(game_info) is True

    assert tree(profile_dir) == ["Documents/a.txt"]
    assert tree(install_dir) == ["Game/Game.exe", "Game/slot.sav"]


def test_the_profiles_saves_come_back_when_the_install_folder_cannot_be_told(add_heroic_game, fake_proton, monkeypatch):
    fake_proton.on_run = lambda drive_dir, args: write_files(drive_dir / "Game", "Game.exe") or 0
    game_info = add_heroic_game({"disc": {"paths": [config.TOKEN_GAME_INSTALL_DIR + "/*.sav"]}})
    install(game_info)
    profile_dir, _ = get_save_folders(game_info)
    write_files(profile_dir, "Documents/a.txt")
    assert saves.export_game_save(game_info) is True
    os.remove(profile_dir / "Documents/a.txt")
    monkeypatch.setattr(saves, "find_install_dir_under", lambda *args: None)

    assert saves.import_game_save(game_info) is True
    assert tree(profile_dir) == ["Documents/a.txt"]


def test_a_game_that_is_not_installed_has_no_saves_to_move(game):
    profile_dir, _ = get_save_folders(game)
    write_files(profile_dir, "left by a failed install.txt")

    assert saves.export_game_save(game) is True
    assert saves.import_game_save(game) is True
    assert not os.path.exists(game.get_local_save_dir())


def test_a_game_that_saved_nothing_exports_nothing(game):
    install(game)

    assert saves.export_game_save(game) is True
    assert not os.path.exists(game.get_local_save_dir())


@pytest.mark.parametrize("module, function, result", [
    (fileops, "create_temporary_directory", (False, "")), (saves, "collect_prefix_saves", False),
    (savepaths.filebulk, "smart_copy", False)])
def test_a_save_that_cannot_be_copied_fails_the_export(game, monkeypatch, module, function, result):
    install(game)
    profile_dir, _ = get_save_folders(game)
    write_files(profile_dir, "Documents/a.txt")
    monkeypatch.setattr(module, function, lambda *args, **kwargs: result)

    assert saves.export_game_save(game) is False
