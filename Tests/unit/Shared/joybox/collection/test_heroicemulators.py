# Imports
import os
import pathlib

# Third-party imports
import pytest

# Local imports
from file_helpers import tree, write_files
from joybox import chd
from joybox import computer
from joybox import config
from joybox import fileops
from joybox import programs
from joybox import programsetup
from joybox import serialization
from joybox.collection import heroicemulators, heroicgames, installing, saves
from joybox.heroic import library, proton

###########################################################
# DOS, Windows 3.1 and ScummVM games in Heroic
#
# Each has its own copy of the emulator in its folder. The emulators are
# stand-ins, Proton and the disc mounts are left out, and the rest is real.
###########################################################

LOCAL = config.LockerType.LOCAL
DOS_ROOT = config.TOKEN_DOS_MAIN_ROOT + "/C"
DISC_ROOT = config.TOKEN_DISC_MAIN_ROOT


@pytest.fixture(autouse = True)
def discs(monkeypatch):
    monkeypatch.setattr(
        chd, "mount_disc_chd",
        lambda chd_file, mount_dir, flags: write_files(pathlib.Path(mount_dir), "INSTALL.EXE", "data/big.dat") or True)
    monkeypatch.setattr(chd, "unmount_disc_chd", lambda chd_file, mount_dir, flags: True)


# The emulators JoyBox has downloaded
@pytest.fixture(autouse = True)
def emulators(home, monkeypatch):
    emulators_dir = home / "Emulators"
    write_files(emulators_dir / "DosBoxX/windows", "dosbox-x.exe", "drivez/a.txt")
    write_files(emulators_dir / "ScummVM/windows", "scummvm.exe")
    monkeypatch.setattr(programs.environment, "get_emulators_root_dir", lambda: str(emulators_dir))
    return emulators_dir


# Adds a disc game with these launch programs and setup; its GameInfo
@pytest.fixture
def add_game(add_heroic_game):
    def add(launch, setup = None, files = ("A Game (USA).chd",)):
        return add_heroic_game({"disc": {"launch": launch, "setup": setup or {}}}, files)
    return add


def install(game_info):
    return installing.install_game(game_info, locker_type = LOCAL)


def get_install_dir(game_info):
    return pathlib.Path(library.find_managed_game(game_info).get_install_dir())


# The commands a DOSBox-X file of the game's runs
def read_commands(game_info, file_name):
    text = (get_install_dir(game_info) / file_name).read_text(encoding = "utf-8")
    return text.split("[autoexec]\n")[1].splitlines()


DOS_PROGRAM = {"cwd": DOS_ROOT + "/GAME", "exe": "PLAY.EXE", "args": ["/S"], "is_dos": True}
DOS_INSTALLER = {"cwd": DISC_ROOT, "exe": "INSTALL.EXE", "args": ["C:"], "is_dos": True, "serial": "123"}
COPY_STEP = {"type": "copy", "from": DISC_ROOT + "/data", "to": DOS_ROOT + "/GAME"}
SCUMM_STEP = {"type": "copy", "from": DISC_ROOT + "/data", "to": config.TOKEN_SCUMM_MAIN_ROOT}


###########################################################
# Installing
###########################################################

def test_a_dos_installer_runs_in_the_games_own_dosbox(add_game, fake_proton):
    game_info = add_game([DOS_PROGRAM], {"install": [DOS_INSTALLER]}, ("A Game (USA) (Disc 1).chd", "A Game (USA) (Disc 2).chd"))
    assert install(game_info) is True

    install_dir = get_install_dir(game_info)
    assert fake_proton.runs == [[
        str(install_dir / "Emulator/dosbox-x.exe"), "-fastlaunch", "-conf", "..\\dosbox.conf", "-conf", "..\\dosbox_setup.conf"]]
    assert sorted(os.listdir(install_dir / "MS-DOS/D")) == ["disc01.chd", "disc02.chd"]
    assert (install_dir / "Emulator/drivez/a.txt").is_file()


def test_the_installer_sees_the_games_drives(add_game):
    game_info = add_game([DOS_PROGRAM], {"install": [DOS_INSTALLER]})
    install(game_info)

    assert read_commands(game_info, "dosbox_setup.conf") == [
        "@ECHO OFF", 'MOUNT C "..\\MS-DOS\\C"', 'IMGMOUNT d "..\\MS-DOS\\D\\disc01.chd" -t iso',
        "d:", "CD \\", "INSTALL.EXE C:", "EXIT"]


@pytest.mark.parametrize("program, template_setting", [
    (DOS_PROGRAM, None), ({**DOS_PROGRAM, "is_dos": False, "is_win31": True}, "memsize")])
def test_the_settings_come_from_the_template_and_fill_the_screen(add_game, program, template_setting):
    game_info = add_game([program], {"preinstall": [COPY_STEP]})
    assert install(game_info) is True

    settings = (get_install_dir(game_info) / "dosbox.conf").read_text(encoding = "utf-8")
    assert "fullscreen = true" in settings
    assert config.TOKEN_EMULATOR_SETUP_ROOT not in settings
    assert template_setting is None or template_setting in settings


def test_the_screen_is_not_filled_while_installing(add_game, fake_proton):
    game_info = add_game([DOS_PROGRAM], {"install": [DOS_INSTALLER]})
    seen = []
    fake_proton.on_run = lambda drive_dir, args: seen.append((get_install_dir(game_info) / "dosbox.conf").read_text()) or 0
    install(game_info)

    assert "fullscreen = false" in seen[0]


def test_steps_copy_to_where_the_emulator_looks(add_game):
    game_info = add_game([{"is_scumm": True}], {"preinstall": [SCUMM_STEP]})
    assert install(game_info) is True

    assert tree(get_install_dir(game_info)) == ["Emulator/scummvm.exe", "Scumm/big.dat"]


@pytest.mark.parametrize("exit_code, must_succeed, installed", [(1, False, True), (1, True, False), (None, False, False)])
def test_an_installer_that_fails_is_judged_as_windows_ones_are(add_game, fake_proton, exit_code, must_succeed, installed):
    fake_proton.on_run = lambda drive_dir, args: exit_code
    game_info = add_game([DOS_PROGRAM], {"install": [{**DOS_INSTALLER, "check_exit_code": must_succeed}]})

    assert install(game_info) is installed


@pytest.mark.parametrize("downloads", [True, False])
def test_an_emulator_that_is_not_there_is_downloaded(add_game, emulators, monkeypatch, downloads):
    os.remove(emulators / "ScummVM/windows/scummvm.exe")
    asked = []

    def setup_program(family, name, program, platform, setup_params):
        asked.append((family, name, program, platform))
        if downloads:
            write_files(emulators / "ScummVM/windows", "scummvm.exe")
    monkeypatch.setattr(programsetup, "setup_program", setup_program)
    game_info = add_game([{"is_scumm": True}], {"preinstall": [SCUMM_STEP]})

    assert install(game_info) is downloads
    assert asked == [("emulators", "Computer", "ScummVM", "windows")]


@pytest.mark.parametrize("module, function", [
    (fileops, "copy_file_or_directory"), (serialization, "write_text_file"), (heroicemulators, "_add_dos_discs")])
def test_what_cannot_be_written_fails_the_install(add_game, monkeypatch, module, function):
    game_info = add_game([DOS_PROGRAM], {"install": [DOS_INSTALLER]})
    monkeypatch.setattr(module, function, lambda *args, **kwargs: False)

    assert install(game_info) is False


def test_a_folder_that_cannot_be_made_fails_the_install(add_game, monkeypatch):
    game_info = add_game([DOS_PROGRAM])
    monkeypatch.setattr(fileops, "make_directory", lambda *args, **kwargs: False)

    managed_game = library.find_managed_game(game_info)
    assert heroicemulators.add_game_emulator(game_info, managed_game, []) is False


def test_an_installer_whose_commands_cannot_be_written_is_not_run(add_game, fake_proton, monkeypatch):
    managed_game = library.find_managed_game(add_game([DOS_PROGRAM]))
    monkeypatch.setattr(serialization, "write_text_file", lambda *args, **kwargs: False)

    assert heroicemulators.run_dos_installer(managed_game, computer.Program(DOS_INSTALLER), []) is None
    assert fake_proton.runs == []


###########################################################
# Running
###########################################################

# Get the game ready as Heroic asks before running it; the program Heroic then runs
def prepare(game_info):
    assert heroicgames.prepare_heroic_game(game_info, library.find_managed_game(game_info), locker_type = LOCAL) is True
    entry, = serialization.read_json_file(library.get_sideload_file())["games"]
    return entry["install"]["executable"]


@pytest.mark.parametrize("program, commands", [
    (DOS_PROGRAM, ["C:", "CD \\GAME", "PLAY.EXE /S", "EXIT"]),
    ({"cwd": DOS_ROOT + "/GAME/", "exe": "play.bat", "is_dos": True}, ["C:", "CD \\GAME", "CALL play.bat", "EXIT"]),
    ({"exe": "PLAY.COM", "is_dos": True}, ["C:", "CD \\", "PLAY.COM", "EXIT"]),
    ({"cwd": DOS_ROOT + "/GAME", "exe": "PLAY.EXE", "is_win31": True}, [
        "SET PATH=%PATH%;C:\\WINDOWS;", "SET TEMP=C:\\WINDOWS\\TEMP", "C:", "CD \\GAME", "WIN RUNEXIT PLAY.EXE", "EXIT"]),
])
def test_heroic_runs_the_emulator_with_the_games_program(add_game, program, commands):
    game_info = add_game([program], {"preinstall": [COPY_STEP]})

    assert prepare(game_info) == str(get_install_dir(game_info) / "Emulator/dosbox-x.exe")
    assert read_commands(game_info, "dosbox_game.conf")[3:] == commands


def test_the_program_picked_each_time_is_the_one_run(add_game, monkeypatch):
    other_program = {**DOS_PROGRAM, "exe": "OTHER.EXE"}
    game_info = add_game([DOS_PROGRAM, other_program], {"preinstall": [COPY_STEP]})
    picks = [computer.Program(DOS_PROGRAM), computer.Program(other_program)]
    monkeypatch.setattr(type(game_info), "select_store_launch_program", lambda self, base_dir: picks.pop(0))

    commands = []
    for _ in range(2):
        prepare(game_info)
        commands.append(read_commands(game_info, "dosbox_game.conf")[-2])
    assert commands == ["PLAY.EXE /S", "OTHER.EXE /S"]


def test_a_scummvm_game_runs_scummvm(add_game):
    game_info = add_game([{"is_scumm": True}], {"preinstall": [SCUMM_STEP]})

    assert prepare(game_info) == str(get_install_dir(game_info) / "Emulator/scummvm.exe")


def test_a_program_that_cannot_be_chosen_is_not_run(add_game, monkeypatch):
    managed_game = library.find_managed_game(add_game([DOS_PROGRAM]))
    monkeypatch.setattr(serialization, "write_text_file", lambda *args, **kwargs: False)

    assert heroicemulators.choose_emulated_program(managed_game, computer.Program(DOS_PROGRAM)) is None


###########################################################
# Saves
###########################################################

def test_scummvm_saves_survive_a_reinstall(add_game):
    game_info = add_game([{"is_scumm": True}], {"preinstall": [SCUMM_STEP]})
    install(game_info)
    write_files(get_install_dir(game_info) / "Saves", "game.s00")

    assert installing.uninstall_game(game_info) is True
    assert install(game_info) is True
    assert saves.import_game_save(game_info) is True

    assert tree(get_install_dir(game_info) / "Saves") == ["game.s00"]


def test_dos_saves_in_the_games_folder_survive_a_reinstall(add_heroic_game):
    game_info = add_heroic_game({"disc": {
        "paths": [config.TOKEN_GAME_INSTALL_DIR + "/*.SAV"],
        "launch": [{**DOS_PROGRAM, "exe": "PLAY.EXE"}],
        "setup": {"preinstall": [{**COPY_STEP, "from": DISC_ROOT}]}}}, ("A Game (USA).chd",))
    install(game_info)
    write_files(get_install_dir(game_info) / "MS-DOS/C/GAME", "SLOT1.SAV")

    assert installing.uninstall_game(game_info) is True
    assert install(game_info) is True
    assert saves.import_game_save(game_info) is True

    assert "MS-DOS/C/GAME/SLOT1.SAV" in tree(get_install_dir(game_info))


def test_the_emulator_is_not_in_the_prefix(add_game):
    game_info = add_game([DOS_PROGRAM], {"preinstall": [COPY_STEP]})
    install(game_info)

    assert os.listdir(proton.get_drive_dir(library.find_managed_game(game_info).game_id) + "/Program Files") == []
