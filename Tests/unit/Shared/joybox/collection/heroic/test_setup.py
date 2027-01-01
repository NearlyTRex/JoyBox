# Imports
import os
import pathlib

# Third-party imports
import pytest

# Local imports
from file_helpers import tree, write_files
from joybox import archive
from joybox import chd
from joybox import config
from joybox import fileops
from joybox import iso
from joybox import runoptions
from joybox import symlinks
from joybox.collection import heroic
from joybox.heroic import library, proton

###########################################################
# What installing a game does
#
# Its JSON's steps and installers, or without any its archives or the
# installers it came with. Proton and the disc mounts are left out.
###########################################################

FLAGS = runoptions.CallFlags()


# Installs a game whose files are downloaded; whether it did, and its entry in Heroic
@pytest.fixture
def install(add_heroic_game):
    def run(json_data = None, files = ("Setup.exe",), **kwargs):
        game_info = add_heroic_game(json_data, files, **kwargs)
        managed_game = library.find_managed_game(game_info)
        write_files(pathlib.Path(managed_game.get_setup_dir()), *files)
        assert proton.create_prefix(managed_game.game_id)
        return heroic.setup.install_downloaded_game(game_info, managed_game, FLAGS), managed_game
    return run


@pytest.fixture
def extracted(monkeypatch):
    files = []

    def extract(archive_file, extract_dir, flags):
        files.append(os.path.basename(archive_file))
        write_files(pathlib.Path(extract_dir), "Game.exe")
        return True
    monkeypatch.setattr(archive, "extract_archive", extract)
    return files


@pytest.fixture
def discs(monkeypatch):
    mounted = []

    def mount(chd_file, mount_dir, flags):
        write_files(pathlib.Path(mount_dir), "SETUP.EXE", "data/big.dat")
        mounted.append(chd_file)
        return True

    def unmount(chd_file, mount_dir, flags):
        mounted.remove(chd_file)
        return True
    monkeypatch.setattr(chd, "mount_disc_chd", mount)
    monkeypatch.setattr(chd, "unmount_disc_chd", unmount)
    return mounted


###########################################################
# Without install steps
###########################################################

@pytest.mark.parametrize("files, expected", [
    (("A Game (USA).7z.001", "A Game (USA).7z.002"), ["A Game (USA).7z.001"]),
    (("A Game (USA).exe",), ["A Game (USA).exe"]),
    (("b.zip", "a.rar", "extra/song.zip"), ["a.rar", "b.zip"]),
])
def test_archives_are_unpacked_into_the_games_folder(install, extracted, fake_proton, files, expected):
    installed, managed_game = install(files = files)

    assert installed is True
    assert extracted == expected
    assert tree(managed_game.get_install_dir()) == ["Game.exe"]
    assert fake_proton.runs == []


def test_each_installer_it_came_with_is_run(install, fake_proton):
    installed, _ = install(files = ("b.exe", "a.msi", "extra/soundtrack.exe", "readme.txt"))

    assert installed is True
    assert [os.path.basename(args[-1].replace("\\", "/")) for args in fake_proton.runs] == ["a.msi", "b.exe"]


def test_a_game_with_nothing_to_run_or_unpack_is_not_installed(install, discs):
    installed, _ = install(files = ("A Game (USA).chd",))

    assert installed is False
    assert discs == []


###########################################################
# With install steps
###########################################################

def test_a_discs_installer_runs_with_the_disc_in_a_drive(install, discs, fake_proton):
    seen = []

    def on_run(drive_dir, args):
        devices = drive_dir.parent / "dosdevices"
        seen.append([os.path.basename(os.readlink(devices / name)) for name in os.listdir(devices)])
        return write_files(drive_dir / "Game", "Game.exe") or 7
    fake_proton.on_run = on_run
    installed, managed_game = install(
        {"disc": {"setup": {"install": [
            {"cwd": config.TOKEN_DISC_MAIN_ROOT, "exe": "setup.exe", "args": ["/s"], "serial": "ABC-123"}]}}},
        ("A Game (USA).chd",))

    assert installed is True
    assert fake_proton.runs == [[managed_game.get_setup_dir() + "/A Game (USA)/SETUP.EXE", "/s"]]
    assert seen == [["A Game (USA)"]]
    assert discs == []
    assert os.path.islink(proton.get_drive_dir(managed_game.game_id) + "/Game")
    assert tree(managed_game.get_install_dir()) == ["Game/Game.exe"]


def test_steps_without_an_installer_fill_the_games_folder(install, discs, fake_proton):
    installed, managed_game = install(
        {"disc": {"setup": {"preinstall": [
            {"type": "copy", "from": config.TOKEN_DISC_MAIN_ROOT + "/data", "to": config.TOKEN_HDD_MAIN_ROOT + "/Game"}]}}},
        ("A Game (USA).chd",))

    assert installed is True
    assert tree(managed_game.get_install_dir()) == ["Game/big.dat"]
    assert fake_proton.runs == []


def test_what_the_programs_need_is_set_in_the_prefix(install, fake_proton):
    setup_program = {"cwd": config.TOKEN_SETUP_MAIN_ROOT, "exe": "Setup.exe", "winver": "win98", "tricks": ["mfc42"]}
    installed, managed_game = install({"disc": {
        "launch": [{"exe": "a.exe", "tricks": "quicktime72", "use_virtual_desktop": True, "winver": "winxp"}],
        "setup": {"install": [setup_program]}}})

    assert installed is True
    assert [args[:3] for args in fake_proton.runs] == [
        ["winetricks", "-q", "quicktime72"],
        ["reg", "add", "HKCU\\Software\\Wine\\Explorer"], ["reg", "add", "HKCU\\Software\\Wine\\Explorer\\Desktops"],
        ["winetricks", "-q", "mfc42"], ["winecfg", "-v", "win98"],
        [managed_game.get_setup_dir() + "/Setup.exe"], ["winecfg", "-v", "win10"], ["winecfg", "-v", "winxp"]]


@pytest.mark.parametrize("program", [
    {"exe": "Missing.exe"}, {"exe": "Setup.exe", "tricks": ["fails"]}, {"exe": "Setup.exe", "winver": "fails"},
    {"exe": "Setup.exe", "check_exit_code": True}])
def test_an_installer_that_cannot_run_or_must_succeed_fails_the_install(install, fake_proton, program):
    fake_proton.on_run = lambda drive_dir, args: 1

    installed, _ = install({"disc": {"setup": {"install": [{"cwd": config.TOKEN_SETUP_MAIN_ROOT, **program}]}}})

    assert installed is False


def test_a_windows_version_that_cannot_be_put_back_fails_the_install(install, fake_proton):
    fake_proton.on_run = lambda drive_dir, args: int(args == ["winecfg", "-v", "win10"])

    installed, _ = install({"disc": {"setup": {"install": [
        {"cwd": config.TOKEN_SETUP_MAIN_ROOT, "exe": "Setup.exe", "winver": "win98"}]}}})

    assert installed is False


def test_tricks_a_game_needs_must_install(install, fake_proton):
    fake_proton.on_run = lambda drive_dir, args: 1

    assert install({"disc": {"launch": [{"exe": "a.exe", "tricks": ["fails"]}]}})[0] is False


def test_a_games_folder_that_cannot_be_made_fails_the_install(install, monkeypatch):
    monkeypatch.setattr(heroic.setup, "_prepare_prefix", lambda *args: False)
    monkeypatch.setattr(fileops, "make_directory", lambda *args, **kwargs: False)

    assert heroic.setup.install_downloaded_game(None, library.ManagedGame("joybox-a", "", "A"), FLAGS) is False


@pytest.mark.parametrize("module, function", [
    (fileops, "make_directory"), (fileops, "move_file_or_directory"), (symlinks, "create_symlink")])
def test_a_folder_that_cannot_be_moved_to_heroics_fails(home, monkeypatch, module, function):
    managed_game = library.ManagedGame("joybox-a", "", "A")
    write_files(pathlib.Path(proton.get_drive_dir("joybox-a")) / "Game", "Game.exe")
    monkeypatch.setattr(module, function, lambda *args, **kwargs: False)

    assert heroic.setup.adopt_program_folders(managed_game, []) is False


###########################################################
# Cleaning up
###########################################################

def test_a_disc_a_stopped_install_left_is_unmounted_first(home, monkeypatch):
    managed_game = library.ManagedGame("joybox-a", "", "A")
    write_files(pathlib.Path(managed_game.get_setup_dir()), "a.chd")
    results = [False, True]
    monkeypatch.setattr(chd, "unmount_disc_chd", lambda *args, **kwargs: results.pop(0))

    assert heroic.setup.remove_setup_files(managed_game, FLAGS) is False
    assert os.path.exists(managed_game.get_setup_dir())
    assert heroic.setup.remove_setup_files(managed_game, FLAGS) is True
    assert not os.path.exists(managed_game.get_setup_dir())


def test_a_disc_whose_mount_died_is_released_after_the_install(install, discs, fake_proton, monkeypatch):
    released = []
    monkeypatch.setattr(iso, "release_dead_mount", lambda mount_dir, flags: released.append(mount_dir))

    _, managed_game = install(files = ("A Game (USA).chd",))

    assert released == [os.path.join(managed_game.get_setup_dir(), "A Game (USA)")]
