# Imports
import os

# Third-party imports
import pytest

# Local imports
from heroic_helpers import write_json, write_proton_setup
from joybox import command
from joybox import runoptions
from joybox import systemtools
from joybox.heroic import proton

###########################################################
# Programs in a game's prefix
#
# They run inside Heroic's sandbox with the Proton it runs the game with, so
# these check the commands; a prefix is judged by its registry, as Proton
# exits with an error after making one.
###########################################################

GAME = "joybox-a"


@pytest.fixture
def commands(monkeypatch, heroic_dir, tmp_path):
    ran = []
    write_proton_setup(heroic_dir)
    monkeypatch.setattr(systemtools, "get_flatpak_tool", lambda: "flatpak")
    monkeypatch.setattr(command, "run_returncode_command", lambda cmd, flags: ran.append(cmd) or 0)
    write_json(heroic_dir / "GamesConfig/joybox-a.json", {GAME: {"winePrefix": str(tmp_path / "prefix")}})
    return ran


def get_programs(commands):
    return [cmd[cmd.index("com.heroicgameslauncher.hgl") + 1:] for cmd in commands]


def test_a_program_runs_in_the_games_prefix_from_its_own_folder(commands, heroic_dir, tmp_path):
    assert proton.run_program(GAME, "/setup/Setup.exe", ["/S"]) == 0

    assert commands == [[
        "flatpak", "run", "--env=WINEPREFIX=%s" % (tmp_path / "prefix"), "--env=PROTONPATH=/proton",
        "--env=GAMEID=umu-0", "--cwd=/setup", "--command=%s" % (heroic_dir / "tools/runtimes/umu/umu-run"),
        "com.heroicgameslauncher.hgl", "/setup/Setup.exe", "/S"]]


def test_an_msi_is_installed_by_msiexec(commands):
    proton.run_program(GAME, "/setup/Game.MSI")

    assert get_programs(commands) == [["msiexec", "/i", "Z:\\setup\\Game.MSI"]]


@pytest.mark.parametrize("missing", ["config.json", "tools/runtimes/umu/umu-run"])
def test_without_proton_or_umu_nothing_runs(commands, heroic_dir, missing):
    os.remove(heroic_dir / missing)

    assert proton.run_program(GAME, "/setup/Setup.exe") is None
    assert proton.create_prefix(GAME) is False
    assert commands == []


def test_a_prefix_is_made_once_and_judged_by_its_registry(commands, tmp_path):
    assert proton.create_prefix(GAME) is False
    assert proton.create_prefix(GAME, runoptions.CallFlags(pretend_run = True)) is True
    (tmp_path / "prefix/pfx").mkdir(parents = True)
    (tmp_path / "prefix/pfx/system.reg").write_text("registry")

    assert proton.create_prefix(GAME) is True
    assert get_programs(commands) == [["createprefix"]] * 2


def test_tricks_run_together_and_none_run_nothing(commands):
    assert proton.install_tricks(GAME, []) is True
    assert proton.install_tricks(GAME, ["quicktime72", "d3dx9"]) is True

    assert get_programs(commands) == [["winetricks", "-q", "quicktime72", "d3dx9"]]


def test_the_windows_version_and_desktop_are_set_in_the_prefix(commands):
    assert proton.set_windows_version(GAME, "win98") is True
    assert proton.set_virtual_desktop(GAME, "1024x768") is True

    explorer_key = "HKCU\\Software\\Wine\\Explorer"
    assert get_programs(commands) == [
        ["winecfg", "-v", "win98"],
        ["reg", "add", explorer_key, "/v", "Desktop", "/d", "Default", "/f"],
        ["reg", "add", explorer_key + "\\Desktops", "/v", "Default", "/d", "1024x768", "/f"]]
