# Imports
import os

# Third-party imports
import pytest

# Local imports
from joybox import commandbase, config
from joybox import gamecommands
from joybox import paths
from joybox import programs


###########################################################
# Command preparation
#
# Every command is rewritten before it runs: wrapped for powershell, pointed
# at a private home directory for an appimage, or routed through a prefix.
# What comes out of that rewrite is what actually executes.
###########################################################

def options_with_prefix(tmp_path):
    options = commandbase.create_command_options()
    options.set_prefix_c_drive_real(str(tmp_path))
    return options


###########################################################
# DOS launch commands
###########################################################

@pytest.fixture
def dosbox(monkeypatch):
    monkeypatch.setattr(programs, "get_emulator_program", lambda name: "/emus/dosbox-x")
    monkeypatch.setattr(
        programs, "get_emulator_path_config_value",
        lambda name, key: "/emus/%s.conf" % key)


@pytest.fixture
def no_discs(monkeypatch):
    monkeypatch.setattr(paths, "build_file_list_by_extensions", lambda root, extensions = []: [])


def test_a_dos_launch_uses_its_own_config(dosbox, no_discs, tmp_path):
    # DOSBox-X reads its machine setup from the config file, and the Windows
    # 3.1 profile is a different file entirely.
    cmd = gamecommands.get_dos_launch_command(options_with_prefix(tmp_path))

    assert cmd[0] == "/emus/dosbox-x"
    assert "/emus/config_file.conf" in cmd


def test_a_win31_launch_uses_the_windows_config(dosbox, no_discs, tmp_path):
    cmd = gamecommands.get_win31_launch_command(options_with_prefix(tmp_path))

    assert "/emus/config_file_win31.conf" in cmd


@pytest.mark.parametrize("builder", [
    gamecommands.get_dos_launch_command,
    gamecommands.get_win31_launch_command,
])
def test_the_c_drive_is_mounted(dosbox, no_discs, tmp_path, builder):
    cmd = builder(options_with_prefix(tmp_path))
    expected = os.path.join(str(tmp_path), config.COMPUTER_FOLDER_DOS, "C")

    assert 'mount c "%s"' % expected in cmd


@pytest.mark.parametrize("builder", [
    gamecommands.get_dos_launch_command,
    gamecommands.get_win31_launch_command,
])
def test_each_disc_image_is_mounted_on_its_own_drive(dosbox, monkeypatch, tmp_path, builder):
    # A second image mounted on the same letter replaces the first.
    monkeypatch.setattr(
        paths, "build_file_list_by_extensions",
        lambda root, extensions = []: ["/discs/one.chd", "/discs/two.chd"])

    cmd = builder(options_with_prefix(tmp_path))

    assert 'imgmount d "/discs/one.chd" -t iso' in cmd
    assert 'imgmount e "/discs/two.chd" -t iso' in cmd


@pytest.mark.parametrize("builder", [
    gamecommands.get_dos_launch_command,
    gamecommands.get_win31_launch_command,
])
def test_discs_beyond_the_last_drive_letter_are_left_unmounted(dosbox, monkeypatch, tmp_path, builder):
    discs = ["/discs/%02d.chd" % index for index in range(len(config.drives_regular) + 1)]
    monkeypatch.setattr(
        paths, "build_file_list_by_extensions", lambda root, extensions = []: discs)

    cmd = builder(options_with_prefix(tmp_path))

    mounts = [part for part in cmd if part.startswith("imgmount")]
    assert len(mounts) == len(config.drives_regular)
    assert not any(discs[-1] in mount for mount in mounts)


@pytest.mark.parametrize("builder", [
    gamecommands.get_dos_launch_command,
    gamecommands.get_win31_launch_command,
])
def test_the_start_drive_is_selected(dosbox, no_discs, tmp_path, builder):
    cmd = builder(options_with_prefix(tmp_path), start_letter = "d")

    assert "d:" in cmd


@pytest.mark.parametrize("builder", [
    gamecommands.get_dos_launch_command,
    gamecommands.get_win31_launch_command,
])
def test_the_start_offset_is_entered(dosbox, no_discs, tmp_path, builder):
    cmd = builder(options_with_prefix(tmp_path), start_offset = "GAMES\\DOOM")

    assert "cd GAMES\\DOOM" in cmd


def test_a_dos_program_is_launched_by_its_filename(dosbox, no_discs, tmp_path):
    # The mount has already made the directory current, so a full host path
    # means nothing inside the emulator.
    cmd = gamecommands.get_dos_launch_command(
        options_with_prefix(tmp_path), start_program = "/host/games/DOOM.EXE")

    assert "DOOM.EXE" in cmd
    assert "/host/games/DOOM.EXE" not in cmd


def test_dos_program_arguments_follow_the_program(dosbox, no_discs, tmp_path):
    cmd = gamecommands.get_dos_launch_command(
        options_with_prefix(tmp_path),
        start_program = "/host/games/DOOM.EXE",
        start_args = ["-warp", "1"])

    assert "DOOM.EXE -warp 1" in cmd


def test_a_win31_program_is_launched_through_windows(dosbox, no_discs, tmp_path):
    cmd = gamecommands.get_win31_launch_command(
        options_with_prefix(tmp_path), start_program = "/host/games/GAME.EXE")

    assert "WIN RUNEXIT GAME.EXE" in cmd


def test_a_win31_launch_exits_when_the_program_does(dosbox, no_discs, tmp_path):
    # Without the exit the emulator sits at a DOS prompt after the game ends.
    cmd = gamecommands.get_win31_launch_command(
        options_with_prefix(tmp_path), start_program = "/host/games/GAME.EXE")

    assert "EXIT" in cmd


def test_win31_program_arguments_follow_the_program(dosbox, no_discs, tmp_path):
    cmd = gamecommands.get_win31_launch_command(
        options_with_prefix(tmp_path),
        start_program = "/host/games/GAME.EXE",
        start_args = ["/fast"])

    assert "WIN RUNEXIT GAME.EXE /fast" in cmd


@pytest.mark.parametrize("builder", [
    gamecommands.get_dos_launch_command,
    gamecommands.get_win31_launch_command,
])
def test_no_c_drive_is_mounted_without_a_prefix(dosbox, no_discs, builder):
    cmd = builder(commandbase.create_command_options())

    assert not any(part.startswith("mount c") for part in cmd)


def test_a_win31_launch_without_a_program_does_not_exit(dosbox, no_discs, tmp_path):
    cmd = gamecommands.get_win31_launch_command(options_with_prefix(tmp_path))

    assert "EXIT" not in cmd


def test_a_win31_launch_sets_up_the_windows_environment(dosbox, no_discs, tmp_path):
    cmd = gamecommands.get_win31_launch_command(options_with_prefix(tmp_path))

    assert r"SET PATH=%PATH%;C:\WINDOWS;" in cmd
    assert r"SET TEMP=C:\WINDOWS\TEMP" in cmd


@pytest.mark.parametrize("builder", [
    gamecommands.get_dos_launch_command,
    gamecommands.get_win31_launch_command,
])
def test_fullscreen_is_only_requested_when_asked(dosbox, no_discs, tmp_path, builder):
    assert "-fullscreen" not in builder(options_with_prefix(tmp_path))
    assert "-fullscreen" in builder(options_with_prefix(tmp_path), fullscreen = True)


###########################################################
# ScummVM launch commands
###########################################################

@pytest.fixture
def scummvm(monkeypatch):
    monkeypatch.setattr(programs, "get_emulator_program", lambda name: "/emus/scummvm")


def test_a_scumm_launch_points_at_the_game_directory(scummvm, tmp_path):
    cmd = gamecommands.get_scumm_launch_command(options_with_prefix(tmp_path))
    expected = os.path.join(str(tmp_path), config.COMPUTER_FOLDER_SCUMM)

    assert cmd[0] == "/emus/scummvm"
    assert "--path=%s" % expected in cmd


def test_a_scumm_launch_detects_the_game(scummvm, tmp_path):
    # The collection stores game data without a ScummVM game id.
    cmd = gamecommands.get_scumm_launch_command(options_with_prefix(tmp_path))

    assert "--auto-detect" in cmd


def test_a_scumm_launch_keeps_saves_with_the_profile(scummvm, tmp_path):
    cmd = gamecommands.get_scumm_launch_command(options_with_prefix(tmp_path))

    assert any(part.startswith("--savepath=") for part in cmd)


def test_a_scumm_launch_is_windowed_unless_asked(scummvm, tmp_path):
    assert "--fullscreen" not in gamecommands.get_scumm_launch_command(options_with_prefix(tmp_path))
    assert "--fullscreen" in gamecommands.get_scumm_launch_command(
        options_with_prefix(tmp_path), fullscreen = True)
