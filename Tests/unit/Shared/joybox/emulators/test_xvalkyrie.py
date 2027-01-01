# Imports
import pytest

# Local imports
from joybox import config
from joybox.emulators import xvalkyrie
from emulator_helpers import (
    SETUP_METHODS, Seams, check_launch_passes_the_game_and_options_through, check_passes_the_setup_params_through,
    check_skips_platforms_that_are_not_wanted, check_stops_at_the_failed_call, expected_stored,
    fetched_releases, launch_cmd, stored_releases)


###########################################################
# XValkyrie
#
# A Windows-only Xbox One and Series program, run under Wine on Linux,
# downloaded from its GitHub releases.
###########################################################

@pytest.fixture
def seams(monkeypatch, tmp_path):
    return Seams(monkeypatch, tmp_path, xvalkyrie)


def test_identity():
    emulator = xvalkyrie.XValkyrie()

    assert emulator.get_name() == "XValkyrie"
    assert emulator.get_platforms() == [
        config.Platform.MICROSOFT_XBOX_ONE,
        config.Platform.MICROSOFT_XBOX_SERIES]
    assert emulator.get_config()["XValkyrie"]["program"] == {
        "windows": "XValkyrie/windows/xvboot.exe", "linux": "XValkyrie/windows/xvboot.exe"}


###########################################################
# Setup
###########################################################

def test_setup_fetches_each_platform_program(seams):
    assert seams.emulator().setup() is True

    assert fetched_releases(seams) == [
        ("download_github_release", "xvalkyrie", "/install/XValkyrie/windows")]
    assert seams.releases.values("search_file") == ["xvboot.exe"]


def test_setup_offline_restores_each_platform_program(seams):
    assert seams.emulator().setup_offline() is True

    assert stored_releases(seams) == expected_stored("XValkyrie", ["windows"])
    assert seams.releases.values("search_file") == ["xvboot.exe"]


@pytest.mark.parametrize("method", SETUP_METHODS)
def test_setup_passes_the_setup_params_through(seams, method):
    check_passes_the_setup_params_through(seams, method)


@pytest.mark.parametrize("method", SETUP_METHODS)
def test_setup_skips_platforms_that_are_not_wanted(seams, method):
    check_skips_platforms_that_are_not_wanted(seams, method)


@pytest.mark.parametrize("method", SETUP_METHODS)
@pytest.mark.parametrize("failing_call", [1])
def test_setup_stops_at_the_first_failure(seams, method, failing_call):
    check_stops_at_the_failed_call(seams, method, failing_call)


###########################################################
# Launch
###########################################################

def test_launch_runs_the_program_on_the_game(seams):
    assert launch_cmd(seams) == ["/bin/XValkyrie", "exec", config.TOKEN_GAME_FILE]


def test_launch_fullscreen_runs_the_same_command(seams):
    assert launch_cmd(seams, fullscreen = True) == ["/bin/XValkyrie", "exec", config.TOKEN_GAME_FILE]


def test_launch_passes_the_game_and_options_through(seams):
    check_launch_passes_the_game_and_options_through(seams)
