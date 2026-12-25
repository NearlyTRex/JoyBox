# Imports
import os

# Third-party imports
import pytest

# Local imports
from commandoptions_helpers import build


###########################################################
# Tricks
#
# get_tricks composes the stored list with winver, since the Windows version
# is itself a winetrick. sandboxprefix.py iterates the result to build the
# "winetricks <name>" commands, so it must always yield whole names.
###########################################################

def test_tricks_round_trip_as_a_list():
    options = build()
    options.set_tricks(["d3dx9", "vcrun2019"])

    assert options.get_tricks() == ["d3dx9", "vcrun2019"]


def test_no_tricks_yields_an_empty_list():
    assert build().get_tricks() == []


def test_the_windows_version_leads_the_tricks():
    options = build()
    options.set_winver("win7")
    options.set_tricks(["d3dx9"])

    assert options.get_tricks() == ["win7", "d3dx9"]


def test_the_windows_version_alone_is_a_trick():
    options = build()
    options.set_winver("win7")

    assert options.get_tricks() == ["win7"]


def test_every_trick_is_a_whole_name():
    # A single-character entry would build a meaningless winetricks command.
    options = build()
    options.set_winver("win7")
    options.set_tricks(["d3dx9", "vcrun2019"])

    assert all(len(trick) > 1 for trick in options.get_tricks())


###########################################################
# Environment variables
###########################################################

def test_an_environment_variable_round_trips():
    options = build()
    options.set_env_var("PATH", "/usr/bin")

    assert options.get_env_var("PATH") == "/usr/bin"


def test_several_environment_variables_are_kept():
    options = build()
    options.set_env_var("FIRST", "1")
    options.set_env_var("SECOND", "2")

    assert options.get_env_var("FIRST") == "1"
    assert options.get_env_var("SECOND") == "2"


def test_setting_an_environment_variable_populates_the_environment():
    options = build()
    options.set_env_var("JOYBOX", "1")

    assert options.get_env()["JOYBOX"] == "1"


def test_setting_an_environment_variable_starts_from_the_process_environment(monkeypatch):
    monkeypatch.setenv("JOYBOX_INHERITED", "kept")
    options = build()
    options.set_env_var("JOYBOX_ADDED", "1")

    assert options.get_env()["JOYBOX_INHERITED"] == "kept"
    assert options.get_env()["JOYBOX_ADDED"] == "1"


def test_an_unset_environment_is_the_process_environment(monkeypatch):
    monkeypatch.setenv("JOYBOX_INHERITED", "kept")

    assert build().get_env()["JOYBOX_INHERITED"] == "kept"


@pytest.mark.parametrize("seed", ["set_env_var", "get_env"])
def test_an_options_environment_never_reaches_the_process_environment(seed):
    # A copy of os.environ still calls putenv on every write, so a variable
    # set for one command would be inherited by every later child process.
    options = build()
    if seed == "set_env_var":
        options.set_env_var("JOYBOX_OPTIONS_ONLY", "kept")

    assert not isinstance(options.get_env(), type(os.environ))
    assert "JOYBOX_OPTIONS_ONLY" not in os.environ


def test_two_options_objects_do_not_share_state():
    first = build()
    second = build()
    first.set_cwd("/first")

    assert second.get_cwd() is None


###########################################################
# Copying
###########################################################

def test_a_copy_carries_the_values():
    options = build()
    options.set_cwd("/somewhere")

    assert options.copy().get_cwd() == "/somewhere"


def test_a_copy_is_detached():
    # preprocess_command copies options before rewriting them, so a shallow
    # copy would leak a prefix set for one command into the next.
    options = build()
    options.set_cwd("/original")
    duplicate = options.copy()
    duplicate.set_cwd("/changed")

    assert options.get_cwd() == "/original"


def test_a_copy_detaches_nested_state():
    options = build()
    options.set_env_var("PATH", "/usr/bin")
    duplicate = options.copy()
    duplicate.set_env_var("PATH", "/somewhere/else")

    assert options.get_env_var("PATH") == "/usr/bin"


def test_an_unset_working_directory_is_not_valid():
    assert build().has_valid_cwd() is False


def test_a_set_working_directory_is_valid(tmp_path):
    options = build()
    options.set_cwd(str(tmp_path))

    assert options.has_valid_cwd() is True


###########################################################
# Desktop dimensions
###########################################################

def test_the_dimensions_join_width_and_height():
    options = build()
    options.set_desktop_width(1024)
    options.set_desktop_height(768)

    assert options.get_desktop_dimensions() == "1024x768"


def test_the_dimensions_fall_back_to_the_settings(isolated_settings):
    isolated_settings.set_value("UserData.Resolution", "screen_resolution_w", "1920")
    isolated_settings.set_value("UserData.Resolution", "screen_resolution_h", "1080")

    assert build().get_desktop_dimensions() == "1920x1080"


def test_an_explicit_width_overrides_the_settings(isolated_settings):
    isolated_settings.set_value("UserData.Resolution", "screen_resolution_w", "1920")
    isolated_settings.set_value("UserData.Resolution", "screen_resolution_h", "1080")
    options = build()
    options.set_desktop_width(800)

    assert options.get_desktop_dimensions() == "800x1080"


def test_a_zero_width_falls_back(isolated_settings):
    # Zero is not a resolution, so it reads as unset.
    isolated_settings.set_value("UserData.Resolution", "screen_resolution_w", "1920")
    options = build()
    options.set_desktop_width(0)

    assert options.get_desktop_width() == "1920"
