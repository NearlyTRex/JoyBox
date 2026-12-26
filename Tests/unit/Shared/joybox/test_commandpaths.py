# Imports
import os
import pytest

# Local imports
from joybox import environment
from joybox import commandpaths
from joybox import platform_info


###########################################################
# Editor
#
# The ini wins, then $EDITOR, then $VISUAL, then a per-platform default.
###########################################################

@pytest.fixture
def editor_env(isolated_settings, monkeypatch):
    monkeypatch.delenv("EDITOR", raising = False)
    monkeypatch.delenv("VISUAL", raising = False)
    isolated_settings.set_value("Tools.System", "editor", "")
    monkeypatch.setattr(platform_info, "is_windows_platform", lambda: False)
    return isolated_settings


def test_the_ini_editor_wins(editor_env, monkeypatch):
    editor_env.set_value("Tools.System", "editor", "kate")
    monkeypatch.setenv("EDITOR", "vim")

    assert commandpaths.get_editor() == "kate"


def test_editor_beats_visual(editor_env, monkeypatch):
    monkeypatch.setenv("EDITOR", "vim")
    monkeypatch.setenv("VISUAL", "code")

    assert commandpaths.get_editor() == "vim"


def test_visual_is_the_last_variable_tried(editor_env, monkeypatch):
    monkeypatch.setenv("VISUAL", "code")

    assert commandpaths.get_editor() == "code"


@pytest.mark.parametrize("is_windows,editor", [(False, "nano"), (True, "notepad.exe")])
def test_the_fallback_editor_follows_the_platform(editor_env, monkeypatch, is_windows, editor):
    monkeypatch.setattr(platform_info, "is_windows_platform", lambda: is_windows)

    assert commandpaths.get_editor() == editor


###########################################################
# Commands
#
# pip installs each command into the venv, so that is where one is run from.
###########################################################

def test_commands_live_in_the_venv(monkeypatch):
    monkeypatch.setattr(platform_info, "is_windows_platform", lambda: False)
    venv_dir = environment.settings.get_path_value("Tools.Python", "python_venv_dir")

    assert commandpaths.get_command_path("backup_tool") == os.path.join(venv_dir, "bin", "backup_tool")


def test_windows_commands_are_executables_in_scripts(monkeypatch):
    monkeypatch.setattr(platform_info, "is_windows_platform", lambda: True)
    venv_dir = environment.settings.get_path_value("Tools.Python", "python_venv_dir")

    assert commandpaths.get_command_path("backup_tool") == os.path.join(venv_dir, "Scripts", "backup_tool.exe")
