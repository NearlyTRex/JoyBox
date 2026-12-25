# Imports
import os
import pytest

# Local imports
from joybox import environment


###########################################################
# Repo root
#
# The repo root is the scripts dir's parent, kept unexpanded unless asked.
###########################################################

@pytest.mark.parametrize("scripts_dir,root", [
    ("$HOME/Repositories/JoyBox/Scripts", "$HOME/Repositories/JoyBox"),
    ("/srv/JoyBox/Scripts/", "/srv/JoyBox"),
    ("C:\\Repositories\\JoyBox\\Scripts", "C:\\Repositories\\JoyBox"),
    ("/data/Scripts/JoyBox/Scripts", "/data/Scripts/JoyBox"),
    ("/data/ScriptsArchive/JoyBox/Scripts", "/data/ScriptsArchive/JoyBox"),
])
def test_the_repo_root_is_the_scripts_parent(isolated_settings, scripts_dir, root):
    isolated_settings.set_value("UserData.Dirs", "scripts_dir", scripts_dir)

    assert environment.get_repo_root() == root


def test_the_repo_root_has_a_default(isolated_settings):
    isolated_settings.set_value("UserData.Dirs", "scripts_dir", "")

    assert environment.get_repo_root() == "$HOME/Repositories/JoyBox"


def test_the_repo_root_can_be_expanded(isolated_settings, monkeypatch):
    monkeypatch.setenv("HOME", "/home/someone")
    isolated_settings.set_value("UserData.Dirs", "scripts_dir", "$HOME/Repositories/JoyBox/Scripts")

    assert environment.get_repo_root(expand = True) == "/home/someone/Repositories/JoyBox"


###########################################################
# Scripts
###########################################################

def test_the_scripts_icons_dir_sits_under_the_scripts_root():
    assert environment.get_scripts_icons_dir().startswith(environment.get_scripts_root_dir())


###########################################################
# Roots from settings
###########################################################

@pytest.mark.parametrize("accessor,field", [
    ("get_repositories_root_dir", "repositories_dir"),
    ("get_cache_root_dir", "cache_dir"),
    ("get_game_metadata_root_dir", "game_metadata_dir"),
    ("get_file_metadata_root_dir", "file_metadata_dir"),
])
def test_each_user_data_root_comes_from_settings(isolated_settings, accessor, field):
    isolated_settings.set_value("UserData.Dirs", field, "/joybox-test/" + field)

    assert getattr(environment, accessor)() == "/joybox-test/" + field


@pytest.mark.parametrize("accessor,leaf", [
    ("get_cache_sync_dir", "Sync"),
    ("get_cache_purchases_dir", "Purchases"),
])
def test_each_cache_area_sits_under_the_cache_root(monkeypatch, accessor, leaf):
    monkeypatch.setattr(environment, "get_cache_root_dir", lambda: "/cache")

    assert getattr(environment, accessor)() == os.path.join("/cache", leaf)
