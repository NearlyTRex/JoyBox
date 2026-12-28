# Imports
import os
import sys

# Third-party imports
import pytest

# Local imports
from joybox import manifest
from joybox.stores import steam

# Helpers beside this file are imported by name, so this directory has to be
# importable; appended so the suite's top level conftest is not shadowed.
_here = os.path.dirname(os.path.abspath(__file__))
if _here not in sys.path:
    sys.path.append(_here)


@pytest.fixture
def steam_store(isolated_settings, tmp_path):
    from steam_helpers import STEAM_SETTINGS
    install_dir = tmp_path / "steam"
    install_dir.mkdir()
    for key, value in STEAM_SETTINGS + [("steam_install_dir", str(install_dir))]:
        isolated_settings.set_value("UserData.Steam", key, value)
    return steam.Steam()


@pytest.fixture
def tools(monkeypatch):
    installed = {"SteamCMD": "/tools/steamcmd", "Steam": "/tools/steam", "SteamDepotDownloader": "/tools/depot"}
    monkeypatch.setattr(steam.store.programs, "is_tool_installed", lambda name: name in installed)
    monkeypatch.setattr(steam.store.programs, "get_tool_program", installed.get)
    return installed


@pytest.fixture
def no_manifest(monkeypatch):
    monkeypatch.setattr(steam.appinfo.manifest, "get_manifest_instance", manifest.Manifest)
