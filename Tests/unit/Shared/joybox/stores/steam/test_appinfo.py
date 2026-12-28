# Imports
import os

# Third-party imports

# Local imports
from joybox import manifest
from joybox import config
from joybox.stores import steam
from steam_store_helpers import APP_INFO, app_info


def test_manifest_paths_join_the_app_info(steam_store, tools, recording_command, reachable, monkeypatch):
    class Entry:
        def get_paths(self, base_path, store_name = None):
            return [base_path + "/saves", "GAME_INSTALL_DIR/cfg"]
        def get_keys(self):
            return ["HKEY_CURRENT_USER/Software/Valve"]

    class OneEntryManifest(manifest.Manifest):
        def find_entry_by_steamid(self, steamid):
            return Entry() if steamid == "220" else None

    monkeypatch.setattr(steam.appinfo.manifest, "get_manifest_instance", OneEntryManifest)
    data = app_info(steam_store, recording_command, APP_INFO)

    assert "GAME_INSTALL_DIR/cfg" in data.get_value(config.JSON_KEY_STORE_PATHS)
    assert data.get_value(config.JSON_KEY_STORE_KEYS) == ["HKEY_CURRENT_USER/Software/Valve"]


APP_INFO_WITHOUT_INSTALLDIR = '''"220"
{
    "common"
    {
        "name"      "Half-Life 2"
    }
}
'''


def test_manifest_paths_are_rooted_at_the_install_dir_once(steam_store, tools, recording_command, reachable, monkeypatch):
    bases = []

    class Entry:
        def get_paths(self, base_path, store_name = None):
            bases.append(base_path)
            return []
        def get_keys(self):
            return []

    class OneEntryManifest(manifest.Manifest):
        def find_entry_by_steamid(self, steamid):
            return Entry()

    monkeypatch.setattr(steam.appinfo.manifest, "get_manifest_instance", OneEntryManifest)
    app_info(steam_store, recording_command, APP_INFO)

    assert bases == ["STORE_INSTALL_DIR/steamapps/common/Half-Life 2"]


def test_an_app_without_an_installdir_takes_manifest_paths_unrooted(steam_store, tools, recording_command, reachable, monkeypatch):
    bases = []

    class Entry:
        def get_paths(self, base_path, store_name = None):
            bases.append(base_path)
            return ["GAME_INSTALL_DIR/cfg"]
        def get_keys(self):
            return []

    class OneEntryManifest(manifest.Manifest):
        def find_entry_by_steamid(self, steamid):
            return Entry()

    monkeypatch.setattr(steam.appinfo.manifest, "get_manifest_instance", OneEntryManifest)
    data = app_info(steam_store, recording_command, APP_INFO_WITHOUT_INSTALLDIR)

    assert bases == [None]
    assert data.get_value(config.JSON_KEY_STORE_NAME) == "Half-Life 2"
    assert not data.get_value(config.JSON_KEY_STORE_INSTALLDIR)
    assert "GAME_INSTALL_DIR/cfg" in data.get_value(config.JSON_KEY_STORE_PATHS)


###########################################################
# Installing and launching
###########################################################

def test_an_app_is_installed_when_its_manifest_exists(steam_store):
    assert steam_store.is_installed("220") is False
    steamapps = os.path.join(steam_store.get_install_dir(), "steamapps")
    os.makedirs(steamapps)
    with open(os.path.join(steamapps, "appmanifest_220.acf"), "w", encoding = "utf-8"):
        pass

    assert steam_store.is_installed("220") is True
    assert steam_store.is_installed("") is False


def test_an_app_in_another_library_is_installed(steam_store, tmp_path):
    library = tmp_path / "library"
    for steamapps in [library / "steamapps", tmp_path / "steam" / "steamapps"]:
        steamapps.mkdir(parents = True)
    (tmp_path / "steam" / "steamapps" / "libraryfolders.vdf").write_text('"path"\t\t"%s"\n' % library)
    (library / "steamapps" / "appmanifest_220.acf").write_text("")

    assert steam_store.is_installed("220") is True
