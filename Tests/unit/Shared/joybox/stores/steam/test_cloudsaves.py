# Third-party imports
import pytest

# Local imports
from joybox import config
from joybox.stores.steam import cloudsaves
from steam_store_helpers import APP_INFO, app_info


def app(*entries, maxnumfiles = "10", category = None, **ufs):
    savefiles = {str(index): entry for index, entry in enumerate(entries)}
    return {"common": {"category": category}, "ufs": {"maxnumfiles": maxnumfiles, "savefiles": savefiles, **ufs}}


def entry(path = "Game", pattern = "*", root = "WinAppDataLocal", **values):
    return {"root": root, "path": path, "pattern": pattern, **values}


###########################################################
# What the cloud keeps
###########################################################

@pytest.mark.parametrize("appdata, expected", [
    ({}, config.CloudSaveType.NONE),
    (app(maxnumfiles = "0"), config.CloudSaveType.NONE),
    # Neither sign of cloud saves is on every game that has them.
    (app(), config.CloudSaveType.SAVES),
    ({"common": {"category": {"category_23": "1"}}}, config.CloudSaveType.SAVES),
    (app(entry(pattern = "*.sav"), entry(pattern = "*.cfg")), config.CloudSaveType.SAVES),
    (app(entry(pattern = "*.CFG"), entry(pattern = "Settings.ini")), config.CloudSaveType.CONFIG),
    # Risk of Rain keeps its progress in one, and Mini Thief names none.
    (app(entry(pattern = "save.ini")), config.CloudSaveType.SAVES),
    (app(entry(pattern = "*.ini")), config.CloudSaveType.SAVES),
    (app(entry(pattern = "saveconfig.cfg")), config.CloudSaveType.SAVES),
])
def test_what_the_cloud_keeps(appdata, expected):
    assert cloudsaves.get_cloud_save_type(appdata) == expected


###########################################################
# Save paths
###########################################################

@pytest.mark.parametrize("save_entry, expected", [
    (entry("Game\\Saves\\", "*.*"), ["USER_PROFILE_DIR/AppData/Local/Game/Saves"]),
    (entry("Game", "a*.sav"), ["USER_PROFILE_DIR/AppData/Local/Game/a*.sav"]),
    (entry("Game", "*.sav", recursive = "1"), ["USER_PROFILE_DIR/AppData/Local/Game/**/*.sav"]),
    (entry(".", "save.ini", "gameinstall"), ["GAME_INSTALL_DIR/save.ini"]),
    (entry("{64BitSteamID}", root = "WinSavedGames"), ["USER_PROFILE_DIR/Saved Games/STORE_USER_ID"]),
    (entry("Game_{Steam3AccountID}/", "*.*"), ["USER_PROFILE_DIR/AppData/Local/Game_STORE_USER_ID"]),
    (entry(platforms = {"1": "Windows"}), ["USER_PROFILE_DIR/AppData/Local/Game"]),
    (entry(platforms = {"1": "all"}), ["USER_PROFILE_DIR/AppData/Local/Game"]),
    (entry(platforms = {"1": "MacOS"}), []),
    (entry(root = "LinuxHome"), []),
    ("1", []),
])
def test_steams_save_files_become_tokenized_paths(save_entry, expected):
    assert cloudsaves.get_cloud_save_paths(app(save_entry)) == expected


@pytest.mark.parametrize("system, expected", [("Windows", []), ("MacOS", ["GAME_INSTALL_DIR/Game"])])
def test_a_root_steam_swaps_on_windows_is_left_out(system, expected):
    appdata = app(entry(root = "gameinstall"), rootoverrides = {"0": {"root": "gameinstall", "os": system}})

    assert cloudsaves.get_cloud_save_paths(appdata) == expected


###########################################################
# App info
###########################################################

CLOUD_INFO = '''    "ufs"
    {
        "maxnumfiles"   "5"
        "savefiles"
        {
            "0"
            {
                "root"      "WinMyDocuments"
                "path"      "SEGA\\Half-Life 2\\"
                "pattern"   "*.sav"
            }
        }
    }
    "depots"
'''


def test_the_json_records_the_cloud_saves(steam_store, tools, recording_command, reachable, no_manifest):
    data = app_info(steam_store, recording_command, APP_INFO.replace('    "depots"\n', CLOUD_INFO))

    assert data.get_value(config.JSON_KEY_STORE_CLOUD_SAVES) == "saves"
    assert data.get_value(config.JSON_KEY_STORE_PATHS) == ["USER_PROFILE_DIR/Documents/SEGA/Half-Life 2/*.sav"]


def test_a_game_without_cloud_is_recorded_as_such(steam_store, tools, recording_command, reachable, no_manifest):
    data = app_info(steam_store, recording_command, APP_INFO)

    assert data.get_value(config.JSON_KEY_STORE_CLOUD_SAVES) == "none"
