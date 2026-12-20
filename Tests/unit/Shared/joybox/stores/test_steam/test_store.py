# Imports
import inspect
import json
import os
import time

# Third-party imports
import pytest

# Local imports
from joybox import config
from joybox import storebase
from joybox.stores import steam
from steam_helpers import STEAM_SETTINGS, STEAMID64


@pytest.fixture
def tools(monkeypatch):
    installed = {"SteamCMD": "/tools/steamcmd", "Steam": "/tools/steam", "SteamDepotDownloader": "/tools/depot"}
    monkeypatch.setattr(steam.programs, "is_tool_installed", lambda name: name in installed)
    monkeypatch.setattr(steam.programs, "get_tool_program", installed.get)
    return installed


@pytest.fixture
def no_manifest(monkeypatch):
    class EmptyManifest:
        def find_entry_by_steamid(self, **kwargs):
            return None
        def find_entry_by_name(self, **kwargs):
            return None
    monkeypatch.setattr(steam.manifest, "get_manifest_instance", EmptyManifest)


###########################################################
# Construction
###########################################################

@pytest.mark.parametrize("missing", [key for key, _ in STEAM_SETTINGS if key != "steam_arch"] + ["steam_install_dir"])
def test_every_setting_is_required(isolated_settings, tmp_path, missing):
    for key, value in STEAM_SETTINGS + [("steam_install_dir", str(tmp_path))]:
        isolated_settings.set_value("UserData.Steam", key, "" if key == missing else value)

    with pytest.raises(RuntimeError):
        steam.Steam()


def test_the_store_describes_itself(steam_store):
    assert steam_store.get_name() == config.StoreType.STEAM.val()
    assert steam_store.get_type() == config.StoreType.STEAM
    assert steam_store.get_platform() == config.Platform.COMPUTER_STEAM
    assert steam_store.get_supercategory() == config.Supercategory.ROMS
    assert steam_store.get_category() == config.Category.COMPUTER
    assert steam_store.get_subcategory() == config.Subcategory.COMPUTER_STEAM
    assert steam_store.get_key() == config.JSON_KEY_STEAM
    assert steam_store.get_preferred_platform() == "linux"
    assert steam_store.get_preferred_architecture() == "64"
    assert steam_store.get_account_name() == "player"
    assert steam_store.get_user_name() == "Player"
    assert steam_store.get_web_api_key() == "apikey"
    assert steam_store.can_handle_installing() and steam_store.can_handle_launching()
    assert steam_store.can_import_purchases() and steam_store.can_download_purchases()


def test_metadata_is_found_by_page_and_everything_else_by_appid(steam_store):
    keys = steam_store.get_identifier_keys()

    assert keys.pop(config.StoreIdentifierType.METADATA) == config.JSON_KEY_STORE_APPURL
    assert set(keys.values()) == {config.JSON_KEY_STORE_APPID}


###########################################################
# Logging in
###########################################################

def test_login_runs_steamcmd_once(steam_store, tools, recording_command):
    assert steam_store.login() is True
    assert steam_store.login() is True

    assert recording_command.only() == ["/tools/steamcmd", "+login", "player", "+quit"]


def test_a_failed_login_is_not_remembered(steam_store, tools, recording_command):
    recording_command.returncode = 1

    assert steam_store.login() is False
    assert steam_store.is_logged_in() is False


def test_login_needs_steamcmd(steam_store, tools, recording_command):
    tools.clear()

    assert steam_store.login() is False
    assert recording_command.calls == []


###########################################################
# Purchases
###########################################################

@pytest.fixture
def owned(steam_store, reachable, monkeypatch, tmp_path):
    state = {"json": {"response": {"games": [{"appid": 220, "name": " Half-Life 2 "}, {"appid": 400, "name": "Portal"}]}},
             "fetched": []}
    reachable["all"] = True
    monkeypatch.setattr(steam_store, "get_purchases_cache_dir", lambda: str(tmp_path / "cache"))

    def get_remote_json(url, params = None, **kwargs):
        state["fetched"].append(url)
        state.setdefault("params", []).append(params)
        return state["json"]
    monkeypatch.setattr(steam.network, "get_remote_json", get_remote_json)
    state["cache"] = tmp_path / "cache" / "steam_purchases_cache.json"
    return state


def test_owned_games_become_purchases(steam_store, owned, reachable):
    purchases = steam_store.get_latest_purchases()

    assert [p.get_value(config.JSON_KEY_STORE_APPID) for p in purchases] == ["220", "400"]
    first = purchases[0]
    assert first.get_value(config.JSON_KEY_STORE_NAME) == "Half-Life 2"
    assert first.get_value(config.JSON_KEY_STORE_APPURL) == "https://store.steampowered.com/app/220"
    assert first.get_value(config.JSON_KEY_STORE_BRANCHID) == "public"
    assert "steamid=%s" % STEAMID64 in owned["fetched"][0]
    assert owned["params"][0] == {"key": "apikey"}
    assert "apikey" not in owned["fetched"][0]


def test_each_purchase_probes_its_page_once(steam_store, owned, reachable):
    steam_store.get_latest_purchases()

    pages = [url for url in reachable["probed"] if "/app/" in url]
    assert pages == ["https://store.steampowered.com/app/220", "https://store.steampowered.com/app/400"]


def test_purchases_are_cached_for_a_day(steam_store, owned):
    steam_store.get_latest_purchases(verbose = True)
    owned["json"] = {"response": {"games": []}}

    again = steam_store.get_latest_purchases(verbose = True)

    assert len(owned["fetched"]) == 1
    assert [p.get_value(config.JSON_KEY_STORE_APPID) for p in again] == ["220", "400"]


def test_a_stale_cache_is_refreshed(steam_store, owned):
    steam_store.get_latest_purchases()
    day_ago = time.time() - 25 * 3600
    os.utime(owned["cache"], (day_ago, day_ago))

    steam_store.get_latest_purchases()

    assert len(owned["fetched"]) == 2


def test_an_empty_library_is_served_from_the_cache(steam_store, owned):
    owned["json"] = {"response": {"games": []}}
    assert steam_store.get_latest_purchases() == []

    assert steam_store.get_latest_purchases() == []
    assert len(owned["fetched"]) == 1


@pytest.mark.parametrize("cached", [{"not": "a list"}, ["not a dict"]])
def test_an_unreadable_cache_is_refetched(steam_store, owned, cached):
    owned["cache"].parent.mkdir(parents = True)
    owned["cache"].write_text(json.dumps(cached))

    assert len(steam_store.get_latest_purchases(verbose = True)) == 2
    assert len(owned["fetched"]) == 1


def test_an_unreadable_cache_is_refetched_quietly(steam_store, owned):
    owned["cache"].parent.mkdir(parents = True)
    owned["cache"].write_text(json.dumps({"not": "a list"}))

    assert len(steam_store.get_latest_purchases()) == 2
    assert len(owned["fetched"]) == 1


def test_purchases_need_the_api(steam_store, owned, reachable):
    owned["json"] = None
    assert steam_store.get_latest_purchases() is None

    reachable["all"] = False
    assert steam_store.get_latest_purchases() is None


def test_a_failed_cache_write_still_returns_purchases(steam_store, owned, monkeypatch):
    monkeypatch.setattr(storebase.store.serialization, "write_json_file", lambda **kwargs: False)

    assert len(steam_store.get_latest_purchases(verbose = True)) == 2


###########################################################
# App info
###########################################################

APP_INFO = '''Connecting anonymously to Steam Public...OK
"220"
{
    "common"
    {
        "name"      " Half-Life 2 "
        "controller_support"        "full"
    }
    "config"
    {
        "installdir"        "Half-Life 2"
    }
    "depots"
    {
        "branches"
        {
            "public"
            {
                "buildid"       "100"
                "timeupdated"   "1700000000"
            }
            "beta"
            {
                "buildid"       "200"
            }
        }
    }
}
'''


def app_info(steam_store, recording_command, output, branch = None):
    recording_command.output = output
    return steam_store.get_latest_jsondata("220", branch = branch)


def test_app_info_is_parsed(steam_store, tools, recording_command, reachable, no_manifest):
    data = app_info(steam_store, recording_command, APP_INFO + "Unloading Steam API...\n")

    assert recording_command.only() == ["/tools/steamcmd", "+login", "anonymous", "+app_info_print", "220", "+quit"]
    assert data.get_value(config.JSON_KEY_STORE_NAME) == "Half-Life 2"
    assert data.get_value(config.JSON_KEY_STORE_CONTROLLER_SUPPORT) == "full"
    assert data.get_value(config.JSON_KEY_STORE_INSTALLDIR) == "STORE_INSTALL_DIR/steamapps/common/Half-Life 2"
    assert data.get_value(config.JSON_KEY_STORE_BUILDDATE) == "1700000000"


def test_no_branch_reads_the_public_build(steam_store, tools, recording_command, reachable, no_manifest):
    data = app_info(steam_store, recording_command, APP_INFO)

    assert data.get_value(config.JSON_KEY_STORE_BRANCHID) == "public"
    assert data.get_value(config.JSON_KEY_STORE_BUILDID) == "100"


def test_a_named_branch_reads_its_own_build(steam_store, tools, recording_command, reachable, no_manifest):
    data = app_info(steam_store, recording_command, APP_INFO, branch = "beta")

    assert data.get_value(config.JSON_KEY_STORE_BRANCHID) == "beta"
    assert data.get_value(config.JSON_KEY_STORE_BUILDID) == "200"
    assert data.get_value(config.JSON_KEY_STORE_BUILDDATE) == "unknown"


def test_output_without_the_app_is_refused(steam_store, tools, recording_command, no_manifest):
    assert app_info(steam_store, recording_command, "Connecting...\nNo app info\n") is None
    assert app_info(steam_store, recording_command, '"220"\n{\n    "common" {\n') is None


def test_app_info_needs_output_steamcmd_and_an_id(steam_store, tools, recording_command):
    assert app_info(steam_store, recording_command, "") is None
    assert steam_store.get_latest_jsondata("") is None
    tools.clear()
    assert steam_store.get_latest_jsondata("220") is None


def test_manifest_paths_join_the_app_info(steam_store, tools, recording_command, reachable, monkeypatch):
    class Entry:
        def get_paths(self, base_path, store_name = None):
            return [base_path + "/saves", "GAME_INSTALL_DIR/cfg"]
        def get_keys(self):
            return ["HKEY_CURRENT_USER/Software/Valve"]

    class OneEntryManifest:
        def find_entry_by_steamid(self, steamid, **kwargs):
            return Entry() if steamid == "220" else None
        def find_entry_by_name(self, **kwargs):
            return None

    monkeypatch.setattr(steam.manifest, "get_manifest_instance", OneEntryManifest)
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

    class OneEntryManifest:
        def find_entry_by_steamid(self, steamid, **kwargs):
            return Entry()
        def find_entry_by_name(self, **kwargs):
            return None

    monkeypatch.setattr(steam.manifest, "get_manifest_instance", OneEntryManifest)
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

    class OneEntryManifest:
        def find_entry_by_steamid(self, steamid, **kwargs):
            return Entry()
        def find_entry_by_name(self, **kwargs):
            return None

    monkeypatch.setattr(steam.manifest, "get_manifest_instance", OneEntryManifest)
    data = app_info(steam_store, recording_command, APP_INFO_WITHOUT_INSTALLDIR)

    assert bases == [None]
    assert data.get_value(config.JSON_KEY_STORE_NAME) == "Half-Life 2"
    assert not data.get_value(config.JSON_KEY_STORE_INSTALLDIR)
    assert "GAME_INSTALL_DIR/cfg" in data.get_value(config.JSON_KEY_STORE_PATHS)


def test_a_scalar_app_entry_gives_only_the_defaults(steam_store, tools, recording_command, reachable, no_manifest):
    data = app_info(steam_store, recording_command, '"220" "unavailable"\n')

    assert data.get_value(config.JSON_KEY_STORE_APPID) == "220"
    assert data.get_value(config.JSON_KEY_STORE_BRANCHID) == "public"
    assert not data.get_value(config.JSON_KEY_STORE_NAME)


###########################################################
# Pages and assets
###########################################################

def test_the_latest_url_is_the_store_page(steam_store, reachable):
    reachable["all"] = True

    assert steam_store.get_latest_url("220") == "https://store.steampowered.com/app/220"
    assert steam_store.get_latest_url("") is None


def test_asset_urls_by_type(steam_store, reachable, monkeypatch):
    reachable["all"] = True
    monkeypatch.setattr(steam.steamlookups, "get_steam_trailer", lambda appid, **kwargs: "trailer-%s.mp4" % appid)

    assert "220/library_600x900_2x.jpg" in steam_store.get_latest_asset_url("220", config.AssetType.BOXFRONT)
    assert steam_store.get_latest_asset_url("220", config.AssetType.VIDEO) == "trailer-220.mp4"
    assert steam_store.get_latest_asset_url("220", config.AssetType.LABEL) is None
    assert steam_store.get_latest_asset_url("", config.AssetType.BOXFRONT) is None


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


def test_install_passes_every_command_to_steamcmd(steam_store, tools, recording_command):
    # SteamCMD only runs arguments that start with a plus
    assert steam_store.install("220") is True

    assert recording_command.only() == [
        "/tools/steamcmd",
        "+@sSteamCmdForcePlatformType", "linux",
        "+login", "player",
        "+app_update", "220", "validate",
        "+quit"]


def test_launch_opens_the_steam_url(steam_store, tools, recording_command):
    assert steam_store.launch("220") is True

    assert recording_command.only() == ["/tools/steam", "steam://rungameid/220"]


def test_launch_checks_the_identifier_as_a_launch_identifier(steam_store, tools, recording_command, monkeypatch):
    monkeypatch.setattr(steam_store, "is_valid_launch_identifier", lambda identifier: False)
    monkeypatch.setattr(steam_store, "is_valid_install_identifier", lambda identifier: True)

    assert steam_store.launch("220") is False
    assert recording_command.calls == []


@pytest.mark.parametrize("action", ["install", "launch"])
def test_a_failed_command_is_reported(steam_store, tools, recording_command, action):
    recording_command.returncode = 1

    assert getattr(steam_store, action)("220") is False


@pytest.mark.parametrize("action", ["install", "launch", "download"])
def test_an_invalid_identifier_runs_nothing(steam_store, tools, recording_command, tmp_path, action):
    args = ("", str(tmp_path)) if action == "download" else ("",)

    assert getattr(steam_store, action)(*args) is False
    assert recording_command.calls == []


@pytest.mark.parametrize("action,tool", [("install", "SteamCMD"), ("launch", "Steam"), ("download", "SteamDepotDownloader")])
def test_a_missing_tool_stops_the_program(steam_store, tools, recording_command, tmp_path, action, tool):
    del tools[tool]
    args = ("220", str(tmp_path)) if action == "download" else ("220",)

    with pytest.raises(SystemExit):
        getattr(steam_store, action)(*args)


@pytest.mark.parametrize("action,tool", [("install", "SteamCMD"), ("launch", "Steam"), ("download", "SteamDepotDownloader")])
def test_a_missing_tool_fails_when_the_error_does_not_quit(steam_store, tools, recording_command, monkeypatch, tmp_path, action, tool):
    del tools[tool]
    monkeypatch.setattr(steam.logger, "log_error", lambda message, **kwargs: None)
    args = ("220", str(tmp_path)) if action == "download" else ("220",)

    assert getattr(steam_store, action)(*args) is False
    assert recording_command.calls == []


###########################################################
# Downloading
###########################################################

@pytest.fixture
def depot(steam_store, tools, recording_command, monkeypatch, tmp_path):
    state = {"archived": [], "archive_ok": True, "temp": tmp_path / "depot-temp", "temp_kwargs": []}

    def create_temporary_directory(**kwargs):
        state["temp_kwargs"].append(kwargs)
        state["temp"].mkdir()
        return (True, str(state["temp"]))
    monkeypatch.setattr(steam.fileops, "create_temporary_directory", create_temporary_directory)

    real_archive_folder = inspect.signature(steam.backup.archive_folder)

    def archive_folder(input_path, output_path, **kwargs):
        real_archive_folder.bind(input_path, output_path, **kwargs)
        state["archived"].append((input_path, kwargs))
        if state["archive_ok"]:
            os.makedirs(output_path, exist_ok = True)
            with open(os.path.join(output_path, "220.7z"), "w", encoding = "utf-8"):
                pass
        return state["archive_ok"]
    monkeypatch.setattr(steam.backup, "archive_folder", archive_folder)
    return state


def test_a_download_is_archived_and_its_temp_removed(steam_store, depot, recording_command, tmp_path):
    output = tmp_path / "out"

    assert steam_store.download("220", str(output)) is True

    assert recording_command.only() == [
        "/tools/depot", "-app", "220", "-os", "linux", "-osarch", "64", "-dir", str(depot["temp"]),
        "-username", "player", "-remember-password"]
    assert depot["archived"][0][1]["exclude_paths"] == [".DepotDownloader"]
    assert not depot["temp"].exists()


def test_a_beta_branch_is_downloaded_as_such(steam_store, depot, recording_command, tmp_path):
    steam_store.download("220", str(tmp_path / "out"), branch = "beta")
    steam_store.download("220", str(tmp_path / "out"), branch = "public")

    beta_cmd = recording_command.calls[0]["cmd"]
    assert beta_cmd[beta_cmd.index("-beta") + 1] == "beta"
    assert "-beta" not in recording_command.calls[1]["cmd"]


def test_a_download_without_an_account_name_is_anonymous(steam_store, depot, recording_command, monkeypatch, tmp_path):
    monkeypatch.setattr(steam_store, "get_account_name", lambda: "")

    assert steam_store.download("220", str(tmp_path / "out")) is True
    assert "-username" not in recording_command.only()


def test_a_failed_download_removes_its_temp(steam_store, depot, recording_command, tmp_path):
    recording_command.returncode = 1

    assert steam_store.download("220", str(tmp_path / "out")) is False
    assert depot["archived"] == []
    assert not depot["temp"].exists()


def test_a_failed_archive_removes_its_temp(steam_store, depot, tmp_path):
    depot["archive_ok"] = False

    assert steam_store.download("220", str(tmp_path / "out")) is False
    assert not depot["temp"].exists()


def test_a_pretend_download_makes_no_real_temp_directory(steam_store, depot, tmp_path):
    steam_store.download("220", str(tmp_path / "out"), pretend_run = True)

    assert depot["temp_kwargs"][0]["pretend_run"] is True


def test_a_download_needs_a_temp_directory(steam_store, depot, recording_command, monkeypatch, tmp_path):
    monkeypatch.setattr(steam.fileops, "create_temporary_directory", lambda **kwargs: (False, "no"))

    assert steam_store.download("220", str(tmp_path / "out")) is False
    assert recording_command.calls == []


###########################################################
# Paths
###########################################################

def test_the_prefix_joins_the_translation_map(steam_store):
    prefix = steam.get_steam_prefix_dir(steam_store.get_install_dir(), "220")

    translation_map = steam_store.build_path_translation_map(appid = "220")

    assert prefix in translation_map[config.TOKEN_USER_REGISTRY_DIR]
    assert os.path.join(prefix, "drive_c", "users", "steamuser") in translation_map[config.TOKEN_USER_PROFILE_DIR]
    assert os.path.join(prefix, "drive_c", "users", "Public") in translation_map[config.TOKEN_USER_PUBLIC_DIR]
    assert prefix not in str(steam_store.build_path_translation_map())


def test_user_id_paths_get_every_id_form(steam_store):
    variants = steam_store.add_path_variants(["userdata/STORE_USER_ID/220"])

    missing = [
        format_type for format_type in [
            config.SteamIDFormatType.STEAMID_64, config.SteamIDFormatType.STEAMID_3S, config.SteamIDFormatType.STEAMID_CS]
        if "userdata/%s/220" % steam_store.get_user_id(format_type) not in variants]

    assert not missing, missing


def test_paths_without_a_user_id_get_no_id_variants(steam_store):
    variants = steam_store.add_path_variants(["GAME_INSTALL_DIR/cfg"])

    assert not any(steam_store.get_user_id() in path for path in variants)


###########################################################
# Saved sign-in
#
# The purchase step checks these files before running the store's tool, so
# they must be where the tool keeps its sign-in.
###########################################################

def test_steam_purchases_need_the_web_api_settings_not_a_sign_in(steam_store):
    assert "steam_web_api_key" in steam_store.get_login_hint()
    assert steam_store.has_saved_login() is True
