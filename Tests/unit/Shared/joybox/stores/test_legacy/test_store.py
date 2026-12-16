# Imports
import configparser
import os
import subprocess
import sys

# Third-party imports
import pytest

# Local imports
from joybox import config
from joybox.stores import legacy
from legacy_helpers import HEIRLOOM


###########################################################
# Construction
###########################################################

def test_a_username_is_required(isolated_settings, tmp_path):
    isolated_settings.set_value("UserData.Legacy", "legacy_username", "")
    isolated_settings.set_value("UserData.Legacy", "legacy_install_dir", str(tmp_path))

    with pytest.raises(RuntimeError):
        legacy.Legacy()


def test_an_install_dir_is_required(isolated_settings):
    isolated_settings.set_value("UserData.Legacy", "legacy_username", "player")
    isolated_settings.set_value("UserData.Legacy", "legacy_install_dir", "")

    with pytest.raises(RuntimeError):
        legacy.Legacy()


def test_the_store_describes_itself(legacy_store, tmp_path):
    assert legacy_store.get_name() == config.StoreType.LEGACY.val()
    assert legacy_store.get_type() == config.StoreType.LEGACY
    assert legacy_store.get_platform() == config.Platform.COMPUTER_LEGACY_GAMES
    assert legacy_store.get_supercategory() == config.Supercategory.ROMS
    assert legacy_store.get_category() == config.Category.COMPUTER
    assert legacy_store.get_subcategory() == config.Subcategory.COMPUTER_LEGACY_GAMES
    assert legacy_store.get_key() == config.JSON_KEY_LEGACY
    assert legacy_store.get_user_name() == "player"
    assert legacy_store.get_install_dir() == str(tmp_path / "legacy")
    assert legacy_store.can_import_purchases() and legacy_store.can_download_purchases()


def test_assets_use_the_page_metadata_and_page_search_the_name_and_everything_else_the_appid(legacy_store):
    keys = legacy_store.get_identifier_keys()

    assert keys.pop(config.StoreIdentifierType.ASSET) == config.JSON_KEY_STORE_APPURL
    assert keys.pop(config.StoreIdentifierType.METADATA) == config.JSON_KEY_STORE_NAME
    assert keys.pop(config.StoreIdentifierType.PAGE) == config.JSON_KEY_STORE_NAME
    assert set(keys.values()) == {config.JSON_KEY_STORE_APPID}


###########################################################
# Logging in
###########################################################

def test_login_runs_heirloom_login_then_refresh_once(legacy_store, tools, recording_command):
    assert legacy_store.login() is True
    assert legacy_store.login() is True

    assert [call["cmd"] for call in recording_command.calls] == [HEIRLOOM + ["login"], HEIRLOOM + ["refresh"]]
    assert legacy_store.is_logged_in() is True


def test_login_passes_its_run_flags_through(legacy_store, tools, recording_command):
    legacy_store.login(verbose = True, pretend_run = True, exit_on_failure = True)

    # The login, then the refresh
    assert [call["kwargs"] for call in recording_command.calls] == [
        {"verbose": True, "pretend_run": True, "exit_on_failure": True}] * 2


def test_a_failed_login_skips_the_refresh_and_is_not_remembered(legacy_store, tools, recording_command):
    recording_command.returncode = 1

    assert legacy_store.login() is False
    assert recording_command.only() == HEIRLOOM + ["login"]
    assert legacy_store.is_logged_in() is False


def test_a_failed_refresh_is_not_remembered(legacy_store, tools, monkeypatch):
    ran = []

    def run_interactive_command(cmd, **kwargs):
        ran.append(cmd[-1])
        return 0 if cmd[-1] == "login" else 1

    monkeypatch.setattr(legacy.command, "run_interactive_command", run_interactive_command)

    assert legacy_store.login() is False
    assert ran == ["login", "refresh"]
    assert legacy_store.is_logged_in() is False


@pytest.mark.parametrize("tool", ["PythonVenvPython", "Heirloom"])
def test_login_needs_python_and_heirloom(legacy_store, tools, recording_command, tool):
    del tools[tool]

    assert legacy_store.login() is False
    assert recording_command.calls == []


###########################################################
# Saved sign-in
#
# Heirloom prompts for its whole config on first run, so a saved password
# lets the store write that config itself and sign in without prompting.
###########################################################

CONFIG_SCRIPT_RUNS = HEIRLOOM[:1] + ["-c", legacy.HEIRLOOM_CONFIG_SCRIPT]


def config_file(legacy_store):
    return legacy_store.get_heirloom_config_file()


def test_the_saved_sign_in_is_heirlooms_config(legacy_store, tmp_path):
    assert legacy_store.get_login_files() == [str(tmp_path / "home" / ".config" / "heirloom" / "config.ini")]


def test_a_saved_password_writes_heirlooms_config_before_signing_in(legacy_store, isolated_settings, tools, recording_command, tmp_path):
    isolated_settings.set_value("UserData.Legacy", "legacy_password", "hunter2")

    assert legacy_store.login() is True

    commands = [call["cmd"] for call in recording_command.calls]
    assert commands == [
        CONFIG_SCRIPT_RUNS + ["/tools", config_file(legacy_store), "player", str(tmp_path / "legacy")],
        HEIRLOOM + ["login"],
        HEIRLOOM + ["refresh"]]


def test_the_password_reaches_heirloom_only_through_its_environment(legacy_store, isolated_settings, tools, recording_command):
    isolated_settings.set_value("UserData.Legacy", "legacy_password", "hunter2")

    legacy_store.login()

    config_call = recording_command.calls[0]
    assert config_call["options"].get_env_var("HEIRLOOM_PASSWORD") == "hunter2"
    assert "hunter2" not in config_call["cmd"]


def test_an_existing_config_is_left_alone(legacy_store, isolated_settings, tools, recording_command):
    isolated_settings.set_value("UserData.Legacy", "legacy_password", "hunter2")
    os.makedirs(os.path.dirname(config_file(legacy_store)))
    with open(config_file(legacy_store), "w", encoding = "utf-8") as handle:
        handle.write("[HeirloomGM]\n")

    legacy_store.login()

    assert [call["cmd"] for call in recording_command.calls] == [HEIRLOOM + ["login"], HEIRLOOM + ["refresh"]]


def test_without_a_saved_password_heirloom_prompts_for_its_config(legacy_store, tools, recording_command):
    assert legacy_store.write_heirloom_config(HEIRLOOM) is False
    assert recording_command.calls == []


@pytest.mark.parametrize("returncode,written", [(0, True), (1, False)])
def test_the_config_write_reports_whether_it_worked(legacy_store, isolated_settings, tools, recording_command, returncode, written):
    isolated_settings.set_value("UserData.Legacy", "legacy_password", "hunter2")
    recording_command.returncode = returncode

    assert legacy_store.write_heirloom_config(HEIRLOOM, verbose = True, pretend_run = True, exit_on_failure = True) is written
    assert recording_command.calls[0]["kwargs"] == {"verbose": True, "pretend_run": True, "exit_on_failure": True}


def test_the_config_script_writes_what_heirloom_reads(tmp_path):
    # A stand-in heirloom package, so the script runs as written without a keyring.
    package = tmp_path / "lib" / "heirloom" / "password_functions"
    package.mkdir(parents = True)
    (tmp_path / "lib" / "heirloom" / "__init__.py").write_text("")
    (package / "__init__.py").write_text(
        "key = []\n"
        "def get_encryption_key():\n    return key[0] if key else None\n"
        "def set_encryption_key():\n    key.append(b'k')\n"
        "def encrypt_password(password):\n    return ('enc:' + password).encode('utf-8')\n")
    target = tmp_path / "config" / "heirloom" / "config.ini"

    subprocess.run(
        [sys.executable, "-c", legacy.HEIRLOOM_CONFIG_SCRIPT, str(tmp_path / "lib"), str(target), "player", str(tmp_path / "games")],
        env = {**os.environ, "HEIRLOOM_PASSWORD": "hunter2"},
        check = True)

    parser = configparser.ConfigParser(default_section = "HeirloomGM")
    parser.read(target)
    values = parser["HeirloomGM"]
    assert (values["user"], values["password"]) == ("player", "enc:hunter2")
    assert values["base_install_dir"] == str(tmp_path / "games") + os.sep
    assert values["default_installation_method"] == "7zip"
    assert values["wine_path"] and values["7zip_path"]
    assert os.stat(target).st_mode & 0o777 == 0o600
