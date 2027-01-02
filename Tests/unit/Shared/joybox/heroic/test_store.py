# Imports
import os

# Third-party imports
import pytest

# Local imports
from heroic_helpers import write_json, write_nile_record
from joybox import command
from joybox import config
from joybox import logger
from joybox import runoptions
from joybox import systemtools
from joybox.heroic import app
from joybox.heroic.store import HeroicStoreBase


###########################################################
# Installing and launching
#
# Heroic installs and uninstalls only from its own window, so JoyBox opens it
# and checks its records afterwards.
###########################################################

class SampleStore(HeroicStoreBase):
    HEROIC_RUNNER = app.RUNNER_NILE

    def __init__(self):
        super().__init__()
        self.running = ""

    def run_query_command(self, cmd, options = None, flags = runoptions.CallFlags()):
        return self.running


@pytest.fixture
def commands(monkeypatch, heroic_dir):
    ran = []
    monkeypatch.setattr(systemtools, "get_flatpak_tool", lambda: "flatpak")
    monkeypatch.setattr(command, "run_returncode_command", lambda cmd, flags: ran.append(cmd) or 0)
    monkeypatch.setattr(command, "run_output_command", lambda cmd: "")
    return ran


def test_launching_runs_the_game_with_heroic_hidden(commands):
    assert SampleStore().launch("amzn1.a") is True

    assert commands == [[
        "flatpak", "run", "com.heroicgameslauncher.hgl", "--no-gui", "--no-sandbox",
        "heroic://launch?appName=amzn1.a&runner=nile"]]


@pytest.mark.parametrize("running, warned", [("com.heroicgameslauncher.hgl", 1), ("org.other", 0)])
def test_launching_warns_when_heroic_is_already_open(commands, monkeypatch, running, warned):
    warnings = []
    monkeypatch.setattr(logger, "log_warning", warnings.append)
    monkeypatch.setattr(command, "run_output_command", lambda cmd: running)

    assert SampleStore().launch("amzn1.a") is True
    assert len(warnings) == warned


def test_an_open_heroic_stops_an_install(commands):
    store = SampleStore()
    store.running = app.HEROIC_FLATPAK_ID

    assert store.install("amzn1.a") is False
    assert commands == []


@pytest.mark.parametrize("removed", [True, False])
def test_uninstalling_opens_heroic_and_checks_the_outcome(tmp_path, heroic_dir, commands, monkeypatch, removed):
    def run(cmd, flags):
        commands.append(cmd)
        if removed:
            write_json(heroic_dir / "nile_config/nile/installed.json", [])
        return 0
    monkeypatch.setattr(command, "run_returncode_command", run)
    write_nile_record(heroic_dir, tmp_path)

    assert SampleStore().uninstall("amzn1.a") is removed
    assert commands == [["flatpak", "run", "com.heroicgameslauncher.hgl", "--no-sandbox"]]


def test_an_open_heroic_stops_an_uninstall(tmp_path, heroic_dir, commands):
    write_nile_record(heroic_dir, tmp_path)
    store = SampleStore()
    store.running = app.HEROIC_FLATPAK_ID

    assert store.uninstall("amzn1.a") is False
    assert commands == []


def test_a_game_that_is_not_installed_needs_no_uninstall(commands):
    assert SampleStore().uninstall("amzn1.a") is True
    assert commands == []


def test_an_installed_game_is_not_installed_again(tmp_path, heroic_dir, commands):
    write_nile_record(heroic_dir, tmp_path)

    assert SampleStore().is_installed("amzn1.a") is True
    assert SampleStore().install("amzn1.a") is True
    assert commands == []


@pytest.mark.parametrize("confirmed", [True, False])
def test_installing_opens_the_prompt_and_checks_the_outcome(tmp_path, heroic_dir, commands, monkeypatch, confirmed):
    def run(cmd, flags):
        commands.append(cmd)
        if confirmed:
            write_nile_record(heroic_dir, tmp_path)
        return 0
    monkeypatch.setattr(command, "run_returncode_command", run)

    assert SampleStore().install("amzn1.a") is confirmed
    assert "--no-gui" not in commands[0]


def test_a_recorded_game_whose_folder_is_gone_is_not_installed(tmp_path, heroic_dir):
    write_nile_record(heroic_dir, os.path.join(tmp_path, "gone"))

    assert SampleStore().is_installed("amzn1.a") is False


def test_an_installed_games_saves_go_back_to_its_folder_and_prefix(tmp_path, heroic_dir):
    assert SampleStore().get_save_restore_dirs("amzn1.a") == {}

    write_nile_record(heroic_dir, tmp_path)

    assert SampleStore().get_save_restore_dirs("amzn1.a") == {
        config.TOKEN_GAME_INSTALL_DIR: str(tmp_path),
        **app.get_active_prefix_folders("amzn1.a")}


@pytest.mark.parametrize("own, default, restored", [(True, False, False), (None, True, False), (False, True, True)])
def test_a_game_heroic_syncs_with_the_cloud_is_not_restored(tmp_path, heroic_dir, own, default, restored):
    write_nile_record(heroic_dir, tmp_path)
    write_json(heroic_dir / "config.json", {"defaultSettings": {"autoSyncSaves": default}})
    if own is not None:
        write_json(heroic_dir / "GamesConfig/amzn1.a.json", {"amzn1.a": {"autoSyncSaves": own}})

    assert bool(SampleStore().get_save_restore_dirs("amzn1.a")) is restored


def test_a_pretend_install_reports_success(commands):
    assert SampleStore().install("amzn1.a", flags = runoptions.CallFlags(pretend_run = True)) is True


def test_an_invalid_identifier_opens_nothing(commands):
    assert SampleStore().install("") is False
    assert SampleStore().uninstall("") is False
    assert SampleStore().launch(None) is False
    assert commands == []


def test_a_saved_sign_in_needs_no_window(heroic_dir, commands):
    write_json(heroic_dir / "nile_config/nile/current_user.json", {})
    store = SampleStore()

    assert store.login() is True
    assert store.login() is True
    assert commands == []


@pytest.mark.parametrize("signed_in", [True, False])
def test_without_a_sign_in_heroic_is_opened_for_one(heroic_dir, commands, monkeypatch, signed_in):
    def run(cmd, flags):
        commands.append(cmd)
        if signed_in:
            write_json(heroic_dir / "nile_config/nile/current_user.json", {})
        return 0
    monkeypatch.setattr(command, "run_returncode_command", run)
    store = SampleStore()

    assert store.login() is signed_in
    assert store.is_logged_in() is signed_in
    assert commands == [app.get_window_command()]


def test_an_open_heroic_is_left_for_the_user_to_sign_in_with(commands):
    store = SampleStore()
    store.running = app.HEROIC_FLATPAK_ID

    assert store.login() is False
    assert commands == []
