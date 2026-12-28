# Imports
import json
import os

# Third-party imports
import pytest

# Local imports
from joybox import config
from joybox import heroic
from joybox import runoptions


###########################################################
# Heroic Games Launcher
#
# Heroic owns the installs of the stores it runs. Its records say where a game
# is, and its prefix is where the game saves.
###########################################################

@pytest.fixture
def heroic_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising = False)
    folder = tmp_path / ".var/app/com.heroicgameslauncher.hgl/config/heroic"
    folder.mkdir(parents = True)
    return folder


def write_json(folder, name, value):
    (folder / name).parent.mkdir(parents = True, exist_ok = True)
    (folder / name).write_text(json.dumps(value))


def write_nile_record(folder, install_path):
    write_json(folder, "nile_config/nile/installed.json", [{"id": "amzn1.a", "path": str(install_path)}])


def test_a_native_install_keeps_its_own_config(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))

    assert heroic.get_config_dir() == str(tmp_path / "config" / "heroic")


@pytest.mark.parametrize("runner, name, records", [
    ("legendary", "legendaryConfig/legendary/installed.json", {"game": {"install_path": "/games/G"}}),
    ("gog", "gog_store/installed.json", {"installed": [{"appName": "game", "install_path": "/games/G"}]}),
    ("nile", "nile_config/nile/installed.json", [{"id": "game", "path": "/games/G"}]),
])
def test_each_runners_records_name_the_install_folder(heroic_dir, runner, name, records):
    assert heroic.get_installed_game_dir(runner, "game") == ""

    write_json(heroic_dir, name, records)

    assert heroic.get_installed_game_dir(runner, "game") == "/games/G"
    assert heroic.get_installed_game_dir(runner, "other") == ""


def test_the_games_own_prefix_beats_the_default_and_the_shared_one(tmp_path, heroic_dir):
    assert heroic.get_wine_prefix_dir("game") == str(tmp_path / "Games/Heroic/Prefixes/shared")

    write_json(heroic_dir, "config.json", {"defaultSettings": {"winePrefix": "/default"}})
    assert heroic.get_wine_prefix_dir("game") == "/default"

    write_json(heroic_dir, "GamesConfig/game.json", {"game": {"winePrefix": "~/own"}, "version": "v0"})
    assert heroic.get_wine_prefix_dir("game") == str(tmp_path / "own")


@pytest.mark.parametrize("wine_type, expected", [
    ("proton", "/p/pfx/drive_c/users/steamuser"),
    ("wine", "/p/drive_c/users/player"),
])
def test_the_folders_in_use_follow_the_kind_of_wine(heroic_dir, monkeypatch, wine_type, expected):
    monkeypatch.setattr(heroic.getpass, "getuser", lambda: "player")
    write_json(heroic_dir, "config.json", {"defaultSettings": {"winePrefix": "/p", "wineVersion": {"type": wine_type}}})
    translation_map = {config.TOKEN_USER_PROFILE_DIR: [], config.TOKEN_USER_PUBLIC_DIR: []}

    heroic.add_prefix_folders(translation_map, "game")

    assert heroic.get_active_prefix_folders("game")[config.TOKEN_USER_PROFILE_DIR] == expected
    assert translation_map[config.TOKEN_USER_PROFILE_DIR][0] == expected
    assert len(translation_map[config.TOKEN_USER_PROFILE_DIR]) == 2


def test_a_prefix_adds_its_wine_and_proton_folders(heroic_dir):
    write_json(heroic_dir, "config.json", {"defaultSettings": {"winePrefix": "/p"}})
    translation_map = {config.TOKEN_USER_PROFILE_DIR: [], config.TOKEN_USER_PUBLIC_DIR: []}

    heroic.add_prefix_folders(translation_map, "game")

    assert "/p/pfx/drive_c/users/steamuser" in translation_map[config.TOKEN_USER_PROFILE_DIR]
    assert translation_map[config.TOKEN_USER_PUBLIC_DIR] == [
        "/p/drive_c/users/Public", "/p/pfx/drive_c/users/Public"]


###########################################################
# Installing and launching
###########################################################

class SampleStore(heroic.HeroicStoreBase):
    HEROIC_RUNNER = heroic.RUNNER_NILE

    def __init__(self):
        super().__init__()
        self.running = ""

    def run_query_command(self, cmd, options = None, flags = runoptions.CallFlags()):
        return self.running


@pytest.fixture
def commands(monkeypatch, heroic_dir):
    ran = []
    monkeypatch.setattr(heroic.systemtools, "get_flatpak_tool", lambda: "flatpak")
    monkeypatch.setattr(heroic.command, "run_returncode_command", lambda cmd, flags: ran.append(cmd) or 0)
    return ran


def test_launching_runs_the_game_with_heroic_hidden(commands):
    assert SampleStore().launch("amzn1.a") is True

    assert commands == [[
        "flatpak", "run", "com.heroicgameslauncher.hgl", "--no-gui", "--no-sandbox",
        "heroic://launch?appName=amzn1.a&runner=nile"]]


@pytest.mark.parametrize("running, warned", [("com.heroicgameslauncher.hgl", 1), ("org.other", 0)])
def test_launching_warns_when_heroic_is_already_open(commands, monkeypatch, running, warned):
    warnings = []
    monkeypatch.setattr(heroic.logger, "log_warning", warnings.append)
    store = SampleStore()
    store.running = running

    assert store.launch("amzn1.a") is True
    assert len(warnings) == warned


def test_an_open_heroic_stops_an_install(commands):
    store = SampleStore()
    store.running = heroic.HEROIC_FLATPAK_ID

    assert store.install("amzn1.a") is False
    assert commands == []


@pytest.mark.parametrize("removed", [True, False])
def test_uninstalling_opens_heroic_and_checks_the_outcome(tmp_path, heroic_dir, commands, monkeypatch, removed):
    def run(cmd, flags):
        commands.append(cmd)
        if removed:
            write_json(heroic_dir, "nile_config/nile/installed.json", [])
        return 0
    monkeypatch.setattr(heroic.command, "run_returncode_command", run)
    write_nile_record(heroic_dir, tmp_path)

    assert SampleStore().uninstall("amzn1.a") is removed
    assert commands == [["flatpak", "run", "com.heroicgameslauncher.hgl", "--no-sandbox"]]


def test_an_open_heroic_stops_an_uninstall(tmp_path, heroic_dir, commands):
    write_nile_record(heroic_dir, tmp_path)
    store = SampleStore()
    store.running = heroic.HEROIC_FLATPAK_ID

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
    monkeypatch.setattr(heroic.command, "run_returncode_command", run)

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
        **heroic.get_active_prefix_folders("amzn1.a")}


@pytest.mark.parametrize("own, default, restored", [(True, False, False), (None, True, False), (False, True, True)])
def test_a_game_heroic_syncs_with_the_cloud_is_not_restored(tmp_path, heroic_dir, own, default, restored):
    write_nile_record(heroic_dir, tmp_path)
    write_json(heroic_dir, "config.json", {"defaultSettings": {"autoSyncSaves": default}})
    if own is not None:
        write_json(heroic_dir, "GamesConfig/amzn1.a.json", {"amzn1.a": {"autoSyncSaves": own}})

    assert bool(SampleStore().get_save_restore_dirs("amzn1.a")) is restored


def test_a_pretend_install_reports_success(commands):
    assert SampleStore().install("amzn1.a", flags = runoptions.CallFlags(pretend_run = True)) is True


def test_an_invalid_identifier_opens_nothing(commands):
    assert SampleStore().install("") is False
    assert SampleStore().uninstall("") is False
    assert SampleStore().launch(None) is False
    assert commands == []


###########################################################
# Sign-ins
###########################################################

@pytest.mark.parametrize("runner, variable, folder", [
    ("legendary", "LEGENDARY_CONFIG_PATH", "legendaryConfig/legendary"),
    ("nile", "NILE_CONFIG_PATH", "nile_config"),
])
def test_a_runners_tool_is_pointed_at_heroics_sign_in(heroic_dir, runner, variable, folder):
    options = heroic.create_tool_options(runner)

    assert options.get_env_var(variable) == str(heroic_dir / folder)
    assert heroic.get_sign_in_file(runner).startswith(str(heroic_dir / folder))


def test_niles_copy_has_the_sign_in_but_no_installs(tmp_path, heroic_dir):
    for name in ["current_user", "library", "installed"]:
        write_json(heroic_dir, "nile_config/nile/%s.json" % name, [])
    (heroic_dir / "nile_config/nile/a1.enc").write_bytes(b"secret")

    assert heroic.copy_nile_config(str(tmp_path / "copy")) is True
    assert sorted(os.listdir(tmp_path / "copy/nile")) == ["a1.enc", "current_user.json", "library.json"]


@pytest.mark.parametrize("output, expected", [
    ('{"access_token": "a"}', {"access_token": "a"}),
    ('{"error": true}', None),
    ("", None),
])
def test_gog_credentials_come_from_heroics_gogdl_unlogged(heroic_dir, recording_command, output, expected):
    recording_command.output = output

    assert heroic.get_gog_credentials() == expected
    assert recording_command.only()[-3:] == ["--auth-config-path", str(heroic_dir / "gog_store/auth.json"), "auth"]
    assert recording_command.calls[0]["kwargs"]["flags"].verbose is False


def test_a_saved_sign_in_needs_no_window(heroic_dir, commands):
    write_json(heroic_dir, "nile_config/nile/current_user.json", {})
    store = SampleStore()

    assert store.login() is True
    assert store.login() is True
    assert commands == []


@pytest.mark.parametrize("signed_in", [True, False])
def test_without_a_sign_in_heroic_is_opened_for_one(heroic_dir, commands, monkeypatch, signed_in):
    def run(cmd, flags):
        commands.append(cmd)
        if signed_in:
            write_json(heroic_dir, "nile_config/nile/current_user.json", {})
        return 0
    monkeypatch.setattr(heroic.command, "run_returncode_command", run)
    store = SampleStore()

    assert store.login() is signed_in
    assert store.is_logged_in() is signed_in
    assert commands == [heroic.get_window_command()]


def test_an_open_heroic_is_left_for_the_user_to_sign_in_with(commands):
    store = SampleStore()
    store.running = heroic.HEROIC_FLATPAK_ID

    assert store.login() is False
    assert commands == []
