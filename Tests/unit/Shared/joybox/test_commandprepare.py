# Imports
import os

# Third-party imports
import pytest

# Local imports
from joybox import commandbase, config
from joybox import commandprepare
from joybox import runoptions
from joybox import sandbox
from joybox import sandboxpaths
from joybox import sandboxprefix


###########################################################
# Powershell
###########################################################

def test_a_plain_command_is_wrapped_for_powershell():
    new_cmd, _ = commandprepare.setup_powershell_command(["Get-Process"])

    assert new_cmd == ["powershell", "-NoProfile", "-Command", "Get-Process"]


def test_the_profile_is_not_loaded():
    # A developer's own profile changes what the command sees.
    new_cmd, _ = commandprepare.setup_powershell_command(["Get-Process"])

    assert "-NoProfile" in new_cmd


def test_a_command_that_already_calls_powershell_is_not_wrapped_twice():
    new_cmd, _ = commandprepare.setup_powershell_command(["powershell", "-Command", "Get-Process"])

    assert new_cmd == ["powershell", "-Command", "Get-Process"]


def test_a_powershell_executable_is_recognised():
    new_cmd, _ = commandprepare.setup_powershell_command([r"C:\Windows\powershell.exe", "-Command", "x"])

    assert new_cmd[0] == r"C:\Windows\powershell.exe"


def test_a_string_command_is_split_into_a_list():
    new_cmd, _ = commandprepare.setup_powershell_command("Get-Process -Name x")

    assert new_cmd == ["powershell", "-NoProfile", "-Command", "Get-Process", "-Name", "x"]


def test_preparing_for_powershell_leaves_the_original_options_alone():
    options = commandbase.create_command_options()

    _, new_options = commandprepare.setup_powershell_command(["Get-Process"], options = options)

    assert new_options is not options


###########################################################
# AppImages
###########################################################

def test_an_appimage_with_a_home_directory_gets_its_own_config_paths(tmp_path):
    # An AppImage otherwise writes into the real ~/.config, which is the whole
    # reason the sidecar home directory exists.
    appimage = tmp_path / "Tool.AppImage"
    appimage.write_text("")
    home = tmp_path / "Tool.AppImage.home"
    home.mkdir()

    _, new_options = commandprepare.setup_appimage_command([str(appimage)])

    assert new_options.get_env_var("XDG_CONFIG_HOME") == str(home / ".config")
    assert new_options.get_env_var("XDG_CACHE_HOME") == str(home / ".cache")
    assert new_options.get_env_var("XDG_DATA_HOME") == str(home / ".local" / "share")
    assert new_options.get_env_var("XDG_STATE_HOME") == str(home / ".local" / "state")


def test_an_appimage_without_a_home_directory_is_left_alone(tmp_path):
    appimage = tmp_path / "Tool.AppImage"
    appimage.write_text("")

    _, new_options = commandprepare.setup_appimage_command([str(appimage)])

    assert new_options.get_env_var("XDG_CONFIG_HOME") is None


def test_an_appimage_is_recognised_whatever_its_case(tmp_path):
    appimage = tmp_path / "Tool.appimage"
    appimage.write_text("")
    home = tmp_path / "Tool.appimage.home"
    home.mkdir()

    _, new_options = commandprepare.setup_appimage_command([str(appimage)])

    assert new_options.get_env_var("XDG_CONFIG_HOME") == str(home / ".config")


def test_an_appimage_named_later_in_the_command_is_found(tmp_path):
    appimage = tmp_path / "Tool.AppImage"
    appimage.write_text("")
    home = tmp_path / "Tool.AppImage.home"
    home.mkdir()

    _, new_options = commandprepare.setup_appimage_command(["/usr/bin/env", str(appimage), "--flag"])

    assert new_options.get_env_var("XDG_CONFIG_HOME") == str(home / ".config")


def test_the_command_itself_is_unchanged_for_an_appimage(tmp_path):
    appimage = tmp_path / "Tool.AppImage"
    appimage.write_text("")

    new_cmd, _ = commandprepare.setup_appimage_command([str(appimage), "--flag"])

    assert new_cmd == [str(appimage), "--flag"]


###########################################################
# Preprocessing
###########################################################

def test_a_powershell_command_is_preprocessed_for_powershell():
    new_cmd, _ = commandprepare.preprocess_command(["powershell.exe", "-Command", "x"])

    assert new_cmd[0] == "powershell.exe"


def test_an_ordinary_command_is_left_as_it_is():
    new_cmd, _ = commandprepare.preprocess_command(["/usr/bin/true"])

    assert new_cmd == ["/usr/bin/true"]


def test_each_preprocessing_without_options_gets_its_own():
    _, first_options = commandprepare.preprocess_command(["/usr/bin/true"])
    _, second_options = commandprepare.preprocess_command(["/usr/bin/true"])

    assert first_options is not second_options


def test_powershell_can_be_forced_onto_an_ordinary_command():
    options = commandbase.create_command_options(force_powershell = True)

    new_cmd, _ = commandprepare.preprocess_command(["Get-Process"], options = options)

    assert new_cmd[:3] == ["powershell", "-NoProfile", "-Command"]


def test_appimage_handling_can_be_forced(tmp_path):
    target = tmp_path / "Tool.AppImage"
    target.write_text("")
    (tmp_path / "Tool.AppImage.home").mkdir()
    options = commandbase.create_command_options(force_appimage = True)

    _, new_options = commandprepare.preprocess_command([str(target)], options = options)

    assert new_options.get_env_var("XDG_CONFIG_HOME") == os.path.join(os.path.realpath(str(target) + ".home"), ".config")


def test_a_prefix_command_is_routed_through_the_sandbox(monkeypatch):
    seen = {}

    def setup_prefix_command(cmd, options, **kwargs):
        seen["cmd"] = cmd
        return (["wine"] + cmd, options)

    monkeypatch.setattr(sandbox, "should_be_run_via_wine", lambda cmd: True)
    monkeypatch.setattr(commandprepare, "setup_prefix_command", setup_prefix_command)

    new_cmd, _ = commandprepare.preprocess_command(["/games/Game.exe"])

    assert new_cmd == ["wine", "/games/Game.exe"]


def test_a_native_command_is_not_routed_through_the_sandbox(monkeypatch):
    prefixed = []
    monkeypatch.setattr(sandbox, "should_be_run_via_wine", lambda cmd: False)
    monkeypatch.setattr(sandbox, "should_be_run_via_sandboxie", lambda cmd: False)
    monkeypatch.setattr(commandprepare, "setup_prefix_command", lambda cmd, options, **kwargs: prefixed.append(cmd))

    new_cmd, _ = commandprepare.preprocess_command(["/usr/bin/true"])

    assert new_cmd == ["/usr/bin/true"]
    assert prefixed == []


def test_preprocessing_passes_the_run_flags_to_the_prefix_setup(monkeypatch):
    seen = {}

    def setup_prefix_command(cmd, options, **kwargs):
        seen.update(kwargs)
        return (cmd, options)

    monkeypatch.setattr(sandbox, "should_be_run_via_wine", lambda cmd: True)
    monkeypatch.setattr(commandprepare, "setup_prefix_command", setup_prefix_command)

    commandprepare.preprocess_command(["/games/Game.exe"], flags = runoptions.CallFlags(verbose = True, pretend_run = True, exit_on_failure = True))

    assert seen == {"flags": runoptions.CallFlags(verbose = True, pretend_run = True, exit_on_failure = True)}


def test_a_prefix_can_be_forced_onto_a_native_command(monkeypatch):
    monkeypatch.setattr(sandbox, "should_be_run_via_wine", lambda cmd: False)
    monkeypatch.setattr(sandbox, "should_be_run_via_sandboxie", lambda cmd: False)
    monkeypatch.setattr(
        commandprepare, "setup_prefix_command",
        lambda cmd, options, **kwargs: (["sandboxed"] + cmd, options))
    options = commandbase.create_command_options(force_prefix = True)

    new_cmd, _ = commandprepare.preprocess_command(["/usr/bin/tool"], options = options)

    assert new_cmd == ["sandboxed", "/usr/bin/tool"]


@pytest.mark.parametrize("wine,sandboxie,expected", [
    (False, False, False),
    (True, False, True),
    (False, True, True),
])
def test_a_prefix_command_is_one_for_wine_or_sandboxie(monkeypatch, wine, sandboxie, expected):
    monkeypatch.setattr(sandbox, "should_be_run_via_wine", lambda cmd: wine)
    monkeypatch.setattr(sandbox, "should_be_run_via_sandboxie", lambda cmd: sandboxie)

    assert commandprepare.is_prefix_command(["/games/Game.exe"]) is expected


###########################################################
# Prefix setup
###########################################################

@pytest.fixture
def prefix_sandbox(monkeypatch):
    state = {"created": [], "steps": []}

    def create_prefix(options, **kwargs):
        state["created"].append(kwargs)
        options.set_prefix_name(kwargs["identity"].prefix_name)
        return True

    def step(name):
        def run(cmd, options, **kwargs):
            state["steps"].append((name, kwargs))
            return ([name] + cmd, options)
        return run

    monkeypatch.setattr(sandbox, "should_be_run_via_wine", lambda cmd: True)
    monkeypatch.setattr(sandbox, "should_be_run_via_sandboxie", lambda cmd: False)
    monkeypatch.setattr(sandboxprefix, "create_prefix", create_prefix)
    monkeypatch.setattr(sandbox, "setup_prefix_command", step("command"))
    monkeypatch.setattr(sandbox, "setup_prefix_environment", step("environment"))
    return state


def test_a_missing_prefix_is_created_as_the_default_prefix(prefix_sandbox):
    commandprepare.setup_prefix_command(["/games/Game.exe"])

    created = prefix_sandbox["created"][0]
    assert created["identity"].prefix_name == config.PrefixType.DEFAULT
    assert created["identity"].is_wine_prefix is True
    assert created["identity"].is_sandboxie_prefix is False


def test_a_ready_prefix_is_not_created_again(prefix_sandbox, tmp_path):
    options = commandbase.create_command_options(
        is_wine_prefix = True,
        prefix_name = config.PrefixType.GAME,
        prefix_dir = str(tmp_path))

    commandprepare.setup_prefix_command(["/games/Game.exe"], options = options)

    assert prefix_sandbox["created"] == []


def test_the_command_is_wrapped_then_given_its_environment(prefix_sandbox):
    new_cmd, _ = commandprepare.setup_prefix_command(["/games/Game.exe"])

    assert new_cmd == ["environment", "command", "/games/Game.exe"]


def test_prefix_setup_passes_the_run_flags_to_every_step(prefix_sandbox):
    flags = runoptions.CallFlags(verbose = True, pretend_run = True, exit_on_failure = True)

    commandprepare.setup_prefix_command(["/games/Game.exe"], flags = flags)

    created = prefix_sandbox["created"][0]
    assert created["flags"] == flags
    # Wrapping the command reads no flags; giving it its environment takes them all
    assert [kwargs for _, kwargs in prefix_sandbox["steps"]] == [{}, {"flags": flags}]


def test_prefix_setup_leaves_the_original_options_alone(prefix_sandbox):
    options = commandbase.create_command_options()

    _, new_options = commandprepare.setup_prefix_command(["/games/Game.exe"], options = options)

    assert new_options is not options
    assert options.get_prefix_name() is None


###########################################################
# Postprocessing
###########################################################

def test_a_wine_command_is_cleaned_up_afterwards(monkeypatch):
    cleaned = []
    monkeypatch.setattr(sandbox, "should_be_run_via_wine", lambda cmd: True)
    monkeypatch.setattr(sandbox, "should_be_run_via_sandboxie", lambda cmd: False)
    monkeypatch.setattr(sandboxprefix, "cleanup_wine", lambda **kwargs: cleaned.append("wine"))

    commandprepare.postprocess_command(["/games/Game.exe"])

    assert cleaned == ["wine"]


def test_a_sandboxie_command_has_nothing_to_stop(monkeypatch):
    cleaned = []
    monkeypatch.setattr(sandbox, "should_be_run_via_wine", lambda cmd: False)
    monkeypatch.setattr(sandbox, "should_be_run_via_sandboxie", lambda cmd: True)
    monkeypatch.setattr(sandboxprefix, "cleanup_wine", lambda **kwargs: cleaned.append("wine"))

    commandprepare.postprocess_command(["/games/Game.exe"])

    assert cleaned == []


def test_a_native_command_needs_no_cleanup(monkeypatch):
    cleaned = []
    monkeypatch.setattr(sandbox, "should_be_run_via_wine", lambda cmd: False)
    monkeypatch.setattr(sandbox, "should_be_run_via_sandboxie", lambda cmd: False)
    monkeypatch.setattr(sandboxprefix, "cleanup_wine", lambda **kwargs: cleaned.append("wine"))

    commandprepare.postprocess_command(["/usr/bin/true"])

    assert cleaned == []


def test_every_output_path_is_transferred_out_of_the_sandbox(monkeypatch):
    # Anything the command wrote inside the prefix is lost unless it is copied
    # back out afterwards.
    transferred = []
    monkeypatch.setattr(sandbox, "should_be_run_via_wine", lambda cmd: False)
    monkeypatch.setattr(sandbox, "should_be_run_via_sandboxie", lambda cmd: False)
    monkeypatch.setattr(
        sandboxpaths, "transfer_from_sandbox",
        lambda path, **kwargs: transferred.append(path))
    options = commandbase.create_command_options(output_paths = ["/out/one", "/out/two"])

    commandprepare.postprocess_command(["/games/Game.exe"], options = options)

    assert transferred == ["/out/one", "/out/two"]


def test_output_paths_that_are_not_a_list_are_ignored(monkeypatch):
    transferred = []
    monkeypatch.setattr(sandbox, "should_be_run_via_wine", lambda cmd: False)
    monkeypatch.setattr(sandbox, "should_be_run_via_sandboxie", lambda cmd: False)
    monkeypatch.setattr(
        sandboxpaths, "transfer_from_sandbox",
        lambda path, **kwargs: transferred.append(path))
    options = commandbase.create_command_options(output_paths = "/out/one")

    commandprepare.postprocess_command(["/games/Game.exe"], options = options)

    assert transferred == []


def test_postprocessing_passes_the_run_flags_to_every_step(monkeypatch):
    flags = runoptions.CallFlags(verbose = True, pretend_run = True, exit_on_failure = True)
    seen = []

    def record(**kwargs):
        seen.append(kwargs["flags"])

    monkeypatch.setattr(sandbox, "should_be_run_via_wine", lambda cmd: True)
    monkeypatch.setattr(sandbox, "should_be_run_via_sandboxie", lambda cmd: True)
    monkeypatch.setattr(sandboxprefix, "cleanup_wine", record)
    monkeypatch.setattr(sandboxpaths, "transfer_from_sandbox", record)
    options = commandbase.create_command_options(output_paths = ["/out/one"])

    commandprepare.postprocess_command(["/games/Game.exe"], options = options, flags = flags)

    assert seen == [flags, flags]
