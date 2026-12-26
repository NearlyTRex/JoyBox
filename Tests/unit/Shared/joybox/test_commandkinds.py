# Third-party imports
import pytest

# Local imports
from joybox import programs
from joybox import commandkinds
from joybox import commandpaths


###########################################################
# Starter command
#
# Almost every command predicate looks at the first segment, so a command given
# as a string has to split before anything is inspected.
###########################################################

def test_the_starter_is_the_first_segment_of_a_list():
    assert commandkinds.get_starter_command(["wine", "game.exe"]) == "wine"


def test_the_starter_is_the_first_segment_of_a_string():
    assert commandkinds.get_starter_command("wine game.exe") == "wine"


def test_a_quoted_starter_keeps_its_spaces():
    assert commandkinds.get_starter_command('"my program" --flag') == '"my program"'


def test_an_empty_command_has_no_starter():
    assert commandkinds.get_starter_command("") == ""
    assert commandkinds.get_starter_command([]) == ""


def test_a_lone_command_is_only_a_starter():
    assert commandkinds.is_only_starter_command("program") is True
    assert commandkinds.is_only_starter_command(["program"]) is True


def test_a_command_with_arguments_is_not_only_a_starter():
    assert commandkinds.is_only_starter_command("program --flag") is False
    assert commandkinds.is_only_starter_command(["program", "--flag"]) is False


###########################################################
# Command type detection
###########################################################

@pytest.mark.parametrize("command", [
    "game.exe",
    ["game.exe"],
    "game.exe -window",
    ["game.exe", "-window"],
    "/path/to/game.EXE",
])
def test_a_windows_executable_is_detected(command):
    assert commandkinds.is_windows_executable_command(command) is True


@pytest.mark.parametrize("command", ["game.sh", "./run", ["python", "script.py"]])
def test_a_non_executable_is_not_detected(command):
    assert commandkinds.is_windows_executable_command(command) is False


@pytest.mark.parametrize("command", [
    "app.AppImage",
    "app.appimage",
    "/path/to/app.AppImage --flag",
    ["/path/to/app.AppImage", "--flag"],
])
def test_an_appimage_is_detected(command):
    # Detection reads the starter only, so trailing arguments must not hide it.
    assert commandkinds.is_appimage_command(command) is True


def test_a_non_appimage_is_not_detected():
    assert commandkinds.is_appimage_command("game.exe") is False


@pytest.mark.parametrize("command", [
    "powershell",
    "powershell -Command x",
    "/usr/bin/powershell",
    "C:/Windows/powershell.exe",
    ["powershell", "-NoProfile"],
])
def test_a_powershell_command_is_detected(command):
    assert commandkinds.is_powershell_command(command) is True


def test_a_non_powershell_command_is_not_detected():
    assert commandkinds.is_powershell_command("bash -c x") is False


###########################################################
# Extension search
###########################################################

def test_an_extension_is_found_anywhere_by_default():
    assert commandkinds.is_command_type_found(
        ["wine", "game.exe"], cmd_exts = [".exe"]) is True


def test_a_missing_extension_is_not_found():
    assert commandkinds.is_command_type_found(
        ["wine", "game.bin"], cmd_exts = [".exe"]) is False


def test_no_extensions_finds_nothing():
    assert commandkinds.is_command_type_found(["game.exe"], cmd_exts = []) is False


def test_extension_matching_ignores_case():
    assert commandkinds.is_command_type_found(
        ["game.EXE"], cmd_exts = [".exe"]) is True


def test_a_search_window_limits_which_segments_match():
    # The window is a range of command-list indices.
    command = ["wine", "game.exe"]

    assert commandkinds.is_command_type_found(
        command, cmd_exts = [".exe"], search_start = 1, search_len = 1) is True
    assert commandkinds.is_command_type_found(
        command, cmd_exts = [".exe"], search_start = 0, search_len = 1) is False


def test_a_search_window_past_the_end_does_not_restrict():
    assert commandkinds.is_command_type_found(
        ["wine", "game.exe"], cmd_exts = [".exe"],
        search_start = 99, search_len = 1) is True


###########################################################
# Command origin
###########################################################

def test_a_script_under_the_commands_dir_is_a_local_script(monkeypatch, tmp_path):
    monkeypatch.setattr(commandpaths, "get_commands_dir", lambda: str(tmp_path / "bin"))

    assert commandkinds.is_local_script_command([str(tmp_path / "bin" / "tool"), "-x"]) is True
    assert commandkinds.is_local_script_command(["/usr/bin/tool"]) is False


@pytest.mark.parametrize("tool, emulator, expected", [
    (True, False, True), (False, True, True), (False, False, False)])
def test_a_program_path_is_local_when_it_is_a_tool_or_emulator(monkeypatch, tool, emulator, expected):
    seen = []
    monkeypatch.setattr(programs, "is_program_path_tool", lambda path: seen.append(path) or tool)
    monkeypatch.setattr(programs, "is_program_path_emulator", lambda path: emulator)

    assert commandkinds.is_local_program_command(["/opt/prog", "--flag"]) is expected
    assert seen == ["/opt/prog"]
