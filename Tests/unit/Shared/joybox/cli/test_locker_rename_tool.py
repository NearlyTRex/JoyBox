# Imports
import pytest

# Local imports
from cli_helpers import CommandHarness, Recorder, assert_entry_points
from joybox import config
from joybox import lockerrename
from joybox import runoptions
from joybox.cli import locker_rename_tool

SRC = "Documents/Taxes/2024 Draft"
DEST = "Documents/Taxes/2024"


@pytest.fixture
def tool(monkeypatch):
    harness = CommandHarness(monkeypatch, locker_rename_tool)
    harness.rename = Recorder(result = True, spec = lockerrename.rename_locker_path)
    monkeypatch.setattr(lockerrename, "rename_locker_path", harness.rename)
    return harness


def test_the_paths_are_renamed_in_every_locker_by_default(tool):
    tool.main("-s", SRC, "-d", DEST)

    assert tool.rename.calls == [{
        "src": SRC, "dest": DEST, "locker_type": config.LockerType.ALL,
        "flags": runoptions.CallFlags()}]


def test_one_locker_and_the_run_flags_are_passed_through(tool):
    tool.main("-s", SRC, "-d", DEST, "-l", "Hetzner", "-p", "-v", "-x")

    call = tool.rename.calls[0]
    assert call["locker_type"] == config.LockerType.HETZNER
    assert (call["flags"].verbose, call["flags"].pretend_run, call["flags"].exit_on_failure) == (True, True, True)


def test_the_preview_names_the_rename_and_the_lockers(tool):
    tool.main("-s", SRC, "-d", DEST, "-l", "External")

    assert tool.previews == [("Rename locker path", ["%s -> %s" % (SRC, DEST), "Lockers: External"])]


def test_a_declined_preview_renames_nothing(tool):
    tool.confirm = False

    tool.main("-s", SRC, "-d", DEST)

    assert tool.rename.calls == []


def test_a_failed_rename_exits_non_zero(tool):
    tool.rename.result = False

    assert tool.exit_code("-s", SRC, "-d", DEST) != 0
    assert tool.errors == ["Rename of '%s' failed" % SRC]


@pytest.mark.parametrize("argv", [("-s", SRC), ("-d", DEST)])
def test_both_paths_are_required(tool, argv):
    with pytest.raises(SystemExit):
        tool.main(*argv)
    assert tool.rename.calls == []


def test_entry_points_run_main(monkeypatch):
    assert_entry_points(monkeypatch, locker_rename_tool)
