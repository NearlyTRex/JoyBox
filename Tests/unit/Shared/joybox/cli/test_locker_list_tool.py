# Imports
import pytest

# Local imports
from cli_helpers import CommandHarness, Recorder, assert_entry_points
from joybox import config
from joybox import lockerfiles
from joybox import runoptions
from joybox.cli import locker_list_tool


@pytest.fixture
def tool(monkeypatch):
    harness = CommandHarness(monkeypatch, locker_list_tool)
    harness.report = Recorder(result = True, spec = lockerfiles.report_locker_files)
    monkeypatch.setattr(lockerfiles, "report_locker_files", harness.report)
    return harness


def test_the_whole_hetzner_locker_is_listed_by_default(tool):
    tool.main()

    assert tool.report.calls == [{
        "locker_type": config.LockerType.HETZNER, "rel_path": "", "only_encrypted": False,
        "only_plain": False, "report_file": "", "flags": runoptions.CallFlags()}]


def test_the_options_are_passed_through(tool):
    tool.main("-l", "External", "--path", "Documents", "-u", "-r", "out.txt", "-v")

    call = tool.report.calls[0]
    assert (call["locker_type"], call["rel_path"], call["report_file"]) == (config.LockerType.EXTERNAL, "Documents", "out.txt")
    assert (call["only_encrypted"], call["only_plain"], call["flags"].verbose) == (False, True, True)


def test_a_failed_listing_exits_non_zero(tool):
    tool.report.result = False

    assert tool.exit_code() != 0
    assert tool.errors == ["Unable to list locker Hetzner"]


def test_entry_points_run_main(monkeypatch):
    assert_entry_points(monkeypatch, locker_list_tool)
