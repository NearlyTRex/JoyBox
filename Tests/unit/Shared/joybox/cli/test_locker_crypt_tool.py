# Imports
import pytest

# Local imports
from cli_helpers import CommandHarness, assert_entry_points
from joybox import config
from joybox import lockercrypt
from joybox import lockerfiles
from joybox.cli import locker_crypt_tool

ENCRYPT = config.CryptionType.ENCRYPT
DECRYPT = config.CryptionType.DECRYPT
BACKEND = object()
PLAN = lockercrypt.SwapPlan(ENCRYPT, (lockerfiles.LockerFile("Docs/a.txt", 2000),), frozenset({"Docs/a.txt"}))


@pytest.fixture
def tool(monkeypatch):
    harness = CommandHarness(monkeypatch, locker_crypt_tool)
    harness.backend, harness.plan, harness.result = BACKEND, PLAN, True
    harness.plans, harness.swaps = [], []

    class FakeSwap:
        def __init__(self, *args):
            harness.swaps.append(args)

        def run(self):
            return harness.result

    monkeypatch.setattr(lockerfiles, "open_locker", lambda locker_type: harness.backend)
    monkeypatch.setattr(lockercrypt, "plan_swap", lambda *args: harness.plans.append(args) or harness.plan)
    monkeypatch.setattr(lockercrypt, "LockerSwap", FakeSwap)
    return harness


@pytest.mark.parametrize("argv, swap_type", [((), None), (("-e",), ENCRYPT), (("-d",), DECRYPT)])
def test_the_files_are_planned_and_swapped_in_the_direction_asked_for(tool, argv, swap_type):
    tool.main("--path", "Docs/a.txt", *argv)

    assert [plan[:3] for plan in tool.plans] == [(BACKEND, "Docs/a.txt", swap_type)]
    assert [swap[:2] for swap in tool.swaps] == [(BACKEND, PLAN)]
    assert tool.previews == [("Encrypt files in locker Hetzner", ["1 file(s), 2.0 KB", "Docs/a.txt"])]


def test_a_declined_preview_swaps_nothing(tool):
    tool.confirm = False

    tool.main("--path", "Docs")

    assert tool.swaps == []


def test_both_directions_at_once_are_refused(tool):
    assert tool.exit_code("--path", "Docs", "-e", "-d") != 0
    assert tool.plans == []


@pytest.mark.parametrize("missing", ["backend", "plan"])
def test_without_a_locker_or_a_plan_the_tool_stops(tool, missing):
    setattr(tool, missing, None)

    assert tool.exit_code("--path", "Docs") != 0
    assert tool.errors == ["Nothing swapped in locker Hetzner"]
    assert tool.swaps == []


def test_a_failed_swap_exits_non_zero(tool):
    tool.result = False

    assert tool.exit_code("--path", "Docs") != 0
    assert tool.errors == ["Not every file was swapped; run it again to retry"]


def test_entry_points_run_main(monkeypatch):
    assert_entry_points(monkeypatch, locker_crypt_tool)
