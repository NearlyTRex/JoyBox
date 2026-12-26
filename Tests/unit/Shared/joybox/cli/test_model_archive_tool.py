# Third-party imports
import pytest

# Local imports
from cli_helpers import CommandHarness, Recorder, assert_entry_points
from joybox import config
from joybox import modelarchive
from joybox import modelcatalog
from joybox.cli import model_archive_tool


@pytest.fixture
def tool(monkeypatch, isolated_settings):
    harness = CommandHarness(monkeypatch, model_archive_tool)
    harness.action = Recorder(result = True, spec = modelarchive.run_model_action)
    monkeypatch.setattr(modelarchive, "run_model_action", harness.action)
    return harness


def test_the_defaults_list_general_and_coding_models_for_two_or_three_v100s(tool):
    tool.run()

    [call] = tool.action.calls
    assert call["action"] == config.ModelActionType.LIST
    assert call["selection"] == modelarchive.ModelSelection()
    assert call["catalog"].budget == modelcatalog.GpuBudget(2, 3, 32)
    assert call["locker_type"] == config.LockerType.LOCAL
    assert call["show_preview"] is True


def test_options_reach_the_action(tool):
    tool.run("-a", "Archive", "-s", "Large", "Small", "-m", "a/b", "c/d", "-n", "5",
        "-g", "1", "-G", "4", "-V", "16", "-l", "External", "--no-preview", "-p")

    [call] = tool.action.calls
    assert call["action"] == config.ModelActionType.ARCHIVE
    assert call["selection"] == modelarchive.ModelSelection(
        (config.ModelPresetType.LARGE, config.ModelPresetType.SMALL), ("a/b", "c/d"), 5)
    assert call["catalog"].budget == modelcatalog.GpuBudget(1, 4, 16)
    assert call["locker_type"] == config.LockerType.EXTERNAL
    assert call["show_preview"] is False
    assert call["flags"].pretend_run is True


@pytest.mark.parametrize("option", ["-n", "-g", "-V"])
def test_amounts_below_one_are_refused(tool, option):
    assert tool.exit_code(option, "0") != 0
    assert tool.action.calls == []


def test_a_failure_is_the_exit_code(tool):
    tool.action.result = False

    assert tool.exit_code() != 0


def test_entry_points_run_main(monkeypatch):
    assert_entry_points(monkeypatch, model_archive_tool)
