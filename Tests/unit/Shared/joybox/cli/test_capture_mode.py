# Third-party imports
import pytest

# Local imports
from cli_helpers import CommandHarness, assert_entry_points
from joybox import config
from joybox.cli import capture_mode
from joybox.collection import capturing


###########################################################
# The switch
###########################################################

@pytest.fixture
def tool(monkeypatch, isolated_settings, tmp_path):
    isolated_settings.set_value("UserData.Dirs", "cache_dir", str(tmp_path / "Cache"))
    return CommandHarness(monkeypatch, capture_mode)


def test_it_is_off_at_first_and_says_so(tool):
    tool.run()

    assert "Capture mode is off" in tool.infos
    assert any(capturing.get_recordings_root_dir() in info for info in tool.infos)


def test_it_is_turned_on_and_off(tool):
    tool.run("-a", "On", "-m", "10")
    assert capturing.get_capture_mode()[0] == 10
    assert "Capture mode is on, for up to 10 minutes of each game's screen" in tool.infos

    tool.run("-a", "Off")
    assert capturing.get_capture_mode()[0] == 0


def test_only_the_windows_of_games_can_be_recorded(tool):
    tool.run("-a", "On", "-s", "Window")

    assert capturing.get_capture_mode() == (capturing.DEFAULT_MINUTES, config.CaptureSource.WINDOW)
    assert "Capture mode is on, for up to 30 minutes of each game's window" in tool.infos


def test_no_minutes_are_refused(tool):
    assert tool.exit_code("-a", "On", "-m", "0") != 0
    assert tool.errors[0] == "Minutes have to be at least 1"


def test_a_switch_that_cannot_be_saved_fails(tool, monkeypatch):
    monkeypatch.setattr(capturing, "set_capture_mode", lambda *args, **kwargs: False)

    assert tool.exit_code("-a", "On") != 0


def test_entry_points(monkeypatch):
    assert_entry_points(monkeypatch, capture_mode)
