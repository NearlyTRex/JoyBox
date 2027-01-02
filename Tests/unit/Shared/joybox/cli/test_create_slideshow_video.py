# Third-party imports
import pytest

# Local imports
from cli_helpers import CommandHarness, assert_entry_points
from joybox import slideshow
from joybox.cli import create_slideshow_video


###########################################################
# Options to slideshow
###########################################################

@pytest.fixture
def tool(monkeypatch, isolated_settings):
    harness = CommandHarness(monkeypatch, create_slideshow_video)
    harness.calls = []
    harness.result = True
    monkeypatch.setattr(
        create_slideshow_video.slideshow, "create_slideshow",
        lambda **kwargs: harness.calls.append(kwargs) or harness.result)
    return harness


def test_the_defaults_fit_a_game_video(tool, tmp_path):
    tool.run("-i", str(tmp_path))

    [call] = tool.calls
    assert call["input_path"] == str(tmp_path)
    assert call["output_file"] is None
    assert call["options"] == slideshow.SlideshowOptions()
    assert call["overwrite"] is False


def test_options_reach_the_slideshow(tool, tmp_path):
    tool.run("-i", str(tmp_path), "-o", "out.mp4", "-t", "3", "-s", "200", "-m", "60", "--overwrite")

    [call] = tool.calls
    assert call["output_file"] == "out.mp4"
    assert call["options"] == slideshow.SlideshowOptions(picture_seconds = 3, scroll_speed = 200, max_seconds = 60)
    assert call["overwrite"] is True


def test_a_failed_slideshow_exits_with_an_error(tool, tmp_path):
    tool.result = False

    assert tool.exit_code("-i", str(tmp_path)) != 0


def test_entry_points(monkeypatch):
    assert_entry_points(monkeypatch, create_slideshow_video)
