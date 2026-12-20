# Third-party imports
import pytest

# Local imports
from cli_helpers import CommandHarness, assert_entry_points
from joybox import comic
from joybox.cli import comic_conversion_tool


###########################################################
# Options to settings
#
# The preset and its overrides become the page settings the conversion is
# handed; the outcome of the conversion becomes the exit status.
###########################################################

@pytest.fixture
def tool(monkeypatch, isolated_settings):
    harness = CommandHarness(monkeypatch, comic_conversion_tool)
    harness.calls = []
    harness.result = True

    def convert_comic_path(**kwargs):
        harness.calls.append(kwargs)
        return harness.result

    monkeypatch.setattr(comic_conversion_tool.comic, "convert_comic_path", convert_comic_path)
    return harness


def test_the_default_is_a_lossless_conversion(tool, tmp_path):
    tool.run("-i", str(tmp_path))

    [call] = tool.calls
    assert call["input_path"] == str(tmp_path)
    assert call["output_path"] is None
    assert call["settings"] == comic.PageSettings()
    assert call["recursive"] is False
    assert call["overwrite"] is False


def test_options_override_the_preset(tool, tmp_path):
    tool.run("-i", str(tmp_path), "-o", "out", "-c", "Small", "-q", "50", "-W", "900", "-g", "-r", "--overwrite")

    [call] = tool.calls
    assert call["output_path"] == "out"
    assert call["settings"] == comic.PageSettings(quality = 50, max_width = 900, max_height = 1600, grayscale = True)
    assert call["recursive"] is True
    assert call["overwrite"] is True


def test_an_out_of_range_option_is_refused_before_converting(tool, tmp_path):
    assert tool.exit_code("-i", str(tmp_path), "-q", "100") != 0

    assert tool.errors[0] == "Quality must be from 1 to 95"
    assert tool.calls == []


def test_a_failed_conversion_exits_with_an_error(tool, tmp_path):
    tool.result = False

    assert tool.exit_code("-i", str(tmp_path)) != 0


def test_entry_points_run_main(monkeypatch):
    assert_entry_points(monkeypatch, comic_conversion_tool)
