# Imports
import types

# Third-party imports
import pytest

# Local imports
from cli_helpers import CommandHarness, assert_entry_points
from joybox import config
from joybox.cli import set_game_video


###########################################################
# Choosing the game and the video
###########################################################

GAME = ("-c", "Computer", "-s", "Disc", "-n", "Bad Milk (USA)")


@pytest.fixture
def tool(monkeypatch, isolated_settings):
    harness = CommandHarness(monkeypatch, set_game_video)
    harness.calls = []
    harness.recording = "/rec/new.mp4"
    game_info = types.SimpleNamespace(
        get_name = lambda: "Bad Milk (USA)", get_asset_file = lambda asset_type: "/locker/Bad Milk (USA).mp4")
    monkeypatch.setattr(set_game_video.installing, "check_game_json_file", lambda json_file: None)
    monkeypatch.setattr(set_game_video.gameinfo, "GameInfo", lambda **kwargs: game_info)
    monkeypatch.setattr(set_game_video.capturing, "find_newest_recording", lambda game_info: harness.recording)
    monkeypatch.setattr(set_game_video.asset, "set_game_video", lambda **kwargs: harness.calls.append(kwargs) or True)
    return harness


def test_the_newest_recording_is_used_by_default(tool):
    tool.run(*GAME, "-t", "90")

    [call] = tool.calls
    assert (call["video_file"], call["start_seconds"], call["end_seconds"]) == ("/rec/new.mp4", 90, None)
    assert call["locker_type"] == config.LockerType.HETZNER
    assert tool.previews == [("Set the video of Bad Milk (USA)", [
        "Video: /rec/new.mp4", "Replaces: /locker/Bad Milk (USA).mp4"])]


def test_a_given_video_is_used_instead(tool, tmp_path):
    video_file = tmp_path / "a.mp4"
    video_file.write_text("video")

    tool.run(*GAME, "-i", str(video_file))

    assert tool.calls[0]["video_file"] == str(video_file)


def test_a_part_in_the_middle_can_be_chosen(tool):
    tool.run(*GAME, "-t", "300", "-e", "360")

    assert (tool.calls[0]["start_seconds"], tool.calls[0]["end_seconds"]) == (300, 360)


def test_a_declined_preview_changes_nothing(tool):
    tool.confirm = False

    assert tool.exit_code(*GAME) != 0
    assert tool.calls == []


def test_a_game_without_a_recording_needs_a_video(tool):
    tool.recording = None

    assert tool.exit_code(*GAME) != 0
    assert tool.errors[0] == "Bad Milk (USA) has no recording; give a video with -i"


def test_the_game_has_to_be_named(tool):
    assert tool.exit_code("-c", "Computer") != 0
    assert tool.errors[0] == "Name the game with -c, -s and -n"


def test_entry_points(monkeypatch):
    assert_entry_points(monkeypatch, set_game_video)
