# Third-party imports
import pytest

# Local imports
from joybox import config
from joybox import runoptions
from joybox.collection import capturing


###########################################################
# Capture mode
#
# A switch kept in a file. While it is on, each game is recorded into a new
# file in its own folder, and a recording that fails never stops a game.
###########################################################

class FakeGameInfo:

    def get_category(self):
        return config.Category.COMPUTER

    def get_subcategory(self):
        return config.Subcategory.COMPUTER_DISC

    def get_name(self):
        return "Bad Milk (USA)"


def test_capture_mode_is_off_until_turned_on():
    assert capturing.get_capture_mode()[0] == 0
    capturing.set_capture_mode(10)
    assert capturing.get_capture_mode()[0] == 10
    capturing.set_capture_mode(0)
    assert capturing.get_capture_mode()[0] == 0


def test_a_game_is_not_recorded_while_it_is_off(recorder):
    with capturing.record_game(FakeGameInfo()):
        pass

    assert recorder.events == []


def test_a_game_is_recorded_while_it_runs(recorder):
    capturing.set_capture_mode(10)

    with capturing.record_game(FakeGameInfo()):
        assert recorder.events == ["start"]

    assert recorder.events == ["start", "stop"]
    [(output_file, recording)] = recorder.started
    assert output_file.startswith(capturing.get_recordings_root_dir() + "/Computer/Disc/Bad Milk (USA)/")
    assert output_file.endswith(".mp4")
    assert recording.duration == 600
    assert recording.region.resolution == (1920, 1080)


def test_only_the_window_of_a_game_is_recorded_when_chosen(recorder, monkeypatch):
    windows = []
    monkeypatch.setattr(
        capturing.windowrecording, "start_window_recording",
        lambda output_file, recording, flags: windows.append(recording) or True)
    capturing.set_capture_mode(10, config.CaptureSource.WINDOW)

    assert capturing.start_game_recording(FakeGameInfo()) is True
    assert recorder.started == []
    assert windows[0].duration == 600


def test_the_recording_ends_when_the_game_fails(recorder):
    capturing.set_capture_mode(10)

    with pytest.raises(OSError), capturing.record_game(FakeGameInfo()):
        raise OSError("crashed")

    assert recorder.events == ["start", "stop"]


def test_a_recording_that_does_not_start_lets_the_game_run(recorder, errors):
    capturing.set_capture_mode(10)
    recorder.starts = False

    with capturing.record_game(FakeGameInfo()):
        assert errors == ["Bad Milk (USA) is not being recorded"]

    assert recorder.events == ["start"]


def test_a_recording_without_a_folder_is_not_started(recorder, errors, monkeypatch):
    capturing.set_capture_mode(10)
    monkeypatch.setattr(capturing.fileops, "make_directory", lambda *args, **kwargs: False)

    assert capturing.start_game_recording(FakeGameInfo()) is False
    assert recorder.events == []
    assert len(errors) == 1


def test_a_recording_that_cannot_be_stopped_is_reported(recorder, errors):
    recorder.running, recorder.stops = True, False

    capturing.stop_game_recording()

    assert errors == ["Unable to stop the recording"]


def test_the_newest_recording_is_found(tmp_path):
    assert capturing.find_newest_recording(FakeGameInfo()) is None
    newest = capturing.create_capture_file(FakeGameInfo(), config.CaptureType.VIDEO)
    older = newest.replace("/20", "/19")
    for recording in (newest, older):
        with open(recording, "w", encoding = "utf-8") as output_file:
            output_file.write("video")

    assert capturing.find_newest_recording(FakeGameInfo()) == newest


def test_a_pretend_switch_stays_as_it_was():
    capturing.set_capture_mode(10, flags = runoptions.CallFlags(pretend_run = True))

    assert capturing.get_capture_mode()[0] == 0
