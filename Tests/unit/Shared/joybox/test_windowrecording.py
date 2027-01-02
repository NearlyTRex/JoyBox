# Imports
import json
import runpy
import subprocess
import sys
import types

# Third-party imports
import pytest

# Local imports
from joybox import capture
from joybox import windowrecording
from joybox.windowrecording import SCREEN, Window


###########################################################
# A desktop
#
# Windows by id, as xprop and xwininfo describe them. Each look at the desktop
# is one second later, when the next scene, if any, takes its place.
###########################################################

RECORDING = capture.RecordingOptions(capture.CaptureRegion((0, 0), (1920, 1080)), framerate = 30, duration = 100)


def window(width = 800, height = 600, state = "", kind = "_NET_WM_WINDOW_TYPE_NORMAL", shown = True):
    return {
        "xwininfo": "  Width: %d\n  Height: %d\n  Map State: %s\n" % (width, height, "IsViewable" if shown else "IsUnMapped"),
        "xprop": "_NET_WM_WINDOW_TYPE(ATOM) = %s\n_NET_WM_STATE(ATOM) = %s\n" % (kind, state)}


FULLSCREEN = window(1920, 1080, state = "_NET_WM_STATE_FULLSCREEN")


@pytest.fixture
def desktop(monkeypatch):
    state = types.SimpleNamespace(windows = {})

    def run_output_command(cmd):
        if "-root" in cmd:
            return "_NET_CLIENT_LIST(WINDOW): window id # " + ", ".join(state.windows)
        return state.windows[cmd[2]][cmd[0]]

    monkeypatch.setattr(windowrecording.command, "run_output_command", run_output_command)
    return state


###########################################################
# Finding the game's window
###########################################################

def find(known = (), recorded = SCREEN):
    found = windowrecording.find_game_window(known, recorded)
    return found and found.window_id


def test_the_largest_new_window_is_the_games(desktop):
    desktop.windows = {"0x1": FULLSCREEN, "0x2": window(), "0x3": window(1024, 768)}

    assert find(known = ["0x1"]) == "0x3"


@pytest.mark.parametrize("other", [
    window(shown = False), window(64, 64), window(800, 100), window(kind = "_NET_WM_WINDOW_TYPE_DIALOG"),
    {"xwininfo": "", "xprop": ""},
])
def test_other_windows_are_not_games(desktop, other):
    desktop.windows = {"0x1": other}

    assert find() is None


def test_a_window_of_no_stated_kind_can_be_a_game(desktop):
    desktop.windows = {"0x1": {**window(), "xprop": "_NET_WM_WINDOW_TYPE:  not found.\n"}}

    assert find() == "0x1"


def test_the_recorded_window_is_kept_until_another_fills_the_screen(desktop):
    desktop.windows = {"0x1": window(), "0x2": window(1024, 768)}
    assert find(recorded = Window("0x1", (640, 480))) == "0x1"

    desktop.windows["0x2"] = FULLSCREEN
    assert find(recorded = Window("0x1", (640, 480))) == "0x2"


###########################################################
# Following it
###########################################################

class FakeRecorder:

    def __init__(self):
        self.recording = RECORDING
        self.events = []
        self.running = False
        self.dies = False

    def is_recording(self):
        return self.running and not self.dies

    def start_part(self, target, seconds):
        self.running = True
        self.events.append((target.window_id, target.size, seconds))

    def stop_part(self):
        self.running = False

    def join_parts(self):
        return "joined"


# Record a desktop going through scenes, each a number of seconds and its windows
@pytest.fixture
def follow(desktop, monkeypatch):
    def run(*scenes, recorder):
        looks = [windows for seconds, windows in scenes for _ in range(seconds)]
        clock = {"now": 0}

        def wait(seconds):
            clock["now"] += seconds
            if clock["now"] > len(looks):
                return True
            desktop.windows = looks[clock["now"] - 1]
            return False

        monkeypatch.setattr(windowrecording.time, "monotonic", lambda: clock["now"])
        assert windowrecording.record_windows(recorder, [], types.SimpleNamespace(wait = wait)) == "joined"
        assert recorder.running is False
        return recorder.events
    return run


def test_a_part_is_made_of_each_window_and_size(follow):
    events = follow(
        (3, {}), (5, {"0x1": window()}), (5, {"0x1": FULLSCREEN}), (4, {}), (5, {"0x2": window()}),
        recorder = FakeRecorder())

    assert events == [("0x1", (800, 600), 97), ("0x1", (1920, 1080), 92), ("0x2", (800, 600), 83)]


def test_the_screen_is_recorded_until_a_late_window_shows_up(follow):
    events = follow((70, {}), (5, {"0x1": window()}), recorder = FakeRecorder())

    assert events == [("", (), 41), ("0x1", (800, 600), 30)]


def test_a_part_that_ended_early_is_followed_by_another(follow):
    recorder = FakeRecorder()
    recorder.dies = True

    assert len(follow((3, {"0x1": window()}), recorder = recorder)) == 3


def test_the_recording_ends_after_its_duration(follow):
    events = follow((99, {"0x1": window()}), (50, {"0x2": window()}), recorder = FakeRecorder())

    assert [event[0] for event in events] == ["0x1"]


###########################################################
# Parts
###########################################################

class FakeProcess:

    def __init__(self, hangs = False):
        self.hangs = hangs
        self.events = []

    def poll(self):
        return None

    def terminate(self):
        self.events.append("terminate")

    def kill(self):
        self.events.append("kill")

    def wait(self, timeout = None):
        self.events.append("wait")
        if self.hangs and timeout:
            raise subprocess.TimeoutExpired("ffmpeg", timeout)


@pytest.fixture
def parts(monkeypatch, tmp_path):
    state = types.SimpleNamespace(process = FakeProcess(), supported = True, built = [], ran = [], code = 0, errors = [])

    def build_capture_command(ffmpeg_tool, output_file, recording, window_id):
        state.built.append((recording.duration, window_id))
        return [ffmpeg_tool, output_file] if state.supported else None

    def launch_daemon(cmd, options):
        with open(cmd[-1], "w", encoding = "utf-8") as part_file:
            part_file.write("part")
        return state.process

    def run_returncode_command(cmd):
        state.ran.append(cmd)
        with open(cmd[cmd.index("-i") + 1], encoding = "utf-8") as list_file:
            state.listed = list_file.read()
        return state.code

    monkeypatch.setattr(windowrecording.capture, "build_capture_command", build_capture_command)
    monkeypatch.setattr(windowrecording.commandrun, "launch_daemon", launch_daemon)
    monkeypatch.setattr(windowrecording.command, "run_returncode_command", run_returncode_command)
    monkeypatch.setattr(windowrecording.logger, "log_error", state.errors.append)
    state.dir = tmp_path / "a_parts"
    state.dir.mkdir()
    state.recorder = windowrecording.PartRecorder("/tools/ffmpeg", str(tmp_path / "a.mp4"), RECORDING)
    return state


def test_parts_are_joined_in_order_and_removed(parts, tmp_path):
    assert parts.recorder.is_recording() is False
    parts.recorder.start_part(Window("0x1", (800, 600)), 50)
    assert parts.recorder.is_recording() is True
    parts.recorder.stop_part()
    parts.recorder.start_part(SCREEN, 20)
    parts.recorder.stop_part()
    parts.recorder.stop_part()

    assert parts.recorder.join_parts() is True
    assert parts.built == [(50, "0x1"), (20, "")]
    assert parts.process.events == ["terminate", "wait"] * 2
    assert parts.listed == "file '0000.mkv'\nfile '0001.mkv'\n"
    assert parts.ran[0][-1] == str(tmp_path / "a.mp4")
    assert not parts.dir.exists()


def test_a_part_that_does_not_stop_is_killed(parts):
    parts.process.hangs = True
    parts.recorder.start_part(SCREEN, 20)

    parts.recorder.stop_part()

    assert parts.process.events == ["terminate", "wait", "kill", "wait"]


def test_parts_that_cannot_be_joined_are_kept(parts):
    parts.code = 1
    parts.recorder.start_part(SCREEN, 20)

    assert parts.recorder.join_parts() is False
    assert parts.dir.exists() and str(parts.dir) in parts.errors[0]


def test_nothing_is_recorded_where_it_is_not_supported(parts):
    parts.supported = False
    parts.recorder.start_part(SCREEN, 20)

    assert parts.recorder.is_recording() is False
    assert parts.recorder.join_parts() is False


def test_empty_parts_are_no_recording(parts):
    parts.recorder.start_part(SCREEN, 20)
    (parts.dir / "0000.mkv").write_text("")

    assert parts.recorder.join_parts() is False
    assert parts.errors == ["No window was recorded"]


###########################################################
# Starting
###########################################################

def test_the_recorder_gets_what_it_was_started_with(desktop, monkeypatch, tmp_path):
    desktop.windows = {"0x1": window()}
    units, recorded = [], []
    monkeypatch.setattr(windowrecording.capture, "find_recording_tool", lambda: "/tools/ffmpeg")
    monkeypatch.setattr(windowrecording.capture, "start_recording_unit", lambda cmd, flags: units.append(cmd) or True)
    handlers = {}
    monkeypatch.setattr(windowrecording.signal, "signal", handlers.__setitem__)
    monkeypatch.setattr(windowrecording, "record_windows", lambda *args: recorded.append(args) or True)

    assert windowrecording.start_window_recording(str(tmp_path / "a.mp4"), RECORDING) is True
    assert (units[0][0], units[0][2]) == (sys.executable, "joybox.windowrecording")
    monkeypatch.setattr(sys, "argv", units[0][2:])
    assert windowrecording.main() is True

    recorder, known_ids, stop_event = recorded[0]
    assert (recorder.ffmpeg_tool, recorder.recording, known_ids) == ("/tools/ffmpeg", RECORDING, ["0x1"])
    assert (tmp_path / "a_parts").is_dir()
    handlers[windowrecording.signal.SIGTERM]()
    assert stop_event.is_set()


def test_no_window_is_recorded_without_ffmpeg(monkeypatch):
    monkeypatch.setattr(windowrecording.capture, "find_recording_tool", lambda: None)

    assert windowrecording.start_window_recording("/rec/a.mp4", RECORDING) is False


def test_a_recording_of_nothing_is_reported(monkeypatch, tmp_path, errors):
    request = {
        "ffmpeg_tool": "/tools/ffmpeg", "output_file": str(tmp_path / "a.mp4"), "known_ids": [],
        "recording": {"region": {"origin": [0, 0], "resolution": [8, 8]}, "framerate": 1, "duration": 0}}
    monkeypatch.setattr(sys, "argv", ["windowrecording", json.dumps(request)])
    monkeypatch.setattr(windowrecording.signal, "signal", lambda *args: None)
    monkeypatch.setattr(windowrecording.threading.Event, "wait", lambda self, seconds: True)

    runpy.run_path(windowrecording.__file__, run_name = "__main__")

    assert errors == ["No window was recorded"]
