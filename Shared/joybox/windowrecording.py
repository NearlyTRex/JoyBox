# Recording a game's own window. It is watched for from a process of its own, as games open, resize
# and replace their windows while they run. The recording is made in parts, which are joined at the end

# Imports
import dataclasses
import re
import signal
import subprocess
import sys
import threading
import time

# Local imports
from joybox import capture
from joybox import command
from joybox import commandbase
from joybox import commandrun
from joybox import fileops
from joybox import logger
from joybox import paths
from joybox import runoptions
from joybox import serialization

# Seconds between looks at the windows
POLL_SECONDS = 1

# Seconds to wait for a game's first window before recording the screen area instead
WINDOW_WAIT_SECONDS = 60

# Seconds FFMpeg has to complete a part once told to stop
PART_STOP_SECONDS = 15

# The smallest window taken for a game's; smaller ones are tray icons and the like
MIN_WINDOW_SIZE = (200, 150)

# A window that can be recorded; the screen area stands for it when its id is empty
@dataclasses.dataclass(frozen = True)
class Window:
    window_id: str = ""
    size: tuple = ()
    is_fullscreen: bool = False

SCREEN = Window()

###########################################################
# Windows
###########################################################

# The ids of the windows on the desktop, minimized ones included
def list_window_ids():
    return re.findall(r"0x[0-9a-f]+", command.run_output_command(["xprop", "-root", "_NET_CLIENT_LIST"]))

# The window by an id; None when it is gone, minimized, too small, or not an ordinary window
def read_window(window_id):
    geometry = command.run_output_command(["xwininfo", "-id", window_id])
    size = tuple(int(number) for number in re.findall(r"^\s*(?:Width|Height): (\d+)", geometry, re.MULTILINE))
    if "IsViewable" not in geometry or len(size) != 2:
        return None
    if size[0] < MIN_WINDOW_SIZE[0] or size[1] < MIN_WINDOW_SIZE[1]:
        return None
    state = command.run_output_command(["xprop", "-id", window_id, "_NET_WM_WINDOW_TYPE", "_NET_WM_STATE"])
    if "_NET_WM_WINDOW_TYPE_" in state and "_NET_WM_WINDOW_TYPE_NORMAL" not in state:
        return None
    return Window(window_id, size, "_NET_WM_STATE_FULLSCREEN" in state)

# The game's window, out of those opened since it started: the one being recorded for as long as it is
# shown, unless another fills the screen, or else the largest. None when there is none
def find_game_window(known_ids, recorded):
    windows = [read_window(window_id) for window_id in list_window_ids() if window_id not in known_ids]
    return max(
        filter(None, windows),
        key = lambda window: (
            window.is_fullscreen, window.window_id == recorded.window_id, window.size[0] * window.size[1]),
        default = None)

###########################################################
# Parts
###########################################################

# The parts of one recording, each of a single window at a single size
class PartRecorder:

    def __init__(self, ffmpeg_tool, output_file, recording):
        self.ffmpeg_tool = ffmpeg_tool
        self.output_file = output_file
        self.recording = recording
        self.parts_dir = paths.join_paths(
            paths.get_filename_directory(output_file), paths.get_filename_basename(output_file) + "_parts")
        self.parts = []
        self.process = None

    # Whether a part is being recorded
    def is_recording(self):
        return self.process is not None and self.process.poll() is None

    # Start a part recording the window for up to a number of seconds
    def start_part(self, window, seconds):
        part_file = paths.join_paths(self.parts_dir, "%04d.mkv" % len(self.parts))
        cmd = capture.build_capture_command(
            self.ffmpeg_tool, part_file, dataclasses.replace(self.recording, duration = seconds), window_id = window.window_id)
        if cmd:
            self.parts.append(part_file)
            self.process = commandrun.launch_daemon(cmd, commandbase.create_command_options())

    # End the part being recorded, if any, once its file is complete
    def stop_part(self):
        process, self.process = self.process, None
        if process is None:
            return
        process.terminate()
        try:
            process.wait(timeout = PART_STOP_SECONDS)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()

    # Join the parts into the recording and remove them; False, keeping them, when that fails
    def join_parts(self):
        parts = [part for part in self.parts if paths.is_path_file(part) and paths.get_file_size(part)]
        if not parts:
            logger.log_error("No window was recorded")
            return False
        list_file = paths.join_paths(self.parts_dir, "parts.txt")
        serialization.write_text_file(
            list_file, "".join("file '%s'\n" % paths.get_filename_file(part) for part in parts))
        code = command.run_returncode_command(
            [self.ffmpeg_tool, "-y", "-v", "error", "-f", "concat", "-i", list_file, "-c", "copy", self.output_file])
        if code != 0:
            logger.log_error("The parts of the recording are left in %s" % self.parts_dir)
            return False
        return fileops.remove_directory(self.parts_dir)

###########################################################
# Recording
###########################################################

# Record the game's window, whichever it is at the time, until told to stop or the duration is over.
# The screen area is recorded while no window has shown up for a while; nothing is between windows
def record_windows(recorder, known_ids, stop_event):
    started = time.monotonic()
    recorded, is_window_seen = None, False
    while not stop_event.wait(POLL_SECONDS):
        seconds = time.monotonic() - started
        if seconds >= recorder.recording.duration:
            break
        window = find_game_window(known_ids, recorded or SCREEN)
        is_window_seen = is_window_seen or window is not None
        if not is_window_seen and seconds >= WINDOW_WAIT_SECONDS:
            window = SCREEN
        if window == recorded and (window is None or recorder.is_recording()):
            continue
        recorder.stop_part()
        if window:
            recorder.start_part(window, int(recorder.recording.duration - seconds) + 1)
        recorded = window
    recorder.stop_part()
    return recorder.join_parts()

# Start recording the window the game about to start opens, on its own, until capture.stop_recording
# or the duration ends it; False when it did not start
def start_window_recording(output_file, recording, flags = runoptions.CallFlags()):
    ffmpeg_tool = capture.find_recording_tool()
    if not ffmpeg_tool:
        return False
    request = {
        "ffmpeg_tool": ffmpeg_tool,
        "output_file": output_file,
        "recording": dataclasses.asdict(recording),
        "known_ids": list_window_ids(),
    }
    return capture.start_recording_unit(
        [sys.executable, "-m", "joybox.windowrecording", serialization.format_json_string(request)], flags = flags)

# Record as the request given by start_window_recording says, until systemd ends this
def main():
    request = serialization.parse_json_string(sys.argv[1])
    region = capture.CaptureRegion(**{key: tuple(value) for key, value in request["recording"].pop("region").items()})
    recorder = PartRecorder(
        request["ffmpeg_tool"], request["output_file"], capture.RecordingOptions(region = region, **request["recording"]))
    stop_event = threading.Event()
    signal.signal(signal.SIGTERM, lambda *args: stop_event.set())
    fileops.make_directory(recorder.parts_dir)
    return record_windows(recorder, request["known_ids"], stop_event)

# Start
if __name__ == "__main__":
    main()
