# Recording games while they are played. Capture mode is a switch that has every game JoyBox runs,
# itself or through Heroic, recorded from its start to its end.

# Imports
import contextlib
import datetime

# Local imports
from joybox import capture
from joybox import config
from joybox import environment
from joybox import fileops
from joybox import logger
from joybox import paths
from joybox import runoptions
from joybox import serialization
from joybox import windowrecording

# Most minutes of a game to record, unless told otherwise
DEFAULT_MINUTES = 30

# What captured files end with
CAPTURE_EXTENSIONS = {
    config.CaptureType.SCREENSHOT: ".png",
    config.CaptureType.VIDEO: ".mp4",
}

###########################################################
# Capture mode
###########################################################

# The folder holding what was captured of each game
def get_recordings_root_dir():
    return paths.join_paths(environment.get_cache_root_dir(), "Recordings")

# The file capture mode is kept in
def get_capture_mode_file():
    return paths.join_paths(get_recordings_root_dir(), "capture_mode.json")

# The most minutes to record of each game, 0 while capture mode is off, and what to record of it
def get_capture_mode():
    mode_file = get_capture_mode_file()
    mode = serialization.read_json_file(mode_file) if paths.is_path_file(mode_file) else {}
    return mode.get("minutes", 0), config.CaptureSource(mode.get("source", config.CaptureSource.SCREEN))

# Turn capture mode on with the most minutes to record of each game and what to record of it, or off
# with 0 minutes; False on failure
def set_capture_mode(minutes, source = config.CaptureSource.SCREEN, flags = runoptions.CallFlags()):
    return serialization.write_json_file(
        get_capture_mode_file(), {"minutes": minutes, "source": source.val()}, flags = flags)

###########################################################
# Files
###########################################################

# The folder holding what was captured of a game
def get_recordings_dir(game_info):
    return paths.join_paths(
        get_recordings_root_dir(), game_info.get_category(), game_info.get_subcategory(), game_info.get_name())

# The game's newest recording; None when it has none
def find_newest_recording(game_info):
    recordings = paths.build_file_list_by_extensions(
        get_recordings_dir(game_info), extensions = [CAPTURE_EXTENSIONS[config.CaptureType.VIDEO]])
    return max(recordings, default = None)

# A file to capture the game to, named after the time so that names sort by age; None when its
# folder could not be made
def create_capture_file(game_info, capture_type, flags = runoptions.CallFlags()):
    recordings_dir = get_recordings_dir(game_info)
    if not fileops.make_directory(recordings_dir, flags = flags):
        return None
    name = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    return paths.join_paths(recordings_dir, name + CAPTURE_EXTENSIONS[capture_type])

###########################################################
# Recording
###########################################################

# Start recording the game if capture mode is on; whether it is being recorded. A game is played even
# when that fails, which is logged
def start_game_recording(game_info, flags = runoptions.CallFlags()):
    minutes, source = get_capture_mode()
    if not minutes:
        return False
    capture_file = create_capture_file(game_info, config.CaptureType.VIDEO, flags = flags)
    capture_settings = capture.get_capture_settings()
    recording = capture.RecordingOptions(
        region = capture.CaptureRegion(capture_settings["origin"], capture_settings["resolution"]),
        framerate = capture_settings["framerate"],
        duration = minutes * 60)
    is_window = source == config.CaptureSource.WINDOW
    start_recording = windowrecording.start_window_recording if is_window else capture.start_recording
    if capture_file and start_recording(capture_file, recording, flags = flags):
        logger.log_info("Recording to %s" % capture_file)
        return True
    logger.log_error("%s is not being recorded" % game_info.get_name())
    return False

# Stop recording the game, if it is being recorded
def stop_game_recording(flags = runoptions.CallFlags()):
    if capture.is_recording() and not capture.stop_recording(flags = flags):
        logger.log_error("Unable to stop the recording")

# Record the game for as long as the block runs, if capture mode is on
@contextlib.contextmanager
def record_game(game_info, flags = runoptions.CallFlags()):
    is_started = start_game_recording(game_info, flags = flags)
    try:
        yield
    finally:
        if is_started:
            stop_game_recording(flags = flags)
