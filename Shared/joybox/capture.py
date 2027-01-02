# Imports
import dataclasses
import importlib
import os
import os.path
import threading
import time

# Local imports
from joybox import command
from joybox import commandbase
from joybox import config
from joybox import paths
from joybox import runoptions
from joybox import settings
from joybox import validation
from joybox import logger
from joybox import programs
from joybox import sandbox
from joybox import sandboxpaths
from joybox import background
from joybox import process
from joybox import platform_info

# The systemd user unit recording a game, which outlives the command that starts it
RECORDING_UNIT = "joybox-recording"

# Seconds after which a recording that could not start has ended
RECORDING_START_SECONDS = 1

# The part of the screen to capture: its top left corner, and its width and height; the whole
# screen when empty
@dataclasses.dataclass(frozen = True)
class CaptureRegion:
    origin: tuple = ()
    resolution: tuple = ()

# How long to keep taking screenshots, in the given units, and the seconds between them
@dataclasses.dataclass(frozen = True)
class ScreenshotTiming:
    duration: int
    interval: int
    units_type: object = config.UnitType.SECONDS

# What a video records: the region, the frames per second and the length in seconds
@dataclasses.dataclass(frozen = True)
class RecordingOptions:
    region: CaptureRegion
    framerate: int
    duration: int

# Get PIL.ImageGrab, imported on first use
def _get_image_grab():
    return importlib.import_module("PIL.ImageGrab")

# Grab the screen, or the region when it has an origin and resolution, into an image file with Pillow; False when it fails
def capture_screenshot(
    output_file,
    region = CaptureRegion(),
    flags = runoptions.CallFlags()):

    # Check params
    validation.assert_is_valid_path(output_file, "output_file")

    # Get capture region
    capture_region = None
    if region.origin and region.resolution:
        capture_region = (
            region.origin[0],
            region.origin[1],
            region.origin[0] + region.resolution[0],
            region.origin[1] + region.resolution[1])

    # Capture screenshot
    if flags.verbose:
        logger.log_info("Capturing screenshot to %s" % output_file)
    if flags.pretend_run:
        return True
    image_grab = _get_image_grab()
    try:
        screenshot = image_grab.grab(bbox = capture_region)
        screenshot.save(output_file)
    except (OSError, ValueError) as e:
        if flags.verbose or flags.exit_on_failure:
            logger.log_error("Unable to capture screenshot to %s" % output_file)
            logger.log_error(e, quit_program = flags.exit_on_failure)
        return False

    # Check result
    return os.path.exists(output_file)

# Run the function while the background job runs, stopping the job however it ends
def _run_with_background_job(run_func, background_job):
    background_job.start()
    try:
        return run_func()
    finally:
        background_job.stop()

# True when the run succeeded and the capture file exists, or would in a pretend run
def _check_capture_result(run_success, output_file, flags):
    if not run_success:
        return False
    if flags.pretend_run:
        return True
    return os.path.exists(output_file)

# Run a function while a background job re-grabs the screenshot every interval; True when it succeeds and the image exists
def capture_screenshot_while_running(
    run_func,
    output_file,
    timing,
    region = CaptureRegion(),
    flags = runoptions.CallFlags()):

    # Check params
    validation.assert_callable(run_func, "run_func")

    # Create capture func
    def capture_func():
        capture_screenshot(
            output_file = output_file,
            region = region,
            flags = flags)

    # Create background job for capturing
    background_job = background.BackgroundJob(
        job_func = capture_func,
        units_exact = timing.duration,
        units_type = timing.units_type,
        sleep_interval = timing.interval)

    # Run given function while capturing
    run_success = _run_with_background_job(run_func, background_job)

    # Check result
    return _check_capture_result(run_success, output_file, flags)

# The last desktop audio monitor source pactl lists, or None when there is none
def get_linux_audio_device(flags = runoptions.CallFlags()):
    audio_device = None
    audio_sources = command.run_output_command(
        cmd = ["pactl", "list", "sources", "short"],
        flags = runoptions.CallFlags(pretend_run = flags.pretend_run))
    for audio_source in audio_sources.splitlines():
        if "output" not in audio_source:
            continue
        if ".monitor" not in audio_source:
            continue
        audio_device = audio_source.split()[0]
    return audio_device

# FFMpeg inputs for the X11 screen at the region's origin, or a whole window when its id is given, plus
# the desktop audio when there is a monitor source
def _get_linux_capture_sources(region, window_id, flags):

    # Video
    sources = [
        "-f", "x11grab",
        "-draw_mouse", "0",
    ]
    if window_id:
        sources += ["-window_id", str(int(window_id, 16)), "-i", ":0.0"]
    else:
        sources += ["-video_size", "%sx%s" % region.resolution, "-i", ":0.0+%s,%s" % region.origin]

    # Audio
    audio_device = get_linux_audio_device(flags)
    if audio_device:
        sources += [
            "-f", "pulse",
            "-ac", "2",
            "-i", str(audio_device)
        ]
    return sources

# FFMpeg input for the Windows desktop at the region's origin
def _get_windows_capture_sources(region):
    return [
        "-f", "gdigrab",
        "-video_size", "%sx%s" % region.resolution,
        "-draw_mouse", "0",
        "-offset_x", str(region.origin[0]),
        "-offset_y", str(region.origin[1]),
        "-i", "desktop",
    ]

# FFMpeg options encoding H.264 on the NVIDIA card, or on the processor when FFMpeg cannot use the
# card, as when its driver is older than FFMpeg needs
def _get_encoder_options(ffmpeg_tool, flags):
    code = command.run_returncode_command(
        cmd = [
            ffmpeg_tool, "-v", "quiet", "-f", "lavfi", "-i", "nullsrc=s=320x240",
            "-frames:v", "1", "-c:v", "h264_nvenc", "-f", "null", "-"],
        flags = flags)
    if code == 0:
        return ["-c:v", "h264_nvenc", "-cq:v", "20"]
    return ["-c:v", "libx264", "-preset", "veryfast", "-crf", "20", "-pix_fmt", "yuv420p"]

# The FFMpeg recording command, or None after logging that the platform has no video source. It records
# the screen region, or on Linux the window whose id is given, fitted into the region's resolution
def build_capture_command(ffmpeg_tool, output_file, recording, window_id = "", flags = runoptions.CallFlags()):

    # Get capture command
    capture_cmd = [ffmpeg_tool]
    capture_cmd += [
        "-y",
        "-framerate", str(recording.framerate),
    ]

    # Add video/audio sources
    if platform_info.is_linux_platform():
        capture_cmd += _get_linux_capture_sources(recording.region, window_id, flags)
    elif platform_info.is_windows_platform():
        capture_cmd += _get_windows_capture_sources(recording.region)
    else:
        logger.log_error("Video capture is not supported on this platform")
        return None

    # Add remaining options
    size = "%s:%s" % recording.region.resolution
    capture_cmd += ["-vf", "scale=%s:force_original_aspect_ratio=decrease,pad=%s:-1:-1,setsar=1" % (size, size)]
    capture_cmd += _get_encoder_options(ffmpeg_tool, flags) + [
        "-c:a", "aac",
        "-t", str(recording.duration),
        output_file
    ]
    return capture_cmd

# Command options for FFMpeg writing the output file, run through its wine or sandboxie prefix when it needs one
def _get_capture_options(ffmpeg_tool, output_file):
    capture_options = commandbase.create_command_options(
        output_paths = [output_file],
        blocking_processes = [ffmpeg_tool])
    capture_options.setup_prefix(
        is_wine_prefix = sandbox.should_be_run_via_wine(ffmpeg_tool),
        is_sandboxie_prefix = sandbox.should_be_run_via_sandboxie(ffmpeg_tool),
        prefix_name = sandboxpaths.get_program_prefix_name("FFMpeg"))
    return capture_options

# Record the screen region, plus desktop audio on Linux, to an H.264 file with FFMpeg for the duration in seconds
def capture_video(
    output_file,
    recording,
    flags = runoptions.CallFlags()):

    # Check params
    validation.assert_is_valid_path(output_file, "output_file")

    # Get tool
    ffmpeg_tool = programs.find_tool_program("FFMpeg")
    if not ffmpeg_tool:
        return False

    # Get capture command
    capture_cmd = build_capture_command(ffmpeg_tool, output_file, recording, flags = flags)
    if not capture_cmd:
        return False

    # Run capture command
    command.run_returncode_command(
        cmd = capture_cmd,
        options = _get_capture_options(ffmpeg_tool, output_file),
        flags = flags)

    # Check result
    if flags.pretend_run:
        return True
    return os.path.exists(output_file)

# Run the function while the thread records, then interrupt FFMpeg and wait for the thread
def _run_with_capture_thread(run_func, background_thread, ffmpeg_tool, flags):
    background_thread.start()
    try:
        return run_func()
    finally:

        # Stop capture
        if not flags.pretend_run:
            process.interrupt_active_named_processes([ffmpeg_tool])
        background_thread.join()

# Record the screen with FFMpeg on a thread while a function runs, interrupting FFMpeg when it returns
def capture_video_while_running(
    run_func,
    output_file,
    recording,
    flags = runoptions.CallFlags()):

    # Check params
    validation.assert_callable(run_func, "run_func")

    # Get tool
    ffmpeg_tool = programs.find_tool_program("FFMpeg")
    if not ffmpeg_tool:
        return False

    # Create capture func
    def capture_func():
        capture_video(
            output_file = output_file,
            recording = recording,
            flags = flags)

    # Run given function while capturing on a background thread
    run_success = _run_with_capture_thread(run_func, threading.Thread(target = capture_func), ffmpeg_tool, flags)

    # Check result
    return _check_capture_result(run_success, output_file, flags)

# Whether a recording started with start_recording is running
def is_recording():
    return command.run_returncode_command(
        cmd = ["systemctl", "--user", "is-active", "--quiet", RECORDING_UNIT]) == 0

# The FFMpeg to record in the background with; None without one, or on a platform other than Linux
def find_recording_tool():
    if not platform_info.is_linux_platform():
        logger.log_error("Recording in the background needs Linux")
        return None
    return programs.find_tool_program("FFMpeg")

# Run a command that records as the recording unit, whose main process alone is told to stop; False
# when it did not start
def start_recording_unit(cmd, flags = runoptions.CallFlags()):
    code = command.run_returncode_command(
        cmd = [
            "systemd-run", "--user", "--quiet", "--collect", "--property=KillMode=mixed",
            "--unit=%s" % RECORDING_UNIT] + cmd,
        flags = flags)
    if code != 0:
        return False
    if flags.pretend_run:
        return True
    time.sleep(RECORDING_START_SECONDS)
    if not is_recording():
        logger.log_error("The recording ended at once; see journalctl --user -u %s" % RECORDING_UNIT)
        return False
    return True

# Start recording the screen region and desktop audio on its own, until stop_recording or the
# duration ends it; False when it did not start
def start_recording(output_file, recording, flags = runoptions.CallFlags()):
    ffmpeg_tool = find_recording_tool()
    if not ffmpeg_tool:
        return False
    return start_recording_unit(build_capture_command(ffmpeg_tool, output_file, recording, flags = flags), flags = flags)

# End the recording, waiting for its file to be complete; False on failure
def stop_recording(flags = runoptions.CallFlags()):
    return command.run_returncode_command(
        cmd = ["systemctl", "--user", "stop", RECORDING_UNIT], flags = flags) == 0

# The [UserData.Capture] settings: timing, region, framerate and whether to overwrite existing captures
def get_capture_settings():
    return {
        "duration": settings.get_integer_value("UserData.Capture", "capture_duration"),
        "interval": settings.get_integer_value("UserData.Capture", "capture_interval"),
        "origin": (
            settings.get_integer_value("UserData.Capture", "capture_origin_x"),
            settings.get_integer_value("UserData.Capture", "capture_origin_y")),
        "resolution": (
            settings.get_integer_value("UserData.Capture", "capture_resolution_w"),
            settings.get_integer_value("UserData.Capture", "capture_resolution_h")),
        "framerate": settings.get_integer_value("UserData.Capture", "capture_framerate"),
        "overwrite_screenshots": settings.get_bool_value("UserData.Capture", "overwrite_screenshots"),
        "overwrite_videos": settings.get_bool_value("UserData.Capture", "overwrite_videos"),
    }

# Run while capturing screenshots, or just run when the screenshot exists and is not to be overwritten
def _run_with_screenshots(run_start, capture_file, capture_settings, flags):
    if paths.is_path_file(capture_file) and not capture_settings["overwrite_screenshots"]:
        return run_start()
    return capture_screenshot_while_running(
        run_func = run_start,
        output_file = capture_file,
        timing = ScreenshotTiming(capture_settings["duration"], capture_settings["interval"]),
        region = CaptureRegion(capture_settings["origin"], capture_settings["resolution"]),
        flags = flags)

# Run while capturing video, or just run when the video exists and is not to be overwritten
def _run_with_video(run_start, capture_file, capture_settings, flags):
    if paths.is_path_file(capture_file) and not capture_settings["overwrite_videos"]:
        return run_start()
    return capture_video_while_running(
        run_func = run_start,
        output_file = capture_file,
        recording = RecordingOptions(
            region = CaptureRegion(capture_settings["origin"], capture_settings["resolution"]),
            framerate = capture_settings["framerate"],
            duration = capture_settings["duration"]),
        flags = flags)

# Run a command while taking screenshots or video per the capture settings; existing captures are kept unless overwrite is set
def run_capture_command(
    cmd,
    options = None,
    capture_type = None,
    capture_file = None,
    flags = runoptions.CallFlags()):
    if options is None:
        options = commandbase.create_command_options()

    # Blocking start method
    def run_start():
        code = command.run_returncode_command(
            cmd = cmd,
            options = options,
            flags = flags)
        return code == 0

    # Get capture info
    capture_settings = get_capture_settings()

    # Screenshot capturing
    if capture_type == config.CaptureType.SCREENSHOT:
        return _run_with_screenshots(run_start, capture_file, capture_settings, flags)

    # Video capturing
    if capture_type == config.CaptureType.VIDEO:
        return _run_with_video(run_start, capture_file, capture_settings, flags)

    # No capture
    return run_start()
