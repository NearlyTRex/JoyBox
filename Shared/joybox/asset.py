# Imports
import re
import urllib.parse

# Local imports
from joybox import config
from joybox import filebulk
from joybox import command
from joybox import commandbase
from joybox import fileops
from joybox import programs
from joybox import network
from joybox import image
from joybox import logger
from joybox import google
from joybox import runoptions

# Whether a url is a YouTube page, by its real host rather than its prefix,
# which https://www.youtube.com.example.net would also have
def is_youtube_url(url):
    parsed = urllib.parse.urlparse(url)
    return parsed.scheme == "https" and parsed.hostname == "www.youtube.com"

# Whether a url is an HLS or DASH playlist, which names a video's pieces rather than being the video
def is_stream_url(url):
    return urllib.parse.urlparse(url).path.endswith((".m3u8", ".mpd"))

# Strip all metadata tags from a file or folder in place with ExifTool; False when ExifTool is missing or fails
def clean_exif_data(
    asset_file,
    flags = runoptions.CallFlags()):

    # Get tool
    exif_tool = programs.find_tool_program("ExifTool")
    if not exif_tool:
        return False

    # Get clean command
    clean_cmd = [
        exif_tool,
        "-overwrite_original",
        "-All=",
        "-r",
        asset_file
    ]

    # Run clean command
    code = command.run_returncode_command(
        cmd = clean_cmd,
        options = commandbase.create_command_options(
            blocking_processes = [exif_tool]),
        flags = flags)
    return code == 0

# Fetch an asset to a file, through the video downloader for YouTube videos and streams and a plain download otherwise
def download_asset(
    asset_url,
    asset_file,
    asset_type,
    flags = runoptions.CallFlags()):

    # Video
    if asset_type == config.AssetType.VIDEO:

        # YouTube or stream
        if is_youtube_url(asset_url) or is_stream_url(asset_url):
            success = google.download_video(
                video_url = asset_url,
                options = google.VideoOptions(output_file = asset_file, max_height = config.ASSET_VIDEO_MAX_HEIGHT),
                flags = flags)
            return success

    # Download file by default
    success = network.download_url(
        url = asset_url,
        output_file = asset_file,
        flags = flags)
    return success

# Strip the downloaded asset's EXIF metadata; False when that fails
def clean_asset(
    asset_file,
    flags = runoptions.CallFlags()):

    # Clean exif data
    success = clean_exif_data(
        asset_file = asset_file,
        flags = flags)
    if not success:
        return False

    # Should be successful
    return True

# A video's length in seconds as FFMpeg reports it; 0 when it cannot be read
def get_video_seconds(video_file, flags = runoptions.CallFlags()):
    ffmpeg_tool = programs.find_tool_program("FFMpeg")
    if not ffmpeg_tool:
        return 0
    output = command.run_output_command(
        cmd = [ffmpeg_tool, "-hide_banner", "-i", video_file],
        options = commandbase.create_command_options(include_stderr = True),
        flags = flags)
    match = re.search(r"Duration: (\d+):(\d+):(\d+)", output or "")
    if not match:
        return 0
    hours, minutes, seconds = (int(part) for part in match.groups())
    return hours * 3600 + minutes * 60 + seconds

# Cut a video longer than the asset limit down to it in place, fading out picture and sound; False
# when FFMpeg fails, and a shorter video or one of unknown length is left as it is
def trim_video(video_file, flags = runoptions.CallFlags()):
    if get_video_seconds(video_file, flags = flags) <= config.ASSET_VIDEO_MAX_SECONDS:
        return True
    ffmpeg_tool = programs.find_tool_program("FFMpeg")
    trimmed_file = video_file + ".trimmed.mp4"
    fade = "fade=t=out:st=%d:d=%d" % (
        config.ASSET_VIDEO_MAX_SECONDS - config.ASSET_VIDEO_FADE_SECONDS, config.ASSET_VIDEO_FADE_SECONDS)
    code = command.run_returncode_command(
        cmd = [
            ffmpeg_tool, "-y", "-i", video_file,
            "-t", str(config.ASSET_VIDEO_MAX_SECONDS),
            "-vf", fade, "-af", "a" + fade,
            trimmed_file],
        options = commandbase.create_command_options(blocking_processes = [ffmpeg_tool]),
        flags = flags)
    if code != 0:
        return False
    return fileops.move_file_or_directory(src = trimmed_file, dest = video_file, flags = flags)

# Make a video asset from the part of any video between two seconds, or up to its end: no longer or
# taller than the asset limits, fading out when more follows. False without such a part, or on failure
def cut_video(
    video_file,
    output_file,
    start_seconds = 0,
    end_seconds = None,
    flags = runoptions.CallFlags()):
    ffmpeg_tool = programs.find_tool_program("FFMpeg")
    if not ffmpeg_tool:
        return False
    video_seconds = get_video_seconds(video_file, flags = flags.having(pretend_run = False))
    if not 0 <= start_seconds < video_seconds:
        logger.log_error("%s has nothing at %d seconds" % (video_file, start_seconds))
        return False
    if end_seconds is not None and end_seconds <= start_seconds:
        logger.log_error("The end, %d seconds, has to be after the start, %d seconds" % (end_seconds, start_seconds))
        return False
    seconds_left = video_seconds - start_seconds
    seconds_kept = min(
        seconds_left if end_seconds is None else end_seconds - start_seconds,
        config.ASSET_VIDEO_MAX_SECONDS)
    filters = "scale=-2:'min(ih,%d)'" % config.ASSET_VIDEO_MAX_HEIGHT
    cmd = [ffmpeg_tool, "-y", "-v", "error", "-ss", str(start_seconds), "-i", video_file]
    if seconds_kept < seconds_left:
        fade_seconds = min(seconds_kept, config.ASSET_VIDEO_FADE_SECONDS)
        fade = "fade=t=out:st=%d:d=%d" % (seconds_kept - fade_seconds, fade_seconds)
        filters += "," + fade
        cmd += ["-t", str(seconds_kept), "-af", "a" + fade]
    code = command.run_returncode_command(
        cmd = cmd + ["-vf", filters, "-pix_fmt", "yuv420p", output_file],
        options = commandbase.create_command_options(blocking_processes = [ffmpeg_tool]),
        flags = flags)
    return code == 0

# Turn an image asset into a JPEG at the destination, then move the source there unless it already exists
def convert_asset(
    asset_src,
    asset_dest,
    asset_type,
    flags = runoptions.CallFlags()):

    # Image assets
    if asset_type in config.AssetImageType.members():
        success = image.convert_image_to_jpeg(
            image_src = asset_src,
            image_dest = asset_dest,
            flags = flags)
        if not success:
            return False

    # Transfer file by default
    success = filebulk.smart_transfer(
        src = asset_src,
        dest = asset_dest,
        transfer_options = fileops.TransferOptions(skip_existing = True),
        flags = flags)
    return success
