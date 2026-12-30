# Imports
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
