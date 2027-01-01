# Imports
import dataclasses
import shutil

# Local imports
from joybox import logger
from joybox import runoptions
from joybox import serialization
from joybox import command
from joybox import commandbase
from joybox import programs
from joybox import rumble
from joybox import paths
from joybox import containers
from joybox import fileops
from joybox import videomatches

# Hard safety cap on concurrent fragment downloads. yt-dlp's -N runs multiple
# fragment downloads per video in parallel; too many parallel connections gets
# the client rate-limited or IP-banned by YouTube, so requested values are
# clamped to this ceiling regardless of config.
MAX_CONCURRENT_FRAGMENTS = 8

# yt-dlp's "--js-runtimes deno:<path>", without which YouTube's nsig challenge fails
# with "Requested format is not available"; Bootstrap installs Deno in ~/.deno/bin,
# which is not on the download's PATH
def get_javascript_runtime_args():
    candidates = [paths.expand_path("~/.deno/bin/deno"), shutil.which("deno")]
    for deno_path in candidates:
        if deno_path and paths.is_path_file(deno_path):
            return ["--js-runtimes", f"deno:{deno_path}"]
    logger.log_warning("No Deno JavaScript runtime found; YouTube downloads may fail the nsig 'n challenge' (see yt-dlp EJS wiki).")
    return []

# yt-dlp prints this for a field the extractor did not provide
YTDLP_MISSING_FIELD = "NA"

# Get yt-dlp cookie args
def get_cookie_args(cookie_source):
    if not isinstance(cookie_source, str) or len(cookie_source) == 0:
        return []
    if paths.does_path_exist(cookie_source):
        return ["--cookies", cookie_source]
    return ["--cookies-from-browser", cookie_source]

# Title, channel, duration, duration string and url from one yt-dlp JSON line; None when the line is not a usable result
def parse_video_search_line(line):
    line_json = serialization.parse_json_or_none(line)
    if not isinstance(line_json, dict):
        return None
    line_title = line_json.get("title")
    line_url = line_json.get("url")
    if not isinstance(line_title, str) or not isinstance(line_url, str) or not line_url:
        return None
    line_channel = line_json.get("channel") or "Unknown"
    line_duration = line_json.get("duration")
    if isinstance(line_duration, bool) or not isinstance(line_duration, (int, float)):
        line_duration = 0
    line_duration_str = line_json.get("duration_string") or "Unknown"
    return (line_title, line_channel, line_duration, line_duration_str, line_url)

# The yt-dlp flat search command dumping JSON for num_results results (20 when unparseable)
def _build_video_search_command(youtube_tool, search_name, num_results):
    try:
        num_results = max(1, int(num_results))
    except (TypeError, ValueError):
        num_results = 20
    return [
        youtube_tool,
        "ytsearch%d:%s" % (num_results, search_name),
        "--dump-json",
        "--default-search", "ytsearch",
        "--no-playlist",
        "--no-check-certificate",
        "--geo-bypass",
        "--flat-playlist",
        "--skip-download",
        "--quiet",
        "--ignore-errors"
    ]

# Most videos of a game taken from one search, so films that share its name leave room for the others
MAX_VIDEOS_PER_SEARCH = 8

# AssetSearchResults for the usable yt-dlp output lines
def _build_video_search_results(search_output):
    search_results = []
    for line in (search_output or "").splitlines():

        # Get line info
        line_info = parse_video_search_line(line)
        if not line_info:
            continue
        line_title, line_channel, line_duration, line_duration_str, line_url = line_info

        # Add search result
        search_result = containers.AssetSearchResult()
        search_result.set_title(line_title)
        search_result.set_description(f"{line_title} ({line_channel}) [{line_duration_str}]")
        search_result.set_duration(line_duration)
        search_result.set_url(line_url)
        search_results.append(search_result)
    return search_results

# YouTube search results via yt-dlp; empty when yt-dlp is missing
def find_videos(
    search_name,
    num_results = 20,
    flags = runoptions.CallFlags()):

    # Get tool
    youtube_tool = programs.find_tool_program("YtDlp")
    if not youtube_tool:
        return []

    # Get search command
    search_cmd = _build_video_search_command(youtube_tool, search_name, num_results)

    # Run search command
    search_output = command.run_output_command(
        cmd = search_cmd,
        options = commandbase.create_command_options(
            blocking_processes = [youtube_tool]),
        flags = flags)

    # Return search results
    return _build_video_search_results(search_output)

# Videos of a game found by several searches, one after the other: those with its name in the
# title, best suited first and shorter ones before longer
def find_game_videos(game_name, search_names, flags = runoptions.CallFlags()):
    def get_rank(video):
        return (-videomatches.score_title(game_name, video.get_title()), video.get_duration())
    seen = set()
    picked = []
    for search_name in search_names:
        videos = [video for video in find_videos(search_name, flags = flags) if video.get_url() not in seen]
        seen.update(video.get_url() for video in videos)
        matching = [video for video in videos if videomatches.is_name_in_title(game_name, video.get_title())]
        logger.log_info("YouTube gave %d new videos for '%s', %d with the game's name" % (len(videos), search_name, len(matching)))
        picked += sorted(matching, key = get_rank)[:MAX_VIDEOS_PER_SEARCH]
    return sorted(picked, key = get_rank)

# The yt-dlp flat-playlist command printing "id<TAB>url" for each entry of the url
def _build_playlist_list_command(youtube_tool, video_url, cookie_source):
    list_cmd = [
        youtube_tool,
        "--flat-playlist",
        "--print", "%(id)s\t%(url)s"
    ]
    list_cmd += get_cookie_args(cookie_source)
    list_cmd += [video_url]
    return list_cmd

# Ordered unique (id, url) pairs of a playlist or channel, listed by yt-dlp without downloading; Rumble channels use the scraper
def get_playlist_video_ids(
    video_url,
    cookie_source = None,
    flags = runoptions.CallFlags()):

    # Rumble channel pages need bespoke enumeration: yt-dlp's RumbleChannel
    # extractor no longer parses the current markup (it returns 0 items), so
    # scrape the video urls from the channel page and let yt-dlp download each.
    if rumble.is_rumble_channel_url(video_url):
        return rumble.get_channel_video_urls(
            video_url,
            flags = flags)

    # Get tool
    youtube_tool = programs.find_tool_program("YtDlp")
    if not youtube_tool:
        return []

    # Enumerate id + canonical url without downloading (site-agnostic: the url is
    # used verbatim so non-YouTube sites work; the id is used for archive matching)
    list_cmd = _build_playlist_list_command(youtube_tool, video_url, cookie_source)

    # Run and parse unique ids (preserving order)
    output = command.run_output_command(
        cmd = list_cmd,
        options = commandbase.create_command_options(blocking_processes = [youtube_tool]),
        flags = flags)
    return parse_playlist_video_ids(output)

# Ordered unique (id, url) pairs from yt-dlp's "id<TAB>url" lines; a missing url becomes empty
# and lines without an id are dropped
def parse_playlist_video_ids(output):
    videos = []
    seen = set()
    for line in (output or "").splitlines():
        parts = line.split("\t")
        vid = parts[0].strip()
        url = parts[1].strip() if len(parts) > 1 else ""
        if url == YTDLP_MISSING_FIELD:
            url = ""
        if vid and vid != YTDLP_MISSING_FIELD and vid not in seen:
            seen.add(vid)
            videos.append((vid, url))
    return videos

# Get downloaded media files
def get_media_files(output_dir):
    if not paths.is_path_directory(output_dir):
        return set()
    return {f for f in paths.get_directory_contents(output_dir) if f.endswith((".mp3", ".mp4"))}

# The requested fragment concurrency as an int of at least 1, clamped with a warning to
# MAX_CONCURRENT_FRAGMENTS; 1 when unparseable
def _clamp_concurrent_fragments(concurrent_fragments):
    try:
        concurrent_fragments = int(concurrent_fragments)
    except (TypeError, ValueError):
        concurrent_fragments = 1
    concurrent_fragments = max(concurrent_fragments, 1)
    if concurrent_fragments > MAX_CONCURRENT_FRAGMENTS:
        logger.log_warning(f"Requested {concurrent_fragments} concurrent fragments; clamping to safe maximum of {MAX_CONCURRENT_FRAGMENTS}")
        concurrent_fragments = MAX_CONCURRENT_FRAGMENTS
    return concurrent_fragments

# The yt-dlp format arguments: mp3 extraction with thumbnail and metadata, or an mp4 recode
def _get_download_format_args(audio_only):
    if audio_only:
        return [
            "--extract-audio",
            "--audio-format", "mp3",
            "--embed-thumbnail",
            "--embed-metadata",
            "--format", "bestaudio/best"
        ]
    return [
        "--recode-video", "mp4"
    ]

# What a yt-dlp download makes and where it goes: mp3 audio or mp4 video, preferring up to max_height
# lines. Videos listed in download_archive are skipped, and cookie_source is a browser name or a
# cookies file
@dataclasses.dataclass(frozen = True)
class VideoOptions:
    audio_only: bool = False
    output_file: str | None = None
    output_dir: str | None = None
    download_archive: str | None = None
    cookie_source: str | None = None
    concurrent_fragments: int = 1
    sanitize_filenames: bool = False
    max_height: int | None = None

# The yt-dlp download command for the urls, with concurrency (clamped to a safe
# range), format, output, archive and cookie arguments; pretend runs only simulate
def _build_download_command(
    youtube_tool,
    video_urls,
    options,
    flags):
    concurrent_fragments = _clamp_concurrent_fragments(options.concurrent_fragments)
    download_cmd = [
        youtube_tool,
        "--windows-filenames",
        "--continue",
        "--format-sort", "%s,ext:mp4:m4a" % ("res:%d" % options.max_height if options.max_height else "res"),
        "--sleep-interval", "3",
        "--max-sleep-interval", "5"
    ]
    if concurrent_fragments > 1:
        download_cmd += ["--concurrent-fragments", str(concurrent_fragments)]
    download_cmd += get_javascript_runtime_args()
    download_cmd += _get_download_format_args(options.audio_only)
    if flags.verbose:
        download_cmd += ["--progress"]
    if flags.pretend_run:
        download_cmd += ["--simulate"]
    if paths.is_path_valid(options.output_dir):
        download_cmd += ["-P", options.output_dir]
    if paths.is_path_valid(options.output_file):
        download_cmd += ["-o", options.output_file]
    else:
        download_cmd += ["-o", "%(upload_date)s - %(title).200s.%(ext)s"]
    if paths.is_path_valid(options.download_archive):
        download_cmd += ["--download-archive", options.download_archive]
    download_cmd += get_cookie_args(options.cookie_source)
    download_cmd += video_urls
    return download_cmd

# How many media files the output directory gained since media_files_before; 0, with a
# warning when a named directory vanished, when there is no directory
def _count_new_media_files(output_dir, media_files_before):
    new_files_count = 0
    if paths.is_path_directory(output_dir):
        new_files_count = len(get_media_files(output_dir) - media_files_before)
        logger.log_info(f"Found {new_files_count} new media files after download")
    elif paths.is_path_valid(output_dir):
        logger.log_warning(f"Output directory doesn't exist after download: {output_dir}")
    return new_files_count

# Log how the download went; False on a serious error. yt-dlp exits 1 for partial failures
# (including videos already archived); anything above that is a serious error
def _report_download_result(code, new_files_count):
    if code == 0:
        logger.log_info("Download completed without any issues")
    elif code == 1:
        if new_files_count > 0:
            logger.log_info(f"Download completed with some issues but {new_files_count} new files were downloaded")
        else:
            logger.log_info("Download completed - no new files (likely all videos already archived)")
    else:
        logger.log_error(f"Download failed with serious error (exit code: {code})")
        logger.log_error("Video download process failed")
        return False
    return True

# Run the download, then count the new media files in output_dir and report the result;
# False on a serious yt-dlp error
def _run_and_check_download(youtube_tool, download_cmd, output_dir, flags):
    media_files_before = get_media_files(output_dir)
    code = _run_download_command(youtube_tool, download_cmd, flags)
    new_files_count = _count_new_media_files(output_dir, media_files_before)
    return _report_download_result(code, new_files_count)

# Sanitize the downloaded mp3 or mp4 filenames in the output file's folder or the output
# directory; False when sanitizing fails, True (with a warning) when there is no folder
def _sanitize_downloaded_filenames(options, flags):
    logger.log_info("Starting filename sanitization...")

    # Get sanitize dir
    sanitize_dir = None
    if paths.is_path_file(options.output_file):
        sanitize_dir = paths.get_filename_directory(options.output_file)
    elif paths.is_path_directory(options.output_dir):
        sanitize_dir = options.output_dir
    if not sanitize_dir:
        logger.log_warning("No sanitization directory found")
        return True

    # Sanitize files in dir
    logger.log_info(f"Sanitizing filenames in directory: {sanitize_dir}")
    success = fileops.sanitize_filenames(
        path = sanitize_dir,
        extension = ".mp3" if options.audio_only else ".mp4",
        flags = flags)
    if not success:
        logger.log_error("Filename sanitization failed")
        return False
    logger.log_info("Filename sanitization completed successfully")
    return True

# The non-empty string urls of one url or a list or tuple of them; logs when there are none
def _get_download_urls(video_url):
    video_urls = list(video_url) if isinstance(video_url, (list, tuple)) else [video_url]
    video_urls = [url for url in video_urls if isinstance(url, str) and url]
    if not video_urls:
        logger.log_error("No video url given to download")
    return video_urls

# Run the download command, blocking on yt-dlp and logging its start and return code
def _run_download_command(youtube_tool, download_cmd, flags):
    logger.log_info(f"Executing download command: {' '.join(download_cmd[:5])}...")
    code = command.run_returncode_command(
        cmd = download_cmd,
        options = commandbase.create_command_options(
            blocking_processes = [youtube_tool]),
        flags = flags)
    logger.log_info(f"Download command completed with return code: {code}")
    return code

# Download videos (or mp3 audio) with yt-dlp, optionally sanitizing filenames after; False on a serious yt-dlp error or failed sanitize
def download_video(
    video_url,
    options = VideoOptions(),
    flags = runoptions.CallFlags()):

    # Get tool
    youtube_tool = programs.find_tool_program("YtDlp")
    if not youtube_tool:
        return False

    # Get targets
    video_urls = _get_download_urls(video_url)
    if not video_urls:
        return False

    # Run download command and check what was downloaded
    download_cmd = _build_download_command(youtube_tool, video_urls, options, flags)
    if not _run_and_check_download(youtube_tool, download_cmd, options.output_dir, flags):
        return False

    # Sanitize filenames
    if options.sanitize_filenames and not _sanitize_downloaded_filenames(options, flags):
        return False

    # Return success
    logger.log_info("Video download process completed successfully")
    return True
