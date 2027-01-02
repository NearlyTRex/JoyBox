# Imports
import pytest

# Local imports
from joybox import asset, config
from joybox import filebulk
from joybox import runoptions


###########################################################
# Metadata assets
#
# Box art, screenshots and videos fetched for the collection. Exif data from a
# scraped image carries camera and location fields into the archive, so the
# clean step is not optional.
###########################################################

@pytest.fixture
def installed(monkeypatch):
    monkeypatch.setattr(asset.programs, "is_tool_installed", lambda name: True)
    monkeypatch.setattr(asset.programs, "get_tool_program", lambda name: "/tools/exiftool")
    return "/tools/exiftool"


@pytest.fixture
def missing(monkeypatch):
    monkeypatch.setattr(asset.programs, "is_tool_installed", lambda name: False)
    monkeypatch.setattr(asset.programs, "get_tool_program", lambda name: None)


###########################################################
# Exif cleaning
###########################################################

def test_cleaning_strips_every_tag(installed, recording_command):
    asset.clean_exif_data("/assets/boxfront.jpg")

    assert "-All=" in recording_command.only()


def test_cleaning_overwrites_in_place(installed, recording_command):
    # Without this exiftool leaves a _original copy beside the asset, which
    # then gets archived too.
    asset.clean_exif_data("/assets/boxfront.jpg")

    assert "-overwrite_original" in recording_command.only()


def test_cleaning_names_the_asset(installed, recording_command):
    asset.clean_exif_data("/assets/boxfront.jpg")

    assert recording_command.only()[-1] == "/assets/boxfront.jpg"


def test_cleaning_recurses(installed, recording_command):
    asset.clean_exif_data("/assets")

    assert "-r" in recording_command.only()


def test_cleaning_blocks_on_the_tool(installed, recording_command):
    asset.clean_exif_data("/assets/boxfront.jpg")

    assert "/tools/exiftool" in recording_command.options().get_blocking_processes()


def test_cleaning_without_the_tool_reports_failure(missing, recording_command):
    assert asset.clean_exif_data("/assets/boxfront.jpg") is False
    assert recording_command.ran() is False


def test_a_failed_clean_is_reported(installed, monkeypatch):
    from fakes import RecordingCommand
    RecordingCommand(monkeypatch, returncode = 1)

    assert asset.clean_exif_data("/assets/boxfront.jpg") is False


def test_a_successful_clean_is_reported(installed, recording_command):
    assert asset.clean_exif_data("/assets/boxfront.jpg") is True


def test_pretending_still_builds_the_clean_command(installed, recording_command):
    asset.clean_exif_data("/assets/boxfront.jpg", flags = runoptions.CallFlags(pretend_run = True))

    assert recording_command.calls[0]["kwargs"]["flags"].pretend_run is True


###########################################################
# Downloading
###########################################################

@pytest.fixture
def downloads(monkeypatch):
    calls = []
    monkeypatch.setattr(
        asset.network, "download_url",
        lambda **kwargs: calls.append(("network", kwargs)) or True)
    monkeypatch.setattr(
        asset.google, "download_video",
        lambda **kwargs: calls.append(("google", kwargs)) or True)
    return calls


IMAGE_TYPES = [entry for entry in config.AssetType.members()
               if entry != config.AssetType.VIDEO]


@pytest.mark.parametrize("asset_type", IMAGE_TYPES)
def test_an_image_asset_is_downloaded_directly(downloads, asset_type):
    asset.download_asset("https://example.com/art.jpg", "/assets/art.jpg", asset_type)

    assert [name for name, _ in downloads] == ["network"]


def test_a_youtube_video_uses_the_video_downloader(downloads):
    # A plain fetch of a watch page saves the html, not the video.
    asset.download_asset(
        "https://www.youtube.com/watch?v=abc123", "/assets/video.mp4",
        config.AssetType.VIDEO)

    assert [name for name, _ in downloads] == ["google"]


@pytest.mark.parametrize("url", [
    "https://video.example/1/hls_264_master.m3u8?t=162",
    "https://video.example/1/dash_h264.mpd",
])
def test_a_stream_uses_the_video_downloader(downloads, url):
    # A plain fetch saves the playlist, not the video.
    asset.download_asset(url, "/assets/video.mp4", config.AssetType.VIDEO)

    assert [name for name, _ in downloads] == ["google"]


def test_a_non_youtube_video_is_downloaded_directly(downloads):
    asset.download_asset(
        "https://example.com/trailer.mp4", "/assets/video.mp4", config.AssetType.VIDEO)

    assert [name for name, _ in downloads] == ["network"]


def test_the_url_and_target_reach_the_downloader(downloads):
    asset.download_asset(
        "https://example.com/art.jpg", "/assets/art.jpg", config.AssetType.BOXFRONT)
    kwargs = downloads[0][1]

    assert kwargs["url"] == "https://example.com/art.jpg"
    assert kwargs["output_file"] == "/assets/art.jpg"


def test_the_video_url_and_target_reach_the_video_downloader(downloads):
    asset.download_asset(
        "https://www.youtube.com/watch?v=abc123", "/assets/video.mp4",
        config.AssetType.VIDEO)
    kwargs = downloads[0][1]

    assert kwargs["video_url"] == "https://www.youtube.com/watch?v=abc123"
    assert kwargs["options"].output_file == "/assets/video.mp4"
    assert kwargs["options"].max_height == config.ASSET_VIDEO_MAX_HEIGHT


@pytest.mark.parametrize("url", ["https://www.youtube.com/watch?v=abc123", "https://example.com/trailer.mp4"])
def test_a_pretend_run_reaches_every_downloader(downloads, url):
    asset.download_asset(url, "/assets/video.mp4", config.AssetType.VIDEO, flags = runoptions.CallFlags(pretend_run = True))

    assert downloads[0][1]["flags"].pretend_run is True


def test_a_failed_download_is_reported(monkeypatch):
    monkeypatch.setattr(asset.network, "download_url", lambda **kwargs: False)

    assert asset.download_asset(
        "https://example.com/art.jpg", "/assets/art.jpg",
        config.AssetType.BOXFRONT) is False


###########################################################
# Cleaning assets
###########################################################

def test_a_clean_asset_reports_success(installed, recording_command):
    assert asset.clean_asset("/assets/art.jpg") is True


def test_a_failed_exif_clean_fails_the_asset(installed, monkeypatch):
    from fakes import RecordingCommand
    RecordingCommand(monkeypatch, returncode = 1)

    assert asset.clean_asset("/assets/art.jpg") is False


@pytest.mark.parametrize("asset_type", config.AssetType.members())
def test_every_asset_type_is_cleaned(installed, recording_command, asset_type):
    # Exif is not only an image concern; a scraped video carries it too.
    assert asset.clean_asset("/assets/file") is True
    assert recording_command.ran() is True


###########################################################
# Converting
###########################################################

@pytest.fixture
def conversions(monkeypatch):
    calls = []
    monkeypatch.setattr(
        asset.image, "convert_image_to_jpeg",
        lambda **kwargs: calls.append(("convert", kwargs)) or True)
    monkeypatch.setattr(
        filebulk, "smart_transfer",
        lambda **kwargs: calls.append(("transfer", kwargs)) or True)
    return calls


@pytest.mark.parametrize("asset_type", config.AssetImageType.members())
def test_an_image_asset_is_converted_to_jpeg(conversions, asset_type):
    # The collection stores one image format so the front ends do not have to
    # guess.
    asset.convert_asset("/tmp/in.png", "/assets/out.jpg", asset_type)

    assert [name for name, _ in conversions] == ["convert", "transfer"]


def test_a_non_image_asset_is_only_transferred(conversions):
    non_image = [entry for entry in config.AssetType.members()
                 if entry not in config.AssetImageType.members()]
    if not non_image:
        pytest.skip("every asset type is an image")
    asset.convert_asset("/tmp/in.mp4", "/assets/out.mp4", non_image[0])

    assert [name for name, _ in conversions] == ["transfer"]


def test_a_failed_conversion_stops_the_transfer(monkeypatch):
    # Transferring an unconverted file would put the wrong format in the
    # collection under the right name.
    transfers = []
    monkeypatch.setattr(asset.image, "convert_image_to_jpeg", lambda **kwargs: False)
    monkeypatch.setattr(
        filebulk, "smart_transfer",
        lambda **kwargs: transfers.append(kwargs) or True)

    assert asset.convert_asset(
        "/tmp/in.png", "/assets/out.jpg", config.AssetImageType.members()[0]) is False
    assert transfers == []


def test_the_conversion_source_and_target_are_passed(conversions):
    asset.convert_asset(
        "/tmp/in.png", "/assets/out.jpg", config.AssetImageType.members()[0])
    kwargs = dict(conversions[0][1])

    assert kwargs["image_src"] == "/tmp/in.png"
    assert kwargs["image_dest"] == "/assets/out.jpg"


def test_an_existing_asset_is_not_overwritten_by_the_transfer(conversions):
    asset.convert_asset(
        "/tmp/in.png", "/assets/out.jpg", config.AssetImageType.members()[0])
    transfer = [kwargs for name, kwargs in conversions if name == "transfer"][0]

    assert transfer["transfer_options"].skip_existing is True


@pytest.mark.parametrize("url, expected", [
    ("https://www.youtube.com/watch?v=abc123", True),
    ("https://www.youtube.com.example.net/watch?v=abc123", False),
    ("https://example.net/https://www.youtube.com/watch", False),
    ("http://www.youtube.com/watch?v=abc123", False),
])
def test_only_youtube_itself_counts_as_youtube(url, expected):
    # A prefix check would also take a host that merely starts the same way
    assert asset.is_youtube_url(url) is expected


###########################################################
# Trimming videos
###########################################################

@pytest.fixture
def ffmpeg(monkeypatch):
    state = {"tool": "/tools/ffmpeg", "report": "  Duration: 00:03:05.10, start: 0", "code": 0, "ran": [], "moved": []}
    monkeypatch.setattr(asset.programs, "find_tool_program", lambda name: state["tool"])
    monkeypatch.setattr(asset.command, "run_output_command", lambda cmd, options, flags: state["report"])
    monkeypatch.setattr(asset.command, "run_returncode_command", lambda cmd, options, flags: state["ran"].append(cmd) or state["code"])
    monkeypatch.setattr(asset.fileops, "move_file_or_directory", lambda src, dest, flags: state["moved"].append((src, dest)) or True)
    return state


@pytest.mark.parametrize("report, seconds", [
    ("  Duration: 01:02:03.45, start: 0", 3723),
    ("  Duration: N/A", 0),
    (None, 0),
])
def test_a_videos_length_is_read_from_ffmpeg(ffmpeg, report, seconds):
    ffmpeg["report"] = report

    assert asset.get_video_seconds("/tmp/v.mp4") == seconds


def test_a_long_video_is_cut_with_a_fade_out(ffmpeg):
    assert asset.trim_video("/tmp/v.mp4") is True
    cmd = ffmpeg["ran"][0]

    assert cmd[cmd.index("-t") + 1] == "120"
    assert cmd[cmd.index("-vf") + 1] == "fade=t=out:st=118:d=2"
    assert cmd[cmd.index("-af") + 1] == "afade=t=out:st=118:d=2"
    assert ffmpeg["moved"] == [("/tmp/v.mp4.trimmed.mp4", "/tmp/v.mp4")]


@pytest.mark.parametrize("report", ["Duration: 00:02:00.00", "Duration: N/A"])
def test_a_short_video_or_one_of_unknown_length_is_left_alone(ffmpeg, report):
    ffmpeg["report"] = report

    assert asset.trim_video("/tmp/v.mp4") is True
    assert ffmpeg["ran"] == []


def test_a_video_is_left_alone_without_ffmpeg(ffmpeg):
    ffmpeg["tool"] = None

    assert asset.trim_video("/tmp/v.mp4") is True
    assert ffmpeg["ran"] == []


def test_a_failed_trim_keeps_the_original(ffmpeg):
    ffmpeg["code"] = 1

    assert asset.trim_video("/tmp/v.mp4") is False
    assert ffmpeg["moved"] == []


###########################################################
# Cutting
###########################################################

def test_a_long_video_is_cut_from_a_second_on(ffmpeg):
    assert asset.cut_video("/rec/a.mp4", "/tmp/out.mp4", start_seconds = 30) is True

    cmd = ffmpeg["ran"][0]
    assert cmd[cmd.index("-ss") + 1] == "30"
    assert cmd[cmd.index("-t") + 1] == "120"
    assert cmd[cmd.index("-vf") + 1] == "scale=-2:'min(ih,720)',fade=t=out:st=118:d=2"
    assert cmd[cmd.index("-af") + 1] == "afade=t=out:st=118:d=2"
    assert cmd[-1] == "/tmp/out.mp4"


def test_a_video_that_fits_is_only_made_small_enough(ffmpeg):
    assert asset.cut_video("/rec/a.mp4", "/tmp/out.mp4", start_seconds = 65) is True

    cmd = ffmpeg["ran"][0]
    assert "-t" not in cmd and "-af" not in cmd
    assert cmd[cmd.index("-vf") + 1] == "scale=-2:'min(ih,720)'"


@pytest.mark.parametrize("end_seconds, length, fade", [
    (90, "60", "fade=t=out:st=58:d=2"),
    (31, "1", "fade=t=out:st=0:d=1"),
    (170, "120", "fade=t=out:st=118:d=2"),
])
def test_a_part_in_the_middle_is_cut_out(ffmpeg, end_seconds, length, fade):
    assert asset.cut_video("/rec/a.mp4", "/tmp/out.mp4", start_seconds = 30, end_seconds = end_seconds) is True

    cmd = ffmpeg["ran"][0]
    assert cmd[cmd.index("-t") + 1] == length
    assert cmd[cmd.index("-vf") + 1] == "scale=-2:'min(ih,720)'," + fade


def test_an_end_past_the_video_uses_what_is_left(ffmpeg):
    assert asset.cut_video("/rec/a.mp4", "/tmp/out.mp4", start_seconds = 100, end_seconds = 500) is True

    assert "-t" not in ffmpeg["ran"][0]


@pytest.mark.parametrize("end_seconds", [30, 10])
def test_an_end_not_after_the_start_is_refused(ffmpeg, end_seconds):
    assert asset.cut_video("/rec/a.mp4", "/tmp/out.mp4", start_seconds = 30, end_seconds = end_seconds) is False
    assert ffmpeg["ran"] == []


@pytest.mark.parametrize("start_seconds", [185, -1])
def test_a_start_outside_the_video_is_refused(ffmpeg, start_seconds):
    assert asset.cut_video("/rec/a.mp4", "/tmp/out.mp4", start_seconds = start_seconds) is False
    assert ffmpeg["ran"] == []


@pytest.mark.parametrize("problem", [{"tool": None}, {"code": 1}])
def test_a_video_that_cannot_be_cut_fails(ffmpeg, problem):
    ffmpeg.update(problem)

    assert asset.cut_video("/rec/a.mp4", "/tmp/out.mp4") is False
