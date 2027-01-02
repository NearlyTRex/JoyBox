# Imports
import shutil
import subprocess

# Third-party imports
import pytest

# Local imports
from joybox import asset
from joybox import slideshow

pytestmark = [pytest.mark.integration, pytest.mark.requires_binary("ffmpeg"), pytest.mark.slow]

PIL = pytest.importorskip("PIL.Image")


###########################################################
# Real videos
#
# Short ones, made by the real Poppler and FFMpeg. Pictures are black at the
# top and white at the bottom, so a frame's brightness tells where it is.
###########################################################

OPTIONS = slideshow.SlideshowOptions(picture_seconds = 2, scroll_speed = 1000, max_seconds = 8)


@pytest.fixture(autouse = True)
def system_programs(monkeypatch):
    monkeypatch.setattr(slideshow.programs, "find_tool_program", lambda name: shutil.which(name.lower()))


def make_picture(path):
    picture = PIL.new("L", (200, 600), 0)
    picture.paste(255, (0, 300, 200, 600))
    picture.save(str(path), resolution = 72)


# The mean brightness of the frame at a second
def get_brightness(video_file, second):
    ffmpeg_tool = slideshow.programs.find_tool_program("FFMpeg")
    frame = subprocess.run(
        [ffmpeg_tool, "-v", "error", "-ss", str(second), "-i", str(video_file), "-frames:v", "1",
         "-vf", "scale=1:1:flags=area", "-pix_fmt", "gray", "-f", "rawvideo", "-"],
        capture_output = True, check = True).stdout
    return frame[0]


@pytest.mark.requires_binary("pdftoppm", "pdfinfo")
def test_the_page_of_a_pdf_scrolls_down(tmp_path):
    make_picture(tmp_path / "page.pdf")

    assert slideshow.create_slideshow(str(tmp_path / "page.pdf"), options = OPTIONS) is True

    video_file = str(tmp_path / "page.mp4")
    assert get_brightness(video_file, 0) < 50
    assert get_brightness(video_file, 3) > 200


def test_images_move_and_follow_each_other(tmp_path):
    images = tmp_path / "images"
    images.mkdir()
    for name in ("1.png", "2.png"):
        make_picture(images / name)

    assert slideshow.create_slideshow(str(images), options = OPTIONS) is True
    assert get_brightness(tmp_path / "images.mp4", 0) < 50
    assert get_brightness(tmp_path / "images.mp4", 3) > 200
    assert asset.get_video_seconds(str(tmp_path / "images.mp4")) >= 3


def test_a_video_is_cut_to_the_size_of_an_asset(tmp_path):
    source, target = str(tmp_path / "a.mp4"), str(tmp_path / "b.mp4")
    ffmpeg_tool = slideshow.programs.find_tool_program("FFMpeg")
    subprocess.run(
        [ffmpeg_tool, "-v", "error", "-f", "lavfi", "-i", "testsrc=s=1920x1080:r=5:d=130", "-preset", "ultrafast", source], check = True)

    assert asset.cut_video(source, target, start_seconds = 5) is True
    assert asset.get_video_seconds(target) == 120
    report = subprocess.run([ffmpeg_tool, "-hide_banner", "-i", target], capture_output = True, text = True, check = False).stderr
    assert "1280x720" in report

    assert asset.cut_video(source, target, start_seconds = 60, end_seconds = 75) is True
    assert asset.get_video_seconds(target) == 15
