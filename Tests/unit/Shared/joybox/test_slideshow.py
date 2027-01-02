# Imports
import pathlib

# Third-party imports
import pytest

# Local imports
from joybox import runoptions
from joybox import slideshow

PIL = pytest.importorskip("PIL.Image")


###########################################################
# Slideshow videos
#
# PDFs are measured and drawn by Poppler and videos made by FFMpeg, all faked
# here; what they really make is checked by the integration tests.
###########################################################

OPTIONS = slideshow.SlideshowOptions()
A4_PAGE = slideshow.Picture("/a.pdf", (612.0, 792.0), 1)
TALL_IMAGE = slideshow.Picture("/tall.png", (600, 1200))
WIDE_IMAGE = slideshow.Picture("/wide.png", (3000, 600))
SCREEN_IMAGE = slideshow.Picture("/screen.png", (1280, 720))

PDF_INFO = """Pages:           2
Page    1 size:  612 x 792 pts (letter)
Page    1 rot:   0
Page    2 size:  612 x 792.5 pts
Page    2 rot:   90
"""


@pytest.fixture
def tools(monkeypatch, recording_command):
    recording_command.output = PDF_INFO
    recording_command.missing = set()
    monkeypatch.setattr(
        slideshow.programs, "find_tool_program",
        lambda name: None if name in recording_command.missing else "/tools/" + name)
    return recording_command


def make_image(path, size = (40, 30)):
    PIL.new("RGB", size, "red").save(str(path))
    return str(path)


def ffmpeg_command(tools):
    [cmd] = [call["cmd"] for call in tools.calls if call["cmd"][0] == "/tools/FFMpeg"]
    return cmd


###########################################################
# Pictures
###########################################################

def test_the_pages_of_a_pdf_have_the_size_they_are_shown_at(tools):
    assert slideshow.list_pdf_pages("/a.pdf") == [
        slideshow.Picture("/a.pdf", (612.0, 792.0), 1), slideshow.Picture("/a.pdf", (792.5, 612.0), 2)]


def test_a_pdf_that_cannot_be_read_has_no_pages(tools, errors):
    tools.output = "Syntax Error"
    assert slideshow.list_pdf_pages("/a.pdf") == []
    assert errors == ["Unable to read the pages of /a.pdf"]

    tools.missing.add("PdfInfo")
    assert slideshow.list_pdf_pages("/a.pdf") == []


def test_a_folder_is_shown_in_the_natural_order_of_its_names(tools, tmp_path):
    for name in ("page10.png", "page2.png", ".hidden.png"):
        make_image(tmp_path / name)
    (tmp_path / "page3.pdf").write_text("pdf")
    (tmp_path / "notes.txt").write_text("text")

    pictures = slideshow.list_pictures(str(tmp_path))

    assert [pathlib.Path(picture.file).name for picture in pictures] == [
        "page2.png", "page3.pdf", "page3.pdf", "page10.png"]


def test_one_unreadable_image_stops_it(tools, errors, tmp_path):
    make_image(tmp_path / "1.png")
    (tmp_path / "2.png").write_text("text")

    assert slideshow.list_pictures(str(tmp_path)) == []
    assert errors == ["Unable to read the image %s" % (tmp_path / "2.png")]


@pytest.mark.parametrize("picture", [A4_PAGE, TALL_IMAGE, WIDE_IMAGE, SCREEN_IMAGE])
def test_every_picture_fills_the_width_of_the_video(picture):
    width, height = picture.get_drawn_size()

    assert width >= slideshow.WINDOW_SIZE[0]
    assert width / height == pytest.approx(picture.size[0] / picture.size[1], rel = 0.01)
    assert picture.page or height >= slideshow.WINDOW_SIZE[1]


def test_the_longer_way_to_move_takes_longer():
    assert SCREEN_IMAGE.get_seconds(OPTIONS) == OPTIONS.picture_seconds
    assert TALL_IMAGE.get_seconds(OPTIONS) > OPTIONS.picture_seconds
    assert TALL_IMAGE.get_seconds(slideshow.SlideshowOptions(max_seconds = 7)) == 7


def test_pictures_without_time_for_all_are_spread_evenly():
    pages = [slideshow.Picture("/a.pdf", (612.0, 792.0), page) for page in range(1, 101)]

    chosen = slideshow.choose_pictures(pages, OPTIONS)

    numbers = [picture.page for picture in chosen]
    steps = {after - before for before, after in zip(numbers, numbers[1:], strict = False)}
    assert numbers[0] == 1 and len(numbers) > 5
    assert max(steps) - min(steps) <= 1
    assert slideshow.get_total_seconds(chosen, OPTIONS) <= OPTIONS.max_seconds
    assert slideshow.choose_pictures(pages[:3], OPTIONS) == pages[:3]


###########################################################
# Movement
###########################################################

def test_pages_only_scroll_down():
    assert {slideshow.get_moves(A4_PAGE, index) for index in range(8)} == {(0, 1)}


def test_images_move_another_way_each_time():
    moves = [slideshow.get_moves(SCREEN_IMAGE, index) for index in range(8)]

    assert len(set(moves)) == 8


def test_a_long_image_always_moves_along_its_long_side():
    assert all(slideshow.get_moves(TALL_IMAGE, index)[1] for index in range(8))
    assert all(slideshow.get_moves(WIDE_IMAGE, index)[0] for index in range(8))


def test_a_page_holds_still_at_both_ends():
    filters = slideshow.build_picture_filters(A4_PAGE, 0, OPTIONS)
    seconds = A4_PAGE.get_seconds(OPTIONS)

    assert "x='(iw-ow)/2'" in filters
    assert "y='(ih-oh)*clip((t-1)/%g,0,1)'" % (seconds - 2) in filters


def test_an_image_moving_back_starts_at_the_end():
    assert "y='(ih-oh)*(1-clip((t-0)/6,0,1))'" in slideshow.build_picture_filters(SCREEN_IMAGE, 1, OPTIONS)


def test_each_picture_fades_into_the_next_and_the_last_one_out():
    graph = slideshow.build_filter_graph([SCREEN_IMAGE] * 3, OPTIONS).split(";")

    assert graph[3] == "[picture0][picture1]xfade=duration=0.5:offset=5.5[shown1]"
    assert graph[4] == "[shown1][picture2]xfade=duration=0.5:offset=11[shown2]"
    assert graph[5] == "[shown2]fade=t=out:st=15:d=2[video]"


###########################################################
# Videos
###########################################################

def test_a_video_is_made_beside_its_pdf(tools, tmp_path):
    pdf_file = tmp_path / "manual.pdf"
    pdf_file.write_text("pdf")

    assert slideshow.create_slideshow(str(pdf_file)) is True

    cmd = ffmpeg_command(tools)
    drawn = [call["cmd"] for call in tools.calls if call["cmd"][0] == "/tools/PdfToPpm"]
    assert cmd[-1] == str(tmp_path / "manual.mp4")
    assert cmd.count("-i") == 2
    assert [draw[draw.index("-f") + 1] for draw in drawn] == ["1", "2"]
    assert drawn[0][-1] + ".png" == cmd[cmd.index("-i") + 1]


def test_a_folders_video_has_its_name(tools, tmp_path):
    folder = tmp_path / "Vol. 1"
    folder.mkdir()
    make_image(folder / "a.png")

    assert slideshow.create_slideshow(str(folder) + "/") is True
    assert ffmpeg_command(tools)[-1] == str(folder) + ".mp4"


def test_an_existing_video_is_only_replaced_when_asked(tools, errors, tmp_path):
    image_file, output_file = make_image(tmp_path / "a.png"), tmp_path / "b.mp4"
    output_file.write_text("video")

    assert slideshow.create_slideshow(image_file, str(output_file)) is False
    assert errors == ["%s already exists" % output_file]
    assert slideshow.create_slideshow(image_file, str(output_file), overwrite = True) is True


@pytest.mark.parametrize("field", ["picture_seconds", "scroll_speed", "max_seconds"])
def test_times_and_speeds_below_one_are_refused(tools, errors, tmp_path, field):
    assert slideshow.create_slideshow(make_image(tmp_path / "a.png"), options = slideshow.SlideshowOptions(**{field: 0})) is False
    assert errors == ["Seconds and speed have to be at least 1"]


def test_a_folder_without_pictures_makes_no_video(tools, errors, tmp_path):
    assert slideshow.create_slideshow(str(tmp_path), str(tmp_path / "a.mp4")) is False
    assert errors == ["No PDF or image to show in %s" % tmp_path]


def test_a_pretend_run_makes_nothing(tools, tmp_path):
    assert slideshow.create_slideshow(make_image(tmp_path / "a.png"), flags = runoptions.CallFlags(pretend_run = True)) is True
    assert tools.calls == []


@pytest.mark.parametrize("missing, commands", [("PdfToPpm", 1), ("FFMpeg", 1)])
def test_a_missing_program_makes_no_video(tools, errors, tmp_path, missing, commands):
    (tmp_path / "a.pdf").write_text("pdf")
    tools.missing.add(missing)

    assert slideshow.create_slideshow(str(tmp_path / "a.pdf")) is False
    assert len(tools.calls) == commands
