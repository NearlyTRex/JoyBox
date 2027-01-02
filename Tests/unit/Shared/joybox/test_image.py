# Imports
import base64
import pathlib

# Third-party imports
import pytest

# Local imports
from joybox import runoptions
from joybox import config, image

PIL = pytest.importorskip("PIL.Image")


###########################################################
# Image conversion
#
# Box art and embedded album artwork are normalized through these, and every
# failure path returns False rather than raising, so a silent no-op looks like
# a source that simply was not an image.
###########################################################

def make_image(path, colour = "red", size = (8, 8), **options):
    PIL.new("RGB", size, colour).save(str(path), **options)
    return str(path)


def make_animated_gif(path, frames = 3):
    images = [PIL.new("RGB", (8, 8), colour) for colour in ["red", "green", "blue"][:frames]]
    images[0].save(str(path), save_all = True, append_images = images[1:], duration = 50, loop = 0)
    return str(path)


def opened_format(path):
    with PIL.open(str(path)) as handle:
        return handle.format


###########################################################
# Format detection
###########################################################

def test_a_jpeg_file_is_detected(tmp_path):
    source = make_image(tmp_path / "art.jpg")

    assert image.get_image_format(source) == config.ImageFileType.JPEG
    assert image.is_image_jpeg(source) is True
    assert image.is_image_png(source) is False


def test_a_png_file_is_detected(tmp_path):
    source = make_image(tmp_path / "art.png")

    assert image.get_image_format(source) == config.ImageFileType.PNG
    assert image.is_image_png(source) is True
    assert image.is_image_jpeg(source) is False


def test_contents_win_over_the_extension(tmp_path):
    # Scrapers hand back files named .jpg that hold png data.
    source = tmp_path / "art.jpg"
    PIL.new("RGB", (8, 8), "red").save(str(source), format = "PNG")

    assert image.get_image_format(str(source)) == config.ImageFileType.PNG


def test_an_unsupported_format_is_unknown(tmp_path):
    source = make_image(tmp_path / "art.bmp")

    assert image.get_image_format(source) is None


def test_a_non_image_file_is_unknown(tmp_path):
    source = tmp_path / "art.jpg"
    source.write_text("not an image")

    assert image.get_image_format(str(source)) is None


@pytest.mark.parametrize("name,expected", [
    ("art.jpg", config.ImageFileType.JPEG),
    ("art.jpeg", config.ImageFileType.JPEG),
    ("art.JPG", config.ImageFileType.JPEG),
    ("art.png", config.ImageFileType.PNG),
    ("art.PNG", config.ImageFileType.PNG),
    ("art.bmp", None),
    ("art", None),
])
def test_a_missing_file_falls_back_to_its_extension(tmp_path, name, expected):
    # Callers ask about a destination that does not exist yet.
    assert image.get_image_format(str(tmp_path / name)) == expected


@pytest.mark.parametrize("name,expected", [
    ("art.JPEG", config.ImageFileType.JPEG),
    ("art.png", config.ImageFileType.PNG),
    ("art.gif", None),
])
def test_a_destination_extension_names_its_format(name, expected):
    assert image.get_image_format_from_extension(name) == expected


###########################################################
# Conversion
###########################################################

def test_a_jpeg_is_converted_to_png(tmp_path):
    # A jpeg carries no animation flag at all, which is not a reason to refuse
    # to convert it.
    source = make_image(tmp_path / "art.jpg")
    target = tmp_path / "art.png"

    assert image.convert_image_to_png(source, str(target)) is True
    assert target.exists()
    assert opened_format(target) == "PNG"


def test_a_png_is_converted_to_jpeg(tmp_path):
    source = make_image(tmp_path / "art.png")
    target = tmp_path / "art.jpg"

    assert image.convert_image_to_jpeg(source, str(target)) is True
    assert opened_format(target) == "JPEG"


@pytest.mark.parametrize("extension", ["bmp", "tiff", "webp", "gif"])
def test_any_readable_source_converts(tmp_path, extension):
    source = make_image(tmp_path / ("art." + extension))
    target = tmp_path / "art.png"

    assert image.convert_image_to_png(source, str(target)) is True
    assert opened_format(target) == "PNG"


def test_an_animated_gif_converts_from_its_first_frame(tmp_path):
    source = make_animated_gif(tmp_path / "art.gif")
    target = tmp_path / "art.png"

    assert image.convert_image_to_png(source, str(target)) is True
    with PIL.open(str(target)) as handle:
        assert handle.getpixel((0, 0)) == (255, 0, 0)


def test_converting_a_jpeg_to_jpeg_copies_it(tmp_path):
    # Already in the target format, so it transfers rather than re-encoding.
    source = make_image(tmp_path / "art.jpg")
    target = tmp_path / "copy.jpg"

    assert image.convert_image_to_jpeg(source, str(target)) is True
    assert target.read_bytes() == pathlib.Path(source).read_bytes()


def test_converting_a_png_to_png_copies_it(tmp_path):
    source = make_image(tmp_path / "art.png")
    target = tmp_path / "copy.png"

    assert image.convert_image_to_png(source, str(target)) is True
    assert target.read_bytes() == pathlib.Path(source).read_bytes()


def test_the_target_format_is_taken_from_the_extension(tmp_path):
    source = make_image(tmp_path / "art.png")
    target = tmp_path / "art.jpg"

    assert image.convert_image(source, str(target)) is True
    assert opened_format(target) == "JPEG"


def test_an_explicit_format_overrides_the_extension(tmp_path):
    source = make_image(tmp_path / "art.png")
    target = tmp_path / "art.dat"

    assert image.convert_image(
        source, str(target), image_format = config.ImageFileType.JPEG) is True
    assert opened_format(target) == "JPEG"


def test_an_undeterminable_format_reports_failure(tmp_path):
    source = make_image(tmp_path / "art.png")
    target = tmp_path / "art.dat"

    assert image.convert_image(source, str(target)) is False
    assert not target.exists()


def test_an_undeterminable_format_is_logged_when_failures_matter(tmp_path, monkeypatch):
    errors = []
    monkeypatch.setattr(image.logger, "log_error", errors.append)
    source = make_image(tmp_path / "art.png")

    assert image.convert_image(source, str(tmp_path / "art.dat"), flags = runoptions.CallFlags(exit_on_failure = True)) is False
    assert any("art.dat" in message for message in errors)


def test_the_source_survives_conversion(tmp_path):
    source = make_image(tmp_path / "art.jpg")
    original = pathlib.Path(source).read_bytes()
    image.convert_image_to_png(source, str(tmp_path / "art.png"))

    assert pathlib.Path(source).read_bytes() == original


def test_a_missing_source_reports_failure(tmp_path):
    target = tmp_path / "art.png"

    assert image.convert_image_to_png(str(tmp_path / "absent.jpg"), str(target)) is False
    assert not target.exists()


def test_a_non_image_source_reports_failure(tmp_path):
    source = tmp_path / "art.jpg"
    source.write_text("not an image")

    assert image.convert_image_to_png(str(source), str(tmp_path / "art.png")) is False


def test_an_unwritable_target_reports_failure(tmp_path):
    source = make_image(tmp_path / "art.jpg")

    assert image.convert_image_to_png(source, str(tmp_path / "missing" / "art.png")) is False


def test_pretending_does_not_write_an_image(tmp_path):
    source = make_image(tmp_path / "art.jpg")
    target = tmp_path / "art.png"
    assert image.convert_image_to_png(source, str(target), flags = runoptions.CallFlags(pretend_run = True)) is True

    assert not target.exists()


def test_pretending_a_conversion_reports_success(tmp_path):
    assert image.convert_image(str(tmp_path / "absent.jpg"), str(tmp_path / "art.png"), flags = runoptions.CallFlags(pretend_run = True)) is True


###########################################################
# In-memory conversion
###########################################################

def decode(result):
    return base64.b64decode(result.encode("utf-8"))


def test_jpeg_data_is_converted_to_png(tmp_path):
    # Embedded album artwork is overwhelmingly jpeg.
    source = make_image(tmp_path / "art.jpg")
    result = image.convert_image_data_to_format(
        pathlib.Path(source).read_bytes(), config.ImageFileType.PNG)

    assert result is not None
    assert decode(result).startswith(b"\x89PNG")


def test_png_data_is_converted_to_jpeg(tmp_path):
    source = make_image(tmp_path / "art.png")
    result = image.convert_image_data_to_format(
        pathlib.Path(source).read_bytes(), config.ImageFileType.JPEG)

    assert decode(result).startswith(b"\xff\xd8")


def test_converted_data_is_base64_text(tmp_path):
    source = make_image(tmp_path / "art.jpg")
    result = image.convert_image_data_to_format(
        pathlib.Path(source).read_bytes(), config.ImageFileType.PNG)

    assert isinstance(result, str)
    assert base64.b64encode(decode(result)).decode("utf-8") == result


def test_converted_data_reopens_as_the_target_format(tmp_path):
    import io
    source = make_image(tmp_path / "art.jpg", colour = "blue")
    result = image.convert_image_data_to_format(
        pathlib.Path(source).read_bytes(), config.ImageFileType.PNG)

    with PIL.open(io.BytesIO(decode(result))) as handle:
        assert handle.format == "PNG"


def test_unreadable_data_converts_to_nothing():
    assert image.convert_image_data_to_format(
        b"not an image", config.ImageFileType.PNG) is None


def test_empty_data_converts_to_nothing():
    assert image.convert_image_data_to_format(b"", config.ImageFileType.PNG) is None


###########################################################
# Logging and failure handling
###########################################################

def test_a_png_extension_selects_png(tmp_path):
    source = make_image(tmp_path / "art.jpg", format = "JPEG")
    target = tmp_path / "out.png"

    assert image.convert_image(source, str(target)) is True
    assert opened_format(target) == "PNG"


def test_a_verbose_conversion_is_logged(tmp_path, monkeypatch):
    logged = []
    monkeypatch.setattr(image.logger, "log_info", logged.append)
    image.convert_image(make_image(tmp_path / "art.png"), str(tmp_path / "out.jpg"), flags = runoptions.CallFlags(verbose = True))

    assert logged and "out.jpg" in logged[0]


def test_a_failed_conversion_quits_when_asked_to(tmp_path):
    with pytest.raises(SystemExit):
        image.convert_image(str(tmp_path / "absent.png"), str(tmp_path / "out.jpg"), flags = runoptions.CallFlags(exit_on_failure = True))


def test_data_conversion_without_temporary_files_gives_nothing(monkeypatch):
    monkeypatch.setattr(image.fileops, "create_temporary_file", lambda **kwargs: (False, None))

    assert image.convert_image_data_to_format(b"data", config.ImageFileType.PNG) is None


def test_a_half_created_pair_of_temporary_files_is_cleaned_up(monkeypatch, tmp_path):
    created = tmp_path / "input.tmp"
    created.write_bytes(b"")
    results = iter([(True, str(created)), (False, "disk full")])
    monkeypatch.setattr(image.fileops, "create_temporary_file", lambda **kwargs: next(results))

    assert image.convert_image_data_to_format(b"data", config.ImageFileType.PNG) is None
    assert not created.exists()


###########################################################
# Sizes
###########################################################

# An image lying on its side, with EXIF data that says to turn it
def make_turned_image(path):
    exif = PIL.Exif()
    exif[0x0112] = 6
    return make_image(path, size = (20, 10), exif = exif)


def test_an_images_size_is_as_it_is_shown(tmp_path):
    assert image.get_image_size(make_image(tmp_path / "a.png", size = (20, 10))) == (20, 10)
    assert image.get_image_size(make_turned_image(tmp_path / "b.jpg")) == (10, 20)


def test_a_file_that_is_no_image_has_no_size(tmp_path):
    (tmp_path / "a.png").write_text("text")

    assert image.get_image_size(str(tmp_path / "a.png")) is None


def test_a_scaled_image_is_flat_and_the_size_asked_for(tmp_path):
    PIL.new("RGBA", (8, 8), (0, 0, 0, 0)).save(str(tmp_path / "clear.png"))

    assert image.scale_image(str(tmp_path / "clear.png"), str(tmp_path / "out.png"), (30, 20)) is True
    with PIL.open(str(tmp_path / "out.png")) as scaled:
        assert (scaled.mode, scaled.size, scaled.getpixel((5, 5))) == ("RGB", (30, 20), (255, 255, 255))


def test_a_pretend_or_failed_scaling_writes_nothing(tmp_path):
    source = make_image(tmp_path / "a.png")
    target = tmp_path / "out.png"

    assert image.scale_image(source, str(target), (4, 4), flags = runoptions.CallFlags(pretend_run = True)) is True
    assert image.scale_image(str(tmp_path / "missing.png"), str(target), (4, 4)) is False
    assert not target.exists()
