# Imports
import contextlib
import io
import zipfile

# Third-party imports
import pikepdf
import pytest
from PIL import Image

# Local imports
from joybox import comic
from joybox import config
from joybox import runoptions


###########################################################
# Page settings
#
# A preset gives the starting values and each one passed replaces its own.
###########################################################

def test_lossless_is_the_default_and_reencodes_nothing():
    settings = comic.get_page_settings()

    assert settings == comic.PageSettings()
    assert not settings.reencodes


def test_a_preset_supplies_its_values():
    settings = comic.get_page_settings(config.ComicCompressionPreset.SMALL)

    assert settings == comic.PageSettings(quality = 65, max_height = 1600)
    assert settings.reencodes


def test_given_values_override_the_preset():
    settings = comic.get_page_settings(config.ComicCompressionPreset.MEDIUM, quality = 70, max_width = 1000, grayscale = True)

    assert settings == comic.PageSettings(quality = 70, max_width = 1000, max_height = 2400, grayscale = True)


def test_resizing_alone_reencodes_at_the_default_quality():
    settings = comic.get_page_settings(max_height = 1800)

    assert settings.reencodes
    assert settings.jpeg_quality == comic.DEFAULT_REENCODE_QUALITY


@pytest.mark.parametrize("kwargs,message", [
    ({"quality": 0}, "Quality must be from 1 to 95"),
    ({"quality": 96}, "Quality must be from 1 to 95"),
    ({"max_width": 0}, "Max width must be at least 1"),
    ({"max_height": -5}, "Max height must be at least 1"),
])
def test_out_of_range_values_are_refused(caplog, kwargs, message):
    assert comic.get_page_settings(**kwargs) is None
    assert message in caplog.text


###########################################################
# Finding pages and comics
###########################################################

def test_pages_are_in_natural_order_without_clutter(tmp_path):
    for relative in ["p10.jpg", "p2.png", "p1.JPG", "notes.txt", ".DS_Store", ".hidden.jpg",
                     "__MACOSX/._p1.jpg", "extra/p3.webp"]:
        path = tmp_path / relative
        path.parent.mkdir(parents = True, exist_ok = True)
        path.write_bytes(b"")

    pages = comic.find_page_files(str(tmp_path))

    assert [p[len(str(tmp_path)) + 1:] for p in pages] == ["extra/p3.webp", "p1.JPG", "p2.png", "p10.jpg"]


def test_comics_are_found_by_extension_and_only_at_the_top_unless_recursive(tmp_path):
    for relative in ["Vol 10.cbz", "Vol 2.CBR", "Vol 3.cb7", "cover.jpg", "Arc/Vol 1.cbz"]:
        path = tmp_path / relative
        path.parent.mkdir(parents = True, exist_ok = True)
        path.write_bytes(b"")

    flat = comic.find_comic_files(str(tmp_path))
    deep = comic.find_comic_files(str(tmp_path), recursive = True)

    assert [p[len(str(tmp_path)) + 1:] for p in flat] == ["Vol 2.CBR", "Vol 3.cb7", "Vol 10.cbz"]
    assert [p[len(str(tmp_path)) + 1:] for p in deep] == ["Arc/Vol 1.cbz", "Vol 2.CBR", "Vol 3.cb7", "Vol 10.cbz"]


###########################################################
# Page encoding
#
# Real images through Pillow, read back to see what the PDF would hold.
###########################################################

def save_image(path, mode = "RGB", size = (400, 600), color = "red", image_format = None, **options):
    Image.new(mode, size, color).save(path, image_format, **options)
    return str(path)


def open_bytes(data):
    return Image.open(io.BytesIO(data))


def test_lossless_keeps_jpeg_and_opaque_png_bytes(tmp_path):
    jpeg = save_image(tmp_path / "a.jpg")
    png = save_image(tmp_path / "b.png")

    assert comic.encode_page(jpeg, comic.PageSettings()) == (tmp_path / "a.jpg").read_bytes()
    assert comic.encode_page(png, comic.PageSettings()) == (tmp_path / "b.png").read_bytes()


def test_lossless_saves_other_formats_and_transparency_as_flat_png(tmp_path):
    webp = save_image(tmp_path / "a.webp", lossless = True)
    clear = save_image(tmp_path / "b.png", mode = "RGBA", color = (0, 0, 0, 0))

    webp_page = open_bytes(comic.encode_page(webp, comic.PageSettings()))
    clear_page = open_bytes(comic.encode_page(clear, comic.PageSettings()))

    assert (webp_page.format, webp_page.getpixel((0, 0))) == ("PNG", (255, 0, 0))
    assert (clear_page.format, clear_page.mode, clear_page.getpixel((0, 0))) == ("PNG", "RGB", (255, 255, 255))


def test_reencoding_a_palette_image_keeps_its_color(tmp_path):
    png = save_image(tmp_path / "a.png", mode = "P", color = 0)

    page = open_bytes(comic.encode_page(png, comic.PageSettings(quality = 80)))

    assert (page.format, page.mode) == ("JPEG", "RGB")


def test_an_animated_page_gives_its_first_frame(tmp_path):
    animated = tmp_path / "a.gif"
    frames = [Image.new("RGB", (40, 60), color) for color in ["red", "blue"]]
    frames[0].save(animated, save_all = True, append_images = frames[1:])

    page = open_bytes(comic.encode_page(str(animated), comic.PageSettings()))

    assert page.convert("RGB").getpixel((0, 0)) == (255, 0, 0)


def test_reencoding_shrinks_to_fit_and_keeps_the_shape(tmp_path):
    png = save_image(tmp_path / "a.png", size = (1000, 2000))

    page = open_bytes(comic.encode_page(png, comic.PageSettings(max_width = 800, max_height = 1000)))

    assert (page.format, page.size) == ("JPEG", (500, 1000))


def test_reencoding_never_enlarges(tmp_path):
    png = save_image(tmp_path / "a.png", size = (300, 400))

    page = open_bytes(comic.encode_page(png, comic.PageSettings(max_height = 4000)))

    assert page.size == (300, 400)


def test_grayscale_pages_are_single_channel_jpeg(tmp_path):
    jpeg = save_image(tmp_path / "a.jpg")

    page = open_bytes(comic.encode_page(jpeg, comic.PageSettings(grayscale = True)))

    assert (page.format, page.mode) == ("JPEG", "L")


def test_an_untouched_jpeg_keeps_its_bytes_when_reencoding_would_grow_it(tmp_path):
    noisy = tmp_path / "a.jpg"
    Image.effect_noise((400, 600), 80).convert("RGB").save(noisy, quality = 10)

    assert comic.encode_page(str(noisy), comic.PageSettings(quality = 95)) == noisy.read_bytes()


def test_a_reencoded_jpeg_that_shrinks_is_used(tmp_path):
    noisy = tmp_path / "a.jpg"
    Image.effect_noise((400, 600), 80).convert("RGB").save(noisy, quality = 95)

    page_bytes = comic.encode_page(str(noisy), comic.PageSettings(quality = 30))

    assert len(page_bytes) < noisy.stat().st_size


###########################################################
# Conversion
#
# Extraction is stood in for by Python's zipfile, so no archiver is needed;
# the pages go through Pillow and img2pdf for real.
###########################################################

@pytest.fixture
def unzip_extract(monkeypatch):
    calls = []

    def extract_archive(archive_file, extract_dir, **kwargs):
        calls.append(archive_file)
        try:
            with zipfile.ZipFile(archive_file) as zf:
                zf.extractall(extract_dir)
        except zipfile.BadZipFile:
            return False
        return True

    monkeypatch.setattr(comic.archive, "extract_archive", extract_archive)
    return calls


def make_comic(path, pages):
    path.parent.mkdir(parents = True, exist_ok = True)
    with zipfile.ZipFile(path, "w") as zf:
        for name, size in pages:
            buffer = io.BytesIO()
            Image.new("RGB", size, "blue").save(buffer, "JPEG")
            zf.writestr(name, buffer.getvalue())
    return str(path)


def pdf_page_sizes(path):
    with pikepdf.open(path) as pdf:
        return [(image.Width, image.Height) for page in pdf.pages for image in page.get_images().values()]


def test_a_comic_becomes_a_pdf_beside_it_in_page_order(tmp_path, unzip_extract):
    source = make_comic(tmp_path / "issue.cbz", [("p10.jpg", (300, 400)), ("p2.jpg", (200, 300)), ("p1.jpg", (100, 200))])

    assert comic.convert_comic_to_pdf(source)

    assert pdf_page_sizes(tmp_path / "issue.pdf") == [(100, 200), (200, 300), (300, 400)]


def test_a_comic_is_written_with_the_settings_given(tmp_path, unzip_extract):
    source = make_comic(tmp_path / "issue.cbr", [("p1.jpg", (1000, 2000))])
    output = tmp_path / "out" / "small.pdf"

    assert comic.convert_comic_to_pdf(source, str(output), comic.PageSettings(max_height = 1000))

    assert pdf_page_sizes(output) == [(500, 1000)]


def test_an_existing_output_is_skipped_unless_overwriting(tmp_path, unzip_extract):
    source = make_comic(tmp_path / "issue.cbz", [("p1.jpg", (100, 200))])
    (tmp_path / "issue.pdf").write_bytes(b"old")

    assert comic.convert_comic_to_pdf(source)
    assert (tmp_path / "issue.pdf").read_bytes() == b"old"
    assert unzip_extract == []

    assert comic.convert_comic_to_pdf(source, overwrite = True)
    assert pdf_page_sizes(tmp_path / "issue.pdf") == [(100, 200)]


def test_a_pretend_run_writes_nothing(tmp_path, unzip_extract):
    source = make_comic(tmp_path / "issue.cbz", [("p1.jpg", (100, 200))])

    assert comic.convert_comic_to_pdf(source, flags = runoptions.CallFlags(pretend_run = True))

    assert unzip_extract == []
    assert not (tmp_path / "issue.pdf").exists()


@pytest.mark.parametrize("content,message", [
    (b"not an archive", "Unable to extract"),
    (None, "No page images found in"),
])
def test_a_comic_that_yields_no_pages_fails(tmp_path, unzip_extract, caplog, content, message):
    source = tmp_path / "issue.cbz"
    if content is None:
        with zipfile.ZipFile(source, "w") as zf:
            zf.writestr("readme.txt", "hi")
    else:
        source.write_bytes(content)

    assert not comic.convert_comic_to_pdf(str(source))

    assert message in caplog.text
    assert not (tmp_path / "issue.pdf").exists()


def test_a_page_that_cannot_be_read_fails_the_comic(tmp_path, unzip_extract, caplog):
    source = tmp_path / "issue.cbz"
    with zipfile.ZipFile(source, "w") as zf:
        zf.writestr("p1.jpg", b"not an image")

    assert not comic.convert_comic_to_pdf(str(source))

    assert f"Unable to make {tmp_path / 'issue.pdf'}" in caplog.text


def test_a_missing_input_file_fails(tmp_path, caplog):
    assert not comic.convert_comic_to_pdf(str(tmp_path / "missing.cbz"))

    assert "Input file does not exist" in caplog.text


def test_a_directory_mirrors_its_tree_into_the_output(tmp_path, unzip_extract):
    library = tmp_path / "Comics"
    make_comic(library / "One.cbz", [("p1.jpg", (100, 200))])
    make_comic(library / "Arc" / "Two.cbr", [("p1.jpg", (100, 200))])

    assert comic.convert_comic_path(str(library), str(tmp_path / "Pdfs"), recursive = True)

    assert (tmp_path / "Pdfs" / "One.pdf").exists()
    assert (tmp_path / "Pdfs" / "Arc" / "Two.pdf").exists()


def test_a_directory_reports_failure_when_any_comic_fails(tmp_path, unzip_extract, caplog):
    make_comic(tmp_path / "Good.cbz", [("p1.jpg", (100, 200))])
    (tmp_path / "Bad.cbz").write_bytes(b"broken")

    assert not comic.convert_comic_path(str(tmp_path))

    assert (tmp_path / "Good.pdf").exists()
    assert "Converted 1 of 2 comic archives" in caplog.text
    assert f"Failed: {tmp_path / 'Bad.cbz'}" in caplog.text


def test_a_directory_without_comics_succeeds_with_a_warning(tmp_path, caplog):
    assert comic.convert_comic_path(str(tmp_path))

    assert "No comic archives found" in caplog.text


def test_an_input_that_is_neither_file_nor_directory_fails(tmp_path, caplog):
    assert not comic.convert_comic_path(str(tmp_path / "missing"))

    assert "Input is not a file or directory" in caplog.text


def test_a_single_comic_path_is_converted_to_the_output_given(tmp_path, unzip_extract):
    source = make_comic(tmp_path / "issue.cbz", [("p1.jpg", (100, 200))])

    assert comic.convert_comic_path(source, str(tmp_path / "out.pdf"))

    assert pdf_page_sizes(tmp_path / "out.pdf") == [(100, 200)]


def test_a_failure_quits_when_asked_to(tmp_path, monkeypatch, caplog):
    quits = []
    monkeypatch.setattr(comic.runtime, "quit_program", lambda: quits.append(True))

    assert not comic.convert_comic_path(str(tmp_path / "missing"), flags = runoptions.CallFlags(exit_on_failure = True))

    assert quits == [True]
    assert "Input is not a file or directory" in caplog.text


def test_no_scratch_folder_fails_the_comic(tmp_path, unzip_extract, monkeypatch, caplog):
    source = make_comic(tmp_path / "issue.cbz", [("p1.jpg", (100, 200))])
    monkeypatch.setattr(comic.fileops, "temporary_directory", lambda **kwargs: contextlib.nullcontext(None))

    assert not comic.convert_comic_to_pdf(source)

    assert unzip_extract == []
    assert "Unable to create a temporary directory" in caplog.text


def test_pretending_to_write_pages_says_so_and_writes_nothing(tmp_path, caplog):
    output = tmp_path / "issue.pdf"

    assert comic.write_pages_to_pdf(["p1.jpg", "p2.jpg"], str(output), comic.PageSettings(), flags = runoptions.CallFlags(verbose = True, pretend_run = True))

    assert f"Writing 2 pages into {output}" in caplog.text
    assert not output.exists()
