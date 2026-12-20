# Imports
import dataclasses
import importlib
import io
import os
import re

# Local imports
from joybox import config
from joybox import archive
from joybox import fileops
from joybox import logger
from joybox import paths
from joybox import runtime
from joybox import serialization
from joybox import validation

# Page image extensions read from inside a comic archive
PAGE_EXTENSIONS = (".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".tif", ".tiff")

# JPEG quality for pages that are resized or made grayscale without a quality given
DEFAULT_REENCODE_QUALITY = 85

# Highest JPEG quality Pillow advises; above it files grow with no visible gain
MAX_QUALITY = 95

# How the pages of a comic are written into its PDF; nothing set keeps every page as it is
@dataclasses.dataclass(frozen = True)
class PageSettings:
    quality: int | None = None
    max_width: int | None = None
    max_height: int | None = None
    grayscale: bool = False

    # Whether any page is decoded and saved again as JPEG
    @property
    def reencodes(self):
        return bool(self.quality or self.max_width or self.max_height or self.grayscale)

    # JPEG quality for re-encoded pages
    @property
    def jpeg_quality(self):
        return self.quality or DEFAULT_REENCODE_QUALITY

# The settings each preset stands for
PRESET_SETTINGS = {
    config.ComicCompressionPreset.LOSSLESS: PageSettings(),
    config.ComicCompressionPreset.HIGH: PageSettings(quality = 90),
    config.ComicCompressionPreset.MEDIUM: PageSettings(quality = 80, max_height = 2400),
    config.ComicCompressionPreset.SMALL: PageSettings(quality = 65, max_height = 1600),
}

# Get PIL.Image, imported on first use
def _get_pil_image():
    return importlib.import_module("PIL.Image")

# Get img2pdf, imported on first use
def _get_img2pdf():
    return importlib.import_module("img2pdf")

# Log the message, quitting when asked to; always False
def _fail(message, exit_on_failure):
    logger.log_error(message)
    if exit_on_failure:
        runtime.quit_program()
    return False

# The preset's settings with each value given on the command line in its place;
# None, with an error, when a value is out of range
def get_page_settings(
    preset = config.ComicCompressionPreset.LOSSLESS,
    quality = None,
    max_width = None,
    max_height = None,
    grayscale = False):
    if quality is not None and not 1 <= quality <= MAX_QUALITY:
        logger.log_error(f"Quality must be from 1 to {MAX_QUALITY}")
        return None
    for name, value in [("Max width", max_width), ("Max height", max_height)]:
        if value is not None and value < 1:
            logger.log_error(f"{name} must be at least 1")
            return None
    base = PRESET_SETTINGS[preset or config.ComicCompressionPreset.LOSSLESS]
    return dataclasses.replace(
        base,
        quality = quality if quality is not None else base.quality,
        max_width = max_width if max_width is not None else base.max_width,
        max_height = max_height if max_height is not None else base.max_height,
        grayscale = grayscale or base.grayscale)

# Sort key that puts page2 before page10
def natural_sort_key(text):
    return [int(part) if part.isdigit() else part.lower() for part in re.split(r"(\d+)", text)]

# Whether a file or folder name is archive clutter, such as dot files and __MACOSX
def _is_clutter_name(name):
    return name.startswith(".") or name == "__MACOSX"

# Page images under an extracted comic, in reading order by their natural-sorted paths
def find_page_files(page_dir):
    page_files = []
    for root, dirs, files in os.walk(page_dir):
        dirs[:] = [name for name in dirs if not _is_clutter_name(name)]
        for name in files:
            if not _is_clutter_name(name) and paths.get_filename_extension(name).lower() in PAGE_EXTENSIONS:
                page_files.append(paths.join_paths(root, name))
    return sorted(page_files, key = lambda page: natural_sort_key(paths.get_relative_path(page, page_dir)))

# Whether the image has transparency, which img2pdf refuses
def _has_alpha(img):
    return img.mode in ("RGBA", "LA", "PA") or "transparency" in img.info

# The image as RGB or grayscale without transparency, laid on white
def _flatten_image(img):
    pil_image = _get_pil_image()
    if _has_alpha(img):
        rgba_image = img.convert("RGBA")
        flat_image = pil_image.new("RGB", rgba_image.size, "white")
        flat_image.paste(rgba_image, mask = rgba_image.getchannel("A"))
        return flat_image
    if img.mode not in ("RGB", "L"):
        return img.convert("RGB")
    return img

# Encoded bytes of an image in the given Pillow format
def _save_image_bytes(img, image_format, **options):
    buffer = io.BytesIO()
    img.save(buffer, image_format, **options)
    return buffer.getvalue()

# A page kept losslessly: JPEG and opaque PNG bytes as they are, anything else as PNG
def _encode_page_lossless(page_file, img):
    if img.format == "JPEG" or (img.format == "PNG" and not _has_alpha(img)):
        return serialization.read_binary_file(page_file)
    return _save_image_bytes(_flatten_image(img), "PNG")

# A page shrunk to fit the maximum size, made grayscale when asked, and saved as JPEG;
# an untouched JPEG keeps its own bytes when re-encoding would not make it smaller
def _encode_page_reencoded(page_file, img, settings):
    pil_image = _get_pil_image()
    page_image = _flatten_image(img)
    if settings.grayscale:
        page_image = page_image.convert("L")
    if settings.max_width or settings.max_height:
        bounds = (settings.max_width or page_image.width, settings.max_height or page_image.height)
        page_image.thumbnail(bounds, pil_image.Resampling.LANCZOS)
    page_bytes = _save_image_bytes(page_image, "JPEG", quality = settings.jpeg_quality, optimize = True)
    is_unchanged = not settings.grayscale and page_image.size == img.size
    if img.format == "JPEG" and is_unchanged and len(page_bytes) >= paths.get_file_size(page_file):
        return serialization.read_binary_file(page_file)
    return page_bytes

# Bytes of one page as it goes into the PDF
def encode_page(page_file, settings):
    pil_image = _get_pil_image()
    with pil_image.open(page_file) as img:
        if getattr(img, "is_animated", False):
            img.seek(0)
        if settings.reencodes:
            return _encode_page_reencoded(page_file, img, settings)
        return _encode_page_lossless(page_file, img)

# Errors a page or the PDF can fail with
def _get_conversion_errors():
    img2pdf = _get_img2pdf()
    pil_image = _get_pil_image()
    return (OSError, ValueError, pil_image.DecompressionBombError,
        img2pdf.AlphaChannelError, img2pdf.ImageOpenError, img2pdf.ExifOrientationError,
        img2pdf.JpegColorspaceError, img2pdf.UnsupportedColorspaceError, img2pdf.PdfTooLargeError,
        img2pdf.NegativeDimensionError)

# Write the pages, in order, into one PDF with a page per image; False on failure
def write_pages_to_pdf(page_files, output_file, settings, verbose = False, pretend_run = False, exit_on_failure = False):
    if verbose:
        logger.log_info(f"Writing {len(page_files)} pages into {output_file}")
    if pretend_run:
        return True
    try:
        pdf_bytes = _get_img2pdf().convert([encode_page(page_file, settings) for page_file in page_files])
    except _get_conversion_errors() as e:
        return _fail(f"Unable to make {output_file}: {e}", exit_on_failure)
    return serialization.write_binary_file(
        src = output_file,
        contents = pdf_bytes,
        verbose = verbose,
        exit_on_failure = exit_on_failure)

# Unpack the comic into a scratch folder and write its pages into the PDF
def _convert_extracted_comic(input_file, output_file, settings, verbose, exit_on_failure):
    with fileops.temporary_directory(verbose = verbose) as page_dir:
        if not page_dir:
            return _fail("Unable to create a temporary directory", exit_on_failure)
        if not archive.extract_archive(
            archive_file = input_file,
            extract_dir = page_dir,
            verbose = verbose,
            exit_on_failure = exit_on_failure):
            return _fail(f"Unable to extract {input_file}", exit_on_failure)
        page_files = find_page_files(page_dir)
        if not page_files:
            return _fail(f"No page images found in {input_file}", exit_on_failure)
        fileops.make_directory(
            src = paths.get_filename_directory(output_file),
            verbose = verbose,
            exit_on_failure = exit_on_failure)
        return write_pages_to_pdf(
            page_files = page_files,
            output_file = output_file,
            settings = settings,
            verbose = verbose,
            exit_on_failure = exit_on_failure)

# Convert a CBZ, CBR or CB7 into a PDF, by default the input path with a .pdf extension;
# an existing output is skipped, as a success, unless overwrite is set
def convert_comic_to_pdf(
    input_file,
    output_file = None,
    settings = None,
    overwrite = False,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):
    validation.assert_is_valid_path(input_file, "input_file")
    if not paths.is_path_file(input_file):
        return _fail(f"Input file does not exist: {input_file}", exit_on_failure)
    if not output_file:
        output_file = paths.get_filename_split(input_file)[0] + ".pdf"
    if paths.does_path_exist(output_file) and not overwrite:
        logger.log_info(f"Skipping {input_file}, {output_file} already exists")
        return True
    logger.log_info(f"Converting {input_file} to {output_file}")
    if pretend_run:
        return True
    return _convert_extracted_comic(input_file, output_file, settings or PageSettings(), verbose, exit_on_failure)

# Whether the file name has a comic archive extension
def is_comic_filename(filename):
    return paths.get_filename_extension(filename).lower() in config.ComicArchiveFileType.cvalues()

# Comic archives in the directory, and in its sub-directories when recursive, natural-sorted
def find_comic_files(input_dir, recursive = False):
    comic_files = []
    for root, dirs, files in os.walk(input_dir):
        if not recursive:
            dirs[:] = []
        comic_files += [paths.join_paths(root, name) for name in files if is_comic_filename(name)]
    return sorted(comic_files, key = natural_sort_key)

# Convert every comic in a directory, mirroring sub-directories under the output directory,
# which is the input directory when omitted; False when any comic failed
def convert_comic_directory(
    input_dir,
    output_dir = None,
    settings = None,
    recursive = False,
    overwrite = False,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):
    comic_files = find_comic_files(input_dir, recursive)
    if not comic_files:
        logger.log_warning(f"No comic archives found in: {input_dir}")
        return True
    logger.log_info(f"Found {len(comic_files)} comic archives to convert")
    failed_files = []
    for comic_file in comic_files:
        relative_file = paths.get_relative_path(comic_file, input_dir)
        output_file = paths.join_paths(output_dir or input_dir, paths.get_filename_split(relative_file)[0] + ".pdf")
        if not convert_comic_to_pdf(comic_file, output_file, settings, overwrite, verbose, pretend_run, exit_on_failure):
            failed_files.append(comic_file)
    logger.log_info(f"Converted {len(comic_files) - len(failed_files)} of {len(comic_files)} comic archives")
    for failed_file in failed_files:
        logger.log_error(f"Failed: {failed_file}")
    return not failed_files

# Convert a directory of comics or a single one, by what the input path is
def convert_comic_path(
    input_path,
    output_path = None,
    settings = None,
    recursive = False,
    overwrite = False,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):
    if paths.is_path_directory(input_path):
        return convert_comic_directory(input_path, output_path, settings, recursive, overwrite, verbose, pretend_run, exit_on_failure)
    if paths.is_path_file(input_path):
        return convert_comic_to_pdf(input_path, output_path, settings, overwrite, verbose, pretend_run, exit_on_failure)
    return _fail(f"Input is not a file or directory: {input_path}", exit_on_failure)
