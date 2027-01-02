# Imports
import base64
import importlib

# Local imports
from joybox import config
from joybox import fileops
from joybox import filebulk
from joybox import runoptions
from joybox import serialization
from joybox import logger
from joybox import paths
from joybox import runtime

# Get PIL.Image, imported on first use
def _get_pil_image():
    return importlib.import_module("PIL.Image")

# Get PIL.ImageOps, imported on first use
def _get_pil_image_ops():
    return importlib.import_module("PIL.ImageOps")

# Image file type read by Pillow for an existing file, or guessed from a jpg/png extension otherwise; None when unknown
def get_image_format(image_file):
    if paths.is_path_file(image_file):
        pil_image = _get_pil_image()
        try:
            with pil_image.open(image_file) as img:
                return config.ImageFileType.from_string(img.format)
        except OSError:
            return None
    else:
        image_ext = paths.get_filename_extension(image_file).lower()
        if image_ext in [".jpg", ".jpeg"]:
            return config.ImageFileType.JPEG
        if image_ext in [".png"]:
            return config.ImageFileType.PNG
        return None

# Detect if image is a certain format
def is_image_format(image_file, image_format):
    return get_image_format(image_file) == image_format

# Detect if image is jpeg
def is_image_jpeg(image_file):
    return is_image_format(
        image_file = image_file,
        image_format = config.ImageFileType.JPEG)

# Detect if image is png
def is_image_png(image_file):
    return is_image_format(
        image_file = image_file,
        image_format = config.ImageFileType.PNG)

# The JPEG or PNG format a destination's extension names; None for any other extension
def get_image_format_from_extension(image_dest):
    image_ext = paths.get_filename_extension(image_dest).lower()
    if image_ext in [".jpg", ".jpeg"]:
        return config.ImageFileType.JPEG
    if image_ext in [".png"]:
        return config.ImageFileType.PNG
    return None

# Save the first frame of an image as RGB in the given format, or the one its destination extension names; True on a pretend run, False on failure
def convert_image(
    image_src,
    image_dest,
    image_format = None,
    flags = runoptions.CallFlags()):
    pil_image = _get_pil_image()
    try:
        if flags.verbose:
            logger.log_info("Converting image %s to %s" % (image_src, image_dest))
        if flags.pretend_run:
            return True
        src_image = pil_image.open(image_src)
        if getattr(src_image, "is_animated", False):
            src_image.seek(0)
        rgb_image = src_image.convert("RGB")
        if not image_format:
            image_format = get_image_format_from_extension(image_dest)
        if not image_format:
            if flags.exit_on_failure:
                logger.log_error("Unable to tell which image format to convert %s to" % image_dest)
            return False
        rgb_image.save(image_dest, image_format.val())
        return paths.does_path_exist(image_dest)
    except (OSError, ValueError) as e:
        if flags.exit_on_failure:
            logger.log_error("Unable to convert %s to %s" % (image_src, image_dest))
            logger.log_error(e)
            runtime.quit_program()
        return False

# Copy an image that is already JPEG, otherwise convert it to JPEG
def convert_image_to_jpeg(
    image_src,
    image_dest,
    flags = runoptions.CallFlags()):
    if is_image_jpeg(image_src):
        return filebulk.smart_transfer(
            src = image_src,
            dest = image_dest,
            transfer_options = fileops.TransferOptions(skip_existing = True),
            flags = flags)
    return convert_image(
        image_src = image_src,
        image_dest = image_dest,
        image_format = config.ImageFileType.JPEG,
        flags = flags)

# Copy an image that is already PNG, otherwise convert it to PNG
def convert_image_to_png(
    image_src,
    image_dest,
    flags = runoptions.CallFlags()):
    if is_image_png(image_src):
        return filebulk.smart_transfer(
            src = image_src,
            dest = image_dest,
            transfer_options = fileops.TransferOptions(skip_existing = True),
            flags = flags)
    return convert_image(
        image_src = image_src,
        image_dest = image_dest,
        image_format = config.ImageFileType.PNG,
        flags = flags)

# Whether the image has transparency
def has_alpha(img):
    return img.mode in ("RGBA", "LA", "PA") or "transparency" in img.info

# The image as RGB or grayscale without transparency, laid on white
def flatten_image(img):
    pil_image = _get_pil_image()
    if has_alpha(img):
        rgba_image = img.convert("RGBA")
        flat_image = pil_image.new("RGB", rgba_image.size, "white")
        flat_image.paste(rgba_image, mask = rgba_image.getchannel("A"))
        return flat_image
    if img.mode not in ("RGB", "L"):
        return img.convert("RGB")
    return img

# Width and height of an image as it is shown, turned the way its EXIF data says; None when it cannot be read
def get_image_size(image_file):
    try:
        with _get_pil_image().open(image_file) as img:
            return _get_pil_image_ops().exif_transpose(img).size
    except (OSError, ValueError):
        return None

# Write the first frame of an image in RGB at the given width and height, turned the way its EXIF
# data says and laid on white where transparent; True on a pretend run, False on failure
def scale_image(image_src, image_dest, size, flags = runoptions.CallFlags()):
    if flags.pretend_run:
        return True
    pil_image = _get_pil_image()
    try:
        with pil_image.open(image_src) as img:
            flat_image = flatten_image(_get_pil_image_ops().exif_transpose(img)).convert("RGB")
            flat_image.resize(size, pil_image.Resampling.LANCZOS).save(image_dest)
    except (OSError, ValueError) as e:
        logger.log_error("Unable to scale %s: %s" % (image_src, e))
        return False
    return True

# Convert image data to format and return base64 string
def convert_image_data_to_format(
    image_data,
    target_format,
    flags = runoptions.CallFlags()):

    # Create temporary files for conversion
    temp_input_ok, temp_input = fileops.create_temporary_file(suffix=".tmp")
    temp_output_ok, temp_output = fileops.create_temporary_file(suffix=target_format.cval())
    if not temp_input_ok or not temp_output_ok:
        logger.log_error("Failed to create temporary file")
        for created_ok, created_file in [(temp_input_ok, temp_input), (temp_output_ok, temp_output)]:
            if created_ok:
                fileops.remove_file(created_file)
        return None

    # Write original image data to temp file, then convert it to the target format
    if serialization.write_binary_file(temp_input, image_data) and convert_image(
        image_src = temp_input,
        image_dest = temp_output,
        image_format = target_format,
        flags = flags):

        # Read converted image data
        converted_data = serialization.read_binary_file(temp_output)

        # Clean up temp files
        fileops.remove_file(temp_input)
        fileops.remove_file(temp_output)

        # Return base64 encoded data
        return base64.b64encode(converted_data).decode("utf-8") if converted_data is not None else None

    # Clean up temp files on failure
    fileops.remove_file(temp_input)
    fileops.remove_file(temp_output)
    return None
