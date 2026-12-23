# Imports
from joybox import config
from joybox import system
from joybox import comic
from joybox import arguments
from joybox import setup

# Build the argument parser
def build_parser():
    parser = arguments.ArgumentParser(command = "comic_conversion_tool")
    parser.add_group("Conversion")
    parser.add_input_path_argument(required = True, description = "`.cbz`/`.cbr`/`.cb7` file, or directory of them, to convert; must exist")
    parser.add_output_path_argument(description = "Output `.pdf` file for a file input, or output directory for a directory input; next to the input when omitted")
    parser.add_group("Compression")
    parser.add_enum_argument(
        args = ("-c", "--preset"),
        arg_type = config.ComicCompressionPreset,
        default = config.ComicCompressionPreset.LOSSLESS,
        description = "Starting compression settings, which the options below override")
    parser.add_integer_argument(
        args = ("-q", "--quality"),
        description = "JPEG quality, 1 to 95, pages are re-encoded at")
    parser.add_integer_argument(
        args = ("-W", "--max_width"),
        description = "Shrink pages wider than this many pixels, keeping their shape")
    parser.add_integer_argument(
        args = ("-H", "--max_height"),
        description = "Shrink pages taller than this many pixels, keeping their shape")
    parser.add_boolean_argument(
        args = ("-g", "--grayscale"),
        description = "Convert pages to grayscale")
    parser.add_group("Behavior")
    parser.add_boolean_argument(
        args = ("-r", "--recursive"),
        description = "For a directory input, also convert comics in its sub-directories")
    parser.add_boolean_argument(
        args = ("--overwrite",),
        description = "Replace existing output files instead of skipping those comics")
    parser.add_common_arguments()
    return parser

# Turn CBZ, CBR and CB7 comics into PDFs with a page per image, kept as they are or compressed
def main():

    # Parse arguments, check requirements and set up logging
    parser = build_parser()
    args = setup.start_command(parser)

    # Resolve the preset and its overrides
    settings = comic.get_page_settings(
        preset = args.preset,
        quality = args.quality,
        max_width = args.max_width,
        max_height = args.max_height,
        grayscale = args.grayscale)
    if not settings:
        return False

    # Convert a directory or a single file
    return comic.convert_comic_path(
        input_path = parser.get_input_path(),
        output_path = args.output_path,
        settings = settings,
        overwrite = args.overwrite,
        recursive = args.recursive,
        verbose = args.verbose,
        pretend_run = args.pretend_run,
        exit_on_failure = args.exit_on_failure)

# Run through the shared error handling
def run():
    system.run_main(main)

# Start
if __name__ == "__main__":
    run()
