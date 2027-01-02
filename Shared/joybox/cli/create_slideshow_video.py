# Imports
from joybox import runoptions
from joybox import system
from joybox import slideshow
from joybox import arguments
from joybox import setup

# Build the argument parser
def build_parser():
    defaults = slideshow.SlideshowOptions()
    parser = arguments.ArgumentParser(command = "create_slideshow_video")
    parser.add_group("Files")
    parser.add_input_path_argument(required = True, description = "PDF or image file, or folder of them, to show; must exist")
    parser.add_output_path_argument(description = "`.mp4` file to write; the input path with that extension when omitted")
    parser.add_boolean_argument(args = ("--overwrite",), description = "Replace an existing output file")
    parser.add_group("Timing")
    parser.add_integer_argument(
        args = ("-t", "--picture_seconds"),
        default = defaults.picture_seconds,
        description = "Least seconds each picture is shown")
    parser.add_integer_argument(
        args = ("-s", "--scroll_speed"),
        default = defaults.scroll_speed,
        description = "Pixels of the 720p video a second that pictures move by")
    parser.add_integer_argument(
        args = ("-m", "--max_seconds"),
        default = defaults.max_seconds,
        description = "Most seconds for the whole video; pictures there is no time for are left out")
    parser.add_common_arguments()
    return parser

# Make a video in which the pages of PDFs scroll down and images drift
def main():

    # Parse arguments, check requirements and set up logging
    parser = build_parser()
    args = setup.start_command(parser)

    # Make the video
    return slideshow.create_slideshow(
        input_path = parser.get_input_path(),
        output_file = args.output_path,
        options = slideshow.SlideshowOptions(
            picture_seconds = args.picture_seconds,
            scroll_speed = args.scroll_speed,
            max_seconds = args.max_seconds),
        overwrite = args.overwrite,
        flags = runoptions.CallFlags.of(args))

# Run through the shared error handling
def run():
    system.run_main(main)

# Start
if __name__ == "__main__":
    run()
