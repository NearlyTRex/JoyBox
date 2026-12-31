# Imports
from joybox import arguments
from joybox import logger
from joybox import runoptions
from joybox import system
from joybox import setup
from joybox.collection import heroicgames

# Build the argument parser
def build_parser():
    parser = arguments.ArgumentParser(command = "setup_heroic_library")
    parser.add_common_arguments()
    return parser

# After a preview, put JoyBox's computer games in Heroic's library with their covers and categories;
# quits with an error when that fails or is declined
def main():

    # Parse arguments, check requirements and set up logging
    parser = build_parser()
    args = setup.start_command(parser)

    # Setup library
    if not heroicgames.setup_heroic_library(no_preview = args.no_preview, flags = runoptions.CallFlags.of(args)):
        logger.log_error("Heroic's library was not set up", quit_program = True)

# Run through the shared error handling
def run():
    system.run_main(main)

# Start
if __name__ == "__main__":
    run()
