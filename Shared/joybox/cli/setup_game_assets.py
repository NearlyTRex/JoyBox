# Imports
from joybox import arguments
from joybox import logger
from joybox import runoptions
from joybox import system
from joybox import setup
from joybox import assetsetup

# Build the argument parser
def build_parser():
    parser = arguments.ArgumentParser(command = "setup_game_assets")
    parser.add_common_arguments()
    return parser

# Symlink the Pegasus asset folders of every category to the locker's artwork folders, creating missing
# targets, and create the theme's missing platform logos; quits with an error when any fails
def main():

    # Parse arguments, check requirements and set up logging
    parser = build_parser()
    args = setup.start_command(parser)

    # Setup assets
    if not assetsetup.setup_assets(flags = runoptions.CallFlags.of(args)):
        logger.log_error("Setup of game assets failed", quit_program = True)

# Run through the shared error handling
def run():
    system.run_main(main)

# Start
if __name__ == "__main__":
    run()
