# Imports
import io
import sys

# Local imports
from joybox import arguments
from joybox import config
from joybox import logger
from joybox import runoptions
from joybox import system
from joybox import setup
from joybox.collection import heroicgames

# Build the argument parser
def build_parser():
    parser = arguments.ArgumentParser(command = "launch_heroic_game")
    parser.add_enum_argument(
        args = ("-l", "--locker_type"),
        arg_type = config.LockerType,
        default = config.LockerType.HETZNER,
        description = "Locker to install the game from, and where saves are backed up after the game exits (a local copy is always kept)")
    parser.add_common_arguments()
    return parser

# Launch the game whose id is on the first line of standard input, until it ends or the input is closed
def main():

    # Parse arguments, check requirements and set up logging
    parser = build_parser()
    args = setup.start_command(parser)

    # Launch the game, reading unbuffered: Python cannot exit while a buffered read waits for more
    success = heroicgames.launch_heroic_requested_game(
        io.FileIO(sys.stdin.fileno(), closefd = False),
        locker_type = args.locker_type,
        flags = runoptions.CallFlags.of(args))
    if not success:
        logger.log_error("The game was not launched", quit_program = True)

# Run through the shared error handling
def run():
    system.run_main(main)

# Start
if __name__ == "__main__":
    run()
