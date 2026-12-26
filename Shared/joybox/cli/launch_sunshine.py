# Imports
from joybox import runoptions
from joybox import system
from joybox.tools import sunshine
from joybox import arguments
from joybox import setup

# Build the argument parser
def build_parser():
    parser = arguments.ArgumentParser(command = "launch_sunshine")
    parser.add_common_arguments()
    return parser

# Run the Sunshine streaming host from its tools folder and wait for it to exit
def main():

    # Parse arguments, check requirements and set up logging
    parser = build_parser()
    args = setup.start_command(parser)

    # Launch Sunshine
    sunshine.Sunshine().launch(flags = runoptions.CallFlags.of(args))

# Run through the shared error handling
def run():
    system.run_main(main)

# Start
if __name__ == "__main__":
    run()
