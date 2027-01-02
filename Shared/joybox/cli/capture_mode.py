# Imports
from joybox import config
from joybox import logger
from joybox import runoptions
from joybox import system
from joybox import arguments
from joybox import setup
from joybox.collection import capturing

# Build the argument parser
def build_parser():
    parser = arguments.ArgumentParser(command = "capture_mode")
    parser.add_enum_argument(
        args = ("-a", "--action"),
        arg_type = config.CaptureModeAction,
        default = config.CaptureModeAction.STATUS,
        description = "Turn capture mode `On` or `Off`, or show its `Status`")
    parser.add_enum_argument(
        args = ("-s", "--source"),
        arg_type = config.CaptureSource,
        default = config.CaptureSource.SCREEN,
        description = "Record the `Screen` area set in JoyBox.ini, or only the game's own `Window`, for `On`")
    parser.add_integer_argument(
        args = ("-m", "--minutes"),
        default = capturing.DEFAULT_MINUTES,
        description = "Most minutes to record of each game, for `On`")
    parser.add_common_arguments()
    return parser

# Turn the recording of games on or off, then show whether it is on
def main():

    # Parse arguments, check requirements and set up logging
    parser = build_parser()
    args = setup.start_command(parser)

    # Turn it on or off
    if args.action != config.CaptureModeAction.STATUS:
        minutes = args.minutes if args.action == config.CaptureModeAction.ON else 0
        if args.action == config.CaptureModeAction.ON and minutes < 1:
            logger.log_error("Minutes have to be at least 1")
            return False
        if not capturing.set_capture_mode(minutes, args.source, flags = runoptions.CallFlags.of(args)):
            return False

    # Show whether it is on
    minutes, source = capturing.get_capture_mode()
    if minutes:
        logger.log_info("Capture mode is on, for up to %d minutes of each game's %s" % (minutes, source.val().lower()))
    else:
        logger.log_info("Capture mode is off")
    logger.log_info("Recordings are kept in %s" % capturing.get_recordings_root_dir())
    return True

# Run through the shared error handling
def run():
    system.run_main(main)

# Start
if __name__ == "__main__":
    run()
