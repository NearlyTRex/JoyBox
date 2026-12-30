# Imports
from joybox import config
from joybox import runoptions
from joybox import system
from joybox import lockerfiles
from joybox import arguments
from joybox import setup
from joybox import logger

# Build the argument parser
def build_parser():
    parser = arguments.ArgumentParser(command = "locker_list_tool")
    parser.add_enum_argument(
        args = ("-l", "--locker_type"),
        arg_type = config.LockerType,
        default = config.LockerType.HETZNER,
        description = "Locker to list; one at a time, so not `All`")
    parser.add_string_argument(
        args = ("--path",),
        default = "",
        description = "File or folder to list, relative to the locker root, e.g. `Documents`; the whole locker when empty")
    parser.add_boolean_argument(args = ("-e", "--encrypted"), description = "List only encrypted files")
    parser.add_boolean_argument(args = ("-u", "--unencrypted"), description = "List only files stored unencrypted")
    parser.add_string_argument(
        args = ("-r", "--report"),
        default = "",
        description = "File to write the complete list to; only the first and last files of a long one are logged")
    parser.add_common_arguments()
    return parser

# List a locker's files, telling the encrypted from the plain ones, with totals by folder
def main():

    # Parse arguments, check requirements and set up logging
    parser = build_parser()
    args = setup.start_command(parser)

    # List the files
    success = lockerfiles.report_locker_files(
        locker_type = args.locker_type,
        rel_path = args.path,
        only_encrypted = args.encrypted,
        only_plain = args.unencrypted,
        report_file = args.report,
        flags = runoptions.CallFlags.of(args))
    if not success:
        logger.log_error("Unable to list locker %s" % args.locker_type, quit_program = True)

# Run through the shared error handling
def run():
    system.run_main(main)

# Start
if __name__ == "__main__":
    run()
