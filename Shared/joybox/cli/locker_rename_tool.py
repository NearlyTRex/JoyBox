# Imports
from joybox import config
from joybox import system
from joybox import lockerrename
from joybox import arguments
from joybox import setup
from joybox import logger
from joybox import prompts

# Build the argument parser
def build_parser():
    parser = arguments.ArgumentParser(command = "locker_rename_tool")
    parser.add_string_argument(
        args = ("-s", "--src"),
        required = True,
        description = "File or folder to rename, relative to the locker root (e.g. `Documents/Taxes/2024 Draft`)")
    parser.add_string_argument(
        args = ("-d", "--dest"),
        required = True,
        description = "New path for it, relative to the locker root; missing parent folders are created")
    parser.add_enum_argument(
        args = ("-l", "--locker_type"),
        arg_type = config.LockerType,
        default = config.LockerType.ALL,
        description = "Locker to rename in; `All` covers every configured locker")
    parser.add_common_arguments()
    return parser

# After a preview, rename a locker path in the selected lockers and their hash sidecars
def main():

    # Parse arguments, check requirements and set up logging
    parser = build_parser()
    args = setup.start_command(parser)

    # Show preview
    details = ["%s -> %s" % (args.src, args.dest), "Lockers: %s" % args.locker_type]
    if not prompts.confirm_preview(args.no_preview, "Rename locker path", details):
        return

    # Rename the path
    success = lockerrename.rename_locker_path(
        src = args.src,
        dest = args.dest,
        locker_type = args.locker_type,
        verbose = args.verbose,
        pretend_run = args.pretend_run,
        exit_on_failure = args.exit_on_failure)
    if not success:
        logger.log_error("Rename of '%s' failed" % args.src, quit_program = True)

# Run through the shared error handling
def run():
    system.run_main(main)

# Start
if __name__ == "__main__":
    run()
