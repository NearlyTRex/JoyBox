# Imports
from joybox import config
from joybox import runoptions
from joybox import runtime
from joybox import system
from joybox import lockercrypt
from joybox import lockerfiles
from joybox import arguments
from joybox import setup
from joybox import logger
from joybox import prompts

# Build the argument parser
def build_parser():
    parser = arguments.ArgumentParser(command = "locker_crypt_tool")
    parser.add_string_argument(
        args = ("--path",),
        required = True,
        description = "File or folder to swap, relative to the locker root; an encrypted file by its real or its stored name")
    parser.add_enum_argument(
        args = ("-l", "--locker_type"),
        arg_type = config.LockerType,
        default = config.LockerType.HETZNER,
        description = "Locker holding it; one at a time, so not `All`")
    parser.add_boolean_argument(args = ("-e", "--encrypt"), description = "Encrypt the files stored unencrypted")
    parser.add_boolean_argument(args = ("-d", "--decrypt"), description = "Decrypt the encrypted files")
    parser.add_common_arguments()
    return parser

# After a preview, encrypt or decrypt stored locker files in place, recycling the old copies
def main():

    # Parse arguments, check requirements and set up logging
    parser = build_parser()
    args = setup.start_command(parser)
    flags = runoptions.CallFlags.of(args)

    # Get the direction, which a single file does not need
    if args.encrypt and args.decrypt:
        logger.log_error_and_quit("Give only one of -e and -d")
    swap_type = None
    if args.encrypt or args.decrypt:
        swap_type = config.CryptionType.ENCRYPT if args.encrypt else config.CryptionType.DECRYPT

    # Find the files
    backend = lockerfiles.open_locker(args.locker_type)
    plan = lockercrypt.plan_swap(backend, args.path, swap_type, flags) if backend else None
    if not plan:
        logger.log_error("Nothing swapped in locker %s" % args.locker_type)
        runtime.quit_program(1)

    # Show preview
    if not prompts.confirm_preview(args.no_preview, "%s files in locker %s" % (plan.type, args.locker_type), plan.get_preview()):
        return

    # Swap the files
    if not lockercrypt.LockerSwap(backend, plan, flags).run():
        logger.log_error("Not every file was swapped; run it again to retry", quit_program = True)

# Run through the shared error handling
def run():
    system.run_main(main)

# Start
if __name__ == "__main__":
    run()
