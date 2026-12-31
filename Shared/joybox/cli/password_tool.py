# Imports
from joybox import config
from joybox import system
from joybox import passwords
from joybox import secretcache
from joybox import arguments
from joybox import setup
from joybox import clipboard
from joybox import logger

# Build the argument parser
def build_parser():
    parser = arguments.ArgumentParser(command = "password_tool")
    parser.add_enum_argument(
        args = ("-t", "--profile"),
        arg_type = config.PasswordProfileType,
        default = config.PasswordProfileType.STRONG,
        description = "Rules the password follows")
    parser.add_integer_argument(args = ("-l", "--length"), description = "Number of characters; the profile's usual length when not given")
    parser.add_boolean_argument(args = ("-f", "--forget_secrets"), description = "Instead, forget the 1Password secrets kept from earlier runs")
    return parser

# Copy a new password to the clipboard, without printing or logging it, or forget kept secrets
def main():

    # Parse arguments, check requirements and set up logging
    parser = build_parser()
    args = setup.start_command(parser)

    # Forget the kept secrets
    if args.forget_secrets:
        if not secretcache.forget_secrets():
            logger.log_error("Unable to forget the kept secrets")
            return False
        logger.log_info("Forgot the kept secrets; 1Password is asked again from now on")
        return True

    # Make the password and copy it
    password = passwords.generate_password(args.profile, length = args.length)
    if not password or not clipboard.copy_text(password):
        return False
    logger.log_info("Copied a new %s password to the clipboard" % args.profile)
    return True

# Run through the shared error handling
def run():
    system.run_main(main)

# Start
if __name__ == "__main__":
    run()
