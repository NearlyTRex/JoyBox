# Imports
from joybox import config
from joybox import system
from joybox import passwords
from joybox import arguments
from joybox import setup
from joybox import terminal
from joybox import runtime

# Build the argument parser
def build_parser():
    parser = arguments.ArgumentParser(command = "password_tool")
    parser.add_enum_argument(
        args = ("-t", "--profile"),
        arg_type = config.PasswordProfileType,
        default = config.PasswordProfileType.STRONG,
        description = "Rules the password follows")
    parser.add_integer_argument(args = ("-l", "--length"), description = "Number of characters; the profile's usual length when not given")
    parser.add_integer_argument(args = ("-n", "--count"), default = 1, description = "Number of passwords to make")
    return parser

# Print new passwords, one to a line, without logging them
def main():

    # Parse arguments, check requirements and set up logging
    parser = build_parser()
    args = setup.start_command(parser)

    # Make the passwords
    made = passwords.generate_passwords(args.profile, length = args.length, count = args.count)
    if not made:
        runtime.quit_program(1)
    for password in made:
        terminal.say(password)

# Run through the shared error handling
def run():
    system.run_main(main)

# Start
if __name__ == "__main__":
    run()
