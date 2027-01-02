# Imports
from joybox import arguments
from joybox import hardening
from joybox import runoptions
from joybox.bootstrap import provision
from joybox import runtime
from joybox import setup
from joybox import system

# Build the argument parser
def build_parser():
    parser = arguments.ArgumentParser(command = "verify_server")
    parser.add_string_argument(
        args = ("-s", "--server"),
        description = "Name of the server entry under `[UserData.Servers]` to check over SSH, such as `hetzner`; this machine when omitted")
    parser.add_common_arguments()
    return parser

# Run the hardening checks against a server entry or this machine and exit with the failure count
def main():

    # Parse arguments, check requirements and set up logging
    parser = build_parser()
    args = setup.start_command(parser)

    # Run the checks against whatever is being checked
    results = provision.verify_server(
        server_name = args.server,
        flags = runoptions.CallFlags.of(args))

    # Report
    print(hardening.format_results(results))
    print()
    failures = hardening.count_failures(results)
    if failures == 0:
        print("All checks passed.")
    else:
        print("%d check(s) failed." % failures)

    # The exit code is the failure count, so this works as a gate
    runtime.quit_program(failures)

# Run through the shared error handling
def run():
    system.run_main(main)

# Start
if __name__ == "__main__":
    run()
