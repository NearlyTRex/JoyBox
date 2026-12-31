# Imports
from joybox import config
from joybox import lockersync
from joybox import runoptions
from joybox import system
from joybox import synctransfers
from joybox import arguments
from joybox import setup

# Build the argument parser
def build_parser():
    parser = arguments.ArgumentParser(command = "find_missing_hash_sidecars")
    parser.add_enum_argument(
        args = ("-l", "--locker_type"),
        arg_type = config.LockerType,
        default = config.LockerType.HETZNER,
        description = "Remote locker to check")
    parser.add_string_argument(
        args = ("--path",),
        default = "",
        description = "Subtree relative to the locker root to list, e.g. `Gaming/Roms`; the whole locker when empty")
    parser.add_string_argument(
        args = ("-r", "--report"),
        default = "",
        description = "File to write the complete list of missing paths to; when omitted only the first 20 are logged")
    parser.add_boolean_argument(
        args = ("--remove_stale",),
        description = "Drop the sidecar entries whose files are no longer stored, so the next backup uploads those files again")
    parser.add_common_arguments()
    return parser

# Compare a remote locker's files, under the subpath if given, with the entries in its hash sidecar database
def main():

    # Parse arguments, check requirements and set up logging
    parser = build_parser()
    args = setup.start_command(parser)

    # Compare the files with the hash sidecar
    flags = runoptions.CallFlags.of(args)
    has_removed = synctransfers.find_missing_hash_sidecars(
        locker_type = args.locker_type,
        subpath = args.path,
        report_file = args.report,
        remove_stale = args.remove_stale,
        flags = flags)

    # A cached hash map would go on counting the dropped files as stored
    if has_removed:
        lockersync.clear_locker_cache(args.locker_type, flags = flags)

# Run through the shared error handling
def run():
    system.run_main(main)

# Start
if __name__ == "__main__":
    run()
