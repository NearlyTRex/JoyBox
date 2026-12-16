# Imports
from joybox import config
from joybox import system
from joybox import collection
from joybox import arguments
from joybox import setup
from joybox import logger
from joybox import prompts

# Build the argument parser
def build_parser():
    parser = arguments.ArgumentParser(command = "rename_game")
    parser.add_group("Selection")
    parser.add_game_supercategory_argument(description = "Supercategory of the game")
    parser.add_enum_argument(
        args = ("-c", "--game_category"),
        arg_type = config.Category,
        required = True,
        description = "Category of the game")
    parser.add_enum_argument(
        args = ("-s", "--game_subcategory"),
        arg_type = config.Subcategory,
        required = True,
        description = "Subcategory (platform) of the game")
    parser.add_string_argument(
        args = ("-n", "--game_name"),
        required = True,
        description = "Current name of the game, as its JSON file is named")
    parser.add_string_argument(
        args = ("-r", "--new_name"),
        required = True,
        description = "New name for the game")
    parser.add_enum_argument(
        args = ("-l", "--locker_type"),
        arg_type = config.LockerType,
        default = config.LockerType.ALL,
        description = "Locker to rename the game's files in; `All` covers every configured locker")
    parser.add_common_arguments()
    return parser

# After a preview, rename a game's files, saves and assets in the lockers, then its hash entries, metadata entry and JSON file
def main():

    # Parse arguments, check requirements and set up logging
    parser = build_parser()
    args = setup.start_command(parser)

    # Show preview
    old_paths = collection.get_game_locker_paths(args.game_supercategory, args.game_category, args.game_subcategory, args.game_name)
    new_paths = collection.get_game_locker_paths(args.game_supercategory, args.game_category, args.game_subcategory, args.new_name)
    details = ["%s -> %s" % paths for paths in zip(old_paths, new_paths, strict = True)]
    details.append("Lockers: %s" % args.locker_type)
    if not prompts.confirm_preview(args.no_preview, "Rename game '%s' to '%s'" % (args.game_name, args.new_name), details):
        return

    # Rename the game
    success = collection.rename_game(
        game_supercategory = args.game_supercategory,
        game_category = args.game_category,
        game_subcategory = args.game_subcategory,
        old_name = args.game_name,
        new_name = args.new_name,
        locker_type = args.locker_type,
        verbose = args.verbose,
        pretend_run = args.pretend_run,
        exit_on_failure = args.exit_on_failure)
    if not success:
        logger.log_error("Rename of '%s' failed" % args.game_name, quit_program = True)

# Run through the shared error handling
def run():
    system.run_main(main)

# Start
if __name__ == "__main__":
    run()
