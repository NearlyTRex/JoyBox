# Imports
from joybox import config
from joybox import gameinfo
from joybox import logger
from joybox import runoptions
from joybox import system
from joybox import arguments
from joybox import prompts
from joybox import setup
from joybox.collection import asset
from joybox.collection import capturing
from joybox.collection import installing

# Build the argument parser
def build_parser():
    parser = arguments.ArgumentParser(command = "set_game_video")
    parser.add_group("Game")
    parser.add_game_category_argument(description = "Category of the game")
    parser.add_game_subcategory_argument(description = "Subcategory (platform) of the game")
    parser.add_game_name_argument(description = "Name of the game")
    parser.add_group("Video")
    parser.add_input_path_argument(description = "Video file to use; the game's newest recording from capture mode when omitted")
    parser.add_integer_argument(
        args = ("-t", "--start_seconds"),
        default = 0,
        description = "Seconds of the video to skip at its start, such as logos and menus")
    parser.add_integer_argument(
        args = ("-e", "--end_seconds"),
        description = "Second of the video to stop at, counted from its start; two minutes after the start when omitted")
    parser.add_enum_argument(
        args = ("-l", "--locker_type"),
        arg_type = config.LockerType,
        default = config.LockerType.HETZNER,
        description = "Locker to back the video up to, besides the local one")
    parser.add_common_arguments()
    return parser

# Make a video file or the game's newest recording the game's video
def main():

    # Parse arguments, check requirements and set up logging
    parser = build_parser()
    args = setup.start_command(parser)
    flags = runoptions.CallFlags.of(args)

    # Find the game
    json_file = installing.get_named_game_json_file(args.game_category, args.game_subcategory, args.game_name)
    if not json_file:
        logger.log_error("Name the game with -c, -s and -n")
        return False
    installing.check_game_json_file(json_file)
    game_info = gameinfo.GameInfo(json_file = json_file, flags = flags.having(pretend_run = False))

    # Find the video
    video_file = parser.get_input_path() if args.input_path else capturing.find_newest_recording(game_info)
    if not video_file:
        logger.log_error("%s has no recording; give a video with -i" % game_info.get_name())
        return False

    # Show preview
    details = ["Video: %s" % video_file, "Replaces: %s" % game_info.get_asset_file(config.AssetType.VIDEO)]
    if not prompts.confirm_preview(args.no_preview, "Set the video of %s" % game_info.get_name(), details):
        return False

    # Set the video
    return asset.set_game_video(
        game_info = game_info,
        video_file = video_file,
        start_seconds = args.start_seconds,
        end_seconds = args.end_seconds,
        locker_type = args.locker_type,
        flags = flags)

# Run through the shared error handling
def run():
    system.run_main(main)

# Start
if __name__ == "__main__":
    run()
