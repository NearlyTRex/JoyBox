# The files a game is installed from.

# Local imports
from joybox import gui
from joybox import locker

# Quit with a popup unless the locker holds the game's ROM files
def require_source_files(game_info, game_rom_dir, locker_type = None):
    if not locker.does_path_contain_files(game_rom_dir, locker_type = locker_type):
        gui.display_error_popup(
            title_text = "Source files unavailable",
            message_text = "Source files are not available\n%s\n%s" % (game_info.get_name(), game_info.get_platform()))
