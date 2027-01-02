# Serving Heroic: what it has JoyBox do before and after it runs a game

# Local imports
from joybox import gameinfo
from joybox import logger
from joybox import runoptions
from joybox.heroic import library
from joybox.heroic import storegames
from .games import prepare_heroic_game
from ..capturing import start_game_recording
from ..capturing import stop_game_recording
from ..saves import export_game_save
from ..saves import import_game_save

# Do what the client in Heroic's sandbox asks for: get a game ready, which for one from its own stores
# is only restoring its save, or back up its save. Capture mode records what is between. False when
# that fails or the game is not known
def handle_heroic_request(request_stream, locker_type = None, flags = runoptions.CallFlags()):
    managed_game, stage = library.accept_request(request_stream, storegames.find_requested_store_game)
    if not managed_game:
        return False
    game_info = gameinfo.GameInfo(json_file = managed_game.json_file, flags = flags.having(pretend_run = False))
    if stage == "before":
        if isinstance(managed_game, storegames.StoreGame):
            is_ready = import_game_save(game_info, flags = flags)
        else:
            is_ready = prepare_heroic_game(game_info, managed_game, locker_type = locker_type, flags = flags)
        if is_ready:
            start_game_recording(game_info, flags = flags)
        return is_ready
    if stage == "after":
        stop_game_recording(flags = flags)
        return export_game_save(game_info, locker_type = locker_type, flags = flags)
    logger.log_error("%s could not be made ready to play" % game_info.get_name())
    return False
