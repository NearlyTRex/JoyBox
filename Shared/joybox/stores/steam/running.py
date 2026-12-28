# Telling when a game Steam was asked to start is running, and when it has ended.
# Steam itself stays open after a game, so its own process says neither.

# Imports
import time

# Local imports
from joybox import logger
from joybox import paths
from joybox import platform_info
from joybox import process
from joybox import runtime

# Seconds Steam gets to start a game; it may sync saves, build shaders or update the game first
START_TIMEOUT = 300

# Seconds between looks at the running processes
POLL_INTERVAL = 1

# Whether a process belongs to the app: on Linux the reaper Steam runs every game under, which
# ends when the game and all it started have, but not the one marked Install=1 that a first launch
# runs setup scripts under; on Windows any program in the game's folder
def is_app_process(proc, appid, game_dir):
    try:
        if platform_info.is_windows_platform():
            return bool(game_dir) and paths.is_parent_path(game_dir, proc.exe())
        arguments = proc.cmdline()
        return ("SteamLaunch" in arguments and "AppId=%s" % appid in arguments
            and "Install=1" not in arguments)
    except process.get_process_errors():
        return False

# Whether any running process belongs to the app
def is_app_running(appid, game_dir):
    return any(is_app_process(proc, appid, game_dir) for proc in process.list_processes())

# Wait for Steam to start the app, then for the app to end; False when it has not started in time
def wait_for_app(appid, game_dir, start_timeout = START_TIMEOUT):
    logger.log_info("Waiting for Steam to start the game")
    start_time = time.time()
    while not is_app_running(appid, game_dir):
        if time.time() - start_time > start_timeout:
            logger.log_warning("Steam did not start the game within %d seconds" % start_timeout)
            return False
        runtime.sleep_program(POLL_INTERVAL)
    logger.log_info("The game is running")
    while is_app_running(appid, game_dir):
        runtime.sleep_program(POLL_INTERVAL)
    logger.log_info("The game has ended")
    return True
