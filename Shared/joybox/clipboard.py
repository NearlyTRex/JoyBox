# Imports
import os
import shutil

# Local imports
from joybox import command
from joybox import commandbase
from joybox import logger
from joybox import platform_info

# How long to wait for the clipboard tool to take the text
COPY_TIMEOUT_SECONDS = 10

# The command that puts its input on this desktop's clipboard
def get_copy_command():
    if platform_info.is_windows_platform():
        return ["clip"]
    if os.environ.get("WAYLAND_DISPLAY"):
        return ["wl-copy"]
    return ["xclip", "-selection", "clipboard"]

# Put text on the clipboard, logging only that it failed and never the text. It is sent on standard
# input, since a command line can be read by other programs, and the output is discarded rather than
# captured, since xclip stays running to serve the text and would hold a pipe open.
def copy_text(text):
    cmd = get_copy_command()
    if not shutil.which(cmd[0]):
        logger.log_error("Install %s to copy to the clipboard" % ("wl-clipboard" if cmd[0] == "wl-copy" else cmd[0]))
        return False
    _, code = command.run_command(
        cmd = cmd,
        options = commandbase.create_command_options(
            stdin_input = text,
            suppress_output = True,
            timeout = COPY_TIMEOUT_SECONDS))
    if code != 0:
        logger.log_error("%s could not reach the clipboard; run this from your desktop" % cmd[0])
        return False
    return True
