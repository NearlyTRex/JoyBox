# Handing files to the desktop: opening them with the application registered for them, and
# showing where they are in the file manager.

# Imports
import os
import pathlib

# Local imports
from joybox import command
from joybox import commandbase
from joybox import logger
from joybox import paths
from joybox import platform_info
from joybox import runoptions

# Types a desktop may run rather than show when they are opened
RUNNABLE_EXTENSIONS = frozenset((
    ".appimage", ".bat", ".cmd", ".com", ".desktop", ".exe", ".hta", ".jar", ".js", ".jse", ".lnk", ".msi",
    ".ps1", ".py", ".pyw", ".reg", ".run", ".scr", ".sh", ".url", ".vbe", ".vbs", ".wsf"))

# Whether opening a file could start a program instead of showing it
def is_runnable_file(path):
    return os.path.splitext(path)[1].lower() in RUNNABLE_EXTENSIONS

# Whether this session has a desktop to open things on
def has_desktop():
    if not platform_info.is_linux_platform():
        return True
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))

# The command that opens a path with its registered application
def get_open_command(path):
    if platform_info.is_windows_platform():
        return ["explorer", path]
    return ["open" if platform_info.is_mac_platform() else "xdg-open", path]

# The command that opens the file manager with a path selected
def get_show_command(path):
    if platform_info.is_windows_platform():
        return ["explorer", "/select,", path]
    if platform_info.is_mac_platform():
        return ["open", "-R", path]
    return [
        "gdbus", "call", "--session", "--dest", "org.freedesktop.FileManager1",
        "--object-path", "/org/freedesktop/FileManager1",
        "--method", "org.freedesktop.FileManager1.ShowItems", "['%s']" % pathlib.Path(path).as_uri(), ""]

# Open a file or folder with its registered application, not waiting for it to close; False,
# logged, when there is no desktop or the file could run as a program
def open_path(path, flags = runoptions.CallFlags()):
    if not has_desktop():
        logger.log_error("There is no desktop in this session to open '%s' on" % path)
        return False
    if is_runnable_file(path) and not paths.is_path_directory(path):
        logger.log_error("'%s' could run as a program, so it is not opened" % path)
        return False
    options = commandbase.create_command_options()
    options.set_is_daemon(True)
    return command.run_returncode_command(get_open_command(path), options = options, flags = flags) == 0

# Open the file manager at a file or folder with it selected, or just its folder where the file
# manager cannot select; False, logged, when there is no desktop
def show_in_file_manager(path, flags = runoptions.CallFlags()):
    if not has_desktop():
        logger.log_error("There is no desktop in this session to show '%s' on" % path)
        return False
    code = command.run_returncode_command(
        get_show_command(path), options = commandbase.create_command_options(suppress_output = True), flags = flags)

    # Explorer's exit code says nothing about whether it worked
    if code == 0 or platform_info.is_windows_platform():
        return True
    return open_path(paths.get_filename_directory(path), flags = flags)
