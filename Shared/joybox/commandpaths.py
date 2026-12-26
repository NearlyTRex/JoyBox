# Imports
import os
import os.path

# Local imports
from joybox import paths
from joybox import platform_info
from joybox import settings

# Get editor command
def get_editor():

    # First check ini config
    editor = settings.get_value("Tools.System", "editor")
    if editor:
        return editor

    # Fall back to environment variables
    editor = os.environ.get('EDITOR')
    if editor:
        return editor
    editor = os.environ.get('VISUAL')
    if editor:
        return editor

    # Final fallback
    if platform_info.is_windows_platform():
        return "notepad.exe"
    return "nano"

# Get the directory pip installs the JoyBox commands into, the venv's own
def get_commands_dir():
    venv_dir = settings.get_path_value("Tools.Python", "python_venv_dir")
    if platform_info.is_windows_platform():
        return paths.join_paths(venv_dir, "Scripts")
    return paths.join_paths(venv_dir, "bin")

# Get an installed JoyBox command
def get_command_path(command_name):
    extension = ".exe" if platform_info.is_windows_platform() else ""
    return paths.join_paths(get_commands_dir(), command_name + extension)
