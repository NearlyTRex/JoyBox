# The size of the screen.

# Imports
import importlib

# Get screeninfo, imported on first use
def _get_screeninfo():
    return importlib.import_module("screeninfo")

# Width and height of the primary monitor in pixels; (0, 0) when none is primary
def get_current_screen_resolution():
    screeninfo = _get_screeninfo()
    for monitor in screeninfo.get_monitors():
        if monitor.is_primary:
            return (monitor.width, monitor.height)
    return (0, 0)
