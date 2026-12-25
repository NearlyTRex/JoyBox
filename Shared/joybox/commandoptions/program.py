# Imports
import os
import os.path
import copy

# Local imports
from joybox import config
from joybox import jsondata
from joybox import paths
from joybox import settings

# What a command runs with: its directory, environment, arguments, Windows settings and
# desktop size
class ProgramOptions:

    # Constructor
    def __init__(self, **kwargs):
        self.options = jsondata.JsonData()
        for key, value in kwargs.items():
            self.options.set_value(key, value)

    # Deep copy, so changes to the copy's environment and lists leave this one alone
    def copy(self):
        return copy.deepcopy(self)

    ###########################################################
    # Core
    ###########################################################

    # Working directory
    def get_cwd(self):
        return self.options.get_value(config.PROGRAM_KEY_CWD)
    # Set the directory the command starts in
    def set_cwd(self, value):
        self.options.set_value(config.PROGRAM_KEY_CWD, value)
    # Whether a working directory is set to a usable path, existing or not
    def has_valid_cwd(self):
        return paths.is_path_valid(self.options.get_value(config.PROGRAM_KEY_CWD))

    # Environment variables
    def get_env(self):
        return self.options.get_value(config.PROGRAM_KEY_ENV, dict(os.environ))
    # Replace the whole environment the command runs with
    def set_env(self, value):
        self.options.set_value(config.PROGRAM_KEY_ENV, value)
    # One variable from the environment set on these options; None when no environment is set or it lacks the key
    def get_env_var(self, key):
        return self.options.get_subvalue(config.PROGRAM_KEY_ENV, key)
    # Set one environment variable, starting from a copy of this process's environment when none is set yet
    def set_env_var(self, key, value):
        if not self.options.has_key(config.PROGRAM_KEY_ENV):
            self.options.set_value(config.PROGRAM_KEY_ENV, dict(os.environ))
        self.options.set_subvalue(config.PROGRAM_KEY_ENV, key, value)

    # Arguments
    def get_args(self):
        return self.options.get_value(config.PROGRAM_KEY_ARGS, [])
    # Set the extra arguments stored with the program
    def set_args(self, value):
        self.options.set_value(config.PROGRAM_KEY_ARGS, value)

    # Windows version
    def get_winver(self):
        return self.options.get_value(config.PROGRAM_KEY_WINVER)
    # Set the Windows version the Wine prefix reports, as a winetricks verb such as win7
    def set_winver(self, value):
        self.options.set_value(config.PROGRAM_KEY_WINVER, value)

    # Winetricks verbs to apply to the prefix, with the Windows version verb first when one is set
    def get_tricks(self):
        tricks = []
        if isinstance(self.options.get_value(config.PROGRAM_KEY_WINVER), str):
            tricks += [self.options.get_value(config.PROGRAM_KEY_WINVER)]
        tricks += self.options.get_value(config.PROGRAM_KEY_TRICKS, [])
        return tricks
    # Set the winetricks verbs to apply, not counting the Windows version
    def set_tricks(self, value):
        self.options.set_value(config.PROGRAM_KEY_TRICKS, value)

    # Wine DLL overrides, as name=mode entries added to WINEDLLOVERRIDES; empty by default
    def get_overrides(self):
        return self.options.get_value(config.PROGRAM_KEY_OVERRIDES, [])
    # Set the Wine DLL override entries
    def set_overrides(self, value):
        self.options.set_value(config.PROGRAM_KEY_OVERRIDES, value)

    # Virtual desktop width in pixels, falling back to the screen width from the settings
    def get_desktop_width(self):
        ini_default = settings.get_value("UserData.Resolution", "screen_resolution_w")
        return self.options.get_value(config.PROGRAM_KEY_DESKTOP_WIDTH) or ini_default
    # Set the virtual desktop width in pixels
    def set_desktop_width(self, value):
        self.options.set_value(config.PROGRAM_KEY_DESKTOP_WIDTH, value)

    # Virtual desktop height in pixels, falling back to the screen height from the settings
    def get_desktop_height(self):
        ini_default = settings.get_value("UserData.Resolution", "screen_resolution_h")
        return self.options.get_value(config.PROGRAM_KEY_DESKTOP_HEIGHT) or ini_default
    # Set the virtual desktop height in pixels
    def set_desktop_height(self, value):
        self.options.set_value(config.PROGRAM_KEY_DESKTOP_HEIGHT, value)

    # Virtual desktop size as WIDTHxHEIGHT, for Wine's explorer /desktop
    def get_desktop_dimensions(self):
        return "%sx%s" % (self.get_desktop_width(), self.get_desktop_height())

    # Kind of Windows installer the command runs, such as Inno or NSIS; None when unset
    def get_installer_type(self):
        return self.options.get_value(config.PROGRAM_KEY_INSTALLER_TYPE)
    # Set the kind of Windows installer the command runs
    def set_installer_type(self, value):
        self.options.set_value(config.PROGRAM_KEY_INSTALLER_TYPE, value)

    # Product key to enter during install; None when unset
    def get_serial(self):
        return self.options.get_value(config.PROGRAM_KEY_SERIAL)
    # Set the product key to enter during install
    def set_serial(self, value):
        self.options.set_value(config.PROGRAM_KEY_SERIAL, value)
