# Imports

# Local imports
from joybox import config
from joybox import jsondata

# The settings a computer game's JSON gives a program: its environment, Wine setup and launch type
class ProgramSettings(jsondata.JsonData):

    # Environment variables
    def set_env(self, value):
        self.set_value(config.PROGRAM_KEY_ENV, value)
    # Environment variables to run it with; None when unset
    def get_env(self):
        return self.get_value(config.PROGRAM_KEY_ENV)

    # Arguments
    def set_args(self, value):
        self.set_value(config.PROGRAM_KEY_ARGS, value)
    # Arguments passed to the executable; empty by default
    def get_args(self):
        return self.get_value(config.PROGRAM_KEY_ARGS, [])

    # Windows version
    def set_winver(self, value):
        self.set_value(config.PROGRAM_KEY_WINVER, value)
    # Windows version the Wine prefix should report; None when unset
    def get_winver(self):
        return self.get_value(config.PROGRAM_KEY_WINVER)

    # Winetricks verbs the program needs
    def set_tricks(self, value):
        self.set_value(config.PROGRAM_KEY_TRICKS, value)
    # Winetricks verbs the program needs; empty by default
    def get_tricks(self):
        return self.get_value(config.PROGRAM_KEY_TRICKS, [])

    # Wine DLL overrides the program needs
    def set_overrides(self, value):
        self.set_value(config.PROGRAM_KEY_OVERRIDES, value)
    # Wine DLL overrides the program needs; empty by default
    def get_overrides(self):
        return self.get_value(config.PROGRAM_KEY_OVERRIDES, [])

    # Desktop resolution
    def set_desktop(self, value):
        self.set_value(config.PROGRAM_KEY_DESKTOP, value)
    # Virtual desktop resolution to run in; None when unset
    def get_desktop(self):
        return self.get_value(config.PROGRAM_KEY_DESKTOP)

    # Kind of Windows installer this program is, such as Inno or NSIS
    def set_installer_type(self, value):
        self.set_value(config.PROGRAM_KEY_INSTALLER_TYPE, value)
    # Kind of Windows installer this program is; None when unset
    def get_installer_type(self):
        return self.get_value(config.PROGRAM_KEY_INSTALLER_TYPE)

    # Serial number/key
    def set_serial(self, value):
        self.set_value(config.PROGRAM_KEY_SERIAL, value)
    # Product key to enter during install; None when unset
    def get_serial(self):
        return self.get_value(config.PROGRAM_KEY_SERIAL)

    # Is shell program
    def set_is_shell(self, value):
        self.set_value(config.PROGRAM_KEY_IS_SHELL, value)
    # Whether it runs through the shell; False by default
    def is_shell(self):
        return self.get_value(config.PROGRAM_KEY_IS_SHELL, False)

    # Is daemon program
    def set_is_daemon(self, value):
        self.set_value(config.PROGRAM_KEY_IS_DAEMON, value)
    # Whether it is left running in the background; False by default
    def is_daemon(self):
        return self.get_value(config.PROGRAM_KEY_IS_DAEMON, False)

    # Is 32-bit program
    def set_is_32_bit(self, value):
        self.set_value(config.PROGRAM_KEY_IS_32_BIT, value)
    # Whether it needs a 32-bit Wine prefix; False by default
    def is_32_bit(self):
        return self.get_value(config.PROGRAM_KEY_IS_32_BIT, False)

    # Is dos program
    def set_is_dos(self, value):
        self.set_value(config.PROGRAM_KEY_IS_DOS, value)
    # Whether it runs under DOSBox-X as a DOS program; False by default
    def is_dos(self):
        return self.get_value(config.PROGRAM_KEY_IS_DOS, False)

    # Is windows 3.1 program
    def set_is_win31(self, value):
        self.set_value(config.PROGRAM_KEY_IS_WIN31, value)
    # Whether it runs under DOSBox-X in Windows 3.1; False by default
    def is_win31(self):
        return self.get_value(config.PROGRAM_KEY_IS_WIN31, False)

    # Is scumm program
    def set_is_scumm(self, value):
        self.set_value(config.PROGRAM_KEY_IS_SCUMM, value)
    # Whether it runs as a ScummVM game; False by default
    def is_scumm(self):
        return self.get_value(config.PROGRAM_KEY_IS_SCUMM, False)

    # Opt a setup program into failing the install when it exits non-zero
    def set_check_exit_code(self, value):
        self.set_value(config.PROGRAM_KEY_CHECK_EXIT_CODE, value)
    # Whether a setup run fails on a non-zero exit instead of warning; False by default, as many
    # installers exit non-zero after installing correctly
    def should_check_exit_code(self):
        return self.get_value(config.PROGRAM_KEY_CHECK_EXIT_CODE, False)
