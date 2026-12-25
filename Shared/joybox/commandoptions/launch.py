# Imports

# Local imports
from joybox import config
from joybox.commandoptions import prefixdrives

# How a command is launched: through a shell, in the background, quietly, or under one of the
# emulated systems
class LaunchOptions(prefixdrives.PrefixDriveOptions):

    ###########################################################
    # Flags
    ###########################################################

    # Shell execution
    def is_shell(self):
        return self.options.get_value(config.PROGRAM_KEY_IS_SHELL, False)
    # Set whether the command runs through the shell as one string
    def set_is_shell(self, value):
        self.options.set_value(config.PROGRAM_KEY_IS_SHELL, value)

    # Daemon execution
    def is_daemon(self):
        return self.options.get_value(config.PROGRAM_KEY_IS_DAEMON, False)
    # Set whether the command is left running in the background without post-processing
    def set_is_daemon(self, value):
        self.options.set_value(config.PROGRAM_KEY_IS_DAEMON, value)

    # Suppress output
    def is_output_suppressed(self):
        return self.options.get_value(config.PROGRAM_KEY_SUPPRESS_OUTPUT, False)
    # Set whether the command's output is discarded
    def set_suppress_output(self, value):
        self.options.set_value(config.PROGRAM_KEY_SUPPRESS_OUTPUT, value)

    # Passthrough (inherit stdin/stdout/stderr directly for TUI apps)
    def is_passthrough(self):
        return self.options.get_value(config.PROGRAM_KEY_PASSTHROUGH, False)
    # Set whether the command uses this terminal's stdin, stdout and stderr directly
    def set_passthrough(self, value):
        self.options.set_value(config.PROGRAM_KEY_PASSTHROUGH, value)

    # 32-bit execution
    def is_32_bit(self):
        return self.options.get_value(config.PROGRAM_KEY_IS_32_BIT, False)
    # Set whether a Wine prefix is made 32-bit rather than 64-bit
    def set_is_32_bit(self, value):
        self.options.set_value(config.PROGRAM_KEY_IS_32_BIT, value)

    # Dos execution
    def is_dos(self):
        return self.options.get_value(config.PROGRAM_KEY_IS_DOS, False)
    # Set whether the program runs under DOSBox-X as a DOS program
    def set_is_dos(self, value):
        self.options.set_value(config.PROGRAM_KEY_IS_DOS, value)

    # Windows 3.1 execution
    def is_win31(self):
        return self.options.get_value(config.PROGRAM_KEY_IS_WIN31, False)
    # Set whether the program runs under DOSBox-X in Windows 3.1
    def set_is_win31(self, value):
        self.options.set_value(config.PROGRAM_KEY_IS_WIN31, value)

    # Scumm execution
    def is_scumm(self):
        return self.options.get_value(config.PROGRAM_KEY_IS_SCUMM, False)
    # Set whether the program runs as a ScummVM game
    def set_is_scumm(self, value):
        self.options.set_value(config.PROGRAM_KEY_IS_SCUMM, value)

    # Whether the PowerShell, AppImage and prefix wrapping and post-run cleanup apply; True by default
    def allow_processing(self):
        return self.options.get_value(config.PROGRAM_KEY_ALLOW_PROCESSING, True)
    # Set whether the command gets wrapping and post-run cleanup
    def set_allow_processing(self, value):
        self.options.set_value(config.PROGRAM_KEY_ALLOW_PROCESSING, value)

    # Whether to wrap the command in PowerShell even when it does not name it; False by default
    def force_powershell(self):
        return self.options.get_value(config.PROGRAM_KEY_FORCE_POWERSHELL, False)
    # Set whether to wrap the command in PowerShell regardless of its program
    def set_force_powershell(self, value):
        self.options.set_value(config.PROGRAM_KEY_FORCE_POWERSHELL, value)

    # Whether to set up AppImage home folders even when the program is not an .AppImage; False by default
    def force_appimage(self):
        return self.options.get_value(config.PROGRAM_KEY_FORCE_APPIMAGE, False)
    # Set whether to apply AppImage setup regardless of its program
    def set_force_appimage(self, value):
        self.options.set_value(config.PROGRAM_KEY_FORCE_APPIMAGE, value)

    # Whether Wine runs the program inside an explorer virtual desktop; False by default
    def use_virtual_desktop(self):
        return self.options.get_value(config.PROGRAM_KEY_USE_VIRTUAL_DESKTOP, False)
    # Set whether Wine runs the program in a virtual desktop
    def set_use_virtual_desktop(self, value):
        self.options.set_value(config.PROGRAM_KEY_USE_VIRTUAL_DESKTOP, value)
