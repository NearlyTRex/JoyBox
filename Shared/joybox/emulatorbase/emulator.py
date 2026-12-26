# Imports
from abc import ABC

# Local imports
from joybox.emulatorbase.saves import EmulatorSaves
from joybox.emulatorbase.install import EmulatorInstall
from joybox.emulatorbase.launch import EmulatorLaunch

# Base emulator
class EmulatorBase(EmulatorSaves, EmulatorInstall, EmulatorLaunch, ABC):
    pass
