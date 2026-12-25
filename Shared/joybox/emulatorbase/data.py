# Local imports
from joybox import programcatalog
from joybox import programs
from joybox import environment

# What an emulator's program data says about it
class EmulatorData:

    # The name the emulator is registered under, which also files its program data
    NAME = ""

    # The emulator's registered name
    def get_name(self):
        return self.NAME

    # The platforms whose games it plays, as its program data lists them
    def get_platforms(self):
        return programcatalog.get_emulator_platforms(self.get_name())

    # Get config, from the emulator's program data
    def get_config(self):
        return programcatalog.get_emulator_config(self.get_name())

    # Get the files setup writes, by path, with their contents
    def get_config_files(self):
        return programcatalog.get_config_files(programcatalog.FAMILY_EMULATORS, self.get_name())

    # Get the system files setup checks, by path, with their md5
    def get_system_files(self):
        return programcatalog.get_system_files(programcatalog.FAMILY_EMULATORS, self.get_name())

    # Path of the emulator's own config file for the platform, from its program data under the emulators root
    def get_config_file(self, emulator_platform = None):
        return programs.get_path_config_value(
            program_config = self.get_config(),
            base_dir = environment.get_emulators_root_dir(),
            program_name = self.get_name(),
            program_key = "config_file",
            program_platform = emulator_platform)

    # Directory the emulator keeps its setup files in for the platform, under the emulators root
    def get_setup_dir(self, emulator_platform = None):
        return programs.get_path_config_value(
            program_config = self.get_config(),
            base_dir = environment.get_emulators_root_dir(),
            program_name = self.get_name(),
            program_key = "setup_dir",
            program_platform = emulator_platform)
