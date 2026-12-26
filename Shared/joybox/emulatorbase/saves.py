# Local imports
from joybox import config
from joybox import programs
from joybox import environment
from joybox import paths
from joybox import platform_info
from joybox.emulatorbase.data import EmulatorData

# Where an emulator keeps its saves
class EmulatorSaves(EmulatorData):

    # The kind of save data the emulator keeps; None in the base, emulators override it
    def get_save_type(self) -> config.SaveType | None:
        return None

    # Root the per-platform save sub directories hang off, from the program data; None when unset
    def get_save_base_dir(self, emulator_platform = None):
        return programs.get_path_config_value(
            program_config = self.get_config(),
            base_dir = environment.get_emulators_root_dir(),
            program_name = self.get_name(),
            program_key = "save_base_dir",
            program_platform = emulator_platform)

    # Map of game platform to save sub directory, from the program data; None when unset
    def get_save_sub_dirs(self, emulator_platform = None):
        return programs.get_config_value(
            program_config = self.get_config(),
            program_name = self.get_name(),
            program_key = "save_sub_dirs",
            program_platform = emulator_platform)

    # Where saves for a game platform go: the base dir plus that platform's sub dir when the
    # program data maps one, else the plain save_dir; emulator platform defaults to the current one
    def get_save_dir(self, game_platform, emulator_platform = None):

        # Use current platform if none specified
        if not emulator_platform:
            emulator_platform = platform_info.get_current_platform()

        # Get basic saves dir
        saves_dir = programs.get_path_config_value(
            program_config = self.get_config(),
            base_dir = environment.get_emulators_root_dir(),
            program_name = self.get_name(),
            program_key = "save_dir",
            program_platform = emulator_platform)

        # Get base dir and sub dirs
        saves_base_dir = self.get_save_base_dir(emulator_platform)
        save_sub_dirs = self.get_save_sub_dirs(emulator_platform)

        # Construct actual saves dir
        if saves_base_dir and isinstance(save_sub_dirs, dict) and game_platform:
            if game_platform in save_sub_dirs.keys():
                return paths.join_paths(saves_base_dir, save_sub_dirs[game_platform])
        return saves_dir
