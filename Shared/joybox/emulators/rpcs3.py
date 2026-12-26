# Imports

# Local imports
from joybox import config
from joybox import filebulk
from joybox import paths
from joybox import emulatorbase
from joybox import runoptions

# Copy the .rap and .edat files from the game's cache dir into its save exdata dir
def copy_exdata_files(game_cache_dir, game_save_dir, flags = runoptions.CallFlags()):
    for exdata_file in paths.build_file_list_by_extensions(game_cache_dir, extensions = [".rap", ".edat"]):
        filebulk.smart_copy(
            src = exdata_file,
            dest = paths.join_paths(game_save_dir, "exdata"),
            flags = flags)

# RPCS3 emulator
class RPCS3(emulatorbase.EmulatorBase):

    NAME = "RPCS3"

    SYSTEM_ARCHIVES = ("dev_flash",)

    # Copy a PSN game's .rap and .edat files into its save dir before RPCS3 runs; a failed copy
    # doesn't stop the launch
    def prepare_launch(self, game_info, flags = runoptions.CallFlags()):
        if game_info.get_platform() == config.Platform.SONY_PLAYSTATION_NETWORK_PS3:
            copy_exdata_files(game_info.get_local_cache_dir(), game_info.get_save_dir(), flags = flags)
        return True
