# Imports

# Local imports
from joybox import config
from joybox.gameinfo import basics
from joybox import environment

# A game's files: artwork, roms, extras, saves and cached copies
class GameInfoFiles(basics.GameInfoBasics):

    # Check if coop
    def is_coop(self):
        return self.get_metadata_value(config.METADATA_KEY_COOP) == "Yes"

    # Check if playable
    def is_playable(self):
        return self.get_metadata_value(config.METADATA_KEY_PLAYABLE) == "Yes"

    # Locker path the game's asset of the given type belongs at, whether or not it exists
    def get_asset_file(self, asset_type):
        return environment.get_locker_gaming_asset_file(
            game_category = self.get_category(),
            game_subcategory = self.get_subcategory(),
            game_name = self.get_name(),
            asset_type = asset_type)

    # Locker path the game's background image belongs at, whether or not it exists
    def get_background_asset(self):
        return self.get_asset_file(config.AssetType.BACKGROUND)

    # Locker path the game's back cover image belongs at, whether or not it exists
    def get_boxback_asset(self):
        return self.get_asset_file(config.AssetType.BOXBACK)

    # Locker path the game's front cover image belongs at, whether or not it exists
    def get_boxfront_asset(self):
        return self.get_asset_file(config.AssetType.BOXFRONT)

    # Locker path the game's disc or cartridge label image belongs at, whether or not it exists
    def get_label_asset(self):
        return self.get_asset_file(config.AssetType.LABEL)

    # Locker path the game's screenshot belongs at, whether or not it exists
    def get_screenshot_asset(self):
        return self.get_asset_file(config.AssetType.SCREENSHOT)

    # Locker path the game's preview video belongs at, whether or not it exists
    def get_video_asset(self):
        return self.get_asset_file(config.AssetType.VIDEO)

    # The JSON's launch name; None when unset
    def get_launch_name(self):
        return self.get_value(config.JSON_KEY_LAUNCH_NAME)

    # The JSON's file to launch the game from; None when unset
    def get_launch_file(self):
        return self.get_value(config.JSON_KEY_LAUNCH_FILE)

    # The JSON's directory to launch the game in; None when unset
    def get_launch_dir(self):
        return self.get_value(config.JSON_KEY_LAUNCH_DIR)

    # The JSON's source file to transform into a launchable one; None when unset
    def get_transform_file(self):
        return self.get_value(config.JSON_KEY_TRANSFORM_FILE)

    # The JSON's decryption key file for the game; None when unset
    def get_key_file(self):
        return self.get_value(config.JSON_KEY_KEY_FILE)

    # The JSON's game files, narrowed case-insensitively to one extension or any of a list;
    # empty when there are none
    def get_files(self, extension = None):
        files = self.get_value(config.JSON_KEY_FILES)
        if not files:
            return []
        if isinstance(extension, str):
            return [file for file in files if file.lower().endswith(extension.lower())]
        if isinstance(extension, (list, tuple)):
            return [file for file in files if any(file.lower().endswith(ext.lower()) for ext in extension)]
        return files

    # The JSON's DLC files; None when unset
    def get_dlc(self):
        return self.get_value(config.JSON_KEY_DLC)

    # The JSON's update files; None when unset
    def get_updates(self):
        return self.get_value(config.JSON_KEY_UPDATE)

    # The JSON's extra files, such as manuals; None when unset
    def get_extras(self):
        return self.get_value(config.JSON_KEY_EXTRA)

    # The JSON's dependencies the game needs installed; None when unset
    def get_dependencies(self):
        return self.get_value(config.JSON_KEY_DEPENDENCIES)

    # Cache folder for the game's saves, the Sandboxie or Wine one for computer games
    def get_save_dir(self):
        return self.get_value(config.JSON_KEY_SAVE_DIR)

    # Cache folder for the game's general saves, apart from sandbox-specific ones
    def get_general_save_dir(self):
        return self.get_value(config.JSON_KEY_GENERAL_SAVE_DIR)

    # Cache folder holding a working copy of the game's ROM files
    def get_local_cache_dir(self):
        return self.get_value(config.JSON_KEY_LOCAL_CACHE_DIR)

    # Cache folder the game installs into
    def get_remote_cache_dir(self):
        return self.get_value(config.JSON_KEY_REMOTE_CACHE_DIR)

    # Folder of the game's files in the local locker
    def get_local_rom_dir(self):
        return self.get_value(config.JSON_KEY_LOCAL_ROM_DIR)

    # Folder of the game's files in the remote locker, the primary one unless another was given
    def get_remote_rom_dir(self):
        return self.get_value(config.JSON_KEY_REMOTE_ROM_DIR)

    # Folder of the game's saves in the local locker
    def get_local_save_dir(self):
        return self.get_value(config.JSON_KEY_LOCAL_SAVE_DIR)

    # Folder of the game's saves in the remote locker
    def get_remote_save_dir(self):
        return self.get_value(config.JSON_KEY_REMOTE_SAVE_DIR)

    # Get rom dir by locker type
    def get_rom_dir(self, locker_type):
        if locker_type == config.LockerType.LOCAL:
            return self.get_local_rom_dir()
        return self.get_remote_rom_dir()
