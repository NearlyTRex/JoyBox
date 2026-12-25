# Imports
import os

# Local imports
from joybox import config
from joybox.gameinfo import jsonfile
from joybox import validation
from joybox import environment
from joybox import metadata
from joybox import metadataentry
from joybox import paths
from joybox import serialization
from joybox import jsondata
from joybox import lockerinfo
from joybox import platform_info
from joybox import gamenaming

# (supercategory, category, subcategory) from where a file sits under the locker, cache or
# JSON metadata gaming roots; category falls back to Other; all None when the path doesn't fit
def derive_game_categories_from_file(game_file):

    # Check file
    if not paths.is_path_valid(game_file):
        return (None, None, None)

    # Get source directory and basename
    source_dir = paths.get_filename_directory(paths.normalize_file_path(game_file))

    # Get possible root dirs
    root_dirs = [
        paths.normalize_file_path(environment.get_locker_gaming_root_dir()),
        paths.normalize_file_path(environment.get_cache_gaming_root_dir()),
        paths.normalize_file_path(environment.get_game_json_metadata_root_dir())
    ]

    # Get relative source directory
    relative_source_dir = source_dir
    for root_dir in root_dirs:
        relative_source_dir = paths.rebase_file_path(relative_source_dir, root_dir, "")

    # Derive supercategory
    derived_supercategory = None
    for possible_supercategory in config.Supercategory.members():
        if relative_source_dir.startswith(possible_supercategory.val()):
            derived_supercategory = possible_supercategory
    if not derived_supercategory:
        return (None, None, None)

    # Get relative path
    relative_source_index = relative_source_dir.index(derived_supercategory.val()) + len(derived_supercategory.val())
    relative_file_path = relative_source_dir[relative_source_index:].strip(os.sep)
    relative_file_path_tokens = relative_file_path.split(os.sep)
    if len(relative_file_path_tokens) < 2:
        return (None, None, None)

    # Get derived category and subcategory
    derived_subcategory = config.Subcategory.from_string(relative_file_path_tokens[1])
    derived_category = derive_game_category_from_path(relative_file_path)
    return (derived_supercategory, derived_category, derived_subcategory)

# The Computer, Microsoft, Nintendo or Sony category the relative path starts with, else Other
def derive_game_category_from_path(relative_file_path):
    for category in (config.Category.COMPUTER, config.Category.MICROSOFT, config.Category.NINTENDO, config.Category.SONY):
        if relative_file_path.startswith(category.val()):
            return category
    return config.Category.OTHER

# Which game a JSON file is for, where its files are kept, and its metadata entry
class GameInfoBasics(jsonfile.GameInfoJson):

    # Constructor
    def __init__(
        self,
        json_file = None,
        game_supercategory = None,
        game_category = None,
        game_subcategory = None,
        game_name = None,
        remote_locker_type = None,
        verbose = False,
        exit_on_failure = False):

        # Json info
        super().__init__(json_file)
        if not paths.is_path_file(self.json_file) and game_name is not None:
            self.json_file = environment.get_game_json_metadata_file(
                game_supercategory = game_supercategory,
                game_category = game_category,
                game_subcategory = game_subcategory,
                game_name = game_name)
        if not paths.is_path_file(self.json_file):
            raise FileNotFoundError("Unable to find associated json file: %s" % self.json_file)

        # Metadata info
        self.metadata_file = None

        # Game info
        self.game_supercategory = game_supercategory
        self.game_category = game_category
        self.game_subcategory = game_subcategory
        self.game_name = game_name
        self.game_platform = None

        # Parse json file
        self.parse_json_file(
            json_file = self.json_file,
            remote_locker_type = remote_locker_type,
            verbose = verbose,
            exit_on_failure = exit_on_failure)

    # Parse game json
    def parse_json_file(
        self,
        json_file,
        remote_locker_type = None,
        verbose = False,
        exit_on_failure = False):

        # Read json data
        self.json_data = jsondata.JsonData(serialization.read_json_file(
            src = json_file,
            verbose = verbose,
            exit_on_failure = exit_on_failure))

        # Save json file
        self.json_file = json_file

        # Fill basic info
        self._fill_basic_info(json_file)

        # Get locker types
        if remote_locker_type is None:
            remote_locker_type = lockerinfo.get_primary_remote_locker_type()

        # Fill cache paths, then locker paths
        self._fill_cache_paths()
        self._fill_locker_paths(remote_locker_type)

    # Set the name, categories and platform from where the JSON file sits, then the metadata
    # entry; ValueError when the categories can't be derived
    def _fill_basic_info(self, json_file):

        # Get basic info based on json location
        self.game_name = paths.get_filename_basename(json_file)
        self.game_supercategory, self.game_category, self.game_subcategory = derive_game_categories_from_file(json_file)
        if None in (self.game_supercategory, self.game_category, self.game_subcategory):
            raise ValueError("Unable to derive game categories from %s" % json_file)
        self.game_platform = gamenaming.derive_game_platform_from_categories(self.game_subcategory)
        validation.assert_is_not_none(self.game_supercategory, "game_supercategory")
        validation.assert_is_not_none(self.game_category, "game_category")
        validation.assert_is_not_none(self.game_subcategory, "game_subcategory")
        validation.assert_is_not_none(self.game_platform, "game_platform")
        validation.assert_is_not_none(self.game_name, "game_name")

        # Save metadata file
        self.metadata_file = environment.get_game_metadata_file(self.game_category, self.game_subcategory)

        # Get metadata
        metadata_obj = metadata.Metadata()
        metadata_obj.import_from_metadata_file(self.metadata_file)
        metadata_entry = metadata_obj.get_game(self.game_platform, self.game_name)

        # Set metadata
        self.set_metadata(metadata_entry)

    # Set the save, general save, local cache and remote cache directories; computer games
    # save under the Sandboxie or Wine layout for the host
    def _fill_cache_paths(self):

        # Get paths
        save_dir = environment.get_cache_gaming_save_dir(self.game_category, self.game_subcategory, self.game_name)
        if self.game_category == config.Category.COMPUTER:
            if platform_info.is_windows_platform():
                save_dir = environment.get_cache_gaming_save_dir(self.game_category, self.game_subcategory, self.game_name, config.SaveType.SANDBOXIE)
            else:
                save_dir = environment.get_cache_gaming_save_dir(self.game_category, self.game_subcategory, self.game_name, config.SaveType.WINE)
        general_save_dir = environment.get_cache_gaming_save_dir(self.game_category, self.game_subcategory, self.game_name, config.SaveType.GENERAL)
        local_cache_dir = environment.get_cache_gaming_rom_dir(
            self.game_category,
            self.game_subcategory,
            self.game_name)
        remote_cache_dir = environment.get_cache_gaming_install_dir(
            self.game_category,
            self.game_subcategory,
            self.game_name)

        # Set paths
        self.set_value(config.JSON_KEY_SAVE_DIR, save_dir)
        self.set_value(config.JSON_KEY_GENERAL_SAVE_DIR, general_save_dir)
        self.set_value(config.JSON_KEY_LOCAL_CACHE_DIR, local_cache_dir)
        self.set_value(config.JSON_KEY_REMOTE_CACHE_DIR, remote_cache_dir)

    # Set the local and remote locker rom and save directories
    def _fill_locker_paths(self, remote_locker_type):

        # Get paths
        local_rom_dir = environment.get_locker_gaming_files_dir(
            self.game_supercategory,
            self.game_category,
            self.game_subcategory,
            self.game_name,
            config.LockerType.LOCAL)
        remote_rom_dir = environment.get_locker_gaming_files_dir(
            self.game_supercategory,
            self.game_category,
            self.game_subcategory,
            self.game_name,
            remote_locker_type)
        local_save_dir = environment.get_locker_gaming_save_dir(
            self.game_category,
            self.game_subcategory,
            self.game_name,
            config.LockerType.LOCAL)
        remote_save_dir = environment.get_locker_gaming_save_dir(
            self.game_category,
            self.game_subcategory,
            self.game_name,
            remote_locker_type)

        # Set paths
        self.set_value(config.JSON_KEY_LOCAL_ROM_DIR, local_rom_dir)
        self.set_value(config.JSON_KEY_REMOTE_ROM_DIR, remote_rom_dir)
        self.set_value(config.JSON_KEY_LOCAL_SAVE_DIR, local_save_dir)
        self.set_value(config.JSON_KEY_REMOTE_SAVE_DIR, remote_save_dir)

    # The game's JSON file as it is on disk, wrapped in JsonData for the game's platform
    def read_wrapped_json_data(
        self,
        verbose = False,
        exit_on_failure = False):
        return jsondata.JsonData(
            json_data = self.read_raw_json_data(
                verbose = verbose,
                exit_on_failure = exit_on_failure),
            json_platform = self.get_platform())

    # Overwrite the game's JSON file with a JsonData wrapper's data
    def write_wrapped_json_data(
        self,
        json_wrapper,
        verbose = False,
        pretend_run = False,
        exit_on_failure = False):
        return self.write_raw_json_data(
            json_data = json_wrapper.get_data(),
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)

    # Copy the non-empty persistent keys from memory into the JSON file on disk, leaving its
    # other keys as they are
    def update_json_file(
        self,
        verbose = False,
        pretend_run = False,
        exit_on_failure = False):
        json_wrapper = self.read_wrapped_json_data(
            verbose = verbose,
            exit_on_failure = exit_on_failure)
        for key in config.persistent_json_keys:
            value = self.get_value(key)
            if value:
                json_wrapper.set_value(key, value)
        return self.write_wrapped_json_data(
            json_wrapper = json_wrapper,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)

    # Path of the Pegasus metadata file listing this game's category and subcategory
    def get_metadata_file(self):
        return self.metadata_file

    # Check if metadata exists
    def has_metadata(self):
        return isinstance(self.get_value(config.JSON_KEY_METADATA), metadataentry.MetadataEntry)

    # The game's MetadataEntry from the Pegasus file; None when it has none
    def get_metadata(self):
        if self.has_metadata():
            return self.get_value(config.JSON_KEY_METADATA)
        return None

    # Attach a MetadataEntry in memory; write_metadata saves it to the Pegasus file
    def set_metadata(self, metadata_value):
        return self.set_value(config.JSON_KEY_METADATA, metadata_value)

    # One field of the game's Pegasus metadata entry; None when it has no entry
    def get_metadata_value(self, key):
        game_metadata = self.get_metadata()
        if game_metadata is not None:
            return game_metadata.get_value(key)
        return None

    # Change one field of the game's metadata entry in memory; False when it has no entry
    def set_metadata_value(self, key, value):
        game_metadata = self.get_metadata()
        if game_metadata is not None:
            return game_metadata.set_value(key, value)
        return False

    # Save the game's metadata entry back into its Pegasus metadata file; does nothing without one
    def write_metadata(self):
        if self.has_metadata():
            metadata_obj = metadata.Metadata()
            metadata_obj.import_from_metadata_file(self.metadata_file)
            metadata_obj.set_game(self.get_platform(), self.get_name(), self.get_metadata())
            metadata_obj.export_to_metadata_file(self.metadata_file)

    # Check if valid
    def is_valid(self):
        has_metadata = self.has_metadata()
        return has_metadata

    # Game name, taken from the JSON file's base name
    def get_name(self):
        return self.game_name

    # Supercategory derived from where the JSON file sits, such as Roms
    def get_supercategory(self):
        return self.game_supercategory

    # Category derived from where the JSON file sits, such as Nintendo
    def get_category(self):
        return self.game_category

    # Subcategory derived from where the JSON file sits, naming the system
    def get_subcategory(self):
        return self.game_subcategory

    # Platform matched from the subcategory
    def get_platform(self):
        return self.game_platform
