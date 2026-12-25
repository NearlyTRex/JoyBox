# Imports
import copy

# Local imports
from joybox import config
from joybox import datautils

# A game's metadata values by key, with the ones saying which game they are for
class MetadataRecord:

    # Constructor
    def __init__(self):
        self.game_entry: dict = {}

    # Whether every key in config.metadata_keys_minimum is present
    def has_minimum_keys(self):
        for key in config.metadata_keys_minimum:
            if key not in self.game_entry.keys():
                return False
        return True

    # Determine if key is set
    def is_key_set(self, key):
        return key in self.game_entry.keys()

    # Value stored under key, or default_value when the key is absent
    def get_value(self, key, default_value = None):
        return self.game_entry.get(key, default_value)

    # Store value under key, replacing any existing one
    def set_value(self, key, value):
        self.game_entry[key] = value

    # Remove key from the entry; raises KeyError when it is absent
    def delete_value(self, key):
        del self.game_entry[key]

    # Merge data
    def merge(self, other, merge_type = None):
        if not merge_type:
            merge_type = config.MergeType.REPLACE
        self.game_entry = datautils.merge_dictionaries(
            dict1 = copy.deepcopy(other.game_entry),
            dict2 = self.game_entry,
            merge_type = merge_type) or {}

    # Game name
    def get_game(self, default_value = None):
        return self.get_value(config.METADATA_KEY_GAME, default_value)
    # Store the game's name
    def set_game(self, value):
        self.set_value(config.METADATA_KEY_GAME, value)

    # Game platform
    def get_platform(self, default_value = None):
        return self.get_value(config.METADATA_KEY_PLATFORM, default_value)
    # Store the game's platform
    def set_platform(self, value):
        self.set_value(config.METADATA_KEY_PLATFORM, value)

    # Game supercategory
    def get_supercategory(self, default_value = None):
        return self.get_value(config.METADATA_KEY_SUPERCATEGORY, default_value)
    # Store the game's supercategory
    def set_supercategory(self, value):
        self.set_value(config.METADATA_KEY_SUPERCATEGORY, value)

    # Game category
    def get_category(self, default_value = None):
        return self.get_value(config.METADATA_KEY_CATEGORY, default_value)
    # Store the game's category
    def set_category(self, value):
        self.set_value(config.METADATA_KEY_CATEGORY, value)

    # Game subcategory
    def get_subcategory(self, default_value = None):
        return self.get_value(config.METADATA_KEY_SUBCATEGORY, default_value)
    # Store the game's subcategory
    def set_subcategory(self, value):
        self.set_value(config.METADATA_KEY_SUBCATEGORY, value)

    # Game file
    def get_file(self, default_value = None):
        return self.get_value(config.METADATA_KEY_FILE, default_value)
    # Store the game's file path relative to the metadata root
    def set_file(self, value):
        self.set_value(config.METADATA_KEY_FILE, value)
