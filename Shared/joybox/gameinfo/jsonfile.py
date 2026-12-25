# Imports

# Local imports
from joybox import serialization
from joybox import jsondata

# A game's JSON file and the values read from it
class GameInfoJson:

    # Start with no values; parsing the file fills them
    def __init__(self, json_file = None):
        self.json_data = jsondata.JsonData()
        self.json_file = json_file

    # Path of the game's JSON metadata file this info was read from
    def get_json_file(self):
        return self.json_file

    # The in-memory JsonData wrapper, including the derived paths and metadata entry
    def get_json_data(self):
        return self.json_data

    # The game's JSON file as it is on disk, as a plain dict, without the derived values
    def read_raw_json_data(
        self,
        verbose = False,
        exit_on_failure = False):
        return serialization.read_json_file(
            src = self.get_json_file(),
            verbose = verbose,
            exit_on_failure = exit_on_failure)

    # Overwrite the game's JSON file with the dict given, keys sorted
    def write_raw_json_data(
        self,
        json_data,
        verbose = False,
        pretend_run = False,
        exit_on_failure = False):
        return serialization.write_json_file(
            src = self.get_json_file(),
            json_data = json_data,
            sort_keys = True,
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)

    # Check if key exists
    def has_key(self, key):
        return self.json_data.has_key(key)

    # Check if subkey exists
    def has_subkey(self, key, subkey):
        return self.json_data.has_subkey(key, subkey)

    # A top-level key of the in-memory JSON data, or default_value when absent
    def get_value(self, key, default_value = None):
        return self.json_data.get_value(key, default_value)

    # Get sub-value
    def get_subvalue(self, key, subkey, default_value = None):
        return self.json_data.get_subvalue(key, subkey, default_value)

    # A top-level key of the in-memory JSON data wrapped in JsonData, for nested lookups
    def get_wrapped_value(self, key, default_value = None):
        return jsondata.JsonData(self.get_value(key, default_value))

    # Get wrapped sub-value
    def get_wrapped_subvalue(self, key, subkey, default_value = None):
        return jsondata.JsonData(self.get_subvalue(key, subkey, default_value))

    # Store a top-level key in memory only; update_json_file writes it out
    def set_value(self, key, value):
        return self.json_data.set_value(key, value)

    # Set sub-value
    def set_subvalue(self, key, subkey, value):
        return self.json_data.set_subvalue(key, subkey, value)

    # Store a top-level key only when it is absent; False when it already exists
    def set_default_value(self, key, value):
        if not self.has_key(key):
            return self.set_value(key, value)
        return False

    # Set default sub-value
    def set_default_subvalue(self, key, subkey, value):
        if self.has_key(key) and not self.has_subkey(key, subkey):
            return self.set_subvalue(key, subkey, value)
        return False
