# Imports

# Local imports
from joybox import config
from joybox.metadataentry import assets
from joybox import datautils
from joybox import text

# Metadata entry class
class MetadataEntry(assets.MetadataAssets):

    # Game description
    def get_description(self, default_value = None):
        return self.get_value(config.METADATA_KEY_DESCRIPTION, default_value)
    # Store a list of lines as given; a string is cleaned, wrapped and de-duplicated into lines first
    def set_description(self, value):
        if isinstance(value, list):
            self.set_value(config.METADATA_KEY_DESCRIPTION, value)
        elif isinstance(value, str):
            cleaned_text = text.clean_web_text(value)
            lines = text.wrap_text_to_lines(cleaned_text)
            lines = datautils.deduplicate_adjacent_lines(lines)
            self.set_value(config.METADATA_KEY_DESCRIPTION, lines)

    # Game url
    def get_url(self, default_value = None):
        return self.get_value(config.METADATA_KEY_URL, default_value)
    # Store the game's store or info page URL
    def set_url(self, value):
        self.set_value(config.METADATA_KEY_URL, value)

    # Game genre
    def get_genre(self, default_value = None):
        return self.get_value(config.METADATA_KEY_GENRE, default_value)
    # Store the game's genre
    def set_genre(self, value):
        self.set_value(config.METADATA_KEY_GENRE, value)

    # Game coop
    def get_coop(self, default_value = None):
        return self.get_value(config.METADATA_KEY_COOP, default_value)
    # Store the game's co-op flag
    def set_coop(self, value):
        self.set_value(config.METADATA_KEY_COOP, value)

    # Game playable
    def get_playable(self, default_value = None):
        return self.get_value(config.METADATA_KEY_PLAYABLE, default_value)
    # Store the game's playable flag
    def set_playable(self, value):
        self.set_value(config.METADATA_KEY_PLAYABLE, value)

    # Game developer
    def get_developer(self, default_value = None):
        return self.get_value(config.METADATA_KEY_DEVELOPER, default_value)
    # Store the game's developer
    def set_developer(self, value):
        self.set_value(config.METADATA_KEY_DEVELOPER, value)

    # Game publisher
    def get_publisher(self, default_value = None):
        return self.get_value(config.METADATA_KEY_PUBLISHER, default_value)
    # Store the game's publisher
    def set_publisher(self, value):
        self.set_value(config.METADATA_KEY_PUBLISHER, value)

    # Game players
    def get_players(self, default_value = None):
        return self.get_value(config.METADATA_KEY_PLAYERS, default_value)
    # Store the game's player count
    def set_players(self, value):
        self.set_value(config.METADATA_KEY_PLAYERS, value)

    # Game release
    def get_release(self, default_value = None):
        return self.get_value(config.METADATA_KEY_RELEASE, default_value)
    # Store the game's release date
    def set_release(self, value):
        self.set_value(config.METADATA_KEY_RELEASE, value)

    # Check if missing data
    def is_missing_data(self, keys_to_check):
        for key_to_check in keys_to_check:
            if not self.is_key_set(key_to_check):
                return True
            if self.is_key_set(key_to_check) and self.get_value(key_to_check) == "":
                return True
        return False
