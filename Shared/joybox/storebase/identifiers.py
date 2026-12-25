# Imports

# Local imports
from joybox import config
from joybox.storebase import identity

# The identifiers a store knows its games by, one per use, and whether a value is one
class StoreIdentifiers(identity.StoreIdentity):

    ############################################################
    # Identifiers
    ############################################################

    # Json key that identifies a game for this lookup type; None when the store has none
    def get_identifier_key(self, identifier_type):
        return self.get_identifier_keys().get(identifier_type)

    # Json key identifying a game when fetching its store info
    def get_info_identifier_key(self):
        return self.get_identifier_key(config.StoreIdentifierType.INFO)

    # Json key identifying a game when installing it
    def get_install_identifier_key(self):
        return self.get_identifier_key(config.StoreIdentifierType.INSTALL)

    # Json key identifying a game when launching it
    def get_launch_identifier_key(self):
        return self.get_identifier_key(config.StoreIdentifierType.LAUNCH)

    # Json key identifying a game when downloading it
    def get_download_identifier_key(self):
        return self.get_identifier_key(config.StoreIdentifierType.DOWNLOAD)

    # Json key identifying a game when looking up its artwork
    def get_asset_identifier_key(self):
        return self.get_identifier_key(config.StoreIdentifierType.ASSET)

    # Json key identifying a game when collecting its metadata
    def get_metadata_identifier_key(self):
        return self.get_identifier_key(config.StoreIdentifierType.METADATA)

    # Json key identifying a game when building its store page url
    def get_page_identifier_key(self):
        return self.get_identifier_key(config.StoreIdentifierType.PAGE)

    # True for any non-empty string; stores override per lookup type
    def is_valid_identifier(self, identifier):
        return isinstance(identifier, str) and len(identifier) > 0

    # Whether the value can look up store info; any non-empty string in the base
    def is_valid_info_identifier(self, identifier):
        return self.is_valid_identifier(identifier)

    # Whether the value can install a game; any non-empty string in the base
    def is_valid_install_identifier(self, identifier):
        return self.is_valid_identifier(identifier)

    # Whether the value can launch a game; any non-empty string in the base
    def is_valid_launch_identifier(self, identifier):
        return self.is_valid_identifier(identifier)

    # Whether the value can download a game; any non-empty string in the base
    def is_valid_download_identifier(self, identifier):
        return self.is_valid_identifier(identifier)

    # Whether the value can look up artwork; any non-empty string in the base
    def is_valid_asset_identifier(self, identifier):
        return self.is_valid_identifier(identifier)

    # Whether the value can look up metadata; any non-empty string in the base
    def is_valid_metadata_identifier(self, identifier):
        return self.is_valid_identifier(identifier)

    # Whether the value can build a store page url; any non-empty string in the base
    def is_valid_page_identifier(self, identifier):
        return self.is_valid_identifier(identifier)
