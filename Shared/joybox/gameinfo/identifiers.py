# Imports

# Local imports
from joybox.gameinfo import files
from joybox import stores

# The store a game belongs to and the identifier each store action knows it by
class GameInfoIdentifiers(files.GameInfoFiles):

    # JSON key of the store that sells the game's platform; None when no store does
    def get_main_store_key(self):
        store_obj = stores.get_store_by_platform(self.get_platform())
        if store_obj:
            return store_obj.get_key()
        return None

    # Type of the store that sells the game's platform; None when no store does
    def get_main_store_type(self):
        store_obj = stores.get_store_by_platform(self.get_platform())
        if store_obj:
            return store_obj.get_type()
        return None

    # Where the platform's store installs games, from the settings; None when no store does
    def get_main_store_install_dir(self):
        store_obj = stores.get_store_by_platform(self.get_platform())
        if store_obj:
            return store_obj.get_install_dir()
        return None

    # The store value identifying the game when fetching its store info; None without a store
    def get_store_info_identifier(self):
        store_obj = stores.get_store_by_platform(self.get_platform())
        if store_obj:
            return self.get_subvalue(store_obj.get_key(), store_obj.get_info_identifier_key())
        return None

    # The store value identifying the game when installing it; None without a store
    def get_store_install_identifier(self):
        store_obj = stores.get_store_by_platform(self.get_platform())
        if store_obj:
            return self.get_subvalue(store_obj.get_key(), store_obj.get_install_identifier_key())
        return None

    # The store value identifying the game when launching it; None without a store
    def get_store_launch_identifier(self):
        store_obj = stores.get_store_by_platform(self.get_platform())
        if store_obj:
            return self.get_subvalue(store_obj.get_key(), store_obj.get_launch_identifier_key())
        return None

    # The store value identifying the game when downloading it; None without a store
    def get_store_download_identifier(self):
        store_obj = stores.get_store_by_platform(self.get_platform())
        if store_obj:
            return self.get_subvalue(store_obj.get_key(), store_obj.get_download_identifier_key())
        return None

    # The store value identifying the game when looking up its artwork; None without a store
    def get_store_asset_identifier(self):
        store_obj = stores.get_store_by_platform(self.get_platform())
        if store_obj:
            return self.get_subvalue(store_obj.get_key(), store_obj.get_asset_identifier_key())
        return None

    # The store value identifying the game when collecting its metadata; None without a store
    def get_store_metadata_identifier(self):
        store_obj = stores.get_store_by_platform(self.get_platform())
        if store_obj:
            return self.get_subvalue(store_obj.get_key(), store_obj.get_metadata_identifier_key())
        return None

    # The store value identifying the game in its store page url; None without a store
    def get_store_page_identifier(self):
        store_obj = stores.get_store_by_platform(self.get_platform())
        if store_obj:
            return self.get_subvalue(store_obj.get_key(), store_obj.get_page_identifier_key())
        return None
