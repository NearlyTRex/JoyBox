# Imports

# Local imports
from joybox import config
from joybox.gameinfo import identifiers

# What a game's JSON records about it in its store
class GameInfoStore(identifiers.GameInfoIdentifiers):

    # The store's app id for the game, under the given store key or the platform's own store
    def get_store_appid(self, store_key = None):
        return self.get_subvalue(store_key if store_key else self.get_main_store_key(), config.JSON_KEY_STORE_APPID)
    # Store the app id under the given store key or the platform's own store, in memory only
    def set_store_appid(self, value, store_key = None):
        self.set_subvalue(store_key if store_key else self.get_main_store_key(), config.JSON_KEY_STORE_APPID, value)

    # The store's internal app name for the game, under the given or platform store key
    def get_store_appname(self, store_key = None):
        return self.get_subvalue(store_key if store_key else self.get_main_store_key(), config.JSON_KEY_STORE_APPNAME)
    # Store the internal app name under the given or platform store key, in memory only
    def set_store_appname(self, value, store_key = None):
        self.set_subvalue(store_key if store_key else self.get_main_store_key(), config.JSON_KEY_STORE_APPNAME, value)

    # The game's store page link, under the given or platform store key
    def get_store_appurl(self, store_key = None):
        return self.get_subvalue(store_key if store_key else self.get_main_store_key(), config.JSON_KEY_STORE_APPURL)
    # Store the store page link under the given or platform store key, in memory only
    def set_store_appurl(self, value, store_key = None):
        self.set_subvalue(store_key if store_key else self.get_main_store_key(), config.JSON_KEY_STORE_APPURL, value)

    # The store build branch the game tracks, under the given or platform store key
    def get_store_branchid(self, store_key = None):
        return self.get_subvalue(store_key if store_key else self.get_main_store_key(), config.JSON_KEY_STORE_BRANCHID)
    # Store the build branch under the given or platform store key, in memory only
    def set_store_branchid(self, value, store_key = None):
        self.set_subvalue(store_key if store_key else self.get_main_store_key(), config.JSON_KEY_STORE_BRANCHID, value)

    # When the store's current build of the game was published, under the given or platform store key
    def get_store_builddate(self, store_key = None):
        return self.get_subvalue(store_key if store_key else self.get_main_store_key(), config.JSON_KEY_STORE_BUILDDATE)
    # Store the build publish date under the given or platform store key, in memory only
    def set_store_builddate(self, value, store_key = None):
        self.set_subvalue(store_key if store_key else self.get_main_store_key(), config.JSON_KEY_STORE_BUILDDATE, value)

    # The store's identifier for the game's current build, under the given or platform store key
    def get_store_buildid(self, store_key = None):
        return self.get_subvalue(store_key if store_key else self.get_main_store_key(), config.JSON_KEY_STORE_BUILDID)
    # Store the current build identifier under the given or platform store key, in memory only
    def set_store_buildid(self, value, store_key = None):
        self.set_subvalue(store_key if store_key else self.get_main_store_key(), config.JSON_KEY_STORE_BUILDID, value)

    # The game's title as the store lists it, under the given or platform store key
    def get_store_name(self, store_key = None):
        return self.get_subvalue(store_key if store_key else self.get_main_store_key(), config.JSON_KEY_STORE_NAME)
    # Store the store's title for the game under the given or platform store key, in memory only
    def set_store_name(self, value, store_key = None):
        self.set_subvalue(store_key if store_key else self.get_main_store_key(), config.JSON_KEY_STORE_NAME, value)

    # The controller support level the store reports, under the given or platform store key
    def get_store_controller_support(self, store_key = None):
        return self.get_subvalue(store_key if store_key else self.get_main_store_key(), config.JSON_KEY_STORE_CONTROLLER_SUPPORT)
    # Store the reported controller support under the given or platform store key, in memory only
    def set_store_controller_support(self, value, store_key = None):
        self.set_subvalue(store_key if store_key else self.get_main_store_key(), config.JSON_KEY_STORE_CONTROLLER_SUPPORT, value)

    # What the store's cloud keeps of the game, a CloudSaveType value, under the given or platform store key; None when not recorded
    def get_store_cloud_saves(self, store_key = None):
        return self.get_subvalue(store_key if store_key else self.get_main_store_key(), config.JSON_KEY_STORE_CLOUD_SAVES)

    # The folder name the store installs the game under, under the given or platform store key
    def get_store_installdir(self, store_key = None):
        return self.get_subvalue(store_key if store_key else self.get_main_store_key(), config.JSON_KEY_STORE_INSTALLDIR)
    # Store the install folder name under the given or platform store key, in memory only
    def set_store_installdir(self, value, store_key = None):
        self.set_subvalue(store_key if store_key else self.get_main_store_key(), config.JSON_KEY_STORE_INSTALLDIR, value)

    # Paths the game keeps data in, such as saves, under the store key; empty when unset
    def get_store_paths(self, store_key = None):
        return self.get_subvalue(store_key if store_key else self.get_main_store_key(), config.JSON_KEY_STORE_PATHS, [])
    # Store the game's data paths under the given or platform store key, in memory only
    def set_store_paths(self, value, store_key = None):
        self.set_subvalue(store_key if store_key else self.get_main_store_key(), config.JSON_KEY_STORE_PATHS, value)

    # Product keys recorded for the game under the store key; empty when unset
    def get_store_keys(self, store_key = None):
        return self.get_subvalue(store_key if store_key else self.get_main_store_key(), config.JSON_KEY_STORE_KEYS, [])
    # Store the product keys under the given or platform store key, in memory only
    def set_store_keys(self, value, store_key = None):
        self.set_subvalue(store_key if store_key else self.get_main_store_key(), config.JSON_KEY_STORE_KEYS, value)
