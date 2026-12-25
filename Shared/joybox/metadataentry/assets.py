# Imports

# Local imports
from joybox import config
from joybox.metadataentry import record
from joybox import environment
from joybox import gamenaming
from joybox import paths

# Metadata key holding each asset type's path
asset_metadata_keys = {
    config.AssetType.BACKGROUND: config.METADATA_KEY_BACKGROUND,
    config.AssetType.BOXBACK: config.METADATA_KEY_BOXBACK,
    config.AssetType.BOXFRONT: config.METADATA_KEY_BOXFRONT,
    config.AssetType.LABEL: config.METADATA_KEY_LABEL,
    config.AssetType.SCREENSHOT: config.METADATA_KEY_SCREENSHOT,
    config.AssetType.VIDEO: config.METADATA_KEY_VIDEO,
}

# The paths to a game's artwork and video among its metadata
class MetadataAssets(record.MetadataRecord):

    # Game background
    def get_background(self, default_value = None):
        return self.get_value(config.METADATA_KEY_BACKGROUND, default_value)
    # Store the game's background asset path
    def set_background(self, value):
        self.set_value(config.METADATA_KEY_BACKGROUND, value)

    # Game box back
    def get_boxback(self, default_value = None):
        return self.get_value(config.METADATA_KEY_BOXBACK, default_value)
    # Store the game's box back asset path
    def set_boxback(self, value):
        self.set_value(config.METADATA_KEY_BOXBACK, value)

    # Game box front
    def get_boxfront(self, default_value = None):
        return self.get_value(config.METADATA_KEY_BOXFRONT, default_value)
    # Store the game's box front asset path
    def set_boxfront(self, value):
        self.set_value(config.METADATA_KEY_BOXFRONT, value)

    # Game label
    def get_label(self, default_value = None):
        return self.get_value(config.METADATA_KEY_LABEL, default_value)
    # Store the game's label asset path
    def set_label(self, value):
        self.set_value(config.METADATA_KEY_LABEL, value)

    # Game screenshot
    def get_screenshot(self, default_value = None):
        return self.get_value(config.METADATA_KEY_SCREENSHOT, default_value)
    # Store the game's screenshot asset path
    def set_screenshot(self, value):
        self.set_value(config.METADATA_KEY_SCREENSHOT, value)

    # Game video
    def get_video(self, default_value = None):
        return self.get_value(config.METADATA_KEY_VIDEO, default_value)
    # Store the game's video asset path
    def set_video(self, value):
        self.set_value(config.METADATA_KEY_VIDEO, value)

    # Point each asset key at the locker asset file when it exists, and drop the key when it does not
    def sync_assets(self):
        for asset_type in config.AssetType.members():
            game_asset_string = gamenaming.derive_game_asset_path_from_name(
                game_name = self.get_game(),
                asset_type = asset_type)
            game_asset_file = environment.get_locker_gaming_asset_file(
                game_category = self.get_category(),
                game_subcategory = self.get_subcategory(),
                game_name = self.get_game(),
                asset_type = asset_type)
            game_metadata_key = asset_metadata_keys[asset_type]
            if paths.is_path_file(game_asset_file):
                self.set_value(game_metadata_key, game_asset_string)
            else:
                if self.is_key_set(game_metadata_key):
                    self.delete_value(game_metadata_key)
