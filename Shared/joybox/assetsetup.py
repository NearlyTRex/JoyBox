# Local imports
from joybox import config
from joybox import environment
from joybox import fileops
from joybox import logger
from joybox import paths
from joybox import pegasuslogos
from joybox import runoptions
from joybox import symlinks

# Symlink each category's locker asset directories into the Pegasus metadata tree, creating missing
# sources, then create the platform logos the Pegasus theme is missing; False at the first failed link
# or when a logo could not be made
def setup_assets(flags = runoptions.CallFlags()):
    for game_category in config.Category.members():
        for game_subcategory in config.subcategory_map[game_category]:
            logger.log_info("Creating asset symlinks for %s - %s ..." % (game_category, game_subcategory))
            success = link_subcategory_assets(
                game_category,
                game_subcategory,
                flags = flags)
            if not success:
                return False
    logger.log_info("Creating missing Pegasus platform logos ...")
    return pegasuslogos.setup_logos(flags = flags)

# Symlink each asset type's locker directory into the subcategory's Pegasus metadata; False at the first failure
def link_subcategory_assets(game_category, game_subcategory, flags = runoptions.CallFlags()):
    for asset_type in config.AssetType.members():

        # Get directories
        source_dir = environment.get_locker_gaming_asset_dir(game_category, game_subcategory, asset_type)
        dest_dir = environment.get_game_pegasus_metadata_asset_dir(game_category, game_subcategory, asset_type)
        dest_parent_dir = paths.get_directory_parent(dest_dir)

        # Create source dir if it doesn't exist
        if not paths.does_path_exist(source_dir):
            fileops.make_directory(
                src = source_dir,
                flags = flags)

        # Make new symlink
        success = symlinks.create_symlink(
            src = source_dir,
            dest = dest_dir,
            cwd = dest_parent_dir,
            flags = flags)
        if not success:
            return False
    return True
