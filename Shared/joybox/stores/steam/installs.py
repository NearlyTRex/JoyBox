# Where Steam keeps an installed app: its library, folder and Proton prefix.

# Imports
import re

# Local imports
from joybox import config
from joybox import logger
from joybox import paths
from joybox import runoptions
from joybox import serialization
from joybox.stores.steam import appinfo

# The Proton wine prefix for an app under a Steam install dir (steamapps/compatdata/<appid>/pfx)
def get_steam_prefix_dir(install_dir, appid):
    return paths.join_paths(install_dir, "steamapps", "compatdata", appid, "pfx")

# The appmanifest_<appid>.acf path Steam writes under steamapps once an app is installed
def get_steam_manifest_file(install_dir, appid):
    return paths.join_paths(install_dir, "steamapps", f"appmanifest_{appid}.acf")

# The quoted values of a key in one of Steam's text files, in order; [] when there is no such file
def read_steam_values(src, key):
    if not paths.is_path_file(src):
        return []
    text = serialization.read_text_file(src) or ""
    return [value.replace("\\\\", "\\") for value in re.findall(r'"%s"\s+"([^"]*)"' % re.escape(key), text)]

# The Steam library holding the app's manifest, and with it the app and its Proton prefix; the install dir when none does
def find_library_dir(install_dir, appid):
    libraries_file = paths.join_paths(install_dir, "steamapps", "libraryfolders.vdf")
    for library_dir in [install_dir] + read_steam_values(libraries_file, "path"):
        if paths.is_path_file(get_steam_manifest_file(library_dir, appid)):
            return library_dir
    return install_dir

# What Steam's own files tell of the apps it has installed
class SteamInstalls(appinfo.SteamAppInfo):

    ############################################################
    # Installed
    ############################################################

    # Check if installed
    def is_installed(
        self,
        identifier,
        flags = runoptions.CallFlags()):

        # Check identifier
        if not self.is_valid_install_identifier(identifier):
            logger.log_warning("Install identifier '%s' was not valid" % identifier)
            return False

        # Check for manifest in any library
        library_dir = find_library_dir(self.get_install_dir(), identifier)
        return paths.is_path_file(get_steam_manifest_file(library_dir, identifier))

    # Folder the app's manifest names, in whichever Steam library holds the manifest; empty when not installed
    def get_installed_game_dir(self, identifier):
        library_dir = find_library_dir(self.get_install_dir(), identifier)
        for folder in read_steam_values(get_steam_manifest_file(library_dir, identifier), "installdir"):
            return paths.join_paths(library_dir, "steamapps", "common", folder)
        return ""

    # Where an installed game's saves go back to, by root token; empty unless its JSON records that
    # Steam Cloud keeps none of them. The Proton prefix is left out for a game with a Linux version,
    # told by having neither a prefix nor a Windows program
    def get_save_restore_dirs(self, identifier, cloud_saves = None):
        if cloud_saves not in (config.CloudSaveType.NONE.lower(), config.CloudSaveType.CONFIG.lower()):
            logger.log_info("Steam Cloud may keep this game's saves, so none are restored")
            return {}
        install_dir = self.get_installed_game_dir(identifier)
        if not paths.is_path_directory(install_dir):
            return {}
        restore_dirs = {config.TOKEN_GAME_INSTALL_DIR: install_dir}
        prefix_dir = get_steam_prefix_dir(find_library_dir(self.get_install_dir(), identifier), identifier)
        if paths.is_path_directory(prefix_dir) or paths.build_file_list_by_extensions(install_dir, extensions = [".exe"]):
            users_dir = paths.join_paths(prefix_dir, "drive_c", "users")
            restore_dirs[config.TOKEN_USER_PROFILE_DIR] = paths.join_paths(users_dir, "steamuser")
            restore_dirs[config.TOKEN_USER_PUBLIC_DIR] = paths.join_paths(users_dir, "Public")
        return restore_dirs
