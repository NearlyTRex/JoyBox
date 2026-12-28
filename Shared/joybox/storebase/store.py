# Imports
import dataclasses
import types
import os
import os.path

# Local imports
from joybox import config
from joybox import runoptions
from joybox import savefolders
from joybox.storebase import signin
from joybox.storebase import web
from joybox import command
from joybox import logger
from joybox import backup
from joybox import jsondata
from joybox import paths
from joybox import strings
from joybox import manifest
from joybox import storepaths
from joybox import environment
from joybox import fileops
from joybox import serialization
from joybox import webfetch
from joybox import metadataassetcollector
from joybox import metadatacollector

# Where store pages embed their YouTube videos
YOUTUBE_EMBED_URL = "https://www.youtube.com/embed"

# Identifier keys of a store that knows its games only by name
NAME_IDENTIFIER_KEYS = types.MappingProxyType({
    config.StoreIdentifierType.INFO: config.JSON_KEY_STORE_NAME,
    config.StoreIdentifierType.INSTALL: config.JSON_KEY_STORE_NAME,
    config.StoreIdentifierType.LAUNCH: config.JSON_KEY_STORE_NAME,
    config.StoreIdentifierType.DOWNLOAD: config.JSON_KEY_STORE_NAME,
    config.StoreIdentifierType.ASSET: config.JSON_KEY_STORE_NAME,
    config.StoreIdentifierType.METADATA: config.JSON_KEY_STORE_NAME,
    config.StoreIdentifierType.PAGE: config.JSON_KEY_STORE_NAME,
})

# Where a store's download goes: a folder, the name of the archive made there, and whether
# the folder is emptied first
@dataclasses.dataclass(frozen = True)
class DownloadOutput:
    folder: str
    name: str | None = None
    clean: bool = False

# Replace the general save folders, store install dir and user id in a path with their tokens
def convert_to_tokenized_path(
    path,
    store_type = None,
    store_user_id = None):

    # Replace tokens
    path = path.replace(paths.join_paths(config.SaveType.GENERAL, config.COMPUTER_FOLDER_GAMEDATA), config.TOKEN_GAME_INSTALL_DIR)
    path = path.replace(paths.join_paths(config.SaveType.GENERAL, config.COMPUTER_FOLDER_PUBLIC), config.TOKEN_USER_PUBLIC_DIR)
    path = path.replace(paths.join_paths(config.SaveType.GENERAL, config.COMPUTER_FOLDER_REGISTRY), config.TOKEN_USER_REGISTRY_DIR)
    if store_type:
        path = path.replace(paths.join_paths(config.SaveType.GENERAL, config.COMPUTER_FOLDER_STORE, store_type), config.TOKEN_STORE_INSTALL_DIR)
    if store_user_id:
        path = path.replace(store_user_id, config.TOKEN_STORE_USER_ID)
    path = path.replace(config.SaveType.GENERAL.val(), config.TOKEN_USER_PROFILE_DIR)

    # Return path
    return paths.normalize_file_path(path)

# Expand path tokens back into the general save folders, store install dir and user id
def convert_from_tokenized_path(
    path,
    store_type = None,
    store_user_id = None):

    # Replace tokens
    path = path.replace(config.TOKEN_GAME_INSTALL_DIR, paths.join_paths(config.SaveType.GENERAL, config.COMPUTER_FOLDER_GAMEDATA))
    path = path.replace(config.TOKEN_USER_PUBLIC_DIR, paths.join_paths(config.SaveType.GENERAL, config.COMPUTER_FOLDER_PUBLIC))
    path = path.replace(config.TOKEN_USER_REGISTRY_DIR, paths.join_paths(config.SaveType.GENERAL, config.COMPUTER_FOLDER_REGISTRY))
    if store_type:
        path = path.replace(config.TOKEN_STORE_INSTALL_DIR, paths.join_paths(config.SaveType.GENERAL, config.COMPUTER_FOLDER_STORE, store_type))
    if store_user_id:
        path = path.replace(config.TOKEN_STORE_USER_ID, store_user_id)
    path = path.replace(config.TOKEN_USER_PROFILE_DIR, config.SaveType.GENERAL.val())

    # Return path
    return paths.normalize_file_path(path)

# Copies of a path with each AppData base it contains swapped for each of that base's configured variants
def get_appdata_path_variants(path):
    variants = []
    for appdata_base, appdata_variants in config.appdata_variants.items():
        if appdata_base in path:
            for appdata_variant in appdata_variants:
                variants.append(path.replace(appdata_base, appdata_variant))
    return variants

# Save paths raised to the highest folder safe to archive, told from the manifest's other games;
# unchanged when no manifest is loaded
def _raise_save_paths(save_paths, game_names):
    shared_folders = manifest.get_manifest_instance().get_shared_folders()
    if shared_folders is None:
        return save_paths
    return savefolders.raise_save_paths(save_paths, game_names, shared_folders)

# Base store
class StoreBase(signin.StoreSignIn, web.StoreWebMixin):

    # A store that sets this takes videos from the YouTube embed on the game page, found
    # from this base url, and looks up only box fronts and videos
    PAGE_VIDEO_BASE_URL = None
    PAGE_VIDEO_ENDS_WITH = ""

    ############################################################
    # Versions
    ############################################################

    # Build id from the game's latest store json; None when it cannot be fetched
    def get_latest_version(
        self,
        identifier,
        branch = None,
        flags = runoptions.CallFlags()):

        # Get latest jsondata
        latest_jsondata = self.get_latest_jsondata(
            identifier = identifier,
            branch = branch,
            flags = flags)
        if not latest_jsondata:
            return None

        # Return version
        return latest_jsondata.get_value(config.JSON_KEY_STORE_BUILDID)

    ############################################################
    # Page
    ############################################################

    # Store page url for a game; None in the base
    def get_latest_url(
        self,
        identifier,
        flags = runoptions.CallFlags()):
        del identifier, flags

    ############################################################
    # Purchases
    ############################################################

    # Get purchases cache directory
    def get_purchases_cache_dir(self):
        cache_dir = environment.get_cache_purchases_dir()
        fileops.make_directory(src = cache_dir)
        return cache_dir

    # Purchase dicts saved in cache_file when it is under a day old and holds a list of
    # dicts; None otherwise. store_label names the store in the log
    def read_purchases_cache(self, cache_file, store_label, flags = runoptions.CallFlags()):

        # Check if cache exists and is recent (less than 24 hours old)
        if not paths.does_path_exist(cache_file):
            return None
        cache_age_hours = paths.get_file_age_in_hours(cache_file)
        if cache_age_hours >= 24:
            return None
        if flags.verbose:
            logger.log_info("Using cached %s purchases data (%.1f hours old)" % (store_label, cache_age_hours))

        # Load from cache
        cached_data = serialization.read_json_file(
            src = cache_file,
            flags = flags.having(exit_on_failure = False))
        if isinstance(cached_data, list) and all(isinstance(entry, dict) for entry in cached_data):
            return cached_data
        if flags.verbose:
            logger.log_warning("Failed to load %s cache, will fetch fresh data" % store_label)
        return None

    # Save purchase data to cache_file in cache_dir, logging the outcome when verbose
    def write_purchases_cache(
        self,
        cache_dir,
        cache_file,
        purchases_data,
        store_label,
        flags = runoptions.CallFlags()):
        fileops.make_directory(cache_dir, flags = flags.having(exit_on_failure = False))
        success = serialization.write_json_file(
            src = cache_file,
            json_data = purchases_data,
            flags = flags.having(exit_on_failure = False))
        if success and flags.verbose:
            logger.log_info("Saved %s purchases data to cache" % store_label)
        elif not success and flags.verbose:
            logger.log_warning("Failed to save %s cache" % store_label)

    # Wrap each purchase dict as a JsonData for the store's platform
    def make_purchases(self, purchases_data):
        return [
            jsondata.JsonData(json_data = purchase_data, json_platform = self.get_platform())
            for purchase_data in purchases_data
        ]

    # Games the account owns, from the store; empty in the base
    def get_latest_purchases(
        self,
        flags = runoptions.CallFlags()) -> list | None:
        del flags
        return []

    ############################################################
    # Json
    ############################################################

    # Store json for this platform with empty paths and keys and the default build id
    def create_default_jsondata(self):
        json_data = jsondata.JsonData({}, self.get_platform())
        json_data.set_value(config.JSON_KEY_STORE_PATHS, [])
        json_data.set_value(config.JSON_KEY_STORE_KEYS, [])
        json_data.set_value(config.JSON_KEY_STORE_BUILDID, config.DEFAULT_BUILDID)
        return json_data

    # Ludusavi manifest entries for the game, each with the base path its save paths are rooted at;
    # the entry named by the identifier in the base, None when there is none
    def get_manifest_matches(self, json_data, identifier) -> list[tuple[manifest.ManifestEntry | None, str | None]]:
        del json_data
        manifest_entry = manifest.get_manifest_instance().find_entry_by_name(name = identifier)
        return [(manifest_entry, config.TOKEN_GAME_INSTALL_DIR)]

    # Merge the manifest matches' save paths and keys into the store's own, raise the paths and
    # drop unrooted, catch-all, store install dir and store user id ones; returns the json sorted
    def augment_jsondata(
        self,
        json_data,
        identifier,
        flags = runoptions.CallFlags()):

        # Get existing paths and keys
        del flags
        game_paths = list(json_data.get_value(config.JSON_KEY_STORE_PATHS))
        game_keys = list(json_data.get_value(config.JSON_KEY_STORE_KEYS))

        # Augment by manifest
        for manifest_entry, base_path in self.get_manifest_matches(json_data, identifier):
            if manifest_entry:
                game_paths = list(set(game_paths).union(manifest_entry.get_paths(base_path, store_name = self.MANIFEST_STORE)))
                game_keys = list(set(game_keys).union(manifest_entry.get_keys()))

        # Remove invalid paths; a folder named after the game and the user id is the game's own, one named by the id alone may not be
        game_paths = _raise_save_paths(game_paths, [json_data.get_value(config.JSON_KEY_STORE_NAME), identifier])
        game_paths = [item for item in game_paths if storepaths.is_rooted_path(item)]
        game_paths = [item for item in game_paths if config.TOKEN_STORE_INSTALL_DIR not in item]
        game_paths = [item for item in game_paths if config.TOKEN_STORE_USER_ID not in item.split(config.OS_PATHSEP)]
        game_paths = [item for item in game_paths if not storepaths.is_catch_all_path(item)]

        # Remove duplicate paths
        game_paths = storepaths.merge_path_spellings(game_paths)

        # Save paths and keys
        json_data.set_value(config.JSON_KEY_STORE_PATHS, strings.sort_strings(game_paths))
        json_data.set_value(config.JSON_KEY_STORE_KEYS, strings.sort_strings(game_keys))
        return json_data

    # Store json from the store's own lookup, before augmenting; None when the store cannot
    # describe the game. The default json in the base
    def fetch_latest_jsondata(
        self,
        identifier,
        branch = None,
        flags = runoptions.CallFlags()) -> jsondata.JsonData | None:
        del identifier, branch, flags
        return self.create_default_jsondata()

    # Store json from fetch_latest_jsondata, augmented from the manifest; None for an invalid
    # info identifier or when the fetch fails
    def get_latest_jsondata(
        self,
        identifier,
        branch = None,
        flags = runoptions.CallFlags()):

        # Check identifier
        if not self.is_valid_info_identifier(identifier):
            logger.log_warning("Info identifier '%s' was not valid" % identifier)
            return None

        # Fetch jsondata
        json_data = self.fetch_latest_jsondata(
            identifier = identifier,
            branch = branch,
            flags = flags)
        if json_data is None:
            return None

        # Augment jsondata
        return self.augment_jsondata(
            json_data = json_data,
            identifier = identifier,
            flags = flags)

    ############################################################
    # Metadata
    ############################################################

    # Metadata gathered from every collector for the game; None for an invalid identifier
    def get_latest_metadata(
        self,
        identifier,
        flags = runoptions.CallFlags()):

        # Check identifier
        if not self.is_valid_metadata_identifier(identifier):
            logger.log_warning("Metadata identifier '%s' was not valid" % identifier)
            return None

        # Collect metadata entry
        return metadatacollector.collect_metadata_from_all(
            game_platform = self.get_platform(),
            game_name = identifier,
            keys_to_check = config.metadata_keys_downloadable,
            flags = flags)

    ############################################################
    # Assets
    ############################################################

    # Url of an artwork asset; None for an invalid identifier. Stores with a PAGE_VIDEO_BASE_URL
    # take box fronts from find_boxfront_url and videos from the game page, and look up nothing
    # else; the rest ask the asset collectors for any type
    def get_latest_asset_url(
        self,
        identifier,
        asset_type,
        game_name = None,
        flags = runoptions.CallFlags()):

        # Check identifier
        if not self.is_valid_asset_identifier(identifier):
            logger.log_warning("Asset identifier '%s' was not valid" % identifier)
            return None

        # Collect asset url
        if not self.PAGE_VIDEO_BASE_URL:
            return self.find_collected_asset_url(identifier, asset_type, game_name, flags)
        if asset_type == config.AssetType.BOXFRONT:
            return self.find_boxfront_url(identifier, game_name, flags)
        if asset_type == config.AssetType.VIDEO:
            return self.find_page_video_url(identifier, flags)
        return None

    # Url of an artwork asset found by the asset collectors, searched by game name or else the identifier
    def find_collected_asset_url(
        self,
        identifier,
        asset_type,
        game_name = None,
        flags = runoptions.CallFlags()):
        return metadataassetcollector.find_metadata_asset(
            game_platform = self.get_platform(),
            game_name = game_name if game_name else identifier,
            asset_type = asset_type,
            flags = flags)

    # Box front url for a store with a PAGE_VIDEO_BASE_URL; the asset collectors' in the base
    def find_boxfront_url(
        self,
        identifier,
        game_name = None,
        flags = runoptions.CallFlags()):
        return self.find_collected_asset_url(identifier, config.AssetType.BOXFRONT, game_name, flags)

    # The YouTube embed url on the game page, matched from PAGE_VIDEO_BASE_URL; None when there is none
    def find_page_video_url(
        self,
        page_url,
        flags = runoptions.CallFlags()):
        return webfetch.get_matching_url(
            url = page_url,
            base_url = self.PAGE_VIDEO_BASE_URL,
            match = webfetch.UrlMatch(YOUTUBE_EMBED_URL, self.PAGE_VIDEO_ENDS_WITH),
            flags = flags)

    ############################################################
    # Install
    ############################################################

    # Folder holding the files of the game the store installed; empty when the store cannot
    # tell, as in the base
    def get_installed_game_dir(self, identifier) -> str:
        del identifier
        return ""

    # Folders saves are put back into before a launch, by root token; empty when there is nowhere
    # to put them or the store restores its own, as in the base. cloud_saves is the CloudSaveType
    # value the game's JSON records
    def get_save_restore_dirs(self, identifier, cloud_saves = None) -> dict:
        del identifier, cloud_saves
        return {}

    # Check if installed
    def is_installed(
        self,
        identifier,
        flags = runoptions.CallFlags()) -> bool:
        del identifier, flags
        return False

    # Install a game through the store client; False in the base
    def install(
        self,
        identifier,
        flags = runoptions.CallFlags()) -> bool:
        del identifier, flags
        return False

    # Remove a game through the store client; False in the base
    def uninstall(
        self,
        identifier,
        flags = runoptions.CallFlags()) -> bool:
        del identifier, flags
        return False

    ############################################################
    # Launch
    ############################################################

    # Start a game through the store client; False in the base
    def launch(
        self,
        identifier,
        flags = runoptions.CallFlags()) -> bool:
        del identifier, flags
        return False

    ############################################################
    # Download
    ############################################################

    # Command prefix of the tool download fetches games with; empty in the base, which has none
    def get_download_tool_cmd(self) -> list | None:
        return []

    # The download tool command line that fetches the game into download_dir; None in the base
    def build_download_cmd(self, tool_cmd, identifier, download_dir):
        del tool_cmd, identifier, download_dir

    # Run the download command line built for download_dir; True when it exits cleanly
    def run_download_command(
        self,
        tool_cmd,
        identifier,
        download_dir,
        flags = runoptions.CallFlags()):
        code = command.run_returncode_command(
            cmd = self.build_download_cmd(tool_cmd, identifier, download_dir),
            flags = flags)
        return code == 0

    # Fetch the game with the download tool into a temp dir and archive it into output_dir; True
    # when output_dir ends up with files. False without a download tool or a valid identifier
    def download(
        self,
        identifier,
        output,
        branch = None,
        transfer_options = fileops.TransferOptions(),
        flags = runoptions.CallFlags()):
        del branch

        # Check identifier
        if not self.is_valid_download_identifier(identifier):
            logger.log_warning("Download identifier '%s' was not valid" % identifier)
            return False

        # Get download tool
        tool_cmd = self.get_download_tool_cmd()
        if not tool_cmd:
            return False

        # Download and archive
        return self.download_and_archive(
            fetch_func = lambda download_dir: self.run_download_command(
                tool_cmd, identifier, download_dir, flags = flags),
            output = output,
            transfer_options = transfer_options,
            flags = flags)

    # Run fetch_func(download_dir) in a temporary directory and archive what it fetched
    # into output_dir; True when the fetch succeeds and output_dir ends up with files
    def download_and_archive(
        self,
        fetch_func,
        output,
        transfer_options = fileops.TransferOptions(),
        flags = runoptions.CallFlags()):

        # Download into a temporary directory and archive it
        with fileops.temporary_directory(flags = flags) as tmp_dir_result:
            if not tmp_dir_result:
                return False
            if not fetch_func(tmp_dir_result):
                return False
            success = backup.archive_folder(
                tree = backup.TreePaths(tmp_dir_result, output.folder),
                output_name = output.name,
                clean_output = output.clean,
                transfer_options = transfer_options,
                flags = flags)
            if not success:
                return False

        # Check results
        return paths.does_directory_contain_files(output.folder)

    ############################################################
    # Paths
    ############################################################

    # Real locations for each path token: public dir, USERPROFILE and the store install dir; registry has none
    def build_path_translation_map(self, appid = None, appname = None):

        # Build translation map
        del appid, appname
        translation_map = {}

        # Add registry dir
        translation_map[config.TOKEN_USER_REGISTRY_DIR] = []

        # Add user public dir
        translation_map[config.TOKEN_USER_PUBLIC_DIR] = []
        translation_map[config.TOKEN_USER_PUBLIC_DIR].append("C:\\Users\\Public")

        # Add user profile dir
        translation_map[config.TOKEN_USER_PROFILE_DIR] = []
        if "USERPROFILE" in os.environ:
            translation_map[config.TOKEN_USER_PROFILE_DIR].append(os.environ["USERPROFILE"])

        # Add store install dir
        translation_map[config.TOKEN_STORE_INSTALL_DIR] = []
        translation_map[config.TOKEN_STORE_INSTALL_DIR].append(self.get_install_dir())

        # Return translation map
        return translation_map

    # The paths plus copies with each AppData base swapped for its configured variants
    def add_path_variants(self, path_list = None):

        # Copy the input
        new_paths = list(path_list) if path_list else []

        # Add AppData variants
        for path in sorted(new_paths):
            new_paths += get_appdata_path_variants(path)
        return new_paths
