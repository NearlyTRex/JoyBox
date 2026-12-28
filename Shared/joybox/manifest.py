# Imports
import functools

# Local imports
from joybox import containers
from joybox import programs
from joybox import runoptions
from joybox import savefolders
from joybox import serialization
from joybox import storepaths
from joybox import strings

# Store name the manifest uses for Steam
STEAM_STORE_NAME = "steam"

# True when a "when" condition covers a Windows or DOS copy from the store the manifest calls
# store_name: Windows/DOS under that store or none, or that store with no OS
def is_windows_save_condition(when_info, store_name = None):
    when_os = when_info["os"] if "os" in when_info else ""
    when_store = when_info["store"] if "store" in when_info else ""
    if when_store and when_store != store_name:
        return False
    if when_os in ("windows", "dos"):
        return True
    return when_os == "" and when_store != ""

# Manifest entry
class ManifestEntry:

    # Constructor
    def __init__(self, manifest_data):
        self.manifest_data = manifest_data

    # Tokenized save paths under base_path for the Windows and DOS file entries of the store the
    # manifest calls store_name; Steam's when the entry has none for that store, as it often
    # documents only the Steam release
    def get_paths(self, base_path, store_name = None):
        paths = self._get_store_paths(base_path, store_name)
        if not paths and store_name != STEAM_STORE_NAME:
            paths = self._get_store_paths(base_path, STEAM_STORE_NAME)
        return paths

    # Tokenized save paths under base_path for the Windows and DOS file entries of store_name only
    def _get_store_paths(self, base_path, store_name):
        paths = []
        if "files" not in self.manifest_data:
            return paths
        for path_location, path_info in self.manifest_data["files"].items():
            if "when" not in path_info:
                continue
            for when_info in path_info["when"]:
                if is_windows_save_condition(when_info, store_name):
                    paths.append(storepaths.create_tokenized_path(path_location, base_path))
        return paths

    # Tokenized save paths of the Windows and DOS file entries of every store
    def get_all_paths(self):
        return [
            storepaths.create_tokenized_path(path_location)
            for path_location, path_info in self.manifest_data.get("files", {}).items()
            if any(is_windows_save_condition(when_info, when_info.get("store")) for when_info in path_info.get("when", []))]

    # Registry keys the entry lists; empty when it has none
    def get_keys(self):
        keys = []
        if "registry" in self.manifest_data:
            for key in self.manifest_data["registry"]:
                keys.append(key)
        return keys

    # First installDir name the entry lists; None when it has none
    def get_install_dir(self):
        if "installDir" in self.manifest_data:
            for key in self.manifest_data["installDir"]:
                return key
        return None

# Ludusavi game manifest, keyed by game name
class Manifest:

    # Constructor
    def __init__(self, manifest = None):
        self.manifest = {}
        self.shared_folders = None
        if manifest:
            self.manifest = manifest

    # Read the Ludusavi manifest YAML from the tool path the config names
    def load(self, flags = runoptions.CallFlags()):
        self.manifest = serialization.read_yaml_file(
            src = programs.get_tool_path_config_value("LudusaviManifest", "yaml"),
            flags = flags)
        self.shared_folders = None

    # Profile folders several games keep saves in, as savefolders finds them, worked out on first
    # use; None when there are no games to tell from
    def get_shared_folders(self):
        if self.shared_folders is None and self.manifest:
            self.shared_folders = savefolders.find_shared_folders(
                ManifestEntry(manifest_entry).get_all_paths() for manifest_entry in self.manifest.values())
        return self.shared_folders

    # Closest highly similar game name in the manifest; None when nothing matches
    def find_entry_by_name(self, name):
        search_results = []
        for manifest_name, manifest_entry in self.manifest.items():
            if strings.are_strings_highly_similar(manifest_name, name):
                search_result = containers.SearchResult()
                search_result.set_title(manifest_name)
                search_result.set_relevance(strings.get_string_similarity_ratio(name, manifest_name))
                search_result.set_result_data(manifest_entry)
                search_results.append(search_result)
        for search_result in sorted(search_results, key=lambda x: x.get_relevance(), reverse = True):
            return ManifestEntry(search_result.get_result_data())
        return None

    # Find entry by steam id
    def find_entry_by_steamid(self, steamid):
        for manifest_entry in self.manifest.values():
            if "steam" not in manifest_entry:
                continue
            if "id" not in manifest_entry["steam"]:
                continue
            if int(manifest_entry["steam"]["id"]) == int(steamid):
                return ManifestEntry(manifest_entry)
        return None

    # Find entry by gog id
    def find_entry_by_gogid(self, gogid):
        for manifest_entry in self.manifest.values():
            if "gog" not in manifest_entry:
                continue
            if "id" not in manifest_entry["gog"]:
                continue
            if int(manifest_entry["gog"]["id"]) == int(gogid):
                return ManifestEntry(manifest_entry)
        return None

# Get the manifest instance the process shares, built on first use
@functools.cache
def get_manifest_instance():
    return Manifest()
