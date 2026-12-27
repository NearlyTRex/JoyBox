# Local imports
from joybox import config, jsondata, manifest, storebase


###########################################################
# Augmenting from the manifest
#
# Manifest save paths decide what a snapshot backs up, so a path meant for
# another store's release, or one that covers a whole root, archives the
# wrong files.
###########################################################

def test_a_save_path_with_a_folder_nested_in_its_namesake_is_kept(monkeypatch):
    # Installs nest folders under the same name; the path is real, not a doubled join.
    class Entry:
        def get_paths(self, base_path, store_name = None):
            return [base_path + "/Saves/Saves/slot1"]
        def get_keys(self):
            return []

    class OneEntryManifest:
        def find_entry_by_name(self, name):
            return Entry()

    monkeypatch.setattr(storebase.store.manifest, "get_manifest_instance", OneEntryManifest)
    data = jsondata.JsonData({config.JSON_KEY_STORE_PATHS: [], config.JSON_KEY_STORE_KEYS: []})

    augmented = storebase.StoreBase().augment_jsondata(data, "A Game")

    assert augmented.get_value(config.JSON_KEY_STORE_PATHS) == [config.TOKEN_GAME_INSTALL_DIR + "/Saves/Saves/slot1"]


def test_manifest_paths_are_asked_for_by_the_stores_manifest_name(monkeypatch):
    asked = []

    class Entry:
        def get_paths(self, base_path, store_name = None):
            asked.append(store_name)
            return [base_path + "/save", base_path + "/********"]
        def get_keys(self):
            return []

    class GogLikeStore(storebase.StoreBase):
        MANIFEST_STORE = "gog"
        def get_manifest_matches(self, json_data, identifier):
            return [(Entry(), config.TOKEN_GAME_INSTALL_DIR)]

    data = jsondata.JsonData({config.JSON_KEY_STORE_PATHS: [], config.JSON_KEY_STORE_KEYS: []})

    augmented = GogLikeStore().augment_jsondata(data, "A Game")

    # The catch-all would back up the whole install, so it goes.
    assert asked == ["gog"]
    assert augmented.get_value(config.JSON_KEY_STORE_PATHS) == [config.TOKEN_GAME_INSTALL_DIR + "/save"]


def test_a_manifest_path_with_no_root_is_dropped():
    # The Ludusavi entry for A Quiet Place: The Road Ahead lists a bare "Windows" save path.
    entry = manifest.ManifestEntry({"files": {
        "<winLocalAppData>/AQuietPlace/Saved/SaveGames": {"when": [{"os": "windows"}]},
        "Windows": {"when": [{"os": "windows"}]},
    }})

    class MatchingStore(storebase.StoreBase):
        def get_manifest_matches(self, json_data, identifier):
            return [(entry, config.TOKEN_GAME_INSTALL_DIR)]

    data = jsondata.JsonData({config.JSON_KEY_STORE_PATHS: [], config.JSON_KEY_STORE_KEYS: []})

    augmented = MatchingStore().augment_jsondata(data, "A Quiet Place: The Road Ahead")

    assert augmented.get_value(config.JSON_KEY_STORE_PATHS) == [
        config.TOKEN_USER_PROFILE_DIR + "/AppData/Local/AQuietPlace/Saved/SaveGames"]


def test_each_manifest_match_adds_its_paths_from_its_own_base():
    class Entry:
        def __init__(self, folder):
            self.folder = folder
        def get_paths(self, base_path, store_name = None):
            return ["%s/%s" % (base_path, self.folder)]
        def get_keys(self):
            return ["HKEY_" + self.folder]

    class MatchingStore(storebase.StoreBase):
        def get_manifest_matches(self, json_data, identifier):
            return [
                (Entry("ById"), config.TOKEN_GAME_INSTALL_DIR),
                (None, "/unused"),
                (Entry("ByName"), config.TOKEN_USER_PROFILE_DIR),
            ]

    data = jsondata.JsonData({config.JSON_KEY_STORE_PATHS: [], config.JSON_KEY_STORE_KEYS: []})

    augmented = MatchingStore().augment_jsondata(data, "A Game")

    assert augmented.get_value(config.JSON_KEY_STORE_PATHS) == [
        config.TOKEN_GAME_INSTALL_DIR + "/ById", config.TOKEN_USER_PROFILE_DIR + "/ByName"]
    assert augmented.get_value(config.JSON_KEY_STORE_KEYS) == ["HKEY_ById", "HKEY_ByName"]
