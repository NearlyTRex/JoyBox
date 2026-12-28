# Third-party imports
import pytest

# Local imports
from joybox import manifest
from joybox import config
from joybox.stores import legacy


###########################################################
# Game info
###########################################################

def test_game_info_is_built_offline(legacy_store, recording_command, no_manifest):
    data = legacy_store.get_latest_jsondata("uuid-1")

    assert recording_command.calls == []
    assert not data.has_key(config.JSON_KEY_STORE_NAME)
    assert data.get_value(config.JSON_KEY_STORE_BUILDID) == config.DEFAULT_BUILDID
    assert data.get_value(config.JSON_KEY_STORE_PATHS) == []
    assert data.get_value(config.JSON_KEY_STORE_KEYS) == []


def test_the_version_is_the_default_build(legacy_store, recording_command, no_manifest):
    assert legacy_store.get_latest_version("uuid-1") == config.DEFAULT_BUILDID
    assert recording_command.calls == []


def test_save_paths_come_from_the_manifest(legacy_store, monkeypatch):

    class Entry:
        def get_paths(self, base_path, store_name = None):
            return [base_path + "/Saves"]

        def get_keys(self):
            return ["HKCU/Legacy"]

    class Manifest(manifest.Manifest):
        def find_entry_by_name(self, name):
            return Entry() if name == "uuid-1" else None

    monkeypatch.setattr(legacy.storebase.store.manifest, "get_manifest_instance", Manifest)

    data = legacy_store.get_latest_jsondata("uuid-1")

    assert data.get_value(config.JSON_KEY_STORE_PATHS) == [config.TOKEN_GAME_INSTALL_DIR + "/Saves"]
    assert data.get_value(config.JSON_KEY_STORE_KEYS) == ["HKCU/Legacy"]


@pytest.mark.parametrize("identifier", ["", None, 5])
def test_an_invalid_identifier_gives_nothing(legacy_store, recording_command, identifier):
    assert legacy_store.get_latest_jsondata(identifier) is None
    assert recording_command.calls == []
