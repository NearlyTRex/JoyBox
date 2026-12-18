# Third-party imports
import pytest

# Local imports
from joybox import config
from joybox.stores import legacy


###########################################################
# Construction
###########################################################

def test_an_install_dir_is_required(isolated_settings):
    isolated_settings.set_value("UserData.Legacy", "legacy_install_dir", "")

    with pytest.raises(RuntimeError):
        legacy.Legacy()


def test_the_store_describes_itself(legacy_store, tmp_path):
    assert legacy_store.get_name() == config.StoreType.LEGACY.val()
    assert legacy_store.get_type() == config.StoreType.LEGACY
    assert legacy_store.get_platform() == config.Platform.COMPUTER_LEGACY_GAMES
    assert legacy_store.get_supercategory() == config.Supercategory.ROMS
    assert legacy_store.get_category() == config.Category.COMPUTER
    assert legacy_store.get_subcategory() == config.Subcategory.COMPUTER_LEGACY_GAMES
    assert legacy_store.get_key() == config.JSON_KEY_LEGACY
    assert legacy_store.get_install_dir() == str(tmp_path / "legacy")
    assert not legacy_store.can_import_purchases()
    assert not legacy_store.can_download_purchases()
    assert not legacy_store.can_handle_installing()
    assert not legacy_store.can_handle_launching()


def test_assets_use_the_page_metadata_and_page_search_the_name_and_everything_else_the_appid(legacy_store):
    keys = legacy_store.get_identifier_keys()

    assert keys.pop(config.StoreIdentifierType.ASSET) == config.JSON_KEY_STORE_APPURL
    assert keys.pop(config.StoreIdentifierType.METADATA) == config.JSON_KEY_STORE_NAME
    assert keys.pop(config.StoreIdentifierType.PAGE) == config.JSON_KEY_STORE_NAME
    assert set(keys.values()) == {config.JSON_KEY_STORE_APPID}
