# Imports
import os

# Third-party imports
import pytest

# Local imports
from joybox import config
from joybox import heroic
from joybox.stores import gog
from gog_helpers import GOG_SETTINGS


###########################################################
# Construction
###########################################################

@pytest.mark.parametrize("missing", [key for key, _ in GOG_SETTINGS] + ["gog_install_dir"])
def test_every_setting_is_required(isolated_settings, tmp_path, missing):
    for key, value in GOG_SETTINGS + [("gog_install_dir", str(tmp_path))]:
        isolated_settings.set_value("UserData.GOG", key, "" if key == missing else value)

    with pytest.raises(RuntimeError):
        gog.GOG()


def test_the_store_describes_itself(gog_store):
    assert gog_store.get_name() == config.StoreType.GOG.val()
    assert gog_store.get_type() == config.StoreType.GOG
    assert gog_store.get_platform() == config.Platform.COMPUTER_GOG
    assert gog_store.get_supercategory() == config.Supercategory.ROMS
    assert gog_store.get_category() == config.Category.COMPUTER
    assert gog_store.get_subcategory() == config.Subcategory.COMPUTER_GOG
    assert gog_store.get_key() == config.JSON_KEY_GOG
    assert gog_store.get_preferred_platform() == "windows"
    assert gog_store.get_user_name() == "player"
    assert gog_store.get_email() == "player@joybox.test"
    assert os.path.isdir(gog_store.get_install_dir())
    assert gog_store.can_handle_installing()
    assert gog_store.can_import_purchases() and gog_store.can_download_purchases()


def test_heroic_installs_and_launches_its_games(gog_store):
    assert gog_store.can_handle_launching() is True
    assert gog_store.HEROIC_RUNNER == "gog"


def test_saves_are_looked_for_in_heroics_prefix(gog_store, monkeypatch):
    monkeypatch.setattr(heroic, "get_wine_prefix_dir", lambda appname: "/prefix/" + appname)

    translation_map = gog_store.build_path_translation_map(appid = "1207658924", appname = "nox")

    assert "/prefix/1207658924/pfx/drive_c/users/steamuser" in translation_map[config.TOKEN_USER_PROFILE_DIR]


def test_identifiers_split_between_id_name_and_page(gog_store):
    keys = gog_store.get_identifier_keys()

    assert keys[config.StoreIdentifierType.INFO] == config.JSON_KEY_STORE_APPID
    assert keys[config.StoreIdentifierType.INSTALL] == config.JSON_KEY_STORE_APPID
    assert keys[config.StoreIdentifierType.LAUNCH] == config.JSON_KEY_STORE_APPID
    assert keys[config.StoreIdentifierType.DOWNLOAD] == config.JSON_KEY_STORE_APPNAME
    assert keys[config.StoreIdentifierType.PAGE] == config.JSON_KEY_STORE_APPNAME
    assert keys[config.StoreIdentifierType.ASSET] == config.JSON_KEY_STORE_APPURL
    assert keys[config.StoreIdentifierType.METADATA] == config.JSON_KEY_STORE_APPURL


def test_the_latest_url_is_the_store_page(gog_store):
    assert gog_store.get_latest_url("the_witcher") == "https://www.gog.com/en/game/the_witcher"
    assert gog_store.get_latest_url("") is None
