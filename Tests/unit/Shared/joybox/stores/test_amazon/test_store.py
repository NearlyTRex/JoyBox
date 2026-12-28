# Imports
import os

# Third-party imports
import pytest

# Local imports
from joybox import config
from joybox.stores import amazon
from amazon_helpers import NILE


###########################################################
# Construction
###########################################################

def test_an_install_dir_is_required(isolated_settings):
    isolated_settings.set_value("UserData.Amazon", "amazon_install_dir", "")

    with pytest.raises(RuntimeError):
        amazon.Amazon()


def test_the_install_dir_expands_variables(isolated_settings, tmp_path, monkeypatch):
    monkeypatch.setenv("AMAZON_TEST_ROOT", str(tmp_path))
    isolated_settings.set_value("UserData.Amazon", "amazon_install_dir", "$AMAZON_TEST_ROOT/games")

    assert amazon.Amazon().get_install_dir() == os.path.join(str(tmp_path), "games")


def test_the_store_describes_itself(amazon_store):
    assert amazon_store.get_name() == config.StoreType.AMAZON.val()
    assert amazon_store.get_type() == config.StoreType.AMAZON
    assert amazon_store.get_platform() == config.Platform.COMPUTER_AMAZON_GAMES
    assert amazon_store.get_supercategory() == config.Supercategory.ROMS
    assert amazon_store.get_category() == config.Category.COMPUTER
    assert amazon_store.get_subcategory() == config.Subcategory.COMPUTER_AMAZON_GAMES
    assert amazon_store.get_key() == config.JSON_KEY_AMAZON
    assert amazon_store.can_import_purchases() and amazon_store.can_download_purchases()


def test_the_install_dir_comes_from_settings(amazon_store, tmp_path):
    assert amazon_store.get_install_dir() == str(tmp_path / "amazon")


def test_names_find_pages_and_appids_find_everything_else(amazon_store):
    keys = amazon_store.get_identifier_keys()

    by_name = [config.StoreIdentifierType.ASSET, config.StoreIdentifierType.METADATA, config.StoreIdentifierType.PAGE]
    by_appid = [config.StoreIdentifierType.INFO, config.StoreIdentifierType.INSTALL,
                config.StoreIdentifierType.LAUNCH, config.StoreIdentifierType.DOWNLOAD]
    assert all(keys[kind] == config.JSON_KEY_STORE_NAME for kind in by_name)
    assert all(keys[kind] == config.JSON_KEY_STORE_APPID for kind in by_appid)
    assert len(keys) == len(by_name) + len(by_appid)


###########################################################
# Heroic
###########################################################

def test_heroic_installs_and_launches_its_games(amazon_store):
    assert amazon_store.can_handle_installing() and amazon_store.can_handle_launching()
    assert amazon_store.HEROIC_RUNNER == "nile"


def test_saves_are_looked_for_in_heroics_prefix(amazon_store, monkeypatch):
    monkeypatch.setattr(amazon.heroic, "get_wine_prefix_dir", lambda appname: "/prefix/" + appname)

    translation_map = amazon_store.build_path_translation_map(appid = "amzn1.a", appname = "a")

    assert "/prefix/amzn1.a/pfx/drive_c/users/steamuser" in translation_map[config.TOKEN_USER_PROFILE_DIR]


def test_nile_lists_with_heroics_sign_in(amazon_store, tools, recording_command):
    recording_command.output = "{}"

    amazon_store.get_latest_purchases()
    amazon_store.get_latest_jsondata("amzn1.a")

    folders = {call["options"].get_env_var("NILE_CONFIG_PATH") for call in recording_command.calls}
    assert len(recording_command.calls) == 4
    assert folders == {os.path.dirname(os.path.dirname(amazon_store.get_login_files()[0]))}


def test_nile_downloads_with_a_copy_of_the_sign_in(amazon_store, monkeypatch):
    copied = []
    ran = []
    monkeypatch.setattr(amazon.heroic, "copy_nile_config", lambda dest_dir, flags: copied.append(dest_dir) or True)
    monkeypatch.setattr(amazon.command, "run_returncode_command", lambda cmd, options, flags: ran.append(options) or 0)

    assert amazon_store.run_download_command([NILE], "amzn1.a", "/out") is True

    assert ran[0].get_env_var("NILE_CONFIG_PATH") == copied[0]
    assert not os.path.exists(copied[0])


def test_a_sign_in_that_cannot_be_copied_downloads_nothing(amazon_store, monkeypatch, recording_command):
    monkeypatch.setattr(amazon.heroic, "copy_nile_config", lambda dest_dir, flags: False)

    assert amazon_store.run_download_command([NILE], "amzn1.a", "/out") is False
    assert recording_command.calls == []
