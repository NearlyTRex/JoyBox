# Imports
import os

# Third-party imports
import pytest

# Local imports
from joybox import config
from joybox.stores import itchio


###########################################################
# Construction
###########################################################

def test_an_install_dir_is_required(isolated_settings):
    isolated_settings.set_value("UserData.Itchio", "itchio_install_dir", "")

    with pytest.raises(RuntimeError):
        itchio.Itchio()


def test_the_install_dir_comes_from_settings(itchio_store, tmp_path):
    assert itchio_store.get_install_dir() == os.path.join(str(tmp_path), "itchio")


def test_the_store_describes_itself(itchio_store):
    assert itchio_store.get_name() == config.StoreType.ITCHIO.val()
    assert itchio_store.get_type() == config.StoreType.ITCHIO
    assert itchio_store.get_platform() == config.Platform.COMPUTER_ITCHIO
    assert itchio_store.get_supercategory() == config.Supercategory.ROMS
    assert itchio_store.get_category() == config.Category.COMPUTER
    assert itchio_store.get_subcategory() == config.Subcategory.COMPUTER_ITCHIO
    assert itchio_store.get_key() == config.JSON_KEY_ITCHIO
    assert itchio_store.can_import_purchases() and itchio_store.can_download_purchases()


def test_every_identifier_is_the_game_page(itchio_store):
    keys = itchio_store.get_identifier_keys()

    assert set(keys) == set(config.StoreIdentifierType.members())
    assert set(keys.values()) == {config.JSON_KEY_STORE_APPURL}


###########################################################
# Logging in
###########################################################

def test_login_saves_the_cookie_once_purchases_open(itchio_store, browser):
    assert itchio_store.login() is True

    assert browser.logins == [
        (("https://itch.io/login", "https://itch.io/my-purchases", "itchio"), itchio_store.get_cookie_file())]
    assert itchio_store.is_logged_in() is True


def test_login_never_opens_an_automated_browser(itchio_store, browser):
    # Its login page repeats the bot check forever in one.
    itchio_store.login()

    assert browser.connects == []


def test_login_happens_once(itchio_store, browser):
    itchio_store.login()

    assert itchio_store.login() is True
    assert len(browser.logins) == 1


def test_a_failed_login_is_not_remembered(itchio_store, browser):
    browser.login_ok = False

    assert itchio_store.login() is False
    assert itchio_store.is_logged_in() is False


###########################################################
# Saved sign-in
#
# The purchase step checks these files before running the store's tool, so
# they must be where the tool keeps its sign-in.
###########################################################

def test_the_sign_in_is_the_saved_cookie(itchio_store):
    assert itchio_store.get_login_files() == [itchio_store.get_cookie_file()]
