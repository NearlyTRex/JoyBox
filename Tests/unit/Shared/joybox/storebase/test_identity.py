# Imports

# Third-party imports
import pytest

# Local imports
from joybox import storebase


###########################################################
# Base defaults
###########################################################

@pytest.mark.parametrize("accessor", [
    "get_name", "get_platform", "get_supercategory",
    "get_category", "get_subcategory", "get_key",
])
def test_an_undeclared_string_field_is_empty(accessor):
    assert getattr(storebase.StoreBase(), accessor)() == ""


@pytest.mark.parametrize("accessor", [
    "get_type", "get_preferred_platform", "get_preferred_architecture",
    "get_account_name", "get_user_name", "get_email", "get_install_dir",
])
def test_an_undeclared_optional_field_is_absent(accessor):
    assert getattr(storebase.StoreBase(), accessor)() is None


def test_the_base_knows_no_install_or_save_folders():
    assert storebase.StoreBase().get_installed_game_dir("220") == ""
    assert storebase.StoreBase().get_save_restore_dirs("220", cloud_saves = "none") == {}


def test_the_base_declares_no_identifier_keys():
    assert storebase.StoreBase().get_identifier_keys() == {}
