# Imports
from xml.etree import ElementTree

# Third-party imports
import pytest

# Local imports
from joybox import pidginaccounts


###########################################################
# Pidgin's accounts
#
# Pidgin keeps one account a name and protocol, so a second one for another
# server would be dropped; the existing one has to be found and changed.
###########################################################

@pytest.fixture
def accounts():
    root = ElementTree.Element("account", version = "1.0")
    pidginaccounts.add_aim_account(root, "Pam S")
    return root


@pytest.mark.parametrize("name", ["Pam S", "pams", "P A M S"])
def test_a_screen_name_is_found_whatever_its_case_and_spaces(accounts, name):
    assert pidginaccounts.find_aim_account(accounts, name) is accounts[0]


def test_another_name_or_protocol_is_not_it(accounts):
    assert pidginaccounts.find_aim_account(accounts, "pam") is None

    accounts[0].find("protocol").text = "prpl-icq"
    assert pidginaccounts.find_aim_account(accounts, "pams") is None


def test_settings_are_added_once_and_then_changed(accounts):
    for server in ["one", "two"]:
        pidginaccounts.set_account_settings(accounts[0], [("server", "string", server), ("port", "int", 5190)])

    own, interface = accounts[0].findall("settings")
    assert [(setting.get("name"), setting.get("type"), setting.text) for setting in own] == [
        ("server", "string", "two"), ("port", "int", "5190")]
    assert interface.get("ui") == "gtk-gaim"
