# AIM accounts in the XML tree of Pidgin's accounts.xml.

# Imports
from xml.etree import ElementTree

# Protocol of an AIM account in Pidgin's accounts file
AIM_PROTOCOL = "prpl-aim"

# The AIM account for a screen name, in which AIM ignores case and spaces; None when there is
# none. Pidgin keeps one account a name, whichever server it is on.
def find_aim_account(accounts, screen_name):
    wanted = screen_name.replace(" ", "").lower()
    for account in accounts.findall("account"):
        name = (account.findtext("name") or "").replace(" ", "").lower()
        if account.findtext("protocol") == AIM_PROTOCOL and name == wanted:
            return account
    return None

# Add an AIM account that signs in when Pidgin starts, without a password
def add_aim_account(accounts, screen_name):
    account = ElementTree.SubElement(accounts, "account")
    ElementTree.SubElement(account, "protocol").text = AIM_PROTOCOL
    ElementTree.SubElement(account, "name").text = screen_name
    ElementTree.SubElement(account, "settings")
    interface = ElementTree.SubElement(account, "settings", ui = "gtk-gaim")
    ElementTree.SubElement(interface, "setting", name = "auto-login", type = "bool").text = "1"
    return account

# Set (name, type, value) settings of an account, leaving its others alone
def set_account_settings(account, values):
    group = next((group for group in account.findall("settings") if group.get("ui") is None), None)
    if group is None:
        group = ElementTree.SubElement(account, "settings")
    for name, value_type, value in values:
        setting = next((setting for setting in group.findall("setting") if setting.get("name") == name), None)
        if setting is None:
            setting = ElementTree.SubElement(group, "setting", name = name)
        setting.set("type", value_type)
        setting.text = str(value)
