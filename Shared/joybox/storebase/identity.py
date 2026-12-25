# Imports
import types

# Local imports
from joybox import paths
from joybox import settings

# Which store this is, where its games are filed, the account used and what it can do
class StoreIdentity:

    # What each store sets to say which store it is and where its games are filed
    TYPE = None
    PLATFORM = ""
    SUPERCATEGORY = ""
    CATEGORY = ""
    SUBCATEGORY = ""
    KEY = ""
    IDENTIFIER_KEYS = types.MappingProxyType({})

    # The store's name in Ludusavi manifest "when" conditions; None for one the manifest never names
    MANIFEST_STORE = None

    # Constructor
    def __init__(self):
        self.logged_in = False
        self.install_dir = None

    ############################################################
    # Store
    ############################################################

    # The store's name, as its StoreType spells it
    def get_name(self):
        return self.TYPE.val() if self.TYPE else ""

    # Which StoreType the store is
    def get_type(self):
        return self.TYPE

    # The platform its games are filed under
    def get_platform(self):
        return self.PLATFORM

    # The supercategory its games are filed under
    def get_supercategory(self):
        return self.SUPERCATEGORY

    # The category its games are filed under
    def get_category(self):
        return self.CATEGORY

    # The subcategory its games are filed under
    def get_subcategory(self):
        return self.SUBCATEGORY

    # The key its section of a game's json file is stored under
    def get_key(self):
        return self.KEY

    # Which json key identifies a game for each kind of lookup (info, install, launch...)
    def get_identifier_keys(self):
        return dict(self.IDENTIFIER_KEYS)

    # Platform to request builds for; None in the base, letting the store choose
    def get_preferred_platform(self) -> str | None:
        return None

    # Architecture to request builds for; None in the base, letting the store choose
    def get_preferred_architecture(self) -> str | None:
        return None

    # Store account login name; None in the base
    def get_account_name(self) -> str | None:
        return None

    # Store display user name; None in the base
    def get_user_name(self) -> str | None:
        return None

    # Store account email address; None in the base
    def get_email(self) -> str | None:
        return None

    # Where the store installs games, from the settings; None when it has none
    def get_install_dir(self):
        return self.install_dir

    # Read the install dir from the settings field; RuntimeError when it is not a valid path
    def load_install_dir(self, section, field):
        self.install_dir = settings.get_path_value(section, field)
        if not paths.is_path_valid(self.install_dir):
            raise RuntimeError("Ini file does not have a valid install dir")

    # Check if store can handle installing
    def can_handle_installing(self) -> bool:
        return False

    # Check if store can handle launching
    def can_handle_launching(self) -> bool:
        return False

    # Check if purchases can be imported
    def can_import_purchases(self) -> bool:
        return False

    # Check if purchases can be downloaded
    def can_download_purchases(self) -> bool:
        return False

    # Check if logged in
    def is_logged_in(self):
        return self.logged_in

    # Record whether a sign-in succeeded this run
    def set_logged_in(self, value):
        self.logged_in = value
