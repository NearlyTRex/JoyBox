# Imports
from joybox import logger
from .amazon import Amazon
from .disc import Disc
from .epic import Epic
from .gog import GOG
from .humblebundle import HumbleBundle
from .itchio import Itchio
from .legacy import Legacy
from .puppetcombo import PuppetCombo
from .redcandle import RedCandle
from .squareenix import SquareEnix
from .steam import Steam
from .zoom import Zoom

# Every store class, in registration order
STORE_CLASSES = [
    Amazon,
    Disc,
    Epic,
    GOG,
    HumbleBundle,
    Itchio,
    Legacy,
    PuppetCombo,
    RedCandle,
    SquareEnix,
    Steam,
    Zoom
]

# A fresh instance of the store class; a store whose settings are missing stops the
# command with the reason instead of a traceback
def create_store(store_class):
    try:
        return store_class()
    except RuntimeError as e:
        logger.log_error("Unable to set up the %s store: %s" % (store_class.TYPE.val(), e), quit_program = True)
        return None

# A fresh instance of every store, keyed by its name
def get_store_map():
    instances = {}
    for store_class in STORE_CLASSES:
        instance = create_store(store_class)
        instances[instance.get_name()] = instance
    return instances

# Fresh instances of every store, in registration order
def get_store_list():
    return get_store_map().values()

# The first store class that matches; None when none does
def find_store_class(matches):
    for store_class in STORE_CLASSES:
        if matches(store_class):
            return store_class
    return None

# A fresh instance of the first store class that matches, logged in when asked; None when
# none does. Only that store is set up, so no other store's settings or secrets are read
def get_matching_store(
    matches,
    login = False,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):
    store_class = find_store_class(matches)
    if not store_class:
        return None
    return prepare_store(create_store(store_class), login, verbose, pretend_run, exit_on_failure)

# Log the store in when asked, then hand it back; None passes through
def prepare_store(
    instance,
    login = False,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):
    if instance and login:
        instance.login(
            verbose = verbose,
            pretend_run = pretend_run,
            exit_on_failure = exit_on_failure)
    return instance

# The store whose name matches exactly, logged in when asked; None when none does
def get_store_by_name(
    store_name,
    login = False,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):
    return get_matching_store(
        lambda store_class: store_class.TYPE.val() == store_name,
        login, verbose, pretend_run, exit_on_failure)

# The store of the given StoreType, logged in when asked; None when none is
def get_store_by_type(
    store_type,
    login = False,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):
    return get_matching_store(
        lambda store_class: store_class.TYPE == store_type,
        login, verbose, pretend_run, exit_on_failure)

# The store whose games file under the platform, logged in when asked; None when none do
def get_store_by_platform(
    store_platform,
    login = False,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):
    return get_matching_store(
        lambda store_class: store_class.PLATFORM == store_platform,
        login, verbose, pretend_run, exit_on_failure)

# The game's store and the identifier the store installs and launches it by; (None, None) when
# the game is missing or invalid, or its platform has no store
def get_store_for_game(game_info):
    if not game_info or not game_info.is_valid():
        return None, None
    store_obj = get_store_by_platform(game_info.get_platform())
    if not store_obj:
        return None, None
    return store_obj, game_info.get_subvalue(game_info.get_main_store_key(), store_obj.get_install_identifier_key())

# The store filed under that exact super/category/subcategory, logged in when asked; None when none is
def get_store_by_categories(
    store_supercategory,
    store_category,
    store_subcategory,
    login = False,
    verbose = False,
    pretend_run = False,
    exit_on_failure = False):
    return get_matching_store(
        lambda store_class: (store_class.SUPERCATEGORY, store_class.CATEGORY, store_class.SUBCATEGORY) ==
            (store_supercategory, store_category, store_subcategory),
        login, verbose, pretend_run, exit_on_failure)

# Check if store platform, without setting the store up
def is_store_platform(store_platform):
    return find_store_class(lambda store_class: store_class.PLATFORM == store_platform) is not None

# Check if store can handle installing
def can_handle_installing(store_platform):
    instance = get_store_by_platform(store_platform)
    if instance:
        return instance.can_handle_installing()
    return False

# Check if store can handle launching
def can_handle_launching(store_platform):
    instance = get_store_by_platform(store_platform)
    if instance:
        return instance.can_handle_launching()
    return False

# Check if purchases can be imported
def can_import_purchases(store_platform):
    instance = get_store_by_platform(store_platform)
    if instance:
        return instance.can_import_purchases()
    return False

# Check if purchases can be downloaded
def can_download_purchases(store_platform):
    instance = get_store_by_platform(store_platform)
    if instance:
        return instance.can_download_purchases()
    return False
