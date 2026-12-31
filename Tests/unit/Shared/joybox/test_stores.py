# Imports
import pytest

# Local imports
from joybox import config
from joybox import runoptions
from joybox import storebase


###########################################################
# Store registry
#
# Stores read credentials at construction, so the whole registry is unbuildable
# without them. Placeholders exercise the registry shape rather than any real
# account.
###########################################################

@pytest.fixture
def store_list(isolated_settings):
    # Only keys the default config leaves unset or to 1Password are filled, so a store reading a
    # setting the defaults lack cannot be built.
    from joybox import default_settings
    from joybox import secretstore
    for section, values in default_settings.ini_defaults.items():
        if not section.startswith("UserData."):
            continue
        for key, value in values.items():
            if value == "" or secretstore.is_secret_reference(value):
                isolated_settings.set_value(section, key, "1")

    import joybox.stores as stores
    return list(stores.get_store_list())


# Stores with an account of their own; one built on another store lists that store's games under another platform
@pytest.fixture
def account_list(store_list):
    import joybox.stores as stores
    return [store for store in store_list if type(store).__base__ not in stores.STORE_CLASSES]


def test_the_registry_is_populated(store_list):
    assert len(store_list) > 5


def test_every_store_has_a_name(store_list):
    unnamed = [type(store).__name__ for store in store_list if not (store.get_name() or "").strip()]

    assert not unnamed, unnamed


def test_store_names_are_unique(store_list):
    names = [store.get_name() for store in store_list]
    duplicates = sorted({name for name in names if names.count(name) > 1})

    assert not duplicates, f"duplicate store names: {duplicates}"


def test_store_keys_are_unique(account_list):
    # The key names the section inside a game's json, so a collision would put
    # two stores' data in one place.
    keys = [store.get_key() for store in account_list]
    duplicates = sorted({key for key in keys if keys.count(key) > 1})

    assert not duplicates, f"duplicate store keys: {duplicates}"


def test_store_types_are_unique(store_list):
    types = [str(store.get_type()) for store in store_list]
    duplicates = sorted({entry for entry in types if types.count(entry) > 1})

    assert not duplicates, f"duplicate store types: {duplicates}"


def test_every_store_key_is_a_known_json_key(store_list):
    # get_store_by_platform resolves through these, so an unknown key would
    # write a section nothing else reads.
    unknown = {store.get_name(): store.get_key() for store in store_list if store.get_key() not in config.json_keys_store}

    assert not unknown, f"unregistered store keys: {unknown}"


# The name of a looked up store, or None when nothing was found
def name_of(store):
    return store.get_name() if store else None


def test_a_store_is_found_by_its_name(store_list):
    import joybox.stores as stores

    found = {store.get_name(): name_of(stores.get_store_by_name(store.get_name())) for store in store_list}

    assert found == {store.get_name(): store.get_name() for store in store_list}


def test_a_store_is_found_by_its_type(store_list):
    import joybox.stores as stores

    found = {store.get_name(): name_of(stores.get_store_by_type(store.get_type())) for store in store_list}

    assert found == {store.get_name(): store.get_name() for store in store_list}


def test_an_unknown_store_is_not_found(store_list):
    import joybox.stores as stores

    assert stores.get_store_by_name("not-a-real-store") is None
    assert stores.get_store_by_type("not-a-real-type") is None


def test_every_store_declares_an_identifier_key(store_list):
    # Purchases are matched on this, so a store without one can never match.
    missing = [store.get_name() for store in store_list if not store.get_info_identifier_key()]

    assert not missing, f"stores declaring no info identifier: {missing}"


###########################################################
# The contract every store implements
#
# The collection treats stores interchangeably: it asks any of them for its
# categories, its identifier keys and what it can do, then acts on the answer.
# A store that answers the wrong shape is only found when that store's games
# are handled, which may be long after it was added.
###########################################################

###########################################################
# Identity
###########################################################

def test_every_store_names_a_platform(store_list):
    missing = [store.get_name() for store in store_list if not store.get_platform()]

    assert not missing, "stores with no platform: %s" % missing


def test_every_store_platform_is_unique(store_list):
    platforms = [store.get_platform() for store in store_list]

    assert len(set(platforms)) == len(platforms)


def test_every_store_is_filed_under_known_categories(store_list):
    unknown = [
        store.get_name() for store in store_list
        if store.get_supercategory() not in config.Supercategory.members()
        or store.get_category() not in config.Category.members()]

    assert not unknown, "stores filed under unknown categories: %s" % unknown


def test_every_store_subcategory_belongs_to_its_category(store_list):
    # The pair is used to build paths; a subcategory from another category
    # writes the game into a directory nothing reads back.
    misfiled = [
        "%s: %s is not under %s" % (store.get_name(), store.get_subcategory(), store.get_category())
        for store in store_list if store.get_subcategory() not in config.subcategory_map[store.get_category()]]

    assert not misfiled, misfiled


def test_every_store_platform_matches_its_categories(store_list):
    from joybox import gamenaming

    platforms = {store.get_name(): store.get_platform() for store in store_list}
    derived = {
        store.get_name(): gamenaming.derive_game_platform_from_categories(store.get_subcategory())
        for store in store_list}

    assert platforms == derived


###########################################################
# Identifier keys
###########################################################

def test_every_store_maps_its_identifier_keys(store_list):
    unmapped = [
        store.get_name() for store in store_list
        if not isinstance(store.get_identifier_keys(), dict) or not store.get_identifier_keys()]

    assert not unmapped, "stores mapping no identifier keys: %s" % unmapped


def test_every_identifier_type_is_answered(store_list):
    # A store that leaves one out returns None, and the caller looks that up
    # in the json and silently finds nothing.
    missing = [
        "%s has no %s identifier" % (store.get_name(), identifier_type)
        for store in store_list for identifier_type in config.StoreIdentifierType.members()
        if not store.get_identifier_key(identifier_type)]

    assert not missing, missing


@pytest.mark.parametrize("getter,identifier_type", [
    ("get_info_identifier_key", config.StoreIdentifierType.INFO),
    ("get_install_identifier_key", config.StoreIdentifierType.INSTALL),
    ("get_launch_identifier_key", config.StoreIdentifierType.LAUNCH),
    ("get_download_identifier_key", config.StoreIdentifierType.DOWNLOAD),
    ("get_asset_identifier_key", config.StoreIdentifierType.ASSET),
    ("get_metadata_identifier_key", config.StoreIdentifierType.METADATA),
    ("get_page_identifier_key", config.StoreIdentifierType.PAGE),
])
def test_each_named_identifier_getter_matches_its_type(store_list, getter, identifier_type):
    # The named getters are thin wrappers, and one wired to the wrong type
    # reads another identifier's key.
    named = {store.get_name(): getattr(store, getter)() for store in store_list}
    typed = {store.get_name(): store.get_identifier_key(identifier_type) for store in store_list}

    assert named == typed


def test_every_identifier_key_is_a_known_json_key(store_list):
    stored = config.json_keys_store_subdata + config.json_keys_store_appdata
    unknown = [
        "%s: %s is not a stored json key" % (store.get_name(), key)
        for store in store_list for key in store.get_identifier_keys().values() if key not in stored]

    assert not unknown, unknown


###########################################################
# Identifier validation
###########################################################

VALIDATORS = [
    "is_valid_identifier",
    "is_valid_info_identifier",
    "is_valid_install_identifier",
    "is_valid_launch_identifier",
    "is_valid_download_identifier",
    "is_valid_asset_identifier",
    "is_valid_metadata_identifier",
    "is_valid_page_identifier",
]


@pytest.mark.parametrize("validator", VALIDATORS)
def test_every_validator_accepts_an_identifier(store_list, validator):
    refused = [store.get_name() for store in store_list if getattr(store, validator)("220") is not True]

    assert not refused, "%s refused an identifier in %s" % (validator, refused)


@pytest.mark.parametrize("validator", VALIDATORS)
@pytest.mark.parametrize("candidate", ["", None, 220, [], {}])
def test_every_validator_refuses_what_is_not_an_identifier(store_list, validator, candidate):
    # An empty identifier reaches the store as a lookup for everything.
    accepted = [store.get_name() for store in store_list if getattr(store, validator)(candidate) is not False]

    assert not accepted, "%s accepted %r in %s" % (validator, candidate, accepted)


###########################################################
# Capabilities
###########################################################

CAPABILITIES = [
    "can_handle_installing",
    "can_handle_launching",
    "can_import_purchases",
    "can_download_purchases",
]


@pytest.mark.parametrize("capability", CAPABILITIES)
def test_every_capability_is_answered_with_a_boolean(store_list, capability):
    # These are checked with "is True" in places, so a truthy string or None
    # reads as a refusal.
    answers = {store.get_name(): getattr(store, capability)() for store in store_list}
    not_booleans = {name: answer for name, answer in answers.items() if not isinstance(answer, bool)}

    assert not not_booleans, "%s answered %r" % (capability, not_booleans)


def test_a_store_that_downloads_can_also_import(account_list):
    # Downloading a purchase means knowing it exists, so the pair cannot be
    # the other way round.
    unimportable = [
        store.get_name() for store in account_list if store.can_download_purchases() and not store.can_import_purchases()]

    assert not unimportable, "stores that download purchases they cannot import: %s" % unimportable


###########################################################
# Session state
###########################################################

def test_a_store_starts_logged_out(store_list):
    logged_in = [store.get_name() for store in store_list if store.is_logged_in() is not False]

    assert not logged_in, logged_in


# The login state store reads back after each of states is set in turn
def login_states_read_back(store, states):
    found = []
    for state in states:
        store.set_logged_in(state)
        found.append(store.is_logged_in())
    return found


def test_a_store_remembers_being_logged_in(store_list):
    remembered = {store.get_name(): login_states_read_back(store, [True, False]) for store in store_list}

    assert remembered == {store.get_name(): [True, False] for store in store_list}


def test_every_account_has_its_own_cookie_file(account_list, monkeypatch):
    # Two stores sharing a cookie file would sign each other out.
    from joybox import webpage

    monkeypatch.setattr(webpage.runtime, "get_cookie_directory", lambda: "/cookies")
    cookie_files = [store.get_cookie_file() for store in account_list]

    assert len(set(cookie_files)) == len(cookie_files)


###########################################################
# Pretend runs
###########################################################

@pytest.mark.parametrize("store_class,method,identifier", [
    ("Steam", "get_latest_metadata", "https://store.steampowered.com/app/220"),
    ("GOG", "get_latest_metadata", "https://www.gog.com/en/game/the_witcher"),
    ("Epic", "get_latest_metadata", "https://store.epicgames.com/en-US/p/hades"),
    ("Itchio", "get_latest_metadata", "https://maker.itch.io/cool-game"),
    ("Legacy", "get_latest_url", "Mystery Case Files"),
])
def test_a_pretend_scrape_opens_no_browser_and_does_not_retry(store_list, monkeypatch, store_class, method, identifier):
    import joybox.datautils as datautils
    store = next(store for store in store_list if type(store).__name__ == store_class)
    connects = []
    sleeps = []

    def web_connect(**kwargs):
        connects.append(kwargs["flags"].pretend_run)
    monkeypatch.setattr(store, "web_connect", web_connect)
    monkeypatch.setattr(datautils.time, "sleep", sleeps.append)

    assert getattr(store, method)(identifier, flags = runoptions.CallFlags(pretend_run = True)) is None
    assert connects == [True]
    assert sleeps == []


###########################################################
# Registry lookups by platform and category
###########################################################

def test_a_store_is_found_by_its_platform_and_categories(store_list):
    import joybox.stores as stores

    names = {store.get_name(): store.get_name() for store in store_list}
    by_platform = {
        store.get_name(): stores.get_store_by_platform(store.get_platform()).get_name() for store in store_list}
    by_categories = {
        store.get_name(): stores.get_store_by_categories(
            store.get_supercategory(), store.get_category(), store.get_subcategory()).get_name()
        for store in store_list}
    unrecognised = [store.get_name() for store in store_list if stores.is_store_platform(store.get_platform()) is not True]

    assert by_platform == names
    assert by_categories == names
    assert not unrecognised, unrecognised


class FakeGame:

    def __init__(self, platform, valid = True):
        self.platform = platform
        self.valid = valid

    def is_valid(self):
        return self.valid

    def get_platform(self):
        return self.platform

    def get_main_store_key(self):
        return "store"

    def get_subvalue(self, key, subkey):
        return (key, subkey)


def test_a_game_finds_its_store_and_install_identifier(store_list):
    import joybox.stores as stores
    expected = store_list[0]

    store, identifier = stores.get_store_for_game(FakeGame(expected.get_platform()))

    assert type(store) is type(expected)
    assert identifier == ("store", expected.get_install_identifier_key())


@pytest.mark.parametrize("game", [None, FakeGame("Steam", valid = False), FakeGame("No such platform")])
def test_a_game_without_a_store_finds_none(store_list, game):
    import joybox.stores as stores

    assert stores.get_store_for_game(game) == (None, None)


def test_unknown_platforms_and_categories_find_no_store(store_list):
    import joybox.stores as stores

    assert stores.get_store_by_platform("not-a-platform") is None
    assert stores.get_store_by_categories("a", "b", "c") is None
    assert stores.is_store_platform("not-a-platform") is False


@pytest.mark.parametrize("capability", [
    "can_handle_installing", "can_handle_launching", "can_import_purchases", "can_download_purchases"])
def test_capability_checks_ask_the_platform_store(store_list, capability):
    import joybox.stores as stores

    for store in store_list:
        assert getattr(stores, capability)(store.get_platform()) == getattr(store, capability)()
    assert getattr(stores, capability)("not-a-platform") is False


def test_a_store_is_logged_in_only_on_request(store_list, monkeypatch):
    import joybox.stores as stores
    from joybox.stores.disc import Disc
    logins = []
    monkeypatch.setattr(Disc, "login", lambda self, **kwargs: logins.append(kwargs))

    stores.get_store_by_name(config.StoreType.DISC.val())
    assert logins == []
    stores.get_store_by_name(config.StoreType.DISC.val(), login = True, flags = runoptions.CallFlags(verbose = True))
    assert logins == [{"flags": runoptions.CallFlags(verbose = True)}]
    assert stores.prepare_store(None, login = True) is None


###########################################################
# Setting up only the store asked for
#
# A store reads its account settings when it is built, each possibly a
# 1Password prompt, so a lookup must build only the store it returns.
###########################################################

@pytest.fixture
def built(monkeypatch):
    import joybox.stores as stores
    names = []
    real_create_store = stores.create_store

    def create_store(store_class):
        names.append(store_class.TYPE.val())
        return real_create_store(store_class)
    monkeypatch.setattr(stores, "create_store", create_store)
    return names


def test_a_lookup_sets_up_only_the_store_it_finds(store_list, built):
    import joybox.stores as stores

    store = stores.get_store_by_categories(
        config.Supercategory.ROMS, config.Category.COMPUTER, config.Subcategory.COMPUTER_LEGACY_GAMES)

    assert store.get_type() == config.StoreType.LEGACY
    assert built == [config.StoreType.LEGACY.val()]


def test_checking_for_a_store_platform_sets_up_no_store(store_list, built):
    import joybox.stores as stores

    assert stores.is_store_platform(config.Platform.COMPUTER_STEAM) is True
    assert built == []


def test_a_store_without_its_settings_stops_with_the_reason(isolated_settings, monkeypatch):
    import joybox.stores as stores
    errors = []
    monkeypatch.setattr(stores.logger, "log_error", lambda message, quit_program = False: errors.append((message, quit_program)))
    isolated_settings.set_value("UserData.GOG", "gog_platform", "")

    assert stores.get_store_by_type(config.StoreType.GOG) is None
    assert errors == [("Unable to set up the GOG store: Ini file does not have a valid platform", True)]


###########################################################
# Install-dir stores
###########################################################

INSTALL_DIR_STORES = ["disc.Disc", "puppetcombo.PuppetCombo", "redcandle.RedCandle", "squareenix.SquareEnix", "zoom.Zoom"]


def load_store_class(dotted):
    import importlib
    module_name, class_name = dotted.split(".")
    return getattr(importlib.import_module("joybox.stores." + module_name), class_name)


@pytest.mark.parametrize("dotted", INSTALL_DIR_STORES)
def test_an_install_dir_store_reports_its_install_dir(monkeypatch, tmp_path, dotted):
    store_class = load_store_class(dotted)
    monkeypatch.setattr(storebase.identity.settings, "get_path_value", lambda section, key: str(tmp_path))

    assert store_class().get_install_dir() == str(tmp_path)


@pytest.mark.parametrize("dotted", INSTALL_DIR_STORES)
def test_an_install_dir_store_refuses_a_missing_install_dir(monkeypatch, dotted):
    store_class = load_store_class(dotted)
    monkeypatch.setattr(storebase.identity.settings, "get_path_value", lambda section, key: None)

    with pytest.raises(RuntimeError):
        store_class()
