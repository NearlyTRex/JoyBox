# Imports
import json
import os

# Third-party imports
import pytest

# Local imports
from joybox import config
from joybox import gameid
from joybox import runoptions
from joybox.collection import jsondata
from file_helpers import write


###########################################################
# Game json files
#
# One json file per game records what the collection holds and where it came
# from. Everything downstream reads it, so a file that is overwritten, or one
# whose file list is wrong, loses what the collection knows about a game.
###########################################################

ROMS = config.Supercategory.ROMS
CATEGORY = config.Category.COMPUTER
SUBCATEGORY = config.subcategory_map[config.Category.COMPUTER][0]
GAME = "Half-Life 2"


@pytest.fixture
def json_root(monkeypatch, tmp_path):
    # The json tree, rooted somewhere disposable.
    root = tmp_path / "json"

    def metadata_file(game_supercategory, game_category, game_subcategory, game_name):
        return str(root / str(game_category) / str(game_subcategory) / (game_name + ".json"))

    def ignore_file(game_supercategory, game_category, game_subcategory):
        return str(root / str(game_category) / str(game_subcategory) / "ignores.json")

    monkeypatch.setattr(
        jsondata.environment, "get_game_json_metadata_file", metadata_file)
    monkeypatch.setattr(
        jsondata.environment, "get_game_json_metadata_ignore_file", ignore_file)
    return root


def json_file(json_root, name = GAME):
    return json_root / str(CATEGORY) / str(SUBCATEGORY) / (name + ".json")


def read_json(path):
    with open(str(path), encoding = "utf-8") as handle:
        return json.load(handle)


###########################################################
# Which categories keep json files
###########################################################

@pytest.mark.parametrize("supercategory", [
    config.Supercategory.ROMS,
    config.Supercategory.DLC,
    config.Supercategory.UPDATES,
])
def test_a_game_supercategory_keeps_json_files(supercategory):
    assert jsondata.are_game_json_file_possible(supercategory) is True


def test_a_supercategory_without_games_keeps_none():
    # Saves and other data are not games and have nothing to record.
    others = [
        member for member in config.Supercategory.members()
        if member not in (config.Supercategory.ROMS,
                          config.Supercategory.DLC,
                          config.Supercategory.UPDATES)
    ]
    possible = [supercategory for supercategory in others if jsondata.are_game_json_file_possible(supercategory) is not False]

    assert others
    assert not possible, possible


###########################################################
# Creating
###########################################################

def test_a_json_file_is_created(json_root):
    assert jsondata.create_game_json_file(gameid.GameId(ROMS, CATEGORY, SUBCATEGORY, GAME)) is True
    assert json_file(json_root).is_file()


def test_a_created_file_keeps_the_data_it_was_given(json_root):
    jsondata.create_game_json_file(
        gameid.GameId(ROMS, CATEGORY, SUBCATEGORY, GAME),
        initial_data = {"steam": {"appid": "220"}})

    assert read_json(json_file(json_root))["steam"]["appid"] == "220"


def test_a_created_file_needs_no_initial_data(json_root):
    assert jsondata.create_game_json_file(gameid.GameId(ROMS, CATEGORY, SUBCATEGORY, GAME)) is True
    assert isinstance(read_json(json_file(json_root)), dict)


def test_creating_makes_the_directories_it_needs(json_root):
    jsondata.create_game_json_file(gameid.GameId(ROMS, CATEGORY, SUBCATEGORY, GAME))

    assert json_file(json_root).parent.is_dir()


def test_an_existing_file_is_not_overwritten(json_root):
    # The file holds hand-edited data; recreating it would discard that.
    jsondata.create_game_json_file(
        gameid.GameId(ROMS, CATEGORY, SUBCATEGORY, GAME), initial_data = {"steam": {"appid": "220"}})

    jsondata.create_game_json_file(
        gameid.GameId(ROMS, CATEGORY, SUBCATEGORY, GAME), initial_data = {"steam": {"appid": "999"}})

    assert read_json(json_file(json_root))["steam"]["appid"] == "220"


def test_a_category_without_json_files_creates_nothing(json_root):
    saves = [
        member for member in config.Supercategory.members()
        if member not in (config.Supercategory.ROMS,
                          config.Supercategory.DLC,
                          config.Supercategory.UPDATES)
    ][0]

    assert jsondata.create_game_json_file(gameid.GameId(saves, CATEGORY, SUBCATEGORY, GAME)) is True
    assert not json_file(json_root).exists()


###########################################################
# Reading
###########################################################

def test_a_json_file_is_read_back(json_root):
    jsondata.create_game_json_file(
        gameid.GameId(ROMS, CATEGORY, SUBCATEGORY, GAME), initial_data = {"steam": {"appid": "220"}})

    data = jsondata.read_game_json_data(gameid.GameId(ROMS, CATEGORY, SUBCATEGORY, GAME))

    assert data is not None
    assert data.get_data()["steam"]["appid"] == "220"


def test_a_missing_json_file_reads_as_nothing(json_root):
    assert jsondata.read_game_json_data(gameid.GameId(ROMS, CATEGORY, SUBCATEGORY, GAME)) is None


def test_a_category_without_json_files_reads_as_nothing(json_root):
    saves = [
        member for member in config.Supercategory.members()
        if member not in (config.Supercategory.ROMS,
                          config.Supercategory.DLC,
                          config.Supercategory.UPDATES)
    ][0]

    assert jsondata.read_game_json_data(gameid.GameId(saves, CATEGORY, SUBCATEGORY, GAME)) is None


def test_a_read_entry_knows_its_platform(json_root):
    jsondata.create_game_json_file(gameid.GameId(ROMS, CATEGORY, SUBCATEGORY, GAME))

    data = jsondata.read_game_json_data(gameid.GameId(ROMS, CATEGORY, SUBCATEGORY, GAME))

    assert data.get_platform()


###########################################################
# Ignore lists
###########################################################

def test_an_ignore_list_starts_empty(json_root):
    assert jsondata.get_game_json_ignore_entries(gameid.GameCategories(ROMS, CATEGORY, SUBCATEGORY)) == {}


def test_an_ignore_list_is_created_on_first_read(json_root):
    jsondata.get_game_json_ignore_entries(gameid.GameCategories(ROMS, CATEGORY, SUBCATEGORY))

    assert (json_root / str(CATEGORY) / str(SUBCATEGORY) / "ignores.json").is_file()


def test_an_ignored_entry_is_recorded(json_root):
    assert jsondata.add_game_json_ignore_entry(
        gameid.GameCategories(ROMS, CATEGORY, SUBCATEGORY), "220", GAME) is True

    entries = jsondata.get_game_json_ignore_entries(gameid.GameCategories(ROMS, CATEGORY, SUBCATEGORY))
    assert "220" in entries


def test_an_ignored_entry_survives_a_reread(json_root):
    # The list is what stops a declined purchase being offered every run.
    jsondata.add_game_json_ignore_entry(gameid.GameCategories(ROMS, CATEGORY, SUBCATEGORY), "220", GAME)

    assert "220" in jsondata.get_game_json_ignore_entries(gameid.GameCategories(ROMS, CATEGORY, SUBCATEGORY))


def test_two_ignored_entries_are_both_kept(json_root):
    jsondata.add_game_json_ignore_entry(gameid.GameCategories(ROMS, CATEGORY, SUBCATEGORY), "220", GAME)
    jsondata.add_game_json_ignore_entry(gameid.GameCategories(ROMS, CATEGORY, SUBCATEGORY), "400", "Portal")

    entries = jsondata.get_game_json_ignore_entries(gameid.GameCategories(ROMS, CATEGORY, SUBCATEGORY))

    assert sorted(entries.keys()) == ["220", "400"]


def test_a_category_without_json_files_ignores_nothing(json_root):
    saves = [
        member for member in config.Supercategory.members()
        if member not in (config.Supercategory.ROMS,
                          config.Supercategory.DLC,
                          config.Supercategory.UPDATES)
    ][0]

    assert jsondata.get_game_json_ignore_entries(gameid.GameCategories(saves, CATEGORY, SUBCATEGORY)) == {}
    assert jsondata.add_game_json_ignore_entry(
        gameid.GameCategories(saves, CATEGORY, SUBCATEGORY), "220", GAME) is True


###########################################################
# Updating from what is on disk
#
# The file list is rebuilt from the game's directory, and the sub-folders a
# game ships with decide which key each file lands under.
###########################################################

@pytest.fixture
def game_root(tmp_path):
    root = tmp_path / "games" / GAME
    root.mkdir(parents = True)
    return root


@pytest.fixture
def no_store(monkeypatch):
    # The store lookup reaches the network; the file listing is what is
    # under test here.
    monkeypatch.setattr(
        jsondata.stores, "get_store_by_platform", lambda **kwargs: None)


def update(json_root, game_root):
    jsondata.create_game_json_file(gameid.GameId(ROMS, CATEGORY, SUBCATEGORY, GAME))
    assert jsondata.update_game_json_file(
        gameid.GameId(ROMS, CATEGORY, SUBCATEGORY, GAME), str(game_root)) is True
    return read_json(json_file(json_root))


def test_the_files_on_disk_are_recorded(json_root, game_root, no_store):
    write(game_root / "game.exe")

    data = update(json_root, game_root)

    assert "game.exe" in data[config.JSON_KEY_FILES]


def test_a_nested_file_is_recorded_with_its_path(json_root, game_root, no_store):
    write(game_root / "data" / "assets.bin")

    data = update(json_root, game_root)

    assert os.path.join("data", "assets.bin") in data[config.JSON_KEY_FILES]


@pytest.mark.parametrize("folder,key", [
    (config.JSON_KEY_DLC, config.JSON_KEY_DLC),
    (config.JSON_KEY_UPDATE, config.JSON_KEY_UPDATE),
    (config.JSON_KEY_EXTRA, config.JSON_KEY_EXTRA),
    (config.JSON_KEY_DEPENDENCIES, config.JSON_KEY_DEPENDENCIES),
])
def test_each_known_folder_is_recorded_under_its_own_key(json_root, game_root, no_store, folder, key):
    # These folders are installed differently from the game itself, so they
    # cannot be left in the main file list.
    write(game_root / folder / "content.bin")

    data = update(json_root, game_root)

    assert data[key] == ["content.bin"]


def test_a_known_folder_is_kept_out_of_the_main_listing(json_root, game_root, no_store):
    write(game_root / config.JSON_KEY_DLC / "content.bin")
    write(game_root / "game.exe")

    data = update(json_root, game_root)

    assert data[config.JSON_KEY_DLC] == ["content.bin"]
    assert "game.exe" in data[config.JSON_KEY_FILES]


def test_an_update_of_a_missing_json_file_reports_failure(json_root, game_root, no_store):
    assert jsondata.update_game_json_file(
        gameid.GameId(ROMS, CATEGORY, SUBCATEGORY, GAME), str(game_root)) is False


def test_a_dry_run_updates_a_new_game_without_writing_it(json_root, game_root, no_store):
    # A dry run's create writes nothing, so its update must not need the file.
    write(game_root / "game.exe")

    assert jsondata.update_game_json_file(
        gameid.GameId(ROMS, CATEGORY, SUBCATEGORY, GAME), str(game_root), flags = runoptions.CallFlags(pretend_run = True)) is True
    assert not os.path.exists(json_file(json_root))


def test_a_dry_run_builds_a_new_game_without_writing_it(json_root, game_root, no_store):
    write(game_root / "game.exe")

    assert jsondata.build_game_json_file(
        gameid.GameId(ROMS, CATEGORY, SUBCATEGORY, GAME), game_root = str(game_root), flags = runoptions.CallFlags(pretend_run = True)) is True
    assert not os.path.exists(json_file(json_root))


@pytest.mark.parametrize("category,subcategory,key", [
    (config.Category.SONY, config.Subcategory.SONY_PLAYSTATION, config.JSON_KEY_LAUNCH_FILE),
    (config.Category.COMPUTER, config.Subcategory.COMPUTER_DISC, config.JSON_KEY_TRANSFORM_FILE),
])
def test_numbered_discs_become_the_game_file(json_root, game_root, no_store, category, subcategory, key):
    # The playlist is made before the listing, so the json picks it.
    write(game_root / "Game (Disc 1).chd")
    write(game_root / "Game (Disc 2).chd")

    assert jsondata.build_game_json_file(
        gameid.GameId(ROMS, category, subcategory, GAME), game_root = str(game_root), create_disc_playlists = True) is True
    data = read_json(json_root / str(category) / str(subcategory) / (GAME + ".json"))

    assert (game_root / (GAME + ".m3u")).exists()
    assert GAME + ".m3u" in data[config.JSON_KEY_FILES]
    assert data[key] == GAME + ".m3u"


def test_a_failed_disc_playlist_stops_the_build(json_root, game_root, no_store, monkeypatch):
    monkeypatch.setattr(jsondata.playlist, "generate_disc_playlist", lambda **kwargs: False)

    assert jsondata.build_game_json_file(
        gameid.GameId(ROMS, CATEGORY, SUBCATEGORY, GAME), game_root = str(game_root), create_disc_playlists = True) is False
    assert not os.path.exists(json_file(json_root))


def test_without_the_flag_a_game_folder_is_left_untouched(json_root, game_root, no_store):
    # Lockers may be read-only, so writing a playlist must be asked for.
    write(game_root / "Game (Disc 1).chd")
    write(game_root / "Game (Disc 2).chd")

    assert jsondata.build_game_json_file(
        gameid.GameId(ROMS, config.Category.SONY, config.Subcategory.SONY_PLAYSTATION, GAME), game_root = str(game_root)) is True

    assert not (game_root / (GAME + ".m3u")).exists()


def test_building_every_game_passes_the_playlist_flag_on(monkeypatch):
    built = []
    monkeypatch.setattr(jsondata.gamecollection, "find_locker_game_names", lambda *args: [GAME])
    monkeypatch.setattr(jsondata, "build_game_json_file", lambda **kwargs: built.append(kwargs) or True)

    assert jsondata.build_all_game_json_files(
        categories = [config.Category.SONY], subcategories = [config.Subcategory.SONY_PLAYSTATION],
        create_disc_playlists = True) is True

    assert [kwargs["create_disc_playlists"] for kwargs in built] == [True]


def test_only_game_roms_get_a_disc_playlist(json_root, game_root, no_store, monkeypatch):
    # Dlc and update folders are not launched on their own.
    called = []
    monkeypatch.setattr(jsondata.playlist, "generate_disc_playlist", lambda **kwargs: called.append(kwargs) or True)

    jsondata.build_game_json_file(
        gameid.GameId(config.Supercategory.DLC, CATEGORY, SUBCATEGORY, GAME), game_root = str(game_root), create_disc_playlists = True)

    assert called == []


def test_a_category_without_json_files_updates_nothing(json_root, game_root, no_store):
    saves = [
        member for member in config.Supercategory.members()
        if member not in (config.Supercategory.ROMS,
                          config.Supercategory.DLC,
                          config.Supercategory.UPDATES)
    ][0]

    assert jsondata.update_game_json_file(
        gameid.GameId(saves, CATEGORY, SUBCATEGORY, GAME), str(game_root)) is True


def test_an_empty_game_directory_records_no_files(json_root, game_root, no_store):
    data = update(json_root, game_root)

    assert config.JSON_KEY_FILES not in data or data[config.JSON_KEY_FILES] == []


###########################################################
# Encrypted files on disk
###########################################################

RECORDS_PHRASE = "records-phrase"


@pytest.fixture
def locker_phrase(monkeypatch):
    state = {"passphrase": RECORDS_PHRASE}
    monkeypatch.setattr(
        jsondata.lockerinfo.LockerInfo, "get_passphrase", lambda self: state["passphrase"])
    return state


def test_an_encrypted_file_is_recorded_under_its_embedded_name(json_root, game_root, no_store, locker_phrase, monkeypatch):
    write(game_root / "abc.enc")
    monkeypatch.setattr(
        jsondata.cryption, "get_embedded_filename",
        lambda src, passphrase, **kwargs: "game.nes" if passphrase == RECORDS_PHRASE else None)

    data = update(json_root, game_root)

    assert data[config.JSON_KEY_FILES] == ["game.nes"]


def test_without_a_passphrase_files_are_recorded_as_stored(json_root, game_root, no_store, locker_phrase, monkeypatch):
    # Reading an embedded name needs the passphrase, so none is attempted.
    write(game_root / "abc.enc")
    locker_phrase["passphrase"] = None
    monkeypatch.setattr(
        jsondata.cryption, "get_embedded_filename",
        lambda *args, **kwargs: pytest.fail("no embedded name can be read without a passphrase"))

    data = update(json_root, game_root)

    assert data[config.JSON_KEY_FILES] == ["abc.enc"]


###########################################################
# Store data and launch files
###########################################################

def json_path(json_root, category, subcategory, name = GAME):
    return json_root / str(category) / str(subcategory) / (name + ".json")


def update_as(json_root, game_root, supercategory = ROMS, category = CATEGORY, subcategory = SUBCATEGORY):
    jsondata.create_game_json_file(gameid.GameId(supercategory, category, subcategory, GAME))
    assert jsondata.update_game_json_file(gameid.GameId(supercategory, category, subcategory, GAME), str(game_root)) is True
    return read_json(json_path(json_root, category, subcategory))


class FakeStore:

    def __init__(self, latest = None):
        self.latest = latest
        self.asked = []
        self.url = None
        self.url_asked = []

    def get_key(self):
        return "store"

    def get_info_identifier_key(self):
        return config.JSON_KEY_STORE_APPID

    def get_page_identifier_key(self):
        return config.JSON_KEY_STORE_NAME

    def is_valid_page_identifier(self, identifier):
        return isinstance(identifier, str) and len(identifier) > 0

    def get_latest_jsondata(self, identifier, branch, **kwargs):
        self.asked.append((identifier, branch))
        return self.latest

    def get_latest_url(self, identifier, **kwargs):
        self.url_asked.append(identifier)
        return self.url


@pytest.fixture
def store(monkeypatch):
    holder = {"store": FakeStore()}
    monkeypatch.setattr(jsondata.stores, "get_store_by_platform", lambda **kwargs: holder["store"])
    return holder


def latest(**values):
    from joybox import jsondata as jsondata_module
    return jsondata_module.JsonData(json_data = dict(values), json_platform = None)


def test_a_manually_imported_game_gets_generated_store_ids(json_root, game_root, store, monkeypatch):
    monkeypatch.setattr(jsondata.strings, "generate_unique_id", lambda: "unique-id")
    zoom = config.Subcategory.COMPUTER_ZOOM

    data = update_as(json_root, game_root, subcategory = zoom)

    assert data["store"][config.JSON_KEY_STORE_APPID] == "unique-id"
    assert data["store"][config.JSON_KEY_STORE_APPNAME] == jsondata.strings.get_slug_string(GAME)
    assert data["store"][config.JSON_KEY_STORE_NAME] == GAME
    assert store["store"].asked == [("unique-id", None)]


def test_latest_store_data_is_merged_under_the_store_key(json_root, game_root, store):
    write(json_path(json_root, CATEGORY, SUBCATEGORY), json.dumps({
        "store": {config.JSON_KEY_STORE_APPID: "220", config.JSON_KEY_STORE_BRANCHID: "beta"}}))
    store["store"].latest = latest(**{
        config.JSON_KEY_STORE_NAME: "Half-Life 2",
        config.JSON_KEY_STORE_BUILDID: "500",
        config.JSON_KEY_STORE_PATHS: ["saves", os.path.join("saves", "slot1")]})

    data = update_as(json_root, game_root)

    assert store["store"].asked == [("220", "beta")]
    assert data["store"][config.JSON_KEY_STORE_NAME] == "Half-Life 2"
    assert data["store"][config.JSON_KEY_STORE_BUILDID] == "500"
    assert data["store"][config.JSON_KEY_STORE_PATHS] == ["saves"]


def test_whole_root_and_repeated_paths_leave_the_record(json_root, game_root, store):
    installdir = config.TOKEN_STORE_INSTALL_DIR + "/steamapps/common/Game"
    roaming = config.TOKEN_USER_PROFILE_DIR + "/AppData/Roaming"
    write(json_path(json_root, CATEGORY, SUBCATEGORY), json.dumps({"store": {
        config.JSON_KEY_STORE_APPID: "220", config.JSON_KEY_STORE_PATHS: [roaming, installdir + "/Save.ini"]}}))
    store["store"].latest = latest(**{
        config.JSON_KEY_STORE_INSTALLDIR: installdir,
        config.JSON_KEY_STORE_PATHS: [config.TOKEN_GAME_INSTALL_DIR + "/save.ini"]})

    data = update_as(json_root, game_root)

    assert data["store"][config.JSON_KEY_STORE_PATHS] == [installdir + "/Save.ini"]


def test_a_recorded_path_in_another_spelling_is_merged(json_root, game_root, store):
    documents = config.TOKEN_USER_PROFILE_DIR + "/Documents"
    write(json_path(json_root, CATEGORY, SUBCATEGORY), json.dumps({"store": {
        config.JSON_KEY_STORE_APPID: "220", config.JSON_KEY_STORE_PATHS: [documents + "/my games/borderlands"]}}))
    store["store"].latest = latest(**{config.JSON_KEY_STORE_PATHS: [documents + "/My Games/Borderlands"]})

    data = update_as(json_root, game_root)

    assert data["store"][config.JSON_KEY_STORE_PATHS] == [documents + "/My Games/Borderlands"]


def test_a_default_build_id_does_not_replace_a_known_one(json_root, game_root, store):
    write(json_path(json_root, CATEGORY, SUBCATEGORY), json.dumps({
        "store": {config.JSON_KEY_STORE_APPID: "220", config.JSON_KEY_STORE_BUILDID: "500"}}))
    store["store"].latest = latest(**{config.JSON_KEY_STORE_BUILDID: config.DEFAULT_BUILDID})

    data = update_as(json_root, game_root)

    assert data["store"][config.JSON_KEY_STORE_BUILDID] == "500"


def test_a_default_build_id_fills_an_empty_one(json_root, game_root, store):
    write(json_path(json_root, CATEGORY, SUBCATEGORY), json.dumps({
        "store": {config.JSON_KEY_STORE_APPID: "220"}}))
    store["store"].latest = latest(**{config.JSON_KEY_STORE_BUILDID: config.DEFAULT_BUILDID})

    data = update_as(json_root, game_root)

    assert data["store"][config.JSON_KEY_STORE_BUILDID] == config.DEFAULT_BUILDID


def store_json(json_root, **values):
    write(json_path(json_root, CATEGORY, SUBCATEGORY), json.dumps({"store": dict(values)}))


def test_an_empty_store_page_url_is_looked_up_by_name(json_root, game_root, store):
    store_json(json_root, **{config.JSON_KEY_STORE_APPID: "220", config.JSON_KEY_STORE_APPURL: ""})
    store["store"].latest = latest(**{config.JSON_KEY_STORE_NAME: "Half-Life 2"})
    store["store"].url = "https://store.example/half-life-2"

    data = update_as(json_root, game_root)

    assert store["store"].url_asked == ["Half-Life 2"]
    assert data["store"][config.JSON_KEY_STORE_APPURL] == "https://store.example/half-life-2"


def test_a_known_store_page_url_is_not_looked_up(json_root, game_root, store):
    store_json(json_root, **{
        config.JSON_KEY_STORE_APPID: "220",
        config.JSON_KEY_STORE_NAME: "Half-Life 2",
        config.JSON_KEY_STORE_APPURL: "https://store.example/hl2"})
    store["store"].latest = latest()
    store["store"].url = "https://store.example/other"

    data = update_as(json_root, game_root)

    assert store["store"].url_asked == []
    assert data["store"][config.JSON_KEY_STORE_APPURL] == "https://store.example/hl2"


def test_a_store_page_url_not_found_stays_empty(json_root, game_root, store):
    store_json(json_root, **{
        config.JSON_KEY_STORE_APPID: "220",
        config.JSON_KEY_STORE_NAME: "Half-Life 2",
        config.JSON_KEY_STORE_APPURL: ""})
    store["store"].latest = latest()

    data = update_as(json_root, game_root)

    assert store["store"].url_asked == ["Half-Life 2"]
    assert data["store"][config.JSON_KEY_STORE_APPURL] == ""


def test_a_game_without_a_store_name_looks_up_no_page_url(json_root, game_root, store):
    store_json(json_root, **{config.JSON_KEY_STORE_APPID: "220"})
    store["store"].latest = latest()
    store["store"].url = "https://store.example/other"

    data = update_as(json_root, game_root)

    assert store["store"].url_asked == []
    assert config.JSON_KEY_STORE_APPURL not in data["store"]


def test_no_latest_store_data_looks_up_no_page_url(json_root, game_root, store):
    store_json(json_root, **{config.JSON_KEY_STORE_APPID: "220", config.JSON_KEY_STORE_NAME: "Half-Life 2"})

    update_as(json_root, game_root)

    assert store["store"].url_asked == []


def test_a_console_game_launches_its_best_file(json_root, game_root, no_store):
    write(game_root / "Game (USA).nes")
    nes = config.Subcategory.NINTENDO_NES

    data = update_as(json_root, game_root, category = config.Category.NINTENDO, subcategory = nes)

    assert data[config.JSON_KEY_LAUNCH_FILE] == "Game (USA).nes"


def test_a_console_game_without_files_has_no_launch_file(json_root, game_root, no_store):
    nes = config.Subcategory.NINTENDO_NES

    data = update_as(json_root, game_root, category = config.Category.NINTENDO, subcategory = nes)

    assert config.JSON_KEY_LAUNCH_FILE not in data


def test_a_set_game_launches_by_its_set_folder(json_root, game_root, no_store):
    write(game_root / "jak_gdg" / "jakksgodiegogo.u4")
    jakks = config.Subcategory.OTHER_JAKKS_PACIFIC_TV_GAMES

    data = update_as(json_root, game_root, category = config.Category.OTHER, subcategory = jakks)

    assert data[config.JSON_KEY_LAUNCH_NAME] == "jak_gdg"


def test_a_set_game_keeps_a_launch_name_it_has(json_root, game_root, no_store):
    arcade = config.Subcategory.OTHER_ARCADE
    write(game_root / "nwarr" / "vphu.03f")
    write(json_path(json_root, config.Category.OTHER, arcade), json.dumps({config.JSON_KEY_LAUNCH_NAME: "vhunt"}))

    data = update_as(json_root, game_root, category = config.Category.OTHER, subcategory = arcade)

    assert data[config.JSON_KEY_LAUNCH_NAME] == "vhunt"


@pytest.mark.parametrize("files", [
    ["1942/04.bin", "1943/01.bin"],
    ["1942/04.bin", "readme.txt"],
])
def test_a_set_game_without_one_set_folder_has_no_launch_name(json_root, game_root, no_store, files):
    for file in files:
        write(game_root / file)
    arcade = config.Subcategory.OTHER_ARCADE

    data = update_as(json_root, game_root, category = config.Category.OTHER, subcategory = arcade)

    assert config.JSON_KEY_LAUNCH_NAME not in data


def test_a_set_game_without_files_has_no_launch_name(json_root, game_root, no_store):
    arcade = config.Subcategory.OTHER_ARCADE

    data = update_as(json_root, game_root, category = config.Category.OTHER, subcategory = arcade)

    assert config.JSON_KEY_LAUNCH_NAME not in data


def test_a_title_id_platform_gets_no_launch_name_from_its_folders(json_root, game_root, no_store):
    write(game_root / "PCSE00000" / "eboot.bin")
    vita = config.Subcategory.SONY_PLAYSTATION_VITA

    data = update_as(json_root, game_root, category = config.Category.SONY, subcategory = vita)

    assert config.JSON_KEY_LAUNCH_NAME not in data


def test_dlc_content_is_listed_flat_without_a_store(json_root, game_root, monkeypatch):
    monkeypatch.setattr(
        jsondata.stores, "get_store_by_platform", lambda **kwargs: pytest.fail("dlc has no store data"))
    write(game_root / config.JSON_KEY_DLC / "content.bin")

    data = update_as(json_root, game_root, supercategory = config.Supercategory.DLC)

    assert data[config.JSON_KEY_FILES] == [os.path.join(config.JSON_KEY_DLC, "content.bin")]
    assert config.JSON_KEY_DLC not in data
    assert config.JSON_KEY_TRANSFORM_FILE not in data


def test_a_json_directory_that_cannot_be_made_creates_nothing(json_root, monkeypatch):
    monkeypatch.setattr(jsondata.fileops, "make_directory", lambda **kwargs: False)

    assert jsondata.create_game_json_file(gameid.GameId(ROMS, CATEGORY, SUBCATEGORY, GAME)) is False
    assert not json_file(json_root).exists()


def test_an_unwritable_json_file_fails_the_update(json_root, game_root, no_store, monkeypatch):
    jsondata.create_game_json_file(gameid.GameId(ROMS, CATEGORY, SUBCATEGORY, GAME))
    monkeypatch.setattr(jsondata.serialization, "write_json_file", lambda **kwargs: False)

    assert jsondata.update_game_json_file(gameid.GameId(ROMS, CATEGORY, SUBCATEGORY, GAME), str(game_root)) is False


###########################################################
# Building json files
###########################################################

@pytest.fixture
def building(monkeypatch):
    state = {"created": [], "updated": [], "create_ok": True, "update_ok": True}

    def create_game_json_file(game, **kwargs):
        state["created"].append(game.name)
        return state["create_ok"]

    def update_game_json_file(game, game_root, locker_type, **kwargs):
        state["updated"].append((game.name, game_root, locker_type))
        return state["update_ok"]

    monkeypatch.setattr(jsondata, "create_game_json_file", create_game_json_file)
    monkeypatch.setattr(jsondata, "update_game_json_file", update_game_json_file)
    monkeypatch.setattr(jsondata.logger, "log_info", lambda message, **kwargs: None)
    return state


def test_building_creates_then_updates_from_the_game_root(building, game_root):
    assert jsondata.build_game_json_file(gameid.GameId(ROMS, CATEGORY, SUBCATEGORY, GAME), game_root = str(game_root)) is True
    assert building["created"] == [GAME]
    assert building["updated"] == [(GAME, str(game_root), None)]


def test_building_defaults_to_the_locker_game_root(building, game_root, monkeypatch):
    monkeypatch.setattr(jsondata.environment, "get_locker_gaming_files_dir", lambda *args, **kwargs: str(game_root))

    assert jsondata.build_game_json_file(gameid.GameId(ROMS, CATEGORY, SUBCATEGORY, GAME)) is True
    assert building["updated"][0][1] == str(game_root)


def test_building_without_a_game_root_does_nothing(building, tmp_path, monkeypatch):
    monkeypatch.setattr(jsondata.environment, "get_locker_gaming_files_dir", lambda *args, **kwargs: str(tmp_path / "absent"))

    assert jsondata.build_game_json_file(gameid.GameId(ROMS, CATEGORY, SUBCATEGORY, GAME)) is False
    assert building["created"] == []


def test_a_failed_create_skips_the_update(building, game_root):
    building["create_ok"] = False

    assert jsondata.build_game_json_file(gameid.GameId(ROMS, CATEGORY, SUBCATEGORY, GAME), game_root = str(game_root)) is False
    assert building["updated"] == []


def test_building_reports_the_update_result(building, game_root):
    building["update_ok"] = False

    assert jsondata.build_game_json_file(gameid.GameId(ROMS, CATEGORY, SUBCATEGORY, GAME), game_root = str(game_root)) is False


@pytest.fixture
def every_game(monkeypatch):
    state = {"built": [], "result": True, "lockers": []}

    def find_locker_game_names(game_supercategory, game_category, game_subcategory, locker_type):
        state["lockers"].append(locker_type)
        return ["%s/A" % game_subcategory, "%s/B" % game_subcategory]

    def build_game_json_file(game, **kwargs):
        state["built"].append(game.name)
        return state["result"]

    monkeypatch.setattr(jsondata.gamecollection, "find_locker_game_names", find_locker_game_names)
    monkeypatch.setattr(jsondata, "build_game_json_file", build_game_json_file)
    return state


def test_building_everything_visits_every_subcategory(every_game):
    assert jsondata.build_all_game_json_files() is True

    expected = sum(len(config.subcategory_map[category]) for category in config.Category.members()) * 2
    assert len(every_game["built"]) == expected


def test_building_can_be_limited_to_categories_and_subcategories(every_game):
    assert jsondata.build_all_game_json_files(
        locker_type = "Primary", categories = [str(CATEGORY)], subcategories = [str(SUBCATEGORY)]) is True
    assert every_game["built"] == ["%s/A" % SUBCATEGORY, "%s/B" % SUBCATEGORY]
    assert every_game["lockers"] == ["Primary"]


def test_building_everything_stops_at_a_failure(every_game):
    every_game["result"] = False

    assert jsondata.build_all_game_json_files() is False
    assert len(every_game["built"]) == 1
