# Third-party imports
import pytest

# Local imports
from joybox import gameid
from joybox import runoptions
from joybox import config, metadata as metadata_module, metadataentry
from joybox.collection import metadata


###########################################################
# Game metadata entries
#
# The metadata file is what the front end reads, so an entry that is not
# written is a game nobody can see, and one that is rewritten from stale data
# loses whatever was filled in by hand.
###########################################################

ROMS = config.Supercategory.ROMS
CATEGORY = config.Category.COMPUTER
SUBCATEGORY = config.subcategory_map[config.Category.COMPUTER][0]
GAME = "Half-Life 2"
THE_GAME = gameid.GameId(ROMS, CATEGORY, SUBCATEGORY, GAME)


@pytest.fixture
def metadata_root(monkeypatch, tmp_path):
    # The metadata and json trees, rooted somewhere disposable.
    root = tmp_path / "metadata"
    json_root = tmp_path / "json"
    root.mkdir()
    json_root.mkdir()

    monkeypatch.setattr(
        metadata.environment, "get_game_metadata_file",
        lambda game_category, game_subcategory: str(
            root / ("%s - %s.txt" % (game_category, game_subcategory))))
    monkeypatch.setattr(
        metadata.environment, "get_game_json_metadata_file",
        lambda game_supercategory, game_category, game_subcategory, game_name: str(
            json_root / str(game_category) / str(game_subcategory) / (game_name + ".json")))
    monkeypatch.setattr(
        metadata.environment, "get_game_json_metadata_root_dir", lambda: str(json_root))
    monkeypatch.setattr(
        metadata.environment, "get_game_published_metadata_root_dir", lambda: str(tmp_path / "published"))
    assets_root = tmp_path / "assets"
    assets_root.mkdir()
    monkeypatch.setattr(
        metadata.environment, "get_locker_gaming_assets_root_dir", lambda: str(assets_root))
    monkeypatch.setattr(
        metadata.environment, "get_locker_gaming_asset_file",
        lambda game_category, game_subcategory, game_name, asset_type: str(
            assets_root / str(asset_type) / (game_name + asset_type.cval())))
    return {"root": root, "json_root": json_root, "assets_root": assets_root}


def metadata_file(metadata_root):
    return metadata_root["root"] / ("%s - %s.txt" % (CATEGORY, SUBCATEGORY))


def load(metadata_root):
    obj = metadata_module.Metadata()
    obj.import_from_metadata_file(metadata_file = str(metadata_file(metadata_root)))
    return obj


def platform_of():
    from joybox import gamenaming
    return gamenaming.derive_game_platform_from_categories(SUBCATEGORY)


def create(metadata_root, **kwargs):
    defaults = dict(game = THE_GAME)
    defaults.update(kwargs)
    return metadata.create_game_metadata_entry(**defaults)


###########################################################
# Which categories keep metadata
###########################################################

def test_games_keep_metadata_entries():
    assert metadata.are_game_metadata_file_possible(ROMS) is True


def test_anything_that_is_not_a_game_keeps_none():
    # Saves, dlc and updates hang off a game rather than being listed.
    possible = [supercategory for supercategory in config.Supercategory.members()
                if supercategory != ROMS and metadata.are_game_metadata_file_possible(supercategory) is not False]

    assert not possible, possible


###########################################################
# Creating an entry
###########################################################

def test_an_entry_is_written(metadata_root):
    assert create(metadata_root) is True
    assert metadata_file(metadata_root).is_file()


def test_a_created_entry_is_found_by_name(metadata_root):
    create(metadata_root)

    assert load(metadata_root).has_game(platform_of(), GAME) is True


def test_a_created_entry_knows_its_categories(metadata_root):
    create(metadata_root)

    entry = load(metadata_root).get_game(platform_of(), GAME)

    assert entry.get_category() == CATEGORY
    assert entry.get_subcategory() == SUBCATEGORY


def test_a_created_entry_points_at_its_json_file(metadata_root):
    # The path is stored relative to the json root so the collection can move.
    create(metadata_root)

    entry = load(metadata_root).get_game(platform_of(), GAME)

    assert entry.get_file().endswith(GAME + ".json")
    assert not entry.get_file().startswith(str(metadata_root["json_root"]))


@pytest.mark.parametrize("getter,expected", [
    ("get_players", "1"),
    ("get_coop", "No"),
    ("get_playable", "Yes"),
])
def test_a_created_entry_gets_sensible_defaults(metadata_root, getter, expected):
    # The front end filters on these, and an entry missing them is hidden.
    create(metadata_root)

    entry = load(metadata_root).get_game(platform_of(), GAME)

    assert getattr(entry, getter)() == expected


def test_a_store_url_is_recorded(metadata_root):
    create(metadata_root, game_url = "https://store.example/app/220")

    entry = load(metadata_root).get_game(platform_of(), GAME)

    assert entry.get_url() == "https://store.example/app/220"


@pytest.mark.parametrize("url", ["", None, "not-a-url", "ftp://example.test"])
def test_something_that_is_not_a_web_url_is_not_recorded(metadata_root, url):
    create(metadata_root, game_url = url)

    entry = load(metadata_root).get_game(platform_of(), GAME)

    assert not entry.get_url()


def test_initial_data_is_kept(metadata_root):
    initial = metadataentry.MetadataEntry()
    initial.set_developer("Valve")

    create(metadata_root, initial_data = initial)

    assert load(metadata_root).get_game(platform_of(), GAME).get_developer() == "Valve"


def test_initial_data_does_not_override_the_entrys_own_identity(metadata_root):
    initial = metadataentry.MetadataEntry()
    initial.set_game("Something Else")

    create(metadata_root, initial_data = initial)

    assert load(metadata_root).has_game(platform_of(), GAME) is True


def test_an_existing_entry_is_left_alone(metadata_root):
    # The entry holds scraped and hand-edited data; recreating it would
    # discard all of it.
    initial = metadataentry.MetadataEntry()
    initial.set_developer("Valve")
    create(metadata_root, initial_data = initial)

    replacement = metadataentry.MetadataEntry()
    replacement.set_developer("Someone Else")
    create(metadata_root, initial_data = replacement)

    assert load(metadata_root).get_game(platform_of(), GAME).get_developer() == "Valve"


def test_a_second_game_joins_the_same_file(metadata_root):
    create(metadata_root)
    create(metadata_root, game = THE_GAME._replace(name = "Portal"))

    loaded = load(metadata_root)

    assert loaded.has_game(platform_of(), GAME) is True
    assert loaded.has_game(platform_of(), "Portal") is True


def test_a_dry_run_adds_no_entry_to_an_existing_file(metadata_root):
    create(metadata_root)
    before = metadata_file(metadata_root).read_text(encoding = "utf8")

    assert create(metadata_root, game = THE_GAME._replace(name = "Portal"), flags = runoptions.CallFlags(pretend_run = True)) is True
    assert metadata_file(metadata_root).read_text(encoding = "utf8") == before


def test_a_dry_run_creates_no_metadata_file(metadata_root):
    assert create(metadata_root, flags = runoptions.CallFlags(pretend_run = True)) is True
    assert not metadata_file(metadata_root).exists()


def test_a_category_without_metadata_writes_nothing(metadata_root):
    saves = [
        member for member in config.Supercategory.members() if member != ROMS][0]

    assert create(metadata_root, game = THE_GAME._replace(supercategory = saves)) is True
    assert not metadata_file(metadata_root).exists()


def test_a_missing_metadata_file_loads_empty(metadata_root):
    assert metadata.load_metadata_file(str(metadata_file(metadata_root))).get_sorted_platforms() == []


def test_a_written_metadata_file_loads_back(metadata_root):
    obj = metadata_module.Metadata()
    obj.set_game(platform_of(), GAME, metadata.build_new_game_entry(THE_GAME))

    metadata.write_metadata_file(obj, str(metadata_file(metadata_root)))

    assert metadata.load_metadata_file(str(metadata_file(metadata_root))).has_game(platform_of(), GAME)


def test_a_new_entry_points_at_its_json_file_with_defaults(metadata_root):
    entry = metadata.build_new_game_entry(THE_GAME, game_url = "https://store.example/hl2")

    assert entry.get_file() == "%s/%s/%s.json" % (CATEGORY, SUBCATEGORY, GAME)
    assert (entry.get_players(), entry.get_coop(), entry.get_playable()) == ("1", "No", "Yes")
    assert entry.get_url() == "https://store.example/hl2"


###########################################################
# Updating an entry
###########################################################

@pytest.fixture
def scraping(monkeypatch):
    # Whatever a store or the scrapers would have returned.
    state = {"latest": None, "store": None, "collected": []}

    monkeypatch.setattr(
        metadata.stores, "get_store_by_platform", lambda **kwargs: state["store"])

    def collect_metadata_from_all(**kwargs):
        state["collected"].append(kwargs)
        return state["latest"]

    monkeypatch.setattr(
        metadata.metadatacollector, "collect_metadata_from_all", collect_metadata_from_all)
    monkeypatch.setattr(
        metadata, "read_game_json_data", lambda **kwargs: None)
    return state


def update(metadata_root, **kwargs):
    defaults = dict(game = THE_GAME)
    defaults.update(kwargs)
    return metadata.update_game_metadata_entry(**defaults)


def scraped(**values):
    entry = metadataentry.MetadataEntry()
    for key, value in values.items():
        getattr(entry, "set_" + key)(value)
    return entry


def test_a_missing_entry_is_not_updated(metadata_root, scraping):
    assert update(metadata_root) is True
    assert scraping["collected"] == []


def test_the_scrapers_are_given_the_callers_tally(metadata_root, scraping):
    create(metadata_root)
    stats = object()

    update(metadata_root, stats = stats)

    assert scraping["collected"][0]["stats"] is stats


def test_an_incomplete_entry_is_filled_in(metadata_root, scraping):
    create(metadata_root)
    scraping["latest"] = scraped(developer = "Valve")

    assert update(metadata_root) is True
    assert load(metadata_root).get_game(platform_of(), GAME).get_developer() == "Valve"


# An entry with every downloadable key already filled in
def complete_entry():
    complete = metadataentry.MetadataEntry()
    for key in config.metadata_keys_downloadable:
        getattr(complete, "set_" + key)("already here")
    return complete


def test_a_complete_entry_is_left_alone(metadata_root, scraping):
    # Scraping every entry on every run would hammer the sources for nothing.
    create(metadata_root, initial_data = complete_entry())

    update(metadata_root)

    assert scraping["collected"] == []


def test_a_complete_entry_can_be_refreshed_on_request(metadata_root, scraping):
    create(metadata_root, initial_data = complete_entry())

    update(metadata_root, force = True)

    assert len(scraping["collected"]) == 1


def test_an_update_scrapes_for_the_game_it_was_asked_about(metadata_root, scraping):
    create(metadata_root)

    update(metadata_root)

    assert scraping["collected"][0]["game_name"] == GAME


def test_nothing_found_leaves_the_entry_as_it_was(metadata_root, scraping):
    create(metadata_root)
    scraping["latest"] = None

    assert update(metadata_root) is True
    assert load(metadata_root).has_game(platform_of(), GAME) is True


def test_a_category_without_metadata_updates_nothing(metadata_root, scraping):
    saves = [
        member for member in config.Supercategory.members() if member != ROMS][0]

    assert update(metadata_root, game = THE_GAME._replace(supercategory = saves)) is True
    assert scraping["collected"] == []


###########################################################
# Listing assets
#
# The front end shows only the artwork an entry lists, so a cover dropped into
# the locker by hand has to reach entries that need nothing else.
###########################################################

def add_boxfront(metadata_root):
    boxfront = metadata_root["assets_root"] / "BoxFront" / (GAME + ".jpg")
    boxfront.parent.mkdir()
    boxfront.write_text("cover")
    return boxfront


def listed_boxfront(metadata_root):
    return load(metadata_root).get_game(platform_of(), GAME).get_boxfront()


# The two ways a listed game's assets are matched to the locker
@pytest.fixture(params = ["update_game_metadata_entry", "sync_game_metadata_assets"])
def sync(request, scraping):
    return getattr(metadata, request.param)


def test_a_new_cover_is_listed_on_a_complete_entry(metadata_root, scraping, sync):
    create(metadata_root, initial_data = complete_entry())
    add_boxfront(metadata_root)

    assert sync(THE_GAME) is True
    assert listed_boxfront(metadata_root) == "BoxFront/%s.jpg" % GAME
    assert scraping["collected"] == []


def test_a_removed_cover_is_no_longer_listed(metadata_root, sync):
    create(metadata_root, initial_data = complete_entry())
    boxfront = add_boxfront(metadata_root)
    sync(THE_GAME)
    boxfront.unlink()

    assert sync(THE_GAME) is True
    assert listed_boxfront(metadata_root) is None


def test_an_unavailable_locker_keeps_the_listed_covers(metadata_root, sync, monkeypatch):
    create(metadata_root, initial_data = complete_entry())
    add_boxfront(metadata_root).unlink()
    entry = load(metadata_root)
    entry.get_game(platform_of(), GAME).set_boxfront("BoxFront/kept.jpg")
    entry.export_to_metadata_file(metadata_file = str(metadata_file(metadata_root)))
    monkeypatch.setattr(
        metadata.environment, "get_locker_gaming_assets_root_dir",
        lambda: str(metadata_root["root"] / "unmounted"))

    assert sync(THE_GAME) is True
    assert listed_boxfront(metadata_root) == "BoxFront/kept.jpg"


def test_unchanged_assets_do_not_rewrite_the_file(metadata_root, sync, monkeypatch):
    create(metadata_root, initial_data = complete_entry())
    add_boxfront(metadata_root)
    sync(THE_GAME)
    written = []
    monkeypatch.setattr(metadata, "write_metadata_file", lambda **kwargs: written.append(kwargs) or True)

    assert sync(THE_GAME) is True
    assert written == []


def test_a_dry_run_lists_no_cover(metadata_root, sync):
    create(metadata_root, initial_data = complete_entry())
    add_boxfront(metadata_root)

    assert sync(THE_GAME, flags = runoptions.CallFlags(pretend_run = True)) is True
    assert listed_boxfront(metadata_root) is None


def test_a_cover_is_listed_when_nothing_was_scraped(metadata_root, scraping):
    create(metadata_root)
    add_boxfront(metadata_root)

    assert update(metadata_root) is True
    assert listed_boxfront(metadata_root) == "BoxFront/%s.jpg" % GAME


def test_a_game_without_an_entry_lists_nothing(metadata_root, sync):
    add_boxfront(metadata_root)

    assert sync(THE_GAME) is True
    assert not metadata_file(metadata_root).exists()


###########################################################
# Publishing
#
# The published html is what gets read on a phone away from the machine, so
# every entry in the metadata has to reach it.
###########################################################

@pytest.fixture
def published(tmp_path):
    return tmp_path / "published"


def publish(metadata_root):
    return metadata.publish_game_metadata_entries(ROMS, CATEGORY)


def published_file(published):
    return published / (str(CATEGORY) + ".html")


def test_publishing_writes_a_page_for_the_category(metadata_root, published):
    create(metadata_root)

    assert publish(metadata_root) is True
    assert published_file(published).is_file()


def test_a_published_page_names_every_game(metadata_root, published):
    create(metadata_root)
    create(metadata_root, game = THE_GAME._replace(name = "Portal"))

    publish(metadata_root)
    contents = published_file(published).read_text()

    assert GAME in contents
    assert "Portal" in contents


def test_a_published_page_is_a_whole_document(metadata_root, published):
    create(metadata_root)

    publish(metadata_root)
    contents = published_file(published).read_text()

    assert contents.startswith(config.PUBLISH_HTML_HEADER % CATEGORY)
    assert contents.endswith(config.PUBLISH_HTML_FOOTER)


def test_a_category_with_no_metadata_still_publishes_a_page(metadata_root, published):
    # An empty page is how the front end shows a category with nothing in it.
    assert publish(metadata_root) is True
    assert published_file(published).is_file()


def test_published_rows_alternate(metadata_root, published):
    # The odd and even row templates are what make the table readable.
    create(metadata_root)
    create(metadata_root, game = THE_GAME._replace(name = "Portal"))

    publish(metadata_root)
    contents = published_file(published).read_text()

    odd_marker = config.PUBLISH_HTML_ENTRY_ODD.split("%s", maxsplit = 1)[0]
    even_marker = config.PUBLISH_HTML_ENTRY_EVEN.split("%s", maxsplit = 1)[0]
    assert odd_marker in contents
    assert even_marker in contents


def test_initial_values_override_the_defaults(metadata_root):
    create(metadata_root, initial_data = scraped(players = "4", coop = "Yes", playable = "No"))

    entry = load(metadata_root).get_game(platform_of(), GAME)
    assert (entry.get_players(), entry.get_coop(), entry.get_playable()) == ("4", "Yes", "No")


def test_an_update_limited_to_present_keys_is_skipped(metadata_root, scraping):
    create(metadata_root)

    assert update(metadata_root, keys = [config.METADATA_KEY_PLAYERS]) is True
    assert scraping["collected"] == []


class FakeStore:

    def __init__(self, latest):
        self.latest = latest
        self.asked = []

    def get_key(self):
        return "steam"

    def get_metadata_identifier_key(self):
        return "appurl"

    def is_valid_metadata_identifier(self, identifier):
        return isinstance(identifier, str) and len(identifier) > 0

    def get_latest_metadata(self, identifier, **kwargs):
        self.asked.append(identifier)
        return self.latest


class FakeJson:

    def __init__(self, value = None):
        self.value = value

    def get_subvalue(self, key, subkey):
        return "%s/%s" % (key, subkey) if self.value is None else self.value


def test_a_store_game_is_updated_from_its_store(metadata_root, scraping, monkeypatch):
    create(metadata_root)
    scraping["store"] = FakeStore(scraped(developer = "Valve"))
    monkeypatch.setattr(metadata, "read_game_json_data", lambda **kwargs: FakeJson())

    assert update(metadata_root) is True
    assert scraping["store"].asked == ["steam/appurl"]
    assert scraping["collected"] == []
    assert load(metadata_root).get_game(platform_of(), GAME).get_developer() == "Valve"


def test_a_store_game_without_json_data_is_collected(metadata_root, scraping):
    create(metadata_root)
    scraping["store"] = FakeStore(scraped(developer = "Valve"))
    scraping["latest"] = scraped(developer = "Nacon")

    assert update(metadata_root) is True
    assert scraping["store"].asked == []
    assert load(metadata_root).get_game(platform_of(), GAME).get_developer() == "Nacon"


def test_latest_metadata_comes_from_the_store(scraping):
    scraping["store"] = FakeStore(scraped(developer = "Valve"))

    latest = metadata.fetch_latest_game_metadata(FakeJson(), platform_of(), GAME)

    assert latest.get_developer() == "Valve"
    assert scraping["store"].asked == ["steam/appurl"]


@pytest.mark.parametrize("json_obj", [FakeJson(""), None])
def test_latest_metadata_without_a_store_identifier_is_collected(scraping, json_obj):
    scraping["store"] = FakeStore(scraped(developer = "Valve"))
    scraping["latest"] = scraped(developer = "Nacon")

    latest = metadata.fetch_latest_game_metadata(json_obj, platform_of(), GAME)

    assert latest.get_developer() == "Nacon"
    assert scraping["store"].asked == []
    assert scraping["collected"][0]["game_name"] == GAME


def test_latest_metadata_without_a_store_is_collected(scraping):
    scraping["latest"] = scraped(developer = "Valve")

    assert metadata.fetch_latest_game_metadata(None, platform_of(), GAME).get_developer() == "Valve"
    assert scraping["collected"][0]["game_name"] == GAME


###########################################################
# Building entries
###########################################################

@pytest.fixture
def building(monkeypatch):
    state = {"created": [], "updated": [], "create_ok": True, "update_ok": True}

    def create_game_metadata_entry(game, **kwargs):
        state["created"].append(game.name)
        return state["create_ok"]

    def update_game_metadata_entry(**kwargs):
        state["updated"].append((kwargs["game"].name, kwargs["keys"], kwargs["force"]))
        return state["update_ok"]

    monkeypatch.setattr(metadata, "create_game_metadata_entry", create_game_metadata_entry)
    monkeypatch.setattr(metadata, "update_game_metadata_entry", update_game_metadata_entry)
    monkeypatch.setattr(metadata.logger, "log_info", lambda message, **kwargs: None)
    return state


def test_building_an_entry_creates_then_updates(building):
    assert metadata.build_game_metadata_entry(THE_GAME, keys = ["genre"], force = True) is True
    assert building["created"] == [GAME]
    assert building["updated"] == [(GAME, ["genre"], True)]


def test_a_failed_create_skips_the_update(building):
    building["create_ok"] = False

    assert metadata.build_game_metadata_entry(THE_GAME) is False
    assert building["updated"] == []


def test_the_build_reports_the_update_result(building):
    building["update_ok"] = False

    assert metadata.build_game_metadata_entry(THE_GAME) is False


@pytest.fixture
def every_game(monkeypatch):
    state = {"built": [], "result": True, "lockers": set(), "stats": [], "summaries": []}

    def find_json_game_names(game_supercategory, game_category, game_subcategory, locker_type = None):
        state["lockers"].add(locker_type)
        return ["%s/A" % game_subcategory, "%s/B" % game_subcategory]

    def build_game_metadata_entry(game, **kwargs):
        state["built"].append(game.name)
        state["stats"].append(kwargs["stats"])
        return state["result"]

    monkeypatch.setattr(metadata.gamecollection, "find_json_game_names", find_json_game_names)
    def log_summary(stats):
        state["summaries"].append(stats)

    monkeypatch.setattr(metadata.metadatacollector.CollectionStats, "log_summary", log_summary)
    monkeypatch.setattr(metadata, "build_game_metadata_entry", build_game_metadata_entry)
    return state


def test_building_everything_visits_every_subcategory(every_game):
    assert metadata.build_all_game_metadata_entries() is True

    expected = sum(len(config.subcategory_map[category]) for category in config.Category.members()) * 2
    assert len(every_game["built"]) == expected


def test_building_can_be_limited_to_categories_and_subcategories(every_game):
    other = config.subcategory_map[CATEGORY][1]

    assert metadata.build_all_game_metadata_entries(
        categories = [str(CATEGORY)], subcategories = [str(SUBCATEGORY)]) is True
    assert every_game["built"] == ["%s/A" % SUBCATEGORY, "%s/B" % SUBCATEGORY]
    assert not any(str(other) in name for name in every_game["built"])


def test_building_lists_every_json_game_by_default(every_game):
    metadata.build_all_game_metadata_entries(categories = [str(CATEGORY)])

    assert every_game["lockers"] == {None}


def test_building_can_be_limited_to_a_lockers_games(every_game):
    metadata.build_all_game_metadata_entries(categories = [str(CATEGORY)], locker_type = config.LockerType.LOCAL)

    assert every_game["lockers"] == {config.LockerType.LOCAL}


def test_building_everything_stops_at_a_failure(every_game):
    every_game["result"] = False

    assert metadata.build_all_game_metadata_entries() is False
    assert len(every_game["built"]) == 1


@pytest.mark.parametrize("result", [True, False])
def test_building_everything_shares_one_tally_and_logs_it_once(every_game, result):
    every_game["result"] = result

    metadata.build_all_game_metadata_entries(categories = [str(CATEGORY)])

    assert len(set(map(id, every_game["stats"]))) == 1
    assert every_game["summaries"] == [every_game["stats"][0]]


###########################################################
# Publishing every category
###########################################################

def test_a_category_without_metadata_publishes_an_empty_page(metadata_root, published):
    create(metadata_root)
    saves = [member for member in config.Supercategory.members() if member != ROMS][0]

    assert metadata.publish_game_metadata_entries(saves, CATEGORY) is True
    assert GAME not in published_file(published).read_text()


@pytest.fixture
def publishing(monkeypatch):
    state = {"published": [], "result": True}

    def publish_game_metadata_entries(game_supercategory, game_category, **kwargs):
        state["published"].append(game_category)
        return state["result"]

    monkeypatch.setattr(metadata, "publish_game_metadata_entries", publish_game_metadata_entries)
    return state


def test_every_category_is_published(publishing):
    assert metadata.publish_all_game_metadata_entries() is True
    assert publishing["published"] == list(config.Category.members())


def test_publishing_can_be_limited_to_categories(publishing):
    assert metadata.publish_all_game_metadata_entries(categories = [str(CATEGORY)]) is True
    assert publishing["published"] == [CATEGORY]


def test_publishing_by_subcategory_publishes_only_the_whole_categories_holding_them(publishing):
    subcategory = config.subcategory_map[CATEGORY][0]

    assert metadata.publish_all_game_metadata_entries(subcategories = [str(subcategory)]) is True
    assert publishing["published"] == [CATEGORY]


def test_publishing_everything_stops_at_a_failure(publishing):
    publishing["result"] = False

    assert metadata.publish_all_game_metadata_entries() is False
    assert len(publishing["published"]) == 1
