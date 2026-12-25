# Imports
import pytest

# Local imports
from joybox import config, metadataentry
from metadataentry_helpers import build


###########################################################
# MetadataEntry
#
# Holds one game's scraped metadata on its way into the collection json, so
# every accessor pair has to round-trip and merging must not lose a field.
###########################################################

ACCESSORS = [
    "background", "boxback", "boxfront", "category", "coop", "description",
    "developer", "file", "game", "genre", "label", "platform", "playable",
    "players", "publisher", "release", "screenshot", "subcategory",
    "supercategory", "url", "video",
]


###########################################################
# Accessors
###########################################################

# set_description cleans and wraps web text into lines, so it does not round
# trip a bare string.
PLAIN_ACCESSORS = [field for field in ACCESSORS if field != "description"]


@pytest.mark.parametrize("field", PLAIN_ACCESSORS)
def test_every_field_round_trips(field):
    entry = metadataentry.MetadataEntry()
    getattr(entry, f"set_{field}")("value")

    assert getattr(entry, f"get_{field}")() == "value"


def test_a_description_is_stored_as_wrapped_lines():
    entry = metadataentry.MetadataEntry()
    entry.set_description("A short description.")

    stored = entry.get_description()
    assert isinstance(stored, list)
    assert "A short description." in " ".join(stored)


def test_a_description_given_as_lines_is_kept():
    entry = metadataentry.MetadataEntry()
    entry.set_description(["first", "second"])

    assert entry.get_description() == ["first", "second"]


@pytest.mark.parametrize("field", ACCESSORS)
def test_an_unset_field_returns_the_default(field):
    entry = metadataentry.MetadataEntry()

    assert getattr(entry, f"get_{field}")() is None
    assert getattr(entry, f"get_{field}")("fallback") == "fallback"


@pytest.mark.parametrize("field", ACCESSORS)
def test_every_field_uses_a_distinct_key(field):
    # Two accessors sharing a key would overwrite each other silently.
    entry = metadataentry.MetadataEntry()
    getattr(entry, f"set_{field}")("value")

    assert len(entry.game_entry) == 1


def test_fields_do_not_collide():
    entry = metadataentry.MetadataEntry()
    for field in ACCESSORS:
        getattr(entry, f"set_{field}")(f"value-{field}")

    assert len(entry.game_entry) == len(ACCESSORS)
    for field in PLAIN_ACCESSORS:
        assert getattr(entry, f"get_{field}")() == f"value-{field}"


###########################################################
# Raw access
###########################################################

def test_a_value_round_trips_by_key():
    entry = build(custom = "value")
    assert entry.get_value("custom") == "value"


def test_a_description_of_another_type_is_ignored():
    entry = metadataentry.MetadataEntry()
    entry.set_description(None)

    assert entry.is_key_set(config.METADATA_KEY_DESCRIPTION) is False


@pytest.mark.parametrize("values, missing", [
    ({"game": "Name", "genre": "RPG"}, False),
    ({"game": "Name"}, True),
    ({"game": "Name", "genre": ""}, True)])
def test_missing_data_means_absent_or_blank(values, missing):
    assert build(**values).is_missing_data(["game", "genre"]) is missing


###########################################################
# Asset syncing
###########################################################

def test_every_asset_type_has_a_metadata_key():
    assert set(metadataentry.asset_metadata_keys) == set(config.AssetType.members())
