# Imports
import os

# Third-party imports
import pytest

# Local imports
from joybox import config
from joybox import lockerindex
from joybox import lockersync
from joybox import serialization
from locker_helpers import configure_lockers, write


###########################################################
# An index of a small locker
###########################################################

FILES = {
    "Documents/Taxes/2023/return.pdf": 30,
    "Documents/Taxes/2024/return.pdf": 20,
    "Documents/notes.txt": 5,
    "Photos/Taxes/beach.jpg": 40,
    "Photos/a.jpg": 7,
}


def make_index(files = None, recorded = None):
    return lockerindex.LockerIndex(
        {path: lockerindex.IndexedFile(size, 100.0) for path, size in (files or FILES).items()}, recorded)


def paths_of(items):
    return [item.path for item in items]


@pytest.fixture
def local(isolated_settings, tmp_path):
    configure_lockers(isolated_settings, tmp_path)
    return tmp_path / "local"


def test_the_local_locker_is_indexed_without_what_is_not_its_own(local):
    for path in ("Docs/a.txt", ".recycle_bin/old.txt", "Public/b.txt", ".ssh/key", ".temp/c.txt"):
        write(local / path)

    assert sorted(lockerindex.build_index().files) == [".temp/c.txt", "Docs/a.txt"]


def test_a_missing_local_locker_has_no_index(local):
    assert lockerindex.build_index() is None


def test_files_only_the_saved_record_has_are_marked(local):
    write(local / "Docs/a.txt")
    serialization.write_json_file(
        lockersync.get_cache_file("Hetzner", ["x"]), {"Docs/a.txt": {"size": 4}, "Docs/b.txt": {"size": 9}, "Public/c.txt": {"size": 1}})

    index = lockerindex.build_index()

    assert paths_of(index.find_missing_files()) == ["Docs/b.txt"]
    assert index.get_item("Docs/b.txt").describe() == "Docs/b.txt  9 B  [not on this computer]"


###########################################################
# Searching
###########################################################

@pytest.mark.parametrize("text, expected", [
    ("2023 taxes", ["Documents/Taxes/2023"]),
    ("my TAXES", ["Documents/Taxes", "Photos/Taxes"]),
    ("return", ["Documents/Taxes/2023/return.pdf", "Documents/Taxes/2024/return.pdf"]),
    ("2023 tax papers", ["Documents/Taxes/2023"]),
    ("passport", []),
    ("the", []),
])
def test_a_search_finds_the_paths_with_the_most_words(text, expected):
    assert paths_of(make_index().search(text)) == expected


def test_a_search_can_be_limited_to_a_folder_and_a_kind():
    index = make_index()

    assert paths_of(index.search("taxes", "Photos")) == ["Photos/Taxes"]
    assert paths_of(index.search("taxes", kind = "photo")) == ["Photos/Taxes/beach.jpg"]
    assert index.search("taxes", kind = "music") == []


@pytest.mark.parametrize("path, year", [
    ("Taxes/2023/return.pdf", "2023"),
    ("Taxes/2023/w2 for 2022.pdf", "2023"),
    ("Photos 2000-2010/2005/a.jpg", "2005"),
    ("Photos/2010s/IMG_20140501.jpg", "2014"),
    ("Photos/1998-07-04.jpg", "1998"),
    ("Wallpapers/1920x1080.png", lockerindex.NO_YEAR),
    ("Games/Cyber 2977.zip", lockerindex.NO_YEAR),
    ("Games/Doom 2099.zip", lockerindex.NO_YEAR),
    ("Scans/120230501.pdf", lockerindex.NO_YEAR),
])
def test_the_year_of_a_path_is_its_innermost_folders(path, year):
    assert lockerindex.get_path_year(path) == year


@pytest.mark.parametrize("arguments, expected", [
    (("year", "taxes"), {"2023": (1, 30), "2024": (1, 20), lockerindex.NO_YEAR: (1, 40)}),
    (("kind",), {"document": (3, 55), "photo": (2, 47)}),
    (("folder", "", "Photos", "photo"), {"Photos/Taxes": (1, 40), "Photos": (1, 7)}),
    (("year", "passport"), {}),
])
def test_files_are_counted_with_their_size(arguments, expected):
    assert make_index().count_files(*arguments) == expected


def test_a_file_of_no_known_kind_is_other():
    assert lockerindex.get_file_kind("Gaming/disc.zzz") == lockerindex.OTHER_KIND


def test_the_newest_files_come_first():
    index = lockerindex.LockerIndex({
        "a.jpg": lockerindex.IndexedFile(1, 10.0), "b.txt": lockerindex.IndexedFile(1, 30.0), "c.jpg": lockerindex.IndexedFile(1, 20.0)})

    assert paths_of(index.list_recent_files(count = 2)) == ["b.txt", "c.jpg"]
    assert paths_of(index.list_recent_files(kind = "photo")) == ["c.jpg", "a.jpg"]


@pytest.mark.parametrize("name, expected", [
    ("documents/taxes", ["Documents/Taxes"]),
    ("Taxes", ["Documents/Taxes", "Photos/Taxes"]),
    ("tax", ["Documents/Taxes", "Photos/Taxes"]),
    ("Videos", []),
])
def test_folders_are_found_by_path_then_name(name, expected):
    assert make_index().find_folders(name) == expected


def test_a_folder_lists_what_is_directly_in_it_largest_first():
    items = make_index().list_folder("Documents")

    assert [(item.path, item.size, item.file_count, item.is_folder) for item in items] == [
        ("Documents/Taxes", 50, 2, True), ("Documents/notes.txt", 5, 1, False)]
    assert paths_of(make_index().list_folder()) == ["Documents", "Photos"]
    assert items[0].describe() == "Documents/Taxes/ (2 files)  50 B"


def test_the_largest_files_are_listed():
    assert paths_of(make_index().list_largest_files(count = 2)) == ["Photos/Taxes/beach.jpg", "Documents/Taxes/2023/return.pdf"]


def test_nothing_is_at_an_unknown_path():
    assert make_index().get_item("Nope") is None


###########################################################
# Comparing
###########################################################

def test_duplicates_are_grouped_with_the_shortest_path_first(local):
    for path, text in {"a/long name.txt": "same", "b.txt": "same", "c.txt": "diff", "d/e.txt": "bigger", "f.txt": "bigger", "g.txt": "", "h.txt": ""}.items():
        write(local / path, text)

    assert lockerindex.build_index().find_duplicates() == [["f.txt", "d/e.txt"], ["b.txt", "a/long name.txt"]]


def test_a_recorded_hash_is_used_only_while_the_file_is_unchanged(local, monkeypatch):
    write(local / "a.txt")
    os.utime(local / "a.txt", (100, 100))
    files = lockerindex.list_local_files()
    monkeypatch.setattr(lockerindex.hashutil, "calculate_file_md5", lambda path: "worked out")

    assert lockerindex.LockerIndex(files, {"a.txt": {"hash": "kept", "size": 4, "mtime": 101}}).get_hash("a.txt") == "kept"
    assert lockerindex.LockerIndex(files, {"a.txt": {"hash": "kept", "size": 4, "mtime": 200}}).get_hash("a.txt") == "worked out"
    assert lockerindex.LockerIndex(files).get_hash("a.txt") == "worked out"


def test_files_the_record_lacks_or_has_differently_are_unrecorded():
    index = make_index({"same": 1, "changed": 2, "new": 3}, {"same": {"size": 1}, "changed": {"size": 9}, "gone": {}})

    assert paths_of(index.find_unrecorded_files()) == ["changed", "new"]
    assert paths_of(index.find_missing_files()) == ["gone"]


###########################################################
# Saved hash maps
###########################################################

def test_the_newest_readable_saved_map_is_read(local):
    for name, text, age in (("old", '{"a": {}}', 100), ("new", "broken", 200)):
        cache_file = lockersync.get_cache_file("Hetzner", [name])
        serialization.write_text_file(cache_file, text)
        os.utime(cache_file, (age, age))

    assert lockersync.read_saved_hash_map(config.LockerType.HETZNER) == {"a": {}}
    assert lockersync.read_saved_hash_map(config.LockerType.EXTERNAL) is None


def test_renames_reach_the_saved_maps_which_keep_their_age(local):
    cache_file = lockersync.get_cache_file("Hetzner", ["x"])
    serialization.write_json_file(cache_file, {"a/b.txt": {"hash": "1", "dir": "a"}, "c.txt": {}, "ab.txt": {}, "a.txt": {}})
    serialization.write_text_file(lockersync.get_cache_file("Hetzner"), "broken")
    os.utime(cache_file, (100, 100))

    lockersync.change_saved_paths(config.LockerType.HETZNER, [("a", "z"), ("c.txt", None)])

    assert serialization.read_json_file(cache_file) == {
        "z/b.txt": {"hash": "1", "dir": "z", "filename": "b.txt"}, "ab.txt": {}, "a.txt": {}}
    assert os.path.getmtime(cache_file) == 100


def test_a_map_that_cannot_be_saved_is_left_alone(local, monkeypatch):
    cache_file = lockersync.get_cache_file("Hetzner")
    serialization.write_json_file(cache_file, {"a": {}})
    monkeypatch.setattr(lockersync.serialization, "write_json_file", lambda **kwargs: False)

    lockersync.change_saved_paths(config.LockerType.HETZNER, [("a", "b")])

    assert serialization.read_json_file(cache_file) == {"a": {}}
