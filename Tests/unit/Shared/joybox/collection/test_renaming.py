# Imports
import json

# Third-party imports
import pytest

# Local imports
from joybox import config
from joybox import gameid
from joybox import hashing
from joybox import locker
from joybox import lockerrename
from joybox import metadata
from joybox import runoptions
from joybox.collection import metadata as collection_metadata
from joybox.collection import renaming
from locker_helpers import set_locker

ROMS = config.Supercategory.ROMS
OTHER = config.Category.OTHER
ARCADE = config.Subcategory.OTHER_ARCADE
OLD = "Total Carnage (World) (totcam)"
NEW = "Total Carnage (World) (totcarn)"


###########################################################
# A local locker and game metadata tree in tmp_path
###########################################################

class Tree:

    def __init__(self, root):
        self.locker = root / "Locker"
        self.metadata = root / "Metadata"

    def write(self, path, text = "data"):
        path.parent.mkdir(parents = True, exist_ok = True)
        path.write_text(text)
        return path

    def game_files(self, name, subcategory = "Other/Arcade", supercategory = "Roms"):
        return self.locker / "Gaming" / supercategory / subcategory / name

    def json_file(self, name, name_path = None, subcategory = "Other/Arcade", supercategory = "Roms"):
        return self.metadata / "Json" / supercategory / subcategory / (name_path or name) / (name + ".json")

    def hash_file(self, subcategory = "Other/Arcade"):
        return self.metadata / "Hashes" / "Roms" / (subcategory + ".json")

    def pegasus_file(self, subcategory = "Other/Arcade"):
        return self.metadata / "Pegasus" / "Roms" / subcategory / "metadata.pegasus.txt"

    def add_entry(self, category, subcategory, name, developer = "Midway"):
        metadata_obj = collection_metadata.load_metadata_file(str(self.pegasus_file(f"{category}/{subcategory}")))
        entry = collection_metadata.build_new_game_entry(gameid.GameId(ROMS, category, subcategory, name))
        entry.set_developer(developer)
        metadata_obj.add_game(entry)
        metadata_obj.export_to_metadata_file(str(self.pegasus_file(f"{category}/{subcategory}")))

    def entries(self, category = OTHER, subcategory = ARCADE):
        metadata_obj = metadata.Metadata()
        metadata_obj.import_from_metadata_file(str(self.pegasus_file(f"{category}/{subcategory}")))
        return {name: metadata_obj.get_game(platform, name)
                for platform in metadata_obj.get_sorted_platforms()
                for name in metadata_obj.get_sorted_names(platform)}


def hash_entry(dir_path, filename):
    return {"dir": dir_path, "filename": filename, "filename_enc": "x.enc", "hash": "h", "hash_enc": "",
            "mtime": 1, "size": 1, "size_enc": 0}


@pytest.fixture
def tree(isolated_settings, tmp_path, monkeypatch):
    built = Tree(tmp_path)
    set_locker(isolated_settings, "local", mount = {"local_path": str(built.locker)})
    isolated_settings.set_value("UserData.Dirs", "game_metadata_dir", str(built.metadata))
    monkeypatch.setattr(locker, "get_configured_lockers", lambda: [config.LockerType.LOCAL])
    return built


@pytest.fixture
def arcade_game(tree):
    tree.write(tree.game_files(OLD) / "totcarn" / "u105.u105", "rom")
    tree.write(tree.locker / "Gaming" / "Saves" / "Other" / "Arcade" / OLD / "nvram", "save")
    tree.write(tree.locker / "Gaming" / "Assets" / "Other" / "Arcade" / "BoxFront" / (OLD + ".jpg"), "art")
    tree.write(tree.json_file(OLD), json.dumps({"launch_name": "totcarn"}))
    tree.write(tree.hash_file(), json.dumps([
        hash_entry("Roms/Other/Arcade/%s/totcarn" % OLD, "u105.u105"),
        hash_entry("Roms/Other/Arcade/Other Game (World) (other)/other", "a.bin")]))
    tree.add_entry(OTHER, ARCADE, OLD)
    tree.add_entry(OTHER, ARCADE, "Other Game (World) (other)", developer = "Atari")
    return tree


def rename(old = OLD, new = NEW, **kwargs):
    return renaming.rename_game(gameid.GameId(ROMS, OTHER, ARCADE, old), new, **kwargs)


###########################################################
# Paths
###########################################################

def test_a_roms_locker_paths_are_its_files_saves_and_each_asset():
    assert renaming.get_game_locker_paths(gameid.GameId(ROMS, OTHER, ARCADE, OLD)) == [
        "Gaming/Roms/Other/Arcade/" + OLD,
        "Gaming/Saves/Other/Arcade/" + OLD,
    ] + ["Gaming/Assets/Other/Arcade/%s/%s%s" % (asset_type.val(), OLD, asset_type.cval()) for asset_type in config.AssetType.members()]


def test_a_dlcs_locker_path_is_only_its_files():
    assert renaming.get_game_locker_paths(gameid.GameId(config.Supercategory.DLC, OTHER, ARCADE, OLD)) == ["Gaming/DLC/Other/Arcade/" + OLD]


def test_a_letter_platform_game_is_under_its_letter_folder():
    gog = config.Subcategory.COMPUTER_GOG

    assert renaming.get_game_files_offset(gameid.GameId(ROMS, config.Category.COMPUTER, gog, "Deponia")) == "Roms/Computer/GOG/D/Deponia"
    assert renaming.get_game_locker_paths(gameid.GameId(ROMS, config.Category.COMPUTER, gog, "Deponia"))[1] == "Gaming/Saves/Computer/GOG/D/Deponia"


###########################################################
# Whole renames
###########################################################

def test_a_game_is_renamed_in_the_locker_and_every_record(arcade_game):
    tree = arcade_game

    assert rename() is True

    # Locker
    assert (tree.game_files(NEW) / "totcarn" / "u105.u105").read_text() == "rom"
    assert (tree.locker / "Gaming" / "Saves" / "Other" / "Arcade" / NEW / "nvram").read_text() == "save"
    assert (tree.locker / "Gaming" / "Assets" / "Other" / "Arcade" / "BoxFront" / (NEW + ".jpg")).read_text() == "art"
    assert not tree.game_files(OLD).exists()

    # Hashes
    assert sorted(hashing.read_hash_file_json(str(tree.hash_file()))) == [
        "Roms/Other/Arcade/Other Game (World) (other)/other/a.bin",
        "Roms/Other/Arcade/%s/totcarn/u105.u105" % NEW]

    # JSON
    assert json.loads(tree.json_file(NEW).read_text()) == {"launch_name": "totcarn"}
    assert not tree.json_file(OLD).parent.exists()

    # Metadata
    entries = tree.entries()
    assert sorted(entries) == ["Other Game (World) (other)", NEW]
    assert entries[NEW].get_developer() == "Midway"
    assert entries[NEW].get_file() == "Roms/Other/Arcade/%s/%s.json" % (NEW, NEW)
    assert entries[NEW].get_boxfront() == "BoxFront/%s.jpg" % NEW
    assert NEW in (tree.metadata / "Published" / "Other.html").read_text()


def test_a_letter_platform_game_moves_between_letter_folders(tree):
    gog = config.Subcategory.COMPUTER_GOG
    tree.write(tree.game_files("Deponia", "Computer/GOG/D") / "setup.exe")
    tree.write(tree.json_file("Deponia", "D/Deponia", "Computer/GOG"), "{}")

    assert renaming.rename_game(gameid.GameId(ROMS, config.Category.COMPUTER, gog, "Deponia"), "Edna Bricht Aus") is True
    assert (tree.game_files("Edna Bricht Aus", "Computer/GOG/E") / "setup.exe").is_file()
    assert tree.json_file("Edna Bricht Aus", "E/Edna Bricht Aus", "Computer/GOG").is_file()


def test_a_dlc_rename_leaves_the_rom_metadata_alone(arcade_game):
    tree = arcade_game
    tree.write(tree.game_files(OLD, supercategory = "DLC") / "pack.zip")
    tree.write(tree.json_file(OLD, supercategory = "DLC"), "{}")

    assert renaming.rename_game(gameid.GameId(config.Supercategory.DLC, OTHER, ARCADE, OLD), NEW) is True
    assert (tree.game_files(NEW, supercategory = "DLC") / "pack.zip").is_file()
    assert tree.game_files(OLD).is_dir()
    assert OLD in tree.entries()


def test_a_game_without_records_beyond_its_json_is_renamed(tree):
    tree.write(tree.json_file(OLD), "{}")

    assert rename() is True
    assert tree.json_file(NEW).is_file()


def test_a_pretend_rename_changes_nothing(arcade_game):
    tree = arcade_game
    hashes_before = tree.hash_file().read_text()
    pegasus_before = tree.pegasus_file().read_text()

    assert rename(flags = runoptions.CallFlags(pretend_run = True)) is True
    assert tree.game_files(OLD).is_dir()
    assert tree.json_file(OLD).is_file()
    assert tree.hash_file().read_text() == hashes_before
    assert tree.pegasus_file().read_text() == pegasus_before


def test_running_a_rename_again_finishes_it(arcade_game, quiet, monkeypatch):
    tree = arcade_game
    monkeypatch.setattr(renaming, "write_metadata_file", lambda **kwargs: False)
    assert rename() is False
    assert tree.json_file(OLD).is_file()
    monkeypatch.undo()
    monkeypatch.setattr(locker, "get_configured_lockers", lambda: [config.LockerType.LOCAL])

    assert rename() is True
    assert tree.json_file(NEW).is_file()
    assert NEW in tree.entries()


###########################################################
# Refusals and failures
###########################################################

@pytest.mark.parametrize("new", [OLD, ""])
def test_the_new_name_must_differ(arcade_game, quiet, new):
    assert rename(new = new) is False
    assert tree_unchanged(arcade_game)


def test_a_game_without_a_json_file_is_not_renamed(tree, quiet):
    tree.write(tree.game_files(OLD) / "a.bin")

    assert rename() is False
    assert tree.game_files(OLD).is_dir()


def test_a_name_already_taken_is_refused(arcade_game, quiet):
    arcade_game.write(arcade_game.json_file(NEW), "{}")

    assert rename() is False
    assert tree_unchanged(arcade_game)


def test_a_failed_locker_rename_stops_before_the_records(arcade_game, quiet, monkeypatch):
    monkeypatch.setattr(lockerrename, "rename_locker_path", lambda *args: False)

    assert rename() is False
    assert tree_unchanged(arcade_game)


def tree_unchanged(tree):
    return (tree.game_files(OLD).is_dir() and tree.json_file(OLD).is_file() and OLD in tree.entries()
            and "Roms/Other/Arcade/%s/totcarn/u105.u105" % OLD in hashing.read_hash_file_json(str(tree.hash_file())))


###########################################################
# Hash entries
###########################################################

def test_hash_entries_only_move_under_the_old_offset(tree):
    hash_file = tree.write(tree.hash_file(), json.dumps([
        hash_entry("Roms/Other/Arcade/Game", "a.bin"),
        hash_entry("Roms/Other/Arcade/Game 2", "b.bin")]))

    assert renaming.rename_game_hash_entries(str(hash_file), "Roms/Other/Arcade/Game", "Roms/Other/Arcade/Renamed") is True

    entries = hashing.read_hash_file_json(str(hash_file))
    assert sorted(entries) == ["Roms/Other/Arcade/Game 2/b.bin", "Roms/Other/Arcade/Renamed/a.bin"]
    assert entries["Roms/Other/Arcade/Renamed/a.bin"]["dir"] == "Roms/Other/Arcade/Renamed"


def test_hash_entries_without_a_match_are_not_rewritten(tree, monkeypatch):
    hash_file = tree.write(tree.hash_file(), json.dumps([hash_entry("Roms/Other/Arcade/Other", "a.bin")]))
    monkeypatch.setattr(hashing, "write_hash_file_json", lambda **kwargs: pytest.fail("rewrote the hash file"))

    assert renaming.rename_game_hash_entries(str(hash_file), "Roms/Other/Arcade/Game", "Roms/Other/Arcade/New") is True


def test_a_missing_hash_file_needs_nothing(tree):
    assert renaming.rename_game_hash_entries(str(tree.hash_file()), "Roms/Other/Arcade/Game", "Roms/Other/Arcade/New") is True


###########################################################
# Metadata entries
###########################################################

def test_a_game_without_a_metadata_entry_leaves_the_file_alone(arcade_game, monkeypatch):
    monkeypatch.setattr(renaming, "write_metadata_file", lambda **kwargs: pytest.fail("rewrote the metadata"))

    assert renaming.rename_game_metadata_entry(gameid.GameId(ROMS, OTHER, ARCADE, "Not Listed"), "Still Not Listed") is True


def test_a_failed_publish_fails_the_metadata_rename(arcade_game, monkeypatch):
    monkeypatch.setattr(renaming, "publish_game_metadata_entries", lambda **kwargs: False)

    assert renaming.rename_game_metadata_entry(gameid.GameId(ROMS, OTHER, ARCADE, OLD), NEW) is False
