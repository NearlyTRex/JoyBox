# Imports
import os
import pathlib

# Third-party imports
import pytest

# Local imports
from joybox import config
from joybox.collection import saves
from file_helpers import write_files

pytestmark = [
    pytest.mark.integration,
    pytest.mark.requires_tool("7-Zip"),
    pytest.mark.slow]


###########################################################
# Packing and unpacking
#
# A save is archived into the locker and restored from it. These run the real
# archiver, because the failure that matters is an archive that is written but
# cannot be read back.
###########################################################

class FakeGameInfo:

    def __init__(self, save_dir, local_save_dir, name = "Chrono Trigger (USA)",
                 category = None):
        self.save_dir = save_dir
        self.local_save_dir = local_save_dir
        self.name = name
        self.category = category or config.Category.NINTENDO

    def get_name(self):
        return self.name

    def get_save_dir(self):
        return self.save_dir

    def get_general_save_dir(self):
        return os.path.join(os.path.dirname(self.save_dir), config.SaveType.GENERAL.val())

    def get_store_paths(self):
        return []

    def get_local_save_dir(self):
        return self.local_save_dir

    def get_supercategory(self):
        return config.Supercategory.SAVES

    def get_category(self):
        return self.category

    def get_subcategory(self):
        return config.Subcategory.NINTENDO_NES


@pytest.fixture
def game(tmp_path, monkeypatch):
    live = tmp_path / "live"
    packed = tmp_path / "packed"
    live.mkdir()
    packed.mkdir()
    (live / "slot1.sav").write_bytes(b"save slot one")
    (live / "slot2.sav").write_bytes(b"save slot two")

    # The locker backup is a copy into the packed directory
    def backup(src, dest_rel_path, **kwargs):
        target = packed / os.path.basename(dest_rel_path)
        target.write_bytes(pathlib.Path(src).read_bytes())
        return True

    monkeypatch.setattr(saves.locker, "backup", backup)
    monkeypatch.setattr(
        saves.locker, "convert_to_relative_path", os.path.basename)
    return FakeGameInfo(str(live), str(packed))


def archives_in(directory):
    return sorted(
        name for name in os.listdir(str(directory)) if name.endswith(".zip"))


###########################################################
# Packing
###########################################################

def test_a_save_is_packed(tmp_path, game):
    assert saves.pack_save(game) is True
    assert archives_in(game.get_local_save_dir())


def test_a_packed_save_is_named_after_the_game(tmp_path, game):
    saves.pack_save(game)
    packed = archives_in(game.get_local_save_dir())[0]

    assert packed.startswith(game.get_name())
    assert packed.endswith(config.ArchiveFileType.ZIP.cval())


def test_a_packed_save_is_timestamped(tmp_path, game):
    # Several packs of the same save must not overwrite one another.
    saves.pack_save(game)
    packed = archives_in(game.get_local_save_dir())[0]
    stamp = packed[len(game.get_name()) + 1:-len(config.ArchiveFileType.ZIP.cval())]

    assert stamp.isdigit()


def test_an_empty_save_directory_packs_nothing(tmp_path, game):
    for name in os.listdir(game.get_save_dir()):
        os.remove(os.path.join(game.get_save_dir(), name))

    assert saves.pack_save(game) is False
    assert archives_in(game.get_local_save_dir()) == []


def test_an_identical_save_is_not_packed_twice(tmp_path, game):
    # Otherwise every sync would add another copy of an unchanged save.
    saves.pack_save(game)
    first = archives_in(game.get_local_save_dir())

    assert saves.pack_save(game) is True
    assert archives_in(game.get_local_save_dir()) == first


def test_a_changed_save_is_packed_again(tmp_path, game):
    # The archive name carries a whole-second timestamp, so a second pack has
    # to land in a later second to get its own file.
    import time

    saves.pack_save(game)
    first = archives_in(game.get_local_save_dir())
    with open(os.path.join(game.get_save_dir(), "slot1.sav"), "wb") as handle:
        handle.write(b"progress was made")
    time.sleep(1.1)

    saves.pack_save(game)
    assert len(archives_in(game.get_local_save_dir())) == len(first) + 1


def test_a_save_with_a_deleted_file_is_packed_again(tmp_path, game):
    # Its files are a subset of the last archive, which is not the same save.
    import time

    saves.pack_save(game)
    first = archives_in(game.get_local_save_dir())
    os.remove(os.path.join(game.get_save_dir(), "slot2.sav"))
    time.sleep(1.1)

    assert saves.pack_save(game) is True
    assert len(archives_in(game.get_local_save_dir())) == len(first) + 1


def test_an_explicit_save_directory_is_used(tmp_path, game):
    other = tmp_path / "other"
    other.mkdir()
    (other / "elsewhere.sav").write_bytes(b"elsewhere")

    assert saves.pack_save(game, save_dir = str(other)) is True
    assert archives_in(game.get_local_save_dir())


def test_a_computer_save_excludes_its_prefix_directories(tmp_path, game):
    # The wine and sandboxie trees are the prefix, not the save, which is in the General folder beside them.
    root = tmp_path / "computer"
    game.category = config.Category.COMPUTER
    game.save_dir = str(root / config.SaveType.WINE.val())
    write_files(root, *["%s/prefix.dat" % save_type.val() for save_type in [config.SaveType.WINE, config.SaveType.SANDBOXIE]])
    write_files(root, "%s/slot1.sav" % config.SaveType.GENERAL.val())

    assert saves.pack_save(game) is True

    restored = tmp_path / "restored"
    packed = archives_in(game.get_local_save_dir())[0]
    saves.archive.extract_archive(
        archive_file = os.path.join(game.get_local_save_dir(), packed),
        extract_dir = str(restored))
    names = {name for _, _, files in os.walk(str(restored)) for name in files}
    assert "prefix.dat" not in names
    assert "slot1.sav" in names


###########################################################
# Unpacking
###########################################################

def test_a_packed_save_is_restored(tmp_path, game):
    saves.pack_save(game)
    for name in os.listdir(game.get_save_dir()):
        os.remove(os.path.join(game.get_save_dir(), name))
    os.rmdir(game.get_save_dir())

    assert saves.unpack_save(game) is True
    assert os.path.exists(os.path.join(game.get_save_dir(), "slot1.sav"))


def test_restored_content_matches_what_was_packed(tmp_path, game):
    original = pathlib.Path(game.get_save_dir(), "slot1.sav").read_bytes()
    saves.pack_save(game)
    for name in os.listdir(game.get_save_dir()):
        os.remove(os.path.join(game.get_save_dir(), name))
    os.rmdir(game.get_save_dir())
    saves.unpack_save(game)

    assert pathlib.Path(game.get_save_dir(), "slot1.sav").read_bytes() == original


def test_the_newest_archive_is_the_one_restored(tmp_path, game):
    # Archives are named with a timestamp and picked by sort order, so the
    # newest has to sort last.
    saves.pack_save(game)
    with open(os.path.join(game.get_save_dir(), "slot1.sav"), "wb") as handle:
        handle.write(b"the newer save")
    import time
    time.sleep(1.1)
    saves.pack_save(game)

    for name in os.listdir(game.get_save_dir()):
        os.remove(os.path.join(game.get_save_dir(), name))
    os.rmdir(game.get_save_dir())
    saves.unpack_save(game)

    assert pathlib.Path(game.get_save_dir(), "slot1.sav").read_bytes() == \
        b"the newer save"


def test_an_existing_save_is_not_overwritten(tmp_path, game):
    # Unpacking over a live save would lose progress made since the pack.
    saves.pack_save(game)
    with open(os.path.join(game.get_save_dir(), "slot1.sav"), "wb") as handle:
        handle.write(b"newer progress")

    saves.unpack_save(game)
    assert pathlib.Path(game.get_save_dir(), "slot1.sav").read_bytes() == \
        b"newer progress"


def test_nothing_packed_restores_nothing(tmp_path, game):
    for name in os.listdir(game.get_save_dir()):
        os.remove(os.path.join(game.get_save_dir(), name))
    os.rmdir(game.get_save_dir())

    assert saves.unpack_save(game) is False


def test_a_round_trip_preserves_every_file(tmp_path, game):
    before = sorted(os.listdir(game.get_save_dir()))
    saves.pack_save(game)
    for name in os.listdir(game.get_save_dir()):
        os.remove(os.path.join(game.get_save_dir(), name))
    os.rmdir(game.get_save_dir())
    saves.unpack_save(game)

    assert sorted(os.listdir(game.get_save_dir())) == before
