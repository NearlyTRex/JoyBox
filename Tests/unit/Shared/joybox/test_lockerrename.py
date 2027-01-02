# Imports
import json

# Third-party imports
import pytest

# Local imports
from joybox import config
from joybox import cryption
from joybox import locker
from joybox import lockerrename
from joybox import lockersync
from joybox import runoptions
from joybox import sync
from joybox import syncremotes
from joybox import synctransfers
from locker_helpers import set_locker

LOCAL = config.LockerType.LOCAL
EXTERNAL = config.LockerType.EXTERNAL
REMOTE = config.LockerType.HETZNER
ARCADE = "Gaming/Roms/Other/Arcade"
OLD = ARCADE + "/Total Carnage (World) (totcam)"
NEW = ARCADE + "/Total Carnage (World) (totcarn)"


###########################################################
# Lockers on disk and a recorded remote
###########################################################

@pytest.fixture
def lockers(isolated_settings, tmp_path):
    set_locker(isolated_settings, "local", mount = {"local_path": str(tmp_path / "Local")})
    set_locker(isolated_settings, "external", mount = {"local_path": str(tmp_path / "External")})
    return tmp_path


class FakeRemote:

    # A remote locker whose paths, moves and sidecar renames are recorded instead of run
    def __init__(self, monkeypatch, settings, encrypted = False):
        self.files = set()
        self.dirs = set()
        self.moves = []
        self.sidecar_renames = []
        self.move_result = True
        settings.set_value("UserData.Share", "locker_hetzner_type", "sftp")
        settings.set_value("UserData.Share", "locker_hetzner_name", "hetzner")
        set_locker(settings, "hetzner", mount = {"remote_path": "/Locker"})
        set_locker(settings, "hetzner", encryption = {"encrypted": encrypted})
        monkeypatch.setattr(syncremotes, "is_remote_configured", lambda remote_name, remote_type: True)
        monkeypatch.setattr(sync, "does_path_exist", lambda remote: remote.path in self.files | self.dirs)
        monkeypatch.setattr(sync, "run_remote_query", self.query)
        monkeypatch.setattr(sync, "move_path_on_remote", self.move)
        monkeypatch.setattr(synctransfers, "rename_hash_sidecar_entries", self.rename_sidecar)

    def query(self, remote, subcommand):
        if remote.path not in self.files | self.dirs:
            return ("", 3)
        return (json.dumps({"IsDir": remote.path in self.dirs}), 0)

    def move(self, **kwargs):
        self.moves.append((kwargs["remote"].path, kwargs["dest_path"], kwargs["flags"].pretend_run))
        return self.move_result

    def rename_sidecar(self, **kwargs):
        self.sidecar_renames.append((kwargs["remote"].path, kwargs["src_subpath"], kwargs["dest_subpath"]))
        return True


@pytest.fixture
def remote(lockers, monkeypatch, isolated_settings):
    return FakeRemote(monkeypatch, isolated_settings)


def write(path, text = "data"):
    path.parent.mkdir(parents = True, exist_ok = True)
    path.write_text(text)


###########################################################
# Paths
###########################################################

@pytest.mark.parametrize("raw, normalized", [
    ("/Gaming//Roms/", "Gaming/Roms"),
    ("Gaming\\Roms\\a.zip", "Gaming/Roms/a.zip"),
    ("Gaming/./Roms", "Gaming/Roms"),
    (None, "."),
])
def test_paths_are_normalized_to_forward_slashes(raw, normalized):
    assert lockerrename.normalize_rel_path(raw) == normalized


@pytest.mark.parametrize("src, dest", [
    (".", "Gaming/b"),
    ("Gaming/a", ".."),
    ("../outside", "Gaming/b"),
    ("Gaming/a", "Gaming/a"),
    ("Gaming/a", "Gaming/a/b"),
    ("Gaming/a/b", "Gaming/a"),
])
def test_a_rename_inside_itself_or_outside_the_locker_is_refused(quiet, src, dest):
    assert lockerrename.is_valid_rename(src, dest) is False


def test_a_sibling_with_a_shared_prefix_is_a_valid_rename():
    assert lockerrename.is_valid_rename("Gaming/a", "Gaming/ab") is True


###########################################################
# Local lockers
###########################################################

def test_a_folder_is_moved_with_its_contents(lockers):
    write(lockers / "Local" / OLD / "totcarn" / "u105.u105", "rom")

    assert lockerrename.rename_in_locker(LOCAL, OLD, NEW) is True
    assert (lockers / "Local" / NEW / "totcarn" / "u105.u105").read_text() == "rom"
    assert not (lockers / "Local" / OLD).exists()


def test_missing_parent_folders_are_created(lockers):
    write(lockers / "Local" / "Documents" / "old.pdf")

    assert lockerrename.rename_in_locker(LOCAL, "Documents/old.pdf", "Archive/2026/new.pdf") is True
    assert (lockers / "Local" / "Archive" / "2026" / "new.pdf").is_file()


def test_a_file_on_an_encrypted_locker_moves_under_its_encrypted_names(lockers, isolated_settings):
    set_locker(isolated_settings, "external", encryption = {"encrypted": True})
    documents = lockers / "External" / "Documents"
    write(documents / cryption.generate_encrypted_filename("old.pdf"))

    assert lockerrename.rename_in_locker(EXTERNAL, "Documents/old.pdf", "Documents/new.pdf") is True
    assert sorted(path.name for path in documents.iterdir()) == [cryption.generate_encrypted_filename("new.pdf")]


def test_a_file_from_before_its_folder_was_encrypted_moves_as_it_is(lockers, isolated_settings):
    set_locker(isolated_settings, "external", encryption = {"encrypted": True})
    write(lockers / "External" / "Documents" / "old.pdf")

    assert lockerrename.rename_in_locker(EXTERNAL, "Documents/old.pdf", "Documents/new.pdf") is True
    assert [path.name for path in (lockers / "External" / "Documents").iterdir()] == ["new.pdf"]


def test_a_rename_between_folders_stored_differently_changes_no_locker(lockers, isolated_settings, caplog):
    set_locker(isolated_settings, "external", encryption = {"encrypted": True, "unencrypted_dirs": ["Music"]})
    write(lockers / "Local" / "Songs" / "a.mp3")
    (lockers / "External").mkdir()

    assert lockerrename.rename_locker_path("Songs", "Music/Songs") is False
    assert (lockers / "Local" / "Songs" / "a.mp3").is_file()
    assert "one encrypted and the other not" in caplog.text


def test_a_locker_already_renamed_is_left_as_it_is(lockers):
    write(lockers / "Local" / NEW / "a.zip")

    assert lockerrename.rename_in_locker(LOCAL, OLD, NEW) is True
    assert (lockers / "Local" / NEW / "a.zip").is_file()


def test_a_locker_without_the_path_is_skipped(lockers):
    assert lockerrename.rename_in_locker(LOCAL, OLD, NEW) is True
    assert not (lockers / "Local").exists()


def test_a_locker_holding_both_paths_is_an_error(lockers, quiet):
    write(lockers / "Local" / OLD / "a.zip")
    write(lockers / "Local" / NEW / "b.zip")

    assert lockerrename.rename_in_locker(LOCAL, OLD, NEW) is False
    assert (lockers / "Local" / OLD / "a.zip").is_file()


def test_a_failed_move_is_an_error(lockers, quiet, monkeypatch):
    write(lockers / "Local" / OLD / "a.zip")
    monkeypatch.setattr(lockerrename.fileops, "move_file_or_directory", lambda **kwargs: False)

    assert lockerrename.rename_in_locker(LOCAL, OLD, NEW) is False


def test_a_parent_folder_that_cannot_be_made_is_an_error(lockers, quiet, monkeypatch):
    write(lockers / "Local" / OLD / "a.zip")
    monkeypatch.setattr(lockerrename.fileops, "make_directory", lambda **kwargs: False)

    assert lockerrename.rename_in_locker(LOCAL, OLD, NEW) is False
    assert (lockers / "Local" / OLD / "a.zip").is_file()


def test_a_pretend_rename_moves_nothing(lockers):
    write(lockers / "Local" / OLD / "a.zip")

    assert lockerrename.rename_in_locker(LOCAL, OLD, NEW, flags = runoptions.CallFlags(pretend_run = True)) is True
    assert (lockers / "Local" / OLD / "a.zip").is_file()
    assert not (lockers / "Local" / NEW).exists()


###########################################################
# Remote lockers
###########################################################

def test_a_remote_folder_is_moved_and_its_sidecar_renamed(remote):
    remote.dirs.add("/Locker/" + OLD)

    assert lockerrename.rename_in_locker(REMOTE, OLD, NEW) is True
    assert remote.moves == [("/Locker/" + OLD, "/Locker/" + NEW, False)]
    assert remote.sidecar_renames == [("/Locker", OLD, NEW)]


def test_a_file_on_an_encrypted_remote_moves_under_its_encrypted_names(lockers, monkeypatch, isolated_settings):
    encrypted = FakeRemote(monkeypatch, isolated_settings, encrypted = True)
    old_stored = "Documents/" + cryption.generate_encrypted_filename("old.pdf")
    new_stored = "Documents/" + cryption.generate_encrypted_filename("new.pdf")
    encrypted.files.add("/Locker/" + old_stored)

    assert lockerrename.rename_in_locker(REMOTE, "Documents/old.pdf", "Documents/new.pdf") is True
    assert encrypted.moves == [("/Locker/" + old_stored, "/Locker/" + new_stored, False)]
    assert encrypted.sidecar_renames == [("/Locker", "Documents/old.pdf", "Documents/new.pdf")]


def test_a_folder_on_an_encrypted_remote_keeps_its_plain_names(lockers, monkeypatch, isolated_settings):
    encrypted = FakeRemote(monkeypatch, isolated_settings, encrypted = True)
    encrypted.dirs.add("/Locker/" + OLD)

    assert lockerrename.rename_in_locker(REMOTE, OLD, NEW) is True
    assert encrypted.moves == [("/Locker/" + OLD, "/Locker/" + NEW, False)]
    assert encrypted.sidecar_renames == [("/Locker", OLD, NEW)]


def test_a_remote_already_renamed_only_has_its_sidecar_renamed(remote):
    remote.dirs.add("/Locker/" + NEW)

    assert lockerrename.rename_in_locker(REMOTE, OLD, NEW) is True
    assert remote.moves == []
    assert remote.sidecar_renames == [("/Locker", OLD, NEW)]


def test_a_failed_remote_move_leaves_the_sidecar_alone(remote, quiet):
    remote.dirs.add("/Locker/" + OLD)
    remote.move_result = False

    assert lockerrename.rename_in_locker(REMOTE, OLD, NEW) is False
    assert remote.sidecar_renames == []


def test_a_pretend_remote_rename_is_a_dry_run(remote):
    remote.dirs.add("/Locker/" + OLD)

    assert lockerrename.rename_in_locker(REMOTE, OLD, NEW, flags = runoptions.CallFlags(pretend_run = True)) is True
    assert remote.moves == [("/Locker/" + OLD, "/Locker/" + NEW, True)]


###########################################################
# Whole renames
###########################################################

def test_a_rename_covers_every_configured_locker(lockers, monkeypatch):
    monkeypatch.setattr(locker, "get_configured_lockers", lambda: [LOCAL, EXTERNAL])
    write(lockers / "Local" / OLD / "totcarn" / "a.bin")
    write(lockers / "External" / OLD / "totcarn" / "a.bin")

    assert lockerrename.rename_locker_path("/" + OLD + "/", NEW) is True
    assert (lockers / "Local" / NEW / "totcarn" / "a.bin").is_file()
    assert (lockers / "External" / NEW / "totcarn" / "a.bin").is_file()


def test_a_rename_in_one_locker_leaves_the_others(lockers):
    write(lockers / "Local" / OLD / "a.bin")
    write(lockers / "External" / OLD / "a.bin")

    assert lockerrename.rename_locker_path(OLD, NEW, locker_type = LOCAL) is True
    assert (lockers / "External" / OLD / "a.bin").is_file()


def test_a_failed_locker_fails_the_rename(lockers, quiet, monkeypatch):
    monkeypatch.setattr(locker, "get_configured_lockers", lambda: [LOCAL, EXTERNAL])
    write(lockers / "Local" / OLD / "a.bin")
    write(lockers / "Local" / NEW / "b.bin")
    write(lockers / "External" / OLD / "a.bin")

    assert lockerrename.rename_locker_path(OLD, NEW) is False
    assert (lockers / "External" / NEW / "a.bin").is_file()


def test_a_rename_without_configured_lockers_fails(lockers, quiet, monkeypatch):
    monkeypatch.setattr(locker, "get_configured_lockers", lambda: [])

    assert lockerrename.rename_locker_path(OLD, NEW) is False


def test_an_invalid_rename_touches_no_locker(lockers, quiet, monkeypatch):
    monkeypatch.setattr(locker, "get_configured_lockers", lambda: pytest.fail("looked for lockers"))

    assert lockerrename.rename_locker_path(OLD, OLD + "/inside") is False


###########################################################
# Saved hash maps
###########################################################

@pytest.mark.parametrize("pretend_run, expected", [(False, [(LOCAL, [(OLD, NEW)])]), (True, [])])
def test_a_rename_reaches_the_saved_hash_maps(lockers, monkeypatch, pretend_run, expected):
    changed = []
    monkeypatch.setattr(lockersync, "change_saved_paths", lambda locker_type, renames: changed.append((locker_type, renames)))
    write(lockers / "Local" / OLD / "a.zip")

    assert lockerrename.rename_in_locker(LOCAL, OLD, NEW, runoptions.CallFlags(pretend_run = pretend_run)) is True
    assert changed == expected
