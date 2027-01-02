# Third-party imports
import pytest

# Local imports
from joybox import config
from joybox import cryption
from joybox import lockerchange
from joybox import lockersync
from joybox import runoptions
from joybox import sync
from joybox import syncremotes
from joybox import synctransfers
from locker_helpers import configure_lockers, set_locker, stored, write

LOCAL = config.LockerType.LOCAL
EXTERNAL = config.LockerType.EXTERNAL
HETZNER = config.LockerType.HETZNER
TAXES = ("Docs/Taxes/a.pdf", "Docs/Taxes/b.pdf")


def encrypted(path):
    return cryption.generate_encrypted_path(path)


def recycle(path, files = None):
    return lockerchange.PathChange(path, files or (path,))


def move(path, folder, files = None):
    return lockerchange.PathChange(path, files or (path,), folder)


@pytest.fixture
def lockers(isolated_settings, tmp_path, monkeypatch):
    configure_lockers(isolated_settings, tmp_path)
    for path in (*TAXES, "Docs/notes.txt"):
        write(tmp_path / "local" / path)
    return tmp_path


###########################################################
# Lockers in a folder
###########################################################

def test_folders_and_files_are_recycled(lockers):
    assert lockerchange.change_locker_paths([recycle("Docs/Taxes", TAXES), recycle("Docs/notes.txt")], [LOCAL]) == []
    assert stored(lockers / "local") == {".recycle_bin/" + path for path in (*TAXES, "Docs/notes.txt")}


def test_files_and_folders_are_moved_into_a_new_folder(lockers):
    assert lockerchange.change_locker_paths([move("Docs/Taxes", "Old/Papers", TAXES), move("Docs/notes.txt", "Old/Papers")], [LOCAL]) == []
    assert stored(lockers / "local") == {"Old/Papers/Taxes/a.pdf", "Old/Papers/Taxes/b.pdf", "Old/Papers/notes.txt"}


def test_an_encrypted_locker_has_both_copies_of_a_file_changed(lockers, isolated_settings):
    set_locker(isolated_settings, "external", encryption = {"encrypted": True})
    for path in ("Docs/notes.txt", encrypted("Docs/notes.txt")):
        write(lockers / "external" / path)

    assert lockerchange.change_locker_paths([move("Docs/notes.txt", "New")], [EXTERNAL]) == []
    assert stored(lockers / "external") == {"New/notes.txt", encrypted("New/notes.txt")}


def test_a_file_already_there_is_not_replaced(lockers, quiet):
    write(lockers / "local/New/notes.txt", "other")

    assert lockerchange.change_locker_paths([move("Docs/notes.txt", "New")], [LOCAL]) == [LOCAL]
    assert (lockers / "local/New/notes.txt").read_text() == "other"
    assert (lockers / "local/Docs/notes.txt").exists()


def test_a_locker_without_the_path_has_nothing_to_change(lockers):
    assert lockerchange.change_locker_paths([recycle("Docs/other.txt")], [LOCAL, EXTERNAL]) == []


@pytest.mark.parametrize("change, broken", [
    (recycle("Docs/notes.txt"), "move_file_or_directory"),
    (move("Docs/notes.txt", "New"), "move_file_or_directory"),
    (move("Docs/notes.txt", "New"), "make_directory")])
def test_a_failed_change_is_reported_and_leaves_the_saved_maps(lockers, quiet, monkeypatch, change, broken):
    monkeypatch.setattr(lockerchange.fileops, broken, lambda *args, **kwargs: False)
    monkeypatch.setattr(lockersync, "change_saved_paths", lambda *args: pytest.fail("changed"))

    assert lockerchange.change_locker_paths([change], [LOCAL]) == [LOCAL]


def test_a_pretend_change_changes_nothing(lockers, monkeypatch):
    before = stored(lockers / "local")
    monkeypatch.setattr(lockersync, "change_saved_paths", lambda *args: pytest.fail("changed"))

    assert lockerchange.change_locker_paths([recycle("Docs/notes.txt")], [LOCAL], runoptions.CallFlags(pretend_run = True)) == []
    assert stored(lockers / "local") == before


# The external locker stores all but Music encrypted
@pytest.fixture
def mostly_encrypted(lockers, isolated_settings):
    set_locker(isolated_settings, "external", encryption = {"encrypted": True, "unencrypted_dirs": ["Music"]})
    write(lockers / "external" / encrypted("Docs/notes.txt"))
    return lockers


def test_nothing_moves_anywhere_when_one_locker_stores_the_places_differently(mostly_encrypted, caplog):
    before = stored(mostly_encrypted)

    assert lockerchange.change_locker_paths([move("Docs/notes.txt", "Music")], [LOCAL, EXTERNAL]) == [EXTERNAL]
    assert stored(mostly_encrypted) == before
    assert "stores 'Docs/notes.txt' and 'Music/notes.txt' differently" in caplog.text


###########################################################
# Remote lockers
###########################################################

@pytest.fixture
def remote(lockers, monkeypatch):
    state = {"moves": [], "emptied": [], "renames": [], "saved": [], "result": True}

    def read_list(files_from):
        with open(files_from, encoding = "utf-8") as listed:
            return listed.read().split("\n")

    monkeypatch.setattr(syncremotes, "is_remote_configured", lambda name, remote_type: True)
    monkeypatch.setattr(sync, "recycle_files_on_remote",
        lambda remote, files_from, flags: state["moves"].append((remote.path, None, read_list(files_from))) or state["result"])
    monkeypatch.setattr(sync, "move_files_on_remote",
        lambda remote, dest_path, files_from, skip_existing, flags:
            state["moves"].append((remote.path, dest_path, read_list(files_from), skip_existing)) or state["result"])
    monkeypatch.setattr(sync, "remove_empty_folders_on_remote", lambda remote, flags: state["emptied"].append(remote.path))
    monkeypatch.setattr(synctransfers, "change_hash_sidecar_paths",
        lambda remote, renames, flags: state["renames"].append(renames) or True)
    monkeypatch.setattr(lockersync, "change_saved_paths", lambda locker_type, renames: state["saved"].append((locker_type, renames)))
    return state


def test_everything_recycled_goes_in_one_transfer(remote):
    assert lockerchange.change_locker_paths([recycle("Docs/Taxes", TAXES), recycle("Docs/notes.txt")], [HETZNER]) == []
    assert remote["moves"] == [("", None, [
        "/" + name for path in (*TAXES, "Docs/notes.txt") for name in (encrypted(path), path)])]
    assert remote["emptied"] == ["Docs/Taxes"]
    assert remote["renames"] == [[("Docs/Taxes", None), ("Docs/notes.txt", None)]]
    assert remote["saved"] == [(HETZNER, remote["renames"][0])]


def test_moves_take_one_transfer_for_each_source_folder(remote, isolated_settings):
    set_locker(isolated_settings, "hetzner", encryption = {"encrypted": False})
    changes = [move("Docs/Taxes", "Old", TAXES), move("Docs/notes.txt", "Old"), move("top.txt", "Old")]

    assert lockerchange.change_locker_paths(changes, [HETZNER]) == []
    assert remote["moves"] == [
        ("Docs", "Old", ["/Taxes/a.pdf", "/Taxes/b.pdf", "/notes.txt"], True), ("", "Old", ["/top.txt"], True)]
    assert remote["renames"][0][0] == ("Docs/Taxes", "Old/Taxes")


def test_a_failed_transfer_leaves_the_hash_sidecar_alone(remote, quiet):
    remote["result"] = False

    assert lockerchange.change_locker_paths([recycle("Docs/notes.txt")], [HETZNER]) == [HETZNER]
    assert (remote["renames"], remote["saved"]) == ([], [])


@pytest.mark.parametrize("module, name, replacement", [
    ("fileops", "create_temporary_directory", lambda **kwargs: (False, None)),
    ("serialization", "write_text_file", lambda *args: False)])
def test_a_list_that_cannot_be_written_moves_nothing(remote, quiet, monkeypatch, module, name, replacement):
    monkeypatch.setattr(getattr(lockerchange, module), name, replacement)

    assert lockerchange.change_locker_paths([recycle("Docs/notes.txt")], [HETZNER]) == [HETZNER]
    assert remote["moves"] == []
