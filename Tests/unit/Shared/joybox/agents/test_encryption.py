# Imports
from unittest import mock

# Third-party imports
import pytest

# Local imports
from agent_helpers import call, preview
from joybox import lockerindex
from joybox.agents import calls, encryption, locker
from locker_helpers import configure_lockers, write


###########################################################
# Encrypting folders, and unencrypted copies in Public
#
# The files are real ones in a small local locker; the remote is a stand-in that
# records what it is given.
###########################################################

CONTENTS = {"Docs/Pets/vet.pdf": 30, "Docs/Pets/Old/vet.pdf": 9, "Docs/recipe.txt": 5}
REMOTE_ONLY = "Docs/lost.pdf"


class Remote(encryption.lockerbackend.RemoteBackend):
    def __init__(self, encrypted = True):
        super().__init__(mock.Mock(**{"is_encrypted.return_value": encrypted, "get_remote_path.return_value": "/Locker"}))
        self.stored = []
        self.works = True

    def copy_from(self, src_abs_path, dest_rel_path, transfer_options = None, flags = None):
        self.stored.append((src_abs_path, dest_rel_path))
        return self.works


@pytest.fixture
def root(isolated_settings, tmp_path, monkeypatch):
    configure_lockers(isolated_settings, tmp_path)
    for path, size in CONTENTS.items():
        write(tmp_path / "local" / path, "x" * size)
    monkeypatch.setattr(lockerindex.lockersync, "read_saved_hash_map", lambda locker_type: {REMOTE_ONLY: {"size": 50}})
    return tmp_path / "local"


@pytest.fixture
def remote(monkeypatch):
    backend = Remote()
    monkeypatch.setattr(encryption.lockerfiles, "open_locker", lambda locker_type: backend)
    return backend


@pytest.fixture
def public(monkeypatch):
    state = {"files": []}

    def list_files(backend, folder, flags):
        assert folder == "Public"
        return None if state["files"] is None else [encryption.lockerfiles.LockerFile("Public/" + name, 7) for name in state["files"]]

    monkeypatch.setattr(encryption.lockerfiles, "list_tree_files", list_files)
    return state


###########################################################
# Encrypting
###########################################################

@pytest.fixture
def swaps(monkeypatch):
    state = {"plans": [], "found": True, "works": True}

    def plan(backend, path, swap_type, flags):
        state["plans"].append((path, swap_type))
        return encryption.lockercrypt.SwapPlan(swap_type, ("a", "b"), frozenset()) if state["found"] else None

    monkeypatch.setattr(encryption.lockercrypt, "plan_swap", plan)
    monkeypatch.setattr(encryption.lockercrypt, "LockerSwap", lambda backend, plan, flags: type("Swap", (), {"run": lambda swap: state["works"]})())
    return state


@pytest.mark.parametrize("found, works, result", [
    (True, True, (True, "Encrypted 2 files.")),
    (True, False, (False, "Not every file was encrypted.")),
    (False, True, (False, "Nothing was encrypted; the files there may all be encrypted already.")),
])
def test_a_folder_is_encrypted(context, remote, swaps, found, works, result):
    swaps.update(found = found, works = works)

    assert preview(context, "encrypt_folder", folder = "pets")[1].startswith("It holds 2 files, 39 B")
    assert call(context, "encrypt_folder", folder = "pets") == result
    assert swaps["plans"] == [("Docs/Pets", encryption.config.CryptionType.ENCRYPT)]


@pytest.mark.parametrize("folder", ["all", "/", "."])
def test_the_whole_locker_is_not_encrypted(context, remote, swaps, folder):
    for run in (preview, call):
        with pytest.raises(calls.CallRefused, match = "not the whole locker"):
            run(context, "encrypt_folder", folder = folder)
    assert swaps["plans"] == []


###########################################################
# Public
###########################################################

@pytest.mark.parametrize("words, dests", [("recipe", ["Public/recipe.txt"]), ("pets", ["Public/Pets/Old/vet.pdf", "Public/Pets/vet.pdf"])])
def test_plain_copies_go_to_public_after_a_warning(context, root, remote, public, words, dests):
    call(context, "find_files", words = words)
    lines = preview(context, "publish_files", items = "1")

    assert lines[0].startswith("Put unencrypted copies in Public on Hetzner: %d file" % len(dests))
    assert lines[1].startswith("Careful: anyone who gets into the storage")
    assert call(context, "publish_files", items = "1") == (True, "Copied %d of %d to Public." % (len(dests), len(dests)))
    assert sorted(dest for _, dest in remote.stored) == dests
    assert all(src.startswith(str(root)) for src, _ in remote.stored)


def test_a_copy_that_fails_is_reported(context, remote, public):
    remote.works = False
    call(context, "find_files", words = "recipe")

    assert call(context, "publish_files", items = "1") == (False, "Copied 0 of 1 to Public.")


def test_nothing_in_public_is_replaced(context, remote, public):
    call(context, "find_files", words = "recipe")
    public["files"] = ["recipe.txt"]
    with pytest.raises(calls.CallRefused, match = "a 'Public/recipe.txt' already"):
        call(context, "publish_files", items = "1")

    public["files"] = None
    assert call(context, "publish_files", items = "1")[0] is False
    assert remote.stored == []


@pytest.mark.parametrize("words, most, message", [
    ("vet", 20, "only one there"), ("lost", 20, "not on this computer"), ("pets", 1, "at a time")])
def test_a_selection_public_cannot_take_is_refused(context, remote, public, monkeypatch, words, most, message):
    monkeypatch.setattr(encryption, "MAX_PUBLISHED_FILES", most)
    call(context, "find_files", words = words)

    with pytest.raises(calls.CallRefused, match = message):
        preview(context, "publish_files", items = "all")


def test_a_folder_missing_a_file_here_is_refused(context, remote, public):
    call(context, "show_folder")

    with pytest.raises(calls.CallRefused, match = "restore_files first"):
        preview(context, "publish_files", items = "1")


@pytest.mark.parametrize("backend", [None, Remote(encrypted = False)])
def test_without_an_encrypted_remote_there_is_no_public(context, monkeypatch, backend):
    monkeypatch.setattr(encryption.lockerfiles, "open_locker", lambda locker_type: backend)

    with pytest.raises(calls.CallRefused, match = "no encrypted remote"):
        call(context, "list_public")


def test_public_is_listed(context, remote, public, monkeypatch):
    monkeypatch.setattr(locker, "MAX_LISTED_ITEMS", 1)
    public["files"] = ["a.txt", "b.txt"]
    assert call(context, "list_public") == (True, "2 files are unencrypted in Public\n  Public/a.txt  7 B\n  ... and 1 more")

    public["files"] = ["a.txt"]
    assert call(context, "list_public") == (True, "1 file is unencrypted in Public\n  Public/a.txt  7 B")

    public["files"] = None
    assert call(context, "list_public") == (False, "Public could not be listed.")
