# Imports
from unittest import mock

# Third-party imports
import pytest

# Local imports
from agent_helpers import call, preview
from joybox import lockerindex
from joybox.agents import calls, encryption
from locker_helpers import configure_lockers, write


###########################################################
# Encrypting folders
#
# The files are real ones in a small local locker; the remote is a stand-in.
###########################################################

CONTENTS = {"Docs/Pets/vet.pdf": 30, "Docs/Pets/Old/vet.pdf": 9, "Docs/recipe.txt": 5}
REMOTE_ONLY = "Docs/lost.pdf"


class Remote(encryption.lockerbackend.RemoteBackend):
    def __init__(self, encrypted = True):
        super().__init__(mock.Mock(**{"is_encrypted.return_value": encrypted, "get_remote_path.return_value": "/Locker"}))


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


def test_a_folder_the_settings_keep_unencrypted_is_refused(context, remote, swaps):
    remote.locker_info.is_path_encrypted.return_value = False

    with pytest.raises(calls.CallRefused, match = "'Docs/Pets' stored unencrypted"):
        call(context, "encrypt_folder", folder = "pets")
    assert swaps["plans"] == []


@pytest.mark.parametrize("backend", [None, Remote(encrypted = False)])
def test_without_an_encrypted_remote_nothing_is_encrypted(context, root, monkeypatch, backend):
    monkeypatch.setattr(encryption.lockerfiles, "open_locker", lambda locker_type: backend)

    with pytest.raises(calls.CallRefused, match = "no encrypted remote"):
        call(context, "encrypt_folder", folder = "pets")
