# Imports
import hashlib
import os

# Third-party imports
import pytest

# Local imports
from joybox import config
from joybox import cryption
from joybox import lockercrypt
from joybox import lockerfiles
from joybox import runoptions
from joybox import serialization
from locker_helpers import EXTERNAL, HETZNER, FakeBox, configure_lockers, install_fake_gpg, stored, write

ENCRYPT = config.CryptionType.ENCRYPT
DECRYPT = config.CryptionType.DECRYPT
KEYS = "Docs/keys.txt"
KEYS_ENC = cryption.generate_encrypted_path(KEYS)
NOTES = "Docs/sub/notes.txt"
NOTES_ENC = cryption.generate_encrypted_path(NOTES)


@pytest.fixture
def lockers(isolated_settings, tmp_path, monkeypatch):
    configure_lockers(isolated_settings, tmp_path)
    install_fake_gpg(monkeypatch)
    return tmp_path


@pytest.fixture
def box(lockers, monkeypatch):
    box = FakeBox(monkeypatch, lockers / "box")
    write(box.root / KEYS, "codes")
    write(box.root / NOTES, "notes")
    return box


def plan(rel_path, swap_type = None, locker_type = HETZNER):
    return lockercrypt.plan_swap(lockerfiles.open_locker(locker_type), rel_path, swap_type)


def swap(rel_path, swap_type = None, locker_type = HETZNER, **flags):
    backend = lockerfiles.open_locker(locker_type)
    return lockercrypt.LockerSwap(
        backend, lockercrypt.plan_swap(backend, rel_path, swap_type), runoptions.CallFlags(**flags)).run()


###########################################################
# Planning
###########################################################

@pytest.mark.parametrize("rel_path", ["", "../x", "Public", "Backups/a.age", ".zfs/snapshot", ".recycle_bin/a", ".locker_hashes.db", ".locker_hashes.db.enc",
    ".ssh", ".ssh/authorized_keys"])
def test_the_root_and_what_is_not_locker_files_cannot_be_swapped(box, caplog, rel_path):
    assert plan(rel_path, ENCRYPT) is None
    assert box.steps == []


def test_a_lone_file_is_swapped_to_the_other_state(box):
    assert plan(KEYS).type == ENCRYPT
    os.rename(box.root / KEYS, box.root / KEYS_ENC)
    assert (plan(KEYS).type, plan(KEYS).real_path) == (DECRYPT, KEYS)
    assert (plan(KEYS_ENC).type, plan(KEYS_ENC).real_path) == (DECRYPT, None)


def test_a_folder_needs_a_direction(box, caplog):
    assert plan("Docs") is None
    assert "say whether to encrypt or decrypt" in caplog.text


def test_files_already_stored_that_way_leave_nothing_to_do(box, caplog):
    assert plan("Docs", DECRYPT) is None
    assert "Nothing to decrypt" in caplog.text


def test_a_locker_that_cannot_be_listed_has_no_plan(box):
    box.failing.add("query")
    assert plan("Docs", ENCRYPT) is None


def test_the_preview_totals_the_files_and_names_the_first():
    files = tuple(lockerfiles.LockerFile("Docs/%d" % index, 1000) for index in range(12))

    preview = lockercrypt.SwapPlan(ENCRYPT, files, frozenset()).get_preview()

    assert preview[0] == "12 file(s), 12.0 KB"
    assert preview[1:] == ["Docs/%d" % index for index in range(10)]


def test_batches_stay_within_the_size_and_a_larger_file_goes_alone():
    files = [lockerfiles.LockerFile(str(size), size) for size in (4, 6, 20, 1)]

    assert [[file.size for file in batch] for batch in lockercrypt.split_into_batches(files, 10)] == [[4, 6], [20], [1]]


###########################################################
# Swapping on a remote
###########################################################

def test_a_folder_is_encrypted_and_its_old_copies_recycled(box, lockers):
    assert swap("Docs", ENCRYPT) is True

    assert stored(box.root) == {KEYS_ENC, NOTES_ENC, ".recycle_bin/" + KEYS, ".recycle_bin/" + NOTES}
    assert (box.root / KEYS_ENC).read_text() == "keys.txt\ncodes"
    assert box.steps[-5:] == ["download", "upload", "check", "recycle", "sidecar"]
    assert os.listdir(lockers / "cache") == []


def test_a_file_is_decrypted_back_under_its_real_name(box):
    assert swap("Docs", ENCRYPT) is True

    assert swap(KEYS) is True
    assert swap(NOTES_ENC) is True
    assert (box.root / KEYS).read_text() == "codes"
    assert (box.root / NOTES).read_text() == "notes"
    assert not (box.root / KEYS_ENC).exists()


def test_the_sidecar_holds_the_plain_content_either_way(box):
    entry = {"hash": hashlib.md5(b"codes").hexdigest(), "size": 5, "file_path": KEYS}

    assert swap(KEYS) is True
    assert swap(KEYS) is True
    assert [removed for removed, _ in box.sidecar] == [[KEYS_ENC], [KEYS_ENC]]
    assert [{key: entries[0][key] for key in entry} for _, entries in box.sidecar] == [entry, entry]


def test_the_local_locker_names_a_file_whose_stored_name_is_wrong(box, lockers, caplog):
    write(box.root / KEYS_ENC, "tmp_download.mp4\ncodes")
    os.remove(box.root / KEYS)
    assert swap("Docs", DECRYPT) is False
    assert "real name of '%s' is not known" % KEYS_ENC in caplog.text
    assert (box.root / KEYS_ENC).exists()

    write(lockers / "local" / KEYS, "codes")
    assert swap("Docs", DECRYPT) is True
    assert (box.root / KEYS).read_text() == "codes"


@pytest.mark.parametrize("swap_type, recycled, kept", [(ENCRYPT, KEYS, KEYS_ENC), (DECRYPT, KEYS_ENC, KEYS)])
def test_a_file_stored_both_ways_loses_only_the_copy_being_replaced(box, swap_type, recycled, kept):
    write(box.root / KEYS_ENC, "keys.txt\ncodes")

    assert swap(KEYS, swap_type) is True
    assert stored(box.root) == {kept, NOTES, ".recycle_bin/" + recycled}
    assert "upload" not in box.steps


def test_copies_that_differ_are_both_kept(box, caplog):
    write(box.root / KEYS_ENC, "keys.txt\nother codes")

    assert swap(KEYS, ENCRYPT) is False
    assert "differ; leaving both" in caplog.text
    assert stored(box.root) == {KEYS, KEYS_ENC, NOTES}


def test_naming_the_encrypted_copy_never_overwrites_a_plain_one_beside_it(box):
    write(box.root / KEYS_ENC, "keys.txt\nother codes")

    assert swap(KEYS_ENC) is False
    assert (box.root / KEYS).read_text() == "codes"


@pytest.mark.parametrize("step", ["download", "upload", "check", "recycle"])
def test_a_failed_step_leaves_the_old_copy_where_it_was(box, step):
    box.failing.add(step)

    assert swap(KEYS) is False
    assert (box.root / KEYS).read_text() == "codes"
    assert box.sidecar == []


def test_a_stored_copy_that_cannot_be_compared_stops_the_batch(box, monkeypatch):
    write(box.root / KEYS_ENC, "keys.txt\ncodes")
    download = box.download
    monkeypatch.setattr(lockercrypt.synctransfers, "download_files_from_remote",
        lambda **kwargs: "download" not in box.steps and download(**kwargs))

    assert swap(KEYS, ENCRYPT) is False
    assert stored(box.root) == {KEYS, KEYS_ENC, NOTES}


def test_a_sidecar_that_cannot_be_updated_is_only_warned_about(box, caplog):
    box.failing.add("sidecar")

    assert swap(KEYS) is True
    assert "Unable to update the locker's hash sidecar" in caplog.text


def test_a_file_that_arrives_short_is_not_swapped(box, monkeypatch, caplog):
    monkeypatch.setattr(lockercrypt.synctransfers, "download_files_from_remote", lambda **kwargs: True)

    assert swap(KEYS) is False
    assert "Unable to read '%s'" % KEYS in caplog.text


def test_an_encrypted_copy_that_does_not_decrypt_back_is_not_uploaded(box, monkeypatch, caplog):
    monkeypatch.setattr(lockercrypt.backup, "does_encrypted_file_match", lambda **kwargs: False)

    assert swap(KEYS) is False
    assert "Unable to encrypt '%s'" % KEYS in caplog.text
    assert "upload" not in box.steps


def test_a_path_list_that_cannot_be_written_stops_the_swap(box, monkeypatch):
    monkeypatch.setattr(serialization, "write_text_file", lambda *args, **kwargs: False)

    assert swap(KEYS) is False
    assert stored(box.root) == {KEYS, NOTES}


def test_a_pretend_run_only_lists(box, caplog):
    assert swap("Docs", ENCRYPT, pretend_run = True) is True
    assert "Would encrypt: %s" % KEYS in caplog.text
    assert "download" not in box.steps


def test_without_a_passphrase_nothing_is_touched(box, isolated_settings, caplog):
    isolated_settings.set_value("UserData.Share", "locker_hetzner_passphrase", "")

    assert swap(KEYS) is False
    assert "No passphrase" in caplog.text
    assert "download" not in box.steps


def test_without_a_working_folder_nothing_is_touched(box, lockers, monkeypatch):
    monkeypatch.setattr(lockercrypt.fileops, "create_temporary_directory", lambda **kwargs: (False, ""))

    assert swap(KEYS) is False
    assert "download" not in box.steps


###########################################################
# Swapping in a local locker
###########################################################

def test_a_local_locker_is_swapped_in_place(lockers):
    root = lockers / "external"
    write(root / KEYS, "codes")

    assert swap("Docs", ENCRYPT, EXTERNAL) is True
    assert stored(root) == {KEYS_ENC, ".recycle_bin/" + KEYS}
    assert swap(KEYS, locker_type = EXTERNAL) is True
    assert stored(root) == {KEYS, ".recycle_bin/" + KEYS, ".recycle_bin/" + KEYS_ENC}
    assert (root / KEYS).read_text() == "codes"
