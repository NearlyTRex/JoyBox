# Imports
import dataclasses
import os
import shutil

# Third-party imports
import pytest

# Local imports
from joybox import runoptions
from joybox import sync
from joybox import synctransfers
from locker_helpers import install_fake_gpg
from sync_helpers import LOCATION, make_database, read_database


###########################################################
# The sidecar of an encrypted locker
#
# It lists every file by its real name, which encrypting the files hides, so
# it is only ever stored encrypted. One left from before is still read, and
# is deleted once an encrypted one has taken its place.
###########################################################

LOCKER = dataclasses.replace(LOCATION, path = "", passphrase = "example")
PLAIN = synctransfers.HASH_DATABASE_FILE
ENCRYPTED = synctransfers.ENCRYPTED_HASH_DATABASE_FILE
ENTRY = {"file_path": "a.zip", "hash": "aaaa", "size": 1, "mtime": 1.0}
ADDED = {"file_path": "b.zip", "hash": "bbbb", "size": 2, "mtime": 2.0}


# rclone stand-in over a folder; a step named in failing fails without doing anything
class Box:
    def __init__(self, monkeypatch, root):
        self.root = root
        self.failing = set()
        root.mkdir()
        monkeypatch.setattr(sync, "does_file_exist", lambda remote, flags = None: (root / remote.path).is_file())
        monkeypatch.setattr(sync, "delete_file_on_remote", self.delete)
        monkeypatch.setattr(synctransfers, "download_files_from_remote", self.download)
        monkeypatch.setattr(synctransfers, "upload_files_to_remote", self.upload)

    def delete(self, remote, flags):
        if "delete" not in self.failing and not flags.pretend_run:
            (self.root / remote.path).unlink()
        return "delete" not in self.failing

    def download(self, remote, local_path, flags):
        if not flags.pretend_run:
            shutil.copyfile(self.root / remote.path, local_path)
        return "download" not in self.failing

    def upload(self, remote, local_path, flags):
        if "upload" not in self.failing and not flags.pretend_run:
            shutil.copy(local_path, self.root)
        return "upload" not in self.failing

    def names(self):
        return sorted(os.listdir(self.root))


@pytest.fixture
def box(monkeypatch, tmp_path):
    install_fake_gpg(monkeypatch)
    box = Box(monkeypatch, tmp_path / "box")
    make_database(box.root / PLAIN, [ENTRY])
    return box


def add_entry(**flags):
    return synctransfers.replace_hash_sidecar_entries(LOCKER, [], [ADDED], flags = runoptions.CallFlags(**flags))


def test_an_unencrypted_sidecar_is_replaced_by_an_encrypted_one_with_the_same_entries(box):
    assert list(synctransfers.list_files_with_hashes_from_sidecar(LOCKER)) == ["a.zip"]
    assert add_entry() is True

    assert box.names() == [ENCRYPTED]
    assert (box.root / ENCRYPTED).read_bytes().startswith(PLAIN.encode() + b"\n") is True
    assert sorted(synctransfers.list_files_with_hashes_from_sidecar(LOCKER)) == ["a.zip", "b.zip"]


def test_an_encrypted_sidecar_is_read_changed_and_stored_again(box):
    add_entry()

    assert synctransfers.clear_hash_sidecar_files(LOCKER, subpath = "a.zip") is True
    assert list(synctransfers.list_files_with_hashes_from_sidecar(LOCKER)) == ["b.zip"]
    assert box.names() == [ENCRYPTED]


def test_the_encrypted_sidecar_is_the_one_read_when_both_are_stored(box):
    add_entry()
    make_database(box.root / PLAIN, [])

    assert sorted(synctransfers.list_files_with_hashes_from_sidecar(LOCKER)) == ["a.zip", "b.zip"]


def test_clearing_deletes_both(box):
    add_entry()
    make_database(box.root / PLAIN, [])

    assert synctransfers.clear_hash_sidecar_files(LOCKER) is True
    assert box.names() == []


def test_a_sidecar_that_does_not_decrypt_is_a_failure_and_is_not_replaced(box, monkeypatch, quiet):
    add_entry()
    stored = (box.root / ENCRYPTED).read_bytes()
    monkeypatch.setattr(synctransfers.cryption, "decrypt_file", lambda *args, **kwargs: False)

    assert synctransfers.list_files_with_hashes_from_sidecar(LOCKER) is None
    assert add_entry() is False
    assert (box.root / ENCRYPTED).read_bytes() == stored


@pytest.mark.parametrize("step", ["upload", "encrypt"])
def test_the_unencrypted_sidecar_is_kept_until_the_encrypted_one_is_stored(box, monkeypatch, step):
    box.failing.add(step)
    if step == "encrypt":
        monkeypatch.setattr(synctransfers.cryption, "encrypt_file", lambda *args, **kwargs: False)

    assert add_entry() is False
    assert box.names() == [PLAIN]
    assert list(read_database(box.root / PLAIN)) == ["a.zip"]


def test_an_unencrypted_sidecar_that_cannot_be_deleted_is_warned_about(box, caplog):
    box.failing.add("delete")

    assert add_entry() is True
    assert "Unable to delete the unencrypted hash database" in caplog.text


def test_a_pretend_change_leaves_the_stored_sidecar_alone(box):
    assert synctransfers.upload_hash_sidecar_files(LOCKER, str(box.root), "", flags = runoptions.CallFlags(pretend_run = True)) is True
    assert box.names() == [PLAIN]


def test_the_passphrase_is_kept_out_of_logs():
    assert "example" not in repr(LOCKER)
