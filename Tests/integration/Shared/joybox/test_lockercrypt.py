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
from joybox import rcloneremotes
from joybox import runoptions
from joybox import syncremotes
from sync_helpers import make_database, read_database

pytestmark = [
    pytest.mark.integration, pytest.mark.requires_tool("Gpg"), pytest.mark.requires_tool("RClone"), pytest.mark.slow]

HETZNER = config.LockerType.HETZNER
ENCRYPT = config.CryptionType.ENCRYPT
DECRYPT = config.CryptionType.DECRYPT


###########################################################
# Swapping stored files with real rclone and gpg
#
# The remote is a folder on disk reached through rclone, so transfers, checks,
# the recycle bin and the hash sidecar all run for real. What matters is that
# no content is lost whichever way a file is swapped.
###########################################################

@pytest.fixture
def box(isolated_settings, tmp_path, monkeypatch):
    values = {
        "locker_hetzner_type": "sftp", "locker_hetzner_name": "Box", "locker_hetzner_remote_path": "/",
        "locker_hetzner_encrypted": "True", "locker_hetzner_passphrase": "example",
        "locker_local_mount_path": str(tmp_path / "local")}
    for name, value in values.items():
        isolated_settings.set_value("UserData.Share", name, value)
    isolated_settings.set_value("UserData.Dirs", "cache_dir", str(tmp_path / "cache"))
    (tmp_path / "cache").mkdir()
    monkeypatch.setattr(syncremotes, "is_remote_configured", lambda remote_name, remote_type: True)
    monkeypatch.setattr(rcloneremotes, "get_remote_options",
        lambda remote_name: {"type": "alias", "remote": str(tmp_path / "box")})
    root = tmp_path / "box"
    for rel_path, text in FILES.items():
        write(root / rel_path, text)
    make_database(root / ".locker_hashes.db", [{"file_path": "Docs/keys.txt", "hash": "old", "size": 1, "mtime": 1}])
    return root


FILES = {
    "Docs/keys.txt": "backup codes",
    "Docs/sub/#1 [a] caf\u00e9.txt": "odd name",
    "Public/shared.txt": "public",
    ".zfs/snapshot/keys.txt": "snapshot",
}


def write(path, text):
    path.parent.mkdir(parents = True, exist_ok = True)
    path.write_text(text)


def stored(root):
    return {
        str(path.relative_to(root)) for path in root.rglob("*")
        if path.is_file() and path.name != ".locker_hashes.db"}


def swap(rel_path, swap_type = None):
    backend = lockerfiles.open_locker(HETZNER)
    plan = lockercrypt.plan_swap(backend, rel_path, swap_type)
    return lockercrypt.LockerSwap(backend, plan, runoptions.CallFlags()).run()


def test_a_folder_is_encrypted_and_decrypted_back_whole(box):
    encrypted = {cryption.generate_encrypted_path(path) for path in FILES if path.startswith("Docs/")}

    assert swap("Docs", ENCRYPT) is True
    assert stored(box) == encrypted | {".recycle_bin/" + path for path in FILES if path.startswith("Docs/")} | {
        "Public/shared.txt", ".zfs/snapshot/keys.txt"}
    assert read_database(box / ".locker_hashes.db")["Docs/keys.txt"]["hash"] == hashlib.md5(b"backup codes").hexdigest()

    assert swap("Docs/keys.txt") is True
    assert (box / "Docs/keys.txt").read_text() == "backup codes"
    assert not (box / cryption.generate_encrypted_path("Docs/keys.txt")).exists()

    assert swap("Docs", DECRYPT) is True
    assert {path for path in stored(box) if path.startswith("Docs/")} == {path for path in FILES if path.startswith("Docs/")}
    assert (box / "Docs/sub/#1 [a] caf\u00e9.txt").read_text() == "odd name"
    assert os.listdir(box.parent / "cache") == []


def test_a_file_stored_both_ways_keeps_one_copy_only_when_they_match(box):
    assert swap("Docs/keys.txt", ENCRYPT) is True
    write(box / "Docs/keys.txt", "backup codes")
    assert swap("Docs/keys.txt", ENCRYPT) is True
    assert not (box / "Docs/keys.txt").exists()

    write(box / "Docs/keys.txt", "newer codes")
    assert swap("Docs/keys.txt", ENCRYPT) is False
    assert (box / "Docs/keys.txt").read_text() == "newer codes"
    assert (box / cryption.generate_encrypted_path("Docs/keys.txt")).exists()


def test_the_listing_shows_locker_files_only(box, tmp_path):
    report = tmp_path / "report.txt"
    assert swap("Docs/keys.txt", ENCRYPT) is True

    assert lockerfiles.report_locker_files(HETZNER, only_plain = True, report_file = str(report)) is True
    assert [line.split(None, 3)[3] for line in report.read_text().splitlines()] == ["Docs/sub/#1 [a] caf\u00e9.txt"]
