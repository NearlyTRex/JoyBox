# Imports
import hashlib
import os

# Third-party imports
import pytest

# Local imports
from joybox import config
from joybox import cryption
from joybox import editorprompt
from joybox import locker
from joybox import lockercrypt
from joybox import lockerfiles
from joybox import lockersync
from joybox import masterbackup
from joybox import rcloneremotes
from joybox import runoptions
from joybox import syncremotes
from joybox import synctransfers
from joybox.agents import functions
from joybox.agents import limits
from joybox.agents import locker as agent_locker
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
        if path.is_file() and path.name != ".locker_hashes.db.enc"}


def read_sidecar(root):
    plain_file = root.parent / "sidecar.db"
    assert cryption.decrypt_file(str(root / ".locker_hashes.db.enc"), "example", output_file = str(plain_file)) is True
    return read_database(plain_file)


def swap(rel_path, swap_type = None):
    backend = lockerfiles.open_locker(HETZNER)
    plan = lockercrypt.plan_swap(backend, rel_path, swap_type)
    return lockercrypt.LockerSwap(backend, plan, runoptions.CallFlags()).run()


def test_a_folder_is_encrypted_and_decrypted_back_whole(box):
    encrypted = {cryption.generate_encrypted_path(path) for path in FILES if path.startswith("Docs/")}

    assert swap("Docs", ENCRYPT) is True
    assert stored(box) == encrypted | {".recycle_bin/" + path for path in FILES if path.startswith("Docs/")} | {
        "Public/shared.txt", ".zfs/snapshot/keys.txt"}
    assert read_sidecar(box)["Docs/keys.txt"]["hash"] == hashlib.md5(b"backup codes").hexdigest()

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


def test_a_backup_reads_the_encrypted_sidecar_and_clears_an_outdated_plain_copy(box, tmp_path):
    write(tmp_path / "local/Docs/keys.txt", "edited codes")
    write(tmp_path / "local/Docs/new.txt", "new")

    assert masterbackup.run_master_backup(skip_cache = True) is True
    assert not (box / "Docs/keys.txt").exists()
    assert (box / ".recycle_bin/Docs/keys.txt").read_text() == "backup codes"
    assert {cryption.generate_encrypted_path(path) for path in ("Docs/keys.txt", "Docs/new.txt")} <= stored(box)
    assert not (box / ".locker_hashes.db").exists()
    assert read_sidecar(box)["Docs/keys.txt"]["hash"] == hashlib.md5(b"edited codes").hexdigest()

    before = sorted((path, path.stat().st_mtime_ns) for path in box.rglob("*"))
    assert masterbackup.run_master_backup(skip_cache = True) is True
    assert sorted((path, path.stat().st_mtime_ns) for path in box.rglob("*")) == before


def test_a_file_deleted_outside_joybox_is_uploaded_again_once_its_entry_is_dropped(box, tmp_path):
    stored_file = box / cryption.generate_encrypted_path("Docs/new.txt")
    write(tmp_path / "local/Docs/new.txt", "new")
    assert masterbackup.run_master_backup(skip_cache = True) is True
    stored_file.unlink()

    assert masterbackup.run_master_backup(skip_cache = True) is True
    assert not stored_file.exists()

    assert synctransfers.find_missing_hash_sidecars(HETZNER, remove_stale = True) is True
    assert masterbackup.run_master_backup(skip_cache = True) is True
    assert stored_file.exists()


def test_a_file_skipped_in_the_editor_is_offered_again(box, tmp_path, monkeypatch):
    write(tmp_path / "local/Docs/new.txt", "new")
    write(tmp_path / "local/Docs/other.txt", "other")
    offered = []
    monkeypatch.setattr(
        editorprompt, "open_editor",
        lambda content, **kwargs: offered.append(content) or content.replace("COPYENCRYPT Docs/new.txt", "# skipped"))

    assert lockersync.sync_lockers(config.LockerType.LOCAL, [HETZNER], lockersync.LockerSyncOptions(skip_cache = True)) is True
    assert lockersync.sync_lockers(config.LockerType.LOCAL, [HETZNER], lockersync.LockerSyncOptions(skip_cache = True)) is True
    assert ["Docs/new.txt" in content for content in offered] == [True, True]
    assert ["Docs/other.txt" in content for content in offered] == [True, False]


def run_agent_tools(monkeypatch, *steps):
    monkeypatch.setattr(agent_locker.locker, "get_configured_lockers", lambda: [config.LockerType.LOCAL, HETZNER])
    context = functions.ToolContext(sites = (), limiter = limits.SiteLimiter(1), flags = runoptions.CallFlags())
    return [functions.call_function(name, context, arguments)[0] for name, arguments in steps]


def test_the_locker_agent_moves_files_stored_either_way(box, tmp_path, monkeypatch):
    for name in ("keys.txt", "sub/#1 [a] caf\u00e9.txt", "sub/new.txt", "#top.txt"):
        write(tmp_path / "local/Docs" / name, name)
    write(box / cryption.generate_encrypted_path("Docs/sub/new.txt"), "encrypted")
    write(box / cryption.generate_encrypted_path("Docs/#top.txt"), "encrypted")

    assert run_agent_tools(
        monkeypatch, ("show_folder", {"folder": "Docs"}), ("move_files", {"items": "all", "folder": "Docs/Old/Papers"})) == [True, True]
    moved = {"Docs/Old/Papers/keys.txt", "Docs/Old/Papers/sub/#1 [a] caf\u00e9.txt"}
    moved |= {cryption.generate_encrypted_path("Docs/Old/Papers/" + name) for name in ("sub/new.txt", "#top.txt")}
    assert {path for path in stored(box) if path.startswith("Docs/")} == moved
    assert not (box / "Docs/sub").exists()
    assert list(read_sidecar(box)) == ["Docs/Old/Papers/keys.txt"]


def test_the_locker_agent_recycles_and_brings_back_files(box, tmp_path, monkeypatch):
    write(tmp_path / "local/Docs/keys.txt", "backup codes")
    write(tmp_path / "local/Docs/new.txt", "new")
    assert masterbackup.run_master_backup(skip_cache = True) is True
    (tmp_path / "local/Docs/new.txt").unlink()

    assert run_agent_tools(monkeypatch, ("list_missing_files", {}), ("restore_files", {"items": "1"})) == [True, True]
    assert (tmp_path / "local/Docs/new.txt").read_text() == "new"

    assert run_agent_tools(monkeypatch, ("find_files", {"words": "new"}), ("recycle_files", {"items": "1"})) == [True, True]
    stored_name = cryption.generate_encrypted_path("Docs/new.txt")
    assert (tmp_path / "local/.recycle_bin/Docs/new.txt").exists()
    assert (box / ".recycle_bin" / stored_name).exists()
    assert not (box / stored_name).exists()
    assert "Docs/new.txt" not in read_sidecar(box)


def test_the_listing_shows_locker_files_only(box, tmp_path):
    report = tmp_path / "report.txt"
    assert swap("Docs/keys.txt", ENCRYPT) is True

    assert lockerfiles.report_locker_files(HETZNER, only_plain = True, report_file = str(report)) is True
    assert [line.split(None, 3)[3] for line in report.read_text().splitlines()] == ["Docs/sub/#1 [a] caf\u00e9.txt"]


###########################################################
# Installing a game
###########################################################

def test_a_games_folder_is_downloaded_with_its_real_names(box, tmp_path):
    game = box / "Roms" / "Bad Milk (USA)"
    write(game / "Bad Milk (USA).chd", "disc")
    write(game / "Extras" / "Manual.pdf", "manual")
    assert len(cryption.encrypt_files(str(game), "example", delete_original = True)) == 2
    dest = tmp_path / "download"
    dest.mkdir()

    assert locker.download_folder_decrypted("/Roms/Bad Milk (USA)", str(dest), HETZNER) is True

    assert {str(path.relative_to(dest)): path.read_text() for path in dest.rglob("*") if path.is_file()} == {
        "Bad Milk (USA).chd": "disc", "Extras/Manual.pdf": "manual"}
