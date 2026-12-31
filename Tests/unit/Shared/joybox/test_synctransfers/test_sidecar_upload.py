# Imports
import os

# Third-party imports
import pytest

# Local imports
from joybox import cryption
from joybox import fileops
from joybox import hashutil
from joybox import logger
from joybox import runoptions
from joybox import sync
from joybox import synctransfers
from sync_helpers import REMOTE, REMOTE_TYPE, make_database, read_database


###########################################################
# Uploading the hash sidecar
#
# The sidecar is the only record of hashes on remotes that cannot compute
# them. Every file uploaded must land in it under its path from the sidecar
# root, and an update must never replace the remote copy with a smaller one.
###########################################################

ROOT = "/Gaming"
TARGET = "/Gaming/Roms"


@pytest.fixture
def tree(tmp_path):
    root = tmp_path / "local"
    (root / "Games" / "Extra").mkdir(parents = True)
    (root / "top.zip").write_text("top")
    (root / "Games" / "game.zip").write_text("game")
    (root / "Games" / "Extra" / "dlc.zip").write_text("dlc")
    (root / ".hidden").mkdir()
    (root / ".hidden" / "secret.zip").write_text("secret")
    return root


@pytest.fixture(autouse = True)
def silent(monkeypatch):
    for name in ["log_info", "log_warning", "log_error"]:
        monkeypatch.setattr(logger, name, lambda *args, **kwargs: None)


def upload(local_path, remote_path = TARGET, **kwargs):
    return synctransfers.upload_hash_sidecar_files(
        remote = sync.Remote(REMOTE, REMOTE_TYPE, remote_path),
        local_path = str(local_path), local_root = ROOT, **kwargs)


def test_every_file_in_a_tree_is_recorded(tree, remote, temp_dirs):
    assert upload(tree) is True

    assert sorted(read_database(remote.store)) == [
        "Roms/Games/Extra/dlc.zip", "Roms/Games/game.zip", "Roms/top.zip"]


def test_a_recorded_file_carries_its_hash_size_and_time(tree, remote, temp_dirs):
    upload(tree)
    entry = read_database(remote.store)["Roms/top.zip"]

    assert entry["hash"] == hashutil.calculate_file_md5(str(tree / "top.zip"))
    assert entry["size"] == 3
    assert entry["mtime"] > 0


def test_the_database_goes_back_beside_the_sidecar_root(tree, remote, temp_dirs):
    upload(tree)

    assert remote.uploads[0]["remote"].path == ROOT
    assert os.path.basename(remote.uploads[0]["local_path"]) == synctransfers.HASH_DATABASE_FILE


def test_a_single_uploaded_file_is_recorded(tree, remote, temp_dirs):
    # rclone copy puts a single file inside the remote path.
    assert upload(tree / "top.zip", remote_path = TARGET + "/Games") is True

    assert list(read_database(remote.store)) == ["Roms/Games/top.zip"]


def test_hidden_directories_are_not_recorded(tree, remote, temp_dirs):
    upload(tree)

    assert not any("secret" in path for path in read_database(remote.store))


def test_excluded_directories_are_not_recorded(tree, remote, temp_dirs):
    upload(tree, excludes = ["Games"])

    assert list(read_database(remote.store)) == ["Roms/top.zip"]


def test_existing_records_are_kept(tree, remote, temp_dirs):
    make_database(remote.store, [{"file_path": "Other/kept.zip", "hash": "kkkk"}])
    upload(tree)

    assert "Other/kept.zip" in read_database(remote.store)
    assert remote.downloads[0]["remote"].path == synctransfers.get_hash_database_path(ROOT)


def test_an_existing_record_is_refreshed_by_default(tree, remote, temp_dirs):
    make_database(remote.store, [{"file_path": "Roms/top.zip", "hash": "stale"}])
    upload(tree)

    assert read_database(remote.store)["Roms/top.zip"]["hash"] != "stale"


def test_an_existing_record_can_be_left_alone(tree, remote, temp_dirs):
    make_database(remote.store, [{"file_path": "Roms/top.zip", "hash": "stale"}])
    upload(tree, hashing = synctransfers.SidecarHashing(skip_existing = True))
    recorded = read_database(remote.store)

    assert recorded["Roms/top.zip"]["hash"] == "stale"
    assert "Roms/Games/game.zip" in recorded


def test_a_failed_database_download_keeps_the_remote_copy(tree, remote, temp_dirs):
    # Uploading a fresh database here would drop every other record.
    make_database(remote.store, [{"file_path": "Other/kept.zip", "hash": "kkkk"}])
    remote.download_result = False

    assert upload(tree) is False
    assert remote.uploads == []
    assert list(read_database(remote.store)) == ["Other/kept.zip"]


def test_a_download_that_leaves_no_database_is_a_failure(tree, remote, temp_dirs, monkeypatch):
    make_database(remote.store, [{"file_path": "Other/kept.zip", "hash": "kkkk"}])
    monkeypatch.setattr(synctransfers, "download_files_from_remote", lambda **kwargs: True)

    assert upload(tree) is False
    assert remote.uploads == []


def test_the_download_hands_on_its_run_flags(tree, remote, temp_dirs):
    make_database(remote.store, [{"file_path": "Other/kept.zip", "hash": "kkkk"}])
    upload(tree, flags = runoptions.CallFlags(verbose = True, exit_on_failure = True))

    assert remote.downloads[0]["flags"].exit_on_failure is True
    assert remote.downloads[0]["flags"].verbose is True


def test_a_pretend_run_changes_nothing_and_cleans_up(tree, remote, temp_dirs):
    make_database(remote.store, [{"file_path": "Other/kept.zip", "hash": "kkkk"}])

    assert upload(tree, flags = runoptions.CallFlags(pretend_run = True)) is True
    assert remote.uploads[0]["flags"].pretend_run is True
    assert list(read_database(remote.store)) == ["Other/kept.zip"]
    assert not os.path.exists(temp_dirs[0])


def test_the_temporary_directory_is_removed_after_success(tree, remote, temp_dirs):
    upload(tree)

    assert not os.path.exists(temp_dirs[0])


def test_the_temporary_directory_is_removed_after_a_failure(tree, remote, temp_dirs):
    make_database(remote.store, [{"file_path": "Other/kept.zip", "hash": "kkkk"}])
    remote.download_result = False
    upload(tree)

    assert not os.path.exists(temp_dirs[0])


def test_the_temporary_directory_is_removed_after_an_error(tree, remote, temp_dirs, monkeypatch):
    def explode(**kwargs):
        raise RuntimeError("disk gone")

    monkeypatch.setattr(synctransfers, "build_hash_sidecar_data", explode)

    with pytest.raises(RuntimeError):
        upload(tree)
    assert not os.path.exists(temp_dirs[0])


def test_no_temporary_directory_is_a_failure(tree, remote, monkeypatch):
    monkeypatch.setattr(fileops, "create_temporary_directory", lambda **kwargs: (False, None))

    assert upload(tree) is False


@pytest.mark.parametrize("name", ["empty", "absent"])
def test_nothing_to_hash_uploads_nothing(tmp_path, remote, temp_dirs, name):
    (tmp_path / "empty").mkdir()

    assert upload(tmp_path / name) is True
    assert remote.uploads == []
    assert not os.path.exists(temp_dirs[0])


def test_a_remote_path_outside_the_root_is_recorded_from_the_top(tree, remote, temp_dirs):
    upload(tree / "top.zip", remote_path = "/Elsewhere")

    assert list(read_database(remote.store)) == ["Elsewhere/top.zip"]


def test_a_failed_database_upload_is_a_failure(tree, remote, temp_dirs):
    remote.upload_result = False

    assert upload(tree) is False


###########################################################
# Files that cannot be hashed
###########################################################

@pytest.fixture
def unreadable(monkeypatch):
    original = hashutil.calculate_file_md5

    def calculate(src, **kwargs):
        if os.path.basename(src) == "game.zip":
            return ""
        return original(src, **kwargs)

    monkeypatch.setattr(hashutil, "calculate_file_md5", calculate)


@pytest.fixture
def all_large(monkeypatch):
    original = synctransfers.build_hash_sidecar_directory_list

    def build(**kwargs):
        small, large = original(**kwargs)
        return [], small + large

    monkeypatch.setattr(synctransfers, "build_hash_sidecar_directory_list", build)


def test_an_unhashable_file_fails_the_update_but_keeps_the_rest(tree, remote, temp_dirs, unreadable):
    assert upload(tree) is False

    assert sorted(read_database(remote.store)) == ["Roms/Games/Extra/dlc.zip", "Roms/top.zip"]


def test_an_unhashable_file_stops_the_update_when_asked(tree, remote, temp_dirs, unreadable):
    assert upload(tree, flags = runoptions.CallFlags(exit_on_failure = True), hashing = synctransfers.SidecarHashing(parallel_dirs = 1)) is False
    assert remote.uploads == []


def test_large_directories_are_recorded_too(tree, remote, temp_dirs, all_large):
    assert upload(tree) is True

    assert len(read_database(remote.store)) == 3


def test_an_unhashable_file_in_a_large_directory_fails_the_update(tree, remote, temp_dirs, all_large, unreadable):
    assert upload(tree) is False

    assert len(read_database(remote.store)) == 2


def test_an_unhashable_file_in_a_large_directory_stops_the_update_when_asked(tree, remote, temp_dirs, all_large, unreadable):
    assert upload(tree, flags = runoptions.CallFlags(exit_on_failure = True)) is False
    assert remote.uploads == []
    assert not os.path.exists(temp_dirs[0])


###########################################################
# Sidecar entry selection
###########################################################

def test_only_hashed_files_the_database_lacks_become_entries():
    hash_data = {"a.zip": {"hash": "aa"}, "b.zip": {"hash": "bb"}}

    entries = synctransfers.get_new_sidecar_entries(hash_data, "Games", {"Games/a.zip"})

    assert entries == [{"hash": "bb", "file_path": "Games/b.zip"}]


@pytest.mark.parametrize("subpath, expected", [("", ["b.zip"]), ("Games", ["a.zip"])])
def test_files_missing_from_the_sidecar_are_matched_under_the_subpath(subpath, expected):
    sidecar_files = {"a.zip": {}, "Games/b.zip": {}}

    assert synctransfers.get_files_missing_from_sidecar(["a.zip", "b.zip"], sidecar_files, subpath) == expected


@pytest.mark.parametrize("subpath, stored, expected", [
    ("", ["a.zip", "Games/b.zip"], ["Games2/c.zip"]),
    ("Games", ["b.zip"], []),
    ("Games/", ["c.zip"], ["Games/b.zip"]),
    ("", [cryption.generate_encrypted_path("Games/b.zip")], ["Games2/c.zip", "a.zip"])])
def test_sidecar_files_not_stored_are_found_under_the_subpath(subpath, stored, expected):
    sidecar_files = {"a.zip": {}, "Games/b.zip": {}, "Games2/c.zip": {}}

    assert synctransfers.get_sidecar_files_not_stored(stored, sidecar_files, subpath) == expected
