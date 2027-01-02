# Imports
import inspect
import os

# Third-party imports
import pytest

# Local imports
from joybox import fileops
from joybox import runoptions
from joybox import sync
from joybox import syncdiff, syncremotes
from joybox import config, cryption, hashutil, locker
from locker_helpers import set_locker


###########################################################
# Locker paths
#
# Decides whether a file is reached on disk or through a remote backend, so a
# misclassified path either silently skips a download or tries to read a
# remote file locally.
###########################################################

LOCAL_ROOT = "/locker"
REMOTE_ROOT = "/remote"
REMOTE = config.LockerType.HETZNER


@pytest.fixture
def lockers(isolated_settings):
    set_locker(isolated_settings, "local", mount = {"local_path": LOCAL_ROOT})
    set_locker(isolated_settings, REMOTE.lower(), mount = {"local_path": REMOTE_ROOT})
    isolated_settings.set_value("UserData.Share", "primary_remote_locker", REMOTE.val())

    # A locker with no remote type reads as local only, which routes around
    # every remote code path including encryption.
    isolated_settings.set_value("UserData.Share", f"locker_{REMOTE.lower()}_type", "sftp")
    isolated_settings.set_value("UserData.Share", f"locker_{REMOTE.lower()}_name", "hetzner")
    set_locker(isolated_settings, REMOTE.lower(), encryption = {"encrypted": False})
    return isolated_settings


@pytest.fixture
def encrypted_locker(lockers):
    set_locker(lockers, REMOTE.lower(), encryption = {"encrypted": True})
    return lockers


###########################################################
# Classification
###########################################################

def test_a_path_under_the_local_root_is_local(lockers):
    assert locker.is_local_path(f"{LOCAL_ROOT}/Gaming/game.z64") is True


def test_a_path_under_a_remote_root_is_not_local(lockers):
    assert locker.is_local_path(f"{REMOTE_ROOT}/Gaming/game.z64") is False


def test_a_path_that_exists_on_disk_is_local(lockers, tmp_path):
    # Anything actually present is reachable without a backend.
    assert locker.is_local_path(str(tmp_path)) is True


@pytest.mark.parametrize("path", [f"{LOCAL_ROOT}/x", f"{REMOTE_ROOT}/x", "/nowhere/x"])
def test_remote_is_the_complement_of_local(lockers, path):
    assert locker.is_remote_path(path) is (not locker.is_local_path(path))


def test_the_local_root_itself_is_not_matched_as_a_prefix(lockers):
    # "/lockerother" must not count as being under "/locker".
    assert locker.is_local_path("/lockerother/game.z64") is False


###########################################################
# Relative paths
###########################################################

def test_the_local_root_is_stripped(lockers):
    assert locker.convert_to_relative_path(f"{LOCAL_ROOT}/Gaming/Roms/game.z64") == \
        os.path.join("Gaming", "Roms", "game.z64")


def test_a_remote_root_is_stripped_for_its_own_locker(lockers):
    assert locker.convert_to_relative_path(f"{REMOTE_ROOT}/Gaming/game.z64", REMOTE) == \
        os.path.join("Gaming", "game.z64")


def test_a_remote_with_no_place_here_has_its_paths_start_at_the_top(lockers):
    set_locker(lockers, REMOTE.lower(), mount = {"remote_path": "/Locker"})

    assert locker.convert_to_relative_path("/Gaming/game.z64", REMOTE) == os.path.join("Gaming", "game.z64")
    assert locker.convert_to_local_path("/Gaming/game.z64", REMOTE) == os.path.normpath(f"{LOCAL_ROOT}/Gaming/game.z64")


def test_a_path_outside_the_root_is_left_alone(lockers):
    assert locker.convert_to_relative_path("/elsewhere/game.z64") == \
        os.path.normpath("/elsewhere/game.z64")


###########################################################
# Localizing
###########################################################

def test_a_remote_path_is_rebased_onto_the_local_root(lockers):
    assert locker.convert_to_local_path(f"{REMOTE_ROOT}/Gaming/game.z64", REMOTE) == \
        os.path.normpath(f"{LOCAL_ROOT}/Gaming/game.z64")


def test_an_already_local_path_is_returned_unchanged(lockers):
    original = f"{LOCAL_ROOT}/Gaming/game.z64"

    assert locker.convert_to_local_path(original) == original


def test_the_default_source_is_the_primary_remote(lockers):
    assert locker.convert_to_local_path(f"{REMOTE_ROOT}/Gaming/game.z64") == \
        os.path.normpath(f"{LOCAL_ROOT}/Gaming/game.z64")


def test_localizing_preserves_the_relative_position(lockers):
    # The path below the root has to survive the move between lockers.
    remote = f"{REMOTE_ROOT}/Gaming/Roms/Nintendo/game.z64"
    localized = locker.convert_to_local_path(remote, REMOTE)

    assert locker.convert_to_relative_path(localized) == \
        locker.convert_to_relative_path(remote, REMOTE)


###########################################################
# Default remote
###########################################################

def test_the_default_remote_follows_the_setting(lockers):
    assert locker.get_default_remote_locker() == REMOTE


def test_the_default_remote_is_never_the_local_locker(lockers):
    assert locker.get_default_remote_locker() != config.LockerType.LOCAL


###########################################################
# Locker backends
#
# Every transfer goes through a backend pair rather than touching the remote
# directly. What matters is which backend is asked, and with which relative
# path - a full path handed to a backend lands outside the locker root.
###########################################################

class FakeBackend:

    def __init__(self, root = "/locker", exists = True, contains_files = True, result = True):
        self.root = root
        self.exists = exists
        self.contains_files = contains_files
        self.result = result
        self.synced = []
        self.copied = []

    def get_root_path(self):
        return self.root

    def get_relative_path(self, full_path):
        if full_path.startswith(self.root + "/"):
            return full_path[len(self.root) + 1:]
        return full_path

    def path_exists(self, rel_path):
        return self.exists

    def path_contains_files(self, rel_path):
        return self.contains_files

    def sync_from(self, src_backend, src_rel_path, dest_rel_path, **kwargs):
        self.synced.append({
            "src_backend": src_backend,
            "src": src_rel_path,
            "dest": dest_rel_path,
            "options": kwargs,
        })
        return self.result

    def copy_from(self, src_abs_path, dest_rel_path, **kwargs):
        self.copied.append({"src": src_abs_path, "dest": dest_rel_path, "options": kwargs})
        return self.result


@pytest.fixture
def backends(lockers, monkeypatch):
    # One backend per locker type, so a test can tell which end was used.
    made = {}

    def get_backend_for_locker(locker_info):
        name = locker_info.get_locker_name()
        if name not in made:
            root = LOCAL_ROOT if name == config.LockerType.LOCAL.val() else REMOTE_ROOT
            made[name] = FakeBackend(root = root)
        return made[name]

    monkeypatch.setattr(locker.lockerbackend, "get_backend_for_locker", get_backend_for_locker)
    return made


def backend_for(backends, locker_type):
    # The backends are made on demand, so a test that asserts on one that was
    # never reached would otherwise fail on a missing key rather than on what
    # it meant to check.
    name = locker_type.val()
    if name not in backends:
        backends[name] = FakeBackend(
            root = LOCAL_ROOT if locker_type == config.LockerType.LOCAL else REMOTE_ROOT)
    return backends[name]


def local_backend(backends):
    return backend_for(backends, config.LockerType.LOCAL)


def remote_backend(backends):
    return backend_for(backends, REMOTE)


###########################################################
# Asking the backend about a path
###########################################################

def test_a_path_is_looked_up_on_the_remote_backend(backends):
    assert locker.does_path_exist("/remote/Games/Game.zip") is True


def test_a_missing_path_is_reported_missing(backends):
    remote_backend(backends).exists = False

    assert locker.does_path_exist("/remote/Games/Game.zip") is False


def test_a_populated_path_is_recognised(backends):
    assert locker.does_path_contain_files("/remote/Games") is True


def test_an_empty_path_is_recognised(backends):
    remote_backend(backends).contains_files = False

    assert locker.does_path_contain_files("/remote/Games") is False


###########################################################
# Syncing between lockers
###########################################################

def test_a_download_pulls_from_the_remote_into_the_local_locker(backends):
    success, path = locker.sync_from_remote("/remote/Games/Game.zip")

    assert success is True
    assert path == os.path.join(LOCAL_ROOT, "Games/Game.zip")


def test_a_download_asks_the_local_backend_to_pull(backends):
    # The destination backend drives the transfer, so a download recorded on
    # the remote backend would be an upload.
    locker.sync_from_remote("/remote/Games/Game.zip")

    assert local_backend(backends).synced[0]["src_backend"] is remote_backend(backends)
    assert remote_backend(backends).synced == []


def test_a_download_keeps_the_relative_path(backends):
    locker.sync_from_remote("/remote/Games/Game.zip")
    transfer = local_backend(backends).synced[0]

    assert transfer["src"] == "Games/Game.zip"
    assert transfer["dest"] == "Games/Game.zip"


def test_a_download_can_be_redirected(backends):
    locker.sync_from_remote("/remote/Games/Game.zip", dest = "/locker/Staging/Game.zip")

    assert local_backend(backends).synced[0]["dest"] == "Staging/Game.zip"


def test_a_failed_download_reports_no_path(backends):
    local_backend(backends).result = False

    assert locker.sync_from_remote("/remote/Games/Game.zip") == (False, "")


def test_an_upload_pushes_from_the_local_locker_to_the_remote(backends, tmp_path):
    source = tmp_path / "Game.zip"
    source.write_text("data")

    assert locker.sync_to_remote(str(source)) is True
    assert remote_backend(backends).synced[0]["src_backend"] is local_backend(backends)


def test_an_upload_of_a_missing_source_is_refused(backends, tmp_path):
    assert locker.sync_to_remote(str(tmp_path / "absent.zip")) is False
    assert remote_backend(backends).synced == []


def test_an_upload_can_be_redirected(backends, tmp_path):
    source = tmp_path / "Game.zip"
    source.write_text("data")

    locker.sync_to_remote(str(source), dest = "/remote/Staging/Game.zip")

    assert remote_backend(backends).synced[0]["dest"] == "Staging/Game.zip"


###########################################################
# Copying into a locker
###########################################################

def test_a_file_is_copied_to_the_locker_it_was_given(backends, tmp_path):
    source = tmp_path / "Game.zip"
    source.write_text("data")

    assert locker.copy_to_locker(str(source), "Games/Game.zip", REMOTE) is True
    assert remote_backend(backends).copied[0]["dest"] == "Games/Game.zip"


def test_copying_a_missing_source_is_refused(backends, tmp_path):
    assert locker.copy_to_locker(str(tmp_path / "absent.zip"), "Games/Game.zip", REMOTE) is False
    assert remote_backend(backends).copied == []


@pytest.mark.parametrize("option", ["skip_existing", "skip_identical", "show_progress"])
def test_every_copy_option_reaches_the_backend(backends, tmp_path, option):
    source = tmp_path / "Game.zip"
    source.write_text("data")

    locker.copy_to_locker(str(source), "Games/Game.zip", REMOTE, transfer_options = fileops.TransferOptions(**{option: True}))

    assert remote_backend(backends).copied[0]["options"]["transfer_options"] == fileops.TransferOptions(**{option: True})


###########################################################
# Encrypted uploads
###########################################################

@pytest.fixture
def encryption(monkeypatch, tmp_path):
    # Records what would have been encrypted, and where the staged file went.
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    state = {"encrypted": [], "passphrase": "secret-phrase", "result": True,
             "scratch": str(scratch), "removed": []}

    monkeypatch.setattr(
        locker.fileops, "create_temporary_directory",
        lambda **kwargs: (True, str(scratch)))
    monkeypatch.setattr(
        locker.fileops, "remove_directory",
        lambda src, **kwargs: state["removed"].append(src))

    def encrypt_file(src, passphrase, output_file, real_name, **kwargs):
        state["encrypted"].append({"src": src, "passphrase": passphrase, "out": output_file, "real_name": real_name})
        if state["result"]:
            with open(output_file, "w", encoding = "utf-8") as handle:
                handle.write("encrypted")
        return state["result"]

    monkeypatch.setattr(locker.cryption, "encrypt_file", encrypt_file)
    monkeypatch.setattr(
        locker.lockerinfo.LockerInfo, "get_passphrase", lambda self: state["passphrase"])
    return state


def test_an_encrypted_upload_encrypts_before_it_copies(backends, encryption, tmp_path):
    # The plaintext must never reach the remote, so the copy takes the staged
    # encrypted file rather than the source.
    source = tmp_path / "Game.zip"
    source.write_text("data")

    assert locker.copy_to_locker_encrypted(str(source), "Games/Game.zip", REMOTE) is True

    assert encryption["encrypted"][0]["src"] == str(source)
    assert remote_backend(backends).copied[0]["src"] == encryption["encrypted"][0]["out"]


def test_an_encrypted_upload_is_named_as_encrypted(backends, encryption, tmp_path):
    # The same name the backends and hash sidecars derive, so the upload can
    # be found, compared and recycled later.
    source = tmp_path / "Game.zip"
    source.write_text("data")

    locker.copy_to_locker_encrypted(str(source), "Games/Renamed.zip", REMOTE)

    expected = "Games/%s.enc" % hashutil.calculate_string_md5("Renamed.zip")
    assert remote_backend(backends).copied[0]["dest"] == expected
    assert remote_backend(backends).copied[0]["dest"] == cryption.generate_encrypted_path("Games/Renamed.zip")


def test_an_encrypted_upload_keeps_the_name_it_is_stored_for(backends, encryption, tmp_path):
    source = tmp_path / "tmp_download.mp4"
    source.write_text("data")

    locker.copy_to_locker_encrypted(str(source), "Videos/Game (USA).mp4", REMOTE)

    assert encryption["encrypted"][0]["real_name"] == "Game (USA).mp4"


def test_the_staged_encrypted_file_is_cleaned_up(backends, encryption, tmp_path):
    source = tmp_path / "Game.zip"
    source.write_text("data")

    locker.copy_to_locker_encrypted(str(source), "Games/Game.zip", REMOTE)

    assert encryption["removed"] == [encryption["scratch"]]


def test_a_failed_encryption_uploads_nothing(backends, encryption, tmp_path):
    source = tmp_path / "Game.zip"
    source.write_text("data")
    encryption["result"] = False

    assert locker.copy_to_locker_encrypted(str(source), "Games/Game.zip", REMOTE) is False
    assert remote_backend(backends).copied == []


def test_a_locker_without_a_passphrase_uploads_unencrypted(backends, encryption, tmp_path):
    # On a locker not marked encrypted, the warning and a plain upload is the
    # documented fallback.
    source = tmp_path / "Game.zip"
    source.write_text("data")
    encryption["passphrase"] = None

    assert locker.copy_to_locker_encrypted(str(source), "Games/Game.zip", REMOTE) is True
    assert remote_backend(backends).copied[0]["dest"] == "Games/Game.zip"


def test_an_encrypted_locker_without_a_passphrase_is_sent_nothing(backends, encryption, encrypted_locker, tmp_path):
    source = tmp_path / "Game.zip"
    source.write_text("data")
    encryption["passphrase"] = None

    assert locker.copy_to_locker_encrypted(str(source), "Games/Game.zip", REMOTE) is False
    assert REMOTE.val() not in backends


def test_a_backup_to_an_encrypted_locker_is_encrypted_unasked(backends, encryption, encrypted_locker, tmp_path):
    source = tmp_path / "Game.zip"
    source.write_text("data")

    assert locker.backup(str(source), "Games/Game.zip", locker_type = REMOTE) is True
    assert remote_backend(backends).copied[0]["dest"] == cryption.generate_encrypted_path("Games/Game.zip")


def test_a_file_already_encrypted_is_not_encrypted_again(backends, encryption, encrypted_locker, tmp_path):
    source = tmp_path / "abc.enc"
    source.write_text("data")

    assert locker.backup(str(source), "Games/abc.enc", locker_type = REMOTE) is True
    assert encryption["encrypted"] == []
    assert remote_backend(backends).copied[0]["dest"] == "Games/abc.enc"


def test_an_unusable_scratch_directory_uploads_nothing(backends, encryption, monkeypatch, tmp_path):
    source = tmp_path / "Game.zip"
    source.write_text("data")
    monkeypatch.setattr(
        locker.fileops, "create_temporary_directory", lambda **kwargs: (False, ""))

    assert locker.copy_to_locker_encrypted(str(source), "Games/Game.zip", REMOTE) is False
    assert remote_backend(backends).copied == []


class FakePassphraseLocker:

    def __init__(self, local_only, passphrase):
        self.local_only = local_only
        self.passphrase = passphrase

    def is_local_only(self):
        return self.local_only

    def is_encrypted(self):
        return False

    def get_passphrase(self):
        return self.passphrase


@pytest.mark.parametrize("local_only, passphrase, expected", [
    (False, "secret", "secret"),
    (True, "secret", None),
    (False, None, None)])
def test_an_upload_passphrase_needs_a_remote_locker_with_one(quiet, local_only, passphrase, expected):
    assert locker.get_upload_passphrase(FakePassphraseLocker(local_only, passphrase), REMOTE) == expected


###########################################################
# Backing up
###########################################################

def test_a_backup_copies_to_the_locker_it_was_given(backends, tmp_path):
    source = tmp_path / "Game.zip"
    source.write_text("data")

    assert locker.backup(str(source), "Games/Game.zip", locker_type = REMOTE) is True
    assert remote_backend(backends).copied[0]["dest"] == "Games/Game.zip"


def test_a_backup_of_a_missing_source_is_refused(backends, tmp_path):
    assert locker.backup(str(tmp_path / "absent.zip"), "Games/Game.zip", locker_type = REMOTE) is False


def test_a_pretend_backup_of_an_unwritten_source_succeeds(backends, tmp_path):
    # A pretend run never writes the archive it would back up.
    assert locker.backup(str(tmp_path / "absent.zip"), "Games/Game.zip", locker_type = REMOTE, flags = runoptions.CallFlags(pretend_run = True)) is True
    assert remote_backend(backends).copied == []


def test_no_locker_means_no_backup(backends, tmp_path):
    # Most callers pass the locker through from a setting that may be unset,
    # and that is not an error.
    source = tmp_path / "Game.zip"
    source.write_text("data")

    assert locker.backup(str(source), "Games/Game.zip") is True
    assert remote_backend(backends).copied == []


def test_a_backup_to_every_locker_uses_each_configured_one(backends, monkeypatch, tmp_path):
    source = tmp_path / "Game.zip"
    source.write_text("data")
    monkeypatch.setattr(
        locker, "get_configured_lockers", lambda: [config.LockerType.LOCAL, REMOTE])

    assert locker.backup(str(source), "Games/Game.zip", locker_type = config.LockerType.ALL) is True
    assert len(local_backend(backends).copied) == 1
    assert len(remote_backend(backends).copied) == 1


def test_a_backup_to_every_locker_with_none_configured_is_not_a_failure(backends, monkeypatch, tmp_path):
    source = tmp_path / "Game.zip"
    source.write_text("data")
    monkeypatch.setattr(locker, "get_configured_lockers", lambda: [])

    assert locker.backup(str(source), "Games/Game.zip", locker_type = config.LockerType.ALL) is True


def test_one_failed_locker_does_not_stop_the_others(backends, monkeypatch, tmp_path):
    # A remote that is down should not cost the backup to the local disk.
    source = tmp_path / "Game.zip"
    source.write_text("data")
    monkeypatch.setattr(
        locker, "get_configured_lockers", lambda: [config.LockerType.LOCAL, REMOTE])
    remote_backend(backends).result = False

    assert locker.backup(str(source), "Games/Game.zip", locker_type = config.LockerType.ALL) is False
    assert len(local_backend(backends).copied) == 1


@pytest.mark.parametrize("result", [True, False])
def test_a_backup_keeps_the_source(backends, monkeypatch, tmp_path, result):
    source = tmp_path / "Game.zip"
    source.write_text("data")

    def fail(*args, **kwargs):
        raise AssertionError("the source must survive a backup")

    monkeypatch.setattr(locker.fileops, "remove_file_or_directory", fail)
    remote_backend(backends).result = result

    assert locker.backup(str(source), "Games/Game.zip", locker_type = REMOTE) is result


def test_a_backup_can_be_encrypted(backends, encryption, tmp_path):
    source = tmp_path / "Game.zip"
    source.write_text("data")

    locker.backup(
        str(source), "Games/Game.zip", locker_type = REMOTE, upload_encrypted = True)

    assert remote_backend(backends).copied[0]["dest"] == cryption.generate_encrypted_path("Games/Game.zip")


def test_a_failed_backup_stops_early_when_asked(backends, monkeypatch, tmp_path):
    source = tmp_path / "Game.zip"
    source.write_text("data")
    monkeypatch.setattr(
        locker, "get_configured_lockers", lambda: [REMOTE, config.LockerType.LOCAL])
    remote_backend(backends).result = False

    assert locker.backup(
        str(source), "Games/Game.zip", locker_type = config.LockerType.ALL,
        flags = runoptions.CallFlags(exit_on_failure = True)) is False
    assert local_backend(backends).copied == []


def test_a_backup_if_absent_skips_copies_already_there(backends, tmp_path):
    source = tmp_path / "Game.zip"
    source.write_text("data")

    assert locker.backup_if_absent(str(source), "Games/Game.zip", REMOTE) is True
    assert remote_backend(backends).copied[0]["dest"] == "Games/Game.zip"
    assert remote_backend(backends).copied[0]["options"]["transfer_options"] == fileops.TransferOptions(
        show_progress = True, skip_existing = True, skip_identical = True)


###########################################################
# Naming the locker explicitly
###########################################################

OTHER = config.LockerType.EXTERNAL


def test_a_lookup_can_name_its_locker(backends):
    backend_for(backends, OTHER).exists = False

    assert locker.does_path_exist("/remote/Games/Game.zip", OTHER) is False
    assert locker.does_path_contain_files("/remote/Games", OTHER) is True


def test_a_download_can_name_its_source_locker(backends):
    locker.sync_from_remote("/remote/Games/Game.zip", locker_type = OTHER)

    assert local_backend(backends).synced[0]["src_backend"] is backend_for(backends, OTHER)


def test_an_upload_can_name_its_destination_locker(backends, tmp_path):
    source = tmp_path / "Game.zip"
    source.write_text("data")

    locker.sync_to_remote(str(source), locker_type = OTHER)

    assert len(backend_for(backends, OTHER).synced) == 1
    assert remote_backend(backends).synced == []


###########################################################
# Encrypted syncing
###########################################################

SYNC_PHRASE = "sync-phrase"


@pytest.fixture
def sync_phrase(monkeypatch):
    monkeypatch.setattr(
        locker.lockerinfo.LockerInfo, "get_passphrase", lambda self: SYNC_PHRASE)


@pytest.fixture
def decrypting(backends, sync_phrase, monkeypatch, tmp_path):
    # A downloaded game folder, and what decrypting it is asked for
    dest = tmp_path / "download"
    dest.mkdir()
    (dest / "stored.enc").write_text("data")
    state = {"dest": dest, "asked": [], "works": True}

    def decrypt_files(src, passphrase, delete_original = False, **kwargs):
        state["asked"].append((src, passphrase, delete_original))
        if state["works"]:
            (dest / "stored.enc").rename(dest / "Game.chd")

    monkeypatch.setattr(locker.cryption, "decrypt_files", decrypt_files)
    monkeypatch.setattr(locker.lockerinfo.LockerInfo, "is_encrypted", lambda self: self.locker_type == REMOTE)
    return state


def test_an_encrypted_lockers_folder_is_downloaded_then_decrypted(backends, decrypting):
    dest = str(decrypting["dest"])

    assert locker.download_folder_decrypted("/remote/Games/Game", dest) is True
    transfer = local_backend(backends).synced[0]
    assert transfer["src_backend"] is remote_backend(backends)
    assert transfer["dest"] == dest
    assert decrypting["asked"] == [(dest, SYNC_PHRASE, True)]


def test_a_folder_left_partly_encrypted_is_a_failed_download(backends, decrypting):
    decrypting["works"] = False

    assert locker.download_folder_decrypted("/remote/Games/Game", str(decrypting["dest"])) is False


def test_a_folder_that_did_not_download_is_not_decrypted(backends, decrypting):
    local_backend(backends).result = False

    assert locker.download_folder_decrypted("/remote/Games/Game", str(decrypting["dest"])) is False
    assert decrypting["asked"] == []


def test_an_unencrypted_lockers_folder_is_left_as_it_is(backends, decrypting):
    assert locker.download_folder_decrypted("/remote/Games/Game", str(decrypting["dest"]), OTHER) is True
    assert decrypting["asked"] == []


def test_an_encrypted_upload_asks_for_encryption(backends, sync_phrase, tmp_path):
    source = tmp_path / "Game.zip"
    source.write_text("data")

    assert locker.sync_to_remote_encrypted(str(source)) is True
    transfer = remote_backend(backends).synced[0]
    assert transfer["src_backend"] is local_backend(backends)
    assert transfer["options"]["conversion"].type == config.CryptionType.ENCRYPT
    assert transfer["options"]["conversion"].passphrase == SYNC_PHRASE


def test_an_encrypted_upload_can_be_redirected(backends, sync_phrase, tmp_path):
    source = tmp_path / "Game.zip"
    source.write_text("data")

    locker.sync_to_remote_encrypted(
        str(source), dest = "/remote/Staging/Game.zip", locker_type = REMOTE)

    assert remote_backend(backends).synced[0]["dest"] == "Staging/Game.zip"


def test_an_encrypted_upload_of_a_missing_source_is_refused(backends, sync_phrase, tmp_path):
    assert locker.sync_to_remote_encrypted(str(tmp_path / "absent.zip")) is False
    assert remote_backend(backends).synced == []


def test_an_encrypted_copy_of_a_missing_source_is_refused(backends, encryption, tmp_path):
    assert locker.copy_to_locker_encrypted(str(tmp_path / "absent.zip"), "Games/Game.zip", REMOTE) is False
    assert encryption["encrypted"] == []


def test_an_encrypted_copy_to_a_local_locker_is_plain(backends, encryption, tmp_path):
    # A disk the user owns gains nothing from encryption, and loses readability.
    source = tmp_path / "Game.zip"
    source.write_text("data")

    assert locker.copy_to_locker_encrypted(
        str(source), "Games/Game.zip", config.LockerType.LOCAL) is True
    assert encryption["encrypted"] == []
    assert local_backend(backends).copied[0]["dest"] == "Games/Game.zip"


###########################################################
# Configured lockers
###########################################################

@pytest.fixture
def configured(lockers, monkeypatch, tmp_path):
    # LOCAL and EXTERNAL count when mounted; remotes count when the sync tool
    # is installed, they have credentials, and the sync tool knows them.
    state = {"remotes": set(), "rclone": True}
    monkeypatch.setattr(locker.sync, "is_tool_installed", lambda: state["rclone"])
    monkeypatch.setattr(
        syncremotes, "is_remote_configured",
        lambda remote_name, remote_type: remote_name in state["remotes"])
    lockers.set_value("UserData.Share", f"locker_{REMOTE.lower()}_auth_config", '{"host": "example.com", "pass": "x"}')
    set_locker(lockers, "local", mount = {"local_path": str(tmp_path)})
    set_locker(lockers, "external", mount = {"local_path": str(tmp_path / "absent")})
    return state


def test_a_mounted_local_locker_is_configured(configured):
    assert locker.get_configured_lockers() == [config.LockerType.LOCAL]


@pytest.mark.parametrize("locker_type, expected", [
    (config.LockerType.LOCAL, True),
    (config.LockerType.EXTERNAL, False),
    (REMOTE, False),
])
def test_one_locker_can_be_asked_about(configured, locker_type, expected):
    assert locker.is_locker_configured(locker_type) is expected


def test_a_mounted_external_locker_is_configured(configured, tmp_path):
    (tmp_path / "absent").mkdir()

    assert config.LockerType.EXTERNAL in locker.get_configured_lockers()


def test_a_known_remote_is_configured(configured):
    configured["remotes"].add("hetzner")

    assert locker.get_configured_lockers() == [config.LockerType.LOCAL, REMOTE]


def test_a_remote_is_skipped_until_rclone_is_installed(configured):
    # setup_tools backs up each release as it goes, before it reaches RClone.
    configured["remotes"].add("hetzner")
    configured["rclone"] = False

    assert locker.get_configured_lockers() == [config.LockerType.LOCAL]


def test_a_remote_without_credentials_is_not_configured(configured, lockers):
    # rclone lists a remote defined from its name and type alone, but
    # nothing could sign in to it.
    configured["remotes"].add("hetzner")
    lockers.set_value("UserData.Share", f"locker_{REMOTE.lower()}_auth_config", "")

    assert locker.get_configured_lockers() == [config.LockerType.LOCAL]


def test_a_remote_missing_part_of_its_sign_in_is_not_configured(configured, lockers):
    # An SFTP host with no password or key is as unusable as no host at all
    configured["remotes"].add("hetzner")
    lockers.set_value("UserData.Share", f"locker_{REMOTE.lower()}_auth_config", '{"host": "example.com"}')

    assert locker.get_configured_lockers() == [config.LockerType.LOCAL]


def test_a_remote_without_a_name_is_not_configured(configured, lockers):
    configured["remotes"].add("")
    lockers.set_value("UserData.Share", f"locker_{REMOTE.lower()}_name", "")

    assert locker.get_configured_lockers() == [config.LockerType.LOCAL]


def test_the_all_locker_is_never_configured(configured):
    assert config.LockerType.ALL not in locker.get_configured_lockers()


def test_an_unset_mount_leaves_a_disk_locker_unconfigured(configured, lockers):
    set_locker(lockers, "local", mount = {"local_path": ""})

    assert locker.get_configured_lockers() == []


###########################################################
# Remote actions
###########################################################

@pytest.mark.parametrize("action,name", [
    (config.RemoteActionType.DIFF, "diff_files"),
    (config.RemoteActionType.DIFFSYNC, "diff_sync_files"),
])
def test_a_diff_action_calls_its_handler_with_arguments_it_takes(monkeypatch, action, name):
    real = getattr(syncdiff, name)
    seen = []
    monkeypatch.setattr(syncdiff, name, lambda **kwargs: seen.append(kwargs) or True)
    target = {
        "remote": sync.Remote("hetzner", "sftp", "/Locker"),
        "local_path": "/locker", "excludes": []}
    diff_paths = syncdiff.DiffPaths("combined", "intersected", "missing_src", "missing_dest", "error")

    assert locker.run_remote_action(action, target, diff_paths) is True
    inspect.signature(real).bind(**seen[0])
    used = seen[0]["options"].diff_file_names if "options" in seen[0] else seen[0]["diff_paths"]
    assert used.combined == "combined"


@pytest.mark.parametrize("action", locker.UNENCRYPTED_ACTIONS)
def test_an_action_that_does_not_encrypt_is_refused_on_an_encrypted_locker(encrypted_locker, tmp_path, action):
    set_locker(encrypted_locker, "local", mount = {"local_path": str(tmp_path)})

    with pytest.raises(SystemExit):
        locker.get_remote_action_target(action, REMOTE)


@pytest.mark.parametrize("action", locker.UNENCRYPTED_ACTIONS)
def test_those_actions_still_run_on_a_plain_locker(lockers, tmp_path, action):
    set_locker(lockers, "local", mount = {"local_path": str(tmp_path)})

    assert locker.get_remote_action_target(action, REMOTE)["local_path"] == str(tmp_path)


@pytest.mark.parametrize("excludes, expected", [("", []), ("Testing/**, *.tmp", ["Testing/**", "*.tmp"])])
def test_protected_folders_are_excluded_whatever_is_asked(encrypted_locker, excludes, expected):
    target = locker.get_remote_action_target(config.RemoteActionType.LIST, REMOTE, excludes)

    assert target["excludes"] == expected + ["/Backups/**", "/.zfs/**", "/.ssh/**"]
