# Imports
import os

# Third-party imports
import pytest

# Local imports
from joybox import config
from joybox import cryption
from joybox import lockerfiles
from joybox import syncremotes
from locker_helpers import EXTERNAL, HETZNER, FakeBox, configure_lockers, set_locker, write

KEYS = "Docs/keys.txt"
KEYS_ENC = cryption.generate_encrypted_path(KEYS)
NOTES = "Docs/sub/notes.txt"


@pytest.fixture
def lockers(isolated_settings, tmp_path):
    configure_lockers(isolated_settings, tmp_path)
    return tmp_path


@pytest.fixture
def box(lockers, monkeypatch):
    box = FakeBox(monkeypatch, lockers / "box")
    for rel_path in (KEYS_ENC, NOTES):
        write(box.root / rel_path)
    return box


@pytest.fixture
def external(lockers):
    root = lockers / "external"
    for rel_path in (KEYS_ENC, NOTES, ".recycle_bin/old.txt", ".locker_hashes.db"):
        write(root / rel_path)
    return root


def list_paths(backend, rel_path = ""):
    return sorted(file.rel_path for file in lockerfiles.find_locker_files(backend, rel_path)[0])


###########################################################
# Lockers and paths
###########################################################

def test_all_lockers_at_once_are_refused(lockers, caplog):
    assert lockerfiles.open_locker(config.LockerType.ALL) is None
    assert "Choose one locker" in caplog.text


def test_a_remote_that_is_not_set_up_is_not_read_from_its_mount_folder(lockers, monkeypatch, caplog):
    monkeypatch.setattr(syncremotes, "is_remote_configured", lambda remote_name, remote_type: False)

    assert lockerfiles.open_locker(HETZNER) is None
    assert "is not configured" in caplog.text


@pytest.mark.parametrize("given, path", [("", ""), (None, ""), ("/", ""), ("/Docs//a/", "Docs/a"), ("../x", None), ("..", None)])
def test_a_path_is_taken_relative_to_the_locker_root(given, path):
    assert lockerfiles.get_locker_path(given) == path


def test_only_a_remote_locker_reserves_its_protected_folders(lockers, box):
    encrypted = lockerfiles.get_reserved_names(lockerfiles.open_locker(HETZNER).locker_info)
    plain = lockerfiles.get_reserved_names(lockerfiles.open_locker(EXTERNAL).locker_info)

    assert encrypted - plain == {"Backups"}
    assert {".recycle_bin", ".zfs", ".ssh", ".hsh_history", ".locker_hashes.db", ".locker_hashes.db.enc"} <= plain


###########################################################
# Finding files
###########################################################

def test_a_whole_remote_is_listed_without_what_is_not_locker_files(box):
    assert list_paths(lockerfiles.open_locker(HETZNER)) == sorted([KEYS_ENC, NOTES])
    assert {"/.zfs/**", "/Backups/**", "/.locker_hashes.db"} <= set(box.excludes)


def test_a_whole_local_locker_is_listed_without_its_bin_and_sidecar(external):
    assert list_paths(lockerfiles.open_locker(EXTERNAL)) == sorted([KEYS_ENC, NOTES])


@pytest.mark.parametrize("locker_type", [HETZNER, EXTERNAL])
def test_a_file_is_found_by_its_real_or_stored_name_and_a_folder_by_its_path(box, external, locker_type):
    backend = lockerfiles.open_locker(locker_type)

    assert list_paths(backend, KEYS) == [KEYS_ENC]
    assert list_paths(backend, KEYS_ENC) == [KEYS_ENC]
    assert list_paths(backend, "Docs") == sorted([KEYS_ENC, NOTES])
    assert list_paths(backend, "Docs/sub") == [NOTES]


@pytest.mark.parametrize("rel_path", ["Docs/nothing", "Nowhere/file.txt"])
def test_a_path_a_local_locker_lacks_is_reported(external, caplog, rel_path):
    assert lockerfiles.find_locker_files(lockerfiles.open_locker(EXTERNAL), rel_path) is None
    assert "does not exist" in caplog.text


@pytest.mark.parametrize("step", ["query", "list"])
def test_a_remote_that_cannot_be_listed_gives_nothing(box, step):
    box.failing.add(step)

    assert lockerfiles.find_locker_files(lockerfiles.open_locker(HETZNER), "Docs") is None


###########################################################
# Reporting
###########################################################

def test_the_report_tells_how_each_file_is_stored_and_its_real_name(box, lockers, caplog):
    write(lockers / "local" / KEYS)
    write(box.root / "Docs/unknown.enc")
    report = lockers / "report.txt"

    assert lockerfiles.report_locker_files(HETZNER, report_file = str(report)) is True
    lines = report.read_text().splitlines()
    assert "encrypted        4 B  %s  (keys.txt)" % KEYS_ENC in lines
    assert "plain            4 B  %s" % NOTES in lines
    assert "Docs: 2 encrypted (8 B), 1 plain (4 B)" in caplog.text


@pytest.mark.parametrize("options, listed", [
    ({"only_plain": True}, [NOTES]),
    ({"only_encrypted": True}, [KEYS_ENC]),
    ({"only_plain": True, "only_encrypted": True}, sorted([KEYS_ENC, NOTES])),
])
def test_the_report_can_be_limited_to_one_kind(box, lockers, options, listed):
    report = lockers / "report.txt"

    assert lockerfiles.report_locker_files(HETZNER, report_file = str(report), **options) is True
    assert sorted(line.split()[3] for line in report.read_text().splitlines()) == listed


def test_files_directly_in_the_listed_folder_are_totalled_together(box, caplog):
    assert lockerfiles.report_locker_files(HETZNER, "Docs") is True
    assert "(files here): 1 encrypted" in caplog.text
    assert "sub: 0 encrypted (0 B), 1 plain" in caplog.text


def test_what_cannot_be_listed_or_written_fails(box, lockers):
    assert lockerfiles.report_locker_files(HETZNER, "../outside") is False
    assert lockerfiles.report_locker_files(HETZNER, report_file = str(lockers)) is False
    assert lockerfiles.report_locker_files(config.LockerType.ALL) is False
    box.failing.add("list")
    assert lockerfiles.report_locker_files(HETZNER) is False


def test_without_a_local_locker_no_real_names_are_known(lockers, isolated_settings):
    set_locker(isolated_settings, "local", mount = {"local_path": ""})

    assert lockerfiles.LocalNames().get_real_path(KEYS_ENC) is None


###########################################################
# Checking how files are stored
###########################################################

def test_unencrypted_files_are_warned_about_every_time(box, caplog):
    assert lockerfiles.check_locker_encryption(HETZNER) is False
    assert lockerfiles.check_locker_encryption(HETZNER) is False

    assert "1 files in locker Hetzner are stored unencrypted" in caplog.text
    assert "Docs: 0 encrypted (0 B), 1 plain (4 B)" in caplog.text
    assert "locker_crypt_tool -l Hetzner --path <folder> -e" in caplog.text
    assert box.steps == ["list", "list"]


def test_a_locker_stored_right_is_listed_again_only_after_a_while(box):
    (box.root / NOTES).unlink()

    assert lockerfiles.check_locker_encryption(HETZNER) is True
    assert lockerfiles.check_locker_encryption(HETZNER) is True
    assert box.steps == ["list"]

    os.utime(lockerfiles.get_encryption_check_file(HETZNER), (0, 0))
    assert lockerfiles.check_locker_encryption(HETZNER) is True
    assert box.steps == ["list", "list"]


def test_files_are_judged_by_the_folder_they_are_in(box, isolated_settings, caplog):
    set_locker(isolated_settings, "hetzner", encryption = {"encrypted": True, "unencrypted_dirs": ["Docs"]})

    assert lockerfiles.check_locker_encryption(HETZNER) is False
    assert "1 files in locker Hetzner are stored encrypted, but its settings say otherwise" in caplog.text
    assert "Decrypt a folder with: locker_crypt_tool -l Hetzner --path <folder> -d" in caplog.text
    assert "stored unencrypted" not in caplog.text


def test_changed_rules_are_checked_right_away(box, isolated_settings):
    (box.root / NOTES).unlink()
    assert lockerfiles.check_locker_encryption(HETZNER) is True

    set_locker(isolated_settings, "hetzner", encryption = {"encrypted": True, "unencrypted_dirs": ["Docs"]})
    assert lockerfiles.check_locker_encryption(HETZNER) is False


def test_a_check_that_cannot_list_the_locker_is_not_taken_for_a_clean_one(box, caplog):
    box.failing.add("list")

    assert lockerfiles.check_locker_encryption(HETZNER) is False
    assert "Unable to check how files" in caplog.text
    assert not os.path.exists(lockerfiles.get_encryption_check_file(HETZNER))


def test_backed_up_files_that_are_gone_are_warned_about(box, caplog):
    box.known = {NOTES: {}, "Docs/gone.txt": {}}

    lockerfiles.check_locker_encryption(HETZNER)

    assert "1 files backed up to locker Hetzner are no longer stored there, such as 'Docs/gone.txt'" in caplog.text
    assert "find_missing_hash_sidecars -l Hetzner --remove_stale" in caplog.text


def test_lockers_that_are_not_encrypted_remotes_are_not_checked(box, external, isolated_settings):
    assert lockerfiles.check_locker_encryption(EXTERNAL) is True
    set_locker(isolated_settings, "hetzner", encryption = {"encrypted": False})
    assert lockerfiles.check_locker_encryption(HETZNER) is True
    assert box.steps == []
