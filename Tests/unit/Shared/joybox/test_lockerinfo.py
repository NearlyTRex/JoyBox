# Imports
import pytest

# Local imports
from joybox import config, lockerinfo
from locker_helpers import set_locker


###########################################################
# Locker info
#
# Every collection path is rooted at the locker mount, and the encryption rules
# decide whether files are encrypted before they leave the machine.
###########################################################

LOCAL = config.LockerType.LOCAL
HETZNER = config.LockerType.HETZNER


@pytest.fixture
def local_locker(isolated_settings):
    set_locker(isolated_settings, "local", mount = {"local_path": "/locker"})
    return isolated_settings


def build(locker_type = LOCAL):
    return lockerinfo.LockerInfo(locker_type)


@pytest.fixture
def remote_locker(isolated_settings):
    set_locker(isolated_settings, "hetzner", type = "s3", name = "hetzner", mount = {"remote_path": "bucket/locker", "flags": ["--ro", "--fast"]})
    return lockerinfo.LockerInfo(HETZNER)


###########################################################
# Local lockers
###########################################################

def test_the_local_locker_is_the_default(local_locker):
    assert build(None).get_mount_path() == build(LOCAL).get_mount_path()


def test_a_local_locker_has_no_remote_details(local_locker):
    info = build(LOCAL)

    assert info.get_type() is None
    assert info.get_name() is None
    assert info.get_remote_path() is None


def test_a_local_locker_is_local_only(local_locker):
    assert build(LOCAL).is_local_only() is True


def test_a_local_locker_uses_the_local_backend(local_locker):
    assert build(LOCAL).get_backend_type() == config.BackendType.LOCAL


def test_an_external_locker_uses_the_external_backend(isolated_settings):
    assert build(config.LockerType.EXTERNAL).get_backend_type() == \
        config.BackendType.EXTERNAL


def test_the_mount_path_comes_from_settings(local_locker):
    assert build(LOCAL).get_mount_path() == "/locker"


def test_the_root_path_prefers_the_mount_path(local_locker):
    assert build(LOCAL).get_locker_root_path() == "/locker"


def test_a_remote_locker_reads_its_details_from_settings(remote_locker):
    assert remote_locker.get_type() == "s3"
    assert remote_locker.get_mount_flags() == ["--ro", "--fast"]
    assert remote_locker.is_local_only() is False


@pytest.mark.parametrize("value", ["", "{}"])
def test_a_locker_described_as_nothing_has_no_place(isolated_settings, value):
    isolated_settings.set_value("UserData.Share", "locker_hetzner", value)
    info = lockerinfo.LockerInfo(HETZNER)

    assert info.get_mount_path() is None
    assert info.get_mount_flags() == []


def test_the_mount_path_has_its_variables_expanded(isolated_settings, monkeypatch):
    monkeypatch.setenv("JOYBOX_TEST_DRIVE", "/media/drive")
    set_locker(isolated_settings, "external", mount = {"local_path": "$JOYBOX_TEST_DRIVE/Locker"})

    assert build(config.LockerType.EXTERNAL).get_mount_path() == "/media/drive/Locker"


def test_a_remote_locker_uses_the_remote_backend(remote_locker):
    assert remote_locker.get_backend_type() == config.BackendType.REMOTE


def test_an_unmounted_remote_locker_is_rooted_at_its_remote_path(remote_locker):
    remote_locker.mount_path = None

    assert remote_locker.get_locker_root_path() == "bucket/locker"


def test_the_locker_name_is_the_type(local_locker):
    assert build(LOCAL).get_locker_name() == LOCAL.val()


###########################################################
# Encryption
###########################################################

def rules(**values):
    return lockerinfo.EncryptionRules("encryption", values)


@pytest.mark.parametrize("path, encrypted", [
    ("Photos/a.jpg", True), ("Music/song.mp3", False), ("Music", False), ("/Music/", False),
    ("Music/Private/song.mp3", True), ("Musical/song.mp3", True), ("Photos/Music/a.jpg", True),
    ("Music/../Photos/a.jpg", True), ("Music\\song.mp3", False), ("", True)])
def test_the_deepest_folder_named_decides(path, encrypted):
    chosen = rules(encrypted = True, encrypted_dirs = ["Music/Private"], unencrypted_dirs = ["/Music/"])

    assert chosen.is_path_encrypted(path) is encrypted


@pytest.mark.parametrize("values, expected", [
    ({}, False), ({"encrypted": True}, True), ({"encrypted_dirs": ["Tax"]}, True),
    ({"unencrypted_dirs": ["Music"]}, False)])
def test_a_locker_is_encrypted_when_any_of_it_is(local_locker, values, expected):
    set_locker(local_locker, "local", encryption = values)

    assert build().is_encrypted() is expected


def test_the_locker_answers_for_a_path(local_locker):
    set_locker(local_locker, "local", encryption = {"encrypted_dirs": ["Tax"]})

    assert build().is_path_encrypted("Tax/2026.pdf") is True
    assert build().is_path_encrypted("Music/a.mp3") is False


def test_the_shipped_defaults_encrypt_all_of_hetzner_but_the_music_it_plays(isolated_settings):
    info = build(HETZNER)

    assert info.is_path_encrypted("Documents/tax.pdf") is True
    assert info.is_path_encrypted("Music/song.mp3") is False
    assert build(LOCAL).is_encrypted() is build(config.LockerType.EXTERNAL).is_encrypted() is False


@pytest.mark.parametrize("src, dest, same", [
    ("Photos", "Pictures", True), ("Photos/a.jpg", "Music/a.jpg", False), ("Music", "Songs", False),
    ("Songs", "Archive", False), ("Songs/Live", "Archive/Live", True), ("Music/a", "Music/b", True)])
def test_a_move_keeps_files_stored_right_only_between_like_folders(src, dest, same):
    chosen = rules(encrypted = True, unencrypted_dirs = ["Music", "Songs/Demos"])

    assert chosen.is_same_after_move(src, dest) is same


@pytest.mark.parametrize("config_name, values, message", [
    ("encryption", {"encryted": True}, "unknown key 'encryted'"),
    ("encryption", {"encrypted": "yes"}, "'encrypted' that is not true or false"),
    ("encryption", {"unencrypted_dirs": "Music"}, "not a list of text"),
    ("encryption", {"unencrypted_dirs": [1]}, "not a list of text"),
    ("encryption", ["Music"], "must be a JSON object"),
    ("encryption", {"unencrypted_dirs": [""]}, "not a folder in the locker"),
    ("encryption", {"unencrypted_dirs": ["../Music"]}, "not a folder in the locker"),
    ("encryption", {"encrypted_dirs": ["Music"], "unencrypted_dirs": ["Music/"]}, "both encrypted and unencrypted"),
    ("mount", {"path": "/locker"}, "locker_local 'mount' has an unknown key 'path'"),
    ("mounts", {}, "locker_local has an unknown key 'mounts'"),
    ("name", 5, "'name' that is not text"),
    ("auth", ["host"], "not a JSON object or a reference to one"),
])
def test_settings_that_cannot_be_used_are_refused(local_locker, config_name, values, message):
    # Read as unset, they could store files unencrypted
    set_locker(local_locker, "local", **{config_name: values})

    with pytest.raises(RuntimeError, match = message):
        build()


@pytest.mark.parametrize("encryption", [{}, {"unencrypted_dirs": ["Music"]}])
def test_a_remote_locker_has_to_say_whether_it_is_encrypted(isolated_settings, encryption):
    set_locker(isolated_settings, "hetzner", encryption = encryption)

    with pytest.raises(RuntimeError, match = "locker_hetzner needs .*encrypted"):
        build(HETZNER)


def test_settings_that_are_not_json_are_refused(local_locker):
    local_locker.set_value("UserData.Share", "locker_local", '{"encryption": {"encrypted": tru}}')

    with pytest.raises(RuntimeError, match = "not JSON"):
        build()


###########################################################
# Excluded directories
###########################################################

def test_excluded_folders_become_patterns_and_patterns_stay(local_locker):
    set_locker(local_locker, "local", sync = {"excluded_dirs": [" Gaming/ROMs/ ", "*.tmp", " "]})

    assert build(LOCAL).get_excluded_dirs() == ["/Gaming/ROMs/**", "*.tmp"]


def test_a_remote_locker_always_protects_what_is_not_locker_files(remote_locker, isolated_settings):
    set_locker(isolated_settings, "hetzner", sync = {"excluded_dirs": ["one"]})

    assert build(HETZNER).get_excluded_dirs() == ["/one/**", "/Backups/**", "/.zfs/**", "/.ssh/**"]


def test_a_local_locker_has_nothing_protected(local_locker):
    assert build(LOCAL).get_protected_dirs() == []


###########################################################
# Passphrase
###########################################################

def test_the_locker_passphrase_is_used_unless_another_is_named(local_locker):
    local_locker.set_value("UserData.Protection", "locker_passphrase", "shared")
    local_locker.set_value("UserData.Protection", "general_passphrase", "general")
    assert build(LOCAL).get_passphrase() == "shared"

    set_locker(local_locker, "local", encryption = {"passphrase": "general"})
    assert build(LOCAL).get_passphrase() == "general"


###########################################################
# Primary remote
###########################################################

def test_the_configured_primary_remote_is_used(isolated_settings):
    locker_type = next(
        member for member in config.LockerType.members()
        if member not in (config.LockerType.LOCAL, config.LockerType.EXTERNAL))
    isolated_settings.set_value("UserData.Share", "primary_remote_locker", locker_type.val())

    assert lockerinfo.get_primary_remote_locker_type() == locker_type


def test_the_primary_remote_lookup_ignores_case(isolated_settings):
    isolated_settings.set_value("UserData.Share", "primary_remote_locker",
                                config.LockerType.HETZNER.val().lower())

    assert lockerinfo.get_primary_remote_locker_type() == config.LockerType.HETZNER


def test_an_unset_primary_remote_falls_back(isolated_settings):
    isolated_settings.set_value("UserData.Share", "primary_remote_locker", "")

    assert lockerinfo.get_primary_remote_locker_type() == config.LockerType.HETZNER


def test_an_unknown_primary_remote_falls_back(isolated_settings):
    isolated_settings.set_value("UserData.Share", "primary_remote_locker", "not-a-locker")

    assert lockerinfo.get_primary_remote_locker_type() == config.LockerType.HETZNER
