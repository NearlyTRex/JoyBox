# Third-party imports
import pytest

# Local imports
from joybox import config, cryption, lockerbackend
from lockerbackend_helpers import FakeLockerInfo, backend, make_locker, only


###########################################################
# Unencrypted files
#
# A folder the locker encrypts takes none, whoever asks for it. The stand-in
# locker stores Music unencrypted.
###########################################################

DECRYPTING = cryption.Conversion(config.CryptionType.DECRYPT, "passphrase")
SONG, SONG_ENC = "Music/a.mp3", cryption.generate_encrypted_path("Music/a.mp3")


@pytest.mark.parametrize("path, storable", [
    ("Music/song.mp3", True), ("Docs/0a1b.enc", True), ("Docs/recipe.txt", False), ("Docs/Music/song.mp3", False)])
def test_an_encrypted_folder_takes_no_unencrypted_file(path, storable, caplog):
    assert backend(encrypted = True).is_storable_as_is([path]) is storable
    assert ("is not encrypted" in caplog.text) is not storable
    assert backend(encrypted = False).is_storable_as_is([path]) is True


# The stand-in for decrypting, which the test does not look into
@pytest.fixture
def decrypted(request):
    return request.getfixturevalue("cryption")


@pytest.mark.parametrize("dest, stored", [("Docs/a.txt", False), ("Music/a.mp3", True)])
def test_no_way_of_storing_a_file_gets_around_it(remote, decrypted, tmp_path, dest, stored):
    source = make_locker(tmp_path, {dest: "x"})
    target = backend(encrypted = True)

    assert target.copy_from(source.get_root_path() + "/" + dest, dest) is stored
    assert target.sync_from(source, dest, dest) is stored
    assert target.sync_from(backend(), dest, dest) is stored
    assert target.sync_from(source, dest, dest, conversion = DECRYPTING) is stored
    assert target.upload_files_from_list(source.get_root_path(), [dest]) is stored


def test_a_folder_with_an_unencrypted_file_is_refused_whole(remote, tmp_path):
    source = make_locker(tmp_path, {"Docs/0a1b.enc": "x", "Docs/Old/a.txt": "x"})

    assert backend(encrypted = True).copy_from(source.get_root_path() + "/Docs", "Docs") is False
    assert backend(encrypted = True).copy_from(source.get_root_path() + "/Docs", "Music/Docs") is True


###########################################################
# Files stored before the settings changed
###########################################################

@pytest.mark.parametrize("encrypted, path, names", [
    (True, "Docs/a.txt", [cryption.generate_encrypted_path("Docs/a.txt"), "Docs/a.txt"]),
    (True, SONG, [SONG, SONG_ENC]),
    (False, SONG, [SONG])])
def test_a_file_goes_first_by_the_name_the_settings_call_for(encrypted, path, names):
    assert lockerbackend.get_stored_names(FakeLockerInfo(encrypted = encrypted), path) == names


@pytest.mark.parametrize("stored", [SONG, SONG_ENC])
def test_a_file_is_found_under_either_name(remote, monkeypatch, stored):
    target = backend(encrypted = True)
    monkeypatch.setattr(target, "_is_file_stored", lambda rel_path: rel_path == stored)

    assert target.find_stored_rel_path(SONG) == stored
    assert target.file_exists(SONG) is (stored == SONG)
    assert target.find_stored_rel_path("Music/b.mp3") is None


def test_a_file_now_stored_unencrypted_has_its_old_encrypted_copy_recycled(remote, tmp_path):
    source = make_locker(tmp_path, {SONG: "x"})

    assert backend(encrypted = True).sync_batch_from(source, [{"src": SONG, "dest": SONG}]) == ([SONG], [])
    assert only(remote, "recycle_files_on_remote")["files_listed"] == SONG_ENC
