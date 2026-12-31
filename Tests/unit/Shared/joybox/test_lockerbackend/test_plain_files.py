# Third-party imports
import pytest

# Local imports
from joybox import config, cryption
from lockerbackend_helpers import backend, make_locker


###########################################################
# Unencrypted files
#
# An encrypted locker holds none outside its Public folder, whoever asks for it.
###########################################################

DECRYPTING = cryption.Conversion(config.CryptionType.DECRYPT, "passphrase")


@pytest.mark.parametrize("path, storable", [
    ("Public/recipe.txt", True),
    ("Public/Pets/vet.pdf", True),
    ("Docs/0a1b.enc", True),
    ("Docs/recipe.txt", False),
    ("Public", False),
    ("Publicity/recipe.txt", False),
    ("Docs/Public/recipe.txt", False),
    ("Public/../Docs/recipe.txt", False),
    ("Public\\..\\Docs\\recipe.txt", False),
])
def test_only_public_takes_an_unencrypted_file(path, storable, caplog):
    assert backend(encrypted = True).is_storable_as_is([path]) is storable
    assert ("is not encrypted" in caplog.text) is not storable
    assert backend(encrypted = False).is_storable_as_is([path]) is True


# The stand-in for decrypting, which the test does not look into
@pytest.fixture
def decrypted(request):
    return request.getfixturevalue("cryption")


@pytest.mark.parametrize("dest, stored", [("Docs/a.txt", False), ("Public/a.txt", True)])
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
    assert backend(encrypted = True).copy_from(source.get_root_path() + "/Docs", "Public/Docs") is True
