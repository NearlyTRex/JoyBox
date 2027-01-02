# Imports
import pathlib

# Third-party imports
import pytest

# Local imports
from joybox import archive
from joybox import fileops
from joybox import install
from joybox import runoptions
from install_helpers import make_prefix, make_tree


###########################################################
# Install images
#
# A snapshot of a Wine prefix after an installer has run, packed for the
# locker. These cover the paths that finish before the archiver runs; the
# round trips through 7-Zip are integration tests.
###########################################################

###########################################################
# Packing
###########################################################

def test_an_empty_directory_packs_nothing(tmp_path):
    source = tmp_path / "empty"
    source.mkdir()
    image = tmp_path / "install.7z"

    assert install.pack_install_image(str(source), str(image)) is False
    assert not image.exists()


def test_a_missing_directory_packs_nothing(tmp_path):
    image = tmp_path / "install.7z"

    assert install.pack_install_image(str(tmp_path / "absent"), str(image)) is False


def test_pretending_packs_nothing(tmp_path):
    prefix = make_prefix(tmp_path)
    image = tmp_path / "install.7z"
    install.pack_install_image(str(prefix), str(image), flags = runoptions.CallFlags(pretend_run = True))

    assert not image.exists()


def test_a_prefix_of_only_ignored_paths_packs_nothing(tmp_path):
    # Everything the Windows layer leaves behind, plus the user's own profile.
    source = tmp_path / "prefix"
    source.mkdir()
    make_tree(source, "windows/system32/kernel32.dll", "users/someone/file.txt")
    image = tmp_path / "install.7z"

    assert install.pack_install_image(str(source), str(image)) is False
    assert not image.exists()


###########################################################
# Unpacking
###########################################################

def test_an_image_that_does_not_extract_reports_failure(tmp_path, monkeypatch):
    monkeypatch.setattr(archive, "extract_archive", lambda *args, **kwargs: False)

    assert install.unpack_install_image(
        str(tmp_path / "absent.7z"), str(tmp_path / "out")) is False


###########################################################
# Mount state
###########################################################

def test_an_empty_mount_directory_is_not_mounted(tmp_path):
    # An install image is unpacked rather than mounted, so content is the only
    # evidence it happened.
    mount = tmp_path / "mnt"
    mount.mkdir()

    assert install.is_install_image_mounted(str(mount)) is False


def test_a_populated_mount_directory_is_mounted(tmp_path):
    mount = tmp_path / "mnt"
    mount.mkdir()
    (mount / "game.exe").write_text("content")

    assert install.is_install_image_mounted(str(mount)) is True


def test_a_missing_mount_directory_is_not_mounted(tmp_path):
    assert install.is_install_image_mounted(
        str(tmp_path / "absent")) is False


###########################################################
# Archiver seam
###########################################################

@pytest.fixture
def archiver(monkeypatch):
    # Records what reaches 7-Zip and writes the image file it would have made.
    calls = {"create": [], "extract": [], "succeed": True}

    def create_archive_from_folder(archive_file, source_dir, **kwargs):
        calls["create"].append(sorted(
            str(path.relative_to(source_dir)) for path in pathlib.Path(source_dir).rglob("*")
            if path.is_file()))
        if calls["succeed"]:
            pathlib.Path(archive_file).touch()
        return calls["succeed"]

    def extract_archive(archive_file, extract_dir, **kwargs):
        calls["extract"].append((archive_file, extract_dir, kwargs["delete_original"]))
        return True

    monkeypatch.setattr(archive, "create_archive_from_folder", create_archive_from_folder)
    monkeypatch.setattr(archive, "extract_archive", extract_archive)
    return calls


def test_packing_archives_only_the_kept_paths(tmp_path, archiver):
    prefix = make_prefix(tmp_path)
    make_tree(prefix, "windows/system32/kernel32.dll")
    image = tmp_path / "install.7z"

    assert install.pack_install_image(str(prefix), str(image)) is True
    assert archiver["create"] == [[
        "Program Files/Game/data/assets.pak",
        "Program Files/Game/game.exe",
        "ProgramData/Game/settings.ini",
    ]]
    assert prefix.exists()


def test_packing_can_delete_the_original(tmp_path, archiver):
    prefix = make_prefix(tmp_path)
    assert install.pack_install_image(str(prefix), str(tmp_path / "install.7z"), delete_original = True) is True
    assert not prefix.exists()


def test_a_failed_archive_keeps_the_original(tmp_path, archiver):
    prefix = make_prefix(tmp_path)
    archiver["succeed"] = False

    assert install.pack_install_image(str(prefix), str(tmp_path / "install.7z"), delete_original = True) is False
    assert prefix.exists()


def test_packing_fails_without_a_temporary_directory(tmp_path, archiver, monkeypatch):
    prefix = make_prefix(tmp_path)
    monkeypatch.setattr(fileops, "create_temporary_directory", lambda **kwargs: (False, None))

    assert install.pack_install_image(str(prefix), str(tmp_path / "install.7z")) is False
    assert archiver["create"] == []


def test_mounting_an_empty_directory_unpacks_the_image(tmp_path, archiver):
    mount = tmp_path / "mnt"
    mount.mkdir()

    assert install.mount_install_image("image.7z", str(mount)) is True
    assert archiver["extract"] == [("image.7z", str(mount), False)]


def test_mounting_a_populated_directory_leaves_it_alone(tmp_path, archiver):
    mount = tmp_path / "mnt"
    mount.mkdir()
    (mount / "game.exe").write_text("content")

    assert install.mount_install_image("image.7z", str(mount)) is True
    assert archiver["extract"] == []
