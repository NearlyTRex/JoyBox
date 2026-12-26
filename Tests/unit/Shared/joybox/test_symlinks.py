# Imports
import os

# Third-party imports
import pytest

# Local imports
from joybox import fileops
from joybox import runoptions
from joybox import symlinks
from joybox import platform_info
from file_helpers import write
from fileops_helpers import read, fail


###########################################################
# Symlinks
#
# Unix always has them; Windows is probed with a real link in the home dir,
# which is left in place so later probes are free.
###########################################################

def test_unix_supports_symlinks(monkeypatch):
    monkeypatch.setattr(platform_info, "is_unix_platform", lambda: True)

    assert symlinks.are_symlinks_supported() is True


@pytest.fixture
def windows_home(monkeypatch, tmp_path):
    created = []

    def create_symlink(src, dest, **kwargs):
        created.append(dest)
        os.symlink(src, dest)
        return True

    def touch_file(src, **kwargs):
        with open(src, "w", encoding = "utf-8"):
            return True

    monkeypatch.setattr(platform_info, "is_unix_platform", lambda: False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(fileops, "touch_file", touch_file)
    monkeypatch.setattr(symlinks, "create_symlink", create_symlink)
    return {"home": tmp_path, "created": created}


def test_windows_probes_with_a_link_in_the_home_dir(windows_home):
    assert symlinks.are_symlinks_supported() is True
    assert windows_home["created"] == [str(windows_home["home"] / ".symdest")]


def test_an_existing_probe_link_is_reused(windows_home):
    os.symlink(windows_home["home"] / ".symsrc", windows_home["home"] / ".symdest")

    assert symlinks.are_symlinks_supported() is True
    assert windows_home["created"] == []


def test_windows_without_link_rights_is_unsupported(windows_home, monkeypatch):
    monkeypatch.setattr(symlinks, "create_symlink", lambda src, dest, **kwargs: False)

    assert symlinks.are_symlinks_supported() is False


def test_symlink_creates_its_parent(tmp_path):
    target = write(tmp_path / "target.txt")
    link = str(tmp_path / "a" / "link.txt")
    assert symlinks.create_symlink(target, link, flags = runoptions.CallFlags(verbose = True))
    assert os.readlink(link) == target


@pytest.mark.parametrize("existing", ["file", "directory", "link"])
def test_symlink_replaces_what_is_there(tmp_path, existing):
    target = write(tmp_path / "target.txt")
    link = tmp_path / "link"
    if existing == "file":
        write(link)
    elif existing == "directory":
        write(link / "inner.txt")
    else:
        os.symlink(tmp_path / "elsewhere", link)
    assert symlinks.create_symlink(target, str(link))
    assert os.readlink(link) == target


def test_symlink_without_overwrite_refuses_an_existing_path(tmp_path):
    target = write(tmp_path / "target.txt")
    link = write(tmp_path / "link")
    assert not symlinks.create_symlink(target, link, overwrite = False)
    with pytest.raises(SystemExit):
        symlinks.create_symlink(target, link, overwrite = False, flags = runoptions.CallFlags(exit_on_failure = True))


def test_symlink_relative_to_a_working_directory(tmp_path):
    write(tmp_path / "dir" / "target.txt")
    before = os.getcwd()
    assert symlinks.create_symlink("target.txt", "link.txt", cwd = str(tmp_path / "dir"), make_parent = False)
    assert os.getcwd() == before
    assert read(tmp_path / "dir" / "link.txt") == "x"


def test_symlink_restores_the_working_directory_after_a_failure(tmp_path):
    before = os.getcwd()
    assert not symlinks.create_symlink("a", "b", cwd = str(tmp_path / "missing"))
    assert os.getcwd() == before


def test_a_symlink_is_made_when_the_working_directory_is_unreadable(tmp_path, monkeypatch):
    write(tmp_path / "dir" / "target.txt")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(fileops.os, "getcwd", fail)

    assert symlinks.create_symlink("target.txt", "link.txt", cwd = str(tmp_path / "dir"))
    assert read(tmp_path / "dir" / "link.txt") == "x"


def test_symlink_in_a_pretend_run(tmp_path):
    link = tmp_path / "link"
    assert symlinks.create_symlink(str(tmp_path), str(link), flags = runoptions.CallFlags(pretend_run = True))
    assert not os.path.lexists(link)


def test_resolve_symlink(tmp_path):
    target = write(tmp_path / "target.txt")
    link = tmp_path / "link"
    os.symlink(target, link)
    assert symlinks.resolve_symlink(str(link), flags = runoptions.CallFlags(verbose = True)) == os.path.realpath(target)
    assert symlinks.resolve_symlink(target) is None
    assert symlinks.resolve_symlink(str(link), flags = runoptions.CallFlags(pretend_run = True)) is None


def test_resolve_symlink_reports_a_failure(tmp_path, monkeypatch):
    link = tmp_path / "link"
    os.symlink(tmp_path, link)
    monkeypatch.setattr(os.path, "realpath", fail)
    assert symlinks.resolve_symlink(str(link)) is None
    with pytest.raises(SystemExit):
        symlinks.resolve_symlink(str(link), flags = runoptions.CallFlags(exit_on_failure = True))


def test_symlinked_directories_become_real_directories(tmp_path):
    target = tmp_path / "target"
    write(target / "file.txt")
    root = tmp_path / "root"
    os.makedirs(root)
    os.symlink(target, root / "link")
    assert symlinks.replace_symlinked_directories(str(root))
    assert not os.path.islink(root / "link")
    assert os.path.isdir(root / "link")
    assert os.path.exists(target / "file.txt")


@pytest.mark.parametrize("failing", ["remove_symlink", "make_directory"])
def test_symlinked_directory_replacement_stops_at_a_failure(tmp_path, monkeypatch, failing):
    os.makedirs(tmp_path / "target")
    os.makedirs(tmp_path / "root")
    os.symlink(tmp_path / "target", tmp_path / "root" / "link")
    monkeypatch.setattr(fileops, failing, lambda **kwargs: False)
    assert not symlinks.replace_symlinked_directories(str(tmp_path / "root"))


def test_a_symlink_that_cannot_be_made_reports_failure(unwritable, source_file):
    assert symlinks.create_symlink(source_file, str(unwritable / "link.txt")) is False


def test_a_symlink_that_cannot_be_made_can_quit_the_program(unwritable, source_file):
    with pytest.raises(SystemExit):
        symlinks.create_symlink(
            source_file, str(unwritable / "link.txt"), flags = runoptions.CallFlags(exit_on_failure = True))


def test_a_verbose_symlink_resolves_the_same_way(tmp_path, source_file):
    link = str(tmp_path / "link.txt")

    assert symlinks.create_symlink(source_file, link, flags = runoptions.CallFlags(verbose = True)) is True
    assert symlinks.resolve_symlink(link, flags = runoptions.CallFlags(verbose = True)) == os.path.realpath(source_file)


###########################################################
# Symlinks
###########################################################

def test_a_symlink_is_created_and_resolves(tmp_path):
    source = write(str(tmp_path / "real.txt"), "content")
    link = str(tmp_path / "link.txt")

    symlinks.create_symlink(source, link)

    assert os.path.islink(link)
    assert os.path.realpath(link) == os.path.realpath(source)


def test_removing_a_symlink_leaves_the_target(tmp_path):
    source = write(str(tmp_path / "real.txt"), "content")
    link = str(tmp_path / "link.txt")
    symlinks.create_symlink(source, link)

    fileops.remove_symlink(link)

    assert not os.path.exists(link)
    assert os.path.isfile(source), "removing the link must not touch the target"


###########################################################
# Symlinks
###########################################################

def test_a_symlink_is_created(tmp_path):
    target = tmp_path / "real.txt"
    target.write_text("content")
    link = tmp_path / "link.txt"

    assert symlinks.create_symlink(str(target), str(link)) is True
    assert link.is_symlink()
    assert link.read_text() == "content"


def test_a_symlink_creates_its_parent_directory(tmp_path):
    target = tmp_path / "real.txt"
    target.write_text("content")
    link = tmp_path / "nested" / "deeper" / "link.txt"
    symlinks.create_symlink(str(target), str(link))

    assert link.is_symlink()


def test_a_symlink_replaces_an_existing_file(tmp_path):
    target = tmp_path / "real.txt"
    target.write_text("new content")
    link = tmp_path / "link.txt"
    link.write_text("stale content")
    symlinks.create_symlink(str(target), str(link))

    assert link.is_symlink()
    assert link.read_text() == "new content"


def test_a_symlink_can_refuse_to_replace(tmp_path):
    target = tmp_path / "real.txt"
    target.write_text("content")
    link = tmp_path / "link.txt"
    link.write_text("stale content")

    assert symlinks.create_symlink(str(target), str(link), overwrite = False) is False
    assert link.read_text() == "stale content"


def test_a_symlink_to_a_directory_is_marked_as_one(tmp_path):
    target = tmp_path / "realdir"
    target.mkdir()
    (target / "inside.txt").write_text("content")
    link = tmp_path / "linkdir"
    symlinks.create_symlink(str(target), str(link))

    assert link.is_symlink()
    assert (link / "inside.txt").read_text() == "content"


def test_a_symlink_resolves_to_its_target(tmp_path):
    target = tmp_path / "real.txt"
    target.write_text("content")
    link = tmp_path / "link.txt"
    link.symlink_to(target)

    assert symlinks.resolve_symlink(str(link)) == str(target.resolve())


def test_a_plain_file_resolves_to_nothing(tmp_path):
    target = tmp_path / "real.txt"
    target.write_text("content")

    assert symlinks.resolve_symlink(str(target)) is None


def test_a_symlinked_directory_becomes_a_real_one(tmp_path):
    # Wine prefixes link the user directories out; replacing them keeps a
    # game's writes inside the prefix.
    real = tmp_path / "real"
    real.mkdir()
    (real / "keepme.txt").write_text("content")
    root = tmp_path / "prefix"
    root.mkdir()
    (root / "Documents").symlink_to(real)

    assert symlinks.replace_symlinked_directories(str(root)) is True
    assert (root / "Documents").is_dir()
    assert not (root / "Documents").is_symlink()
    assert real.exists()


def test_replacing_symlinks_leaves_real_directories_alone(tmp_path):
    root = tmp_path / "prefix"
    (root / "Documents").mkdir(parents = True)
    (root / "Documents" / "file.txt").write_text("content")
    symlinks.replace_symlinked_directories(str(root))

    assert (root / "Documents" / "file.txt").read_text() == "content"
