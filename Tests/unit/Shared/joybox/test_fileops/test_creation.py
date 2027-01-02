# Imports
import os
import stat

# Third-party imports
import pytest

# Local imports
from joybox import fileops
from joybox import runoptions
from file_helpers import write
from fileops_helpers import read, mode


###########################################################
# Creation
###########################################################

def test_touch_creates_parents_and_an_empty_file(tmp_path):
    path = str(tmp_path / "a" / "b" / "file.txt")
    assert fileops.touch_file(path, flags = runoptions.CallFlags(verbose = True))
    assert read(path) == ""


def test_touch_writes_contents(tmp_path):
    path = str(tmp_path / "file.txt")
    assert fileops.touch_file(path, contents = "héllo", encoding = "utf-8")
    assert read(path) == "héllo"
    assert fileops.touch_file(path, contents = "!", contents_mode = "a")
    assert read(path) == "héllo!"


def test_touch_writes_text_as_utf8_rather_than_the_locales_encoding(tmp_path, monkeypatch):
    # Windows defaults to a code page, so text has to name its encoding.
    encodings = []

    def recording_open(file, mode = "r", encoding = None, **kwargs):
        encodings.append(encoding)
        return open(file, mode, encoding = encoding, **kwargs)
    monkeypatch.setattr(fileops, "open", recording_open, raising = False)
    path = tmp_path / "file.txt"

    assert fileops.touch_file(str(path), contents = "日本")
    assert encodings == ["utf-8"]
    assert path.read_bytes() == "日本".encode("utf-8")


@pytest.mark.parametrize("contents_mode", ["w", "a"])
def test_a_private_file_is_created_for_its_owner_only(tmp_path, contents_mode):
    path = tmp_path / "secret.conf"

    assert fileops.touch_file(str(path), contents = "pass = x", contents_mode = contents_mode, private = True)
    assert mode(path) == 0o600
    assert read(path) == "pass = x"


def test_an_existing_file_is_tightened_before_a_secret_lands_in_it(tmp_path):
    path = tmp_path / "secret.conf"
    path.write_text("old", encoding = "utf-8")
    path.chmod(0o644)

    assert fileops.touch_file(str(path), contents = "pass = x", private = True)
    assert mode(path) == 0o600
    assert read(path) == "pass = x"


def test_appending_privately_keeps_what_was_there(tmp_path):
    path = tmp_path / "secret.conf"
    path.write_text("a\n", encoding = "utf-8")

    assert fileops.touch_file(str(path), contents = "b\n", contents_mode = "a", private = True)
    assert read(path) == "a\nb\n"


def test_a_private_file_that_cannot_be_tightened_is_closed_and_reported(tmp_path, monkeypatch):
    closed = []
    real_close = os.close

    def refuse(path, perms):
        raise OSError("not permitted")

    def close(descriptor):
        closed.append(descriptor)
        real_close(descriptor)
    monkeypatch.setattr(fileops.os, "chmod", refuse)
    monkeypatch.setattr(fileops.os, "close", close)

    assert fileops.touch_file(str(tmp_path / "secret.conf"), contents = "x", private = True) is False
    assert len(closed) == 1


def test_touch_writes_bytes_in_binary_mode(tmp_path):
    path = tmp_path / "file.bin"

    assert fileops.touch_file(str(path), contents = b"\x00\xff", contents_mode = "wb")
    assert path.read_bytes() == b"\x00\xff"


def test_touch_in_a_pretend_run(tmp_path):
    path = tmp_path / "file.txt"
    assert fileops.touch_file(str(path), flags = runoptions.CallFlags(pretend_run = True))
    assert not path.exists()


def test_touch_reports_a_blocked_parent(tmp_path):
    blocker = write(tmp_path / "blocker")
    path = os.path.join(blocker, "file.txt")
    assert not fileops.touch_file(path)
    with pytest.raises(SystemExit):
        fileops.touch_file(path, flags = runoptions.CallFlags(exit_on_failure = True))


def test_chmod_a_file(tmp_path):
    path = write(tmp_path / "file.txt")
    assert fileops.chmod_file_or_directory(path, 600, flags = runoptions.CallFlags(verbose = True))
    assert mode(path) == 0o600


def test_chmod_a_directory_uses_directory_permissions(tmp_path):
    root = tmp_path / "root"
    path = write(root / "sub" / "file.txt")
    assert fileops.chmod_file_or_directory(str(root), 640, dperms = 750)
    assert mode(root) == 0o750
    assert mode(root / "sub") == 0o750
    assert mode(path) == 0o640


def test_chmod_a_directory_without_directory_permissions(tmp_path):
    root = tmp_path / "root"
    path = write(root / "sub" / "file.txt")
    assert fileops.chmod_file_or_directory(str(root), 755)
    assert mode(root) == 0o755
    assert mode(root / "sub") == 0o755
    assert mode(path) == 0o755


def test_chmod_leaves_a_special_file_alone(tmp_path):
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo, 0o644)

    assert fileops.chmod_file_or_directory(str(fifo), 600)
    assert mode(fifo) == 0o644


def test_chmod_in_a_pretend_run(tmp_path):
    path = write(tmp_path / "file.txt")
    before = mode(path)
    assert fileops.chmod_file_or_directory(path, 600, flags = runoptions.CallFlags(pretend_run = True))
    assert mode(path) == before


def test_chmod_needs_an_existing_path(tmp_path):
    path = str(tmp_path / "missing")
    assert not fileops.chmod_file_or_directory(path, 600)
    with pytest.raises(SystemExit):
        fileops.chmod_file_or_directory(path, 600, flags = runoptions.CallFlags(exit_on_failure = True))


def test_chmod_reports_invalid_permissions(tmp_path):
    path = write(tmp_path / "file.txt")
    assert not fileops.chmod_file_or_directory(path, "rw")
    with pytest.raises(SystemExit):
        fileops.chmod_file_or_directory(path, "rw", flags = runoptions.CallFlags(exit_on_failure = True))


def test_mark_as_executable(tmp_path):
    path = write(tmp_path / "run.sh")
    os.chmod(path, 0o644)
    assert fileops.mark_as_executable(path, flags = runoptions.CallFlags(verbose = True))
    assert mode(path) & stat.S_IXUSR
    assert fileops.mark_as_executable(str(tmp_path / "missing"), flags = runoptions.CallFlags(pretend_run = True))


def test_mark_as_executable_needs_an_existing_path(tmp_path):
    path = str(tmp_path / "missing")
    assert not fileops.mark_as_executable(path)
    with pytest.raises(SystemExit):
        fileops.mark_as_executable(path, flags = runoptions.CallFlags(exit_on_failure = True))


def test_everything_in_a_directory_becomes_writable_but_links(tmp_path):
    outside = write(tmp_path / "outside.txt")
    inside = write(tmp_path / "game" / "data" / "save.dat")
    os.symlink(outside, tmp_path / "game" / "link")
    for path in (outside, inside):
        os.chmod(path, 0o444)
    os.chmod(tmp_path / "game" / "data", 0o555)

    assert fileops.make_writable(str(tmp_path / "game"), flags = runoptions.CallFlags(pretend_run = True))
    assert mode(inside) == 0o444
    assert fileops.make_writable(str(tmp_path / "game"), flags = runoptions.CallFlags(verbose = True))
    assert mode(inside) == 0o644
    assert mode(tmp_path / "game" / "data") == 0o755
    assert mode(outside) == 0o444


def test_a_file_that_cannot_become_writable_is_reported(tmp_path, monkeypatch):
    def refuse(path, mode):
        raise PermissionError("not yours")
    path = write(tmp_path / "save.dat")
    monkeypatch.setattr(os, "chmod", refuse)

    assert fileops.make_writable(path) is False


def test_temporary_directory(tmp_path):
    ok, path = fileops.create_temporary_directory(flags = runoptions.CallFlags(verbose = True))
    try:
        assert ok and os.path.isdir(path)
    finally:
        os.rmdir(path)
    ok, path = fileops.create_temporary_directory(directory = str(tmp_path / "parent"))
    assert ok and os.path.dirname(path) == os.path.realpath(tmp_path / "parent")


def test_temporary_directory_in_a_pretend_run(tmp_path):
    # Pretend runs of the trim and batch tools carry on with the planned path
    ok, path = fileops.create_temporary_directory(directory = str(tmp_path), flags = runoptions.CallFlags(pretend_run = True))
    assert ok
    assert os.path.dirname(path) == str(tmp_path)
    assert os.listdir(tmp_path) == []


def test_temporary_directory_reports_a_failure(monkeypatch):
    monkeypatch.setattr(fileops.tempfile, "mkdtemp", lambda **kwargs: "/nonexistent/joybox")
    assert fileops.create_temporary_directory() == (False, "Unable to create temporary directory")


def test_temporary_directory_block_removes_it_afterwards(tmp_path):
    with fileops.temporary_directory(directory = str(tmp_path)) as path:
        assert os.path.dirname(path) == os.path.realpath(tmp_path)
        write(os.path.join(path, "scratch.txt"), "data")
    assert os.listdir(tmp_path) == []


def test_temporary_directory_block_removes_it_on_an_error(tmp_path):
    with pytest.raises(RuntimeError):
        with fileops.temporary_directory(directory = str(tmp_path)):
            raise RuntimeError("failed")
    assert os.listdir(tmp_path) == []


def test_temporary_directory_block_yields_none_when_it_cannot_be_made(monkeypatch):
    monkeypatch.setattr(fileops.tempfile, "mkdtemp", lambda **kwargs: "/nonexistent/joybox")
    with fileops.temporary_directory() as path:
        assert path is None


def test_temporary_directory_block_in_a_pretend_run(tmp_path):
    with fileops.temporary_directory(directory = str(tmp_path), flags = runoptions.CallFlags(pretend_run = True)) as path:
        assert os.path.dirname(path) == str(tmp_path)
    assert os.listdir(tmp_path) == []


def test_an_existing_directory_is_used_and_kept(tmp_path):
    with fileops.existing_or_temporary_directory(str(tmp_path)) as path:
        assert path == str(tmp_path)
        write(os.path.join(path, "kept.txt"), "data")
    assert os.listdir(tmp_path) == ["kept.txt"]


def test_without_an_existing_directory_a_temporary_one_is_used(tmp_path, monkeypatch):
    def mkdtemp(**kwargs):
        os.mkdir(tmp_path / "made")
        return str(tmp_path / "made")

    monkeypatch.setattr(fileops.tempfile, "mkdtemp", mkdtemp)
    with fileops.existing_or_temporary_directory(None) as path:
        assert path == os.path.realpath(tmp_path / "made")
    assert not os.path.exists(path)


def test_temporary_file():
    ok, path = fileops.create_temporary_file(suffix = ".txt", prefix = "joybox", flags = runoptions.CallFlags(verbose = True))
    try:
        assert ok and os.path.isfile(path)
        assert os.path.basename(path).startswith("joybox")
        assert path.endswith(".txt")
    finally:
        os.remove(path)


def test_temporary_file_in_a_pretend_run():
    ok, path = fileops.create_temporary_file(suffix = ".txt", flags = runoptions.CallFlags(pretend_run = True))
    assert ok and path.endswith(".txt")
    assert not os.path.exists(path)


def test_temporary_file_reports_a_failure(monkeypatch):
    class Vanishing:
        name = "/nonexistent/joybox.txt"
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
    monkeypatch.setattr(fileops.tempfile, "NamedTemporaryFile", lambda **kwargs: Vanishing())
    assert fileops.create_temporary_file() == (False, "Unable to create temporary file")


###########################################################
# Timestamps
###########################################################

def test_set_modified_time_moves_the_file_date(tmp_path):
    path = str(tmp_path / "dated.txt")
    write(path, "x")

    assert fileops.set_file_modified_time(path, 1104537600, flags = runoptions.CallFlags(verbose = True)) is True
    assert os.path.getmtime(path) == 1104537600


def test_set_modified_time_leaves_the_file_date_in_a_pretend_run(tmp_path):
    path = str(tmp_path / "dated.txt")
    write(path, "x")
    before = os.path.getmtime(path)

    assert fileops.set_file_modified_time(path, 1104537600, flags = runoptions.CallFlags(pretend_run = True)) is True
    assert os.path.getmtime(path) == before


def test_each_directory_is_made_with_its_parents(tmp_path):
    first = tmp_path / "a" / "b"
    second = tmp_path / "c"

    assert fileops.make_directories([str(first), str(second)]) is True
    assert first.is_dir() and second.is_dir()


def test_making_directories_stops_at_the_first_failure(tmp_path, monkeypatch):
    made = []
    monkeypatch.setattr(fileops, "make_directory", lambda src, **kwargs: made.append(src) or False)

    assert fileops.make_directories([str(tmp_path / "a"), str(tmp_path / "b")]) is False
    assert made == [str(tmp_path / "a")]
