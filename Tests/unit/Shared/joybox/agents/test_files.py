# Imports
import contextlib
import os

# Third-party imports
import pytest

# Local imports
from agent_helpers import call, preview
from joybox import lockerindex
from joybox.agents import calls, files, locker
from locker_helpers import configure_lockers, write


###########################################################
# Everyday file jobs
#
# They work on real files in a small local locker and home folder; what would open a
# window is recorded.
###########################################################

CONTENTS = {"Docs/2023/lease.pdf": 30, "Docs/2024/lease.pdf": 20, "Docs/notes.txt": 5, "Docs/setup.sh": 3}
REMOTE_ONLY = "Docs/lost.pdf"


@pytest.fixture
def root(isolated_settings, tmp_path, monkeypatch):
    configure_lockers(isolated_settings, tmp_path)
    for number, (path, size) in enumerate(CONTENTS.items(), start = 1):
        write(tmp_path / "local" / path, "x" * size)
        os.utime(tmp_path / "local" / path, (number * 1000000, number * 1000000))
    recorded = {REMOTE_ONLY: {"size": 50}, "Docs/notes.txt": {"size": 5}, "Docs/2023/lease.pdf": {"size": 1}}
    monkeypatch.setattr(lockerindex.lockersync, "read_saved_hash_map", lambda locker_type: recorded)
    return tmp_path / "local"


@pytest.fixture
def home(root, tmp_path, monkeypatch):
    for name in ("Downloads", "Desktop"):
        (tmp_path / "home" / name).mkdir(parents = True)
    monkeypatch.setattr(files.paths, "expand_path", lambda path: path.replace("~", str(tmp_path / "home")))
    return tmp_path / "home"


@pytest.fixture
def desktop(monkeypatch):
    state = {"opened": [], "shown": [], "works": True}
    monkeypatch.setattr(files.desktop, "open_path", lambda path, flags: state["opened"].append(path) or state["works"])
    monkeypatch.setattr(files.desktop, "show_in_file_manager", lambda path, flags: state["shown"].append(path) or state["works"])
    return state


###########################################################
# Looking
###########################################################

@pytest.mark.parametrize("function, key, verb", [("open_items", "opened", "Opened"), ("show_in_file_manager", "shown", "Showed")])
def test_a_chosen_file_is_handed_to_the_desktop(context, root, desktop, function, key, verb):
    call(context, "find_files", words = "notes")

    assert call(context, function, items = "1") == (True, verb + ": Docs/notes.txt")
    assert desktop[key] == [str(root / "Docs/notes.txt")]

    desktop["works"] = False
    assert call(context, function, items = "1") == (False, verb + ": nothing")


@pytest.mark.parametrize("words, message", [("lost", "not on this computer"), ("setup", "could run as a program"), ("pdf", "choose up to 1")])
def test_what_should_not_be_opened_is_refused(context, desktop, monkeypatch, words, message):
    monkeypatch.setattr(files, "MAX_OPENED_ITEMS", 1)
    if words == "pdf":
        call(context, "find_files", words = "2023")
        locker.get_workspace(context).items *= 2
    else:
        call(context, "find_files", words = words)

    with pytest.raises(calls.CallRefused, match = message):
        call(context, "open_items", items = "all")
    assert desktop["opened"] == []


def test_details_say_where_a_file_is_and_whether_it_is_backed_up(context, root):
    call(context, "find_files", words = "notes")
    lines = call(context, "show_details", items = "1")[1].splitlines()

    assert lines == [
        "Docs/notes.txt  5 B", "  changed: " + files.format_date(3000000), "  backed up: 1 of 1, going by the last record",
        "  full path: %s" % (root / "Docs/notes.txt")]


def test_details_of_a_folder_cover_what_is_in_it(context):
    call(context, "show_folder")
    text = call(context, "show_details", items = "1")[1]

    assert "backed up: 2 of 5" in text


def test_a_file_only_the_remote_has_is_given_no_path(context):
    call(context, "list_missing_files")

    assert "full path" not in call(context, "show_details", items = "1")[1]


def test_the_newest_files_are_listed_with_their_dates(context):
    lines = call(context, "list_recent_files", count = 2)[1].splitlines()

    assert lines == [
        "Newest files in the locker", "  1. Docs/setup.sh  3 B", "  2. Docs/notes.txt  5 B",
        "  1 changed " + files.format_date(4000000), "  2 changed " + files.format_date(3000000)]


###########################################################
# Taking copies out
###########################################################

@pytest.mark.parametrize("words, copied", [("notes", "notes.txt"), ("2023", "2023/lease.pdf")])
def test_a_copy_is_put_in_the_persons_folder(context, root, home, words, copied):
    call(context, "find_files", words = words)

    assert preview(context, "copy_out", items = "1", to = "Desktop")[0].startswith("Copy to Desktop: 1 file")
    assert call(context, "copy_out", items = "1", to = "Desktop") == (True, "Copied 1 of 1 to Desktop.")
    assert (home / "Desktop" / copied).exists()
    assert (root / "Docs" / copied).exists()


def test_a_copy_never_replaces_a_file(context, home):
    (home / "Downloads/notes.txt").write_text("mine")
    call(context, "find_files", words = "notes")
    with pytest.raises(calls.CallRefused, match = "only one there"):
        call(context, "copy_out", items = "1")

    call(context, "find_files", words = "lease")
    with pytest.raises(calls.CallRefused, match = "only one there"):
        call(context, "copy_out", items = "all")


def test_a_missing_folder_takes_no_copies(context, home):
    (home / "Desktop").rmdir()
    call(context, "find_files", words = "notes")

    with pytest.raises(calls.CallRefused, match = "no Desktop folder"):
        call(context, "copy_out", items = "1", to = "Desktop")


@pytest.fixture
def zipped(monkeypatch):
    state = {"calls": [], "works": True}

    def create(archive_file, source_dir, flags):
        state["calls"].append((archive_file, sorted(os.listdir(source_dir))))
        return state["works"]

    monkeypatch.setattr(files.archive, "create_archive_from_folder", create)
    return state


def test_chosen_items_are_zipped_side_by_side(context, home, zipped):
    call(context, "show_folder", folder = "Docs")
    dest = str(home / "Downloads/papers.zip")

    assert preview(context, "zip_items", items = "2,3", name = "papers")[0].startswith("Zip into " + dest)
    assert call(context, "zip_items", items = "2,3", name = "papers.zip") == (True, "Made %s." % dest)
    assert zipped["calls"] == [(dest, ["2023", "2024"])]

    zipped["works"] = False
    assert call(context, "zip_items", items = "2,3", name = "papers")[0] is False


@pytest.mark.parametrize("name, items, message", [
    ("../x", "1", "not a name"), (".x", "1", "not a name"), ("taken", "1", "already exists"), ("x", "all", "same name")])
def test_a_zip_file_that_would_go_wrong_is_refused(context, home, zipped, name, items, message):
    (home / "Downloads/taken.zip").write_text("mine")
    call(context, "find_files", words = "lease")

    with pytest.raises(calls.CallRefused, match = message):
        call(context, "zip_items", items = items, name = name)
    assert zipped["calls"] == []


@pytest.mark.parametrize("broken", ["temporary_directory", "copy_file_or_directory"])
def test_a_zip_file_missing_something_is_not_made(context, home, zipped, monkeypatch, broken):
    replacement = {"temporary_directory": lambda flags: contextlib.nullcontext(None), "copy_file_or_directory": lambda src, dest, flags: False}
    monkeypatch.setattr(files.fileops, broken, replacement[broken])
    call(context, "find_files", words = "notes")

    assert call(context, "zip_items", items = "1", name = "x")[0] is False
    assert zipped["calls"] == []


###########################################################
# Recycle bin
###########################################################

@pytest.fixture
def recycled(root):
    write(root / ".recycle_bin/Docs/Old/recipe.txt", "r" * 8)
    write(root / ".recycle_bin/Docs/notes.txt", "older")
    return root


def test_an_empty_bin_has_nothing_to_list(context):
    assert call(context, "find_recycled") == (True, "0 files in the recycle bin")


def test_a_recycled_file_is_put_back_where_it_was(context, recycled):
    assert call(context, "find_recycled")[1].splitlines()[:2] == ["2 files in the recycle bin", "  1. Docs/Old/recipe.txt  8 B"]
    call(context, "find_recycled", words = "old")

    assert preview(context, "put_back", items = "1")[0] == "Put back on this computer: 1 file, 8 B"
    assert call(context, "put_back", items = "1") == (True, "Put back 1 of 1 files.")
    assert (recycled / "Docs/Old/recipe.txt").exists()
    assert not (recycled / ".recycle_bin/Docs/Old/recipe.txt").exists()


def test_putting_back_never_replaces_a_file(context, recycled):
    call(context, "find_recycled", words = "notes")

    with pytest.raises(calls.CallRefused, match = "again already"):
        preview(context, "put_back", items = "1")


def test_a_file_that_does_not_move_is_reported(context, recycled, monkeypatch):
    monkeypatch.setattr(files.fileops, "move_file_or_directory", lambda src, dest, flags: False)
    call(context, "find_recycled", words = "recipe")

    assert call(context, "put_back", items = "1") == (False, "Put back 0 of 1 files.")


def test_the_two_kinds_of_list_are_not_mixed_up(context, recycled):
    call(context, "find_recycled", words = "recipe")
    with pytest.raises(calls.CallRefused, match = "list is of the recycle bin"):
        preview(context, "recycle_files", items = "1")

    call(context, "find_files", words = "notes")
    with pytest.raises(calls.CallRefused, match = "recycle bin first"):
        preview(context, "put_back", items = "1")
