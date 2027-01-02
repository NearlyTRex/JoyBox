# Third-party imports
import pytest

# Local imports
from agent_helpers import call, preview
from joybox import config, cryption, lockerchange, lockerindex
from joybox.agents import calls, locker
from locker_helpers import configure_lockers, write


###########################################################
# The locker agent's functions
#
# They work on real files in a small local locker; what would reach a remote is
# recorded.
###########################################################

FILES = {
    "Documents/Taxes/2023/return.pdf": 30, "Documents/Taxes/2024/return.pdf": 20, "Documents/notes.txt": 5,
    "Photos/a.jpg": 7, "Gaming/Roms/x.zip": 9}
REMOTE_ONLY = "Documents/lost.pdf"
LOCAL = config.LockerType.LOCAL


@pytest.fixture
def root(isolated_settings, tmp_path, monkeypatch):
    configure_lockers(isolated_settings, tmp_path)
    for path, size in FILES.items():
        write(tmp_path / "local" / path, path[-1] * size)
    monkeypatch.setattr(lockerindex.lockersync, "read_saved_hash_map", lambda locker_type: {REMOTE_ONLY: {"size": 50}})
    monkeypatch.setattr(locker.locker, "get_configured_lockers", lambda: [LOCAL])
    return tmp_path / "local"


###########################################################
# Looking
###########################################################

def test_found_files_are_numbered(context, capsys):
    succeeded, text = call(context, "find_files", words = "return")

    assert succeeded is True
    assert text.splitlines()[:3] == [
        "Found 2 matches for 'return'", "  1. Documents/Taxes/2023/return.pdf  30 B", "  2. Documents/Taxes/2024/return.pdf  20 B"]
    assert text in capsys.readouterr().out


def test_a_few_found_files_come_with_their_encrypted_names(context, monkeypatch):
    stored_name = cryption.generate_encrypted_path("Documents/notes.txt").split("/")[-1]
    assert call(context, "find_files", words = "notes")[1].endswith("  1 is stored encrypted as " + stored_name)
    assert "encrypted" not in call(context, "find_files", words = "2023")[1]

    monkeypatch.setattr(locker, "MAX_ENCRYPTED_NAMES", 1)
    assert "encrypted" not in call(context, "find_files", words = "return")[1]


def test_a_loose_match_says_so(context):
    assert "Nothing has every word" in call(context, "find_files", words = "2023 receipts")[1]
    assert "Nothing has every word" not in call(context, "find_files", words = "my 2023 taxes")[1]


def test_a_missing_local_locker_is_an_error(context, root, monkeypatch):
    monkeypatch.setattr(lockerindex, "build_index", lambda: None)

    with pytest.raises(OSError, match = "missing"):
        call(context, "find_files", words = "x")


@pytest.mark.parametrize("folder, title", [("", "The locker holds 121 B"), ("taxes", "Documents/Taxes holds 50 B"), ("all", "The locker holds 121 B")])
def test_a_folder_is_shown_by_name(context, folder, title):
    assert call(context, "show_folder", folder = folder)[1].startswith(title)


def test_a_long_list_is_cut_short(context, root, monkeypatch):
    monkeypatch.setattr(locker, "MAX_LISTED_ITEMS", 2)

    assert call(context, "list_largest_files", count = 5)[1].endswith("... and 3 more")


@pytest.mark.parametrize("folder, message", [("Videos", "no folder"), ("202", "could be any of")])
def test_an_unknown_or_ambiguous_folder_is_refused(context, folder, message):
    with pytest.raises(calls.CallRefused, match = message):
        call(context, "show_folder", folder = folder)


def test_spare_copies_are_listed_without_the_one_to_keep(context, root):
    write(root / "Photos/Backup/copy of a.jpg", "g" * 7)
    _, text = call(context, "find_duplicates", folder = "Photos")

    assert text.splitlines() == [
        "1 spare copy in Photos, 7 B in all", "  1. Photos/Backup/copy of a.jpg  7 B", "  keeping Photos/a.jpg"]


@pytest.mark.parametrize("arguments, lines", [
    ({"by": "year", "words": "taxes"}, [
        "2 files for 'taxes' in the locker, from 2 years", "  2023: 1 file, 30 B", "  2024: 1 file, 20 B"]),
    ({"by": "year", "kind": "document", "folder": "Documents"}, [
        "4 document files in Documents, from 2 years", "  2023: 1 file, 30 B", "  2024: 1 file, 20 B", "  no year in the path: 2 files, 55 B"]),
    ({"by": "kind", "folder": "Photos"}, ["1 file in Photos, from 1 kind", "  photo: 1 file, 7 B"]),
])
def test_files_are_counted_in_groups(context, arguments, lines):
    assert call(context, "count_files", **arguments) == (True, "\n".join(lines))


def test_a_long_count_is_cut_short_and_keeps_the_last_list(context, monkeypatch):
    monkeypatch.setattr(locker, "MAX_COUNTED_GROUPS", 1)
    call(context, "find_files", words = "notes")
    _, text = call(context, "count_files", by = "folder")

    assert text.splitlines()[1:] == ["  Documents: 2 files, 55 B", "  ... and 4 more"]
    assert len(locker.get_workspace(context).items) == 1


def test_the_backup_check_lists_what_is_waiting(context, monkeypatch):
    recorded = {path: {"size": size} for path, size in FILES.items() if path != "Photos/a.jpg"}
    monkeypatch.setattr(locker.lockersync, "build_secondary_hash_map", lambda name, backend, excludes, flags: {**recorded, REMOTE_ONLY: {"size": 1}})
    succeeded, text = call(context, "check_backup")

    assert succeeded is True
    assert text.splitlines() == [
        "1 new or changed file is not on Hetzner yet", "  1. Photos/a.jpg  7 B", "1 file is on Hetzner but not on this computer"]


def test_a_backup_record_that_cannot_be_read_fails(context, monkeypatch):
    monkeypatch.setattr(locker.lockersync, "build_secondary_hash_map", lambda *args, **kwargs: None)

    assert call(context, "check_backup")[0] is False


###########################################################
# Choosing
###########################################################

@pytest.mark.parametrize("selection, expected", [
    ("2", ["Documents/Taxes/2023/return.pdf"]),
    ("1, 3-4", [REMOTE_ONLY, "Documents/Taxes/2024/return.pdf", "Gaming/Roms/x.zip"]),
])
def test_items_are_chosen_by_number(context, selection, expected):
    call(context, "list_largest_files")

    assert [item.path for item in locker.select_items(locker.get_workspace(context), selection)] == expected


def test_all_covers_the_items_not_shown(context, monkeypatch):
    monkeypatch.setattr(locker, "MAX_LISTED_ITEMS", 2)
    call(context, "list_largest_files")

    assert len(locker.select_items(locker.get_workspace(context), "All")) == 6


def test_a_file_inside_a_chosen_folder_is_not_chosen_twice(context):
    workspace = locker.get_workspace(context)
    workspace.items = [workspace.index.get_item(path) for path in ("Documents/Taxes/2023/return.pdf", "Documents/Taxes")]

    assert [item.path for item in locker.select_items(workspace, "all")] == ["Documents/Taxes"]


@pytest.mark.parametrize("selection", ["0", "7", "4-2", "first", "1,,x"])
def test_a_number_not_in_the_list_is_refused(context, selection):
    call(context, "list_largest_files")

    with pytest.raises(calls.CallRefused):
        preview(context, "recycle_files", items = selection)


def test_numbers_need_a_list_first(context):
    with pytest.raises(calls.CallRefused, match = "find files first"):
        preview(context, "recycle_files", items = "1")


###########################################################
# Changing
###########################################################

def test_recycling_shows_every_file_then_moves_them_to_the_bin(context, root):
    call(context, "find_files", words = "2023")

    assert preview(context, "recycle_files", items = "1") == [
        "Move to .recycle_bin in every locker: 1 file, 30 B", "Documents/Taxes/2023/ (1 file)  30 B"]
    assert call(context, "recycle_files", items = "1")[0] is True
    assert (root / ".recycle_bin/Documents/Taxes/2023/return.pdf").exists()


def test_the_list_is_forgotten_after_a_change(context):
    call(context, "find_files", words = "notes")
    call(context, "recycle_files", items = "1")

    with pytest.raises(calls.CallRefused, match = "find files first"):
        call(context, "recycle_files", items = "1")


def test_changing_games_carries_a_warning(context):
    call(context, "find_files", words = "x.zip")

    assert "game collection" in preview(context, "recycle_files", items = "1")[1]


def test_changing_loose_matches_carries_a_warning_until_the_next_list(context):
    call(context, "find_files", words = "2023 receipts")
    assert preview(context, "recycle_files", items = "1")[1] == "Careful: these only partly match '2023 receipts'"

    call(context, "find_files", words = "2023")
    assert "Careful" not in "".join(preview(context, "recycle_files", items = "1"))


def test_a_change_that_fails_somewhere_is_reported(context, monkeypatch):
    monkeypatch.setattr(lockerchange, "change_locker_paths", lambda changes, lockers, flags: [LOCAL])
    call(context, "find_files", words = "notes")

    assert call(context, "recycle_files", items = "1") == (False, "Not everything was changed in: Local.")


@pytest.mark.parametrize("folder, shown, moved", [
    ("Photos", "Photos/ in", "Photos/notes.txt"),
    ("2024", "Documents/Taxes/2024/ in", "Documents/Taxes/2024/notes.txt"),
    ("Documents/Misc", "Documents/Misc/ (a new folder) in", "Documents/Misc/notes.txt")])
def test_files_are_moved_to_an_existing_or_new_folder(context, root, folder, shown, moved):
    call(context, "find_files", words = "notes")

    assert shown in preview(context, "move_files", items = "1", folder = folder)[0]
    assert call(context, "move_files", items = "1", folder = folder)[0] is True
    assert (root / moved).exists()


@pytest.mark.parametrize("words, folder, message", [
    ("notes", "../outside", "cannot be moved"),
    ("notes", ".ssh", "cannot be moved"),
    ("notes", "/", "cannot be moved"),
    ("notes", "Documents", "only one there"),
    ("return", "Photos", "only one there"),
    ("taxes", "Documents/Taxes/Old", "inside itself")])
def test_a_move_that_would_lose_or_misplace_files_is_refused(context, words, folder, message):
    call(context, "find_files", words = words)

    with pytest.raises(calls.CallRefused, match = message):
        preview(context, "move_files", items = "all", folder = folder)


def test_a_file_is_renamed(context, root):
    call(context, "find_files", words = "notes")

    assert preview(context, "rename_file", item = "1", name = "list.txt")[0].startswith("Rename to Documents/list.txt")
    assert call(context, "rename_file", item = "1", name = "list.txt") == (True, "Renamed to Documents/list.txt.")
    assert (root / "Documents/list.txt").exists()


def test_a_failed_rename_is_reported(context, monkeypatch):
    monkeypatch.setattr(locker.lockerrename, "rename_locker_path", lambda src, dest, flags: False)
    call(context, "find_files", words = "notes")

    assert call(context, "rename_file", item = "1", name = "list.txt")[0] is False


@pytest.mark.parametrize("words, name, message", [
    ("return", "x.pdf", "one item"), ("notes", "a/b.txt", "not a name"), ("notes", "Taxes", "is taken")])
def test_a_bad_rename_is_refused(context, words, name, message):
    call(context, "find_files", words = words)

    with pytest.raises(calls.CallRefused, match = message):
        preview(context, "rename_file", item = "all", name = name)


###########################################################
# Restoring
###########################################################

@pytest.fixture
def downloads(monkeypatch):
    state = {"calls": [], "stored": "{}.enc", "result": True}

    class Backend:
        def __init__(self, info):
            self.locker_info = info

        def find_stored_rel_path(self, path):
            return state["stored"].format(path) if state["stored"] else None

        def sync_from(self, source, src, dest, conversion, flags):
            state["calls"].append((src, dest, conversion.type))
            return state["result"]

    monkeypatch.setattr(locker.lockerbackend, "get_backend_for_locker", Backend)
    return state


@pytest.mark.parametrize("stored, cryption_type", [("{}.enc", config.CryptionType.DECRYPT), ("{}", config.CryptionType.NONE)])
def test_a_file_only_the_remote_has_is_brought_back(context, downloads, stored, cryption_type):
    downloads["stored"] = stored
    call(context, "list_missing_files")

    assert preview(context, "restore_files", items = "1")[0] == "Download to the local locker: 1 file, 50 B"
    assert call(context, "restore_files", items = "1") == (True, "Brought back 1 of 1 files.")
    assert downloads["calls"] == [(REMOTE_ONLY, REMOTE_ONLY, cryption_type)]


def test_only_the_missing_files_of_a_folder_are_brought_back(context, downloads):
    downloads["result"] = False
    call(context, "show_folder")

    assert call(context, "restore_files", items = "1") == (False, "Brought back 0 of 1 files.")


def test_a_file_the_remote_no_longer_has_is_not_brought_back(context, downloads, caplog):
    downloads["stored"] = None
    call(context, "list_missing_files")

    assert call(context, "restore_files", items = "1") == (False, "Brought back 0 of 1 files.")
    assert "'%s' is no longer stored in Hetzner" % REMOTE_ONLY in caplog.text
    assert downloads["calls"] == []


def test_files_already_here_or_too_many_are_refused(context, downloads, monkeypatch):
    call(context, "find_files", words = "notes")
    with pytest.raises(calls.CallRefused, match = "already"):
        preview(context, "restore_files", items = "1")

    monkeypatch.setattr(locker, "MAX_RESTORED_FILES", 0)
    call(context, "list_missing_files")
    with pytest.raises(calls.CallRefused, match = "at a time"):
        preview(context, "restore_files", items = "1")
