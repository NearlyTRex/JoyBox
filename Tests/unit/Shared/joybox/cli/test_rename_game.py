# Imports
import pytest

# Local imports
from cli_helpers import CommandHarness, Recorder, assert_entry_points
from joybox import collection
from joybox import config
from joybox import runoptions
from joybox.cli import rename_game

OLD = "Total Carnage (World) (totcam)"
NEW = "Total Carnage (World) (totcarn)"
SELECTION = ("-c", "Other", "-s", "Arcade", "-n", OLD, "-r", NEW)


@pytest.fixture
def tool(monkeypatch):
    harness = CommandHarness(monkeypatch, rename_game)
    harness.rename = Recorder(result = True, spec = collection.rename_game)
    monkeypatch.setattr(collection, "rename_game", harness.rename)
    return harness


def test_a_rom_is_renamed_in_every_locker_by_default(tool):
    tool.main(*SELECTION)

    assert tool.rename.calls == [{
        "game_supercategory": config.Supercategory.ROMS,
        "game_category": config.Category.OTHER,
        "game_subcategory": config.Subcategory.OTHER_ARCADE,
        "old_name": OLD, "new_name": NEW, "locker_type": config.LockerType.ALL,
        "flags": runoptions.CallFlags()}]


def test_the_supercategory_locker_and_run_flags_are_passed_through(tool):
    tool.main(*SELECTION, "-u", "DLC", "-l", "Local", "-p", "-v", "-x")

    call = tool.rename.calls[0]
    assert (call["game_supercategory"], call["locker_type"]) == (config.Supercategory.DLC, config.LockerType.LOCAL)
    assert (call["flags"].verbose, call["flags"].pretend_run, call["flags"].exit_on_failure) == (True, True, True)


def test_the_preview_lists_each_locker_path_and_the_lockers(tool):
    tool.main(*SELECTION)

    title, details = tool.previews[0]
    assert title == "Rename game '%s' to '%s'" % (OLD, NEW)
    assert details[0] == "Gaming/Roms/Other/Arcade/%s -> Gaming/Roms/Other/Arcade/%s" % (OLD, NEW)
    assert details[1] == "Gaming/Saves/Other/Arcade/%s -> Gaming/Saves/Other/Arcade/%s" % (OLD, NEW)
    assert details[-1] == "Lockers: All"


def test_a_declined_preview_renames_nothing(tool):
    tool.confirm = False

    tool.main(*SELECTION)

    assert tool.rename.calls == []


def test_a_failed_rename_exits_non_zero(tool):
    tool.rename.result = False

    assert tool.exit_code(*SELECTION) != 0
    assert tool.errors == ["Rename of '%s' failed" % OLD]


@pytest.mark.parametrize("missing", ["-c", "-s", "-n", "-r"])
def test_the_selection_and_both_names_are_required(tool, missing):
    index = SELECTION.index(missing)
    with pytest.raises(SystemExit):
        tool.main(*(SELECTION[:index] + SELECTION[index + 2:]))
    assert tool.rename.calls == []


def test_entry_points_run_main(monkeypatch):
    assert_entry_points(monkeypatch, rename_game)
