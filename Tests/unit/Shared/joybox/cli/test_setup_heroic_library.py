# Local imports
from cli_helpers import CommandHarness, Recorder, assert_entry_points
from joybox.cli import setup_heroic_library
from joybox import runoptions
from joybox.collection import heroicgames


###########################################################
# Heroic library setup
###########################################################

def test_the_library_is_set_up_with_the_common_flags(monkeypatch, isolated_settings):
    tool = CommandHarness(monkeypatch, setup_heroic_library)
    set_up = Recorder(True, spec = heroicgames.setup_heroic_library)
    monkeypatch.setattr(heroicgames, "setup_heroic_library", set_up)

    tool.run("-v", "--no-preview")

    assert set_up.calls == [{"no_preview": True, "flags": runoptions.CallFlags(verbose = True)}]


def test_a_failed_setup_exits_with_an_error(monkeypatch, isolated_settings):
    tool = CommandHarness(monkeypatch, setup_heroic_library)
    monkeypatch.setattr(heroicgames, "setup_heroic_library", Recorder(False))

    assert tool.exit_code() != 0


def test_entry_points_run_main(monkeypatch):
    assert_entry_points(monkeypatch, setup_heroic_library)
