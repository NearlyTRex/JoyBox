# Local imports
from cli_helpers import CommandHarness, assert_entry_points
from joybox.cli import setup_game_assets
from joybox import assetsetup
from joybox import runoptions


###########################################################
# Asset setup
###########################################################

def test_assets_are_set_up_with_the_common_flags(monkeypatch, isolated_settings):
    tool = CommandHarness(monkeypatch, setup_game_assets)
    calls = []
    monkeypatch.setattr(assetsetup, "setup_assets", lambda **kwargs: calls.append(kwargs) or True)

    tool.run("-v", "-x")

    assert calls == [{"flags": runoptions.CallFlags(verbose = True, exit_on_failure = True)}]


def test_a_failed_setup_exits_with_an_error(monkeypatch, isolated_settings):
    tool = CommandHarness(monkeypatch, setup_game_assets)
    monkeypatch.setattr(assetsetup, "setup_assets", lambda **kwargs: False)

    assert tool.exit_code() != 0


def test_entry_points_run_main(monkeypatch):
    assert_entry_points(monkeypatch, setup_game_assets)
