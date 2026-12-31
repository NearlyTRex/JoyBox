# Third-party imports
import pytest

# Local imports
from cli_helpers import CommandHarness, assert_entry_points
from joybox.cli import launch_heroic_game
from joybox import config
from joybox.collection import heroicgames


###########################################################
# Launching for Heroic
#
# The service's input is the connection to the client in Heroic's sandbox.
###########################################################

@pytest.fixture
def standard_input(monkeypatch, tmp_path):
    (tmp_path / "input").write_text("joybox-a\n")
    with open(tmp_path / "input", encoding = "utf-8") as stream:
        monkeypatch.setattr(launch_heroic_game.sys, "stdin", stream)
        yield stream


def test_the_game_is_read_from_standard_input(monkeypatch, standard_input, isolated_settings):
    tool = CommandHarness(monkeypatch, launch_heroic_game)
    requests = []
    monkeypatch.setattr(heroicgames, "launch_heroic_requested_game",
        lambda stream, locker_type, flags: requests.append((stream.readline(), locker_type)) or True)

    tool.run()

    assert requests == [(b"joybox-a\n", config.LockerType.HETZNER)]


def test_a_refused_game_exits_with_an_error(monkeypatch, standard_input, isolated_settings):
    tool = CommandHarness(monkeypatch, launch_heroic_game)
    monkeypatch.setattr(heroicgames, "launch_heroic_requested_game", lambda stream, locker_type, flags: False)

    assert tool.exit_code() != 0


def test_entry_points_run_main(monkeypatch):
    assert_entry_points(monkeypatch, launch_heroic_game)
