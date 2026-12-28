# Imports
import types

# Third-party imports
import pytest

# Local imports
from joybox.stores.steam import running


###########################################################
# Waiting for a game
#
# Steam stays open after a game, so the game is told by its own processes.
###########################################################

class ProcessGone(Exception):
    pass


class FakeProcess:

    def __init__(self, arguments = (), exe = "", gone = False):
        self.arguments = list(arguments)
        self.path = exe
        self.gone = gone

    def cmdline(self):
        if self.gone:
            raise ProcessGone
        return self.arguments

    def exe(self):
        return self.path


GAME = FakeProcess(["/steam/reaper", "SteamLaunch", "AppId=220", "--", "/games/hl2"])
STEAM = FakeProcess(["/steam/steam", "steam://rungameid/220"])


@pytest.fixture
def machine(monkeypatch):
    # Each look at the processes sees the next list, and each sleep passes a second
    state = types.SimpleNamespace(looks = [], windows = False, now = 0)

    def sleep(seconds):
        state.now += seconds
    monkeypatch.setattr(running.process, "get_process_errors", lambda: (ProcessGone,))
    monkeypatch.setattr(running.process, "list_processes", lambda: state.looks.pop(0) if state.looks else [STEAM])
    monkeypatch.setattr(running.platform_info, "is_windows_platform", lambda: state.windows)
    monkeypatch.setattr(running.runtime, "sleep_program", sleep)
    monkeypatch.setattr(running, "time", types.SimpleNamespace(time = lambda: state.now))
    return state


def test_the_wait_ends_with_the_game_while_steam_stays_open(machine):
    machine.looks = [[STEAM], [STEAM], [STEAM, GAME], [STEAM, GAME], [STEAM], [STEAM, GAME]]

    assert running.wait_for_app("220", "") is True
    assert len(machine.looks) == 1


def test_a_game_that_never_starts_is_given_up_on(machine):
    assert running.wait_for_app("220", "", start_timeout = 5) is False
    assert machine.now == 6


@pytest.mark.parametrize("proc", [
    STEAM,
    FakeProcess(["/steam/reaper", "SteamLaunch", "AppId=2200", "--", "/games/other"]),
    FakeProcess(["/steam/reaper", "SteamLaunch", "AppId=220", "Install=1", "--", "/games/setup"]),
    FakeProcess(gone = True),
])
def test_other_processes_are_not_the_game(machine, proc):
    assert running.is_app_process(proc, "220", "") is False


def test_a_windows_game_is_told_by_its_folder(machine, tmp_path):
    machine.windows = True
    game = FakeProcess(exe = str(tmp_path / "game" / "bin" / "hl2.exe"))

    assert running.is_app_process(game, "220", str(tmp_path / "game")) is True
    assert running.is_app_process(game, "220", str(tmp_path / "other")) is False
    assert running.is_app_process(game, "220", "") is False
