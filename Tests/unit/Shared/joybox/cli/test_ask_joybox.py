# Third-party imports
import pytest

# Local imports
from cli_helpers import CommandHarness, Recorder, assert_entry_points
from joybox.agents import session
from joybox.cli import ask_joybox


###########################################################
# ask_joybox
###########################################################

@pytest.fixture
def tool(monkeypatch):
    return CommandHarness(monkeypatch, ask_joybox)


@pytest.fixture
def sessions(monkeypatch):
    recorder = Recorder(result = True, spec = session.run_session)
    monkeypatch.setattr(session, "run_session", recorder)
    return recorder


def test_unquoted_words_are_one_request(tool, sessions):
    assert tool.main("update", "my", "steam", "games", "-p") is True
    call = sessions.calls[0]

    assert call["options"] == session.SessionOptions(request = "update my steam games")
    assert call["flags"].pretend_run is True


def test_every_option_reaches_the_session(tool, sessions):
    tool.main("-a", "media", "-m", "small", "-l", "--list", "--test", "-v")

    assert sessions.calls[0]["options"] == session.SessionOptions(
        agent = "media", model = "small", allow_local = True, list_agents = True, test_agents = True)
    assert sessions.calls[0]["flags"].verbose is True


def test_entry_points(monkeypatch):
    assert_entry_points(monkeypatch, ask_joybox)
