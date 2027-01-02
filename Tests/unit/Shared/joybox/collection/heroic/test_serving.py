# Imports
import io

# Third-party imports
import pytest

# Local imports
from heroic_helpers import send_request
from joybox.collection import capturing
from joybox.collection import heroic
from joybox.heroic import library


###########################################################
# Serving Heroic
#
# The client in Heroic's sandbox names a game and a stage, and capture mode
# records what Heroic runs between the two stages.
###########################################################

@pytest.mark.parametrize("request_line", [b"joybox-b before\n", b"/etc/passwd\n", b"\xff\n", b""])
def test_anything_but_a_listed_game_is_refused(home, monkeypatch, request_line):
    monkeypatch.setattr(library, "exit_when_closed", lambda request_stream: None)
    monkeypatch.setattr(heroic.games, "install_heroic_game", lambda *args, **kwargs: pytest.fail("installed"))
    library.write_manifest([library.ManagedGame("joybox-a", "/games/A.json", "A")])

    assert heroic.serving.handle_heroic_request(io.BytesIO(request_line)) is False


def test_a_game_that_is_not_ready_is_not_run(disc_game):
    assert send_request(disc_game, "play") is False


def test_a_game_is_recorded_from_when_it_is_ready_until_it_ends(disc_game, recorder):
    capturing.set_capture_mode(5)

    send_request(disc_game, "before")
    assert recorder.events == ["start"]
    send_request(disc_game, "after")

    assert recorder.events == ["start", "stop"]


def test_a_game_that_is_not_ready_is_not_recorded(disc_game, recorder, monkeypatch):
    capturing.set_capture_mode(5)
    monkeypatch.setattr(heroic.games, "install_heroic_game", lambda *args, **kwargs: False)

    assert send_request(disc_game, "before") is False
    assert recorder.events == []
