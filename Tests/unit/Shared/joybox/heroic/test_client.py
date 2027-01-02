# Imports
import io
import runpy
import shutil
import socket
import threading

# Third-party imports
import pytest

# Local imports
from joybox.heroic import client


###########################################################
# Heroic client
#
# Runs in Heroic's sandbox from a copy named after its game, and talks to the
# JoyBox service on the socket beside the games' folders.
###########################################################

@pytest.fixture
def library_dir(tmp_path, monkeypatch):
    # Socket paths are limited to about 100 bytes, so they are used relative to here
    monkeypatch.chdir(tmp_path)
    (tmp_path / "joybox-a-1").mkdir()
    shutil.copy(client.__file__, tmp_path / "joybox-a-1" / "joybox-a-1.py")
    return tmp_path


def serve(reply):
    requests = []
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind("launch.sock")
    server.listen()

    def answer():
        connection, _ = server.accept()
        with connection, server:
            requests.append(connection.recv(100))
            connection.sendall(reply)

    thread = threading.Thread(target = answer)
    thread.start()
    return requests, thread


def shorten_socket_path(monkeypatch):
    connect = socket.socket.connect
    monkeypatch.setattr(client.socket, "socket", type("ShortPathSocket", (socket.socket,), {
        "connect": lambda self, path: connect(self, path.rsplit("/", 1)[-1])}))


@pytest.mark.allow_network
def test_it_asks_for_its_own_game_and_prints_the_log(library_dir, monkeypatch):
    requests, thread = serve(b"Installing\nDone \xff\n")
    shorten_socket_path(monkeypatch)
    output = io.StringIO()

    client.main(str(library_dir / "joybox-a-1" / "joybox-a-1.py"), output)

    thread.join()
    assert requests == [b"joybox-a-1 play\n"]
    assert output.getvalue() == "Installing\nDone \ufffd\n"


@pytest.mark.allow_network
@pytest.mark.parametrize("settings, printed", [('{"verboseLogs":true}', "Ready"), ('{"verboseLogs":false}', "")])
def test_as_a_script_it_sends_its_stage_and_prints_only_what_heroic_reads(library_dir, monkeypatch, settings, printed):
    monkeypatch.setenv("HEROIC_GAME_SCRIPT_STAGE", "before")
    monkeypatch.setenv("HEROIC_GAME_SETTINGS", settings)
    requests, thread = serve(b"Ready")
    shorten_socket_path(monkeypatch)
    output = io.StringIO()

    client.main(str(library_dir / "joybox-a-1" / "joybox-a-1.py"), output)

    thread.join()
    assert requests == [b"joybox-a-1 before\n"]
    assert output.getvalue() == printed


@pytest.mark.allow_network
def test_a_client_in_its_platforms_folder_finds_the_socket_above_it(library_dir, monkeypatch):
    client_file = library_dir / "disc" / "joybox-b-2" / "joybox-b-2.py"
    client_file.parent.mkdir(parents = True)
    requests, thread = serve(b"")
    shorten_socket_path(monkeypatch)

    client.main(str(client_file), io.StringIO())

    thread.join()
    assert requests == [b"joybox-b-2 play\n"]


@pytest.mark.allow_network
def test_one_copy_asks_for_whichever_store_game_is_running(library_dir, monkeypatch):
    monkeypatch.setenv("HEROIC_GAME_SCRIPT_STAGE", "after")
    monkeypatch.setenv("HEROIC_GAME_APP_NAME", "1207659101")
    monkeypatch.setenv("HEROIC_GAME_RUNNER", "gog")
    requests, thread = serve(b"")
    shorten_socket_path(monkeypatch)

    client.main(str(library_dir / "stores" / "stores.py"), io.StringIO())

    thread.join()
    assert requests == [b"1207659101_gog after\n"]


def test_a_game_from_no_store_asks_for_nothing(library_dir, monkeypatch):
    monkeypatch.setenv("HEROIC_GAME_APP_NAME", "mine")
    monkeypatch.setenv("HEROIC_GAME_RUNNER", "sideload")
    output = io.StringIO()

    client.main(str(library_dir / "stores" / "stores.py"), output)

    assert output.getvalue() == ""


@pytest.mark.allow_network
def test_without_the_service_it_says_so(capsys):
    runpy.run_path(client.__file__, run_name = "__main__")

    assert "Lost JoyBox on" in capsys.readouterr().out
