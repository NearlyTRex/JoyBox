# Imports
import contextlib
import os
import stat

# Third-party imports
import pytest

# Local imports
from joybox.ollama import tunnel
from fakes import RecordingCommand


###########################################################
# Tunnel key
#
# The key stays in 1Password; the service that needs it reads a copy held only for the
# login session.
###########################################################

HOST = "testuser@llm"


@pytest.fixture
def session(isolated_settings, monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path))
    isolated_settings.set_value(tunnel.KEY_SECTION, tunnel.KEY_FIELD, "the key itself")
    return tmp_path / tunnel.KEY_FILE_NAME


def test_the_key_is_put_where_only_its_owner_can_read_it(session):
    assert tunnel.write_key() is True
    assert session.read_text() == "the key itself\n"
    assert stat.S_IMODE(os.stat(session).st_mode) == 0o600


def test_a_key_already_in_place_is_left_alone(session, monkeypatch):
    tunnel.write_key()
    monkeypatch.setattr(tunnel.fileops, "touch_file", lambda **kwargs: pytest.fail("written again"))

    assert tunnel.write_key() is True


def test_a_key_that_changed_is_replaced(session):
    session.write_text("the old one\n")

    assert tunnel.write_key() is True
    assert session.read_text() == "the key itself\n"


def test_a_key_that_cannot_be_read_leaves_nothing_behind(session, monkeypatch):
    monkeypatch.setattr(tunnel.sshkeys, "read_private_key", lambda section, field: None)

    assert tunnel.write_key() is False
    assert not session.exists()


def test_without_a_login_session_there_is_nowhere_to_put_it(session, monkeypatch):
    monkeypatch.delenv("XDG_RUNTIME_DIR")

    assert tunnel.write_key() is False
    assert tunnel.get_ssh_command(HOST) is None


###########################################################
# Logging in
###########################################################

def test_ssh_uses_that_key_and_no_other(session, monkeypatch):
    command = ["ssh", "-i", str(session), "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", HOST]
    assert tunnel.get_ssh_command(HOST) == command

    monkeypatch.setattr(tunnel, "write_key", lambda: pytest.fail("asked 1Password again"))
    assert tunnel.get_ssh_command(HOST) == command


def test_ssh_picks_the_key_when_none_is_set(session, isolated_settings):
    isolated_settings.set_value(tunnel.KEY_SECTION, tunnel.KEY_FIELD, "")

    assert tunnel.get_ssh_command(HOST) == ["ssh", HOST]
    assert tunnel.start() is False
    assert not session.exists()


###########################################################
# Reaching the server
###########################################################

# The addresses connected to, and the errors those connections meet
@pytest.fixture
def connections(monkeypatch):
    state = {"tried": [], "errors": []}

    def create_connection(address, timeout):
        state["tried"].append(address)
        for error in state["errors"]:
            raise error
        return contextlib.nullcontext()

    monkeypatch.setattr(tunnel.socket, "create_connection", create_connection)
    return state


@pytest.mark.parametrize("config, address", [
    ("hostname 10.0.0.5\nport 2222\n", ("10.0.0.5", 2222)),
    ("", (HOST, 22)),
])
def test_the_server_is_tried_where_ssh_would_connect(connections, monkeypatch, config, address):
    command = RecordingCommand(monkeypatch, output = config)

    assert tunnel.is_host_reachable(HOST) is True
    assert command.only() == ["ssh", "-T", "-G", HOST]
    assert connections["tried"] == [address]


@pytest.mark.parametrize("error", [TimeoutError("off"), OSError("No route to host")])
def test_a_server_that_is_off_is_not_reachable(connections, monkeypatch, error):
    RecordingCommand(monkeypatch, output = "hostname 10.0.0.5\nport 22\n")
    connections["errors"].append(error)

    assert tunnel.is_host_reachable(HOST) is False


@pytest.mark.parametrize("option", ["proxyjump gate", "proxycommand nc gate 22"])
def test_a_server_behind_a_proxy_is_left_to_ssh(connections, monkeypatch, option):
    RecordingCommand(monkeypatch, output = "hostname 10.0.0.5\nport 22\n%s\n" % option)

    assert tunnel.is_host_reachable(HOST) is True
    assert connections["tried"] == []


###########################################################
# Starting
###########################################################

def test_the_tunnel_is_started_once_the_key_is_there(session, monkeypatch):
    command = RecordingCommand(monkeypatch)

    assert tunnel.start() is True
    assert command.only() == ["systemctl", "--user", "restart", "ollama-tunnel.service"]
    assert session.exists()


def test_the_tunnel_is_not_started_without_its_key(session, monkeypatch):
    command = RecordingCommand(monkeypatch)
    monkeypatch.setattr(tunnel.sshkeys, "read_private_key", lambda section, field: None)

    assert tunnel.start() is False
    assert command.ran() is False


def test_a_tunnel_that_is_not_installed_says_how_to_install_it(session, monkeypatch, caplog):
    RecordingCommand(monkeypatch, returncode = 5)

    assert tunnel.start() is False
    assert "ollama_tunnel component" in caplog.text
