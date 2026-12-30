# Imports
import json
import socket
import threading

# Third-party imports
import paramiko
import pytest

# Local imports
from joybox import config, knownhosts, remotelogin, sync, synclisting

pytestmark = [pytest.mark.integration, pytest.mark.requires_tool("RClone")]

BOX = sync.Remote("Box", config.RemoteType.SFTP, "/")


###########################################################
# Counting the logins real rclone sends
#
# The server is one on this machine that refuses every password, since a real
# one would block the address that is testing it.
###########################################################

class RefusingServer(paramiko.ServerInterface):
    def __init__(self, passwords):
        self.passwords = passwords

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):
        self.passwords.append(password)
        return paramiko.AUTH_FAILED


@pytest.fixture
def refused(isolated_settings, monkeypatch, tmp_path):
    # Every password sent to a server that the Box remote points at
    passwords = []
    host_key = paramiko.RSAKey.generate(2048)
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]

    def answer():
        while True:
            try:
                transport = paramiko.Transport(listener.accept()[0])
            except OSError:
                return
            transport.add_server_key(host_key)
            transport.start_server(event = threading.Event(), server = RefusingServer(passwords))

    threading.Thread(target = answer, daemon = True).start()
    known_hosts = tmp_path / "known_hosts"
    known_hosts.write_text("[127.0.0.1]:%d %s %s\n" % (port, host_key.get_name(), host_key.get_base64()))
    monkeypatch.setattr(knownhosts, "get_known_hosts_path", lambda: str(known_hosts))
    monkeypatch.setattr(remotelogin, "_logins", {})
    for name, value in {"type": "SFTP", "name": "Box", "config": json.dumps(
            {"host": "127.0.0.1", "port": port, "user": "u1", "pass": "wrong-password"})}.items():
        isolated_settings.set_value("UserData.Share", "locker_hetzner_%s" % name, value)
    yield passwords
    listener.close()


def test_a_wrong_password_is_sent_once_however_much_is_asked(refused, caplog):
    assert synclisting.list_files_with_hashes(BOX) is None
    assert sync.does_path_exist(BOX) is False
    assert sync.create_remote_directory(BOX) is False

    assert refused == ["wrong-password"]
    assert "Box refused the login" in caplog.text
