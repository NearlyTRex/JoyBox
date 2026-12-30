# Imports
import dataclasses
import io

# Third-party imports
import paramiko
import pytest

# Local imports
from joybox.connection import sshsession
from fakes import FakeSSHClient, FakeSFTP
from connection_ssh_helpers import build, logged, RefusingClient, AcceptingClient, fake_paramiko


###########################################################
# Connecting
#
# Provisioning asks whether a login works as a normal question - root on a
# hardened server is refused by design - so probing must not raise or log.
###########################################################


def test_a_refused_login_is_an_answer_not_an_error(monkeypatch):
    fake_paramiko(monkeypatch, RefusingClient())
    errors = []
    monkeypatch.setattr(sshsession.logger, "log_error", lambda *a, **k: errors.append(a))

    assert build().try_setup() is False
    assert errors == []


def test_a_refused_login_leaves_no_client_behind(monkeypatch):
    fake_paramiko(monkeypatch, RefusingClient())
    connection = build()
    connection.try_setup()

    assert connection.shared_client.client is None


def test_an_accepted_login_is_reported(monkeypatch):
    client = fake_paramiko(monkeypatch, AcceptingClient())

    assert build().try_setup() is True
    assert client.connects[0][0] == "server.test"


def test_probing_gives_up_rather_than_hanging(monkeypatch):
    client = fake_paramiko(monkeypatch, AcceptingClient())
    build().try_setup(timeout = 7)

    assert client.connects[0][1]["timeout"] == 7


def test_a_live_connection_is_reused(monkeypatch):
    client = fake_paramiko(monkeypatch, AcceptingClient())
    connection = build()
    connection.connect()
    connection.connect()

    assert len(client.connects) == 1


def test_each_connection_logs_in_on_its_own_session(monkeypatch):
    clients = [AcceptingClient(), AcceptingClient()]
    fake_paramiko(monkeypatch, None, SSHClient = staticmethod(clients.pop))
    first = build()
    second = build()
    first.connect()
    second.connect()
    first.teardown()

    assert first.shared_client.client is None
    assert second.is_connected()
    assert len(second.shared_client.client.connects) == 1


def test_a_copy_made_before_login_shares_it(monkeypatch):
    # Installers copy the connection when built, and the environment logs in later
    client = fake_paramiko(monkeypatch, AcceptingClient())
    connection = build()
    duplicate = connection.copy()
    connection.connect()
    duplicate.connect()

    assert duplicate.is_connected()
    assert len(client.connects) == 1

    connection.teardown()
    assert duplicate.shared_client.client is None


def test_teardown_without_a_transport_does_not_fail(monkeypatch):
    errors = []
    monkeypatch.setattr(sshsession.logger, "log_error", lambda *a, **k: errors.append(a))
    connection = build(RefusingClient())
    connection.teardown()

    assert errors == []
    assert connection.shared_client.client is None


def test_a_login_without_any_credential_is_refused(monkeypatch):
    fake_paramiko(monkeypatch, AcceptingClient())
    connection = build()
    connection.login = dataclasses.replace(connection.login, password = None)

    with pytest.raises(ValueError):
        connection.connect()


def test_a_password_login_offers_no_keys(monkeypatch):
    client = fake_paramiko(monkeypatch, AcceptingClient())

    build().connect()
    options = client.connects[0][1]

    assert (options["password"], options["allow_agent"], options["look_for_keys"]) == ("example", False, False)


def test_a_key_login_offers_only_that_key(monkeypatch):
    client = fake_paramiko(monkeypatch, AcceptingClient())
    loaded = []
    monkeypatch.setattr(sshsession, "_load_private_key",
        lambda filepath = None, key_str = None: loaded.append((filepath, key_str)) or "key")
    connection = build()
    connection.login = dataclasses.replace(connection.login, key_filepath = "/keys/id", key_str = "inline")

    connection.connect()
    options = client.connects[0][1]

    assert loaded == [(None, "inline")]
    assert (options["pkey"], options["allow_agent"], options["look_for_keys"]) == ("key", False, False)


def test_a_key_file_is_loaded_when_no_key_text_is_given(monkeypatch):
    fake_paramiko(monkeypatch, AcceptingClient())
    loaded = []
    monkeypatch.setattr(sshsession, "_load_private_key",
        lambda filepath = None, key_str = None: loaded.append((filepath, key_str)) or "key")
    connection = build()
    connection.login = dataclasses.replace(connection.login, key_filepath = "/keys/id")

    connection.connect()

    assert loaded == [("/keys/id", None)]


def key_class(name, accepts):
    class Key:
        @staticmethod
        def from_private_key_file(path):
            if not accepts:
                raise ValueError("not %s" % name)
            return (name, path)

        @staticmethod
        def from_private_key(handle):
            if not accepts:
                raise ValueError("not %s" % name)
            return (name, handle.read())
    Key.__name__ = name
    return Key


def key_module(monkeypatch, accepting, from_path = None):
    pkey = type("PKey", (), {"from_path": staticmethod(from_path)} if from_path else {})
    classes = {name: key_class(name, name == accepting) for name in ["Ed25519Key", "ECDSAKey", "RSAKey"]}
    fake_paramiko(monkeypatch, None, PKey = pkey, **classes)


def test_a_key_file_type_is_sniffed_when_paramiko_can(monkeypatch):
    key_module(monkeypatch, None, from_path = lambda path: ("sniffed", path))

    assert sshsession._load_private_key(filepath = "/keys/id") == ("sniffed", "/keys/id")


def test_a_key_file_falls_back_through_the_key_types(monkeypatch):
    key_module(monkeypatch, "ECDSAKey")

    assert sshsession._load_private_key(filepath = "/keys/id") == ("ECDSAKey", "/keys/id")


def test_key_text_is_loaded_without_a_file(monkeypatch):
    key_module(monkeypatch, "RSAKey", from_path = lambda path: ("sniffed", path))

    assert sshsession._load_private_key(key_str = "PEM") == ("RSAKey", "PEM")


def test_the_public_half_comes_from_the_private_key():
    key = paramiko.ECDSAKey.generate()
    text = io.StringIO()
    key.write_private_key(text)

    line = sshsession.get_public_key_line(text.getvalue().strip())

    assert line == "ecdsa-sha2-nistp256 " + key.get_base64()


def test_an_unreadable_key_names_every_attempt(monkeypatch):
    key_module(monkeypatch, None)

    with pytest.raises(ValueError, match = "Ed25519Key.*ECDSAKey.*RSAKey"):
        sshsession._load_private_key(key_str = "garbage")


def test_setup_connects(monkeypatch):
    client = fake_paramiko(monkeypatch, AcceptingClient())
    build().setup()

    assert client.connected


def test_a_failed_setup_is_logged_and_raised(monkeypatch):
    fake_paramiko(monkeypatch, RefusingClient())
    lines = logged(monkeypatch)

    with pytest.raises(PermissionError):
        build().setup()
    assert lines == ["SSH connection failed", "Authentication failed."]


def test_nothing_is_connected_without_a_client():
    assert build().is_connected() is False


def test_a_failed_close_is_logged_and_the_client_dropped(monkeypatch):
    class Unclosable(FakeSSHClient):
        def close(self):
            raise OSError("broken pipe")
    lines = logged(monkeypatch)

    connection = build(Unclosable())
    connection.teardown()

    assert lines == ["Failed to close SSH connection", "broken pipe"]
    assert connection.shared_client.client is None


def test_an_unresolvable_remote_home_is_none():
    class Broken(FakeSFTP):
        def normalize(self, path):
            raise OSError("denied")
    sftp = Broken()

    assert build(FakeSSHClient(sftp = sftp)).get_home_directory() is None
    assert sftp.closed


def test_teardown_without_a_client_does_nothing():
    connection = build()
    connection.teardown()

    assert connection.shared_client.client is None


###########################################################
# Host keys
#
# A server is trusted the first time it is seen and held to that key after,
# as ssh's accept-new does; paramiko refuses a changed key once the known
# keys are loaded.
###########################################################

class FakeHostKey:
    def get_name(self):
        return "ssh-ed25519"

    def get_base64(self):
        return "AAAAC3NzaC1lZDI1NTE5AAAAIFakeHostKeyForTests"


class FakeHostKeys:
    def __init__(self):
        self.added = []

    def add(self, hostname, keytype, key):
        self.added.append((hostname, keytype, key))


class HostKeyClient(AcceptingClient):
    def __init__(self):
        super().__init__()
        self.host_keys = FakeHostKeys()

    def get_host_keys(self):
        return self.host_keys


def test_the_known_hosts_are_loaded_before_connecting(monkeypatch, tmp_path):
    known_hosts = tmp_path / "known_hosts"
    known_hosts.write_text("")
    monkeypatch.setattr(sshsession.knownhosts, "get_known_hosts_path", lambda: str(known_hosts))
    client = fake_paramiko(monkeypatch, AcceptingClient())

    build().connect()

    assert client.loaded_host_keys == [str(known_hosts)]
    assert isinstance(client.policy, sshsession.RememberNewHostKeyPolicy)


def test_without_known_hosts_nothing_is_loaded(monkeypatch, tmp_path):
    monkeypatch.setattr(sshsession.knownhosts, "get_known_hosts_path", lambda: str(tmp_path / "absent"))
    client = fake_paramiko(monkeypatch, AcceptingClient())

    build().connect()

    assert client.loaded_host_keys == []


def test_a_new_server_is_remembered(tmp_path):
    known_hosts = tmp_path / "known_hosts"
    known_hosts.write_text("old.test ssh-ed25519 AAAAexisting\n")
    client = HostKeyClient()

    sshsession.RememberNewHostKeyPolicy(str(known_hosts)).missing_host_key(client, "[server.test]:2222", FakeHostKey())

    assert known_hosts.read_text() == (
        "old.test ssh-ed25519 AAAAexisting\n"
        "[server.test]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeHostKeyForTests\n")
    assert client.host_keys.added[0][:2] == ("[server.test]:2222", "ssh-ed25519")


def test_a_missing_ssh_directory_is_made_private(tmp_path):
    known_hosts = tmp_path / ".ssh" / "known_hosts"

    sshsession.RememberNewHostKeyPolicy(str(known_hosts)).missing_host_key(HostKeyClient(), "server.test", FakeHostKey())

    assert known_hosts.is_file()
    assert oct((tmp_path / ".ssh").stat().st_mode & 0o777) == "0o700"


def test_a_key_that_cannot_be_remembered_is_refused(monkeypatch, tmp_path):
    monkeypatch.setattr(sshsession.knownhosts.fileops, "touch_file", lambda *args, **kwargs: False)
    client = HostKeyClient()

    with pytest.raises(OSError):
        sshsession.RememberNewHostKeyPolicy(str(tmp_path / "known_hosts")).missing_host_key(client, "server.test", FakeHostKey())

    assert client.host_keys.added == []


def test_a_login_does_not_show_its_secrets():
    shown = repr(sshsession.SshLogin(host = "server.test", password = "example", key_str = "inline"))

    assert "server.test" in shown
    assert "example" not in shown and "inline" not in shown
