# Imports
import os

# Third-party imports
import pytest

# Local imports
import joybox.bootstrap.constants as constants
import joybox.bootstrap.installers as installers
from joybox.heroic import library
from fakes import RecordingConnection


###########################################################
# Heroic bridge
#
# Heroic's sandbox asks for a game through a socket only the user can open, and
# each request gets its own service, so stopping one game leaves the others.
###########################################################

def get_unit_file(name):
    return os.path.join(os.path.expanduser("~"), ".config", "systemd", "user", name)


def make(**kwargs):
    connection = RecordingConnection(**kwargs)
    return installers.HeroicBridge(connection), connection


def make_installed(**kwargs):
    units = make()[0].build_units()
    return make(file_contents = units, existing_paths = list(units), **kwargs)


def test_only_local_ubuntu_is_supported():
    assert make()[0].get_supported_environments() == [constants.EnvironmentType.LOCAL_UBUNTU]


def test_the_socket_is_private_and_in_the_library_folder():
    unit = make()[0].build_units()[get_unit_file("joybox-heroic.socket")]

    listen_file = next(line for line in unit.splitlines() if line.startswith("ListenStream=")).split("=")[1]
    assert os.path.dirname(listen_file).replace("%h", "~") == library.LIBRARY_DIR
    assert "SocketMode=0600" in unit
    assert "Accept=yes" in unit


def test_the_connection_is_the_services_input_and_output():
    unit = make()[0].build_units()[get_unit_file("joybox-heroic@.service")]

    assert "ExecStart=%h/.venv/bin/launch_heroic_game\n" in unit
    assert all("Standard%s=socket" % name in unit for name in ("Input", "Output", "Error"))


def test_installing_writes_the_units_and_listens():
    bridge, connection = make()

    assert bridge.install() is True

    assert connection.written(get_unit_file("joybox-heroic.socket")) == bridge.build_units()[get_unit_file("joybox-heroic.socket")]
    assert connection.written(get_unit_file("joybox-heroic@.service")) == bridge.build_units()[get_unit_file("joybox-heroic@.service")]
    for args in ("daemon-reload", "enable joybox-heroic.socket", "restart joybox-heroic.socket"):
        assert connection.ran("systemctl --user " + args)


def test_a_failed_write_fails_the_install(monkeypatch):
    bridge, connection = make()
    monkeypatch.setattr(connection, "write_file", lambda *args, **kwargs: False)

    assert bridge.install() is False
    assert not connection.ran("systemctl")


@pytest.mark.parametrize("command", ["daemon-reload", "enable", "restart"])
def test_a_failed_systemctl_fails_the_install(monkeypatch, command):
    bridge, connection = make()
    monkeypatch.setattr(connection, "run_blocking", lambda cmd, sudo = False: int(command in cmd))

    assert bridge.install() is False


def test_the_status_follows_the_unit_files():
    assert make()[0].get_package_status() == {"installed": [], "missing": ["heroic"]}
    assert make_installed()[0].get_package_status() == {"installed": ["heroic"], "missing": []}


def test_uninstalling_stops_listening_and_removes_the_units():
    bridge, connection = make_installed()

    assert bridge.uninstall() is True

    assert connection.ran("systemctl --user disable --now joybox-heroic.socket")
    assert not bridge.is_installed()


def test_uninstalling_without_units_removes_nothing():
    bridge, connection = make()

    assert bridge.uninstall() is True
    assert not connection.called("remove_file_or_directory")


def test_a_failed_removal_fails_the_uninstall(monkeypatch):
    bridge, connection = make_installed()
    monkeypatch.setattr(connection, "remove_file_or_directory", lambda *args, **kwargs: False)

    assert bridge.uninstall() is False
