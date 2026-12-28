# Local imports
import joybox.bootstrap.constants as constants
import joybox.bootstrap.installers as installers
from fakes import RecordingConnection, TAILNET_STATUS


###########################################################
# Installed state
#
# The package enables cockpit.socket by itself, so installed also needs the
# loopback binding and the tailnet port that fronts it.
###########################################################

LISTEN_OVERRIDE = "/etc/systemd/system/cockpit.socket.d/joybox-listen.conf"
SERVED = "https://joybox.tail1234.ts.net:8444 (tailnet only)"


def build(existing = (), served = "", status = TAILNET_STATUS):
    connection = RecordingConnection(
        existing_paths = list(existing),
        command_output = {
            "is-enabled cockpit.socket": "enabled", "tailscale serve status": served, "tailscale status": status})
    return installers.Cockpit(connection)


def test_the_package_alone_is_not_installed(isolated_settings):
    assert not build().is_installed()


def test_a_public_socket_is_not_installed(isolated_settings):
    assert not build(served = SERVED).is_installed()


def test_an_unpublished_cockpit_is_not_installed(isolated_settings):
    assert not build([LISTEN_OVERRIDE]).is_installed()


def test_loopback_and_published_is_installed(isolated_settings):
    assert build([LISTEN_OVERRIDE], SERVED).is_installed()


def test_only_remote_ubuntu_is_supported(isolated_settings):
    assert build().get_supported_environments() == [constants.EnvironmentType.REMOTE_UBUNTU]


def test_install_publishes_cockpit_behind_its_own_certificate(isolated_settings):
    cockpit = build()

    assert cockpit.install()
    assert cockpit.connection.ran(cockpit.cockpit_manager_tool, "install")
    assert cockpit.connection.ran(cockpit.tailscale_manager_tool, "serve https-backend 8444 9090")


def test_install_needs_a_tailnet(isolated_settings):
    cockpit = build(status = "")

    assert cockpit.install() is False
    assert not cockpit.connection.ran(cockpit.cockpit_manager_tool)


def test_uninstall_stops_publishing_then_removes_cockpit(isolated_settings):
    cockpit = build()

    assert cockpit.uninstall()
    assert cockpit.connection.command_strings() == [
        f"{cockpit.tailscale_manager_tool} unserve https 8444",
        f"{cockpit.cockpit_manager_tool} uninstall"]
