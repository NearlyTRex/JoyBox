# Third-party imports
import yaml

# Local imports
import joybox.bootstrap.installers as installers
from joybox import runoptions
from joybox.bootstrap.installers import installer_oscar
from fakes import RecordingConnection, TAILNET_STATUS


class FailingWrites(RecordingConnection):
    def __init__(self, failing_fragment, **kwargs):
        super().__init__(**kwargs)
        self.failing_fragment = failing_fragment

    def write_file(self, src, contents, sudo = False):
        if self.failing_fragment in src:
            self._record("write_file", src, contents, sudo = sudo)
            return False
        return super().write_file(src, contents, sudo = sudo)


def build_oscar(connection):
    return installers.Oscar(connection, runoptions.RunFlags(verbose = False))


def test_an_unwritable_dockerfile_stops_the_install(isolated_settings):
    connection = FailingWrites("oscar.Dockerfile")
    oscar = build_oscar(connection)

    assert not oscar.install()
    assert connection.moved == []
    assert not connection.ran("compose")


###########################################################
# Reached over the tailnet only
###########################################################

def compose():
    return yaml.safe_load(installer_oscar.DOCKER_COMPOSE_TEMPLATE)


def test_clients_are_sent_to_the_tailnet_name(isolated_settings):
    connection = RecordingConnection(command_output = {"tailscale status": TAILNET_STATUS})
    oscar = build_oscar(connection)

    assert oscar.install()
    env = connection.written("/tmp/oscar.env")
    assert "OSCAR_TAILNET_NAME=joybox.tail1234.ts.net\nOSCAR_PORT_TAILNET=5190\n" in env
    assert (compose()["services"]["oscar"]["environment"]["OSCAR_ADVERTISED_LISTENERS_PLAIN"]
        == "WAN://${OSCAR_TAILNET_NAME}:${OSCAR_PORT_TAILNET}")


def test_only_the_aim_port_is_published(isolated_settings):
    connection = RecordingConnection(command_output = {"tailscale status": TAILNET_STATUS})
    build_oscar(connection).install()

    served = [command for command in connection.command_strings() if "manager_tailscale.sh" in command]
    assert served == ["/usr/local/bin/manager_tailscale.sh serve tcp 5190 15190"]


def test_the_container_has_no_privileges_and_no_way_out():
    service = compose()["services"]["oscar"]

    assert service["read_only"] is True
    assert service["cap_drop"] == ["ALL"]
    assert service["security_opt"] == ["no-new-privileges:true"]
    assert service["mem_limit"] and service["pids_limit"]
    assert compose()["networks"]["default"]["driver_opts"] == {
        "com.docker.network.bridge.enable_ip_masquerade": "false"}
