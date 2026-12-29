# Third-party imports
import pytest
import yaml

# Local imports
import joybox.bootstrap.installers as installers
from joybox import aimecho
from joybox import runoptions
from joybox import serialization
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


@pytest.mark.parametrize("name", ["oscar.Dockerfile", "oscar.aimecho.py"])
def test_an_unwritable_file_stops_the_install(isolated_settings, name):
    connection = FailingWrites(name)
    oscar = build_oscar(connection)

    assert not oscar.install()
    assert not any(name in src for src, _ in connection.moved)
    assert not connection.ran("compose")


###########################################################
# Reached over the tailnet only
###########################################################

def compose():
    return yaml.safe_load(installer_oscar.DOCKER_COMPOSE_TEMPLATE)


def test_the_web_api_is_off():
    assert compose()["services"]["oscar"]["environment"]["WEBAPI_ENABLED"] == "false"


def test_clients_are_sent_to_the_tailnet_name(isolated_settings):
    connection = RecordingConnection(command_output = {"tailscale status": TAILNET_STATUS, "-X POST": "201"})
    oscar = build_oscar(connection)

    assert oscar.install()
    env = connection.written("/tmp/oscar.env")
    assert "OSCAR_TAILNET_NAME=joybox.tail1234.ts.net\nOSCAR_PORT_TAILNET=5190\n" in env
    assert (compose()["services"]["oscar"]["environment"]["OSCAR_ADVERTISED_LISTENERS_PLAIN"]
        == "WAN://${OSCAR_TAILNET_NAME}:${OSCAR_PORT_TAILNET}")


def test_only_the_aim_port_is_published(isolated_settings):
    connection = RecordingConnection(command_output = {"tailscale status": TAILNET_STATUS, "-X POST": "201"})
    build_oscar(connection).install()

    served = [command for command in connection.command_strings() if "manager_tailscale.sh" in command]
    assert served == ["/usr/local/bin/manager_tailscale.sh serve tcp 5190 15190"]


@pytest.mark.parametrize("name", ["oscar", "oscar_echo"])
def test_the_containers_have_no_privileges_and_no_way_out(name):
    service = compose()["services"][name]

    assert service["read_only"] is True
    assert service["cap_drop"] == ["ALL"]
    assert service["security_opt"] == ["no-new-privileges:true"]
    assert service["mem_limit"] and service["pids_limit"]
    assert compose()["networks"]["default"]["driver_opts"] == {
        "com.docker.network.bridge.enable_ip_masquerade": "false"}


###########################################################
# Echo user
###########################################################

def test_the_echo_client_is_shipped_with_its_login(isolated_settings):
    connection = RecordingConnection(command_output = {"tailscale status": TAILNET_STATUS, "-X POST": "201"})
    oscar = build_oscar(connection)

    assert oscar.install()
    assert connection.written("oscar.aimecho.py") == serialization.read_text_file(aimecho.__file__)
    assert "OSCAR_ECHO_USER=EchoBot\nOSCAR_ECHO_PASS=%s\n" % oscar.env_values["echo_pass"] in connection.written("/tmp/oscar.env")


def test_the_echo_client_is_given_every_variable_it_reads():
    environment = compose()["services"]["oscar_echo"]["environment"]

    assert set(environment) == {
        aimecho.HOST_VARIABLE, aimecho.PORT_VARIABLE, aimecho.USER_VARIABLE, aimecho.PASSWORD_VARIABLE}


def test_the_echo_client_is_built_in_readable_by_the_user_it_runs_as():
    # The app folder is closed to everyone else, so a mounted script could not be read. COPY
    # gives a folder it has to make the file's mode, which would close /app too.
    assert "WORKDIR /app\nCOPY --chmod=644 aimecho.py /app/aimecho.py\nUSER 65534:65534\n" in installer_oscar.DOCKERFILE_TEMPLATE
    assert "volumes" not in compose()["services"]["oscar_echo"]
    assert [compose()["services"][name]["build"]["target"] for name in ["oscar", "oscar_echo"]] == ["server", "echo"]


def test_the_echo_client_publishes_nothing():
    assert "ports" not in compose()["services"]["oscar_echo"]


def test_an_install_without_the_echo_user_is_out_of_date(isolated_settings):
    oscar = build_oscar(RecordingConnection())
    connection = RecordingConnection(
        existing_paths = [oscar.get_install_marker()],
        file_contents = {oscar.get_install_marker(): "oscar tcp 5190\n"},
        command_output = {"docker ps": "oscar\trunning\tUp 2 hours (healthy)"})
    assert not build_oscar(connection).is_installed()

    connection.file_contents[oscar.get_install_marker()] = "oscar tcp 5190 EchoBot\n"
    assert build_oscar(connection).is_installed()
