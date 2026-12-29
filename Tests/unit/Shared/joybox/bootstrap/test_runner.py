# Third-party imports
import pytest

# Local imports
import joybox.bootstrap.constants as constants
from joybox.bootstrap import runner
from joybox import connection
from joybox import runoptions


###########################################################
# Environment construction
#
# A remote run takes its connection from the server entry.
###########################################################

class RecordingEnvironment:
    def __init__(self, **kwargs):
        self.kwargs = kwargs


# The remote environments built, in order
@pytest.fixture
def built(monkeypatch):
    created = []

    def build_remote(**kwargs):
        created.append(RecordingEnvironment(**kwargs))
        return created[-1]
    monkeypatch.setattr(runner.environments, "LocalUbuntu", lambda **kwargs: ("local", kwargs))
    monkeypatch.setattr(runner.environments, "RemoteUbuntu", build_remote)
    return created


def configure_server(settings, index, host = "server.test"):
    settings.set_value("UserData.Servers", f"server_{index}_host", host)
    settings.set_value("UserData.Servers", f"server_{index}_user", "deploy")


def test_a_local_environment_gets_the_flags_and_no_shell(isolated_settings, built):
    flags = runoptions.RunFlags(verbose = False)
    kind, kwargs = runner.create_environment(constants.EnvironmentType.LOCAL_UBUNTU, flags = flags)

    assert kind == "local"
    assert kwargs["flags"] is flags
    assert not kwargs["options"].shell


def test_default_flags_are_supplied(isolated_settings, built):
    _, kwargs = runner.create_environment(constants.EnvironmentType.LOCAL_UBUNTU)

    assert vars(kwargs["flags"]) == vars(runoptions.RunFlags())


def test_a_remote_environment_connects_to_the_server_entry(isolated_settings, built):
    configure_server(isolated_settings, 1)
    environment = runner.create_environment(constants.EnvironmentType.REMOTE_UBUNTU, server_index = 1)

    assert environment is built[0]
    assert built[0].kwargs["login"].host == "server.test"
    assert built[0].kwargs["login"].user == "deploy"
    assert built[0].kwargs["options"].shell


def test_an_explicit_key_wins_over_the_server_entry(isolated_settings, built):
    configure_server(isolated_settings, 1)
    isolated_settings.set_value("UserData.Servers", "server_1_key_filepath", "/keys/entry")
    isolated_settings.set_value("UserData.Servers", "server_1_key", "the key itself")
    runner.create_environment(
        constants.EnvironmentType.REMOTE_UBUNTU, server_index = 1, ssh_key_filepath = "/keys/explicit")

    assert built[0].kwargs["login"].key_filepath == "/keys/explicit"
    assert built[0].kwargs["login"].key_str is None


def test_a_remote_environment_without_a_server_index_uses_no_entry(isolated_settings, built):
    runner.create_environment(constants.EnvironmentType.REMOTE_UBUNTU)

    assert built[0].kwargs["login"] == connection.SshLogin()


def test_an_unconfigured_server_is_refused(isolated_settings, built):
    assert runner.create_environment(constants.EnvironmentType.REMOTE_UBUNTU, server_index = 7) is None


def test_an_environment_type_without_a_runner_is_refused(isolated_settings, built):
    assert runner.create_environment(constants.EnvironmentType.LOCAL_WINDOWS) is None
