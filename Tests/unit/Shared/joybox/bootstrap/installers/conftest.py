# Third-party imports
import pytest

# Local imports
from joybox import runoptions
from fakes import RecordingConnection, TAILNET_STATUS

# Home the recording connection reports for the deploy user
DOCKER_APP_HOME = "/home/deploy"


# A Docker app installer on a recording connection, with its rendered files
class DockerApp:
    def __init__(self, installer_class, flags = runoptions.CallFlags(), **world):
        command_output = {"printf": DOCKER_APP_HOME, "tailscale status": TAILNET_STATUS}
        command_output.update(world.pop("command_output", {}))
        self.connection = RecordingConnection(command_output = command_output, **world)
        self.installer = installer_class(
            self.connection, runoptions.RunFlags(verbose = False, pretend_run = flags.pretend_run))
        self.app_dir = f"{DOCKER_APP_HOME}/apps/{self.installer.app_name}"

    # The .env file as install would write it
    def env(self):
        values = {"tailnet_name": self.installer.get_tailnet_name(), **self.installer.env_values}
        return self.installer.env_template.format(**values) + self.installer.get_image_env_lines()


# Build a DockerApp against scratch settings
@pytest.fixture
def docker_app(isolated_settings):
    return DockerApp
