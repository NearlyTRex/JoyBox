# Local imports
from joybox.bootstrap import constants
from joybox import settings

# The environment types an installer runs on
class InstallerEnvironments:

    # Record the environment type in the UserData.General settings
    def set_environment_type(self, environment_type):
        settings.set_value("UserData.General", "environment_type", environment_type)

    # The environment type recorded in the UserData.General settings
    def get_environment_type(self):
        return settings.get_value("UserData.General", "environment_type")

    # The environment types the component runs on; the base allows every local and remote type
    def get_supported_environments(self):
        return [
            constants.EnvironmentType.LOCAL_UBUNTU,
            constants.EnvironmentType.LOCAL_WINDOWS,
            constants.EnvironmentType.REMOTE_UBUNTU,
            constants.EnvironmentType.REMOTE_WINDOWS,
        ]

    # Whether the component runs on the given environment type, the recorded one when None
    def supports_environment(self, env_type=None):
        if env_type is None:
            env_type = self.get_environment_type()
        return env_type in self.get_supported_environments()
