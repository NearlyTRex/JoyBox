# Local imports
import joybox.bootstrap.constants as constants
from installer_helpers import build


###########################################################
# Environment support
###########################################################

def test_every_environment_is_supported_by_default():
    base, _ = build()
    unsupported = [environment for environment in constants.EnvironmentType if base.supports_environment(environment) is not True]

    assert not unsupported, unsupported


def test_an_unsupported_environment_is_rejected():
    base, _ = build()
    base.get_supported_environments = lambda: [constants.EnvironmentType.REMOTE_UBUNTU]

    assert base.supports_environment(constants.EnvironmentType.REMOTE_UBUNTU) is True
    assert base.supports_environment(constants.EnvironmentType.LOCAL_WINDOWS) is False


###########################################################
# Environment type
###########################################################

def test_supported_environment_defaults_to_the_configured_type(isolated_settings):
    base, _ = build()
    base.get_supported_environments = lambda: [constants.EnvironmentType.LOCAL_UBUNTU]

    base.set_environment_type(constants.EnvironmentType.LOCAL_UBUNTU)
    assert base.get_environment_type() == constants.EnvironmentType.LOCAL_UBUNTU
    assert base.supports_environment() is True

    base.set_environment_type(constants.EnvironmentType.REMOTE_UBUNTU)
    assert base.supports_environment() is False
