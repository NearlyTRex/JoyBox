# Local imports
from joybox import logger
from joybox.bootstrap.installers.installer.environments import InstallerEnvironments
from joybox.bootstrap.installers.installer.files import InstallerFiles
from joybox.bootstrap.installers.installer.tailnet import InstallerTailnet

# Base for a bootstrap component: the install, uninstall and status contract
# subclasses override
class Installer(InstallerEnvironments, InstallerFiles, InstallerTailnet):

    # Whether the component is present on the target; the base says False
    def is_installed(self) -> bool:
        return False

    # A status detail for the status report; the base has None
    def get_package_status(self) -> dict | None:
        return None

    # Put the component on the target; the base does nothing and returns False
    def install(self) -> bool:
        return False

    # Bring a component that is already installed up to date; the base has nothing to update and returns True
    def update(self) -> bool:
        return True

    # Take the component off the target; the base does nothing and returns False
    def uninstall(self) -> bool:
        return False

    # Save the component's data; the base has nothing to save and returns True
    def backup(self, tag = "") -> bool:
        del tag
        return True

    # Bring back the component's data; the base only logs that it has none
    def restore(self) -> bool:
        logger.log_info(f"No restore implemented for {self.__class__.__name__}")
        return True
