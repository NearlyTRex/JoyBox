# Imports
import os
import socket
import getpass

# Local imports
from joybox.bootstrap import constants
from joybox import runoptions
from joybox import logger
from joybox import settings
from . import installer

# Keys that belong to this machine alone, made when missing at the path a setting gives
KEYS = [
    {
        "name": "ssh",
        "description": "The vm machine's SSH key",
        "path": ("UserData.Servers", "server_vm_key_filepath"),
    },
]

# Generates the keys KEYS lists with ssh-keygen
class Keys(installer.Installer):
    def __init__(
        self,
        connection,
        flags = runoptions.RunFlags(),
        options = runoptions.RunOptions()):
        super().__init__(connection, flags, options)

    # Local Ubuntu only
    def get_supported_environments(self):
        return [
            constants.EnvironmentType.LOCAL_UBUNTU,
        ]

    # Where the key goes, from its path setting; empty when unset
    def get_key_path(self, key):
        return settings.get_path_value(*key["path"], default_value = "", throw_exception = False) or ""

    # Whether every key with a path setting exists
    def is_installed(self):
        for key in KEYS:
            path = self.get_key_path(key)
            if path and not self.connection.does_file_or_directory_exist(path):
                return False
        return True

    # Make a key for this machine; ssh-keygen asks for its passphrase itself
    def install_generated_key(self, path):
        self.connection.make_directory(os.path.dirname(path))
        self.connection.change_permission(os.path.dirname(path), "700")
        comment = "%s@%s" % (getpass.getuser(), socket.gethostname())
        if self.connection.run_interactive(["ssh-keygen", "-t", "ed25519", "-f", path, "-C", comment]) != 0:
            logger.log_error(f"Failed to generate {path}")
            return False
        logger.log_info(
            f"Add {path}.pub to each server's authorized_keys so this machine can log in")
        return True

    # Generate each missing key, leaving existing ones alone; False at the first failure
    def install(self):

        # Start install
        logger.log_info("Installing keys")

        # Generate each missing key, leaving existing ones alone
        for key in KEYS:
            path = self.get_key_path(key)
            if not path:
                logger.log_info(f"No path is set for the {key['name']} key, skipping")
                continue
            if self.connection.does_file_or_directory_exist(path):
                logger.log_info(f"{path} already exists, skipping")
                continue
            logger.log_info(f"Installing {path}: {key['description']}")
            if not self.install_generated_key(path):
                return False

        # All done
        logger.log_info("Keys installed")
        return True

    # Keys are never removed: an SSH key may be the only way into a server
    def uninstall(self):
        logger.log_info("Keys are left in place; remove them by hand if you mean to")
        return True
