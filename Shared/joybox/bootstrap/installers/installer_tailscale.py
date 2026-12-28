# Local imports
from joybox.bootstrap import constants
from joybox import runoptions
from joybox import logger
from joybox import platform_info
from . import installer

# Installs Tailscale from its apt repository. Servers get it from init_tailscale.sh instead
class Tailscale(installer.Installer):
    def __init__(
        self,
        connection,
        flags = runoptions.RunFlags(),
        options = runoptions.RunOptions()):
        super().__init__(connection, flags, options)
        self.url = "https://pkgs.tailscale.com/stable/ubuntu"
        self.codename = platform_info.get_ubuntu_codename()
        self.archive_key_path = "/usr/share/keyrings/tailscale-archive-keyring.gpg"
        self.sources_list_path = "/etc/apt/sources.list.d/tailscale.list"

    # Local Ubuntu only
    def get_supported_environments(self):
        return [
            constants.EnvironmentType.LOCAL_UBUNTU,
        ]

    # Whether /usr/bin/tailscale exists
    def is_installed(self):
        return self.connection.does_file_or_directory_exist("/usr/bin/tailscale")

    # Fetch Tailscale's keyring and source for the Ubuntu codename, then apt-get
    # install tailscale; False when a download fails. Signing in is left to the user
    def install(self):
        logger.log_info("Installing Tailscale")

        # Tailscale publishes both the keyring and the source that names it
        for name, path in [
                (f"{self.codename}.noarmor.gpg", self.archive_key_path),
                (f"{self.codename}.tailscale-keyring.list", self.sources_list_path)]:
            if not self.connection.download_file(f"{self.url}/{name}", path, sudo = True):
                logger.log_error(f"Unable to download {name} from {self.url}")
                return False

        self.connection.run_checked([self.aptget_tool, "update"], sudo = True)
        self.connection.run_checked([self.aptget_tool, "install", "-y", "tailscale"], sudo = True)
        logger.log_info("To sign this computer in, run: sudo tailscale up")
        return True

    # apt-get remove tailscale and delete its source and keyring
    def uninstall(self):
        logger.log_info("Uninstalling Tailscale")
        self.connection.run_checked([self.aptget_tool, "remove", "-y", "tailscale"], sudo = True)
        self.connection.remove_file_or_directory(self.sources_list_path, sudo = True)
        self.connection.remove_file_or_directory(self.archive_key_path, sudo = True)
        return True
