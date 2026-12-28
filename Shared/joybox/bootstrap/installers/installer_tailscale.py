# Local imports
from joybox.bootstrap import constants
from joybox import runoptions
from joybox import logger
from joybox import platform_info
from . import installer

# How long to wait for someone to approve a sign-in
SIGN_IN_TIMEOUT = "5m"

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
    # install tailscale and sign in; False when a download fails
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
        return self.sign_in()

    # Offer to sign in again when the computer is signed out
    def update(self):
        return self.sign_in()

    # Sign the computer in, through a link tailscale prints, unless it already is or was
    # disconnected on purpose; always True, since an unapproved sign-in can wait
    def sign_in(self):
        if self.get_tailnet_status().get("BackendState") not in ["NeedsLogin", "NoState"]:
            return True
        logger.log_info("Open the link below to sign this computer in to Tailscale")
        code = self.connection.run_blocking(["tailscale", "up", f"--timeout={SIGN_IN_TIMEOUT}"], sudo = True)
        if code != 0:
            logger.log_warning("This computer is not signed in to Tailscale; to try again, run: sudo tailscale up")
        return True

    # apt-get remove tailscale and delete its source and keyring
    def uninstall(self):
        logger.log_info("Uninstalling Tailscale")
        self.connection.run_checked([self.aptget_tool, "remove", "-y", "tailscale"], sudo = True)
        self.connection.remove_file_or_directory(self.sources_list_path, sudo = True)
        self.connection.remove_file_or_directory(self.archive_key_path, sudo = True)
        return True
