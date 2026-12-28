# Local imports
from joybox.bootstrap import constants
from joybox import runoptions
from joybox import logger
from joybox import platform_info
from . import installer

# Fingerprint of the key the fastfetch PPA is signed with
SIGNER_FINGERPRINT = "EB65EE19D802F3EB1A13CFE47E2E5CB4D4865F21"

# Fastfetch from its author's PPA, as Ubuntu's own repositories lack it before 25.04
class Fastfetch(installer.Installer):
    def __init__(
        self,
        connection,
        flags = runoptions.RunFlags(),
        options = runoptions.RunOptions()):
        super().__init__(connection, flags, options)
        self.codename = platform_info.get_ubuntu_codename()
        self.url = "https://ppa.launchpadcontent.net/zhangsongcui3371/fastfetch/ubuntu"
        self.key_url = f"https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x{SIGNER_FINGERPRINT}"
        self.sources_list = "fastfetch.list"
        self.archive_key_path = "/etc/apt/keyrings/fastfetch.asc"
        self.sources_list_path = f"/etc/apt/sources.list.d/{self.sources_list}"
        self.binary_path = "/usr/bin/fastfetch"

    # Local Ubuntu only
    def get_supported_environments(self):
        return [
            constants.EnvironmentType.LOCAL_UBUNTU,
        ]

    # Whether /usr/bin/fastfetch exists
    def is_installed(self):
        return self.connection.does_file_or_directory_exist(self.binary_path)

    # fastfetch as installed or missing, by /usr/bin/fastfetch
    def get_package_status(self):
        installed = self.is_installed()
        return {"installed": ["fastfetch"] if installed else [], "missing": [] if installed else ["fastfetch"]}

    # Add the PPA's key and its source for this Ubuntu release, then apt-get install fastfetch
    def install(self):

        # Start install
        logger.log_info("Installing Fastfetch")

        # Download GPG key
        logger.log_info("Adding Fastfetch GPG key")
        self.connection.download_file(self.key_url, self.archive_key_path, sudo = True)

        # Add apt repository
        logger.log_info("Adding Fastfetch apt repository")
        if not self.connection.write_file(
                f"/tmp/{self.sources_list}",
                f"deb [signed-by={self.archive_key_path}] {self.url} {self.codename} main\n"):
            logger.log_error(f"Unable to write /tmp/{self.sources_list}")
            return False
        self.connection.move_file_or_directory(f"/tmp/{self.sources_list}", self.sources_list_path, sudo = True)

        # Update and install
        logger.log_info("Installing fastfetch package")
        self.connection.run_checked([self.aptget_tool, "update"], sudo = True)
        self.connection.run_checked([self.aptget_tool, "install", "-y", "fastfetch"], sudo = True)

        # Verify installation
        if not self.is_installed():
            logger.log_error("Fastfetch installation verification failed")
            return False

        # All done
        logger.log_info("Fastfetch installed successfully")
        return True

    # apt-get remove fastfetch and delete its apt source and key
    def uninstall(self):

        # Start uninstall
        logger.log_info("Uninstalling Fastfetch")

        # Remove package
        self.connection.run_checked([self.aptget_tool, "remove", "-y", "fastfetch"], sudo = True)

        # Remove apt source and key
        self.connection.remove_file_or_directory(self.sources_list_path, sudo = True)
        self.connection.remove_file_or_directory(self.archive_key_path, sudo = True)

        # All done
        logger.log_info("Fastfetch uninstalled")
        return True
