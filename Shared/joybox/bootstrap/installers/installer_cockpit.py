# Local imports
from joybox.bootstrap import constants
from joybox import settings
from joybox import runoptions
from joybox import logger
from . import installer

# Installs the Cockpit web console through its manager script, published to the tailnet
class Cockpit(installer.Installer):
    def __init__(
        self,
        connection,
        flags = runoptions.RunFlags(),
        options = runoptions.RunOptions()):
        super().__init__(connection, flags, options)
        self.port_tailnet = settings.get_value("UserData.Cockpit", "cockpit_port_tailnet")
        self.port_local = settings.get_value("UserData.Cockpit", "cockpit_port_http")

    # Remote Ubuntu only
    def get_supported_environments(self):
        return [
            constants.EnvironmentType.REMOTE_UBUNTU,
        ]

    # Whether cockpit.socket is enabled with the JoyBox listen drop-in and published
    def is_installed(self):
        output = self.connection.run_output("systemctl is-enabled cockpit.socket")
        return ("enabled" in output
            and self.connection.does_file_or_directory_exist("/etc/systemd/system/cockpit.socket.d/joybox-listen.conf")
            and f":{self.port_tailnet}" in self.connection.run_output(["tailscale", "serve", "status"]))

    # Install Cockpit with the cockpit manager, then publish it; False when the
    # server is on no tailnet
    def install(self):
        tailnet_name = self.get_tailnet_name()
        if not tailnet_name:
            return False
        logger.log_info("Installing Cockpit")
        self.connection.run_checked([self.cockpit_manager_tool, "install"], sudo = True)

        # Cockpit has a certificate of its own, and only trusts a page it served over https
        self.serve_to_tailnet(self.port_tailnet, self.port_local, "https-backend")
        logger.log_info(f"Cockpit is at https://{tailnet_name}:{self.port_tailnet} on your tailnet")
        return True

    # Stop publishing Cockpit, then uninstall it with the cockpit manager
    def uninstall(self):
        self.unserve_from_tailnet(self.port_tailnet)
        logger.log_info("Uninstalling Cockpit")
        self.connection.run_checked([self.cockpit_manager_tool, "uninstall"], sudo = True)
        return True
