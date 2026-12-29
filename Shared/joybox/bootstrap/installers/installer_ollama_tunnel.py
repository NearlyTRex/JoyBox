# Imports
import os

# Local imports
from joybox.bootstrap import constants
from joybox import runoptions
from joybox import logger
from joybox import settings
from joybox.ollama import tunnel
from . import installer

# Ports on the server: ollama's API and the hardware helper beside it
SERVER_API_PORT = 11434
SERVER_HELPER_PORT = 11435

# A systemd user service keeping an SSH tunnel to the LLM server, whose API has no
# authentication and listens only on its localhost. Point [Tools.Ollama]
# ollama_api_base at http://localhost:<ollama_tunnel_port>
class OllamaTunnel(installer.Installer):
    def __init__(
        self,
        connection,
        flags = runoptions.RunFlags(),
        options = runoptions.RunOptions()):
        super().__init__(connection, flags, options)
        self.unit_name = tunnel.UNIT_NAME
        self.unit_path = os.path.join(os.path.expanduser("~"), ".config", "systemd", "user", self.unit_name)

    # The LLM server's ssh host from UserData.Autoinstall; empty when unset
    def get_ssh_host(self):
        return settings.get_value("UserData.Autoinstall", "autoinstall_ssh_host", "", throw_exception = False) or ""

    # Not 11434, which a local ollama may hold
    def get_tunnel_port(self):
        return settings.get_value("Tools.Ollama", "ollama_tunnel_port", "11444", throw_exception = False)

    # Local Ubuntu only
    def get_supported_environments(self):
        return [
            constants.EnvironmentType.LOCAL_UBUNTU,
        ]

    # Whether the user unit file exists
    def is_installed(self):
        return self.connection.does_file_or_directory_exist(self.unit_path)

    # ollama-tunnel as installed or missing, by its unit file
    def get_package_status(self):
        if self.is_installed():
            return {"installed": ["ollama-tunnel"], "missing": []}
        return {"installed": [], "missing": ["ollama-tunnel"]}

    # The unit that keeps the tunnel up, binding both ends to localhost only;
    # the helper keeps its own port, which is where ollama_tool looks for it
    def build_unit(self):
        ssh_host = self.get_ssh_host()
        tunnel_port = self.get_tunnel_port()
        forwards = [
            "-L", "127.0.0.1:%s:127.0.0.1:%d" % (tunnel_port, SERVER_API_PORT),
            "-L", "127.0.0.1:%d:127.0.0.1:%d" % (SERVER_HELPER_PORT, SERVER_HELPER_PORT),
        ]
        # A missing key or a taken port fails rather than hangs or runs with no
        # tunnel, and systemd retries
        key_path = "%t/" + tunnel.KEY_FILE_NAME
        has_key = tunnel.is_key_set()
        command = ["/usr/bin/ssh", "-N"] + (tunnel.get_key_options(key_path) if has_key else []) + [
            "-o", "BatchMode=yes",
            "-o", "ExitOnForwardFailure=yes",
            "-o", "ServerAliveInterval=30",
            "-o", "ServerAliveCountMax=3"] + forwards + [ssh_host]
        return (
            "[Unit]\n"
            "Description=SSH tunnel to the Ollama server at %s\n"
            "After=network-online.target\n"
            "%s"
            "\n"
            "[Service]\n"
            "ExecStart=%s\n"
            "Restart=always\n"
            "RestartSec=10\n"
            "\n"
            "[Install]\n"
            "WantedBy=default.target\n" % (
                ssh_host, "ConditionPathExists=%s\n" % key_path if has_key else "", " ".join(command)))

    # Write the user unit and enable it now and at login; True without doing
    # anything when no ssh host is set
    def install(self):

        # Nothing to do without a server to reach
        ssh_host = self.get_ssh_host()
        if not ssh_host:
            logger.log_info("No [UserData.Autoinstall] autoinstall_ssh_host is set, so there is no tunnel to keep up")
            return True

        # Write the unit
        logger.log_info(f"Installing the SSH tunnel to the Ollama server at {ssh_host}")
        self.connection.make_directory(os.path.dirname(self.unit_path))
        if not self.connection.write_file(self.unit_path, self.build_unit()):
            logger.log_error(f"Failed to write {self.unit_path}")
            return False

        # Start it, and again at every login
        for cmd in (["systemctl", "--user", "daemon-reload"],
                    ["systemctl", "--user", "enable", "--now", self.unit_name]):
            if self.connection.run_blocking(cmd) != 0:
                logger.log_error(f"Failed to run: {' '.join(cmd)}")
                return False

        # All done
        if tunnel.is_key_set():
            logger.log_info("The tunnel comes up when ollama_tool is first run after logging in, with the key from 1Password")
        logger.log_info(f"Tunnel installed: point [Tools.Ollama] ollama_api_base at http://localhost:{self.get_tunnel_port()}")
        return True

    # Disable and stop the user unit, then delete it; False when the delete fails
    def uninstall(self):

        # Start uninstall
        logger.log_info("Removing the SSH tunnel to the Ollama server")

        # Stop it and remove the unit
        if self.connection.does_file_or_directory_exist(self.unit_path):
            self.connection.run_blocking(["systemctl", "--user", "disable", "--now", self.unit_name])
            if not self.connection.remove_file_or_directory(self.unit_path):
                logger.log_error(f"Failed to remove {self.unit_path}")
                return False
            self.connection.run_blocking(["systemctl", "--user", "daemon-reload"])

        # All done
        logger.log_info("Ollama tunnel removed")
        return True
