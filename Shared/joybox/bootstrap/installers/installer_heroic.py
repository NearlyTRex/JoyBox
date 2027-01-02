# Imports
import os

# Local imports
from joybox.bootstrap import constants
from joybox import logger
from joybox import runoptions
from joybox.heroic import client
from joybox.heroic import library
from . import installer

UNIT_NAME = "joybox-heroic"

# The socket Heroic's sandbox reaches JoyBox by. Each connection starts its own copy of the service
SOCKET_TEMPLATE = """[Unit]
Description=JoyBox games started from Heroic

[Socket]
ListenStream={socket}
SocketMode=0600
Accept=yes
RemoveOnStop=yes

[Install]
WantedBy=sockets.target
"""

# The service running one game, in systemd's syntax, where "%h" is the home directory. The
# connection is its input and output, so what it logs is shown in Heroic's log of the game
SERVICE_TEMPLATE = """[Unit]
Description=JoyBox game started from Heroic
CollectMode=inactive-or-failed

[Service]
Environment=PATH=%h/.venv/bin:%h/.deno/bin:%h/.local/bin:/usr/local/bin:/usr/bin:/bin
ExecStart=%h/.venv/bin/handle_heroic_game
StandardInput=socket
StandardOutput=socket
StandardError=socket
TimeoutStopSec=10
"""

# A systemd user socket that has JoyBox get a game ready or back up its save when Heroic asks.
# Heroic's sandbox can name one of its games in JoyBox's collection and nothing else, unlike a Flatpak permission
# to run commands outside the sandbox
class HeroicBridge(installer.Installer):
    def __init__(
        self,
        connection,
        flags = runoptions.RunFlags(),
        options = runoptions.RunOptions()):
        super().__init__(connection, flags, options)
        self.unit_dir = os.path.join(os.path.expanduser("~"), ".config", "systemd", "user")
        self.socket_unit = UNIT_NAME + ".socket"

    # Local Ubuntu only
    def get_supported_environments(self):
        return [
            constants.EnvironmentType.LOCAL_UBUNTU,
        ]

    # Both unit files by path
    def build_units(self):
        socket_file = os.path.join(library.LIBRARY_DIR.replace("~", "%h", 1), client.SOCKET_NAME)
        return {
            os.path.join(self.unit_dir, self.socket_unit): SOCKET_TEMPLATE.format(socket = socket_file),
            os.path.join(self.unit_dir, UNIT_NAME + "@.service"): SERVICE_TEMPLATE,
        }

    # Whether both unit files are the current ones
    def is_installed(self):
        return all(
            self.connection.does_file_or_directory_exist(path) and self.connection.read_file(path) == contents
            for path, contents in self.build_units().items())

    # The socket as installed or missing, by its unit files
    def get_package_status(self):
        if self.is_installed():
            return {"installed": ["heroic"], "missing": []}
        return {"installed": [], "missing": ["heroic"]}

    # Run systemctl for the user; False, logged, when it fails
    def run_systemctl(self, *args):
        cmd = ["systemctl", "--user", *args]
        if self.connection.run_blocking(cmd) != 0:
            logger.log_error(f"Failed to run: {' '.join(cmd)}")
            return False
        return True

    # Write the units and listen, now and from every login
    def install(self):
        logger.log_info("Installing the socket Heroic starts JoyBox's games through")
        self.connection.make_directory(self.unit_dir)
        for path, contents in self.build_units().items():
            if not self.connection.write_file(path, contents):
                logger.log_error(f"Failed to write {path}")
                return False
        if not (self.run_systemctl("daemon-reload")
            and self.run_systemctl("enable", self.socket_unit)
            and self.run_systemctl("restart", self.socket_unit)):
            return False
        logger.log_info("Run setup_heroic_library to put the games in Heroic")
        return True

    # Stop listening and delete the units; a game already running is left to finish
    def uninstall(self):
        logger.log_info("Removing the socket Heroic starts JoyBox's games through")
        self.run_systemctl("disable", "--now", self.socket_unit)
        for path in self.build_units():
            if self.connection.does_file_or_directory_exist(path) and not self.connection.remove_file_or_directory(path):
                logger.log_error(f"Failed to remove {path}")
                return False
        return self.run_systemctl("daemon-reload")
