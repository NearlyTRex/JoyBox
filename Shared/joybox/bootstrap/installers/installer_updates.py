# Local imports
from joybox.bootstrap import constants
from joybox import serverupdates
from joybox import runoptions
from joybox import serialization
from . import installer_usertimer

# Where the script goes, under the account's home
SCRIPT_PATH = ".local/share/joybox/serverupdates.py"

# The service, in systemd's syntax: "%h" is the home directory. It waits for a backup that is
# still running, and Python's -I keeps it to this one file
SERVICE_TEMPLATE = """[Unit]
Description=JoyBox server app updates
After=joybox-backup.service

[Service]
Type=oneshot
TimeoutStartSec=6h
Nice=10
ExecStart=/usr/bin/python3 -I %h/{script}
"""

# A systemd user timer on the server that moves the deployed apps to the versions merged into
# JoyBox each night, going back to the old one when an app does not work
class ServerUpdates(installer_usertimer.UserTimer):
    def __init__(
        self,
        connection,
        flags = runoptions.RunFlags(),
        options = runoptions.RunOptions()):
        super().__init__(connection, flags, options)
        self.component_name = "updates"
        self.description = "JoyBox server app updates"
        self.unit_name = "joybox-update"

    # Remote Ubuntu only
    def get_supported_environments(self):
        return [
            constants.EnvironmentType.REMOTE_UBUNTU,
        ]

    # The account's home on the server
    def get_home(self):
        return self.get_remote_home()

    # The time of day to run at, from UserData.Updates, in the server's time zone
    def get_time(self):
        return self.read_time("UserData.Updates", "update_time", "05:00")

    # The service, which runs the script
    def build_service(self, time):
        return SERVICE_TEMPLATE.format(script = SCRIPT_PATH)

    # The script the service runs
    def get_job_paths(self):
        return [f"{self.get_home()}/{SCRIPT_PATH}"]

    # The units, and the script beside them so that a changed one is installed again
    def build_units(self, time):
        script = serialization.read_text_file(serverupdates.__file__)
        return {**super().build_units(time), **dict.fromkeys(self.get_job_paths(), script)}

    # Let the account's timers run with nobody logged in, then install the timer
    def install(self):
        return self.run_logged(["loginctl", "enable-linger"]) and super().install()
