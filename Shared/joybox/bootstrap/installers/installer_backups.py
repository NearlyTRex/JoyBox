# Local imports
from joybox.bootstrap import constants
from joybox import runoptions
from . import installer_usertimer
from . import installer_dockerapp

# The service, in systemd's syntax: "$$" is a literal "$", and "%h" is the home directory.
# Each app leaves its backup script in the directory when it is deployed
SERVICE_TEMPLATE = """[Unit]
Description=JoyBox server backups

[Service]
Type=oneshot
TimeoutStartSec=3h
Nice=10
IOSchedulingClass=idle
ExecStart=/bin/bash -c 'failed=0; for script in %h/{scripts}/*.sh; do [ -e "$$script" ] || continue; bash "$$script" || failed=1; done; exit $$failed'
"""

# A systemd user timer on the server that backs up every deployed app each night
class ServerBackups(installer_usertimer.UserTimer):
    def __init__(
        self,
        connection,
        flags = runoptions.RunFlags(),
        options = runoptions.RunOptions()):
        super().__init__(connection, flags, options)
        self.component_name = "backups"
        self.description = "JoyBox server backups"
        self.unit_name = "joybox-backup"
        self.is_persistent = True

    # Remote Ubuntu only
    def get_supported_environments(self):
        return [
            constants.EnvironmentType.REMOTE_UBUNTU,
        ]

    # The account's home on the server
    def get_home(self):
        return self.get_remote_home()

    # The time of day to run at, from UserData.Backup, in the server's time zone
    def get_time(self):
        return self.read_time("UserData.Backup", "backup_time", "02:00")

    # The service, which runs every app's script even when one fails
    def build_service(self, time):
        return SERVICE_TEMPLATE.format(scripts = installer_dockerapp.BACKUP_SCRIPTS_DIR)

    # Let the account's timers run with nobody logged in, then install the timer
    def install(self):
        return self.run_logged(["loginctl", "enable-linger"]) and super().install()
